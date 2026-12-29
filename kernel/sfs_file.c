// SPDX-License-Identifier: GPL-2.0
/*
 * Files on a mount that can write: write and mmap into the page cache, truncate,
 * attributes, fsync. Nothing here goes to disk; the dirty folios and the changed
 * attributes wait on the dirty list for a commit (sfs_commit.c). An fsync can do
 * with the log (sfs_log.c).
 *
 * A write is refused when a commit could not place it: so there is an error
 * where the program looks for it, and not later for data it has been told is
 * written. The count of what is dirty is in fragments, because a commit writes a
 * whole fragment also for one changed byte.
 */
#include "sfs_fs.h"

#include <linux/blkdev.h>
#include <linux/memcontrol.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/posix_acl.h>
#include <linux/writeback.h>

/* The flusher starts no commit for less, before the data is old. */
#define SFS_FLUSH_MIN		(8ull << 20)

/* ── The dirty list ─────────────────────────────────────────────────────── */

void sfs_mark_dirty(struct inode *inode, unsigned int bits)
{
	struct sfs_inode_info *si = SFS_I(inode);
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);

	spin_lock(&sbi->w_lock);
	/* igrab: a folio can get dirty through a pinned page when the inode is
	 * already on its way out. Then its content goes with it. */
	if (!(si->w_state & SFS_W_LISTED) && igrab(inode)) {
		si->w_state |= SFS_W_LISTED;
		atomic64_add(SFS_UNIT_COST, &sbi->w_dirty_bytes);
		list_add_tail(&si->w_list, &sbi->w_dirty);
	}
	si->w_state |= bits;
	spin_unlock(&sbi->w_lock);
	if (bits)
		sfs_commit_soon(inode->i_sb);
}

/* May the content of this file change, or why not. */
static int may_write(struct inode *inode)
{
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);

	if (!READ_ONCE(sbi->w_enabled))
		return READ_ONCE(sbi->w_dead) ? -EIO : -EROFS;
	if (READ_ONCE(SFS_I(inode)->w_state) & SFS_W_BAD)
		return -EIO;
	/* A longer one from an older container can be read. No commit would
	 * take it. */
	if (i_size_read(inode) > SFS_MAX_UNIT_SIZE)
		return -EFBIG;
	return 0;
}

/* `len` more bytes, or `inode` with `size` bytes and `len` of them new. */
static bool fits(const struct sfs_sb_info *sbi, struct inode *inode, u64 size,
		 u64 len)
{
	s64 units = max_t(s64, atomic64_read(&sbi->w_units), 0);
	u64 gap = READ_ONCE(sbi->w_gap), need;
	u8 exp;

	need = atomic64_read(&sbi->w_dirty_bytes) + len + SFS_ROOM_RESERVE +
	       units * SFS_UNIT_RESERVE;
	if (need > READ_ONCE(sbi->w_room[0]))
		return false;
	if (!inode)
		return true;
	/* In one piece: every fragment, and the record that lists them all. */
	exp = READ_ONCE(SFS_I(inode)->frag_exp);
	if (!exp)
		exp = min(sfs_derive_fragsize_exp(size),
			  READ_ONCE(sbi->w_exp));
	return need <= READ_ONCE(sbi->w_room[exp - SFS_FRAGSIZE_FLOOR_EXP]) &&
	       SFS_COW_RECORD_COST((size >> exp) + 1) <= gap;
}

/*
 * How much may wait for a commit when this task writes: a quarter of what its
 * cgroup may use. A commit holds all its pages to the end, and more get dirty
 * beside it; what is left has to be enough for the programs. The kernel's own
 * limit for dirty pages of a cgroup works with numbers that are up to seconds
 * old, and by then a small one is full.
 */
static u64 may_wait(void)
{
	unsigned long pages = PAGE_COUNTER_MAX;
#ifdef CONFIG_MEMCG
	struct mem_cgroup *memcg;

	rcu_read_lock();
	for (memcg = mem_cgroup_from_task(current); memcg;
	     memcg = parent_mem_cgroup(memcg))
		pages = min3(pages, READ_ONCE(memcg->memory.max),
			     READ_ONCE(memcg->memory.high));
	rcu_read_unlock();
#endif
	return (u64)pages << PAGE_SHIFT >> 2;
}

static int make_room(struct super_block *sb, struct inode *inode, u64 size,
		     u64 len)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	int err;

	if (atomic64_read(&sbi->w_dirty_bytes) + len > may_wait()) {
		err = sfs_commit(sb);
		if (err && err != -ENOSPC)
			return err;
	}
	if (!READ_ONCE(sbi->w_full) && fits(sbi, inode, size, len) &&
	    (READ_ONCE(sbi->w_counted) ||
	     sfs_free_bytes(sb) >= bdev_nr_bytes(sb->s_bdev) / 8))
		return 0;
	err = sfs_commit(sb);
	if (!err)
		err = sfs_find_free(sb);
	if (!err)
		err = sfs_count_units(sb);
	/* The oldest versions lie at the end of the container and go first: only
	 * with those below them is there room for something new. */
	while (!err && !fits(sbi, inode, size, len))
		if (!sfs_maint_auto(sb, true))
			err = -ENOSPC;
	return err;
}

int sfs_make_room(struct super_block *sb, u64 len)
{
	return make_room(sb, NULL, 0, len);
}

/* ── Into the page cache ────────────────────────────────────────────────── */

/*
 * What a mapping wrote behind the end of the file, in the page that holds the
 * end, was never part of it. Zero it before the file gets longer.
 */
static void zero_behind(struct inode *inode, u64 size)
{
	struct address_space *mapping = inode->i_mapping;
	struct folio *folio;

	if (offset_in_page(size) == 0)
		return;
	folio = filemap_lock_folio(mapping, size >> PAGE_SHIFT);
	if (IS_ERR_OR_NULL(folio))
		return;
	folio_wait_stable(folio);
	if (folio->mapping == mapping && folio_test_uptodate(folio)) {
		size_t from = offset_in_folio(folio, size);

		folio_zero_segment(folio, from, folio_size(folio));
	}
	folio_unlock(folio);
	folio_put(folio);
}

/* How often a write commits for a folio before it takes one at any price. */
#define SFS_FOLIO_TRIES		16

/*
 * A folio to write into. All the memory of a cgroup can wait for a commit, or for
 * the end of one, and reclaim starts none and does not wait for it: it would kill
 * the writer. A commit makes these pages clean.
 */
static struct folio *folio_for_write(struct address_space *mapping, loff_t pos,
				     unsigned int len)
{
	gfp_t gfp = mapping_gfp_mask(mapping);
	struct folio *folio;
	int i, err;

	for (i = 0; i <= SFS_FOLIO_TRIES; i++) {
		if (i < SFS_FOLIO_TRIES)
			gfp |= __GFP_RETRY_MAYFAIL | __GFP_NOWARN;
		else
			gfp = mapping_gfp_mask(mapping);
		folio = __filemap_get_folio(mapping, pos >> PAGE_SHIFT,
					    FGP_WRITEBEGIN | fgf_set_order(len),
					    gfp);
		if (folio != ERR_PTR(-ENOMEM))
			break;
		if (fatal_signal_pending(current))
			return ERR_PTR(-EINTR);
		err = sfs_commit(mapping->host->i_sb);
		if (err)
			return ERR_PTR(err);
	}
	return folio;
}

int sfs_write_begin(sfs_wb_file_t wbf, struct address_space *mapping,
		    loff_t pos, unsigned int len, struct folio **foliop,
		    void **fsdata)
{
	struct inode *inode = mapping->host;
	struct folio *folio;
	int err;

	err = may_write(inode);
	if (!err && (u64)pos + len > SFS_MAX_UNIT_SIZE)
		err = -EFBIG;
	if (!err)
		err = make_room(inode->i_sb, inode,
				max_t(u64, i_size_read(inode), pos + len), len);
	if (err)
		return err;
	if (pos > i_size_read(inode))
		zero_behind(inode, i_size_read(inode));
retry:
	folio = folio_for_write(mapping, pos, len);
	if (IS_ERR(folio))
		return PTR_ERR(folio);
	if (folio_test_uptodate(folio))
		goto done;
	/* All of it will be written: nothing to read. */
	if (offset_in_folio(folio, pos) == 0 && len >= folio_size(folio))
		goto done;
	/* Unlocks it. */
	err = mapping->a_ops->read_folio(sfs_wb_file(wbf), folio);
	if (err) {
		folio_put(folio);
		return err;
	}
	folio_lock(folio);
	if (folio->mapping != mapping) {
		folio_unlock(folio);
		folio_put(folio);
		goto retry;
	}
	if (!folio_test_uptodate(folio)) {
		folio_unlock(folio);
		folio_put(folio);
		return -EIO;
	}
	folio_wait_stable(folio);
done:
	*foliop = folio;
	return 0;
}

int sfs_write_end(sfs_wb_file_t wbf, struct address_space *mapping,
		  loff_t pos, unsigned int len, unsigned int copied,
		  struct folio *folio, void *fsdata)
{
	struct inode *inode = mapping->host;
	loff_t old = i_size_read(inode);

	/* Half of a folio that was to be written whole: once more. */
	if (copied < len && !folio_test_uptodate(folio))
		copied = 0;
	if (copied) {
		u64 counted = 0;

		flush_dcache_folio(folio);
		folio_mark_uptodate(folio);
		/* Before the folio is unlocked: a commit takes the size from
		 * here together with the bytes. */
		if (pos + copied > old) {
			i_size_write(inode, pos + copied);
			inode->i_blocks = (pos + copied + 511) >> 9;
		}
		sfs_count_dirty_folio(mapping, folio, &counted);
		sfs_log_note(inode, pos, pos + copied);
	}
	folio_unlock(folio);
	folio_put(folio);
	if (copied && pos > old)
		pagecache_isize_extended(inode, old, pos);
	return copied;
}

/* What the commit will write for this folio, unless another dirty one of the same
 * fragment has been counted. */
static u64 dirty_cost(struct sfs_inode_info *si, struct folio *folio)
{
	unsigned int shift = READ_ONCE(si->frag_exp);
	unsigned long at, last;

	if (shift < PAGE_SHIFT || folio_size(folio) >= 1ull << shift)
		return folio_size(folio);
	shift -= PAGE_SHIFT;
	at = (folio->index >> shift) << shift;
	last = at + (1ul << shift) - 1;
	if (xa_find(&folio->mapping->i_pages, &at, last, PAGECACHE_TAG_DIRTY))
		return 0;
	return PAGE_SIZE << shift;
}

bool sfs_count_dirty_folio(struct address_space *mapping, struct folio *folio,
			   u64 *counted)
{
	struct inode *inode = mapping->host;
	u64 cost = dirty_cost(SFS_I(inode), folio);

	if (!filemap_dirty_folio(mapping, folio))
		return false;
	*counted += cost;
	atomic64_add(cost, &SFS_SB(inode->i_sb)->w_dirty_bytes);
	/* After the tag: a commit that takes the inode off the list looks for
	 * it. */
	sfs_mark_dirty(inode, 0);
	return true;
}

/* Somebody who does not say what he has written: a device that read into a page
 * of a mapping. */
bool sfs_dirty_folio(struct address_space *mapping, struct folio *folio)
{
	u64 counted = 0;
	bool dirtied = sfs_count_dirty_folio(mapping, folio, &counted);

	sfs_log_note(mapping->host, folio_pos(folio),
		     folio_pos(folio) + folio_size(folio));
	return dirtied;
}

int sfs_writepages(struct address_space *mapping, struct writeback_control *wbc)
{
	struct super_block *sb = mapping->host->i_sb;

	/* Without this, the flusher could wait for a commit that waits for an
	 * inode to go, which waits for the flusher. A dirty inode does not
	 * go. */
	if (!mapping_tagged(mapping, PAGECACHE_TAG_DIRTY))
		return 0;
	/* A commit needs memory. */
	if (current->flags & PF_MEMALLOC)
		return 0;
	if (wbc->sync_mode == WB_SYNC_NONE && !wbc->for_kupdate &&
	    atomic64_read(&SFS_SB(sb)->w_dirty_bytes) < SFS_FLUSH_MIN)
		return 0;
	return sfs_commit(sb);
}

/* ── mmap ───────────────────────────────────────────────────────────────── */

/* Like filemap_page_mkwrite(), but of a large folio only this page is noted. */
static vm_fault_t page_mkwrite(struct vm_fault *vmf, struct inode *inode)
{
	struct folio *folio = page_folio(vmf->page);
	u64 pos = (u64)vmf->pgoff << PAGE_SHIFT, counted = 0;

	file_update_time(vmf->vma->vm_file);
	folio_lock(folio);
	if (folio->mapping != inode->i_mapping) {
		folio_unlock(folio);
		return VM_FAULT_NOPAGE;
	}
	/* Dirty before the wait: a commit that begins now makes the page
	 * read-only again. */
	sfs_count_dirty_folio(inode->i_mapping, folio, &counted);
	sfs_log_note(inode, pos, pos + PAGE_SIZE);
	folio_wait_stable(folio);
	return VM_FAULT_LOCKED;
}

static vm_fault_t sfs_page_mkwrite(struct vm_fault *vmf)
{
	struct inode *inode = file_inode(vmf->vma->vm_file);
	vm_fault_t ret;
	int err;

	sb_start_pagefault(inode->i_sb);
	err = may_write(inode);
	if (!err)
		err = make_room(inode->i_sb, inode, i_size_read(inode),
				PAGE_SIZE);
	ret = err ? vmf_fs_error(err) : page_mkwrite(vmf, inode);
	sb_end_pagefault(inode->i_sb);
	return ret;
}

static const struct vm_operations_struct sfs_file_vm_ops = {
	.fault		= filemap_fault,
	.map_pages	= filemap_map_pages,
	.page_mkwrite	= sfs_page_mkwrite,
};

static int sfs_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	file_accessed(file);
	vma->vm_ops = &sfs_file_vm_ops;
	return 0;
}

/* ── Attributes and size ────────────────────────────────────────────────── */

/* The content ends at `size` now: what is committed behind it reads as zeros. */
static void cut_at(struct sfs_inode_info *si, u64 size)
{
	spin_lock(&si->lock);
	si->min_size = min(si->min_size, size);
	spin_unlock(&si->lock);
}

static int change_size(struct inode *inode, u64 size)
{
	struct sfs_inode_info *si = SFS_I(inode);
	struct address_space *mapping = inode->i_mapping;
	u64 old = i_size_read(inode);
	int err;

	if (size == old)
		return 0;
	if (size > SFS_MAX_UNIT_SIZE)
		return -EFBIG;
	err = may_write(inode);
	if (err == -EFBIG)
		err = 0;	/* it gets shorter */
	if (err)
		return err;
	filemap_invalidate_lock(mapping);
	if (size > old) {
		zero_behind(inode, old);
		truncate_setsize(inode, size);
	} else {
		/* A commit takes the cut first and the size then. With the cut
		 * set on both sides of the change it cannot take the old size
		 * and leave no cut for the next one. */
		cut_at(si, size);
		truncate_setsize(inode, size);
		cut_at(si, size);
	}
	inode->i_blocks = (size + 511) >> 9;
	filemap_invalidate_unlock(mapping);
	return 0;
}

int sfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		struct iattr *attr)
{
	struct inode *inode = d_inode(dentry);
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);
	int err;

	if (!READ_ONCE(sbi->w_enabled))
		return READ_ONCE(sbi->w_dead) ? -EIO : -EROFS;
	err = setattr_prepare(idmap, dentry, attr);
	if (!err && S_ISDIR(inode->i_mode))
		err = sfs_make_explicit(dentry);
	if (!err && (attr->ia_valid & ATTR_SIZE))
		err = change_size(inode, attr->ia_size);
	if (err)
		return err;
	setattr_copy(idmap, inode, attr);
	sfs_mark_dirty(inode, SFS_W_ATTR);
	if (attr->ia_valid & ATTR_MODE)
		err = posix_acl_chmod(idmap, dentry, inode->i_mode);
	return err;
}

int sfs_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
	int err, err2;

	/* What went wrong with this file before is reported in either case. */
	if (sfs_log_fsync(file_inode(file), datasync))
		return file_check_and_advance_wb_err(file);
	err = file_write_and_wait_range(file, start, end);
	err2 = sfs_commit(file_inode(file)->i_sb);
	return err ? err : err2;
}

const struct inode_operations sfs_file_inode_ops = {
	.setattr	= sfs_setattr,
	.listxattr	= sfs_listxattr,
#ifdef CONFIG_FS_POSIX_ACL
	.get_inode_acl	= sfs_get_acl,
	.set_acl	= sfs_set_acl,
#endif
};

const struct inode_operations sfs_file_ro_inode_ops = {
	.listxattr	= sfs_listxattr,
#ifdef CONFIG_FS_POSIX_ACL
	.get_inode_acl	= sfs_get_acl,
#endif
};

const struct file_operations sfs_file_ops = {
	.llseek		= generic_file_llseek,
	.read_iter	= generic_file_read_iter,
	.write_iter	= generic_file_write_iter,
	.splice_read	= filemap_splice_read,
	.splice_write	= iter_file_splice_write,
	.mmap		= sfs_file_mmap,
	.fsync		= sfs_fsync,
	.unlocked_ioctl	= sfs_fs_ioctl,
	.compat_ioctl	= sfs_fs_ioctl,
};
