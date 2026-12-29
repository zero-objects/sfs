// SPDX-License-Identifier: GPL-2.0
/*
 * The commit: everything that waits (names, new units, content, attributes) goes
 * to the device and becomes the state of the container with one header.
 *
 *   sfs_txn_begin     from here on blocks are allocated and written;
 *   sfs_nscommit_*    names (sfs_nscommit.h);
 *   write_item        one record for every inode on the dirty list. Its dirty
 *                     folios are under writeback until the end;
 *   sfs_txn_publish   barrier, header, barrier; then the roots change in memory.
 *
 * When any of it fails, nothing of it counts: slots that were overwritten in
 * place are put back at once (sfs_space_open), the folios are dirty again and the
 * inodes stay on the list. The next commit tries it again.
 *
 * An inode whose own content is the reason (an old fragment that cannot be read)
 * would stop every later commit as well. What was written to that fragment is given
 * up, the next fsync of the file reports it, and the commit goes on without. A file
 * with such a fragment is not cut into larger ones. If its last one is broken and the
 * file has a new size, all of its content is given up, and it is marked with
 * SFS_W_BAD.
 */
#include "sfs_fs.h"

#include <linux/blkdev.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/writeback.h>

#include "sfs_encode.h"
#include "sfs_evict.h"
#include "sfs_meta.h"
#include "sfs_nscommit.h"

/* The replica a mount writes for (Engine::local_alias). */
#define SFS_ALIAS 0
/* Names and attributes go to the device after this time. Content is for the
 * flusher (dirty_expire_centisecs). */
#define SFS_COMMIT_DELAY (5 * HZ)

/* ── State on the device ────────────────────────────────────────────────── */

/* What is on the device is not known any more: no write from here on. */
static void go_dead(struct super_block *sb, const char *why, int err)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);

	if (sbi->w_dead)
		return;
	pr_err("sfs: %s: %s (%d); no more writes, unmount and check it\n",
	       sb->s_id, why, err);
	WRITE_ONCE(sbi->w_dead, true);
	WRITE_ONCE(sbi->w_enabled, false);
	sb->s_flags |= SB_RDONLY;
}

/* The tail can have gigabytes, and all of it is looked at. Without memory for the
 * reader it goes block by block. */
static int tail_read(void *dev, u64 addr, u8 *buf)
{
	struct sfs_scan_reader *r = dev;

	return r->buf ? sfs_scan_read(r, addr, buf) :
			sfs_read_direct(r->sb, addr, buf, SFS_BASE_BLOCK);
}

static int tail_write(void *dev, u64 addr, const u8 *data, u64 len)
{
	struct sfs_scan_reader *r = dev;

	if (addr < r->from + r->len &&
	    r->from < addr + round_up(len, SFS_BASE_BLOCK))
		r->len = 0;
	return sfs_write_direct(r->sb, addr, data, len);
}

static int meta_write(void *dev, u64 addr, const u8 *data, u64 len)
{
	return sfs_write_blocks(dev, addr, data, len);
}

static int meta_flush(void *dev)
{
	return sfs_barrier(dev);
}

static int tail_flush(void *dev)
{
	struct sfs_scan_reader *r = dev;

	return sfs_barrier(r->sb);
}

static struct sfs_space space_of(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);

	return (struct sfs_space){
		.dev = sb,
		.read = sfs_sb_block_read,
		.crypto = &sbi->crypto,
		.hdr = &sbi->hdr,
		.key_root = sbi->hdr.key_root,
		.id_root = sbi->hdr.id_root,
	};
}

u64 sfs_tail_end(struct super_block *sb)
{
	u64 wal = SFS_SB(sb)->hdr.wal_region_offset;

	return wal ? wal : bdev_nr_bytes(sb->s_bdev);
}

void sfs_count_free(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	const struct sfs_falloc *fa = &sbi->w_falloc;
	u64 gap = fa->cap > fa->frontier ? fa->cap - fa->frontier : 0;
	u64 rooms[ARRAY_SIZE(sbi->w_room)], room, tail;
	int r, e;
	u32 i;

	for (e = 0; e < ARRAY_SIZE(rooms); e++)
		rooms[e] = round_down(gap, SFS_BASE_BLOCK << e);
	for (r = SFS_FREG_HEAD; r <= SFS_FREG_LIVE; r++)
		for (i = 0; i < fa->free_r[r].n; i++) {
			u64 len = fa->free_r[r].v[i].len;

			for (e = 0; e < ARRAY_SIZE(rooms) &&
				    len >= SFS_BASE_BLOCK << e; e++)
				rooms[e] += round_down(len,
						       SFS_BASE_BLOCK << e);
			gap = max(gap, len);
		}
	room = rooms[0];
	for (e = 0; e < ARRAY_SIZE(rooms); e++)
		WRITE_ONCE(sbi->w_room[e], rooms[e]);
	WRITE_ONCE(sbi->w_gap, gap);
	WRITE_ONCE(sbi->w_exp, sfs_falloc_fragsize_exp(fa,
				room - min_t(u64, room, SFS_ROOM_RESERVE)));
	tail = sfs_falloc_free_bytes(fa, SFS_FREG_TAIL);
	atomic64_set(&sbi->w_free_bytes, room + tail);
	atomic64_set(&sbi->w_old_bytes, sfs_tail_end(sb) - fa->cap - tail);
}

u64 sfs_free_bytes(struct super_block *sb)
{
	return atomic64_read(&SFS_SB(sb)->w_free_bytes);
}

u64 sfs_old_bytes(struct super_block *sb)
{
	return atomic64_read(&SFS_SB(sb)->w_old_bytes);
}

int sfs_open_space(struct super_block *sb, bool may_write)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_space space = space_of(sb);
	struct sfs_scan_reader r;
	struct sfs_tail_io io = {
		.dev = &r,
		.read = tail_read,
		.write = may_write ? tail_write : NULL,
		.flush = tail_flush,
	};
	u32 undone = 0;
	int err, listed = SFS_LIST_NONE;

	/* What the commit left in the buffer cache; the tail is read around
	 * it. */
	err = sync_blockdev(sb->s_bdev);
	if (err)
		return err;
	sfs_scan_reader_init(&r, sb);
	err = sfs_space_open(&space, &io, sbi->hdr_body,
			     bdev_nr_bytes(sb->s_bdev), &sbi->w_falloc,
			     &undone, &listed);
	sfs_scan_reader_free(&r);
	if (err)
		return err;
	sbi->w_listed = listed == SFS_LIST_ALL;
	sbi->w_list_there = listed != SFS_LIST_NONE;
	if (undone)
		pr_info("sfs: %s: put back %u blocks of a commit that did not finish\n",
			sb->s_id, undone);
	sfs_count_free(sb);
	return 0;
}

int sfs_find_free_locked(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_space space = space_of(sb);
	int err;

	if (sbi->w_listed)
		return 0;
	err = sfs_space_rebuild(&space, &sbi->w_falloc);
	if (err)
		return err;
	sbi->w_listed = true;
	sfs_count_free(sb);
	return 0;
}

int sfs_find_free(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	unsigned int nofs;
	int err = 0;

	if (READ_ONCE(sbi->w_listed))
		return 0;
	nofs = memalloc_nofs_save();
	mutex_lock(&sbi->w_commit_lock);
	if (sbi->w_enabled)
		err = sfs_find_free_locked(sb);
	mutex_unlock(&sbi->w_commit_lock);
	memalloc_nofs_restore(nofs);
	return err;
}

static int count_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	(void)key;
	(void)klen;
	(void)val;
	(void)vlen;
	++*(s64 *)ud;
	sfs_cond_resched();
	return 0;
}

int sfs_count_units(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	s64 all = 0, removed = 0;
	unsigned int nofs;
	int err = 0;

	if (READ_ONCE(sbi->w_counted))
		return 0;
	nofs = memalloc_nofs_save();
	mutex_lock(&sbi->w_commit_lock);
	if (!sbi->w_counted) {
		err = sfs_trie_scan(sb, sfs_sb_block_read, &sbi->crypto,
				    sbi->hdr.id_root, (const u8 *)"", 0,
				    count_cb, &all);
		if (!err)
			err = sfs_trie_scan(sb, sfs_sb_block_read, &sbi->crypto,
					    sbi->hdr.key_root,
					    (const u8 *)SFS_REMOVED_PREFIX,
					    SFS_REMOVED_PREFIX_LEN, count_cb,
					    &removed);
		if (!err) {
			atomic64_set(&sbi->w_units, all - removed);
			WRITE_ONCE(sbi->w_counted, true);
		}
	}
	mutex_unlock(&sbi->w_commit_lock);
	memalloc_nofs_restore(nofs);
	return err;
}

void sfs_save_space(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_space space = space_of(sb);
	int n;

	if (sbi->w_dead)
		return;
	n = sfs_space_save(&space, sbi->hdr_body, bdev_nr_bytes(sb->s_bdev),
			   &sbi->w_falloc, sbi->w_listed, meta_write);
	if (n > 0)
		n = sfs_barrier(sb);
	if (n < 0)
		pr_warn("sfs: %s: no list of free blocks saved (%d)\n",
			sb->s_id, n);
}

/* ── Transactions ───────────────────────────────────────────────────────── */

static int t_read(void *dev, u64 addr, u8 *buf)
{
	struct sfs_txn *t = dev;

	return sfs_sb_block_read(t->sb, addr, buf);
}

static int t_read_bulk(void *dev, u64 addr, u8 *buf, u64 len)
{
	struct sfs_txn *t = dev;
	int err = sfs_pipe_drain_range(t->pipe, addr, len);

	return err ? err : sfs_read_direct(t->sb, addr, buf, len);
}

static int t_write(void *dev, u64 addr, const u8 *data, u64 len)
{
	struct sfs_txn *t = dev;

	return sfs_write_blocks(t->sb, addr, data, len);
}

static int t_write_content(void *dev, u64 addr, const u8 *data, u64 len)
{
	struct sfs_txn *t = dev;

	return sfs_pipe_write(t->pipe, addr, data, len);
}

static int t_write_packed(void *dev, u64 addr, const u8 *data, u64 len)
{
	struct sfs_txn *t = dev;

	return sfs_write_part(t->sb, addr, data, len);
}

static u64 t_alloc(void *dev, u64 len)
{
	struct sfs_txn *t = dev;

	t->used = true;
	return sfs_falloc_alloc(&SFS_SB(t->sb)->w_falloc, len, SFS_FREG_LIVE);
}

static u64 t_alloc_tail(void *dev, u64 len)
{
	struct sfs_txn *t = dev;

	t->used = true;
	return sfs_falloc_alloc_tail(&SFS_SB(t->sb)->w_falloc, len);
}

static u64 t_alloc_packed(void *dev, u64 len, int what)
{
	struct sfs_txn *t = dev;

	t->used = true;
	return sfs_falloc_alloc_packed(&SFS_SB(t->sb)->w_falloc, len, what);
}

static void t_give_back(void *dev, u64 addr, u64 len)
{
	struct sfs_txn *t = dev;

	sfs_falloc_free(&SFS_SB(t->sb)->w_falloc, addr, len, SFS_FREG_LIVE);
}

static u64 t_alloc_node(void *dev, u64 len)
{
	struct sfs_txn *t = dev;

	t->used = true;
	return sfs_falloc_alloc(&SFS_SB(t->sb)->w_falloc, len, SFS_FREG_HEAD);
}

static int t_emit_node(void *dev, u64 addr, const u8 *blk)
{
	return t_write(dev, addr, blk, SFS_BASE_BLOCK);
}

static void t_retire_node(void *dev, u64 addr)
{
	struct sfs_txn *t = dev;

	sfs_falloc_retire_node(&SFS_SB(t->sb)->w_falloc, addr);
}

static void t_retire_block(void *dev, u64 addr, u64 len)
{
	struct sfs_txn *t = dev;

	sfs_falloc_retire_block(&SFS_SB(t->sb)->w_falloc, addr, len);
}

static s64 t_now(void *dev)
{
	return ktime_get_real_seconds();
}

static int t_flush(void *dev)
{
	struct sfs_txn *t = dev;
	int err = sfs_pipe_drain(t->pipe);

	return err ? err : sfs_barrier(t->sb);
}

static int t_seal_many(void *dev, const u8 uuid[16], u64 version,
		       struct sfs_cow_seal *v, u32 n)
{
	struct sfs_txn *t = dev;

	return sfs_seal_parallel(&SFS_SB(t->sb)->crypto, uuid, version, v, n);
}

/*
 * The header on the device is still the one this mount goes by. The kernel does
 * not let another program write to a mounted device by accident, but it lets one
 * that insists; and a writer that was removed from the Writer-Set meanwhile must
 * not sign any more.
 */
int sfs_check_header(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_header other;
	u8 *slots = kvmalloc(2 * SFS_BASE_BLOCK, GFP_NOFS);
	int err;

	if (!slots)
		return -ENOMEM;
	err = sfs_read_direct(sb, 0, slots, 2 * SFS_BASE_BLOCK);
	if (!err &&
	    (memcmp(slots + sbi->hdr_slot * SFS_BASE_BLOCK, sbi->hdr_body,
		    SFS_HEADER_BODY_LEN) != 0 ||
	     (sfs_header_check_slot(slots + (sbi->hdr_slot ^ 1) *
				    SFS_BASE_BLOCK, &other) == 0 &&
	      other.commit_seq > sbi->hdr.commit_seq))) {
		err = -EIO;
		go_dead(sb, "another program has written to the container",
			err);
	}
	kvfree(slots);
	return err;
}

int sfs_txn_begin(struct sfs_txn *t, struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	int err;

	memset(t, 0, sizeof(*t));
	err = sfs_check_header(sb);
	if (err)
		return err;
	if (sbi->w_list_there) {
		struct sfs_space space = space_of(sb);

		err = sfs_space_void(&space, meta_write, meta_flush);
		if (err)
			return err;
		sbi->w_list_there = false;
	}
	t->pipe = sfs_pipe_new(sb);
	if (!t->pipe)
		return -ENOMEM;
	t->sb = sb;
	t->key_root = sbi->hdr.key_root;
	t->id_root = sbi->hdr.id_root;
	t->wal_applied_seq = sbi->hdr.wal_applied_seq;
	t->wal_region = sbi->hdr.wal_region_offset;
	t->cow = (struct sfs_cow_io){
		.dev = t,
		.read = t_read,
		.write = t_write,
		.alloc = t_alloc,
		.alloc_tail = t_alloc_tail,
		.alloc_packed = t_alloc_packed,
		.give_back = t_give_back,
		.write_packed = t_write_packed,
		.write_content = t_write_content,
		.read_bulk = t_read_bulk,
		.now = t_now,
		.flush = t_flush,
		.seal_many = t_seal_many,
		.retire_block = t_retire_block,
		.crypto = &sbi->crypto,
		.written = &sbi->w_written,
		.commit_seq = sbi->hdr.commit_seq,
		.pad_blocks = sbi->hdr.pad_blocks,
		.has_commits = sfs_has_commits(sbi),
	};
	t->cat = (struct sfs_catcow_io){
		.dev = t,
		.read = t_read,
		.crypto = &sbi->crypto,
		.alloc = t_alloc_node,
		.emit = t_emit_node,
		.retire = t_retire_node,
	};
	sfs_falloc_begin(&sbi->w_falloc);
	return 0;
}

void sfs_txn_abort(struct sfs_txn *t)
{
	struct super_block *sb = t->sb;
	struct sfs_sb_info *sbi = SFS_SB(sb);
	int err;

	sfs_pipe_drain(t->pipe);	/* its error is the reason, or no matter */
	sfs_pipe_free(t->pipe);
	t->pipe = NULL;
	sfs_falloc_abort(&sbi->w_falloc);
	if (!t->used || sbi->w_dead)
		return;
	/*
	 * Slots of the committed state may hold new bytes now. The next header
	 * would make their undo images history, so they go back before anything
	 * else. The same call makes free again what this one had taken.
	 */
	err = sfs_open_space(sb, true);
	if (!err)
		err = sfs_find_free_locked(sb);
	if (err)
		go_dead(sb, "the state before a failed commit cannot be restored",
			err);
}

/* The next header into the slot that is not active. */
static int write_header(struct sfs_txn *t, u8 *slot)
{
	struct super_block *sb = t->sb;
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_commit_head head = {
		.key_root = t->key_root,
		.id_root = t->id_root,
		.commit_seq = sbi->hdr.commit_seq + 1,
		.tail_low = sbi->w_falloc.cap,
		.frontier = sbi->w_falloc.frontier,
	};
	u64 at = (u64)(sbi->hdr_slot ^ 1) * SFS_BASE_BLOCK;
	u8 body[SFS_HEADER_BODY_LEN];
	u8 *old;
	int err;

	memcpy(body, sbi->hdr_body, sizeof(body));
	sfs_put64(body + SFS_H_WAL_APPLIED_SEQ_OFF, t->wal_applied_seq);
	sfs_put64(body + SFS_H_WAL_REGION_OFF, t->wal_region);
	old = kmalloc(SFS_BASE_BLOCK, GFP_NOFS);
	if (!old)
		return -ENOMEM;
	err = sfs_sb_block_read(sb, at, old);
	if (!err)
		err = sfs_enc_header_commit(&sbi->crypto, slot, body, &head);
	if (!err)
		err = t_flush(t);
	if (!err) {
		/* mkfs.sfs keeps what blkid shows behind the header. */
		memcpy(slot + SFS_HEADER_WIRE_LEN, old + SFS_HEADER_WIRE_LEN,
		       SFS_BASE_BLOCK - SFS_HEADER_WIRE_LEN);
		err = sfs_write_blocks(sb, at, slot, SFS_BASE_BLOCK);
		if (!err)
			err = sfs_barrier(sb);
		if (err)
			go_dead(sb, "a header could not be written", err);
	}
	kfree(old);
	return err;
}

int sfs_txn_publish(struct sfs_txn *t)
{
	struct sfs_sb_info *sbi = SFS_SB(t->sb);
	u8 *slot = kmalloc(SFS_BASE_BLOCK, GFP_NOFS);
	int err = slot ? write_header(t, slot) : -ENOMEM;

	if (err) {
		kfree(slot);
		sfs_txn_abort(t);
		return err;
	}
	sfs_pipe_free(t->pipe);
	t->pipe = NULL;
	/* Who reads records holds ns_sem, so nobody has the old roots when the
	 * next transaction takes their blocks. */
	down_write(&sbi->ns_sem);
	memcpy(sbi->hdr_body, slot, SFS_HEADER_BODY_LEN);
	sbi->hdr_slot ^= 1;
	sbi->hdr.key_root = t->key_root;
	sbi->hdr.id_root = t->id_root;
	sbi->hdr.commit_seq++;
	sbi->hdr.wal_applied_seq = t->wal_applied_seq;
	sbi->hdr.wal_region_offset = t->wal_region;
	sbi->hdr.tail_low = sbi->w_falloc.cap;
	sbi->hdr.frontier = sbi->w_falloc.frontier;
	sbi->hdr.changes_root = SFS_CHANGES_UNKNOWN;
	if (t->ns)
		sfs_ns_consume(&sbi->ns, t->ns);
	up_write(&sbi->ns_sem);
	sfs_falloc_publish(&sbi->w_falloc);
	sfs_count_free(t->sb);
	kfree(slot);
	return 0;
}

int sfs_txn_put_head(struct sfs_txn *t, const u8 uuid[SFS_UUID_LEN], u64 head)
{
	u8 val[8];

	sfs_put64(val, head);
	return sfs_catcow_put(&t->cat, t->id_root, uuid, SFS_UUID_LEN, val,
			      sizeof(val), &t->id_root);
}

/* ── One commit ─────────────────────────────────────────────────────────── */

/* An inode in a commit. */
struct citem {
	struct inode *inode;
	unsigned int bits;		/* of w_state, taken over */
	bool content;			/* a record with content is written */
	u64 size;			/* the size it gets */
	u8 exp;				/* the fragments of `frags` */
	struct sfs_cow_frag *frags;
	u32 nfrags;
	struct sfs_geom *old, *geom;	/* before and after */
	u64 cut;			/* zeros from here on in the old one */
	u64 head;			/* its new record, 0: none written */
	u32 *lost;			/* of `frags`: what they need of the */
	u32 nlost;			/* ... old content cannot be read */
};

struct commit {
	struct super_block *sb;
	struct sfs_txn t;
	struct sfs_ns ns;		/* the names it takes over */
	struct sfs_nscommit nc;
	struct list_head list;		/* its inodes, in the order of v */
	struct citem *v;
	u32 n;
	struct citem *bad;		/* its content is the reason, */
	bool all_bad;			/* ... and none of it can be written, */
	bool keep_exp;			/* ... or it keeps its fragments */
	u64 room;		/* what the content needs, and some more */
	u8 max_exp;		/* the largest fragments there is room for */
};

static void put_inodes(struct work_struct *work)
{
	struct sfs_puts *p = container_of(work, struct sfs_puts, work);
	u32 i;

	for (i = 0; i < p->n; i++)
		iput(p->v[i]);
	kvfree(p);
}

struct sfs_puts *sfs_put_later(u32 n)
{
	struct sfs_puts *p = kvmalloc(struct_size(p, v, n), GFP_NOFS);

	if (p) {
		INIT_WORK(&p->work, put_inodes);
		p->n = 0;
	}
	return p;
}

void sfs_put_add(struct sfs_puts *p, struct inode *inode)
{
	p->v[p->n++] = inode;
}

void sfs_put_run(struct sfs_puts *p)
{
	if (p && p->n)
		queue_work(sfs_commit_wq, &p->work);
	else
		kvfree(p);
}

static bool dirty_pages(struct inode *inode)
{
	return mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY);
}

/* Does the inode need another commit? w_lock held. */
static bool still_dirty(struct inode *inode)
{
	struct sfs_inode_info *si = SFS_I(inode);

	if (dirty_pages(inode))
		return true;
	/* Nobody will see it again. If something is written to it, it comes
	 * back, and SFS_W_NEW still says that it has no record. */
	if (!inode->i_nlink)
		return false;
	if (si->w_state & (SFS_W_NEW | SFS_W_ATTR))
		return true;
	return S_ISREG(inode->i_mode) && !(si->w_state & SFS_W_BAD) &&
	       (READ_ONCE(si->min_size) != U64_MAX ||
		i_size_read(inode) != si->disk_size);
}

static int take_items(struct commit *c)
{
	struct sfs_sb_info *sbi = SFS_SB(c->sb);
	struct sfs_inode_info *si, *tmp;
	u32 n;

	spin_lock(&sbi->w_lock);
	n = list_count_nodes(&sbi->w_dirty);
	spin_unlock(&sbi->w_lock);
	if (!n)
		return 0;
	c->v = kvcalloc(n, sizeof(*c->v), GFP_NOFS);
	if (!c->v)
		return -ENOMEM;
	spin_lock(&sbi->w_lock);
	list_for_each_entry_safe(si, tmp, &sbi->w_dirty, w_list) {
		struct citem *it = &c->v[c->n];
		struct inode *inode = &si->vfs_inode;

		if (c->n == n)
			break;
		c->n++;
		list_move_tail(&si->w_list, &c->list);
		it->inode = inode;
		it->bits = si->w_state & (SFS_W_NEW | SFS_W_ATTR);
		si->w_state &= ~it->bits;
		it->content = S_ISREG(inode->i_mode) &&
			      !(si->w_state & SFS_W_BAD) &&
			      (dirty_pages(inode) ||
			       (inode->i_nlink &&
				((it->bits & SFS_W_NEW) ||
				 READ_ONCE(si->min_size) != U64_MAX ||
				 i_size_read(inode) != si->disk_size)));
		it->cut = U64_MAX;
	}
	spin_unlock(&sbi->w_lock);
	return 0;
}

static bool nothing_to_do(const struct commit *c)
{
	u32 i;

	if (!sfs_ns_empty(&c->ns) || c->ns.times_n)
		return false;
	for (i = 0; i < c->n; i++)
		if (c->v[i].content ||
		    (c->v[i].bits && c->v[i].inode->i_nlink))
			return false;
	return true;
}

/* ── Its content ────────────────────────────────────────────────────────── */

/* Dirty folios to writeback, up to the end of the file: *size, which may grow
 * inside the last one, and the ranges they cover. What is behind stays dirty. */
static int start_writeback(struct inode *inode, u64 *size,
			   struct sfs_extents *dirty)
{
	struct address_space *mapping = inode->i_mapping;
	struct folio_batch batch;
	pgoff_t index = 0;
	unsigned int i;
	int err = 0;

	folio_batch_init(&batch);
	while (!err && filemap_get_folios_tag(mapping, &index, (pgoff_t)-1,
					      PAGECACHE_TAG_DIRTY, &batch)) {
		for (i = 0; i < folio_batch_count(&batch) && !err; i++) {
			struct folio *folio = batch.folios[i];
			u64 pos, end;

			folio_lock(folio);
			pos = folio_pos(folio);
			end = pos + folio_size(folio);
			if (folio->mapping != mapping || pos >= *size ||
			    !folio_clear_dirty_for_io(folio)) {
				folio_unlock(folio);
				continue;
			}
			if (*size < end) {
				/* write_end sets the size with the folio
				 * locked, so size and bytes agree. */
				*size = clamp_t(u64, i_size_read(inode), *size,
						end);
				folio_zero_segment(folio, *size - pos,
						   folio_size(folio));
			}
			folio_start_writeback(folio);
			folio_unlock(folio);
			err = sfs_extents_add(dirty, pos, min(end, *size));
		}
		folio_batch_release(&batch);
		cond_resched();
	}
	return err;
}

/* All folios of the inode out of writeback, and dirty again if `again`. */
/* A folio lies in one fragment, or has all of several: those need nothing old. */
static bool is_lost(const struct citem *it, struct folio *folio)
{
	u32 i;

	for (i = 0; i < it->nlost; i++)
		if (folio_pos(folio) >> it->exp == it->lost[i])
			return true;
	return false;
}

/* again: the folios are dirty as before, but for the lost ones. Returns what they
 * count in w_dirty_bytes. */
static u64 end_writeback(const struct citem *it, bool again)
{
	struct inode *inode = it->inode;
	u64 counted = 0;
	struct address_space *mapping = inode->i_mapping;
	struct folio_batch batch;
	pgoff_t index = 0;
	unsigned int i;

	folio_batch_init(&batch);
	while (filemap_get_folios_tag(mapping, &index, (pgoff_t)-1,
				      PAGECACHE_TAG_WRITEBACK, &batch)) {
		for (i = 0; i < folio_batch_count(&batch); i++) {
			if (again && !is_lost(it, batch.folios[i]))
				sfs_count_dirty_folio(mapping, batch.folios[i],
						      &counted);
			folio_end_writeback(batch.folios[i]);
		}
		folio_batch_release(&batch);
		cond_resched();
	}
	return counted;
}

/* The fragments that `dirty` touches. */
static int list_frags(struct citem *it, const struct sfs_extents *dirty)
{
	struct sfs_inode_info *si = SFS_I(it->inode);
	u64 n = 0, f, last;
	u32 i;

	for (i = 0; i < dirty->n; i++)
		n += ((dirty->v[i].end - 1) >> it->exp) -
		     (dirty->v[i].start >> it->exp) + 1;
	if (!n)
		return 0;
	it->frags = kvmalloc_array(n, sizeof(*it->frags), GFP_NOFS);
	if (!it->frags)
		return -ENOMEM;
	for (i = 0; i < dirty->n; i++) {
		f = dirty->v[i].start >> it->exp;
		last = (dirty->v[i].end - 1) >> it->exp;
		if (it->nfrags && it->frags[it->nfrags - 1].frag == f)
			f++;
		for (; f <= last; f++) {
			void *ts = xa_load(&si->w_frag_ts, f);

			it->frags[it->nfrags++] = (struct sfs_cow_frag){
				.frag = f,
				.ts = ts ? xa_to_value(ts) : si->w_date,
			};
		}
	}
	return 0;
}

/* What this commit writes of the file, and from now on readers know what of the
 * old content goes. */
static int plan_content(const struct sfs_cow_io *io, struct citem *it)
{
	struct sfs_inode_info *si = SFS_I(it->inode);
	struct sfs_extents dirty = { 0 };
	u64 keep;
	u32 from = U32_MAX;
	int err;

	sfs_log_forget(si, false);
	spin_lock(&si->lock);
	si->c_min = min(si->c_min, si->min_size);
	si->min_size = U64_MAX;
	it->old = si->geom;
	if (it->old)
		refcount_inc(&it->old->ref);
	spin_unlock(&si->lock);

	it->size = i_size_read(it->inode);
	err = start_writeback(it->inode, &it->size, &dirty);
	it->exp = it->old && it->old->nfrags ? it->old->fragsize_exp :
					       sfs_cow_fragsize_exp(io, it->size);
	if (!err)
		err = list_frags(it, &dirty);
	sfs_extents_free(&dirty);
	if (err)
		return err;

	spin_lock(&si->lock);
	/* The file may have been cut in the meantime; the next commit does that
	 * again with the size that goes with it. */
	it->cut = min(si->c_min, si->min_size);
	keep = min3(it->cut, it->size, si->disk_size);
	/* With another size the last fragment is written again, and with
	 * another fragment size all of them. */
	if (sfs_cow_fragsize_exp(io, it->size) > it->exp)
		from = 0;
	else if (keep != max(it->size, si->disk_size))
		from = keep ? (keep - 1) >> it->exp : 0;
	si->replaced = it->frags;
	si->nreplaced = it->nfrags;
	si->replaced_from = from;
	spin_unlock(&si->lock);
	return 0;
}

/* Copy what the page cache has of [pos, pos + len). Returns whether that is all
 * of it. */
static bool copy_cached(struct address_space *mapping, u64 pos, u8 *out, u32 len)
{
	bool all = true;
	u32 at = 0;

	while (at < len) {
		struct folio *folio = filemap_get_folio(mapping,
							(pos + at) >> PAGE_SHIFT);
		size_t off, n = PAGE_SIZE;

		if (IS_ERR(folio)) {
			all = false;
		} else {
			off = offset_in_folio(folio, pos + at);
			n = folio_size(folio) - off;
			if (folio_test_uptodate(folio))
				memcpy_from_folio(out + at, folio, off,
						  min_t(size_t, n, len - at));
			else
				all = false;
			folio_put(folio);
		}
		at += min_t(size_t, n, len - at);
	}
	return all;
}

/* The bytes of a fragment that was written: from the page cache, and from the old
 * content where it has none. A folio that is not dirty holds the same bytes as
 * the old content; if it is written to right now, that is in the next commit. */
static int plain_of(void *ud, u32 frag, u8 *out, u32 len)
{
	struct citem *it = ud;
	struct address_space *mapping = it->inode->i_mapping;
	u64 pos = (u64)frag << it->exp;
	int err;

	if (copy_cached(mapping, pos, out, len))
		return 0;
	if (it->old) {
		err = sfs_read_old_frag(it->inode->i_sb, it->old, frag, it->cut,
					out, len);
		if (err)
			return err;
	} else {
		memset(out, 0, len);
	}
	copy_cached(mapping, pos, out, len);
	return 0;
}

/* ── Its record ─────────────────────────────────────────────────────────── */

static int encode_attr(struct inode *inode, u8 **blob, u32 *len)
{
	struct sfs_inode_info *si = SFS_I(inode);
	struct timespec64 at = inode_get_atime(inode);
	struct timespec64 mt = inode_get_mtime(inode);
	struct timespec64 ct = inode_get_ctime(inode);
	struct sfs_attr a = {
		.mode = inode->i_mode,
		.uid = i_uid_read(inode),
		.gid = i_gid_read(inode),
		.nlink = inode->i_nlink,
		.atime = at.tv_sec, .atime_nsec = at.tv_nsec,
		.mtime = mt.tv_sec, .mtime_nsec = mt.tv_nsec,
		.ctime = ct.tv_sec, .ctime_nsec = ct.tv_nsec,
	};
	u32 kind = S_ISDIR(inode->i_mode) ? SFS_ATTR_KIND_DIR :
		   S_ISLNK(inode->i_mode) ? SFS_ATTR_KIND_SYMLINK :
					    SFS_ATTR_KIND_FILE;
	u32 cap;
	int err = 0;

	mutex_lock(&si->xattr_lock);
	cap = SFS_ATTR_V2_SYMLINK_OFF + 2 + si->xattr_sec_len + 4;
	*blob = kvmalloc(cap, GFP_NOFS);
	if (*blob) {
		*len = sfs_attr_encode_x(&a, kind, si->xattr_sec,
					 si->xattr_sec_len, *blob, cap);
		if (!*len)
			err = -EINVAL;
	} else {
		err = -ENOMEM;
	}
	mutex_unlock(&si->xattr_lock);
	return err;
}

static int find_head(struct commit *c, const u8 uuid[SFS_UUID_LEN], u64 *head)
{
	int err = sfs_find_head(c->sb, c->t.id_root, uuid, head);

	if (err != -ENOENT)
		return err;
	*head = 0;
	return 0;
}

static int write_dir(struct commit *c, struct citem *it,
		     struct sfs_cow_change *ch)
{
	int err;

	if (!ch->attr && !ch->binding)
		return 0;
	if (!sfs_is_root(it->inode))
		sfs_nscommit_dir_time(&c->nc, ch->uuid, ch);
	err = sfs_cow_commit_local(&c->t.cow, ch, &it->head);
	if (!err)
		err = sfs_txn_put_head(&c->t, ch->uuid, it->head);
	if (err || !ch->attr)
		return err;
	/* Another replica made the same directory: one for both. */
	c->nc.id_root = c->t.id_root;
	err = sfs_nscommit_set_attr(&c->nc, ch->uuid, ch->attr, ch->attr_len);
	c->t.id_root = c->nc.id_root;
	return err;
}

static int write_link(struct commit *c, struct citem *it,
		      struct sfs_cow_change *ch)
{
	struct sfs_cow_frag target = { .plain = it->inode->i_link };

	if (ch->head)
		return sfs_cow_commit_local(&c->t.cow, ch, &it->head);
	ch->final_size = i_size_read(it->inode);
	ch->dirty = &target;
	ch->ndirty = 1;
	return sfs_cow_commit_unit(&c->t.cow, ch, &it->head);
}

/*
 * With larger fragments than before, all of a file is written again. Only what
 * changed is counted, so ask whether there is room for the rest as well.
 */
static void choose_fragsize(struct commit *c, const struct citem *it)
{
	struct sfs_inode_info *si = SFS_I(it->inode);
	u64 size = i_size_read(it->inode);
	u8 exp = READ_ONCE(si->frag_exp);

	c->t.cow.max_exp = c->max_exp;
	if (exp && si->w_keep_exp)
		c->t.cow.max_exp = min(c->max_exp, exp);
	if (exp && sfs_cow_fragsize_exp(&c->t.cow, size) > exp)
		c->t.cow.max_exp = sfs_falloc_fragsize_exp(
			&SFS_SB(c->sb)->w_falloc,
			c->room + min_t(u64, size, READ_ONCE(si->disk_size)));
}

static int write_file(struct commit *c, struct citem *it,
		      struct sfs_cow_change *ch)
{
	int err;

	/* A new one whose content is given up has none. */
	if (!it->content && ch->head)
		return sfs_cow_commit_local(&c->t.cow, ch, &it->head);
	if (it->content) {
		choose_fragsize(c, it);
		err = plan_content(&c->t.cow, it);
		if (err)
			return err;
		ch->final_size = it->size;
		ch->min_size = ch->head ? it->cut : 0;
		ch->dirty = it->frags;
		ch->ndirty = it->nfrags;
		ch->plain = plain_of;
		ch->plain_ud = it;
	}
	it->content = true;
	return sfs_cow_commit_unit(&c->t.cow, ch, &it->head);
}

/* A file nobody has given a name, or that lost all of them, but which is open and
 * has more dirty pages than memory should hold: a unit without names. */
static int nameless(const u8 **binding, u32 *len, u8 **buf)
{
	struct sfs_names none = { 0 };
	int err = sfs_binding_encode(&none, NULL, 0, SFS_ALIAS, buf, len);

	*binding = *buf;
	return err;
}

static int add_tombstone(struct commit *c, const u8 uuid[SFS_UUID_LEN])
{
	u8 key[SFS_REMOVED_KEY_LEN];

	sfs_removed_key(uuid, key);
	return sfs_catcow_put(&c->t.cat, c->t.key_root, key, sizeof(key), uuid,
			      SFS_UUID_LEN, &c->t.key_root);
}

static int write_item(struct commit *c, struct citem *it)
{
	struct inode *inode = it->inode;
	struct sfs_cow_change ch = {
		.uuid = SFS_I(inode)->uuid,
		.alias = SFS_ALIAS,
	};
	u8 root_unit[SFS_UUID_LEN];
	u8 *attr = NULL, *none = NULL;
	int err;

	if (sfs_is_root(inode)) {
		if (!it->bits)
			return 0;
		c->nc.key_root = c->t.key_root;
		c->nc.id_root = c->t.id_root;
		err = sfs_nscommit_root_unit(&c->nc, root_unit);
		c->t.key_root = c->nc.key_root;
		c->t.id_root = c->nc.id_root;
		if (err)
			return err;
		ch.uuid = root_unit;
	}
	err = find_head(c, ch.uuid, &ch.head);
	if (err)
		return err;
	if (!inode->i_nlink && !it->content && ch.head)
		return 0;	/* sfs_nscommit_finish() removes it */
	sfs_nscommit_take(&c->nc, ch.uuid, &ch.binding, &ch.binding_len);
	if (!ch.head && !ch.binding) {
		if (inode->i_nlink || !it->content) {
			/* Its name came after this commit began, or went before
			 * a commit has seen it. */
			it->content = false;
			return 0;
		}
		err = nameless(&ch.binding, &ch.binding_len, &none);
		if (err)
			goto out;
	}
	if (it->bits || it->content) {
		err = encode_attr(inode, &attr, &ch.attr_len);
		if (err)
			goto out;
		ch.attr = attr;
	}

	if (S_ISDIR(inode->i_mode)) {
		err = write_dir(c, it, &ch);
		goto out;
	}
	if (!ch.attr && !ch.binding)
		goto out;
	err = S_ISLNK(inode->i_mode) ? write_link(c, it, &ch) :
				       write_file(c, it, &ch);
	if (!err)
		err = sfs_txn_put_head(&c->t, ch.uuid, it->head);
	if (!err && none)
		err = add_tombstone(c, ch.uuid);
	if ((err == -EIO || err == -EBADMSG || err == -EUCLEAN ||
	     err == -EFBIG) && it->content && ch.head)
		c->bad = it;
out:
	kvfree(attr);
	sfs_free(none);
	return err;
}

/* ── Its end ────────────────────────────────────────────────────────────── */

static void note_times(struct citem *it)
{
	struct sfs_inode_info *si = SFS_I(it->inode);
	void *now = xa_mk_value(ktime_get_real_seconds());
	u32 i;

	if (!it->geom || (it->old && it->old->nfrags &&
			  it->old->fragsize_exp != it->geom->fragsize_exp))
		xa_destroy(&si->w_frag_ts);
	/* Without an entry the time is unknown, which is right as well. */
	for (i = 0; it->geom && it->geom->fragsize_exp == it->exp &&
		    i < it->nfrags; i++)
		if (xa_err(xa_store(&si->w_frag_ts, it->frags[i].frag, now,
				    GFP_NOFS)))
			xa_erase(&si->w_frag_ts, it->frags[i].frag);
}

static void item_done(struct citem *it)
{
	struct sfs_inode_info *si = SFS_I(it->inode);

	if (!it->content)
		return;
	note_times(it);
	si->disk_size = it->size;
	sfs_geom_install(si, it->geom, false);
	it->geom = NULL;
	end_writeback(it, false);
}

static u64 item_undone(struct citem *it, bool dead, bool bad, bool all_bad)
{
	u64 counted = 0;
	struct sfs_inode_info *si = SFS_I(it->inode);

	if (it->content && dead) {
		/* Its slots may hold anything. */
		sfs_geom_install(si, NULL, true);
	} else if (it->content) {
		spin_lock(&si->lock);
		si->replaced = NULL;
		si->nreplaced = 0;
		si->replaced_from = U32_MAX;
		si->min_size = min(si->min_size, si->c_min);
		si->c_min = U64_MAX;
		WRITE_ONCE(si->geom_seq, si->geom_seq + 1);
		spin_unlock(&si->lock);
		sfs_log_forget(si, true);
		wake_up_all(&SFS_SB(it->inode->i_sb)->w_wait);
	}
	if (bad)
		mapping_set_error(it->inode->i_mapping, -EIO);
	if (it->content)
		counted = end_writeback(it, !all_bad && !dead);
	if (all_bad)
		pr_err_ratelimited("sfs: inode %llu: the content before the last change cannot be read, the change is lost\n",
				   (u64)it->inode->i_ino);
	else if (bad)
		pr_err_ratelimited("sfs: inode %llu: %u fragments cannot be read (the first is %u), what was written to them is lost\n",
				   (u64)it->inode->i_ino, it->nlost,
				   it->lost[0]);
	return counted;
}

/* Off the list what is written, back on it what is not. */
static struct sfs_puts *settle(struct commit *c, bool done)
{
	struct sfs_sb_info *sbi = SFS_SB(c->sb);
	struct sfs_puts *puts = done && c->n ? sfs_put_later(c->n) : NULL;
	u32 i;

	spin_lock(&sbi->w_lock);
	for (i = 0; i < c->n; i++) {
		struct citem *it = &c->v[i];
		struct sfs_inode_info *si = SFS_I(it->inode);

		if (it == c->bad && c->all_bad)
			si->w_state |= SFS_W_BAD;
		if (!done || !it->head)
			si->w_state |= it->bits;
		/* Without memory for the references they stay on the list
		 * until the next commit. */
		if (!puts || still_dirty(it->inode))
			continue;
		list_del_init(&si->w_list);
		si->w_state &= ~SFS_W_LISTED;
		sfs_put_add(puts, it->inode);
	}
	list_splice(&c->list, &sbi->w_dirty);
	spin_unlock(&sbi->w_lock);
	return puts;
}

/* The geometry the new records give, as long as it can still fail. */
static int load_geometry(struct commit *c)
{
	int err = 0;
	u64 size;
	u32 i;

	for (i = 0; i < c->n && !err; i++) {
		struct citem *it = &c->v[i];

		if (!it->content)
			continue;
		err = sfs_geom_load(c->sb, it->head, SFS_I(it->inode)->uuid,
				    &it->geom, &size);
		if (!err && size != it->size)
			err = -EUCLEAN;
	}
	return err;
}

/* The commit has failed with an error the content of c->bad may be the reason for.
 * Can what the commit needs of the old content be read? If not, says what of the
 * file goes on. */
static bool old_content_broken(struct commit *c)
{
	struct citem *it = c->bad;
	const struct sfs_geom *g = it->old;
	u64 disk = SFS_I(it->inode)->disk_size;
	bool resized = min3(it->cut, it->size, disk) != max(it->size, disk);
	bool recut = sfs_cow_fragsize_exp(&c->t.cow, it->size) > it->exp;
	u32 frag, i = 0, len;
	u8 *buf;

	if (!g || !g->nfrags)
		return false;
	len = 1u << g->fragsize_exp;
	buf = kvmalloc(len, GFP_NOFS);
	it->lost = kvmalloc_array(it->nfrags + 1, sizeof(*it->lost), GFP_NOFS);
	for (frag = 0; buf && it->lost && frag < g->nfrags; frag++) {
		bool end = resized && frag == g->nfrags - 1;
		bool written;

		while (i < it->nfrags && it->frags[i].frag < frag)
			i++;
		written = i < it->nfrags && it->frags[i].frag == frag;
		if ((!written && !end && !recut) ||
		    (written && copy_cached(it->inode->i_mapping,
					    (u64)frag << it->exp, buf, len)) ||
		    !sfs_read_old_frag(it->inode->i_sb, g, frag, it->cut, buf,
				       len))
			continue;
		if (recut)
			c->keep_exp = true;
		else if (end)
			c->all_bad = true;
		else
			it->lost[it->nlost++] = frag;
		if (c->keep_exp || c->all_bad)
			break;
		cond_resched();
	}
	kvfree(buf);
	if (c->keep_exp)
		SFS_I(it->inode)->w_keep_exp = true;
	return c->keep_exp || c->all_bad || it->nlost;
}

/* What is free once the commit under way is published. */
static u64 room_after(const struct sfs_falloc *fa)
{
	return fa->cap - fa->frontier + sfs_falloc_replaced(fa) +
	       sfs_falloc_free_bytes(fa, SFS_FREG_LIVE) +
	       sfs_falloc_free_bytes(fa, SFS_FREG_HEAD);
}

/* w_commit_lock held. drop_old: see sfs_cow.h. *again: some content was given up,
 * and without it the commit may work. */
static int commit_once(struct super_block *sb, bool drop_old, bool *again)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct commit *c = kzalloc(sizeof(*c), GFP_NOFS);
	struct sfs_puts *puts;
	struct timespec64 now;
	bool listed = sbi->w_listed;
	u64 counted = 0, again_dirty = 0;
	u32 removed = 0;
	u32 i, seen = 0;
	int err;

	*again = false;
	if (!c)
		return -ENOMEM;
	c->sb = sb;
	INIT_LIST_HEAD(&c->list);
	sfs_ns_init(&c->ns);

	/* The names first: an inode is on the list before its name is known. */
	down_read(&sbi->ns_sem);
	err = sfs_ns_snapshot(&c->ns, &sbi->ns);
	up_read(&sbi->ns_sem);
	if (!err)
		err = take_items(c);
	if (err || nothing_to_do(c))
		goto out;

	counted = atomic64_xchg(&sbi->w_dirty_bytes, 0);
	err = sfs_txn_begin(&c->t, sb);
	if (err)
		goto out;
	c->t.ns = &c->ns;
	/* What this mount has put into the log is dirty in the page cache, so it
	 * is part of this. */
	if (sbi->hdr.wal_region_offset && !sbi->wal_ov.nrec)
		c->t.wal_applied_seq = sbi->log_seq - 1;
	c->t.cow.drop_old = drop_old;
	/* What write() took has to fit, also where only small gaps are left. */
	c->room = counted + SFS_ROOM_RESERVE / 2;
	c->max_exp = sfs_falloc_fragsize_exp(&sbi->w_falloc, c->room);
	sbi->w_falloc.tight = c->max_exp < SFS_MAX_FRAGSIZE_EXP;
	ktime_get_real_ts64(&now);
	c->nc = (struct sfs_nscommit){
		.cow = &c->t.cow,
		.cat = &c->t.cat,
		.ns = &c->ns,
		.alias = SFS_ALIAS,
		.now = now.tv_sec,
		.now_nsec = now.tv_nsec,
		.key_root = c->t.key_root,
		.id_root = c->t.id_root,
	};
	err = sfs_nscommit_begin(&c->nc);
	c->t.key_root = c->nc.key_root;
	c->t.id_root = c->nc.id_root;
	for (; !err && seen < c->n; seen++)
		err = write_item(c, &c->v[seen]);
	if (!err) {
		c->nc.key_root = c->t.key_root;
		c->nc.id_root = c->t.id_root;
		err = sfs_nscommit_finish(&c->nc);
		removed = c->nc.nremoved;
		c->t.key_root = c->nc.key_root;
		c->t.id_root = c->nc.id_root;
	}
	sfs_nscommit_free(&c->nc);
	if (!err)
		err = load_geometry(c);
	if (!err && room_after(&sbi->w_falloc) < SFS_ROOM_LAST)
		err = -ENOSPC;
	if (err)
		sfs_txn_abort(&c->t);
	else
		err = sfs_txn_publish(&c->t);
	if (!err)
		sfs_log_applied(sbi);
	if (c->bad && err == -EFBIG)
		c->all_bad = true;
	else if (c->bad && !old_content_broken(c))
		c->bad = NULL;
out:
	for (i = 0; i < seen; i++) {
		if (err)
			again_dirty += item_undone(&c->v[i], sbi->w_dead,
						   &c->v[i] == c->bad &&
						   !c->keep_exp,
						   &c->v[i] == c->bad &&
						   c->all_bad);
		else
			item_done(&c->v[i]);
	}
	/* What was not reached is dirty as before. */
	if (err && counted > again_dirty)
		atomic64_add(counted - again_dirty, &sbi->w_dirty_bytes);
	WRITE_ONCE(sbi->w_full_at, jiffies);
	WRITE_ONCE(sbi->w_full, err == -ENOSPC);
	if (!err)
		atomic_add(removed, &sbi->w_removed);
	/* The allocator did not know every gap, and does now. */
	*again = !sbi->w_dead && ((err && c->bad) ||
				  (err == -ENOSPC && !listed && sbi->w_listed));
	puts = settle(c, !err);
	for (i = 0; i < c->n; i++) {
		sfs_geom_put(c->v[i].old);
		sfs_geom_put(c->v[i].geom);
		kvfree(c->v[i].frags);
		kvfree(c->v[i].lost);
	}
	kvfree(c->v);
	sfs_ns_clear(&c->ns);
	kfree(c);
	sfs_put_run(puts);
	return err;
}

struct commit_call {
	struct work_struct work;
	struct super_block *sb;
	bool drop_old;
	bool *again;
	int err;
};

static void commit_call(struct work_struct *work)
{
	struct commit_call *call = container_of(work, struct commit_call, work);
	unsigned int nofs = memalloc_nofs_save();

	call->err = commit_once(call->sb, call->drop_old, call->again);
	memalloc_nofs_restore(nofs);
}

/*
 * A commit is for everybody, so it runs with the limits of nobody: the cgroup of
 * the program that asks for it may have no memory left but what this commit is to
 * write, and may get little CPU time while all others wait.
 */
static int commit_apart(struct super_block *sb, bool drop_old, bool *again)
{
	struct commit_call call = {
		.sb = sb, .drop_old = drop_old, .again = again
	};

	if (!current->mm)
		return commit_once(sb, drop_old, again);
	INIT_WORK_ONSTACK(&call.work, commit_call);
	queue_work(SFS_SB(sb)->w_wq, &call.work);
	flush_work(&call.work);
	destroy_work_on_stack(&call.work);
	return call.err;
}

static int commit_all(struct super_block *sb, bool drop_old)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	unsigned int nofs = memalloc_nofs_save();
	bool again;
	int err;

	mutex_lock(&sbi->w_commit_lock);
	do {
		again = false;
		if (sbi->w_enabled)
			err = commit_apart(sb, drop_old, &again);
		else
			err = sbi->w_dead ? -EIO : 0;
	} while (again);
	mutex_unlock(&sbi->w_commit_lock);
	memalloc_nofs_restore(nofs);
	if (err && err != -ENOSPC)
		pr_err_ratelimited("sfs: %s: commit failed (%d)\n", sb->s_id,
				   err);
	return err == -EBADMSG ? -EIO : err;
}

/* The strategy lets old versions go. */
static bool may_drop_old(const struct sfs_sb_info *sbi)
{
	return sbi->evict_auto &&
	       sbi->hdr_body[SFS_H_EVICTION_CODE_OFF] != SFS_EVICT_KEEP_ALL;
}

int sfs_commit(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	int err = commit_all(sb, false);
	bool more = sfs_maint_auto(sb, err == -ENOSPC);
	u64 room = 0;

	/* Old versions have to make room for new ones. */
	while (err == -ENOSPC && more) {
		err = commit_all(sb, false);
		more = err == -ENOSPC && sfs_maint_auto(sb, true);
	}
	/* With none left, the content a truncate cuts off is not kept as one:
	 * who runs out of room empties files as well. */
	if (err == -ENOSPC && may_drop_old(sbi))
		err = commit_all(sb, true);
	while (err == -ENOSPC && sfs_maint_sink(sb, &room))
		err = commit_all(sb, true);
	return err;
}

/* ── Without anybody asking ─────────────────────────────────────────────── */

void sfs_commit_work(struct work_struct *work)
{
	struct sfs_sb_info *sbi = container_of(to_delayed_work(work),
					       struct sfs_sb_info, w_work);

	/* What it does not write stays for the next one or for sync. */
	if (!sb_start_intwrite_trylock(sbi->sb))
		return;
	sfs_commit(sbi->sb);
	sb_end_intwrite(sbi->sb);
}

void sfs_commit_soon(struct super_block *sb)
{
	queue_delayed_work(sfs_commit_wq, &SFS_SB(sb)->w_work,
			   SFS_COMMIT_DELAY);
}

/* ── The WAL ────────────────────────────────────────────────────────────── */

struct fold {
	struct sfs_wal_overlay *ov;
	u8 *named;		/* per unit: the key catalog has a name for it */
};

static int fold_key(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct fold *f = ud;
	const struct sfs_wal_unit *u;

	if (vlen != SFS_UUID_LEN || sfs_key_is_bookkeeping(key, klen))
		return 0;
	u = sfs_wal_overlay_unit(f->ov, val);
	if (u)
		f->named[u - f->ov->u] = 1;
	return 0;
}

static int fold_units(struct sfs_txn *t, struct fold *f)
{
	struct sfs_falloc *fa = &SFS_SB(t->sb)->w_falloc;
	u64 head, rec, bytes = SFS_ROOM_RESERVE / 2;
	int err;
	u32 i;

	for (i = 0; i < f->ov->n; i++)
		bytes += sfs_wal_unit_max_end(&f->ov->u[i]);
	t->cow.max_exp = sfs_falloc_fragsize_exp(fa, bytes);
	fa->tight = t->cow.max_exp < SFS_MAX_FRAGSIZE_EXP;

	err = sfs_trie_scan(t->sb, sfs_sb_block_read, &SFS_SB(t->sb)->crypto,
			    t->key_root, (const u8 *)"", 0, fold_key, f);
	for (i = 0; !err && i < f->ov->n; i++) {
		if (!f->named[i])
			continue;	/* removed since */
		err = sfs_find_head(t->sb, t->id_root, f->ov->u[i].uuid, &head);
		if (!err)
			err = sfs_wal_checkpoint_unit(&t->cow, &f->ov->u[i],
						      head, &rec);
		if (!err)
			err = sfs_txn_put_head(t, f->ov->u[i].uuid, rec);
	}
	return err;
}

static int fold_once(struct super_block *sb, bool drop_old)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct fold f = { .ov = &sbi->wal_ov };
	unsigned int nofs = memalloc_nofs_save();
	struct sfs_txn *t = kmalloc(sizeof(*t), GFP_NOFS);
	int err;

	mutex_lock(&sbi->w_commit_lock);
	f.named = kvzalloc(f.ov->n + 1, GFP_NOFS);
	err = t && f.named ? sfs_txn_begin(t, sb) : -ENOMEM;
	if (!err) {
		t->cow.drop_old = drop_old;
		err = fold_units(t, &f);
		t->wal_applied_seq = f.ov->max_seq;
		if (err)
			sfs_txn_abort(t);
		else
			err = sfs_txn_publish(t);
	}
	kvfree(f.named);
	kfree(t);
	mutex_unlock(&sbi->w_commit_lock);
	memalloc_nofs_restore(nofs);
	return err;
}

int sfs_fold_wal(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	u64 room = 0;
	int err;

	if (!sbi->wal_ov.nrec)
		return 0;
	/* Without room it goes the way of any other commit (sfs_commit): the
	 * gaps, which nobody knows after a crash, then old versions. */
	err = fold_once(sb, false);
	if (err == -ENOSPC && !sfs_find_free(sb))
		err = fold_once(sb, false);
	while (err == -ENOSPC && sfs_maint_auto(sb, true))
		err = fold_once(sb, false);
	if (err == -ENOSPC && may_drop_old(sbi))
		err = fold_once(sb, true);
	while (err == -ENOSPC && sfs_maint_sink(sb, &room))
		err = fold_once(sb, true);
	if (!err) {
		pr_info("sfs: %s: %u writes from the WAL are in place\n",
			sb->s_id, sbi->wal_ov.nrec);
		sfs_wal_overlay_free(&sbi->wal_ov);
	}
	return err;
}
