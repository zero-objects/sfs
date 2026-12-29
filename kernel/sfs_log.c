// SPDX-License-Identifier: GPL-2.0
/*
 * fsync through the log (sfs_wal.h). A commit writes whole fragments, up to 4 MiB
 * for one changed page, and two headers' worth of barriers; a record has the bytes
 * that were written and goes out with one write.
 *
 * The page cache stays as it is: what is in the log is dirty there until a commit
 * writes it to its place, and the header of that commit says up to which record
 * the log is done. So nobody reads the log but the first mount after a crash
 * (sfs_fold_wal).
 *
 * Each inode keeps which bytes were written since the last commit or the last
 * record: write() and the first store through a mapping note them, always with the
 * folio locked and dirty. So a commit that forgets what was noted before finds the
 * folio. The page cache only knows whole folios, and those can be large.
 *
 * The log takes what a record can say, bytes at a place of a unit that is on the
 * device. New files, names, attributes and a file that was cut need a commit.
 */
#include "sfs_fs.h"

#include <linux/blkdev.h>
#include <linux/pagemap.h>
#include <linux/rmap.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>

#include "sfs_encode.h"

/* At most so much in one fsync, in so many pieces. */
#define SFS_LOG_MAX	(1u << 20)
#define SFS_LOG_PIECES	256
/* A commit also stores the times of the file, which a record has not. For an fsync,
 * which promises them, it has to write this much again, and this many times what is
 * new. */
#define SFS_LOG_AGAIN	(256u << 10)
#define SFS_LOG_GAIN	16
/* No region on a smaller device, or one with less room. Whether there is one now
 * is asked again after a while: it reads the end of the tail. */
#define SFS_LOG_DEVICE	(128ull << 20)
#define SFS_LOG_ROOM	(32ull << 20)
#define SFS_LOG_PAUSE	(60 * HZ)

/* ── What was written ───────────────────────────────────────────────────── */

/* The next fsync of this file is a commit. */
static void give_up(struct sfs_inode_info *si)
{
	si->l_all = true;
	si->l_new.n = 0;
}

void sfs_log_note(struct inode *inode, u64 start, u64 end)
{
	struct sfs_inode_info *si = SFS_I(inode);
	struct sfs_extents *x = &si->l_new;

	spin_lock(&si->lock);
	if (!si->l_all && x->n == x->cap) {
		u32 cap = x->cap ? 2 * x->cap : 8;
		struct sfs_ext *v = cap > SFS_LOG_PIECES ? NULL :
			kmalloc_array(cap, sizeof(*v),
				      GFP_ATOMIC | __GFP_NOWARN);

		if (v) {
			if (x->n)
				memcpy(v, x->v, x->n * sizeof(*v));
			kfree(x->v);
			x->v = v;
			x->cap = cap;
		} else {
			give_up(si);
		}
	}
	if (!si->l_all)
		sfs_extents_add(x, start, end);	/* there is room for one */
	spin_unlock(&si->lock);
}

void sfs_log_forget(struct sfs_inode_info *si, bool all)
{
	struct sfs_ext *v;

	spin_lock(&si->lock);
	v = si->l_new.v;
	memset(&si->l_new, 0, sizeof(si->l_new));
	si->l_all = all;
	spin_unlock(&si->lock);
	kfree(v);
}

/* ── The region ─────────────────────────────────────────────────────────── */

static int copy_block(struct super_block *sb, u64 from, u64 to, u64 len)
{
	u8 *buf = kvmalloc(len, GFP_NOFS);
	int err = buf ? sfs_read_direct(sb, from, buf, len) : -ENOMEM;

	if (!err)
		err = sfs_write_direct(sb, to, buf, len);
	kvfree(buf);
	return err;
}

/* An old version at the upper end of the tail goes to its lower one, or into a
 * gap. */
static int move_down(struct super_block *sb, struct sfs_evlist *l, u64 start)
{
	struct sfs_falloc *fa = &SFS_SB(sb)->w_falloc;
	u32 i;

	for (i = 0; i < l->n; i++) {
		struct sfs_evb *b = &l->v[i];
		u64 len = round_up(b->total, SFS_BASE_BLOCK), to;
		int err;

		if (b->drop)
			continue;
		to = sfs_falloc_alloc_tail(fa, len);
		err = to ? copy_block(sb, b->addr, to, len) : -ENOSPC;
		if (err)
			return err;
	}
	return 0;
}

/* What begins below the region and reached into it is free there now. */
static int free_across(struct super_block *sb, const struct sfs_evlist *l,
		       u64 start)
{
	u8 *dead;
	u32 i;
	int err;

	for (i = 0; i < l->n; i++)
		if (!l->v[i].drop && l->v[i].addr < start)
			break;
	if (i == l->n)
		return 0;
	/* The next mount would take it for a block of the tail. */
	dead = kzalloc(SFS_BASE_BLOCK, GFP_NOFS);
	if (!dead)
		return -ENOMEM;
	memcpy(dead, SFS_TAIL_FREED, SFS_MAGIC_LEN);
	err = sfs_write_direct(sb, l->v[i].addr, dead, SFS_BASE_BLOCK);
	kfree(dead);
	if (!err)
		sfs_falloc_free(&SFS_SB(sb)->w_falloc, l->v[i].addr,
				start - l->v[i].addr, SFS_FREG_TAIL);
	return err;
}

static int zero_region(struct super_block *sb, u64 start)
{
	const u64 step = SZ_1M;
	u8 *zero = kvzalloc(step, GFP_NOFS);
	u64 at;
	int err = zero ? 0 : -ENOMEM;

	for (at = 0; at < SFS_WAL_REGION_SIZE && !err; at += step)
		err = sfs_write_direct(sb, start + at, zero, step);
	kvfree(zero);
	return err;
}

/* A header, with `region` as the place of the log and `applied` as the last record
 * that is done. */
static int publish(struct super_block *sb, struct sfs_txn *t, u64 region,
		   u64 applied)
{
	int err = sfs_txn_begin(t, sb);

	if (err)
		return err;
	t->wal_region = region;
	t->wal_applied_seq = applied;
	return sfs_txn_publish(t);
}

/*
 * The log has the last 8 MiB of the device, where the tail has its oldest blocks:
 * those move. The container keeps the region; the engine gives it back.
 */
static int make_region(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_falloc *fa = &sbi->w_falloc;
	u64 end = round_down(bdev_nr_bytes(sb->s_bdev), SFS_BASE_BLOCK), start;
	struct sfs_scan_reader r = { 0 };
	struct sfs_evlist l = { 0 };
	struct sfs_txn *t;
	bool moved = false;
	u32 i;
	int err;

	if (sbi->log_never || end < SFS_LOG_DEVICE || fa->cap - fa->frontier < SFS_LOG_ROOM ||
	    time_before(jiffies, sbi->log_retry))
		return -ENOSPC;
	start = end - SFS_WAL_REGION_SIZE;
	t = kmalloc(sizeof(*t), GFP_NOFS);
	err = t ? sfs_scan_reader_init(&r, sb) : -ENOMEM;
	/* No block of the tail is longer than the region. */
	if (!err)
		err = sfs_evict_scan(&r, sfs_scan_read,
				     max(fa->cap, start - SFS_WAL_REGION_SIZE),
				     end, 0, &l, NULL, NULL);
	if (!err)
		err = sfs_txn_begin(t, sb);
	if (err)
		goto out;
	for (i = 0; i < l.n; i++)
		l.v[i].drop = l.v[i].addr + l.v[i].total <= start ||
			      sfs_falloc_tail_is_free(fa, l.v[i].addr);
	t->used = true;		/* an abort finds the tail as it is */
	sfs_falloc_close_top(fa, start);
	err = move_down(sb, &l, start);
	if (err) {
		sfs_txn_abort(t);
		goto out;
	}
	/* The old places go once neither header names them. */
	err = sfs_txn_publish(t);
	moved = !err;
	if (!err)
		err = publish(sb, t, 0, sbi->hdr.wal_applied_seq);
	if (!err)
		err = free_across(sb, &l, start);
	if (!err)
		err = zero_region(sb, start);
	if (!err)
		err = publish(sb, t, start, sbi->log_seq - 1);
	sbi->log_begun = !err;
	sfs_count_free(sb);
out:
	sfs_evlist_free(&l);
	sfs_scan_reader_free(&r);
	kfree(t);
	if (err)
		sbi->log_retry = jiffies + SFS_LOG_PAUSE;
	/* Each attempt would leave a copy of what it moved. */
	if (err && moved)
		sbi->log_never = true;
	if (err && err != -ENOSPC)
		pr_warn_ratelimited("sfs: %s: no log (%d)\n", sb->s_id, err);
	return err;
}

/* ── Its use ────────────────────────────────────────────────────────────── */

void sfs_log_applied(struct sfs_sb_info *sbi)
{
	sbi->log_at = 0;
	sbi->log_off = false;
	sbi->log_begun = true;
	sbi->log_round++;
}

void sfs_log_open(struct sfs_sb_info *sbi)
{
	sbi->log_seq = sbi->hdr.wal_applied_seq + 1 + SFS_WAL_SEQ_GAP;
	sbi->log_retry = jiffies;
	sfs_log_applied(sbi);
	sbi->log_begun = false;
}

/*
 * Before the first record in the region. What a crash left behind a torn record of
 * the session before has numbers as this session would give them, so the header
 * says first that all of those are done. Later the region is still the place of
 * the log, unless somebody else has written to the container.
 */
static int begin(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_txn *t;
	int err;

	if (sbi->log_at)
		return 0;
	if (sbi->log_begun)
		return sfs_check_header(sb);
	t = kmalloc(sizeof(*t), GFP_NOFS);
	err = t ? publish(sb, t, sbi->hdr.wal_region_offset, sbi->log_seq - 1) :
		  -ENOMEM;
	kfree(t);
	sbi->log_begun = !err;
	return err;
}

/* ── Old content ────────────────────────────────────────────────────────── */

/* Fragment `f` of 2^exp bytes: what is not in the page cache opens. */
static bool opens(struct inode *inode, u64 f, u8 exp)
{
	struct address_space *mapping = inode->i_mapping;
	pgoff_t i = f << (exp - PAGE_SHIFT);
	pgoff_t end = min_t(u64, i + (1ull << (exp - PAGE_SHIFT)),
			    DIV_ROUND_UP(i_size_read(inode), PAGE_SIZE));

	while (i < end) {
		struct folio *folio = filemap_get_folio(mapping, i);
		bool there = !IS_ERR(folio) && folio_test_uptodate(folio);

		if (there)
			i = folio_next_index(folio);
		if (!IS_ERR(folio))
			folio_put(folio);
		if (there)
			continue;
		/* This opens the whole fragment. */
		folio = read_mapping_folio(mapping, i, NULL);
		if (IS_ERR(folio))
			return false;
		folio_put(folio);
		return true;
	}
	return true;
}

static bool known(struct sfs_inode_info *si, const struct sfs_ext *e, u64 *f)
{
	u8 exp = READ_ONCE(si->frag_exp);

	if (exp < PAGE_SHIFT)
		return true;
	for (*f = e->start >> exp; *f <= (e->end - 1) >> exp &&
	     *f << exp < READ_ONCE(si->disk_size); (*f)++)
		if (!xa_load(&si->l_known, *f))
			return false;
	return true;
}

/* The last byte on the device: with a new size, a commit needs the last fragment. */
static struct sfs_ext last_byte(const struct sfs_inode_info *si)
{
	u64 size = READ_ONCE(si->disk_size);

	return (struct sfs_ext){ .start = size ? size - 1 : 0, .end = size ?: 1 };
}

/*
 * A commit reads what else is in a fragment, and if that does not open, it gives up
 * what was written there. That must not happen to what an fsync has promised: the
 * first time a fragment is written, look whether it opens. w_commit_lock not held;
 * what comes in meanwhile, log_out() sees.
 */
static void look_at_old(struct inode *inode)
{
	struct sfs_inode_info *si = SFS_I(inode);
	struct sfs_ext e = last_byte(si);
	u32 i = 0;
	bool more;
	u64 f;

	do {
		while (!known(si, &e, &f)) {
			if (!opens(inode, f, READ_ONCE(si->frag_exp)) ||
			    xa_err(xa_store(&si->l_known, f, xa_mk_value(1),
					    GFP_NOFS)))
				return;
		}
		spin_lock(&si->lock);
		more = !si->l_all && i < si->l_new.n;
		if (more)
			e = si->l_new.v[i++];
		spin_unlock(&si->lock);
	} while (more);
}

/* ── Records ────────────────────────────────────────────────────────────── */

/* Copy [pos, pos + len) from the page cache, zeros behind the end of the file: a
 * mapping can store there. One that goes on writing asks for the page again. */
static int copy_out(struct address_space *mapping, u64 pos, u8 *out, u64 len)
{
	while (len) {
		struct folio *folio = filemap_lock_folio(mapping,
							 pos >> PAGE_SHIFT);
		size_t off, n;
		u64 counted = 0;

		if (IS_ERR_OR_NULL(folio))
			return -ENOENT;
		off = offset_in_folio(folio, pos);
		n = min_t(u64, folio_size(folio) - off, len);
		if (folio_test_uptodate(folio)) {
			u64 size = i_size_read(mapping->host);
			u64 in = size > pos ? min_t(u64, size - pos, n) : 0;

			if (folio_mkclean(folio))
				sfs_count_dirty_folio(mapping, folio, &counted);
			memcpy_from_folio(out, folio, off, in);
			memset(out + in, 0, n - in);
		} else {
			n = 0;
		}
		folio_unlock(folio);
		folio_put(folio);
		if (!n)
			return -ENOENT;
		pos += n;
		out += n;
		len -= n;
	}
	return 0;
}

/* The records of `x`, which end at `size` at the latest, behind the first `*len`
 * bytes of `buf`. */
static int build(struct inode *inode, u16 suite, struct sfs_extents *x,
		 u64 *size, u8 *buf, u64 *len)
{
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);
	u64 at = *len;
	u32 i;
	int err;

	for (i = 0; i < x->n; i++) {
		u32 n = x->v[i].end - x->v[i].start;

		err = copy_out(inode->i_mapping, x->v[i].start,
			       buf + at + SFS_WAL_PREFIX_LEN, n);
		if (err)
			return err;
		at += sfs_wal_record_len(suite, n);
	}
	/* A page of a mapping ends behind the file. Who made the file longer set
	 * the size with the folio locked, so it is seen here. */
	*size = i_size_read(inode);
	at = *len;
	for (i = 0; i < x->n && x->v[i].start < *size; i++) {
		u32 n;

		/* Then it is the last one. */
		x->v[i].end = min(x->v[i].end, *size);
		n = x->v[i].end - x->v[i].start;
		err = sfs_wal_encode(&sbi->crypto, suite, SFS_I(inode)->uuid,
				     sbi->log_seq++, x->v[i].start, n, buf + at);
		if (err)
			return err;
		at += sfs_wal_record_len(suite, n);
	}
	x->n = i;
	*len = at;
	return 0;
}

/* Write the records of `x` and make them durable. *end: where the file ends if
 * they are replayed. */
static int append(struct inode *inode, u16 suite, struct sfs_extents *x,
		  u64 need, u64 *end)
{
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);
	u64 have = sbi->log_at % SFS_BASE_BLOCK, len = have, size;
	u64 room = round_up(have + need, SFS_BASE_BLOCK);
	u8 *buf = kvmalloc(room, GFP_NOFS);
	int err;

	if (!buf)
		return -ENOMEM;
	/* The block the last record ends in is written again, with the same
	 * bytes up to there. */
	memcpy(buf, sbi->log_last, have);
	err = build(inode, suite, x, &size, buf, &len);
	if (!err && x->n) {
		memset(buf + len, 0, round_up(len, SFS_BASE_BLOCK) - len);
		err = sfs_write_durable(inode->i_sb, sbi->hdr.wal_region_offset +
					sbi->log_at - have, buf,
					round_up(len, SFS_BASE_BLOCK));
		/* Some of them may be there: nothing goes behind them. */
		if (err)
			sbi->log_off = true;
	}
	if (!err && x->n) {
		sbi->log_at += len - have;
		memcpy(sbi->log_last, buf + round_down(len, SFS_BASE_BLOCK),
		       len % SFS_BASE_BLOCK);
		*end = max(*end, x->v[x->n - 1].end);
	}
	kvfree(buf);
	return err;
}

/* What the records of `x` take, 0 if a commit is as good. */
static u64 worth_it(const struct sfs_inode_info *si, u16 suite,
		    const struct sfs_extents *x, bool datasync, u64 size)
{
	u8 exp = si->frag_exp ? si->frag_exp : sfs_derive_fragsize_exp(size);
	u64 bytes = 0, need = 0, again = 0, last = U64_MAX;
	u32 i;

	for (i = 0; i < x->n; i++) {
		u64 first = x->v[i].start >> exp;
		u64 to = (x->v[i].end - 1) >> exp;

		bytes += x->v[i].end - x->v[i].start;
		if (bytes > SFS_LOG_MAX)
			return 0;
		need += sfs_wal_record_len(suite, x->v[i].end - x->v[i].start);
		again += (to - first + (first != last)) << exp;
		last = to;
	}
	again = min(again, size);
	return datasync || again >= max_t(u64, SFS_LOG_AGAIN,
					  SFS_LOG_GAIN * bytes) ? need : 0;
}

/* Can records say what changed in this file? */
static bool only_bytes(struct inode *inode)
{
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);
	bool names;

	down_read(&sbi->ns_sem);
	names = !sfs_ns_empty(&sbi->ns) || sbi->ns.times_n;
	up_read(&sbi->ns_sem);
	return !names && inode->i_nlink &&
	       !(READ_ONCE(SFS_I(inode)->w_state) &
		 (SFS_W_NEW | SFS_W_ATTR | SFS_W_BAD));
}

/* w_commit_lock held: no commit is under way. */
static bool log_out(struct inode *inode, bool datasync)
{
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);
	struct sfs_inode_info *si = SFS_I(inode);
	u16 suite = sfs_write_suite(sbi->crypto.content_cipher);
	u64 size = i_size_read(inode), end = si->disk_size, need = 0;
	struct sfs_extents x = { 0 };
	struct sfs_ext last = last_byte(si);
	bool can;
	u64 f;
	u32 i;

	if (!only_bytes(inode))
		return false;
	/* The commit cuts it into larger fragments. */
	if (si->frag_exp && size > si->disk_size &&
	    sfs_derive_fragsize_exp(size) > si->frag_exp)
		return false;
	if (si->log_round == sbi->log_round)
		end = max(end, si->log_end);
	spin_lock(&si->lock);
	can = !si->l_all && !si->geom_bad && si->min_size == U64_MAX &&
	      si->c_min == U64_MAX;
	if (can && si->l_new.n) {
		need = worth_it(si, suite, &si->l_new, datasync, size);
		can = need && !sbi->log_off;
		if (can)
			swap(x, si->l_new);
	}
	spin_unlock(&si->lock);
	if (!can)
		return false;
	/* It is on the device, or in the log if that is whole. */
	if (!x.n)
		return size <= end &&
		       !(sbi->log_off && si->log_round == sbi->log_round);

	can = known(si, &last, &f);
	for (i = 0; i < x.n && can; i++)
		can = known(si, &x.v[i], &f);
	/* From here on what `x` has is in the log or in the next commit. */
	if (!can ||
	    (!sbi->hdr.wal_region_offset && make_region(inode->i_sb)) ||
	    sbi->log_at + need > SFS_WAL_REGION_SIZE || begin(inode->i_sb) ||
	    append(inode, suite, &x, need, &end) || size > end) {
		sfs_log_forget(si, true);
		can = false;
	} else {
		si->log_end = end;
		si->log_round = sbi->log_round;
	}
	kfree(x.v);
	return can;
}

bool sfs_log_fsync(struct inode *inode, bool datasync)
{
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);
	unsigned int nofs;
	bool done;

	if (!S_ISREG(inode->i_mode) || !READ_ONCE(sbi->w_enabled))
		return false;
	look_at_old(inode);
	nofs = memalloc_nofs_save();
	mutex_lock(&sbi->w_commit_lock);
	done = sbi->w_enabled && log_out(inode, datasync);
	mutex_unlock(&sbi->w_commit_lock);
	memalloc_nofs_restore(nofs);
	return done;
}
