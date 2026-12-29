// SPDX-License-Identifier: GPL-2.0
/*
 * Maintenance of a mounted container: eviction of old versions, defrag, trim. The
 * work is in sfs_evict.c and sfs_defrag.c; each is one header commit of its own
 * and does not touch what waits for the next one.
 */
#include "sfs_fs.h"

#include <linux/blkdev.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>

#include "sfs_defrag.h"
#include "sfs_evict.h"

/* No automatic eviction for this long after one that found nothing to drop; if
 * there is no room, only until so much more is old. */
#define SFS_EVICT_PAUSE	(60 * HZ)
#define SFS_EVICT_MORE	(1ull << 20)
/* A look at the removed units reads the records of all of them, so it waits for
 * this many new ones, or an eighth of those there are, unless there is no room. */
#define SFS_REMOVED_MIN 64
/* Removed units released in one commit. */
#define SFS_RELEASE_AT_ONCE 64
/* Discards under one hold of the lock. */
#define SFS_TRIM_AT_ONCE (1ull << 30)

/* A pass wants what waits to be on the device before it begins. That it finds no
 * room is a reason to go on. */
static int before_pass(struct super_block *sb)
{
	int err = sfs_commit(sb);

	return err == -ENOSPC ? 0 : err;
}

static unsigned int lock_all(struct sfs_sb_info *sbi)
{
	unsigned int nofs = memalloc_nofs_save();

	mutex_lock(&sbi->maint_lock);
	mutex_lock(&sbi->w_commit_lock);
	return nofs;
}

static void unlock_all(struct sfs_sb_info *sbi, unsigned int nofs)
{
	mutex_unlock(&sbi->w_commit_lock);
	mutex_unlock(&sbi->maint_lock);
	memalloc_nofs_restore(nofs);
}

static int why_not(const struct sfs_sb_info *sbi)
{
	if (sbi->w_enabled)
		return 0;
	return sbi->w_dead ? -EIO : -EROFS;
}

/* ── Eviction ───────────────────────────────────────────────────────────── */

/*
 * The scan goes through the whole tail, which may be long, so it lets commits in
 * between two reads. After one of them it ends: what it knows is not true any
 * more. When that has happened twice, it keeps the lock.
 */
struct evict_scan {
	struct sfs_scan_reader r;
	struct sfs_sb_info *sbi;
	u64 seq;
	bool hold, late;
};

static int evict_read(void *dev, u64 addr, u8 *buf)
{
	struct evict_scan *s = dev;
	int err;

	if (s->late)
		return -EAGAIN;
	if (s->hold || (addr >= s->r.from && addr - s->r.from < s->r.len))
		return sfs_scan_read(&s->r, addr, buf);
	mutex_unlock(&s->sbi->w_commit_lock);
	err = sfs_scan_read(&s->r, addr, buf);
	mutex_lock(&s->sbi->w_commit_lock);
	s->late = s->sbi->hdr.commit_seq != s->seq || !s->sbi->w_enabled;
	return s->late ? -EAGAIN : err;
}

static int evict_stop(void *ud)
{
	struct evict_scan *s = ud;

	return s->late ? -EAGAIN : 0;
}

static int evict_scan(struct super_block *sb, struct sfs_evlist *l, bool hold)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct evict_scan s = {
		.sbi = sbi, .seq = sbi->hdr.commit_seq, .hold = hold,
	};
	const struct sfs_falloc *fa = &sbi->w_falloc;
	u64 end = sfs_tail_end(sb), at = fa->cap, stop;
	int err = sfs_scan_reader_init(&s.r, sb);
	u32 i = 0;

	for (; !err && sfs_falloc_tail_used(fa, end, &i, &at, &stop);
	     at = stop) {
		err = sfs_evict_scan(&s, evict_read, at, stop, 1, l, evict_stop,
				     &s);
		/* A commit during the last read of the part. */
		if (!err)
			err = evict_stop(&s);
	}
	sfs_scan_reader_free(&s.r);
	return err;
}

static int release_write(void *dev, u64 addr, const u8 *data, u64 len)
{
	return sfs_write_direct(dev, addr, data, len);
}

static u64 free_forward(const struct sfs_falloc *fa)
{
	return sfs_falloc_free_bytes(fa, SFS_FREG_LIVE) +
	       sfs_falloc_free_bytes(fa, SFS_FREG_HEAD) - fa->frontier;
}

/* Drop what `l` says, with both locks held. */
static int evict_drop(struct super_block *sb, struct sfs_evlist *l,
		      struct sfs_ioc_evict *rep)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_evict_chain_io chain = { 0 };
	struct sfs_txn *t = kmalloc(sizeof(*t), GFP_NOFS);
	u64 before;
	u32 units = 0;
	int err;

	if (!t)
		return -ENOMEM;
	err = sfs_txn_begin(t, sb);
	if (err)
		goto out;
	before = free_forward(&sbi->w_falloc);
	chain.cow = &t->cow;
	chain.cat = &t->cat;
	err = sfs_evict_compact(&chain, l, &t->id_root, &units);
	if (err) {
		sfs_txn_abort(t);
		/* Without any room: a header alone needs none. The records of
		 * the dropped versions go another time. */
		units = 0;
		if (err == -ENOSPC)
			err = sfs_txn_begin(t, sb);
	}
	if (!err)
		err = sfs_txn_publish(t);
	if (!err)
		err = sfs_evict_release(l, sfs_tail_end(sb), &sbi->w_falloc, sb,
					release_write);
	if (!err) {
		u64 after = free_forward(&sbi->w_falloc);

		rep->units_compacted += units;
		if (after > before)
			rep->chain_bytes_freed += after - before;
	}
	sfs_count_free(sb);
out:
	kfree(t);
	return err;
}

/* Release the content of the first `n` units of `r`, in as many commits as the
 * room allows. */
static int release_units(struct super_block *sb, const struct sfs_evremoved *r,
			 u32 n, struct sfs_ioc_evict *rep)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	u32 done = 0, batch = SFS_RELEASE_AT_ONCE;
	struct sfs_txn *t = kmalloc(sizeof(*t), GFP_NOFS);
	int err = t ? 0 : -ENOMEM, packed = 0;

	while (!err && done < n) {
		struct sfs_evict_chain_io io = { .cow = &t->cow,
						 .cat = &t->cat };
		struct sfs_puts *puts = sfs_put_later(batch);
		u32 i, units = 0, end = min(n, done + batch);
		u64 before = free_forward(&sbi->w_falloc), after;

		if (!puts) {
			err = -ENOMEM;
			break;
		}
		err = sfs_txn_begin(t, sb);
		if (err) {
			sfs_put_run(puts);
			break;
		}
		for (i = done; i < end && !err; i++) {
			struct inode *inode = sfs_ilookup(sb, r->v[i].uuid);

			if (inode)	/* still open */
				sfs_put_add(puts, inode);
			else
				err = sfs_evict_release_unit(&io, r->v[i].uuid,
							     &t->id_root,
							     &packed, &units);
		}
		if (err)
			sfs_txn_abort(t);
		else
			err = sfs_txn_publish(t);
		sfs_put_run(puts);
		if (err == -ENOSPC && batch > 1) {
			batch = max(batch / 8, 1u);
			err = 0;
			continue;
		}
		if (err)
			break;
		after = free_forward(&sbi->w_falloc);
		if (after > before)
			rep->chain_bytes_freed += after - before;
		rep->units_compacted += units;
		done = end;
		batch = SFS_RELEASE_AT_ONCE;
	}
	if (packed) {
		int e;

		sbi->w_listed = false;
		e = sbi->w_dead ? 0 : sfs_find_free_locked(sb);
		err = err ? err : e;
	}
	kfree(t);
	return err;
}

/* The content of removed units: what the strategy lets go, and more until `target`
 * bytes come back. Both locks held. */
static int evict_removed(struct super_block *sb, s64 now, u64 target,
			 struct sfs_ioc_evict *rep)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_crypto *c = &sbi->crypto;
	struct sfs_cow_io cow = { .dev = sb, .read = sfs_sb_block_read,
				  .crypto = c,
				  .has_commits = sfs_has_commits(sbi) };
	struct sfs_catcow_io cat = { .dev = sb, .read = sfs_sb_block_read,
				     .crypto = c };
	struct sfs_evict_chain_io io = { .cow = &cow, .cat = &cat };
	u8 code = sbi->hdr_body[SFS_H_EVICTION_CODE_OFF];
	struct sfs_evremoved r = { 0 };
	int err;

	atomic_set(&sbi->w_removed, 0);
	err = sfs_evict_removed(&io, sbi->hdr.key_root, sbi->hdr.id_root, now,
				&r);
	WRITE_ONCE(sbi->w_tombs, r.seen);
	if (!err)
		err = release_units(sb, &r,
				    sfs_evict_removed_choose(&r, code, now,
							     target), rep);
	sfs_free(r.v);
	return err;
}

int sfs_maint_evict(struct super_block *sb, s64 now, u64 target,
		    struct sfs_ioc_evict *rep)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_evict_report er = { 0 };
	struct sfs_evlist l = { 0 };
	unsigned int nofs;
	int err = 0, tries = 0;

	memset(rep, 0, sizeof(*rep));
	if (!target)
		err = before_pass(sb);
	if (err)
		return err;
	if (!now)
		now = ktime_get_real_seconds();
	nofs = lock_all(sbi);
	do {
		sfs_evlist_free(&l);
		err = why_not(sbi);
		if (!err)
			err = evict_scan(sb, &l, tries++ == 2);
	} while (err == -EAGAIN);
	if (!err)
		err = sfs_evict_decide(&l, sbi->hdr_body[SFS_H_EVICTION_CODE_OFF],
				       now, &er);
	if (err)
		goto out;
	err = sfs_evict_pressure_cap(&l,
				     sbi->hdr_body[SFS_H_EVICTION_CODE_OFF],
				     &er, target);
	if (!err && er.dropped)
		err = evict_drop(sb, &l, rep);
	if (!err && !target)
		err = evict_removed(sb, now, 0, rep);
	if (err)
		goto out;
	rep->scanned = er.scanned;
	rep->kept = er.kept;
	rep->dropped = er.dropped;
	rep->pinned_kept = er.pinned_kept;
	rep->bytes_reclaimed = er.bytes_reclaimed;
	rep->tail_low = sbi->w_falloc.cap;
out:
	sfs_evlist_free(&l);
	unlock_all(sbi, nofs);
	if (err)
		pr_err("sfs: %s: eviction failed (%d)\n", sb->s_id, err);
	return err == -EBADMSG ? -EIO : err;
}

/* True if there is more room now. */
static bool make_removed_go(struct super_block *sb, u64 target)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_ioc_evict rep = { 0 };
	unsigned int nofs = lock_all(sbi);
	int err = why_not(sbi);

	if (!err)
		err = evict_removed(sb, ktime_get_real_seconds(), target, &rep);
	unlock_all(sbi, nofs);
	if (err)
		pr_err_ratelimited("sfs: %s: the content of removed files cannot be released (%d)\n",
				   sb->s_id, err);
	return rep.units_compacted != 0;
}

bool sfs_maint_auto(struct super_block *sb, bool full)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	u64 total = sfs_tail_end(sb), free = sfs_free_bytes(sb);
	struct sfs_ioc_evict rep;

	bool more = false, pause, gone;
	u32 n = atomic_read(&sbi->w_removed);

	pause = time_before(jiffies, READ_ONCE(sbi->evict_next)) &&
		!(full && sfs_old_bytes(sb) >=
		  READ_ONCE(sbi->evict_left) + SFS_EVICT_MORE);
	gone = n && (full || n >= max_t(u32, SFS_REMOVED_MIN,
					READ_ONCE(sbi->w_tombs) / 8));
	if (!sbi->evict_auto || !READ_ONCE(sbi->w_enabled) ||
	    (!full && free >= total / 8) || (pause && !gone))
		return false;
	/* After a crash the allocator does not know what is free. */
	if (sfs_find_free(sb))
		return false;
	free = sfs_free_bytes(sb);
	if (!full && free >= total / 8)
		return false;
	/* What somebody has removed goes before what is only old: who runs out
	 * of room removes files. */
	if (gone || !pause) {
		more = make_removed_go(sb, free < total / 4 ? total / 4 - free :
							      total / 8);
		free = sfs_free_bytes(sb);
	}
	if (pause || (more && free >= total / 8))
		return more;
	if (sfs_maint_evict(sb, 0, free < total / 4 ? total / 4 - free :
						      total / 8, &rep) ||
	    !rep.dropped) {
		WRITE_ONCE(sbi->evict_left, sfs_old_bytes(sb));
		WRITE_ONCE(sbi->evict_next, jiffies + SFS_EVICT_PAUSE);
		return more;
	}
	return true;
}

/* ── Defrag ─────────────────────────────────────────────────────────────── */

struct moved_unit {
	u8 uuid[SFS_UUID_LEN];
	u64 head;
};

struct moved {
	struct moved_unit *v;
	u32 n, cap;
};

static int unit_moved(void *ud, const u8 uuid[SFS_UUID_LEN], u64 head)
{
	struct moved *m = ud;

	if (m->n == m->cap) {
		u32 cap = m->cap ? 2 * m->cap : 64;
		struct moved_unit *v = kvmalloc_array(cap, sizeof(*v),
						      GFP_NOFS);

		if (!v)
			return -ENOMEM;
		if (m->n)
			memcpy(v, m->v, m->n * sizeof(*v));
		kvfree(m->v);
		m->v = v;
		m->cap = cap;
	}
	memcpy(m->v[m->n].uuid, uuid, SFS_UUID_LEN);
	m->v[m->n++].head = head;
	return 0;
}

/* The inodes in memory read from the new places from now on: before the next
 * transaction, which may use the old ones. */
static void follow_moved(struct super_block *sb, const struct moved *m,
			 struct sfs_puts *puts)
{
	u32 i;

	for (i = 0; i < m->n; i++) {
		struct inode *inode = sfs_ilookup(sb, m->v[i].uuid);
		struct sfs_geom *g;
		u64 size;
		int err;

		if (!inode)
			continue;
		if (S_ISREG(inode->i_mode)) {
			err = sfs_geom_load(sb, m->v[i].head, m->v[i].uuid, &g,
					    &size);
			if (err)
				pr_err("sfs: %s: inode %llu after defrag: %d\n",
				       sb->s_id, (u64)inode->i_ino, err);
			sfs_geom_install(SFS_I(inode), g, err != 0);
		}
		sfs_put_add(puts, inode);
	}
}

static int defrag(struct super_block *sb, u64 room, struct sfs_ioc_defrag *rep)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_defrag_report dr = { 0 };
	struct sfs_defrag_io io = { 0 };
	struct sfs_puts *puts = NULL;
	struct moved m = { 0 };
	struct sfs_txn *t;
	unsigned int nofs;
	int err;

	memset(rep, 0, sizeof(*rep));
	t = kmalloc(sizeof(*t), GFP_NOFS);
	if (!t)
		return -ENOMEM;
	nofs = lock_all(sbi);
	err = why_not(sbi);
	if (!err)
		err = sfs_txn_begin(t, sb);
	if (err)
		goto out;
	io.cow = &t->cow;
	io.cat = &t->cat;
	io.fa = &sbi->w_falloc;
	io.hdr = &sbi->hdr;
	io.key_root = t->key_root;
	io.id_root = t->id_root;
	io.room = room;
	io.unit_moved = unit_moved;
	io.ud = &m;
	err = sfs_defrag_run(&io, &dr);
	if (!err)
		sbi->w_listed = true;	/* it begins with a walk */
	if (!err && m.n) {
		puts = sfs_put_later(m.n);
		if (!puts)
			err = -ENOMEM;
	}
	if (err || (io.id_root == t->id_root && io.key_root == t->key_root)) {
		sfs_txn_abort(t);
		goto out;
	}
	t->key_root = io.key_root;
	t->id_root = io.id_root;
	err = sfs_txn_publish(t);
	if (err)
		goto out;
	follow_moved(sb, &m, puts);
	rep->units_moved = dr.units_moved;
	rep->blocks_moved = dr.blocks_moved;
	rep->bytes_moved = dr.bytes_moved;
	rep->bytes_freed = dr.bytes_freed;
out:
	unlock_all(sbi, nofs);
	sfs_put_run(puts);
	kvfree(m.v);
	kfree(t);
	if (err)
		pr_err("sfs: %s: defrag failed (%d)\n", sb->s_id, err);
	return err == -EBADMSG ? -EIO : err;
}

int sfs_maint_defrag(struct super_block *sb, struct sfs_ioc_defrag *rep)
{
	int err = before_pass(sb);

	return err ? err : defrag(sb, 0, rep);
}

bool sfs_maint_sink(struct super_block *sb, u64 *room)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	u64 dirty = max_t(s64, atomic64_read(&sbi->w_dirty_bytes), 0);
	u64 free = sfs_free_bytes(sb), most = free > dirty ? free - dirty : 0;
	u64 before = READ_ONCE(sbi->w_falloc.frontier);
	struct sfs_ioc_defrag rep;

	if (!sbi->evict_auto || !READ_ONCE(sbi->w_enabled) ||
	    !sfs_has_commits(sbi) ||
	    (!*room && time_before(jiffies, READ_ONCE(sbi->sink_next))))
		return false;
	while (*room < most) {
		*room = min(most, *room ? *room * 8
					: dirty + dirty / 8 + SZ_1M);
		if (defrag(sb, *room, &rep))
			break;
		/* What it left behind is free now, also at the end. */
		WRITE_ONCE(sbi->w_listed, false);
		if (sfs_find_free(sb))
			break;
		if (READ_ONCE(sbi->w_falloc.frontier) < before)
			return true;
	}
	WRITE_ONCE(sbi->sink_next, jiffies + SFS_EVICT_PAUSE);
	return false;
}

/* ── Trim ───────────────────────────────────────────────────────────────── */

struct trim {
	struct super_block *sb;
	struct sfs_ioc_trim *rep;
	u64 left;		/* before the lock is given back */
};

static int trim_one(void *ud, u64 addr, u64 len)
{
	struct trim *t = ud;
	int err;

	if (!t->left)
		return -EAGAIN;
	err = blkdev_issue_discard(t->sb->s_bdev, addr >> 9, len >> 9,
				   GFP_NOFS);
	if (err)
		return err;
	t->left -= min(t->left, len);
	t->rep->extents_discarded++;
	t->rep->bytes_discarded += len;
	return 0;
}

/*
 * Give free extents to the device. Only what neither header names: the older one
 * is what is left when the newer one is damaged. The lock is held while the
 * device works, because the extents are free, and a commit would write to them.
 */
int sfs_maint_trim(struct super_block *sb, u64 start, u64 winlen, u64 minlen,
		   struct sfs_ioc_trim *rep)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct trim t = { .sb = sb, .rep = rep };
	u64 bytes = 0;
	int err;

	memset(rep, 0, sizeof(*rep));
	if (!bdev_max_discard_sectors(sb->s_bdev))
		return -EOPNOTSUPP;
	do {
		t.left = SFS_TRIM_AT_ONCE;
		mutex_lock(&sbi->w_commit_lock);
		err = why_not(sbi);
		if (!err)
			err = sfs_falloc_take_discardable(&sbi->w_falloc, start,
							  winlen, minlen,
							  trim_one, &t, &bytes);
		mutex_unlock(&sbi->w_commit_lock);
		if (fatal_signal_pending(current))
			return -EINTR;
	} while (err == -EAGAIN);
	return err;
}
