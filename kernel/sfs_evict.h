/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs eviction: which history in the tail goes (retention.rs apply_strategy,
 * version/store/evict.rs evict_with), and which older records of a unit then have
 * nothing left to name (version/store/gc.rs rewrite_unit).
 *
 * Strategies by header.eviction_code:
 *   0  time machine: everything of the last hour, then the newest copy of a
 *      fragment per hour (< 24 h), day (< 14 d), month (< 1 y) and year;
 *   1  keep all;
 *   2  drop what is a day old or older.
 * An unknown code keeps all. A copy that a commit pins is never dropped.
 *
 * The tail holds copies of replaced blocks only: dropping one never touches
 * the current content of a unit. A drop becomes durable when the first block of
 * the copy is overwritten with SFS_TAIL_FREED after the header commit.
 *
 * Pure portable code (kernel + userspace harness); the caller provides
 * locking and the one header commit.
 */
#ifndef _SFS_EVICT_H
#define _SFS_EVICT_H

#include "sfs_format.h"
#include "sfs_tail.h"
#include "sfs_cow.h"
#include "sfs_catalog.h"
#include "sfs_falloc.h"

/* eviction_code values (retention.rs:92-98). */
#define SFS_EVICT_TIME_MACHINE 0
#define SFS_EVICT_KEEP_ALL     1
#define SFS_EVICT_HORIZON_24H  2

/* Schedule::DEFAULT band boundaries + bucket divisors (retention.rs:82-139). */
#define SFS_SECS_PER_HOUR  3600LL
#define SFS_SECS_PER_DAY   86400LL
#define SFS_SECS_PER_MONTH (30LL * 86400)   /* 30-day approximation */
#define SFS_SECS_PER_YEAR  (365LL * 86400)  /* 365-day approximation */

struct sfs_evict_report {
	u64 scanned;
	u64 kept;
	u64 dropped;
	u64 pinned_kept;
	u64 bytes_reclaimed;   /* sum of round_up_block(total) over drops */
};

/*
 * Apply the strategy for `eviction_code` at time `now` (UTC secs): sets
 * v[i].drop and fills `rep`. Byte-parity with apply_strategy /
 * evict_with_strategy (ages via saturating i64 subtraction, bucket keys via
 * truncating division, winner = max timestamp with earliest-scan-index tie).
 * Returns 0 or -ENOMEM (TimeMachine needs a scratch sort array).
 */
int sfs_evict_decide(struct sfs_evlist *l, u8 eviction_code, s64 now,
		     struct sfs_evict_report *rep);

/* After sfs_evict_decide(): drop more, the oldest first, until `reclaim_target`
 * bytes come back. Not what a commit pins, and nothing at all under a strategy
 * that keeps all. 0 or -ENOMEM. */
int sfs_evict_pressure_cap(struct sfs_evlist *l, u8 eviction_code,
			   struct sfs_evict_report *rep, u64 reclaim_target);

/* ── Older records of a unit ─────────────────────────────────────────────── */

/* Versions that stay in the tail, for lookup. */
struct sfs_evindex {
	struct sfs_evkey *v;
	u32 n;
};

struct sfs_evict_chain_io {
	const struct sfs_cow_io *cow;	/* needs retire_block */
	struct sfs_catcow_io *cat;	/* id catalog */
	/* Optional: `uuid` has a new head record. */
	int (*moved)(void *ud, const u8 uuid[16], u64 new_head);
	void *ud;
	/* Set by sfs_evict_compact(). */
	struct sfs_evindex kept;
};

/*
 * For every unit that loses a copy of `l` (drop is set): take the older
 * records out that nothing needs. An older record stays only when its whole
 * content can still be read (from the head or the tail) and no newer record that
 * stays has the same content. The records above a gap are written again with
 * another parent; their signed part stays. What goes is given back with the
 * header commit.
 *
 * *id_root follows, *units counts the units that changed. Nothing happens to a
 * unit with concurrent strains, or when the container has commits: those name
 * older metadata, which only `sfs gc` sorts out.
 */
int sfs_evict_compact(struct sfs_evict_chain_io *io, const struct sfs_evlist *l,
		      u64 *id_root, u32 *units);

/* ── The content of removed units ───────────────────────────────────────── */

/*
 * A removed unit keeps its record as a tombstone and its content for as long as
 * the strategy says (time machine: 30 days), so that `sfs` can bring it back. The
 * content then goes, and earlier when the space is needed: the longest removed
 * first. What a commit pins stays.
 */
struct sfs_evunit {
	u8  uuid[SFS_UUID_LEN];
	s64 ts;			/* removed at */
	u64 bytes;		/* of content and older records that can go */
};

struct sfs_evremoved {
	struct sfs_evunit *v;	/* sfs_free */
	u32 n, cap;
	u32 seen;		/* removed units there are */
};

/* The removed units that still have content or a history, the longest removed
 * first. One without a time counts from `now`. */
int sfs_evict_removed(const struct sfs_evict_chain_io *io, u64 key_root,
		      u64 id_root, s64 now, struct sfs_evremoved *r);
/* How many of them, from the start, are to be released: by the strategy, and
 * until `target` bytes come back. */
u32 sfs_evict_removed_choose(const struct sfs_evremoved *r, u8 eviction_code,
			     s64 now, u64 target);
/*
 * Release one, as part of a header commit: its content, and the records of what
 * it was before, as Engine::gc does. *units goes up if that changed anything,
 * *packed is set when some of the space lies in blocks others share: then only
 * sfs_space_rebuild() finds it. io->kept is empty, so the copies of its old
 * versions in the tail have no record any more; the next eviction takes them.
 */
int sfs_evict_release_unit(const struct sfs_evict_chain_io *io,
			   const u8 uuid[SFS_UUID_LEN], u64 *id_root,
			   int *packed, u32 *units);

/*
 * After the header commit: overwrite the start of every dropped copy with
 * SFS_TAIL_FREED, so that no open takes it for history, and give the space to
 * `fa`. `end` is the upper end of the tail. When the lowest copies went, the
 * tail begins higher, and the block below it becomes zero, which is where the
 * next open looks for leftovers.
 */
int sfs_evict_release(const struct sfs_evlist *l, u64 end,
		      struct sfs_falloc *fa, void *dev,
		      int (*write)(void *dev, u64 addr, const u8 *data,
				   u64 len));

#endif /* _SFS_EVICT_H */
