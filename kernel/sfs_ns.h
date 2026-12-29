/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs namespace overlay: the changes of the key catalog, and the times of the
 * directories they were made in, between two commits.
 *
 *   remove — the key goes from the KEY catalog. The unit, its record chain and
 *     its blocks stay: without another name it becomes a tombstone.
 *   rename — the new key gets the uuid, the old one goes; the uuid is stable.
 *   rename of a directory — the same for its key and every key below it (an
 *     old key + '/' + rest, so '/ab' does not move with '/a').
 *
 * sfs_nscommit.h folds this into a commit. Until then the overlay also answers
 * lookups and readdir, so a mount agrees with itself.
 *
 * All arrays are sorted by raw bytes (the order of a catalog scan): lookups are
 * O(log n), and readdir merges `added` into the scan. An `add` supersedes a
 * `remove` of the same key and vice versa, but a removal is ALWAYS recorded (a
 * replaced rename target may be on disk too).
 *
 * Pure portable code (kernel + userspace harness); the caller provides
 * locking.
 */
#ifndef _SFS_NS_H
#define _SFS_NS_H

#include "sfs_format.h"

struct sfs_ns_key {
	u8 *key;            /* owned copy */
	u32 len;
	u8 uuid[SFS_UUID_LEN];   /* meaningful for `added` entries only */
};

/* When an entry of a directory was added or removed last. */
struct sfs_ns_time {
	u8  dir[SFS_UUID_LEN];	/* sfs_root_parent for the root */
	s64 secs;
	u32 nsec;
};

struct sfs_ns {
	struct sfs_ns_key *removed;
	u32 removed_n, removed_cap;
	struct sfs_ns_key *added;
	u32 added_n, added_cap;
	struct sfs_ns_time *times;
	u32 times_n, times_cap;
};

/* sfs_ns_lookup results. */
#define SFS_NS_NONE    0
#define SFS_NS_ADDED   1
#define SFS_NS_REMOVED 2

void sfs_ns_init(struct sfs_ns *ns);
/* Drop every pending entry (commit consumed them / unmount). */
void sfs_ns_clear(struct sfs_ns *ns);
int sfs_ns_empty(const struct sfs_ns *ns);

/* Record "key is gone" (unlink/rmdir/rename source or replaced target).
 * Also drops a pending `added` entry of the same key. 0 or -ENOMEM. */
int sfs_ns_remove(struct sfs_ns *ns, const u8 *key, u32 len);

/* Record "key now maps to uuid" (rename target). Supersedes a pending
 * removal of the same key. 0 or -ENOMEM. */
int sfs_ns_add(struct sfs_ns *ns, const u8 *key, u32 len,
	       const u8 uuid[SFS_UUID_LEN]);

/* Both in one: `from` is gone, `to` maps to uuid. On -ENOMEM neither. */
int sfs_ns_move(struct sfs_ns *ns, const u8 *from, u32 from_len, const u8 *to,
		u32 to_len, const u8 uuid[SFS_UUID_LEN]);

/* Overlay state of `key`: SFS_NS_ADDED (uuid_out filled if non-NULL),
 * SFS_NS_REMOVED, or SFS_NS_NONE (fall through to the on-disk catalog). */
int sfs_ns_lookup(const struct sfs_ns *ns, const u8 *key, u32 len,
		  u8 uuid_out[SFS_UUID_LEN]);

/* Is `key` in the removed set? (seed filter / readdir skip) */
int sfs_ns_is_removed(const struct sfs_ns *ns, const u8 *key, u32 len);

/* Erase a pending `added` entry without recording a removal (rollback of a
 * half-applied rename). No-op when absent. */
void sfs_ns_forget_added(struct sfs_ns *ns, const u8 *key, u32 len);

/* An entry of `dir` was added or removed at this time. An earlier time than the
 * noted one changes nothing. 0 or -ENOMEM. */
int sfs_ns_touch(struct sfs_ns *ns, const u8 dir[SFS_UUID_LEN], s64 secs,
		 u32 nsec);
/* The noted time of `dir`, or NULL. */
const struct sfs_ns_time *sfs_ns_time_of(const struct sfs_ns *ns,
					 const u8 dir[SFS_UUID_LEN]);

/* Index of the first `added` entry with key >= (pfx,len); entries are
 * sorted, so iterating from here while sfs_ns_added_at(i) still starts
 * with the prefix enumerates every added key under it. */
u32 sfs_ns_added_lower_bound(const struct sfs_ns *ns, const u8 *pfx, u32 len);
static inline const struct sfs_ns_key *sfs_ns_added_at(const struct sfs_ns *ns,
							u32 i)
{
	return i < ns->added_n ? &ns->added[i] : (const struct sfs_ns_key *)0;
}

/* Any added key strictly under prefix (pfx,len)? */
int sfs_ns_added_has_prefix(const struct sfs_ns *ns, const u8 *pfx, u32 len);

/*
 * Commit protocol: the commit deep-copies the live overlay (`snapshot`),
 * seeds the new catalogs from the copy WITHOUT holding the overlay lock,
 * and — only after the header published — erases exactly the consumed
 * entries from the live overlay (`consume`; an added entry or a time is only
 * erased when it is still the same, so ops accepted DURING the commit survive
 * for the next one). A failed commit touches nothing: the overlay simply
 * stays pending.
 */
int sfs_ns_snapshot(struct sfs_ns *dst, const struct sfs_ns *src);
void sfs_ns_consume(struct sfs_ns *ns, const struct sfs_ns *snap);

#endif /* _SFS_NS_H */
