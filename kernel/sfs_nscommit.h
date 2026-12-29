/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs namespace commit: folds the overlay (sfs_ns.h) into the container
 * (version/store/binding.rs entry_for_key, change_names, ensure_dir_path,
 * stage_dir_times).
 *
 * The key catalog maps paths to uuids; what is signed and synced is the binding
 * in the record of a unit, a set of (uuid of the directory, name). A commit
 * therefore does, in this order:
 *
 *   sfs_nscommit_begin   the keys; directories nobody created get their unit;
 *                        for every unit whose set of names differs then: its
 *                        new binding. The children of a renamed directory keep
 *                        theirs, because the uuid of the directory stays.
 *   the changed units    the caller writes them, with the binding of
 *                        sfs_nscommit_take() in the same record.
 *   sfs_nscommit_finish  a record for every other unit with a new binding, a
 *                        tombstone key for a unit without names, and the time
 *                        in the record of every directory with changed entries.
 *
 * Nothing is reachable before the header commit of the two roots.
 *
 * Two replicas may have made a directory each at one path, and a sync found
 * them alike (binding.rs MERGED_PREFIX): one has the path, the other a key
 * under ".sfs/merged/". They are one directory. A rename or a removal here
 * applies to both, and so do new attributes (sfs_nscommit_set_attr).
 *
 * Pure portable code (kernel + userspace harness); the caller provides
 * locking.
 */
#ifndef _SFS_NSCOMMIT_H
#define _SFS_NSCOMMIT_H

#include "sfs_format.h"
#include "sfs_binding.h"
#include "sfs_catalog.h"
#include "sfs_cow.h"
#include "sfs_ns.h"

/* A unit whose names change. */
struct sfs_nschange {
	u8  uuid[SFS_UUID_LEN];
	u8 *binding;		/* the new one */
	u32 binding_len;
	u32 op, nops;		/* its range in sfs_nscommit.ops */
	u8  taken;
	u8  was_removed;	/* it was a tombstone */
};

struct sfs_nsop;

/* A directory that is one with the one at its path. */
struct sfs_merged {
	u8 uuid[SFS_UUID_LEN];
	u8 holder[SFS_UUID_LEN];	/* the unit that has the path */
};

/* All of them in the committed container; *v: sfs_free. */
int sfs_merged_load(const struct sfs_cow_io *cow,
		    const struct sfs_catcow_io *cat, u64 key_root, u64 id_root,
		    struct sfs_merged **v, u32 *n);

struct sfs_nscommit {
	/* Set by the caller. */
	const struct sfs_cow_io *cow;
	struct sfs_catcow_io *cat;	/* both catalogs */
	const struct sfs_ns *ns;	/* must not change until the end */
	u16 alias;			/* of the local replica */
	s64 now;			/* time for directories made here */
	u32 now_nsec;
	u64 key_root, id_root;		/* in: committed; out: new */
	/* Optional: `uuid` has a new head record, not committed yet. */
	int (*moved)(void *ud, const u8 uuid[16], u64 head);
	void *ud;

	/* Private. */
	struct sfs_nsop *ops;
	u32 nops, ops_cap;
	struct sfs_nschange *ch;
	u32 nch;
	struct sfs_ns times;		/* only its times */
	struct sfs_merged *merged;
	u32 nmerged;
	/* Out: units that have lost their last name. */
	u32 nremoved;
};

int sfs_nscommit_begin(struct sfs_nscommit *c);

/*
 * The new binding of `uuid`, if it changes: *binding stays valid until
 * sfs_nscommit_free(), and the caller's record must hold it. NULL otherwise.
 */
void sfs_nscommit_take(struct sfs_nscommit *c, const u8 uuid[16],
		       const u8 **binding, u32 *len);
/* When the entries of directory `uuid` changed; for sfs_cow_change. */
void sfs_nscommit_dir_time(const struct sfs_nscommit *c, const u8 uuid[16],
			   struct sfs_cow_change *ch);

/*
 * The caller writes these attributes to directory `uuid`: write them to the
 * directories that are one with it as well. Before sfs_nscommit_finish().
 */
int sfs_nscommit_set_attr(struct sfs_nscommit *c, const u8 uuid[16],
			  const u8 *attr, u32 attr_len);

/* The unit with the attributes and times of the root directory; made here if
 * there is none yet. */
int sfs_nscommit_root_unit(struct sfs_nscommit *c, u8 uuid[SFS_UUID_LEN]);

int sfs_nscommit_finish(struct sfs_nscommit *c);

/* On success and on error. */
void sfs_nscommit_free(struct sfs_nscommit *c);

#endif /* _SFS_NSCOMMIT_H */
