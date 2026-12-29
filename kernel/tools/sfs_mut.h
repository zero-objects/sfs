/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs_mut — changes to a container next to a model of what it must hold.
 *
 * The operations go through the portable code of the module (sfs_ct.h). All
 * operations between two publishes become ONE commit, as in the commit window
 * of a mount: content is folded per unit, names go into an sfs_ns overlay, and
 * one header commit makes all of it visible.
 *
 * The model is a list of units with their names, bytes and attributes. Before a
 * publish the names a mount would show (committed keys and overlay) must equal
 * it; afterwards the committed container must, and ct_check() must find
 * nothing. A test that only looks after a remount misses errors in the overlay.
 *
 * Two sources of operations use this: a script (roundtrip.sh) and a random
 * number generator (sfs_fuzz.c).
 */
#ifndef _SFS_MUT_H
#define _SFS_MUT_H

#include <stdio.h>
#include "sfs_ct.h"

#define SFS_MUT_MAXPATH 240

enum sfs_mut_kind {
	SFS_MK_FILE = 0,
	SFS_MK_DIR = 1,
	SFS_MK_SYMLINK = 2,
};

struct sfs_mut_unit {
	u8 uuid[16];
	enum sfs_mut_kind kind;
	char (*names)[SFS_MUT_MAXPATH];
	u32 nnames;		/* 0: removed */
	u32 mode, uid, gid;
	s64 mtime;
	u32 mtime_nsec;
	int attr_known;		/* the unit has a metadata stream */
	s64 ec_secs;		/* directory: its entries changed then */
	u32 ec_nsec;
	u8 *bytes;		/* content, or the target of a symlink */
	u64 len;

	u64 head;		/* committed record, 0 for none */
	int dirty_content, dirty_meta;
	u64 min_size;		/* the smallest size since the last commit */
	struct sfs_extents written;	/* bytes written since then */
};

struct sfs_mut {
	struct ct c;
	const char *path;
	const char *seed;
	struct sfs_mut_unit **units;
	u32 nunits, units_cap;
	int pending;		/* operations that are not committed */
	char *committed;	/* the model at the last commit, as text */
	u64 ops;		/* clock of the operations */
	u64 publishes;
	u64 crashes, undone;
	int fail;
	int verbose;
};

/* Open a container, changed in place. `grow_mib`: room to add first. `seed`:
 * for a signed container. 0 or a negative errno. */
int sfs_mut_open(struct sfs_mut *m, const char *path, u64 grow_mib,
		 const char *seed);
void sfs_mut_close(struct sfs_mut *m);

/*
 * Operations. 0 or a negative errno; -ENOENT, -EEXIST, -ENOTDIR, -EISDIR,
 * -ENOTEMPTY, -EINVAL and -ENAMETOOLONG are what a file system answers, and
 * then nothing changed.
 */
int sfs_mut_create(struct sfs_mut *m, const char *path, u64 len, u32 seed);
int sfs_mut_write(struct sfs_mut *m, const char *path, u64 off, u64 len,
		  u32 seed);
int sfs_mut_truncate(struct sfs_mut *m, const char *path, u64 size);
int sfs_mut_extend(struct sfs_mut *m, const char *path, u64 size);
int sfs_mut_unlink(struct sfs_mut *m, const char *path);
int sfs_mut_rename(struct sfs_mut *m, const char *from, const char *to);
int sfs_mut_link(struct sfs_mut *m, const char *from, const char *to);
int sfs_mut_mkdir(struct sfs_mut *m, const char *path);
int sfs_mut_symlink(struct sfs_mut *m, const char *path, const char *target);
int sfs_mut_chmod(struct sfs_mut *m, const char *path, u32 mode);

/* Commit, with the checks above. -ENOSPC leaves the window open. */
int sfs_mut_publish(struct sfs_mut *m);
/* Commit, but the power goes after `writes` more writes. The container is
 * opened again and must hold the state of this commit or the last one. */
int sfs_mut_crash(struct sfs_mut *m, u64 writes);
/* Close it as at an unmount (with the free list) and open it again. */
int sfs_mut_reopen(struct sfs_mut *m);

/* Maintenance, after a publish. The content stays the same. `age`: seconds the
 * clock of the retention is ahead; `keep`: bytes of history to keep at most, 0
 * for as many as the strategy says. */
int sfs_mut_evict(struct sfs_mut *m, u64 age, u64 keep);
/* `rep` (may be NULL): what the pass did. */
int sfs_mut_defrag(struct sfs_mut *m, struct sfs_defrag_report *rep);
/* What lies at the end goes into the gaps, until `room` bytes are free before
 * the tail. */
int sfs_mut_sink(struct sfs_mut *m, u64 room, struct sfs_defrag_report *rep);
/* Overwrites what a mount would discard. */
int sfs_mut_trim(struct sfs_mut *m, u64 *bytes);

/* Compare the committed container with the model. 0, or sets m->fail. */
int sfs_mut_verify_committed(struct sfs_mut *m);

/* Describe the committed state for sfs_verify and for sfs_cowcheck.sh. */
int sfs_mut_emit_manifest(struct sfs_mut *m, const char *path);
int sfs_mut_emit_expect(struct sfs_mut *m, const char *path);

/* One operation per line, '#' for a comment. */
int sfs_mut_run_script(struct sfs_mut *m, FILE *script);

struct sfs_mut_unit *sfs_mut_find(struct sfs_mut *m, const char *path);

#endif /* _SFS_MUT_H */
