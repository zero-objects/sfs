/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs defrag: moves the content of units into the gaps below it (Rust:
 * version/store/defrag.rs).
 *
 * First every block nothing names becomes free (sfs_space.h). Then, for every
 * unit with a path: each whole-block fragment goes to the first gap that is
 * large enough, if that lies below its place. The bytes are copied as they are
 * (the seal binds uuid, fragment and version, not the address), and the record
 * is written again with the new places and the same version and signature.
 *
 * Older records and pins stay as they are: they name a fragment by its version,
 * and a reader looks for that in the head first. Rust does the same in `gc`,
 * not in `defrag`. A unit in conflict is left alone, and so is a packed
 * fragment, which shares its block.
 *
 * With `room` the pass is another one: it clears the end of the forward region,
 * until that many bytes are free before the tail, or as many as the gaps below
 * take. All that lies there moves, also packed fragments, records, metadata and
 * catalog nodes, and nothing else does. The caller looks for the free blocks
 * again after the commit; only that lowers the frontier.
 *
 * Rust commits after every unit; the driver commits once at the end. The old
 * places are given back with that commit, so a crash leaves the old layout or
 * the new one.
 *
 * Pure portable code (kernel + userspace harness). The caller provides
 * locking and the header commit of io->id_root.
 */
#ifndef _SFS_DEFRAG_H
#define _SFS_DEFRAG_H

#include "sfs_format.h"
#include "sfs_cow.h"
#include "sfs_catalog.h"
#include "sfs_falloc.h"
#include "sfs_space.h"

struct sfs_defrag_report {
	u64 units_moved;
	u64 blocks_moved;
	u64 bytes_moved;	/* stored lengths of what was moved */
	u64 bytes_freed;	/* blocks given back */
};

struct sfs_defrag_io {
	const struct sfs_cow_io *cow;	/* needs retire_block */
	struct sfs_catcow_io *cat;	/* id catalog */
	struct sfs_falloc *fa;		/* the allocator behind cow->alloc */
	const struct sfs_header *hdr;	/* for the blobs it names */
	u64 key_root;			/* in/out, as id_root */
	u64 id_root;
	u64 room;			/* 0: move content into gaps */
	/* Optional: a unit has a new head record. */
	int (*unit_moved)(void *ud, const u8 uuid[16], u64 new_head);
	void *ud;
};

/* On success io->key_root and io->id_root hold the roots to commit, those they
 * had when nothing moved. */
int sfs_defrag_run(struct sfs_defrag_io *io, struct sfs_defrag_report *rep);

#endif /* _SFS_DEFRAG_H */
