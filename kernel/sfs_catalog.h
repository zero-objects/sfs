/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs catalog-trie WRITER — path copy-on-write (catalog/trie.rs put, remove,
 * compact, build). Only the nodes on the way to the change are rewritten as
 * fresh node pairs (backup first), everything else is referenced; the new root
 * is returned for the header commit. Superseded pairs are reported via
 * `retire`.
 *
 * One source of truth for the kernel commit path, defrag and the userspace
 * tools. Depends on the format headers only; storage and allocation are the
 * caller's.
 */
#ifndef _SFS_CATALOG_H
#define _SFS_CATALOG_H

#include "sfs_format.h"
#include "sfs_crypto.h"
#include "sfs_trie.h"   /* sfs_block_read_fn */

struct sfs_catcow_io {
	void *dev;
	sfs_block_read_fn read;
	struct sfs_crypto *crypto;
	/* CatalogHead allocation of one 8 KiB node pair (0 = ENOSPC). */
	u64 (*alloc)(void *dev, u64 len);
	/* Write one finished 4096-byte node block at `addr`. */
	int (*emit)(void *dev, u64 addr, const u8 *blk);
	/* Superseded node pair at `addr` (SFS_TRIE_PAIR_SIZE). May be NULL. */
	void (*retire)(void *dev, u64 addr);
	/* Instrumentation: logical node pairs written (verification gates
	 * assert O(depth) per operation). Caller may reset/read at will. */
	u64 nodes_written;
};

/*
 * Insert/update key → val. root == 0 is the empty trie. On success
 * *new_root holds the root's primary address: a fresh pair, or `root` when the
 * key had this value already (then nothing is written). Returns 0,
 * -ENAMETOOLONG/-EINVAL (bounds), -ENOSPC, -ENOMEM, -EBADMSG/-EUCLEAN
 * (corrupt node on the path) or an emit/crypto error.
 */
int sfs_catcow_put(struct sfs_catcow_io *io, u64 root,
		   const u8 *key, u32 klen, const u8 *val, u32 vlen,
		   u64 *new_root);

/*
 * Remove `key`. *removed = 1 and *new_root = fresh root when it existed;
 * *removed = 0 and *new_root = root (untouched, nothing written) when
 * absent. Same error set as put.
 */
int sfs_catcow_remove(struct sfs_catcow_io *io, u64 root,
		      const u8 *key, u32 klen, u64 *new_root, int *removed);

/*
 * Copy every node inside [from, to) to a newly allocated pair, and the nodes
 * above it; the content stays. *new_root = root when no node lies there.
 */
int sfs_catcow_compact(struct sfs_catcow_io *io, u64 root, u64 from, u64 to,
		       u64 *new_root);

/* A key and its value; the bytes are borrowed. */
struct sfs_cat_entry {
	const u8 *key, *val;
	u32 klen, vlen;
};

/* A trie of `n` entries, keys strictly ascending (whole-container writers). */
int sfs_catcow_build(struct sfs_catcow_io *io, const struct sfs_cat_entry *v,
		     u32 n, u64 *root);

#endif /* _SFS_CATALOG_H */
