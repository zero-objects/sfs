/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs free space: which blocks of the forward region are in use, and the list
 * of free extents a session leaves for the next one (version/store/gc.rs
 * forward_live, save_free_list, load_free_list).
 *
 * The allocator's free lists live in memory. After a clean unmount the next
 * mount takes them from the list behind the frontier, and with them which parts of
 * the eviction tail are in use. The list is bound to the header it was written for,
 * so any later commit makes it void; the first transaction erases it before it
 * writes anything (sfs_space_void). Without a list the tail is read, all of it, and
 * the catalogs are walked.
 *
 * In use are: the nodes of both catalogs, the head record of every unit (also
 * of a removed one, and of a concurrent strain) with its blocks, the older
 * records with their metadata, the key ring and the Writer-Set. The fragments
 * an older record names are NOT: a replaced version is read from the eviction
 * tail, and its slot may hold other bytes by now.
 *
 * Pure portable code; the caller provides locking.
 */
#ifndef _SFS_SPACE_H
#define _SFS_SPACE_H

#include "sfs_format.h"
#include "sfs_crypto.h"
#include "sfs_falloc.h"
#include "sfs_tail.h"
#include "sfs_trie.h"   /* sfs_block_read_fn */

struct sfs_space {
	void *dev;
	sfs_block_read_fn read;
	struct sfs_crypto *crypto;
	const struct sfs_header *hdr;	/* for the blobs it names */
	u64 key_root;			/* current roots */
	u64 id_root;
};

#define SFS_LIST_NONE 0
#define SFS_LIST_SOME 1		/* there are gaps that are not on it */
#define SFS_LIST_ALL  2

/*
 * Set `fa` up from what is committed: at the open, and after a commit that
 * failed. The latter is not optional. The commit may have overwritten slots of
 * the committed state, and the next one that succeeds would make their undo
 * images history: sfs_tail_recover() puts them back now (`undone`: how many).
 *
 * `fa` begins anew: the bounds of the header, the gaps of the tail, and those of
 * the forward region if there is a list for `body`, else none (*listed:
 * SFS_LIST_*). With a list there is no commit to take back, and the tail is not
 * read. A list that does not read is an error if io->write is set. On an error
 * nothing may be written any more.
 */
int sfs_space_open(const struct sfs_space *s, const struct sfs_tail_io *io,
		   const u8 body[SFS_HEADER_BODY_LEN], u64 dev_len,
		   struct sfs_falloc *fa, u32 *undone, int *listed);

/*
 * Walk the container and give every gap to `fa`: replaces its forward free
 * lists and lowers its frontier to the end of what is in use. What waits for a
 * header commit counts as in use. Nothing may be allocated that no root names
 * yet. On an error `fa` is as before.
 */
int sfs_space_rebuild(const struct sfs_space *s, struct sfs_falloc *fa);

/* The tail as sfs_tail_recover() found it: `blocks` lie in [fa->cap, end), what
 * is between them is free for new tail blocks. */
void sfs_space_tail(struct sfs_falloc *fa, const struct sfs_evlist *blocks,
		    u64 end);

/*
 * Write what `fa` knows behind the frontier of the active header, whose verbatim
 * body is `body`; `all`: it knows every gap. Returns the number of entries written:
 * 0 when there is nothing to keep or no room for it. The caller must not commit
 * afterwards.
 */
int sfs_space_save(const struct sfs_space *s,
		   const u8 body[SFS_HEADER_BODY_LEN], u64 dev_len,
		   const struct sfs_falloc *fa, int all,
		   int (*write)(void *dev, u64 addr, const u8 *data, u64 len));

/*
 * Erase the list sfs_space_open() took over, before the first change since. The
 * header it belongs to stays until the commit: after a crash in between the list
 * would name the blocks of this session in the tail as free space, and the undo
 * images among them would be lost.
 */
int sfs_space_void(const struct sfs_space *s,
		   int (*write)(void *dev, u64 addr, const u8 *data, u64 len),
		   int (*flush)(void *dev));

#endif /* _SFS_SPACE_H */
