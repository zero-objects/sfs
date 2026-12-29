/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs copy-on-write core: a successor record for a changed unit
 * (version/store/write.rs stage_write_rec, stage_rechunk, truncate, extend,
 * write_meta, write_binding_record).
 *
 * Model (D-17): the head of a unit stays contiguous, history goes to the
 * eviction tail. A fragment that is replaced or cut off is first copied to the
 * tail as it is stored (sfs_tail.h). Then
 *   - a whole block of the same size is overwritten in place. The copy is the
 *     undo image: one flush makes all copies durable, only then the slots are
 *     written (cow_apply_inplace);
 *   - every other fragment gets a new place, and the old block is given back
 *     with the header commit (retire_block). A packed fragment shares its block
 *     and is never overwritten in place or given back alone.
 *
 * One call is one version: ONE bump of the version vector, and every fragment
 * it seals carries that dot. The commit window of the mount folds all writes,
 * truncates and extends since the last commit into one call:
 *
 *   final_size — size at the commit. Fragments nobody wrote are holes.
 *   min_size   — the smallest size in between (a truncate). What the old
 *                content had at or beyond it reads as zeros.
 *   dirty[]    — the fragments that were written, each with its complete new
 *                plaintext.
 *
 * The last fragment is sealed again under the new dot whenever the size
 * changed, also for a cut on a fragment boundary and for an extension by a
 * hole: a commit names the content of a unit by its largest fragment version,
 * so two sizes must not share one.
 *
 * Pure format code: builds in the kernel and in the userspace harness.
 */
#ifndef _SFS_COW_H
#define _SFS_COW_H

#include "sfs_format.h"
#include "sfs_binding.h"
#include "sfs_crypto.h"
#include "sfs_record.h"
#include "sfs_trie.h"   /* sfs_block_read_fn */

/*
 * Numbers of the records of one header commit (unit.rs Written). Every record
 * gets the next one, also after a commit that failed, so two different records
 * never have the same number. One per container and session, zeroed at open.
 */
struct sfs_written {
	u64 commit;
	u32 number;
};

/*
 * Storage and allocation. All addresses are absolute container byte offsets,
 * aligned to BASE_BLOCK unless said otherwise. Optional members may be NULL.
 *
 *   read       — one BASE_BLOCK.
 *   write      — `len` bytes at `addr`, the last block padded with zeros.
 *   alloc      — forward allocation of whole blocks; 0 on ENOSPC.
 *   alloc_tail — eviction tail (grows downward); 0 when it meets the frontier.
 *   alloc_packed, write_packed — optional: `len` (< BASE_BLOCK) bytes inside a
 *                block shared with others of the same kind (SFS_PACK_*); write_packed leaves the rest of the block alone.
 *                Without them every fragment takes whole blocks.
 *   write_content, read_bulk — optional: the same transfers as write/read in
 *                one large I/O, for content.
 *   now        — UTC seconds, for a tail copy whose write time is unknown.
 *   flush      — durability barrier before slots are overwritten in place.
 *   seal_many  — optional: sfs_cow_seal_one() for `n` fragments of a unit, in
 *                any order or at once.
 *   retire_block — optional: give the block back with the next header commit
 *                that succeeds; `len` below BASE_BLOCK: a part of a shared
 *                block, which is free with its last part. Without it the space stays allocated until the
 *                container is opened again.
 */
struct sfs_cow_seal;
struct sfs_cow_io {
	void *dev;
	sfs_block_read_fn read;
	int (*write)(void *dev, u64 addr, const u8 *data, u64 len);
	u64 (*alloc)(void *dev, u64 len);
	u64 (*alloc_tail)(void *dev, u64 len);
	u64 (*alloc_packed)(void *dev, u64 len, int what);
	/* Optional: undoes an alloc() of this commit that nothing was written
	 * to. */
	void (*give_back)(void *dev, u64 addr, u64 len);
	int (*write_packed)(void *dev, u64 addr, const u8 *data, u64 len);
	int (*write_content)(void *dev, u64 addr, const u8 *data, u64 len);
	int (*read_bulk)(void *dev, u64 addr, u8 *buf, u64 len);
	s64 (*now)(void *dev);
	int (*flush)(void *dev);
	int (*seal_many)(void *dev, const u8 uuid[16], u64 version,
			 struct sfs_cow_seal *v, u32 n);
	void (*retire_block)(void *dev, u64 addr, u64 len);
	struct sfs_crypto *crypto;
	struct sfs_written *written;
	u64 commit_seq;		/* of the active header; what is written here
				 * goes live with commit_seq + 1 */
	u8 pad_blocks;		/* header.pad_blocks (D-11): seal full fragments */
	u8 has_commits;		/* header.commit_head is set */
	u8 drop_old;		/* a replaced version goes to the tail only if a
				 * commit pins it: there is no room for more */
	u8 max_exp;		/* no larger fragments than this; 0: as large as
				 * the size of the file wants them */
	/*
	 * Optional: the names the key catalog gives a unit without a binding (a
	 * record from before v14). `out` is empty; the name bytes must stay
	 * valid until the call that asked returns.
	 */
	int (*names)(void *dev, const u8 uuid[16], struct sfs_names *out);
};

/* A fragment to seal: `len` bytes of `plain` into `sealed`; fills f except its
 * address. */
struct sfs_cow_seal {
	u32 frag;
	u32 len;
	u8 *plain;
	u8 *sealed;
	struct sfs_frag f;
};
int sfs_cow_seal_one(struct sfs_crypto *c, const u8 uuid[16], u64 version,
		     struct sfs_cow_seal *q);

/* A written fragment. `plain` holds min(fragsize, final_size - frag*fragsize)
 * bytes at least; NULL: sfs_cow_change.plain has them. `ts` is when the block
 * that is stored now was written, 0 for unknown. */
struct sfs_cow_frag {
	u32 frag;
	const u8 *plain;
	s64 ts;
};

/* A change of one unit. */
struct sfs_cow_change {
	const u8 *uuid;
	u16 alias;		/* replica that makes the change */
	u64 head;		/* its record, 0 for a new unit */

	/* Content; sfs_cow_commit_unit() only. */
	u64 final_size;
	u64 min_size;
	const struct sfs_cow_frag *dirty;	/* ascending by frag */
	u32 ndirty;
	/* Optional: the first `len` bytes of written fragment `frag`, asked for
	 * once and right before they are needed. */
	int (*plain)(void *ud, u32 frag, u8 *out, u32 len);
	void *plain_ud;

	/* Attributes (sfs_attr_encode…), NULL: as they are. */
	const u8 *attr;
	u32 attr_len;
	/* Names (sfs_binding_encode), NULL: as they are. No names: the unit is
	 * removed, and the record says since when. */
	const u8 *binding;
	u32 binding_len;
	/* A directory: its entries changed at this time as well, which spares
	 * the sfs_cow_set_entries_changed() for it. */
	u8 has_ec;
	s64 ec_secs;
	u32 ec_nsec;
};

/* What a fragment takes in the record: place, version, tag, MAC. At most, about. */
#define SFS_COW_FRAG_COST 80
#define SFS_COW_RECORD_COST(nfrags) ((u64)(nfrags) * SFS_COW_FRAG_COST + 1024)

/* The fragment size of a new file of `size` bytes. An old one is cut again when
 * its fragments are smaller. */
static inline u8 sfs_cow_fragsize_exp(const struct sfs_cow_io *io, u64 size)
{
	u8 exp = sfs_derive_fragsize_exp(size);

	return io->max_exp && exp > io->max_exp ? io->max_exp : exp;
}

/*
 * Write a record for the changed content (and attributes and names) of a unit.
 * With head == 0 the unit is new; binding is then required.
 *
 * Nothing is reachable before the caller puts *rec_addr into the id catalog
 * and commits the header. 0, -ENOSPC, -EFBIG (longer than SFS_MAX_UNIT_SIZE,
 * or the record longer than a reader takes), -EUCLEAN, -EKEYREJECTED (signed container without a key),
 * -EINVAL, or an I/O or crypto error.
 */
int sfs_cow_commit_unit(const struct sfs_cow_io *io,
			const struct sfs_cow_change *ch, u64 *rec_addr);

/*
 * The same for a change of attributes and/or names only; the content stays.
 * With head == 0 this makes a directory, without attributes if attr is NULL.
 */
int sfs_cow_commit_local(const struct sfs_cow_io *io,
			 const struct sfs_cow_change *ch, u64 *rec_addr);

/* Load, open and check the record at `addr`. Release it with
 * sfs_record_free(). */
int sfs_cow_load_record(const struct sfs_cow_io *io, u64 addr,
			struct sfs_record *out);

/*
 * Write `rec` to a new place, numbered for the next header commit.
 * SFS_COW_FRESH: a new version, signed here. SFS_COW_PRESERVE: only the local
 * part changed (places, parent, entries_changed); form and signature stay.
 */
#define SFS_COW_PRESERVE 0
#define SFS_COW_FRESH    1
int sfs_cow_put_record(const struct sfs_cow_io *io, struct sfs_record *rec,
		       int fresh, u64 *addr);

/*
 * Content as it is stored, `len` bytes at a block; `buf` has room up to the end
 * of the last one. It goes around the buffer cache, where there is one: read()
 * and write() are for metadata, and a block must not be used both ways.
 */
int sfs_cow_read_content(const struct sfs_cow_io *io, u64 addr, u8 *buf,
			 u64 len);
/* The stored bytes of a fragment: *data points into the fresh buffer *buf. A
 * packed fragment starts anywhere in its block, so the block is read whole. */
int sfs_cow_read_stored(const struct sfs_cow_io *io, u64 addr, u32 len,
			u8 **buf, const u8 **data);
int sfs_cow_write_content(const struct sfs_cow_io *io, u64 addr, const u8 *data,
			  u64 len);

/* Give back the block(s) of the record at `addr` with the header commit. */
int sfs_cow_retire_record(const struct sfs_cow_io *io, u64 addr);

/*
 * Bring a record from before v14 into the v14 form: a MAC for every fragment
 * (read from its blocks; `content` == 0 leaves the content alone, for a caller
 * that drops it) and the binding. No-op for a v14 record.
 */
int sfs_cow_lift(const struct sfs_cow_io *io, struct sfs_record *rec,
		 int content);

/*
 * Read and open content fragment `frag` of `rec` into `plain` (room for a full
 * fragment). Holes and what a short fragment lacks read as zeros; *plain_len is
 * the logical length.
 */
int sfs_cow_read_frag(const struct sfs_cow_io *io, const struct sfs_record *rec,
		      u32 frag, u8 *plain, u32 *plain_len);

/*
 * Set when the entries of the directory at `head` changed, in its place (no new
 * version, no parent): stage_dir_times. *rec_addr = head when there is nothing
 * to do (a later time is there, or it is no directory).
 */
int sfs_cow_set_entries_changed(const struct sfs_cow_io *io, u64 head,
				s64 secs, u32 nsec, u64 *rec_addr);

/* Room for `len` bytes of content: write them packed or in whole blocks. */
int sfs_cow_place(const struct sfs_cow_io *io, const u8 *data, u32 len,
		  u64 *addr);

/* ── Written-extent tracking (holes in the fresh-file writer) ────
 *
 * A FRESH (never-committed) file stages buffer-all; a seek past EOF used to
 * materialise real zeros. The writer now records the byte ranges actually
 * WRITTEN as a sorted list of disjoint [start, end) extents (merged on
 * insert — the sequential-append common case just extends the last one), and
 * the commit emits a {ver 0, addr 0, len 0} hole sentinel for every fragment
 * that intersects NO extent (fragments straddling a gap boundary keep their
 * real zeros — hole granularity is the fragment, per plan item 3.4).
 * Chosen structure: sorted array + binary search; simplest correct form, and
 * the write patterns that matter (sequential, few sparse regions) keep it at
 * a handful of entries. Random 4-KiB writers over a FRESH file degrade to
 * O(n) memmove per insert — committed files (the fio case) never use this,
 * they stage per-fragment via w_cow.
 */
struct sfs_ext {
	u64 start, end;
};

struct sfs_extents {
	u32 n, cap;
	struct sfs_ext *v;
};

/* Record [start, end) as written (merge-insert). 0 or -ENOMEM. */
int sfs_extents_add(struct sfs_extents *x, u64 start, u64 end);
/* Truncate: forget written ranges at/after `size`. */
void sfs_extents_clamp(struct sfs_extents *x, u64 size);
/* Does any written byte fall inside [start, end)? */
int sfs_extents_intersects(const struct sfs_extents *x, u64 start, u64 end);
void sfs_extents_free(struct sfs_extents *x);

#endif /* _SFS_COW_H */
