/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs eviction tail — tail blocks, their scan, and the recovery at open
 * (version/store/ EvictedBlock and rebuild_tail, retention.rs
 * scan_eviction_tail).
 *
 * The tail grows DOWNWARD from the end of the usable region (the WAL region if
 * there is one, else the end of the device). An overwrite copies the
 * superseded block there first, sealed as it was. The copy is history and, for
 * an overwrite in place, the undo image: the old bytes come back from it when
 * the header commit never happened.
 *
 *   magic8 ‖ uuid16 ‖ frag u32 ‖ length u32 ‖ old_version u64 ‖ commits u32 ‖
 *   timestamp i64 ‖ inplace_addr u64 ‖ target_commit_seq u64
 *   "b4": ‖ suite u16 ‖ tag (sfs_record_tag_len(suite) bytes)
 *   "b3": ‖ tag16 (zeros: none)          read only, from before v14
 *   "b2": —                              read only, from before v14
 *   ‖ commits × 16 ‖ length bytes ‖ crc32 over everything before it
 *
 * Pure format code: builds in the kernel and the userspace harness alike.
 */
#ifndef _SFS_TAIL_H
#define _SFS_TAIL_H

#include "sfs_format.h"
#include "sfs_trie.h"   /* sfs_block_read_fn */

#define SFS_TAIL_MAGIC_B2 "\x73\x66\x73\x65\x00\x62\x32\x00" /* "sfse\0b2\0" */
#define SFS_TAIL_MAGIC_B3 "\x73\x66\x73\x65\x00\x62\x33\x00" /* "sfse\0b3\0" */
#define SFS_TAIL_MAGIC    "\x73\x66\x73\x65\x00\x62\x34\x00" /* "sfse\0b4\0" */
/* First bytes of a block that was dropped: no tail block, and not zero. */
#define SFS_TAIL_FREED    "\x73\x66\x73\x65\x00\x66\x30\x00" /* "sfse\0f0\0" */
#define SFS_TAIL_FIXED     70u	/* b4, up to the tag */
#define SFS_TAIL_FIXED_B2  68u
#define SFS_TAIL_FIXED_B3  84u

/* Header of a tail block, host-endian. */
struct sfs_tail_hdr {
	u8  uuid[SFS_UUID_LEN];
	u32 frag;
	u32 length;		/* stored bytes of the block */
	u64 old_version;
	u32 ncommits;		/* > 0: a commit pins this version */
	s64 ts;			/* UTC seconds */
	u64 inplace_addr;	/* live slot that was overwritten in place, 0 = none */
	u64 target_commit_seq;	/* commit_seq the overwrite publishes */
	u16 suite;
	u8  tag_len;
	u8  tag[SFS_FRAG_TAG_MAX];
	u32 head_len;		/* offset of the commits */
	u64 total;		/* encoded length with the crc */
};

/* Offset of the stored bytes in a tail block. */
static inline u64 sfs_tail_data_off(const struct sfs_tail_hdr *h)
{
	return h->total - 4 - h->length;
}

/* Parse the header in `b` (at least 128 bytes). -EINVAL: not a tail block. */
int sfs_tail_hdr_parse(const u8 *b, struct sfs_tail_hdr *h);

/*
 * Write the header of a "b4" block and its commits into `b`; fills h->tag_len
 * (from h->suite), h->head_len and h->total first. The caller puts the stored
 * bytes at sfs_tail_data_off() and then calls sfs_tail_seal() for the crc.
 */
u64 sfs_tail_size(const struct sfs_tail_hdr *h);
void sfs_tail_encode_head(u8 *b, struct sfs_tail_hdr *h, const u8 *commits);
void sfs_tail_seal(u8 *b, const struct sfs_tail_hdr *h);

/* A tail block a scan found. */
struct sfs_evb {
	u64 addr;
	u64 total;
	u8  uuid[SFS_UUID_LEN];
	u32 frag;
	u32 length;
	u64 old_version;
	s64 ts;
	u32 ncommits;		/* > 0: pinned, never dropped */
	u64 inplace_addr;
	u64 target_commit_seq;
	u8  drop;		/* sfs_evict_decide(): 1 = drop */
};

struct sfs_evlist {
	struct sfs_evb *v;
	u32 n, cap;
};

void sfs_evlist_free(struct sfs_evlist *l);

/*
 * Append every tail block in [from, cap) to `l`, ascending by address. Every
 * aligned slot is looked at, except in a tail block; one that fails magic, bounds
 * or crc is skipped, and so is one that cannot be read.
 *
 * `heads`: the range is in use (sfs_falloc_tail_used), so that a block begins where
 * the last one ends. Then only the headers are read, up to the first that says
 * nothing. The content is checked when somebody reads it.
 *
 * `should_stop` (may be NULL) is asked once per slot; its non-zero value ends
 * the scan and is returned. Else 0 or -ENOMEM.
 */
int sfs_evict_scan(void *dev, sfs_block_read_fn read, u64 from, u64 cap,
		   int heads, struct sfs_evlist *l,
		   int (*should_stop)(void *ud), void *stop_ud);

/* What recovery needs to write. write pads the last block with zeros. */
struct sfs_tail_io {
	void *dev;
	sfs_block_read_fn read;
	int (*write)(void *dev, u64 addr, const u8 *data, u64 len);
	int (*flush)(void *dev);
	/* Whether the committed head record of b->uuid has b->old_version of
	 * b->frag at b->inplace_addr. NULL: no undo image is expected. */
	int (*names)(void *ctx, const struct sfs_evb *b);
	void *ctx;
};

/*
 * Bring the container to the state its active header describes: put back what
 * an overwrite in place changed whose commit never happened, and erase the
 * tail blocks of such a session. `h` is the active header, `frontier` the end
 * of its forward region, `dev_len` the size of the device.
 *
 * Only what the committed head of a unit names is put back (io->names). The scan
 * goes through blocks no commit names, and without encryption these can hold a file
 * that holds a container: its undo images are not ours.
 *
 * With a usable h->tail_low and nothing below it this reads the tail once;
 * without, or with leftovers of a crash, it scans from the frontier.
 *
 * On success `blocks` (zeroed by the caller) has the committed tail blocks and
 * *tail_low the lowest of them, or the upper end of the tail for none.
 * *undone counts the slots put back. io->write == NULL: nothing may be
 * written; -EROFS if something would have to be.
 */
int sfs_tail_recover(const struct sfs_tail_io *io, const struct sfs_header *h,
		     u64 frontier, u64 dev_len, struct sfs_evlist *blocks,
		     u64 *tail_low, u32 *undone);

#endif /* _SFS_TAIL_H */
