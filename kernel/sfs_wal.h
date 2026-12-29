/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs WAL: its records, replay and checkpoint (wal.rs, version/store/wal.rs
 * replay_wal, checkpoint_inner). The Rust engine writes them (write_async), and
 * the driver for an fsync (sfs_log.c); what a crash left is folded into the units
 * with the first commit.
 *
 * Record, little-endian:
 *   magic8 "sfsw\0r2\0" ‖ seq u64 ‖ uuid16 ‖ logical_offset u64 ‖
 *   plaintext_len u32 ‖ ciphertext_len u32 ‖ suite u16 ‖
 *   crc32 (over all before it and the ciphertext) ‖ ciphertext
 * "sfsw\0r1\0", from before v14, has no suite field; its suite is the content
 * suite of the header.
 *
 * The ciphertext is the whole sealed form under the root key and the context
 * {uuid, frag = u32::MAX, version = seq, key_epoch}: with suite 4 the bytes and
 * then nonce12 ‖ tag16. plaintext_len is the logical length; padding of a suite
 * minimum is cut off.
 *
 * Scan: records from the start of the region. No magic is the clean end; a
 * record that is cut short or fails its crc ends the scan, it and what follows
 * was never acknowledged. So does a number that is not above the one before: it
 * is of an earlier use of the region. Records with seq <= wal_applied_seq are
 * skipped.
 *
 * Replay keeps the writes of a unit in the order they were made; where they
 * overlap, the later one wins.
 *
 * Pure portable code (kernel + userspace harness).
 */
#ifndef _SFS_WAL_H
#define _SFS_WAL_H

#include "sfs_format.h"
#include "sfs_crypto.h"
#include "sfs_trie.h"   /* sfs_block_read_fn */
#include "sfs_cow.h"    /* checkpoint fold */

/* Reserved WAL region size (store/wal.rs WAL_REGION_SIZE). */
#define SFS_WAL_REGION_SIZE (8ULL * 1024 * 1024)

#define SFS_WAL_HEADER_LEN_R1 48	/* magic..ciphertext_len */
#define SFS_WAL_HEADER_LEN    50	/* + suite */
#define SFS_WAL_PREFIX_LEN    54	/* + crc32 */

/* The first number of a session is this much above the last one that is known, more
 * than the region has records: what a crash left behind a torn record never goes on
 * from a new one (store/wal.rs SEQ_GAP). */
#define SFS_WAL_SEQ_GAP       (1ULL << 20)

/* The length of the record for `len` bytes, or 0 for a suite that is not
 * written. */
u64 sfs_wal_record_len(u16 suite, u32 len);

/*
 * Make the record at `rec` of the plaintext at rec + SFS_WAL_PREFIX_LEN; there is
 * room for sfs_wal_record_len() bytes. `suite`: sfs_write_suite().
 */
int sfs_wal_encode(struct sfs_crypto *c, u16 suite, const u8 uuid[16], u64 seq,
		   u64 off, u32 len, u8 *rec);

/* One replayed write of a unit (plaintext). Owned by the overlay. */
struct sfs_wal_write {
	u64 off;
	u32 len;
	u8 *data;
};

/* All pending writes of one unit, in the order they were made. */
struct sfs_wal_unit {
	u8 uuid[SFS_UUID_LEN];
	struct sfs_wal_write *w;
	u32 n, cap;
};

struct sfs_wal_overlay {
	struct sfs_wal_unit *u;
	u32 n, cap;
	u64 max_seq;   /* highest replayed seq (the checkpoint publishes it) */
	u32 nrec;      /* replayed record count (diagnostics) */
};

/*
 * Scan the region at region_start for records with seq > applied_seq, open each
 * and build the overlay. `ov` must be zeroed; free with sfs_wal_overlay_free.
 * An empty region gives an empty overlay. A record that is whole but does not
 * open is damage, not an end: the crypto error is returned.
 */
int sfs_wal_replay(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		   u64 region_start, u64 dev_len, u64 applied_seq,
		   struct sfs_wal_overlay *ov);

void sfs_wal_overlay_free(struct sfs_wal_overlay *ov);

/* The unit's overlay entry, or NULL. */
const struct sfs_wal_unit *sfs_wal_overlay_unit(const struct sfs_wal_overlay *ov,
						const u8 uuid[16]);

/* End of the furthest write (0: none). A write past the end of the content
 * makes the unit longer. */
u64 sfs_wal_unit_max_end(const struct sfs_wal_unit *u);

/*
 * Apply the writes to `buf`, which holds the bytes [read_off, read_off +
 * read_len). NULL-safe on u.
 */
void sfs_wal_apply(const struct sfs_wal_unit *u, u8 *buf, u64 read_off,
		   u64 read_len);

/*
 * Fold the writes of one unit into its content: one new record behind the one
 * at head_addr, changed now. The caller puts *rec_addr into the id catalog and
 * commits the header with wal_applied_seq = max_seq in the same step.
 */
int sfs_wal_checkpoint_unit(const struct sfs_cow_io *io,
			    const struct sfs_wal_unit *u, u64 head_addr,
			    u64 *rec_addr);

#endif /* _SFS_WAL_H */
