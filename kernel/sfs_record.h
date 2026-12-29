/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs UnitRecord — reader and writer (crates/sfs-core/src/unit.rs).
 *
 * One type for both directions: a writer takes the record it read, replaces
 * fields and encodes it. Two layouts are read, one is written:
 *   "sfsu\0r2\0"  format v14 (sfs_format.h);
 *   "sfsu\0r1\0"  records written before v14. `sfs upgrade` leaves them where
 *                 they are; they decode to form SFS_REC_FORM_ALT with the
 *                 signed part they were written with.
 * The record is always GCM-sealed: reclen u32 ‖ nonce12 ‖ ct ‖ tag16, AAD =
 * addr(u64 LE) ‖ 0x01.
 *
 * Pure format code: builds in the kernel and in the userspace harness.
 */
#ifndef _SFS_RECORD_H
#define _SFS_RECORD_H

#include "sfs_format.h"
#include "sfs_crypto.h"
#include "sfs_trie.h"   /* sfs_block_read_fn */

/*
 * A stream (Content or Meta); `present` is 0 for an absent one. `frags` is an
 * array of nfrags entries (NULL for none). vv and pins are wire bytes: count
 * u16 ‖ (alias u16 ‖ sync u64)…, and per pin commit16 ‖ bits_len u32 ‖ bits.
 */
struct sfs_stream {
	int present;
	u8  fragsize_exp;
	u32 last_frag_len;
	u32 nfrags;
	struct sfs_frag *frags;
	const u8 *vv;
	u32 vv_len;
	const u8 *pins;
	u32 pins_len;
	u32 pins_count;
};

/*
 * A unit record. Pointers alias into buffers the record owns (`own`), if it
 * came from sfs_record_parse(): release it with sfs_record_free(). A record a
 * writer puts together by hand owns nothing.
 */
struct sfs_record {
	u8  uuid[SFS_UUID_LEN];
	u8  form;               /* SFS_REC_FORM_V14 or SFS_REC_FORM_ALT */
	struct sfs_stream content;
	struct sfs_stream meta;
	const u8 *binding;      /* names and their version vector (sfs_binding.h);
				 * NULL: none, the names follow from the catalog */
	u32 binding_len;
	const u8 *db;           /* 33 bytes store(16) ‖ pk(16) ‖ kind(1), or NULL */
	u64 write_epoch;        /* form v14: key epoch the record was signed in */
	const u8 *alt_payload;  /* form alt: the signed part, byte for byte */
	u32 alt_payload_len;
	const u8 *sig;          /* 64 bytes, or NULL */
	int has_parent;         /* previous record of the unit (D-16) */
	u64 parent;
	const u8 *strains;      /* concurrent heads, u64 LE each; in an older
				 * record: resolved */
	u32 strains_count;
	const u8 *superseded;   /* u64 LE each */
	u32 superseded_count;
	int has_entries_changed; /* directory: when its entries last changed */
	s64 ec_secs;
	u32 ec_nsec;
	u64 written_commit;     /* header commit that published the record … */
	u32 written_number;     /* … and its number among that commit's records */

	void *own[4];           /* decrypted bytes, frags ×2, alt payload */
};
#define SFS_REC_OWN_ALT 3

/*
 * Parse the record at container offset `addr` from its on-disk bytes (raw_len
 * must cover the declared length; padding after it is ignored). On success the
 * caller releases it with sfs_record_free(); on failure there is nothing to
 * release.
 *
 * In a Signed/WriterSet container the Ed25519 signature is verified (every
 * record decode in Rust does); a missing or invalid one is -EUCLEAN. Results
 * are cached per address via c->sig_cached. -EBADMSG: not authentic. -EUCLEAN:
 * malformed.
 */
int sfs_record_parse(struct sfs_crypto *c, const u8 *raw, u32 raw_len,
		     u64 addr, struct sfs_record *out);

/*
 * Without the signature check. ONLY for walks that account space (mount
 * frontier, defrag's live intervals); Rust skips it there too.
 */
int sfs_record_parse_noverify(struct sfs_crypto *c, const u8 *raw, u32 raw_len,
			      u64 addr, struct sfs_record *out);

/* Bound on the records of a unit in a damaged container. */
#define SFS_MAX_CHAIN (1u << 20)

/*
 * Read the record at `addr` block by block and parse it, with or without the
 * signature check. *env_len (may be NULL) is its length on disk.
 */
int sfs_record_load(struct sfs_crypto *c, sfs_block_read_fn read, void *dev,
		    u64 addr, int verify, struct sfs_record *out, u64 *env_len);

/* Release what the record owns. Safe on a zeroed or already released record. */
void sfs_record_free(struct sfs_record *r);

/* Length on disk of the envelope whose first 4 bytes are `raw` (0: invalid). */
u64 sfs_record_env_len(const u8 raw[4]);

/*
 * Encode `r` in its form. *out is a fresh buffer (sfs_free / sfs_sign_buf_free).
 * 0, -ENOMEM, -EFBIG (longer than a reader accepts), -EINVAL (breaks a rule of
 * the format, e.g. a fragment with a version and no MAC).
 */
int sfs_record_encode(const struct sfs_record *r, u8 **out, u32 *out_len);

/* Logical file size from the content stream geometry. */
u64 sfs_record_size(const struct sfs_record *r);
u64 sfs_stream_size(const struct sfs_stream *s);

/* ── Version vectors (version/vector.rs), wire form ─────────────────────── */

/* Alias of the names nobody gave: directories that follow from a path. Its
 * counter runs by itself and never makes a fragment version. */
#define SFS_IMPLICIT_ALIAS 0xFFFFu

/* 0 when `vv` is well-formed (ascending aliases, counters 1..2^48), -EUCLEAN. */
int sfs_vv_check(const u8 *vv, u32 vv_len);

/*
 * Bump `alias`: its counter becomes one more than the largest counter of any
 * alias (SFS_IMPLICIT_ALIAS: than its own). `out` needs vv_len + 10 bytes (12
 * for vv == NULL, the empty vector). Returns the new length, -EUCLEAN on
 * malformed input or a used-up counter; *sync_out = the new counter.
 */
int sfs_vv_bump(const u8 *vv, u32 vv_len, u16 alias, u8 *out, u64 *sync_out);

#endif /* _SFS_RECORD_H */
