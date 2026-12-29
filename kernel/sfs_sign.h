/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs record-signature layer — public interface.
 *
 * Port of the Rust reference:
 *   - signed part          unit.rs UnitRecord::signing_payload
 *   - record verification  version/store/records.rs verify_record_signature
 *   - Writer-Set object    version/writerset.rs, alt/writerset.rs
 *   - Writer-Set load      version/store/keys.rs load_and_verify_writerset
 *
 * The signed part of a v14 record:
 *   "sfsu-v14-sig"(12) ‖ uuid(16) ‖ stream_flags(1)
 *   ‖ per PRESENT stream (Content then Meta):
 *       fragsize_exp u8 ‖ last_frag_length u32 LE ‖ vv_len u32 LE ‖ vv
 *       ‖ n u32 LE ‖ n × (version u64 LE ‖ mac32)
 *   ‖ binding_flag u8 [‖ binding] ‖ db_flag u8 [‖ store16 ‖ pk16 ‖ kind u8]
 *   ‖ write_epoch u64 LE ‖ container_id(16)
 * The container id (sfs_crypto.h) is in the signed message only, not in the
 * record: a record copied into another container does not verify there.
 * A record from before v14 keeps the signed part it was written with
 * (alt/record.rs signing_payload):
 *   "sfsu-sig"(8) ‖ uuid(16) ‖ stream_flags(1)
 *   ‖ per PRESENT stream: n u32 ‖ n × version u64 ‖ vv_len u32 ‖ vv
 *                         ‖ fragsize_exp u8 ‖ last_frag_length u32
 *   [‖ "sfsu-db" ‖ db33] [‖ "sfsu-bd" ‖ binding] [‖ "sfsu-mac" ‖ MAC lists]
 *   [‖ "sfsu-ke" ‖ epoch u64]
 * EXCLUDED (at-rest / replica-local): locations, suites, tags, pins, parent,
 * strains, superseded, entries_changed, written, the signature itself. A pure
 * relocation (defrag, compaction) therefore carries the author's signature
 * VERBATIM and it still verifies (store/records.rs RecordSignIntent::Preserve).
 *
 * Membership scopes (store/records.rs verify_record_signature):
 *   - READ gate (decoding an EXISTING record): writers ∪ removed — a record
 *     authored by a since-removed member stays readable.
 *   - WRITE gate (signing a NEW record): current writers ONLY — enforced at
 *     mount time (the kernel's signing pubkey must be a current member).
 *
 * Pure format code (crypto via sfs_crypto_backend.sha512 + sfs_ed25519):
 * builds in kernel and in the userspace harness.
 */
#ifndef _SFS_SIGN_H
#define _SFS_SIGN_H

#include "sfs_format.h"
#include "sfs_crypto.h"
#include "sfs_record.h"
#include "sfs_ed25519.h"
#include "sfs_trie.h"     /* sfs_block_read_fn */

/*
 * Parsed, owner-verified Writer-Set (writerset.rs):
 *   tag(9) ‖ epoch u64 LE ‖ key_epoch u64 LE ‖ owner_pubkey(32)
 *   ‖ container(16) ‖ before_v14 u8 ‖ n u32 LE ‖ writers n×32 ‖ r u32 LE ‖ removed r×32 ‖ removed_at r×u64 LE
 *   ‖ owner_sig(64)
 * Tag "sfsu-wse2"; the form before v14 has the tag "sfsu-wset", neither
 * container nor before_v14, and may lack removed_at. before_v14 (0 or 1) says
 * whether the container was converted from an older format; it decides what a
 * sync accepts, which the driver does not do. The pointers alias into the caller-owned blob buffer, which must
 * outlive this struct.
 */
struct sfs_wset {
	u64 epoch;
	u64 key_epoch;
	u8  owner_pubkey[32];
	u8  container[SFS_CONTAINER_ID_LEN];	/* zeros: names none */
	u32 nwriters;
	u32 nremoved;
	const u8 *writers;   /* nwriters * 32 */
	const u8 *removed;   /* nremoved * 32 */
};

/*
 * Parse + authenticate a sealed Writer-Set blob (WriterSet::open parity):
 * full bounds checks BEFORE any use of n/r, then the trailing owner signature
 * is verified over the signing region against the EMBEDDED owner_pubkey.
 * Cross-checks with the container (owner/id/epoch/key_epoch) are the caller's
 * job — see
 * sfs_sign_ctx_init. Returns 0, -EINVAL (malformed), -EUCLEAN (bad owner
 * signature).
 */
int sfs_wset_parse(const struct sfs_crypto_backend *be,
		   const u8 *blob, u32 blob_len, struct sfs_wset *out);

/* Current-writers membership (WriterSet::contains — the write/sign gate). */
int sfs_wset_contains(const struct sfs_wset *ws, const u8 pub[32]);
/* writers ∪ removed (WriterSet::is_authorized_reader — the read gate). */
int sfs_wset_reader_ok(const struct sfs_wset *ws, const u8 pub[32]);

/*
 * The signed message of `rec` in a fresh buffer (*out, *out_len); caller frees
 * with sfs_sign_buf_free. A v14 record's ends with `container_id`, one from
 * before v14 names no container. 0 or -ENOMEM.
 */
int sfs_signing_payload(const struct sfs_record *rec,
			const u8 container_id[SFS_CONTAINER_ID_LEN],
			u8 **out, u32 *out_len);

/* What a record from before v14 has behind its fields: part of what it signed,
 * not carried into struct sfs_record. */
struct sfs_alt_tail {
	const u8 *binding;	/* NULL: none */
	u32 binding_len;
	const u8 *macs;		/* the MAC lists, or NULL */
	u32 macs_len;
	const u8 *epoch;	/* 8 bytes, or NULL */
};

/* Build the signed part of a record from before v14 into rec->alt_payload
 * (owned by the record). 0 or -ENOMEM. */
int sfs_alt_payload_build(struct sfs_record *rec, const struct sfs_alt_tail *t);
/* Whether rec->alt_payload is well-formed and names what the record holds
 * (unit.rs check_alt_payload). 0, -EUCLEAN, -ENOMEM. */
int sfs_alt_payload_check(const struct sfs_record *rec);

void sfs_sign_buf_free(void *p);

/*
 * Verify a parsed record's signature per c->sign_mode (READ gate):
 *   Unsigned  → 0 (no-op).
 *   Signed    → against c->writer_pubkey.
 *   WriterSet → against c->wset->writers ∪ removed (fail-closed; c->wset
 *               must be loaded — a WriterSet container without a loaded set
 *               cannot decode records, Engine::open parity).
 * `addr` is the record's container address — used only for the optional
 * verify-result cache (c->sig_cached/sig_cache_put; records are immutable at
 * an address within a mount session).
 * Returns 0 (verified / unsigned), -EUCLEAN (missing/invalid signature, no
 * set loaded), -ENOMEM.
 */
int sfs_record_verify_sig(const struct sfs_crypto *c,
			  const struct sfs_record *rec, u64 addr);

/*
 * Make `rec` a new logical write (RecordSignIntent::Fresh): form v14, the
 * container's key epoch as write_epoch, signed with c->sign_key.
 *   Unsigned container → no signature.
 *   Signed/WriterSet without c->sign_key → -EKEYREJECTED (fail-closed: a
 *   verify-only mount must never write).
 * `sig` receives the signature and must outlive `rec`. Membership of the
 * signing key was validated at mount (current writers only); this function
 * does not re-check it.
 */
int sfs_record_sign(const struct sfs_crypto *c, struct sfs_record *rec,
		    u8 sig[SFS_REC_SIG_LEN]);

/*
 * Populate c's signing context from the parsed header + verbatim body
 * (mount / harness-open time, after sfs_keyring_load: the container id comes
 * from the key ring, -ENOKEY without it):
 *   - c->sign_mode, c->writer_pubkey (body @79);
 *   - WriterSet mode: loads the blob named by body @34/@35 via `read`,
 *     parses + authenticates it (sfs_wset_parse) and cross-checks it against
 *     the header exactly like load_and_verify_writerset:
 *     owner_pubkey == body @111, epoch == body @143, key_epoch <=
 *     hdr->key_epoch (a set claiming an unreached re-key is rejected), and a
 *     container the set names is this one.
 *     On success *wset_out / *blob_out receive the kmalloc'd set + backing
 *     blob (free with sfs_sign_buf_free; blob must outlive the set) and
 *     c->wset points at *wset_out.
 * Returns 0, -EUCLEAN (missing/invalid/mismatching Writer-Set — the caller
 * must FAIL the mount, Engine::open_writerset parity), -EIO, -ENOMEM.
 */
int sfs_sign_ctx_init(struct sfs_crypto *c, const struct sfs_header *hdr,
		      const u8 body[SFS_HEADER_BODY_LEN],
		      sfs_block_read_fn read, void *dev,
		      struct sfs_wset **wset_out, u8 **blob_out);

/* Header-body offsets consumed by sfs_sign_ctx_init. */
#define SFS_SIGN_BODY_WRITER_PUBKEY_OFF SFS_H_WRITER_PUBKEY_OFF
#define SFS_SIGN_BODY_OWNER_PUBKEY_OFF  SFS_H_OWNER_PUBKEY_OFF

#endif /* _SFS_SIGN_H */
