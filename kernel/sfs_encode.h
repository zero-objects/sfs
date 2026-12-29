/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs on-disk ENCODE primitives: header slots, catalog node blocks, record
 * envelopes. Portable C over sfs_crypto.h; the record itself is encoded by
 * sfs_record.c. The Rust source and the containers it writes are the authority.
 */
#ifndef _SFS_ENCODE_H
#define _SFS_ENCODE_H

#include "sfs_format.h"
#include "sfs_crypto.h"

/* ── Little-endian writers (unaligned-safe) ─────────────────────────────── */
static inline void sfs_put16(u8 *p, u16 v)
{
	p[0] = (u8)v; p[1] = (u8)(v >> 8);
}
static inline void sfs_put32(u8 *p, u32 v)
{
	p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static inline void sfs_put64(u8 *p, u64 v)
{
	sfs_put32(p, (u32)v); sfs_put32(p + 4, (u32)(v >> 32));
}

/* pack_dot(host, sync_id) = (sync_id << 16) | host  (block.rs pack_dot) */
static inline u64 sfs_pack_dot(u16 host, u64 sync_id)
{
	return (sync_id << 16) | (u64)host;
}

/* ── Header ─────────────────────────────────────────────────────────────── */
/*
 * The 231-byte body of a NEW container's header from the fields of `h`
 * (format_version, base_block and the metadata cipher are fixed). Unsigned,
 * no writer set, no WAL. A slot then comes from sfs_enc_header_commit().
 */
void sfs_enc_header_body(u8 body[SFS_HEADER_BODY_LEN],
			 const struct sfs_header *h, u8 eviction_code);

/* What a commit changes in the header. */
struct sfs_commit_head {
	u64 key_root;
	u64 id_root;
	u64 commit_seq;
	u64 tail_low;    /* EvictionTail low watermark: the live allocator cap */
	u64 frontier;    /* end of the forward region, 4096-aligned, never 0 */
};

/*
 * Byte-PRESERVING commit encode: a full 4096-byte header slot from the ACTIVE
 * slot's verbatim body (as captured by sfs_header_parse) with only `n`
 * patched, changes_root = SFS_CHANGES_UNKNOWN (the driver keeps no change
 * set), CRC and header MAC recomputed. Every other field — identity, writer
 * set, WAL, key ring, commit_head, salt, ciphers — passes through bit-exact.
 * Every commit of an existing container must go through this. Returns 0 or a
 * negative errno (MAC failure).
 */
int sfs_enc_header_commit(struct sfs_crypto *c, u8 slot[SFS_BASE_BLOCK],
			  const u8 body[SFS_HEADER_BODY_LEN],
			  const struct sfs_commit_head *n);

/* ── Sealed metadata blocks ─────────────────────────────────────────────── */
/*
 * Seal a record: out = reclen u32 LE ‖ nonce12 ‖ ct ‖ tag16 with a fresh random
 * nonce, reclen = rec_len + 16, AAD = addr(u64 LE) ‖ 0x01, key = K_m.
 * `out` needs rec_len + SFS_REC_ENV_OVERHEAD bytes; *total = bytes used.
 */
#define SFS_REC_ENV_OVERHEAD (4u + SFS_GCM_NONCE_LEN + SFS_GCM_TAG_LEN)
int sfs_enc_record_seal(struct sfs_crypto *c, u8 *out, u64 addr,
			const u8 *rec, u32 rec_len, u32 *total);

/*
 * Seal a catalog node block (magic ‖ kind ‖ ct_len u16 LE @5, nonce @8, ct‖tag
 * @20) with a fresh random nonce. AAD = addr(u64 LE) ‖ kind, key = K_m. Primary
 * and backup are sealed INDEPENDENTLY (addr and addr+BASE_BLOCK).
 */
int sfs_enc_trie_node(struct sfs_crypto *c, u8 blk[SFS_TRIE_NODE_SIZE],
		      u64 addr, u8 kind, const u8 *payload, u32 payload_len);

#endif /* _SFS_ENCODE_H */
