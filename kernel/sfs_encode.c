// SPDX-License-Identifier: GPL-2.0
/* sfs on-disk ENCODE primitives. See sfs_encode.h and sfs_format.h. */
#include "sfs_port.h"
#include "sfs_encode.h"

/* ── Header ─────────────────────────────────────────────────────────────── */

void sfs_enc_header_body(u8 body[SFS_HEADER_BODY_LEN],
			 const struct sfs_header *h, u8 eviction_code)
{
	memset(body, 0, SFS_HEADER_BODY_LEN);
	memcpy(body + SFS_H_MAGIC_OFF, SFS_MAGIC, SFS_MAGIC_LEN);
	sfs_put16(body + SFS_H_FORMAT_VERSION_OFF, SFS_FORMAT_VERSION);
	sfs_put16(body + SFS_H_CIPHER_OFF, SFS_CIPHER_GCM);
	body[SFS_H_MAX_FRAGSIZE_EXP_OFF] = h->max_fragsize_exp;
	body[SFS_H_EVICTION_CODE_OFF] = eviction_code;
	sfs_put32(body + SFS_H_BASE_BLOCK_OFF, SFS_BASE_BLOCK);
	body[SFS_H_PAD_BLOCKS_OFF] = h->pad_blocks ? 1 : 0;
	sfs_put16(body + SFS_H_CONTENT_CIPHER_OFF, h->content_cipher);
	body[SFS_H_SIGN_MODE_OFF] = SFS_SIGN_UNSIGNED;
	sfs_put64(body + SFS_H_KEY_EPOCH_OFF, h->key_epoch);
	memcpy(body + SFS_H_SALT_OFF, h->salt, sizeof(h->salt));
	memcpy(body + SFS_H_COMMIT_HEAD_OFF, h->commit_head,
	       sizeof(h->commit_head));
	sfs_put64(body + SFS_H_KEY_RING_OFF, h->key_ring_addr);
	sfs_put64(body + SFS_H_KEY_RING_OFF + 8, h->key_ring_len);
}

int sfs_enc_header_commit(struct sfs_crypto *c, u8 slot[SFS_BASE_BLOCK],
			  const u8 body[SFS_HEADER_BODY_LEN],
			  const struct sfs_commit_head *n)
{
	memset(slot, 0, SFS_BASE_BLOCK);
	memcpy(slot, body, SFS_HEADER_BODY_LEN);
	sfs_put64(slot + SFS_H_KEY_ROOT_OFF, n->key_root);
	sfs_put64(slot + SFS_H_ID_ROOT_OFF, n->id_root);
	sfs_put64(slot + SFS_H_COMMIT_SEQ_OFF, n->commit_seq);
	sfs_put64(slot + SFS_H_TAIL_LOW_OFF, n->tail_low);
	sfs_put64(slot + SFS_H_FRONTIER_OFF, n->frontier);
	sfs_put64(slot + SFS_H_CHANGES_ROOT_OFF, SFS_CHANGES_UNKNOWN);
	sfs_put32(slot + SFS_H_CRC_OFF, sfs_crc32(slot, SFS_HEADER_BODY_LEN));
	return sfs_header_mac(c->be, c->root_key, slot, SFS_HEADER_BODY_LEN,
			      slot + SFS_HEADER_MAC_OFF);
}

/* ── Sealed metadata blocks ─────────────────────────────────────────────── */

int sfs_enc_record_seal(struct sfs_crypto *c, u8 *out, u64 addr,
			const u8 *rec, u32 rec_len, u32 *total)
{
	u8 aad[9];
	u32 ct_len = 0;
	int r;

	sfs_put64(aad, addr);
	aad[8] = SFS_REC_AAD_TAG;
	r = sfs_rand_bytes(out + 4, SFS_GCM_NONCE_LEN);
	if (r)
		return r;
	r = sfs_meta_seal(c, out + 4, aad, sizeof(aad), rec, rec_len,
			  out + 4 + SFS_GCM_NONCE_LEN, &ct_len);
	if (r)
		return r;
	sfs_put32(out, ct_len); /* reclen: ct ‖ tag, without the nonce */
	*total = 4 + SFS_GCM_NONCE_LEN + ct_len;
	return 0;
}

int sfs_enc_trie_node(struct sfs_crypto *c, u8 blk[SFS_TRIE_NODE_SIZE],
		      u64 addr, u8 kind, const u8 *payload, u32 payload_len)
{
	u8 aad[9];
	u32 ct_len = 0;
	int r;

	if (payload_len > SFS_TRIE_PAYLOAD_CAP)
		return -EINVAL;
	memset(blk, 0, SFS_TRIE_NODE_SIZE);
	memcpy(blk + SFS_TRIE_MAGIC_OFF, SFS_TRIE_MAGIC, 4);
	blk[SFS_TRIE_KIND_OFF] = kind;
	r = sfs_rand_bytes(blk + SFS_TRIE_GCM_NONCE_OFF, SFS_GCM_NONCE_LEN);
	if (r)
		return r;
	sfs_put64(aad, addr);
	aad[8] = kind;
	r = sfs_meta_seal(c, blk + SFS_TRIE_GCM_NONCE_OFF, aad, sizeof(aad),
			  payload, payload_len, blk + SFS_TRIE_GCM_CT_OFF,
			  &ct_len);
	if (r)
		return r;
	sfs_put16(blk + SFS_TRIE_GCM_CTLEN_OFF, (u16)ct_len);
	return 0;
}
