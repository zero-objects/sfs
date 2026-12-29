// SPDX-License-Identifier: GPL-2.0
/*
 * sfs container-header parser: port of ContainerHeader::from_wire / ::load
 * (container/header.rs, alt/header.rs). Pure format code, see sfs_header.h.
 */

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/types.h>
#else
#include <errno.h>
#include <string.h>
#include <stddef.h>
#endif

#include "sfs_format.h"
#include "sfs_header.h"
#include "sfs_crypto.h"

/* Constant-time compare of two 32-byte tags; 0 iff equal. */
static int sfs_ct_eq32(const u8 *a, const u8 *b)
{
	u8 diff = 0;
	int i;

	for (i = 0; i < SFS_HEADER_MAC_LEN; i++)
		diff |= (u8)(a[i] ^ b[i]);
	return diff ? 1 : 0;
}

static int crc_holds(const u8 *raw, u32 body_len)
{
	return sfs_le32(raw + body_len) == sfs_crc32(raw, body_len);
}

int sfs_header_check_slot(const u8 *raw, struct sfs_header *out)
{
	u16 version = sfs_le16(raw + SFS_H_FORMAT_VERSION_OFF);
	u32 body_len;

	memset(out, 0, sizeof(*out));
	out->format_version = version;
	switch (version) {
	case SFS_FORMAT_VERSION:
		body_len = SFS_HEADER_BODY_LEN;
		break;
	case SFS_FORMAT_VERSION_V12:
		body_len = SFS_HEADER_BODY_LEN_V12;
		break;
	case SFS_FORMAT_VERSION_V13:
		/* Two layouts of v13 exist: the one whose CRC holds. */
		body_len = crc_holds(raw, SFS_HEADER_BODY_LEN_V13) ?
			SFS_HEADER_BODY_LEN_V13 :
			SFS_HEADER_BODY_LEN_V13_NO_RING;
		break;
	default:
		return -EPROTONOSUPPORT;
	}
	if (!crc_holds(raw, body_len))
		return -EBADMSG;		/* torn / corrupt slot */
	if (memcmp(raw, SFS_MAGIC, SFS_MAGIC_LEN) != 0)
		return -EBADMSG;
	if (raw[SFS_H_SIGN_MODE_OFF] > SFS_SIGN_WRITERSET)
		return -EBADMSG;

	out->cipher            = sfs_le16(raw + SFS_H_CIPHER_OFF);
	out->max_fragsize_exp  = raw[SFS_H_MAX_FRAGSIZE_EXP_OFF];
	out->base_block        = sfs_le32(raw + SFS_H_BASE_BLOCK_OFF);
	out->key_root          = sfs_le64(raw + SFS_H_KEY_ROOT_OFF);
	out->id_root           = sfs_le64(raw + SFS_H_ID_ROOT_OFF);
	out->commit_seq        = sfs_le64(raw + SFS_H_COMMIT_SEQ_OFF);
	out->wal_applied_seq   = sfs_le64(raw + SFS_H_WAL_APPLIED_SEQ_OFF);
	out->wal_region_offset = sfs_le64(raw + SFS_H_WAL_REGION_OFF);
	out->pad_blocks        = (raw[SFS_H_PAD_BLOCKS_OFF] != 0);
	out->content_cipher    = sfs_le16(raw + SFS_H_CONTENT_CIPHER_OFF);
	out->sign_mode         = raw[SFS_H_SIGN_MODE_OFF];
	out->key_epoch         = sfs_le64(raw + SFS_H_KEY_EPOCH_OFF);
	out->tail_low          = sfs_le64(raw + SFS_H_TAIL_LOW_OFF);
	memcpy(out->salt, raw + SFS_H_SALT_OFF, sizeof(out->salt));
	if (raw[SFS_H_WRITER_SET_PRESENT_OFF]) {
		out->wset_addr = sfs_le64(raw + SFS_H_WRITER_SET_DATA_OFF);
		out->wset_len = sfs_le64(raw + SFS_H_WRITER_SET_DATA_OFF + 8);
	}
	out->changes_root = SFS_CHANGES_UNKNOWN;
	if (version != SFS_FORMAT_VERSION)
		return 0;

	out->frontier      = sfs_le64(raw + SFS_H_FRONTIER_OFF);
	out->changes_root  = sfs_le64(raw + SFS_H_CHANGES_ROOT_OFF);
	memcpy(out->commit_head, raw + SFS_H_COMMIT_HEAD_OFF,
	       sizeof(out->commit_head));
	out->key_ring_addr = sfs_le64(raw + SFS_H_KEY_RING_OFF);
	out->key_ring_len  = sfs_le64(raw + SFS_H_KEY_RING_OFF + 8);
	/* Every v14 field is required: no value means "written before". */
	if (out->key_ring_addr == 0 || out->key_ring_len == 0 ||
	    out->frontier == 0)
		return -EBADMSG;
	return 0;
}

int sfs_header_parse(const struct sfs_crypto_backend *be, const u8 root_key[32],
		     const u8 *slot0, const u8 *slot1, struct sfs_header *out,
		     u8 *active_body)
{
	struct sfs_header h0, h1;
	u8 mac[SFS_HEADER_MAC_LEN];
	const u8 *raw;
	int r0, r1, ret;

	if (!be || !root_key || !slot0 || !slot1 || !out)
		return -EINVAL;

	r0 = sfs_header_check_slot(slot0, &h0);
	r1 = sfs_header_check_slot(slot1, &h1);
	if (!r0 && (r1 || h1.commit_seq <= h0.commit_seq)) {
		*out = h0;
		raw = slot0;
	} else if (!r1) {
		*out = h1;
		raw = slot1;
	} else {
		/* Both invalid. A version nobody here knows is named as such
		 * when the magic says it is a container at all. */
		if (r0 == -EPROTONOSUPPORT &&
		    memcmp(slot0, SFS_MAGIC, SFS_MAGIC_LEN) == 0) {
			*out = h0;
			return -EPROTONOSUPPORT;
		}
		return -EBADMSG;
	}

	if (out->format_version != SFS_FORMAT_VERSION)
		return -EPROTONOSUPPORT;	/* before v14: `sfs upgrade` */

	ret = sfs_header_mac(be, root_key, raw, SFS_HEADER_BODY_LEN, mac);
	if (ret)
		return ret;
	if (sfs_ct_eq32(raw + SFS_HEADER_MAC_OFF, mac) != 0)
		return -EBADMSG;	/* forged, downgraded or another key */

	/* Metadata is always GCM-sealed, and every address in the format hinges
	 * on the 4096-byte block. */
	if (out->cipher != SFS_CIPHER_GCM || out->base_block != SFS_BASE_BLOCK)
		return -EBADMSG;

	if (active_body)
		memcpy(active_body, raw, SFS_HEADER_BODY_LEN);
	return 0;
}
