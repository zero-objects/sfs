// SPDX-License-Identifier: GPL-2.0
/*
 * sfs key ring, version 3. Port of crypto/key_ring.rs (open_envelope, decode)
 * and crypto/integrity.rs (derive_integrity_key). See sfs_keyring.h.
 */
#include "sfs_port.h"
#include "sfs_keyring.h"
#include "sfs_encode.h"

#define RING_MAGIC   "SFKR"
#define RING_VERSION 3
#define RING_HEAD    10		/* magic, version, refresh flag, n */
#define RING_ENTRY   40
#define RING_MAX_ENTRIES 65536u
#define RING_AAD_LEN 23

static int ring_key(struct sfs_crypto *c, u8 key[32])
{
	return sfs_hkdf_sha256(c->be, (const u8 *)"sfs-key-ring-salt-v1", 20,
			       c->root_key, 32, (const u8 *)"sfs-key-ring-v1",
			       15, key, 32);
}

static void ring_aad(u8 aad[RING_AAD_LEN], u64 key_epoch)
{
	memcpy(aad, "sfs-key-ring-v1", 15);
	sfs_put64(aad + 15, key_epoch);
}

static int ring_integrity(const u8 *plain, u32 len, u8 out[32])
{
	u32 n, i;

	if (len < RING_HEAD || memcmp(plain, RING_MAGIC, 4) != 0 ||
	    plain[4] != RING_VERSION || plain[5] > 1)
		return -EUCLEAN;
	n = sfs_le32(plain + 6);
	if (n > RING_MAX_ENTRIES || len != RING_HEAD + n * RING_ENTRY + 32)
		return -EUCLEAN;
	for (i = 1; i < n; i++) {
		const u8 *e = plain + RING_HEAD + i * RING_ENTRY;

		if (sfs_le64(e - RING_ENTRY) >= sfs_le64(e))
			return -EUCLEAN;
	}
	memcpy(out, plain + len - 32, 32);
	return 0;
}

/* What follows from the integrity key in c->k_int. */
static int ring_container_id(struct sfs_crypto *c)
{
	u8 mac[32];
	int err = c->be->hmac_sha256(c->k_int, sizeof(c->k_int),
				     (const u8 *)"sfs-container-id-v1", 19,
				     mac);

	if (!err) {
		memcpy(c->container_id, mac, SFS_CONTAINER_ID_LEN);
		c->k_int_ready = 1;
	}
	return err;
}

int sfs_keyring_load(struct sfs_crypto *c, const struct sfs_header *hdr,
		     sfs_block_read_fn read, void *dev)
{
	u8 key[32], aad[RING_AAD_LEN];
	u8 *blob, *plain = NULL;
	u32 len, off;
	int err;

	if (hdr->key_ring_len < 12 + RING_HEAD + 32 + SFS_GCM_TAG_LEN ||
	    hdr->key_ring_len > SFS_KEYRING_MAX_LEN ||
	    (hdr->key_ring_addr & (SFS_BASE_BLOCK - 1)))
		return -EUCLEAN;
	len = (u32)hdr->key_ring_len;
	blob = sfs_alloc((size_t)len + SFS_BASE_BLOCK);
	plain = sfs_alloc(len);
	if (!blob || !plain) {
		err = -ENOMEM;
		goto out;
	}
	for (off = 0; off < len; off += SFS_BASE_BLOCK) {
		err = read(dev, hdr->key_ring_addr + off, blob + off);
		if (err)
			goto out;
	}
	err = ring_key(c, key);
	if (err)
		goto out;
	ring_aad(aad, hdr->key_epoch);
	len -= 12 + SFS_GCM_TAG_LEN;
	err = c->be->gcm_open(key, blob, aad, sizeof(aad), blob + 12, len,
			      blob + 12 + len, plain);
	if (!err)
		err = ring_integrity(plain, len, c->k_int);
	if (!err)
		err = ring_container_id(c);
	memset(plain, 0, len);
out:
	memset(key, 0, sizeof(key));
	sfs_free(plain);
	sfs_free(blob);
	return err;
}

int sfs_keyring_new(struct sfs_crypto *c, u8 out[SFS_KEYRING_NEW_LEN])
{
	u8 plain[RING_HEAD + 32], key[32], aad[RING_AAD_LEN];
	int err;

	err = sfs_hkdf_sha256(c->be, (const u8 *)"sfs-integrity-salt-v1", 21,
			      c->root_key, 32, (const u8 *)"sfs-integrity-v1",
			      16, c->k_int, 32);
	if (!err)
		err = ring_container_id(c);
	if (err)
		return err;
	memset(plain, 0, sizeof(plain));
	memcpy(plain, RING_MAGIC, 4);
	plain[4] = RING_VERSION;
	memcpy(plain + RING_HEAD, c->k_int, 32);
	err = ring_key(c, key);
	if (!err)
		err = sfs_rand_bytes(out, 12);
	if (!err) {
		ring_aad(aad, c->key_epoch);
		err = c->be->gcm_seal(key, out, aad, sizeof(aad), plain,
				      sizeof(plain), out + 12,
				      out + 12 + sizeof(plain));
	}
	memset(key, 0, sizeof(key));
	memset(plain, 0, sizeof(plain));
	return err;
}
