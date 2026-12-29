/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs key ring, version 3 (crypto/key_ring.rs): the sealed blob the header
 * names at offset 215. It holds the root keys of earlier key epochs and the
 * container's integrity key, the key of all fragment MACs. The driver reads
 * the integrity key only; a mounted container is of one key epoch.
 *
 *   blob  = nonce12 ‖ ct ‖ tag16, AES-256-GCM under
 *           HKDF(root_key, "sfs-key-ring-salt-v1", "sfs-key-ring-v1"),
 *           AAD = "sfs-key-ring-v1" ‖ key_epoch u64 LE
 *   plain = "SFKR" ‖ 3 ‖ refresh_pending u8 ‖ n u32 LE ‖
 *           n × (epoch u64 LE ascending ‖ key32) ‖ integrity_key32
 */
#ifndef _SFS_KEYRING_H
#define _SFS_KEYRING_H

#include "sfs_format.h"
#include "sfs_crypto.h"
#include "sfs_trie.h"   /* sfs_block_read_fn */

/* Largest blob the reader accepts; 65536 earlier keys need 2.6 MB. */
#define SFS_KEYRING_MAX_LEN (4u * 1024 * 1024)
/* Blob of a ring without earlier keys: 12 + (10 + 32) + 16. */
#define SFS_KEYRING_NEW_LEN 70u

/*
 * Read, open and check the ring `hdr` names, take its integrity key into
 * c->k_int and derive c->container_id from it. 0, -EBADMSG (not the ring of this key and epoch), -EUCLEAN
 * (malformed or another ring version), -EIO, -ENOMEM.
 */
int sfs_keyring_load(struct sfs_crypto *c, const struct sfs_header *hdr,
		     sfs_block_read_fn read, void *dev);

/*
 * A new container's ring: derives the integrity key from the root key (epoch
 * 0) into c->k_int and seals a ring without earlier keys into `out`.
 */
int sfs_keyring_new(struct sfs_crypto *c, u8 out[SFS_KEYRING_NEW_LEN]);

#endif /* _SFS_KEYRING_H */
