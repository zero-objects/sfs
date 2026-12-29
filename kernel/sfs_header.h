/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs container-header parser — public interface.
 *
 * Reads BOTH 4096-byte header slots (slot 0 at container offset 0, slot 1 at
 * offset BASE_BLOCK=4096) and selects the active one, as the Rust reference
 * does (container/header.rs ContainerHeader::load). Pure format code: builds in
 * the kernel and in the userspace verification harness alike.
 */
#ifndef _SFS_HEADER_H
#define _SFS_HEADER_H

#include "sfs_format.h"
#include "sfs_crypto.h"

/*
 * CRC-level check of one 4096-byte slot: magic, version, CRC and the field
 * rules of its version; no MAC (torn-write detection only). Fills *out. A v12
 * or v13 slot is accepted here (out->format_version tells), because its
 * commit_seq takes part in the choice of the active slot; its v14-only fields
 * are 0 / SFS_CHANGES_UNKNOWN.
 *
 * Returns 0, -EPROTONOSUPPORT for a version this driver does not know, or
 * -EBADMSG.
 */
int sfs_header_check_slot(const u8 *raw, struct sfs_header *out);

/*
 * Choose the active header (v14 only).
 *
 *   be, root_key : crypto backend + 32-byte root key for the header MAC.
 *   slot0, slot1 : each a full BASE_BLOCK (4096-byte) slot buffer.
 *   out          : the selected, host-endian header.
 *   active_body  : optional. Receives the ACTIVE slot's 231-byte body VERBATIM.
 *                  A commit re-emits the header from it (sfs_enc_header_commit),
 *                  so identity and policy fields survive byte-exactly.
 *
 * The slot with a valid CRC and the higher commit_seq is active (a tie: slot 0).
 * Only its MAC is checked then, without falling back to the other slot: a
 * fallback would turn a forged or damaged newest header into a silent rollback.
 *
 * Returns 0, or:
 *   -EINVAL           be/root_key/out NULL.
 *   -EPROTONOSUPPORT  the active slot is of another format version; *out holds
 *                     format_version (12 or 13: `sfs upgrade` converts it).
 *   -EBADMSG          both slots invalid, wrong key or MAC, or a field no v14
 *                     header has (base_block, metadata cipher, no key ring).
 */
int sfs_header_parse(const struct sfs_crypto_backend *be, const u8 root_key[32],
		     const u8 *slot0, const u8 *slot1, struct sfs_header *out,
		     u8 *active_body);

/* True for a format version `sfs upgrade` converts to v14. */
static inline int sfs_header_upgradable(u16 version)
{
	return version == SFS_FORMAT_VERSION_V12 ||
	       version == SFS_FORMAT_VERSION_V13;
}

#endif /* _SFS_HEADER_H */
