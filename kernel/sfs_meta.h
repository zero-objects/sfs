/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs metadata stream (D-4b): the attributes of a unit, a stream of one
 * fragment (version/store/meta.rs stage_meta_stream_versioned, read_meta).
 *
 * The block holds nonce12 ‖ ct ‖ tag16 under the metadata key K_m, AAD
 *     0x02 ‖ uuid(16) ‖ addr(u64 LE) ‖ version(u64 LE)
 * The record names it with fragsize_exp 0, last_frag_len = stored length,
 * suite GCM and an empty tag; the fragment MAC covers the plaintext. The
 * version vector is bumped with every write.
 *
 * The plaintext is the ATTR codec (sfs_attr.c parses it, the encoder here
 * mirrors attr.rs). The target of a symlink is NOT in it but in the content
 * stream; readlink reads that.
 *
 * Pure format code: builds in the kernel and in the userspace harness.
 */
#ifndef _SFS_META_H
#define _SFS_META_H

#include "sfs_format.h"
#include "sfs_crypto.h"
#include "sfs_record.h"
#include "sfs_trie.h"   /* sfs_block_read_fn */
#include "sfs_cow.h"    /* sfs_cow_io */

/* Fail-closed bound on a stored meta blob (attr blobs are ~64 bytes; leave
 * generous headroom for future fields). Both sides of the codec check it. */
#define SFS_META_MAX_STORED 65536u

/* attr codec parser (sfs_attr.c). Returns 0 and fills out/kind_out, or a
 * negative value on any structural/CRC error (caller synthesises defaults).
 * A v3 blob's xattr section is structurally validated here (fail closed). */
int sfs_attr_parse(const u8 *raw, u32 len, struct sfs_attr *out, u32 *kind_out);

/*
 * v3 extended-attribute helpers (D3, sfs_attr.c). All operate on a decoded
 * ATTR blob (`raw`, `len`) and are bound-checked / fail-closed.
 *
 *   sfs_xattr_validate — 0 if the (v1/v2/v3) blob's xattr section is well-formed.
 *   sfs_xattr_get      — copy value of `name` into `val` (val_cap); *val_len =
 *                        true length; 0 / -ERANGE (probe) / -ENODATA / -EINVAL.
 *   sfs_xattr_list     — NUL-separated names into `buf`; *out_len = true total;
 *                        0 / -ERANGE / -EINVAL.
 */
int sfs_xattr_validate(const u8 *raw, u32 len);
int sfs_xattr_get(const u8 *raw, u32 len, const char *name, u32 name_len,
		  u8 *val, u32 val_cap, u32 *val_len);
int sfs_xattr_list(const u8 *raw, u32 len, char *buf, u32 buf_cap, u32 *out_len);
/* Section-level variants (operate on the cached xattr_count‖entries bytes,
 * e.g. the inode's si->xattr_sec). Same contracts as the blob-level ones. */
int sfs_xattr_sec_get(const u8 *sec, u32 sec_len, const char *name,
		      u32 name_len, u8 *val, u32 val_cap, u32 *val_len);
int sfs_xattr_sec_list(const u8 *sec, u32 sec_len, char *buf, u32 buf_cap,
		       u32 *out_len);
int sfs_xattr_section_bytes(const u8 *raw, u32 len, const u8 **sec,
			    u32 *sec_len);
u32 sfs_attr_encode_x(const struct sfs_attr *a, u32 kind,
		      const u8 *section, u32 section_len,
		      u8 *out, u32 out_cap);

/*
 * Re-encode an ATTR blob with a modified xattr set (sfs_attr.c). Takes an
 * existing decoded blob (`in`, `in_len`), applies one change — set `name` =
 * `val` (val_len bytes) when `val` != NULL, or remove `name` when `val` ==
 * NULL — and writes a fresh blob to `out` (capacity `out_cap`), returning its
 * length via *out_len. Emits v3 when any xattr remains, else byte-identical
 * v2. Returns 0; -ENODATA on a remove of a missing name; -E2BIG past the size
 * ceiling; -ERANGE if out_cap is too small; -EINVAL on a malformed input.
 */
int sfs_xattr_reencode(const u8 *in, u32 in_len,
		       const char *name, u32 name_len,
		       const u8 *val, u32 val_len,
		       u8 *out, u32 out_cap, u32 *out_len);

/*
 * Read + authenticate + parse the ATTR blob of a parsed record's meta stream.
 *   rec  — parsed head record (rec->meta / rec->uuid are used).
 *   read — BASE_BLOCK reader over the container (dev-opaque).
 * Returns 0 with out/kind_out filled; -ENOENT when the record has no
 * usable meta stream (absent, empty placeholder of a bare Engine::mkdir, or
 * hole location) — the caller applies default synthesis; -EBADMSG/-EUCLEAN/
 * -EINVAL on auth or codec failure (caller also falls back to defaults:
 * Availability > Integrity).
 */
int sfs_meta_read_attr(struct sfs_crypto *c, sfs_block_read_fn read, void *dev,
		       const struct sfs_record *rec,
		       struct sfs_attr *out, u32 *kind_out);

/*
 * As sfs_meta_read_attr, but on a clean parse also hands back a freshly
 * allocated copy of the decoded ATTR blob via *blob_out (length *blob_len_out);
 * the caller owns it and frees with sfs_free. Used by the inode load path to
 * cache the v3 xattr section (D3). *blob_out is NULL on any error.
 */
int sfs_meta_read_attr_blob(struct sfs_crypto *c, sfs_block_read_fn read,
			    void *dev, const struct sfs_record *rec,
			    struct sfs_attr *out, u32 *kind_out,
			    u8 **blob_out, u32 *blob_len_out);

/*
 * Encode an ATTR v2 blob (attr.rs encode_meta, byte-exact): magic ‖ 0x02 ‖
 * kind ‖ mode/uid/gid/nlink u32 LE ‖ a/m/ctime i64 LE ‖ 3×nsec u32 LE ‖
 * symlink_len u16 LE (always 0 here — the target lives in the content
 * stream) ‖ CRC32 LE. `out` needs SFS_ATTR_BLOB_LEN bytes. Returns the blob
 * length (fixed: 64).
 */
#define SFS_ATTR_BLOB_LEN 64u
u32 sfs_attr_encode(const struct sfs_attr *a, u32 kind, u8 *out);

/*
 * Seal `blob` into a fresh block (io->alloc, io->write) and describe it in
 * *out, a stream with the version vector of `prior` (NULL: a new unit) bumped
 * for `alias`. Release *out with sfs_meta_stream_free().
 */
int sfs_meta_stage(const struct sfs_cow_io *io, const u8 uuid[16], u16 alias,
		   const struct sfs_stream *prior, const u8 *blob, u32 blob_len,
		   struct sfs_stream *out);
void sfs_meta_stream_free(struct sfs_stream *s);

/* The metadata of `rec` in another block, with the same version. The old block
 * stays allocated. */
int sfs_meta_move(const struct sfs_cow_io *io, struct sfs_record *rec);

/*
 * The plaintext of the metadata of `rec` in a fresh buffer (sfs_free). -ENOENT
 * for none, -EBADMSG when it does not open.
 */
int sfs_meta_open_stream(struct sfs_crypto *c, sfs_block_read_fn read,
			 void *dev, const struct sfs_record *rec,
			 u8 **blob, u32 *blob_len);

#endif /* _SFS_META_H */
