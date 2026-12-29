// SPDX-License-Identifier: GPL-2.0
/*
 * sfs metadata stream. See sfs_meta.h.
 */
#include "sfs_meta.h"
#include "sfs_encode.h"
#include "sfs_falloc.h"
#include "sfs_port.h"

#define META_SEAL_OVERHEAD (SFS_GCM_NONCE_LEN + SFS_GCM_TAG_LEN)

/* 0x02 ‖ uuid ‖ addr ‖ version. */
static void meta_aad(u8 aad[33], const u8 uuid[16], u64 addr, u64 ver)
{
	aad[0] = SFS_META_AAD_TAG;
	memcpy(aad + 1, uuid, SFS_UUID_LEN);
	sfs_put64(aad + 17, addr);
	sfs_put64(aad + 25, ver);
}

int sfs_meta_open_stream(struct sfs_crypto *c, sfs_block_read_fn read,
			 void *dev, const struct sfs_record *rec,
			 u8 **blob, u32 *blob_len)
{
	const struct sfs_stream *s = &rec->meta;
	const struct sfs_frag *f;
	u8 *stored, *plain = NULL;
	u8 aad[33];
	u32 off, in;
	int err;

	*blob = NULL;
	/* A directory without attributes has an empty stream. */
	if (!s->present || s->nfrags == 0)
		return -ENOENT;
	f = &s->frags[0];
	if (sfs_frag_is_hole(f))
		return -ENOENT;
	if (f->len < META_SEAL_OVERHEAD || f->len > SFS_META_MAX_STORED ||
	    f->suite != SFS_CIPHER_GCM)
		return -EUCLEAN;
	/* A small one can share its block, and lies in it whole. */
	in = f->addr % SFS_BASE_BLOCK;
	if (in && in + f->len > SFS_BASE_BLOCK)
		return -EUCLEAN;

	stored = sfs_alloc((size_t)f->len + SFS_BASE_BLOCK);
	plain = sfs_alloc(f->len);
	if (!stored || !plain) {
		err = -ENOMEM;
		goto fail;
	}
	for (off = 0; off < f->len; off += SFS_BASE_BLOCK) {
		err = read(dev, f->addr - in + off, stored + off);
		if (err)
			goto fail;
	}
	meta_aad(aad, rec->uuid, f->addr, f->version);
	err = sfs_meta_open(c, stored + in, aad, sizeof(aad),
			    stored + in + SFS_GCM_NONCE_LEN,
			    f->len - SFS_GCM_NONCE_LEN, plain, blob_len);
	if (err)
		goto fail;
	sfs_free(stored);
	*blob = plain;
	return 0;
fail:
	sfs_free(plain);
	sfs_free(stored);
	return err;
}

int sfs_meta_read_attr_blob(struct sfs_crypto *c, sfs_block_read_fn read,
			    void *dev, const struct sfs_record *rec,
			    struct sfs_attr *out, u32 *kind_out,
			    u8 **blob_out, u32 *blob_len_out)
{
	u8 *blob;
	u32 len;
	int err;

	if (blob_out)
		*blob_out = NULL;
	err = sfs_meta_open_stream(c, read, dev, rec, &blob, &len);
	if (err)
		return err;
	err = sfs_attr_parse(blob, len, out, kind_out);
	if (err || !blob_out) {
		sfs_free(blob);
		return err;
	}
	*blob_out = blob;
	if (blob_len_out)
		*blob_len_out = len;
	return 0;
}

int sfs_meta_read_attr(struct sfs_crypto *c, sfs_block_read_fn read, void *dev,
		       const struct sfs_record *rec,
		       struct sfs_attr *out, u32 *kind_out)
{
	return sfs_meta_read_attr_blob(c, read, dev, rec, out, kind_out,
				       NULL, NULL);
}

u32 sfs_attr_encode(const struct sfs_attr *a, u32 kind, u8 *out)
{
	/* attr.rs encode_meta, v2, symlink_len == 0 (the target is
	 * in the content stream). */
	memcpy(out, SFS_ATTR_MAGIC, SFS_ATTR_MAGIC_LEN);
	out[SFS_ATTR_VERSION_OFF] = SFS_ATTR_V2;
	out[SFS_ATTR_KIND_OFF] = (u8)kind;
	sfs_put32(out + SFS_ATTR_MODE_OFF, a->mode);
	sfs_put32(out + SFS_ATTR_UID_OFF, a->uid);
	sfs_put32(out + SFS_ATTR_GID_OFF, a->gid);
	sfs_put32(out + SFS_ATTR_NLINK_OFF, a->nlink);
	sfs_put64(out + SFS_ATTR_ATIME_OFF, (u64)a->atime);
	sfs_put64(out + SFS_ATTR_MTIME_OFF, (u64)a->mtime);
	sfs_put64(out + SFS_ATTR_CTIME_OFF, (u64)a->ctime);
	sfs_put32(out + SFS_ATTR_V2_NSEC_OFF, a->atime_nsec);
	sfs_put32(out + SFS_ATTR_V2_NSEC_OFF + 4, a->mtime_nsec);
	sfs_put32(out + SFS_ATTR_V2_NSEC_OFF + 8, a->ctime_nsec);
	sfs_put16(out + 58, 0);                       /* symlink_len */
	sfs_put32(out + 60, sfs_crc32(out, 60));      /* CRC over [0..60) */
	return SFS_ATTR_BLOB_LEN;
}

/* Seal `blob` into a new block for `f`, which has its version and length. The
 * address is part of the seal. */
static int meta_put(const struct sfs_cow_io *io, const u8 uuid[16],
		    struct sfs_frag *f, const u8 *blob, u32 blob_len)
{
	int packed = f->len < SFS_BASE_BLOCK && io->alloc_packed &&
		     io->write_packed;
	u8 *stored = sfs_alloc(f->len);
	u8 aad[33];
	u32 sealed = 0;
	int err;

	if (!stored)
		return -ENOMEM;
	f->addr = packed ? io->alloc_packed(io->dev, f->len, SFS_PACK_META)
			 : io->alloc(io->dev, f->len);
	err = f->addr ? sfs_rand_bytes(stored, SFS_GCM_NONCE_LEN) : -ENOSPC;
	if (!err) {
		meta_aad(aad, uuid, f->addr, f->version);
		err = sfs_meta_seal(io->crypto, stored, aad, sizeof(aad), blob,
				    blob_len, stored + SFS_GCM_NONCE_LEN,
				    &sealed);
	}
	if (!err)
		err = packed ? io->write_packed(io->dev, f->addr, stored,
						f->len)
			     : io->write(io->dev, f->addr, stored, f->len);
	sfs_free(stored);
	return err;
}

int sfs_meta_move(const struct sfs_cow_io *io, struct sfs_record *rec)
{
	struct sfs_frag f;
	u32 len;
	u8 *blob;
	int err = sfs_meta_open_stream(io->crypto, io->read, io->dev, rec,
				       &blob, &len);

	if (err)
		return err;
	f = rec->meta.frags[0];
	err = meta_put(io, rec->uuid, &f, blob, len);
	sfs_free(blob);
	if (!err)
		rec->meta.frags[0].addr = f.addr;
	return err;
}

int sfs_meta_stage(const struct sfs_cow_io *io, const u8 uuid[16], u16 alias,
		   const struct sfs_stream *prior, const u8 *blob, u32 blob_len,
		   struct sfs_stream *out)
{
	const u8 *vv = prior ? prior->vv : NULL;
	u32 vv_len = vv ? prior->vv_len : 0;
	struct sfs_frag *f;
	u8 *new_vv;
	u64 sync = 0;
	int err, n;

	memset(out, 0, sizeof(*out));
	if (blob_len == 0 || blob_len > SFS_META_MAX_STORED - META_SEAL_OVERHEAD)
		return -EINVAL;
	/* The fragment and the vector behind it: one buffer. */
	f = sfs_zalloc(sizeof(*f) + vv_len + 12);
	if (!f)
		return -ENOMEM;
	new_vv = (u8 *)(f + 1);
	n = sfs_vv_bump(vv, vv_len, alias, new_vv, &sync);
	if (n < 0) {
		err = n;
		goto fail;
	}
	f->version = sfs_pack_dot(alias, sync);
	f->len = blob_len + META_SEAL_OVERHEAD;
	f->suite = SFS_CIPHER_GCM;
	err = sfs_frag_mac(io->crypto, uuid, SFS_STREAM_META, 0, f->version,
			   blob, blob_len, f->mac);
	if (!err)
		err = meta_put(io, uuid, f, blob, blob_len);
	if (err)
		goto fail;

	out->present = 1;
	out->last_frag_len = f->len;
	out->nfrags = 1;
	out->frags = f;
	out->vv = new_vv;
	out->vv_len = (u32)n;
	return 0;
fail:
	sfs_free(f);
	return err;
}

void sfs_meta_stream_free(struct sfs_stream *s)
{
	sfs_free(s->frags);
	memset(s, 0, sizeof(*s));
}
