// SPDX-License-Identifier: GPL-2.0
/*
 * sfs WAL: replay and checkpoint. See sfs_wal.h.
 */
#include "sfs_wal.h"
#include "sfs_encode.h"
#include "sfs_meta.h"
#include "sfs_port.h"
#include "sfs_record.h"

/* ── A record ───────────────────────────────────────────────────────────── */

static u32 padded(u16 suite, u32 len)
{
	u32 min = sfs_min_plaintext(suite);

	return len < min ? min : len;
}

u64 sfs_wal_record_len(u16 suite, u32 len)
{
	int tag_len = sfs_record_tag_len(suite);

	return tag_len < 0 ? 0 : (u64)SFS_WAL_PREFIX_LEN + padded(suite, len) +
				 (u32)tag_len;
}

int sfs_wal_encode(struct sfs_crypto *c, u16 suite, const u8 uuid[16], u64 seq,
		   u64 off, u32 len, u8 *rec)
{
	u64 total = sfs_wal_record_len(suite, len);
	u32 all = padded(suite, len), ct_len, crc;
	u8 *body = rec + SFS_WAL_PREFIX_LEN;
	struct sfs_blockctx ctx;
	int err;

	if (!total || total > SFS_WAL_REGION_SIZE)
		return -EINVAL;
	ct_len = (u32)total - SFS_WAL_PREFIX_LEN;
	memcpy(ctx.uuid, uuid, SFS_UUID_LEN);
	ctx.frag = SFS_FRAG_HOLE_SENTINEL;
	ctx.version = seq;
	ctx.key_epoch = c->key_epoch;
	memset(body + len, 0, all - len);
	if (suite != SFS_CIPHER_NONE) {
		err = sfs_seal_fragment(c, suite, &ctx, body, all, body,
					body + all);
		if (err)
			return err;
	}
	memcpy(rec, SFS_WAL_MAGIC, SFS_MAGIC_LEN);
	sfs_put64(rec + 8, seq);
	memcpy(rec + 16, uuid, SFS_UUID_LEN);
	sfs_put64(rec + 32, off);
	sfs_put32(rec + 40, len);
	sfs_put32(rec + 44, ct_len);
	sfs_put16(rec + SFS_WAL_HEADER_LEN_R1, suite);
	crc = sfs_crc32_update(SFS_CRC32_INIT, rec, SFS_WAL_HEADER_LEN);
	crc = sfs_crc32_update(crc, body, ct_len);
	sfs_put32(rec + SFS_WAL_HEADER_LEN, crc ^ SFS_CRC32_XOROUT);
	return 0;
}

/* ── Overlay construction ───────────────────────────────────────────────── */

static struct sfs_wal_unit *ov_unit(struct sfs_wal_overlay *ov,
				    const u8 uuid[16])
{
	u32 i;

	for (i = 0; i < ov->n; i++)
		if (memcmp(ov->u[i].uuid, uuid, 16) == 0)
			return &ov->u[i];
	if (ov->n == ov->cap) {
		u32 ncap = ov->cap ? ov->cap * 2 : 8;
		struct sfs_wal_unit *nu =
			sfs_alloc((size_t)ncap * sizeof(*nu));

		if (!nu)
			return NULL;
		if (ov->u) {
			memcpy(nu, ov->u, (size_t)ov->n * sizeof(*nu));
			sfs_free(ov->u);
		}
		ov->u = nu;
		ov->cap = ncap;
	}
	memset(&ov->u[ov->n], 0, sizeof(ov->u[ov->n]));
	memcpy(ov->u[ov->n].uuid, uuid, 16);
	return &ov->u[ov->n++];
}

/* Add a write behind the ones there are. Takes `data`, also on failure. */
static int unit_append(struct sfs_wal_unit *u, u64 off, u8 *data, u32 len)
{
	if (u->n == u->cap) {
		u32 ncap = u->cap ? u->cap * 2 : 8;
		struct sfs_wal_write *nw =
			sfs_alloc((size_t)ncap * sizeof(*nw));

		if (!nw) {
			sfs_free(data);
			return -ENOMEM;
		}
		if (u->w) {
			memcpy(nw, u->w, (size_t)u->n * sizeof(*nw));
			sfs_free(u->w);
		}
		u->w = nw;
		u->cap = ncap;
	}
	u->w[u->n].off = off;
	u->w[u->n].data = data;
	u->w[u->n].len = len;
	u->n++;
	return 0;
}

void sfs_wal_overlay_free(struct sfs_wal_overlay *ov)
{
	u32 i, j;

	for (i = 0; i < ov->n; i++) {
		for (j = 0; j < ov->u[i].n; j++)
			sfs_free(ov->u[i].w[j].data);
		sfs_free(ov->u[i].w);
	}
	sfs_free(ov->u);
	ov->u = NULL;
	ov->n = ov->cap = 0;
}

const struct sfs_wal_unit *sfs_wal_overlay_unit(const struct sfs_wal_overlay *ov,
						const u8 uuid[16])
{
	u32 i;

	for (i = 0; i < ov->n; i++)
		if (memcmp(ov->u[i].uuid, uuid, 16) == 0)
			return &ov->u[i];
	return NULL;
}

u64 sfs_wal_unit_max_end(const struct sfs_wal_unit *u)
{
	u64 end = 0;
	u32 i;

	if (!u)
		return 0;
	for (i = 0; i < u->n; i++)
		if (u->w[i].off + u->w[i].len > end)
			end = u->w[i].off + u->w[i].len;
	return end;
}

void sfs_wal_apply(const struct sfs_wal_unit *u, u8 *buf, u64 read_off,
		   u64 read_len)
{
	u64 read_end = read_off + read_len;
	u32 i;

	if (!u)
		return;
	for (i = 0; i < u->n; i++) {
		u64 start = u->w[i].off, end = start + u->w[i].len;
		u64 lo = start > read_off ? start : read_off;
		u64 hi = end < read_end ? end : read_end;

		if (lo < hi)
			memcpy(buf + (lo - read_off),
			       u->w[i].data + (lo - start), hi - lo);
	}
}

/* ── Replay ─────────────────────────────────────────────────────────────── */

struct wal_rec {
	u64 seq;
	const u8 *uuid;
	u64 off;
	u32 plain_len;
	u32 ct_len;
	u16 suite;
	const u8 *ct;
	u64 end;	/* offset behind the record */
};

/* The record at buf[at]. 1, or 0 where the log ends. */
static int wal_decode(const u8 *buf, u64 at, u64 size, u16 content_suite,
		      struct wal_rec *r)
{
	const u8 *h = buf + at;
	u32 head = SFS_WAL_HEADER_LEN, crc;

	if (at + SFS_WAL_PREFIX_LEN > size)
		return 0;
	if (memcmp(h, SFS_WAL_MAGIC, SFS_MAGIC_LEN) == 0) {
		r->suite = sfs_le16(h + SFS_WAL_HEADER_LEN_R1);
	} else if (memcmp(h, SFS_WAL_MAGIC_R1, SFS_MAGIC_LEN) == 0) {
		r->suite = content_suite;
		head = SFS_WAL_HEADER_LEN_R1;
	} else {
		return 0;
	}
	r->seq = sfs_le64(h + 8);
	r->uuid = h + 16;
	r->off = sfs_le64(h + 32);
	r->plain_len = sfs_le32(h + 40);
	r->ct_len = sfs_le32(h + 44);
	r->ct = h + head + 4;
	r->end = at + head + 4 + r->ct_len;
	if (r->end > size)
		return 0;
	crc = sfs_crc32_update(SFS_CRC32_INIT, h, head);
	crc = sfs_crc32_update(crc, r->ct, r->ct_len);
	return (crc ^ SFS_CRC32_XOROUT) == sfs_le32(h + head);
}

/* Open the record into a fresh buffer. */
static int wal_open(struct sfs_crypto *c, const struct wal_rec *r, u8 **out)
{
	int tag_len = sfs_record_tag_len(r->suite);
	struct sfs_blockctx ctx;
	const u8 *tag = NULL;
	u32 len = r->ct_len, got = 0;
	u8 *plain;
	int err;

	if (tag_len < 0 || len < (u32)tag_len || r->off + r->plain_len < r->off)
		return -EUCLEAN;
	if (tag_len) {
		len -= (u32)tag_len;
		tag = r->ct + len;
	}
	memcpy(ctx.uuid, r->uuid, SFS_UUID_LEN);
	ctx.frag = SFS_FRAG_HOLE_SENTINEL;
	ctx.version = r->seq;
	ctx.key_epoch = c->key_epoch;
	plain = sfs_alloc(len ? len : 1);
	if (!plain)
		return -ENOMEM;
	err = sfs_decrypt_fragment(c, r->suite, &ctx, r->ct, len, tag, plain,
				   &got);
	if (!err && got < r->plain_len)
		err = -EUCLEAN;
	if (err) {
		sfs_free(plain);
		return err;
	}
	*out = plain;
	return 0;
}

int sfs_wal_replay(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		   u64 region_start, u64 dev_len, u64 applied_seq,
		   struct sfs_wal_overlay *ov)
{
	u64 size = dev_len > region_start ? dev_len - region_start : 0;
	struct wal_rec r;
	u64 off, last = 0;
	u8 *buf;
	int err = 0;

	ov->max_seq = applied_seq;
	ov->nrec = 0;
	if (size > SFS_WAL_REGION_SIZE)
		size = SFS_WAL_REGION_SIZE;
	size -= size % SFS_BASE_BLOCK;
	if (size == 0)
		return 0;
	buf = sfs_alloc(size);
	if (!buf)
		return -ENOMEM;
	for (off = 0; off < size; off += SFS_BASE_BLOCK) {
		err = read(dev, region_start + off, buf + off);
		if (err)
			goto out;
	}

	for (off = 0; wal_decode(buf, off, size, c->content_cipher, &r) &&
		      r.seq > last; off = r.end) {
		struct sfs_wal_unit *u;
		u8 *plain;

		last = r.seq;
		if (r.seq <= applied_seq)
			continue;
		err = wal_open(c, &r, &plain);
		if (err)
			goto out;
		u = ov_unit(ov, r.uuid);
		if (!u) {
			sfs_free(plain);
			err = -ENOMEM;
			goto out;
		}
		err = unit_append(u, r.off, plain, r.plain_len);
		if (err)
			goto out;
		ov->nrec++;
		if (r.seq > ov->max_seq)
			ov->max_seq = r.seq;
	}
out:
	sfs_free(buf);
	if (err)
		sfs_wal_overlay_free(ov);
	return err;
}

/* ── Checkpoint ─────────────────────────────────────────────────────────── */

static int wal_touches(const struct sfs_wal_unit *u, u64 start, u64 end)
{
	u32 i;

	for (i = 0; i < u->n; i++)
		if (u->w[i].off < end && u->w[i].off + u->w[i].len > start)
			return 1;
	return 0;
}

/* What the content is made of. */
struct wal_fill {
	const struct sfs_cow_io *io;
	const struct sfs_record *old;
	const struct sfs_wal_unit *u;
	u8 exp;
	u8 *buf;		/* a whole fragment */
};

static int wal_plain(void *ud, u32 frag, u8 *out, u32 len)
{
	struct wal_fill *f = ud;
	u32 got;
	int err;

	memset(f->buf, 0, (size_t)1 << f->exp);
	if (frag < f->old->content.nfrags) {
		err = sfs_cow_read_frag(f->io, f->old, frag, f->buf, &got);
		if (err)
			return err;
	}
	sfs_wal_apply(f->u, f->buf, (u64)frag << f->exp, 1ULL << f->exp);
	memcpy(out, f->buf, len);
	return 0;
}

/* The attributes of `rec` with the time of now, in a fresh buffer. Those that
 * cannot be read stay as they are: the content does not depend on them. */
static int changed_now(const struct sfs_cow_io *io, const struct sfs_record *rec,
		       u8 **out, u32 *out_len)
{
	const u8 *xattrs = NULL;
	u32 kind, len = 0, xlen = 0, cap;
	struct sfs_attr a;
	u8 *blob = NULL;
	int err = 0;

	*out = NULL;
	if (sfs_meta_read_attr_blob(io->crypto, io->read, io->dev, rec, &a,
				    &kind, &blob, &len) || !blob)
		return 0;
	if (kind != SFS_ATTR_KIND_FILE ||
	    sfs_xattr_section_bytes(blob, len, &xattrs, &xlen))
		goto out;
	a.mtime = a.ctime = io->now(io->dev);
	a.mtime_nsec = a.ctime_nsec = 0;
	cap = SFS_ATTR_V2_SYMLINK_OFF + 2 + xlen + 4;
	*out = sfs_alloc(cap);
	if (*out)
		*out_len = sfs_attr_encode_x(&a, kind, xattrs, xlen, *out, cap);
	else
		err = -ENOMEM;
	if (*out && !*out_len) {
		sfs_free(*out);
		*out = NULL;
	}
out:
	sfs_free(blob);
	return err;
}

int sfs_wal_checkpoint_unit(const struct sfs_cow_io *io,
			    const struct sfs_wal_unit *u, u64 head_addr,
			    u64 *rec_addr)
{
	struct sfs_cow_change ch;
	struct sfs_record old;
	struct sfs_cow_frag *dirty = NULL;
	struct wal_fill fill = { .io = io, .old = &old, .u = u };
	struct sfs_cow_io here = *io;
	u8 *attr = NULL;
	u32 n, f, k;
	int err;

	*rec_addr = head_addr;
	err = sfs_cow_load_record(io, head_addr, &old);
	if (err)
		return err;

	memset(&ch, 0, sizeof(ch));
	ch.uuid = old.uuid;
	ch.head = head_addr;
	ch.min_size = sfs_record_size(&old);
	ch.final_size = sfs_wal_unit_max_end(u);
	if (ch.final_size < ch.min_size)
		ch.final_size = ch.min_size;
	if (ch.final_size == 0)
		goto out;
	/* It keeps its fragments: a later commit cuts it into larger ones, if
	 * there is room for all of it. */
	if (old.content.nfrags)
		here.max_exp = old.content.fragsize_exp;
	fill.exp = old.content.nfrags ? old.content.fragsize_exp
				      : sfs_cow_fragsize_exp(io, ch.final_size);
	n = (u32)((ch.final_size + (1ULL << fill.exp) - 1) >> fill.exp);
	dirty = sfs_zalloc((size_t)n * sizeof(*dirty));
	fill.buf = sfs_alloc((size_t)1 << fill.exp);
	if (!dirty || !fill.buf) {
		err = -ENOMEM;
		goto out;
	}
	for (f = 0, k = 0; f < n; f++) {
		u64 start = (u64)f << fill.exp;

		if (wal_touches(u, start, start + (1ULL << fill.exp)))
			dirty[k++].frag = f;
	}
	ch.dirty = dirty;
	ch.ndirty = k;
	ch.plain = wal_plain;
	ch.plain_ud = &fill;
	err = changed_now(io, &old, &attr, &ch.attr_len);
	ch.attr = attr;
	if (!err)
		err = sfs_cow_commit_unit(&here, &ch, rec_addr);
out:
	sfs_free(attr);
	sfs_free(fill.buf);
	sfs_free(dirty);
	sfs_record_free(&old);
	return err;
}
