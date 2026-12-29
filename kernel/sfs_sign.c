// SPDX-License-Identifier: GPL-2.0
/*
 * sfs record-signature layer. Port of the Rust reference; see
 * sfs_sign.h for the wire layouts and the read-vs-write membership gates.
 *
 * Pure format code: builds in the kernel and in the userspace harness.
 */
#include "sfs_port.h"
#include "sfs_sign.h"
#include "sfs_binding.h"
#include "sfs_encode.h"

void sfs_sign_buf_free(void *p)
{
	sfs_free(p);
}

/* Backend-SHA512 shim in the sfs_sha512_fn shape (priv = backend). */
static int sign_sha512(void *priv, const u8 *p1, u32 l1, const u8 *p2, u32 l2,
		       const u8 *p3, u32 l3, u8 out[64])
{
	const struct sfs_crypto_backend *be = priv;

	if (!be || !be->sha512)
		return -EINVAL;
	return be->sha512(p1, l1, p2, l2, p3, l3, out);
}

/* ── Writer-Set object (writerset.rs) ────────────────────────────────────── */

#define WSET_TAG      "sfsu-wse2"
#define WSET_TAG_ALT  "sfsu-wset"	/* before v14 */
#define WSET_TAG_LEN  9
#define WSET_SIG_LEN  64
/* tag(9) + epoch(8) + key_epoch(8) + owner(32) + n(4) + r(4) + sig(64), before
 * v14 */
#define WSET_MIN_BLOB_LEN (WSET_TAG_LEN + 8 + 8 + 32 + 4 + 4 + WSET_SIG_LEN)
/* What v14 added: container(16) + before_v14(1). */
#define WSET_V14_LEN (SFS_CONTAINER_ID_LEN + 1)

static int names_no_container(const struct sfs_wset *ws)
{
	static const u8 none[SFS_CONTAINER_ID_LEN];

	return memcmp(ws->container, none, sizeof(none)) == 0;
}

int sfs_wset_parse(const struct sfs_crypto_backend *be,
		   const u8 *blob, u32 blob_len, struct sfs_wset *out)
{
	u32 off, n, r, writers_end, signing_len;
	u64 need, with_epochs;
	int alt, ok;

	if (!be || !blob || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));

	/* 1. minimum length + domain tag. */
	if (blob_len < WSET_MIN_BLOB_LEN)
		return -EINVAL;
	alt = memcmp(blob, WSET_TAG_ALT, WSET_TAG_LEN) == 0;
	if (!alt && (memcmp(blob, WSET_TAG, WSET_TAG_LEN) != 0 ||
		     blob_len < WSET_MIN_BLOB_LEN + WSET_V14_LEN))
		return -EINVAL;
	off = WSET_TAG_LEN;

	/* 2. epoch, key_epoch, owner_pubkey, container, before_v14. */
	out->epoch = sfs_le64(blob + off);
	off += 8;
	out->key_epoch = sfs_le64(blob + off);
	off += 8;
	memcpy(out->owner_pubkey, blob + off, 32);
	off += 32;
	if (!alt) {
		memcpy(out->container, blob + off, SFS_CONTAINER_ID_LEN);
		off += WSET_V14_LEN;
		if (names_no_container(out) || blob[off - 1] > 1)
			return -EINVAL;
	}

	/* 3. n writers — bounds-check BEFORE any use. */
	n = sfs_le32(blob + off);
	off += 4;
	need = (u64)off + (u64)n * 32 + 4;
	if (need > blob_len)
		return -EINVAL;
	out->nwriters = n;
	out->writers = blob + off;
	writers_end = off + n * 32;

	/* 4. r removed, then their removal epochs — the blob length must match
	 * EXACTLY. Only the form before v14 may leave the epochs out. */
	r = sfs_le32(blob + writers_end);
	need = (u64)writers_end + 4 + (u64)r * 32;
	with_epochs = need + (u64)r * 8;
	if (with_epochs + WSET_SIG_LEN == blob_len)
		need = with_epochs;
	else if (!alt || need + WSET_SIG_LEN != blob_len)
		return -EINVAL;
	out->nremoved = r;
	out->removed = blob + writers_end + 4;
	signing_len = (u32)need;

	/* 5. owner signature over the signing region, against the EMBEDDED
	 * owner pubkey. Fail-closed. */
	ok = sfs_ed25519_verify(sign_sha512, (void *)be, out->owner_pubkey,
				blob, signing_len, blob + signing_len);
	if (ok != 1) {
		memset(out, 0, sizeof(*out));
		return ok < 0 ? ok : -EUCLEAN;
	}
	return 0;
}

int sfs_wset_contains(const struct sfs_wset *ws, const u8 pub[32])
{
	u32 i;

	for (i = 0; i < ws->nwriters; i++)
		if (memcmp(ws->writers + (size_t)i * 32, pub, 32) == 0)
			return 1;
	return 0;
}

int sfs_wset_reader_ok(const struct sfs_wset *ws, const u8 pub[32])
{
	u32 i;

	if (sfs_wset_contains(ws, pub))
		return 1;
	for (i = 0; i < ws->nremoved; i++)
		if (memcmp(ws->removed + (size_t)i * 32, pub, 32) == 0)
			return 1;
	return 0;
}

/* ── The signed part ────────────────────────────────────────────────────── */

#define SIG_TAG      "sfsu-v14-sig"
#define SIG_TAG_LEN  12
#define ALT_SIG_TAG  "sfsu-sig"
#define ALT_DB_TAG   "sfsu-db"
#define ALT_BD_TAG   "sfsu-bd"
#define ALT_MAC_TAG  "sfsu-mac"
#define ALT_KE_TAG   "sfsu-ke"

static u8 *put_bytes(u8 *p, const void *src, u32 len)
{
	if (len)
		memcpy(p, src, len);
	return p + len;
}

static u8 stream_flags(const struct sfs_record *r)
{
	return (r->content.present ? 1 : 0) | (r->meta.present ? 2 : 0);
}

int sfs_signing_payload(const struct sfs_record *rec,
			const u8 container_id[SFS_CONTAINER_ID_LEN],
			u8 **out, u32 *out_len)
{
	const struct sfs_stream *s[2] = { &rec->content, &rec->meta };
	size_t cap = SIG_TAG_LEN + SFS_UUID_LEN + 1 + 1 + 1 + 8 +
		     SFS_CONTAINER_ID_LEN;
	u8 *buf, *p;
	u32 i;
	int k;

	*out = NULL;
	if (rec->form == SFS_REC_FORM_ALT) {
		buf = sfs_alloc(rec->alt_payload_len);
		if (!buf)
			return -ENOMEM;
		put_bytes(buf, rec->alt_payload, rec->alt_payload_len);
		*out = buf;
		*out_len = rec->alt_payload_len;
		return 0;
	}

	for (k = 0; k < 2; k++)
		if (s[k]->present)
			cap += 13 + s[k]->vv_len + (size_t)s[k]->nfrags *
			       (8 + SFS_FRAG_MAC_LEN);
	cap += (rec->binding ? rec->binding_len : 0) +
	       (rec->db ? SFS_REC_DB_LEN : 0);
	if (cap > 0xFFFFFFFFu)
		return -EFBIG;
	buf = sfs_alloc(cap);
	if (!buf)
		return -ENOMEM;
	p = put_bytes(buf, SIG_TAG, SIG_TAG_LEN);
	p = put_bytes(p, rec->uuid, SFS_UUID_LEN);
	*p++ = stream_flags(rec);
	for (k = 0; k < 2; k++) {
		if (!s[k]->present)
			continue;
		*p++ = s[k]->fragsize_exp;
		sfs_put32(p, s[k]->last_frag_len);
		sfs_put32(p + 4, s[k]->vv_len);
		p = put_bytes(p + 8, s[k]->vv, s[k]->vv_len);
		sfs_put32(p, s[k]->nfrags);
		p += 4;
		for (i = 0; i < s[k]->nfrags; i++) {
			sfs_put64(p, s[k]->frags[i].version);
			p = put_bytes(p + 8, s[k]->frags[i].mac,
				      SFS_FRAG_MAC_LEN);
		}
	}
	*p++ = rec->binding ? 1 : 0;
	if (rec->binding)
		p = put_bytes(p, rec->binding, rec->binding_len);
	*p++ = rec->db ? 1 : 0;
	if (rec->db)
		p = put_bytes(p, rec->db, SFS_REC_DB_LEN);
	sfs_put64(p, rec->write_epoch);
	p = put_bytes(p + 8, container_id, SFS_CONTAINER_ID_LEN);
	*out = buf;
	*out_len = (u32)(p - buf);
	return 0;
}

/* The part of the old payload that follows from the record's fields. */
static int alt_payload_fields(const struct sfs_record *rec, size_t extra,
			      u8 **out, u32 *out_len)
{
	const struct sfs_stream *s[2] = { &rec->content, &rec->meta };
	size_t cap = 8 + SFS_UUID_LEN + 1 + 7 + SFS_REC_DB_LEN + extra;
	u8 *buf, *p;
	u32 i;
	int k;

	for (k = 0; k < 2; k++)
		if (s[k]->present)
			cap += 13 + s[k]->vv_len + (size_t)s[k]->nfrags * 8;
	buf = sfs_alloc(cap);
	if (!buf)
		return -ENOMEM;
	p = put_bytes(buf, ALT_SIG_TAG, 8);
	p = put_bytes(p, rec->uuid, SFS_UUID_LEN);
	*p++ = stream_flags(rec);
	for (k = 0; k < 2; k++) {
		if (!s[k]->present)
			continue;
		sfs_put32(p, s[k]->nfrags);
		p += 4;
		for (i = 0; i < s[k]->nfrags; i++, p += 8)
			sfs_put64(p, s[k]->frags[i].version);
		sfs_put32(p, s[k]->vv_len);
		p = put_bytes(p + 4, s[k]->vv, s[k]->vv_len);
		*p++ = s[k]->fragsize_exp;
		sfs_put32(p, s[k]->last_frag_len);
		p += 4;
	}
	if (rec->db) {
		p = put_bytes(p, ALT_DB_TAG, 7);
		p = put_bytes(p, rec->db, SFS_REC_DB_LEN);
	}
	*out = buf;
	*out_len = (u32)(p - buf);
	return 0;
}

int sfs_alt_payload_build(struct sfs_record *rec, const struct sfs_alt_tail *t)
{
	u8 *buf, *p;
	u32 len;
	int err;

	err = alt_payload_fields(rec, (size_t)7 + t->binding_len + 8 +
				 t->macs_len + 7 + 8, &buf, &len);
	if (err)
		return err;
	p = buf + len;
	if (t->binding) {
		p = put_bytes(p, ALT_BD_TAG, 7);
		p = put_bytes(p, t->binding, t->binding_len);
	}
	if (t->macs) {
		p = put_bytes(p, ALT_MAC_TAG, 8);
		p = put_bytes(p, t->macs, t->macs_len);
	}
	if (t->epoch) {
		p = put_bytes(p, ALT_KE_TAG, 7);
		p = put_bytes(p, t->epoch, 8);
	}
	rec->own[3] = buf;
	rec->alt_payload = buf;
	rec->alt_payload_len = (u32)(p - buf);
	return 0;
}

int sfs_alt_payload_check(const struct sfs_record *rec)
{
	const struct sfs_stream *s[2] = { &rec->content, &rec->meta };
	const u8 *b = rec->alt_payload;
	u32 end = rec->alt_payload_len, off;
	u8 *want;
	int err, k;

	err = alt_payload_fields(rec, 0, &want, &off);
	if (err)
		return err;
	if (off > end || memcmp(b, want, off) != 0)
		err = -EUCLEAN;
	sfs_free(want);
	if (err)
		return err;
	if (end - off >= 7 && memcmp(b + off, ALT_BD_TAG, 7) == 0) {
		int n = sfs_binding_check(b + off + 7, end - off - 7);

		if (n < 0)
			return n;
		off += 7 + (u32)n;
	}
	if (end - off >= 8 && memcmp(b + off, ALT_MAC_TAG, 8) == 0) {
		off += 8;
		for (k = 0; k < 2; k++) {
			u32 n;

			if (!s[k]->present)
				continue;
			if (end - off < 4)
				return -EUCLEAN;
			n = sfs_le32(b + off);
			off += 4;
			if ((n && n != s[k]->nfrags) ||
			    n > (end - off) / SFS_FRAG_MAC_LEN)
				return -EUCLEAN;
			off += n * SFS_FRAG_MAC_LEN;
		}
	}
	if (end - off >= 15 && memcmp(b + off, ALT_KE_TAG, 7) == 0)
		off += 15;
	return off == end ? 0 : -EUCLEAN;
}

/* ── record verification (READ gate) ────────────────────────────────────── */

int sfs_record_verify_sig(const struct sfs_crypto *c,
			  const struct sfs_record *rec, u64 addr)
{
	u8 *payload = NULL;
	u32 payload_len = 0;
	int err, ok;

	if (c->sign_mode == SFS_SIGN_UNSIGNED)
		return 0;
	if (c->sign_mode != SFS_SIGN_SIGNED &&
	    c->sign_mode != SFS_SIGN_WRITERSET)
		return -EUCLEAN;   /* unknown mode: fail closed (match-arm parity) */

	/* Verify-result cache: records are immutable at an address within a
	 * session, so one verified load covers every re-parse (inode read,
	 * CoW head re-read, maintenance walk). */
	if (c->sig_cached && c->sig_cached(c->sig_cache_priv, addr))
		return 0;

	/* Signature missing in a signed container: fail closed. */
	if (!rec->sig) {
		sfs_warn("record @%llu: signature missing in %s container",
			      (unsigned long long)addr,
			      c->sign_mode == SFS_SIGN_SIGNED ? "Signed" : "WriterSet");
		return -EUCLEAN;
	}

	err = sfs_signing_payload(rec, c->container_id, &payload, &payload_len);
	if (err)
		return err;

	if (c->sign_mode == SFS_SIGN_SIGNED) {
		ok = sfs_ed25519_verify(sign_sha512, (void *)c->be,
					c->writer_pubkey, payload, payload_len,
					rec->sig);
	} else {
		/* WriterSet: EXISTING on-disk record → writers ∪ removed
		 *. Set not loaded → fail
		 * closed. */
		const struct sfs_wset *ws = c->wset;
		u32 i;

		ok = 0;
		if (ws) {
			for (i = 0; i < ws->nwriters + ws->nremoved && !ok; i++) {
				const u8 *member = i < ws->nwriters
					? ws->writers + (size_t)i * 32
					: ws->removed + (size_t)(i - ws->nwriters) * 32;

				ok = sfs_ed25519_verify(sign_sha512,
							(void *)c->be, member,
							payload, payload_len,
							rec->sig);
			}
		}
	}
	sfs_free(payload);

	if (ok < 0)
		return ok;
	if (ok != 1) {
		sfs_warn("record @%llu: signature verification failed (%s, fail-closed)",
			      (unsigned long long)addr,
			      c->sign_mode == SFS_SIGN_SIGNED ? "Signed" : "WriterSet");
		return -EUCLEAN;
	}

	if (c->sig_cache_put)
		(void)c->sig_cache_put(c->sig_cache_priv, addr);
	return 0;
}

/* ── record signing (write_unit_record, Fresh intent) ───────────────────── */

int sfs_record_sign(const struct sfs_crypto *c, struct sfs_record *rec,
		    u8 sig[SFS_REC_SIG_LEN])
{
	u8 *payload = NULL;
	u32 payload_len = 0;
	int err;

	rec->form = SFS_REC_FORM_V14;
	rec->write_epoch = c->key_epoch;
	rec->alt_payload = NULL;
	rec->alt_payload_len = 0;
	rec->sig = NULL;
	if (c->sign_mode == SFS_SIGN_UNSIGNED)
		return 0;
	/* Fail-closed: a signed container must never receive an unsigned
	 * record; without the key the write is refused. */
	if (!c->sign_key)
		return -EKEYREJECTED;

	err = sfs_signing_payload(rec, c->container_id, &payload, &payload_len);
	if (err)
		return err;
	err = sfs_ed25519_sign(sign_sha512, (void *)c->be, c->sign_key,
			       payload, payload_len, sig);
	sfs_free(payload);
	if (err)
		return err;
	rec->sig = sig;
	return 0;
}

/* ── signing-context init (mount / harness open) ─────────────────────────── */

int sfs_sign_ctx_init(struct sfs_crypto *c, const struct sfs_header *hdr,
		      const u8 body[SFS_HEADER_BODY_LEN],
		      sfs_block_read_fn read, void *dev,
		      struct sfs_wset **wset_out, u8 **blob_out)
{
	u64 addr, len64;
	u32 len, nblocks, i;
	u8 *blob;
	struct sfs_wset *ws;
	int err;

	*wset_out = NULL;
	*blob_out = NULL;
	c->sign_mode = hdr->sign_mode;
	c->wset = NULL;
	memcpy(c->writer_pubkey, body + SFS_H_WRITER_PUBKEY_OFF, 32);

	/* What is signed names the container, and the key ring has its id. */
	if (hdr->sign_mode != SFS_SIGN_UNSIGNED && !c->k_int_ready)
		return -ENOKEY;
	if (hdr->sign_mode != SFS_SIGN_WRITERSET)
		return 0;

	/* Writer-Set blob location: present flag @34, addr‖len @35
	 *. */
	if (body[SFS_H_WRITER_SET_PRESENT_OFF] == 0) {
		sfs_warn("WriterSet container has no Writer-Set blob location");
		return -EUCLEAN;
	}
	addr = sfs_le64(body + SFS_H_WRITER_SET_DATA_OFF);
	len64 = sfs_le64(body + SFS_H_WRITER_SET_DATA_OFF + 8);
	if (addr == 0 || len64 == 0 || (addr & (SFS_BASE_BLOCK - 1)) ||
	    len64 > 16u * 1024 * 1024) {
		sfs_warn("Writer-Set blob address/length invalid");
		return -EUCLEAN;
	}
	len = (u32)len64;
	nblocks = (len + SFS_BASE_BLOCK - 1) / SFS_BASE_BLOCK;

	blob = sfs_alloc((size_t)nblocks * SFS_BASE_BLOCK);
	if (!blob)
		return -ENOMEM;
	for (i = 0; i < nblocks; i++) {
		err = read(dev, addr + (u64)i * SFS_BASE_BLOCK,
			   blob + (size_t)i * SFS_BASE_BLOCK);
		if (err)
			goto fail_blob;
	}

	ws = sfs_alloc(sizeof(*ws));
	if (!ws) {
		err = -ENOMEM;
		goto fail_blob;
	}
	err = sfs_wset_parse(c->be, blob, len, ws);
	if (err) {
		sfs_warn("Writer-Set blob rejected (%d)", err);
		err = -EUCLEAN;
		goto fail_ws;
	}

	/* Header cross-checks (load_and_verify_writerset):
	 * owner must match, epoch must match the header high-water mark, and
	 * the set may not claim a re-key the container never reached. */
	if (memcmp(ws->owner_pubkey, body + SFS_H_OWNER_PUBKEY_OFF, 32) != 0) {
		sfs_warn("Writer-Set owner_pubkey does not match header");
		err = -EUCLEAN;
		goto fail_ws;
	}
	/* The set of another container of the same owner. */
	if (!names_no_container(ws) &&
	    memcmp(ws->container, c->container_id, sizeof(ws->container)) != 0) {
		sfs_warn("Writer-Set belongs to another container");
		err = -EUCLEAN;
		goto fail_ws;
	}
	if (ws->epoch != sfs_le64(body + SFS_H_WRITER_SET_EPOCH_OFF)) {
		sfs_warn("Writer-Set epoch %llu != header epoch %llu",
			      (unsigned long long)ws->epoch,
			      (unsigned long long)sfs_le64(body + SFS_H_WRITER_SET_EPOCH_OFF));
		err = -EUCLEAN;
		goto fail_ws;
	}
	if (ws->key_epoch > hdr->key_epoch) {
		sfs_warn("Writer-Set key_epoch %llu exceeds header key_epoch %llu",
			      (unsigned long long)ws->key_epoch,
			      (unsigned long long)hdr->key_epoch);
		err = -EUCLEAN;
		goto fail_ws;
	}

	c->wset = ws;
	*wset_out = ws;
	*blob_out = blob;
	return 0;

fail_ws:
	sfs_free(ws);
fail_blob:
	sfs_free(blob);
	return err;
}
