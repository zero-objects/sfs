// SPDX-License-Identifier: GPL-2.0
/*
 * sfs UnitRecord codec. Port of unit.rs (UnitRecord::encode_fields, decode_v14)
 * and alt/record.rs (decode, the layout before v14). See sfs_record.h.
 */
#include "sfs_port.h"
#include "sfs_record.h"
#include "sfs_binding.h"
#include "sfs_encode.h"
#include "sfs_sign.h"

#define SFS_UNIT_MAGIC_R1 "\x73\x66\x73\x75\x00\x72\x31\x00" /* "sfsu\0r1\0" */

#define MIN_FRAGSIZE_EXP 12
#define MAX_FRAGSIZE_EXP 25

/* Bytes of an entry around its tag: version, addr, len, suite, tag_len. */
#define ENTRY_FIXED (8 + 8 + 4 + 2 + 1)

/* ── Bounded reader: after the first overrun every read yields zero ─────── */

struct rd {
	const u8 *p;
	u32 off, end;
	int bad;
};

static const u8 *rd_take(struct rd *r, u32 n)
{
	const u8 *p;

	if (r->bad || n > r->end - r->off) {
		r->bad = 1;
		return NULL;
	}
	p = r->p + r->off;
	r->off += n;
	return p;
}

static u8 rd_u8(struct rd *r)
{
	const u8 *p = rd_take(r, 1);

	return p ? *p : 0;
}

static u16 rd_u16(struct rd *r)
{
	const u8 *p = rd_take(r, 2);

	return p ? sfs_le16(p) : 0;
}

static u32 rd_u32(struct rd *r)
{
	const u8 *p = rd_take(r, 4);

	return p ? sfs_le32(p) : 0;
}

static u64 rd_u64(struct rd *r)
{
	const u8 *p = rd_take(r, 8);

	return p ? sfs_le64(p) : 0;
}

/* A presence byte, 0 or 1. */
static int rd_flag(struct rd *r)
{
	u8 v = rd_u8(r);

	if (v > 1)
		r->bad = 1;
	return !r->bad && v;
}

/* A count of items of at least `min` bytes each. */
static u32 rd_count(struct rd *r, u32 min)
{
	u32 n = rd_u32(r);

	if (!r->bad && n > (r->end - r->off) / min)
		r->bad = 1;
	return r->bad ? 0 : n;
}

static const u8 *rd_vv(struct rd *r, u32 *len)
{
	const u8 *p;

	*len = rd_u32(r);
	p = rd_take(r, *len);
	if (p && sfs_vv_check(p, *len))
		r->bad = 1;
	return p;
}

static void rd_pins(struct rd *r, struct sfs_stream *s)
{
	u32 i, from;

	s->pins_count = rd_count(r, 16 + 4);
	from = r->off;
	for (i = 0; i < s->pins_count && !r->bad; i++) {
		rd_take(r, 16);
		rd_take(r, rd_u32(r));
	}
	s->pins = r->p + from;
	s->pins_len = r->off - from;
}

static void rd_addrs(struct rd *r, const u8 **out, u32 *count)
{
	*count = rd_count(r, 8);
	*out = rd_take(r, *count * 8);
}

static void rd_db(struct rd *r, struct sfs_record *out)
{
	if (!rd_flag(r))
		return;
	out->db = rd_take(r, SFS_REC_DB_LEN);
	if (out->db && out->db[SFS_REC_DB_LEN - 1] > 1)
		r->bad = 1;
}

/* ── Rules every record keeps ───────────────────────────────────────────── */

static int mac_is_zero(const u8 *mac)
{
	u8 v = 0;
	int i;

	for (i = 0; i < SFS_FRAG_MAC_LEN; i++)
		v |= mac[i];
	return v == 0;
}

static int stream_rules(const struct sfs_stream *s, int with_macs)
{
	u32 i;

	for (i = 0; i < s->nfrags; i++) {
		const struct sfs_frag *f = &s->frags[i];
		int want = sfs_record_tag_len(f->suite);

		if (want < 0)
			return -EUCLEAN;
		if (f->tag_len != (sfs_frag_is_hole(f) ? 0 : want))
			return -EUCLEAN;
		if (with_macs && (f->version == 0) != mac_is_zero(f->mac))
			return -EUCLEAN;
	}
	return 0;
}

static int record_rules(const struct sfs_record *r)
{
	int v14 = r->form == SFS_REC_FORM_V14;
	int err;

	if (r->content.present &&
	    (r->content.fragsize_exp < MIN_FRAGSIZE_EXP ||
	     r->content.fragsize_exp > MAX_FRAGSIZE_EXP))
		return -EUCLEAN;
	/* The last fragment never holds more than a fragment (every reader
	 * sizes its buffers by the exponent). */
	if (r->content.present &&
	    r->content.last_frag_len > (1u << r->content.fragsize_exp))
		return -EUCLEAN;
	err = stream_rules(&r->content, v14);
	if (!err)
		err = stream_rules(&r->meta, v14);
	return err;
}

/* ── Format v14 ─────────────────────────────────────────────────────────── */

static int decode_stream(struct rd *r, int v14, struct sfs_stream *s,
			 void **own)
{
	u32 mac_len = v14 ? SFS_FRAG_MAC_LEN : 0;
	u32 i;

	s->present = 1;
	s->fragsize_exp = rd_u8(r);
	s->last_frag_len = rd_u32(r);
	s->vv = rd_vv(r, &s->vv_len);
	s->nfrags = rd_count(r, ENTRY_FIXED + mac_len);
	if (r->bad)
		return -EUCLEAN;
	if (s->nfrags) {
		s->frags = sfs_alloc((size_t)s->nfrags * sizeof(*s->frags));
		if (!s->frags)
			return -ENOMEM;
		*own = s->frags;
	}
	for (i = 0; i < s->nfrags; i++) {
		struct sfs_frag *f = &s->frags[i];
		const u8 *p = rd_take(r, ENTRY_FIXED + mac_len);

		if (!p)
			return -EUCLEAN;
		memset(f, 0, sizeof(*f));
		f->version = sfs_le64(p);
		p += 8;
		memcpy(f->mac, p, mac_len);
		p += mac_len;
		f->addr = sfs_le64(p);
		f->len = sfs_le32(p + 8);
		f->suite = sfs_le16(p + 12);
		f->tag_len = p[14];
		if (f->tag_len > SFS_FRAG_TAG_MAX)
			return -EUCLEAN;
		p = rd_take(r, f->tag_len);
		if (!p)
			return -EUCLEAN;
		memcpy(f->tag, p, f->tag_len);
	}
	rd_pins(r, s);
	return r->bad ? -EUCLEAN : 0;
}

static int decode_v14(struct rd *r, struct sfs_record *out)
{
	const u8 *uuid;
	u8 flags;
	int v14, err;

	out->form = rd_u8(r);
	if (out->form != SFS_REC_FORM_V14 && out->form != SFS_REC_FORM_ALT)
		return -EUCLEAN;
	v14 = out->form == SFS_REC_FORM_V14;
	uuid = rd_take(r, SFS_UUID_LEN);
	flags = rd_u8(r);
	if (r->bad || (flags & ~0x03u))
		return -EUCLEAN;
	memcpy(out->uuid, uuid, SFS_UUID_LEN);
	if (flags & 1) {
		err = decode_stream(r, v14, &out->content, &out->own[1]);
		if (err)
			return err;
	}
	if (flags & 2) {
		err = decode_stream(r, v14, &out->meta, &out->own[2]);
		if (err)
			return err;
	}
	if (rd_flag(r)) {
		int n = sfs_binding_check(r->p + r->off, r->end - r->off);

		if (n < 0)
			return n;
		out->binding_len = (u32)n;
		out->binding = rd_take(r, out->binding_len);
	}
	rd_db(r, out);
	if (v14) {
		out->write_epoch = rd_u64(r);
	} else {
		out->alt_payload_len = rd_u32(r);
		out->alt_payload = rd_take(r, out->alt_payload_len);
	}
	if (rd_flag(r))
		out->sig = rd_take(r, SFS_REC_SIG_LEN);
	if (rd_flag(r)) {
		out->has_parent = 1;
		out->parent = rd_u64(r);
	}
	rd_addrs(r, &out->strains, &out->strains_count);
	rd_addrs(r, &out->superseded, &out->superseded_count);
	if (rd_flag(r)) {
		out->has_entries_changed = 1;
		out->ec_secs = (s64)rd_u64(r);
		out->ec_nsec = rd_u32(r);
	}
	out->written_commit = rd_u64(r);
	out->written_number = rd_u32(r);
	if (r->bad || r->off != r->end)
		return -EUCLEAN;
	err = record_rules(out);
	if (err || v14)
		return err;
	if (out->binding)
		return -EUCLEAN;	/* the old signed part names no binding */
	return sfs_alt_payload_check(out);
}

/* ── Before v14 ─────────────────────────────────────────────────────────── */

struct alt_stream {
	const u8 *versions;	/* n × u64 */
	const u8 *locs;		/* n × (addr u64 ‖ len u32) */
	const u8 *tags;		/* n × 16, or NULL */
};

static void alt_stream(struct rd *r, struct sfs_stream *s, struct alt_stream *a)
{
	s->present = 1;
	s->nfrags = rd_count(r, 8);
	a->versions = rd_take(r, s->nfrags * 8);
	if (rd_count(r, 12) != s->nfrags)
		r->bad = 1;
	a->locs = rd_take(r, s->nfrags * 12);
	s->vv = rd_vv(r, &s->vv_len);
	s->fragsize_exp = rd_u8(r);
	s->last_frag_len = rd_u32(r);
	rd_pins(r, s);
}

/* A list of n × item bytes for each present stream (MACs, tags). */
static void alt_lists(struct rd *r, struct sfs_record *out, u32 item,
		      struct alt_stream a[2], int tags)
{
	struct sfs_stream *s[2] = { &out->content, &out->meta };
	int i;

	for (i = 0; i < 2; i++) {
		u32 n;
		const u8 *p;

		if (!s[i]->present)
			continue;
		n = rd_count(r, item);
		if (n != 0 && n != s[i]->nfrags)
			r->bad = 1;
		p = rd_take(r, n * item);
		if (tags && n)
			a[i].tags = p;
	}
}

static int alt_frags(struct sfs_stream *s, const struct alt_stream *a,
		     int content, const u8 *suites, u32 nsuites, u16 dflt,
		     void **own)
{
	static const u8 no_tag[SFS_GCM_TAG_LEN];
	u32 i;

	if (!s->nfrags)
		return 0;
	s->frags = sfs_zalloc((size_t)s->nfrags * sizeof(*s->frags));
	if (!s->frags)
		return -ENOMEM;
	*own = s->frags;
	for (i = 0; i < s->nfrags; i++) {
		struct sfs_frag *f = &s->frags[i];

		f->version = sfs_le64(a->versions + (size_t)i * 8);
		f->addr = sfs_le64(a->locs + (size_t)i * 12);
		f->len = sfs_le32(a->locs + (size_t)i * 12 + 8);
		f->suite = dflt;
		if (!content)
			continue;
		if (i < nsuites)
			f->suite = sfs_le16(suites + (size_t)i * 2);
		/* A tag beside the block: the form suite 3 names now. */
		if (a->tags && f->suite == SFS_CIPHER_GCM &&
		    memcmp(a->tags + (size_t)i * 16, no_tag, 16) != 0) {
			f->suite = SFS_CIPHER_GCM_RT;
			f->tag_len = SFS_GCM_TAG_LEN;
			memcpy(f->tag, a->tags + (size_t)i * 16, 16);
		}
	}
	return 0;
}

/*
 * The layout before v14. Every field after the streams is optional: the record
 * may end before any of them, and bytes behind the last one are ignored.
 */
static int decode_alt(struct rd *r, struct sfs_record *out)
{
	struct alt_stream a[2];
	struct sfs_alt_tail tail;
	const u8 *uuid, *suites = NULL;
	u32 nsuites = 0;
	u16 suite = SFS_CIPHER_GCM;	/* header.cipher */
	u8 flags;
	int err;

	memset(a, 0, sizeof(a));
	memset(&tail, 0, sizeof(tail));
	out->form = SFS_REC_FORM_ALT;
	uuid = rd_take(r, SFS_UUID_LEN);
	if (rd_flag(r)) {
		out->has_parent = 1;
		out->parent = rd_u64(r);
	}
	flags = rd_u8(r);
	if (r->bad || (flags & ~0x03u))
		return -EUCLEAN;
	memcpy(out->uuid, uuid, SFS_UUID_LEN);
	if (flags & 1)
		alt_stream(r, &out->content, &a[0]);
	if (flags & 2)
		alt_stream(r, &out->meta, &a[1]);
	if (r->off < r->end)
		rd_addrs(r, &out->strains, &out->strains_count);
	if (r->off < r->end && rd_flag(r))
		suite = rd_u16(r);
	if (r->off < r->end) {
		nsuites = rd_count(r, 2);
		suites = rd_take(r, nsuites * 2);
	}
	if (r->off < r->end && rd_flag(r))
		out->sig = rd_take(r, SFS_REC_SIG_LEN);
	if (r->off < r->end)
		rd_db(r, out);
	if (r->off < r->end)
		rd_addrs(r, &out->superseded, &out->superseded_count);
	/* The binding, the MACs and the signer's epoch of interim builds stay
	 * in the signed part only. */
	if (r->off < r->end && rd_flag(r)) {
		int n = r->bad ? -EUCLEAN :
			sfs_binding_check(r->p + r->off, r->end - r->off);

		if (n < 0)
			return n;
		tail.binding_len = (u32)n;
		tail.binding = rd_take(r, tail.binding_len);
	}
	if (r->off < r->end && rd_flag(r)) {
		u32 from = r->off;

		alt_lists(r, out, SFS_FRAG_MAC_LEN, a, 0);
		tail.macs = r->p + from;
		tail.macs_len = r->off - from;
		/* Lists that are all empty are signed as no lists. */
		if (tail.macs_len <= 4u * (out->content.present +
					   out->meta.present))
			tail.macs = NULL;
	}
	if (r->off < r->end && rd_flag(r))
		alt_lists(r, out, SFS_GCM_TAG_LEN, a, 1);
	if (r->off < r->end && rd_flag(r))
		tail.epoch = rd_take(r, 8);
	if (r->bad)
		return -EUCLEAN;

	err = alt_frags(&out->content, &a[0], 1, suites, nsuites, suite,
			&out->own[1]);
	if (!err)
		err = alt_frags(&out->meta, &a[1], 0, NULL, 0, SFS_CIPHER_GCM,
				&out->own[2]);
	if (!err)
		err = record_rules(out);
	if (!err)
		err = sfs_alt_payload_build(out, &tail);
	return err;
}

/* ── Envelope ───────────────────────────────────────────────────────────── */

u64 sfs_record_env_len(const u8 raw[4])
{
	u32 reclen = sfs_le32(raw);

	if (reclen < SFS_GCM_TAG_LEN || reclen > SFS_REC_MAX_LEN)
		return 0;
	return (u64)4 + SFS_GCM_NONCE_LEN + reclen;
}

static int record_parse(struct sfs_crypto *c, const u8 *raw, u32 raw_len,
			u64 addr, struct sfs_record *out, int verify)
{
	struct rd r;
	u8 aad[9];
	u8 *plain;
	u64 env;
	u32 len;
	int err;

	if (!c || !raw || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	env = raw_len >= 16 ? sfs_record_env_len(raw) : 0;
	if (env == 0 || env > raw_len)
		return -EUCLEAN;
	len = (u32)env - 16;
	plain = sfs_alloc(len);
	if (!plain)
		return -ENOMEM;
	out->own[0] = plain;
	sfs_put64(aad, addr);
	aad[8] = SFS_REC_AAD_TAG;
	err = sfs_meta_open(c, raw + 4, aad, sizeof(aad), raw + 16, len, plain,
			    &len);
	if (err)
		goto fail;

	err = -EUCLEAN;
	if (len < SFS_MAGIC_LEN + SFS_UUID_LEN + 4 ||
	    sfs_le32(plain + len - 4) != sfs_crc32(plain, len - 4))
		goto fail;
	r.p = plain;
	r.off = SFS_MAGIC_LEN;
	r.end = len - 4;
	r.bad = 0;
	if (memcmp(plain, SFS_UNIT_MAGIC, SFS_MAGIC_LEN) == 0)
		err = decode_v14(&r, out);
	else if (memcmp(plain, SFS_UNIT_MAGIC_R1, SFS_MAGIC_LEN) == 0)
		err = decode_alt(&r, out);
	if (!err && verify && c->sign_mode != SFS_SIGN_UNSIGNED)
		err = sfs_record_verify_sig(c, out, addr);
	if (!err)
		return 0;
fail:
	sfs_record_free(out);
	return err;
}

int sfs_record_parse(struct sfs_crypto *c, const u8 *raw, u32 raw_len,
		     u64 addr, struct sfs_record *out)
{
	return record_parse(c, raw, raw_len, addr, out, 1);
}

int sfs_record_parse_noverify(struct sfs_crypto *c, const u8 *raw, u32 raw_len,
			      u64 addr, struct sfs_record *out)
{
	return record_parse(c, raw, raw_len, addr, out, 0);
}

int sfs_record_load(struct sfs_crypto *c, sfs_block_read_fn read, void *dev,
		    u64 addr, int verify, struct sfs_record *out, u64 *env_len)
{
	u8 *raw, *more;
	u64 env, size, off;
	int err;

	memset(out, 0, sizeof(*out));
	raw = sfs_alloc(SFS_BASE_BLOCK);
	if (!raw)
		return -ENOMEM;
	err = read(dev, addr, raw);
	if (err)
		goto out;
	env = sfs_record_env_len(raw);
	if (env == 0) {
		err = -EUCLEAN;
		goto out;
	}
	size = (env + SFS_BASE_BLOCK - 1) & ~((u64)SFS_BASE_BLOCK - 1);
	if (size > SFS_BASE_BLOCK) {
		more = sfs_alloc(size);
		if (!more) {
			err = -ENOMEM;
			goto out;
		}
		memcpy(more, raw, SFS_BASE_BLOCK);
		sfs_free(raw);
		raw = more;
		for (off = SFS_BASE_BLOCK; off < size && !err;
		     off += SFS_BASE_BLOCK)
			err = read(dev, addr + off, raw + off);
		if (err)
			goto out;
	}
	err = record_parse(c, raw, (u32)size, addr, out, verify);
	if (!err && env_len)
		*env_len = env;
out:
	sfs_free(raw);
	return err;
}

void sfs_record_free(struct sfs_record *r)
{
	u32 i;

	for (i = 0; i < sizeof(r->own) / sizeof(r->own[0]); i++) {
		sfs_free(r->own[i]);
		r->own[i] = NULL;
	}
}

u64 sfs_stream_size(const struct sfs_stream *s)
{
	if (!s->present || s->nfrags == 0)
		return 0;
	return ((u64)s->nfrags - 1) * (1ULL << s->fragsize_exp) +
	       s->last_frag_len;
}

u64 sfs_record_size(const struct sfs_record *r)
{
	return sfs_stream_size(&r->content);
}

/* ── Encoder ────────────────────────────────────────────────────────────── */

static u64 stream_len(const struct sfs_stream *s, int v14)
{
	u64 n = 1 + 4 + 4 + (u64)s->vv_len + 4 + 4 + s->pins_len;
	u32 i;

	n += (u64)s->nfrags * (ENTRY_FIXED + (v14 ? SFS_FRAG_MAC_LEN : 0));
	for (i = 0; i < s->nfrags; i++)
		n += s->frags[i].tag_len;
	return n;
}

static u8 *put_bytes(u8 *p, const void *src, u32 len)
{
	if (len)
		memcpy(p, src, len);
	return p + len;
}

static u8 *put_stream(u8 *p, const struct sfs_stream *s, int v14)
{
	u32 i;

	*p++ = s->fragsize_exp;
	sfs_put32(p, s->last_frag_len);
	sfs_put32(p + 4, s->vv_len);
	p = put_bytes(p + 8, s->vv, s->vv_len);
	sfs_put32(p, s->nfrags);
	p += 4;
	for (i = 0; i < s->nfrags; i++) {
		const struct sfs_frag *f = &s->frags[i];

		sfs_put64(p, f->version);
		p += 8;
		if (v14)
			p = put_bytes(p, f->mac, SFS_FRAG_MAC_LEN);
		sfs_put64(p, f->addr);
		sfs_put32(p + 8, f->len);
		sfs_put16(p + 12, f->suite);
		p[14] = f->tag_len;
		p = put_bytes(p + 15, f->tag, f->tag_len);
	}
	sfs_put32(p, s->pins_count);
	return put_bytes(p + 4, s->pins, s->pins_len);
}

static u8 *put_addrs(u8 *p, const u8 *addrs, u32 count)
{
	sfs_put32(p, count);
	return put_bytes(p + 4, addrs, count * 8);
}

int sfs_record_encode(const struct sfs_record *r, u8 **out, u32 *out_len)
{
	int v14 = r->form == SFS_REC_FORM_V14;
	u64 cap;
	u8 *buf, *p;

	*out = NULL;
	*out_len = 0;
	if (r->form != SFS_REC_FORM_V14 && r->form != SFS_REC_FORM_ALT)
		return -EINVAL;
	if (record_rules(r) || (!v14 && (r->binding || !r->alt_payload)))
		return -EINVAL;

	/* Fixed fields with every option present: under 256 bytes. */
	cap = (u64)256 + r->binding_len + r->alt_payload_len +
	      (u64)r->strains_count * 8 + (u64)r->superseded_count * 8;
	if (r->content.present)
		cap += stream_len(&r->content, v14);
	if (r->meta.present)
		cap += stream_len(&r->meta, v14);
	if (cap + SFS_GCM_TAG_LEN > SFS_REC_MAX_LEN)
		return -EFBIG;
	buf = sfs_alloc((size_t)cap);
	if (!buf)
		return -ENOMEM;

	p = put_bytes(buf, SFS_UNIT_MAGIC, SFS_MAGIC_LEN);
	*p++ = r->form;
	p = put_bytes(p, r->uuid, SFS_UUID_LEN);
	*p++ = (r->content.present ? 1 : 0) | (r->meta.present ? 2 : 0);
	if (r->content.present)
		p = put_stream(p, &r->content, v14);
	if (r->meta.present)
		p = put_stream(p, &r->meta, v14);
	*p++ = r->binding ? 1 : 0;
	if (r->binding)
		p = put_bytes(p, r->binding, r->binding_len);
	*p++ = r->db ? 1 : 0;
	if (r->db)
		p = put_bytes(p, r->db, SFS_REC_DB_LEN);
	if (v14) {
		sfs_put64(p, r->write_epoch);
		p += 8;
	} else {
		sfs_put32(p, r->alt_payload_len);
		p = put_bytes(p + 4, r->alt_payload, r->alt_payload_len);
	}
	*p++ = r->sig ? 1 : 0;
	if (r->sig)
		p = put_bytes(p, r->sig, SFS_REC_SIG_LEN);
	*p++ = r->has_parent ? 1 : 0;
	if (r->has_parent) {
		sfs_put64(p, r->parent);
		p += 8;
	}
	p = put_addrs(p, r->strains, r->strains_count);
	p = put_addrs(p, r->superseded, r->superseded_count);
	*p++ = r->has_entries_changed ? 1 : 0;
	if (r->has_entries_changed) {
		sfs_put64(p, (u64)r->ec_secs);
		sfs_put32(p + 8, r->ec_nsec);
		p += 12;
	}
	sfs_put64(p, r->written_commit);
	sfs_put32(p + 8, r->written_number);
	p += 12;
	sfs_put32(p, sfs_crc32(buf, (u32)(p - buf)));
	p += 4;
	*out = buf;
	*out_len = (u32)(p - buf);
	return 0;
}

/* ── Version vectors ────────────────────────────────────────────────────── */

#define SYNC_ID_LIMIT (1ULL << 48)

int sfs_vv_check(const u8 *vv, u32 vv_len)
{
	u32 count, i;

	if (vv_len < 2)
		return -EUCLEAN;
	count = sfs_le16(vv);
	if (vv_len != 2 + count * 10)
		return -EUCLEAN;
	for (i = 0; i < count; i++) {
		const u8 *e = vv + 2 + (size_t)i * 10;
		u64 sync = sfs_le64(e + 2);

		if (sync == 0 || sync >= SYNC_ID_LIMIT)
			return -EUCLEAN;
		if (i && sfs_le16(e - 10) >= sfs_le16(e))
			return -EUCLEAN;
	}
	return 0;
}

int sfs_vv_bump(const u8 *vv, u32 vv_len, u16 alias, u8 *out, u64 *sync_out)
{
	static const u8 empty[2];
	u32 count, i, pos;
	u64 last = 0;
	int found = 0;

	if (!vv) {
		vv = empty;
		vv_len = 2;
	}
	if (sfs_vv_check(vv, vv_len))
		return -EUCLEAN;
	count = sfs_le16(vv);
	pos = count;
	for (i = 0; i < count; i++) {
		const u8 *e = vv + 2 + (size_t)i * 10;
		u16 a = sfs_le16(e);
		u64 sync = sfs_le64(e + 2);

		if (a >= alias && pos == count) {
			pos = i;
			found = a == alias;
		}
		if (alias == SFS_IMPLICIT_ALIAS ? a == alias
						: a != SFS_IMPLICIT_ALIAS)
			last = sync > last ? sync : last;
	}
	if (last + 1 >= SYNC_ID_LIMIT || (!found && count == 0xFFFF))
		return -EUCLEAN;
	*sync_out = last + 1;
	memcpy(out, vv, 2 + (size_t)pos * 10);
	sfs_put16(out + 2 + (size_t)pos * 10, alias);
	sfs_put64(out + 4 + (size_t)pos * 10, last + 1);
	if (found) {
		memcpy(out + 2 + (size_t)(pos + 1) * 10,
		       vv + 2 + (size_t)(pos + 1) * 10,
		       (size_t)(count - pos - 1) * 10);
		return (int)vv_len;
	}
	memcpy(out + 2 + (size_t)(pos + 1) * 10, vv + 2 + (size_t)pos * 10,
	       (size_t)(count - pos) * 10);
	sfs_put16(out, (u16)(count + 1));
	return (int)(vv_len + 10);
}
