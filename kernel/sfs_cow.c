// SPDX-License-Identifier: GPL-2.0
/*
 * sfs copy-on-write core. See sfs_cow.h for the model.
 */
#include "sfs_cow.h"
#include "sfs_encode.h"
#include "sfs_falloc.h"
#include "sfs_meta.h"
#include "sfs_port.h"
#include "sfs_sign.h"
#include "sfs_tail.h"

/* ── Written-extent tracking, see sfs_cow.h ─────────────────── */

/* First index whose extent could overlap-or-follow `start`
 * (binary search on v[i].end >= start... linear tail fast path first). */
static u32 ext_lower_bound(const struct sfs_extents *x, u64 start)
{
	u32 lo = 0, hi = x->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (x->v[mid].end < start)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

int sfs_extents_add(struct sfs_extents *x, u64 start, u64 end)
{
	u32 i, j;

	if (end <= start)
		return 0;

	/* Sequential-append fast path: extend the last extent in place. */
	if (x->n && start <= x->v[x->n - 1].end &&
	    start >= x->v[x->n - 1].start) {
		if (end > x->v[x->n - 1].end)
			x->v[x->n - 1].end = end;
		return 0;
	}

	if (x->n == x->cap) {
		u32 ncap = x->cap ? x->cap * 2 : 8;
		struct sfs_ext *nv = sfs_alloc((size_t)ncap * sizeof(*nv));

		if (!nv)
			return -ENOMEM;
		if (x->v) {
			memcpy(nv, x->v, (size_t)x->n * sizeof(*nv));
			sfs_free(x->v);
		}
		x->v = nv;
		x->cap = ncap;
	}

	/* Merge every extent overlapping or touching [start, end). */
	i = ext_lower_bound(x, start);
	j = i;
	while (j < x->n && x->v[j].start <= end) {
		if (x->v[j].start < start)
			start = x->v[j].start;
		if (x->v[j].end > end)
			end = x->v[j].end;
		j++;
	}
	if (i == j) {   /* pure insert at i */
		memmove(x->v + i + 1, x->v + i,
			(size_t)(x->n - i) * sizeof(*x->v));
		x->n++;
	} else if (j - i > 1) {   /* collapse the merged run into one slot */
		memmove(x->v + i + 1, x->v + j,
			(size_t)(x->n - j) * sizeof(*x->v));
		x->n -= (j - i - 1);
	}
	x->v[i].start = start;
	x->v[i].end = end;
	return 0;
}

void sfs_extents_clamp(struct sfs_extents *x, u64 size)
{
	while (x->n && x->v[x->n - 1].start >= size)
		x->n--;
	if (x->n && x->v[x->n - 1].end > size)
		x->v[x->n - 1].end = size;
}

int sfs_extents_intersects(const struct sfs_extents *x, u64 start, u64 end)
{
	u32 i = ext_lower_bound(x, start + 1);   /* first with .end > start */

	return i < x->n && x->v[i].start < end;
}

void sfs_extents_free(struct sfs_extents *x)
{
	sfs_free(x->v);
	x->v = NULL;
	x->n = x->cap = 0;
}

static u64 cow_round_up(u64 n)
{
	if (n == 0)
		return SFS_BASE_BLOCK;
	return (n + SFS_BASE_BLOCK - 1) & ~((u64)SFS_BASE_BLOCK - 1);
}

/* ── Transfers ──────────────────────────────────────────────────────────── */

int sfs_cow_write_content(const struct sfs_cow_io *io, u64 addr, const u8 *data,
			  u64 len)
{
	if (io->write_content)
		return io->write_content(io->dev, addr, data, len);
	return io->write(io->dev, addr, data, len);
}

int sfs_cow_read_content(const struct sfs_cow_io *io, u64 addr, u8 *buf, u64 len)
{
	u64 off;
	int err;

	if (io->read_bulk)
		return io->read_bulk(io->dev, addr, buf, len);
	for (off = 0; off < len; off += SFS_BASE_BLOCK) {
		err = io->read(io->dev, addr + off, buf + off);
		if (err)
			return err;
	}
	return 0;
}

int sfs_cow_read_stored(const struct sfs_cow_io *io, u64 addr, u32 len,
			u8 **buf, const u8 **data)
{
	u64 base = addr & ~((u64)SFS_BASE_BLOCK - 1);
	u32 off = (u32)(addr - base);
	int err;

	*buf = sfs_alloc(cow_round_up((u64)off + len));
	if (!*buf)
		return -ENOMEM;
	err = sfs_cow_read_content(io, base, *buf, (u64)off + len);
	if (err) {
		sfs_free(*buf);
		*buf = NULL;
		return err;
	}
	*data = *buf + off;
	return 0;
}

int sfs_cow_place(const struct sfs_cow_io *io, const u8 *data, u32 len,
		  u64 *addr)
{
	u64 a;
	int err;

	if (len > 0 && len < SFS_BASE_BLOCK && io->alloc_packed &&
	    io->write_packed) {
		a = io->alloc_packed(io->dev, len, SFS_PACK_CONTENT);
		if (a == 0)
			return -ENOSPC;
		err = io->write_packed(io->dev, a, data, len);
	} else {
		a = io->alloc(io->dev, len);
		if (a == 0)
			return -ENOSPC;
		err = sfs_cow_write_content(io, a, data, len);
	}
	if (!err)
		*addr = a;
	return err;
}

/* Give a replaced block, or part of a shared one, back with the commit. */
static void cow_retire(const struct sfs_cow_io *io, u64 addr, u32 len)
{
	if (io->retire_block && len)
		io->retire_block(io->dev, addr, len);
}

/* ── Records ────────────────────────────────────────────────────────────── */

int sfs_cow_load_record(const struct sfs_cow_io *io, u64 addr,
			struct sfs_record *out)
{
	return sfs_record_load(io->crypto, io->read, io->dev, addr, 1, out,
			       NULL);
}

int sfs_cow_put_record(const struct sfs_cow_io *io, struct sfs_record *rec,
		       int fresh, u64 *addr)
{
	u8 sig[SFS_REC_SIG_LEN];
	u8 *enc = NULL, *blk = NULL;
	u32 len = 0, total = 0;
	u64 a;
	int err;

	*addr = 0;
	if (fresh) {
		err = sfs_record_sign(io->crypto, rec, sig);
		if (err)
			return err;
	}
	if (io->written->commit < io->commit_seq + 1) {
		io->written->commit = io->commit_seq + 1;
		io->written->number = 0;
	}
	rec->written_commit = io->commit_seq + 1;
	rec->written_number = ++io->written->number;
	err = sfs_record_encode(rec, &enc, &len);
	if (fresh)
		rec->sig = NULL;	/* it was in `sig` */
	if (err)
		return err;
	a = io->alloc(io->dev, (u64)len + SFS_REC_ENV_OVERHEAD);
	if (a == 0) {
		err = -ENOSPC;
		goto out;
	}
	blk = sfs_alloc((u64)len + SFS_REC_ENV_OVERHEAD);
	if (!blk) {
		err = -ENOMEM;
		goto out;
	}
	err = sfs_enc_record_seal(io->crypto, blk, a, enc, len, &total);
	if (!err)
		err = io->write(io->dev, a, blk, total);
	if (!err)
		*addr = a;
out:
	sfs_free(blk);
	sfs_free(enc);
	return err;
}

int sfs_cow_retire_record(const struct sfs_cow_io *io, u64 addr)
{
	u8 *blk;
	u64 len;
	int err;

	if (!io->retire_block)
		return 0;
	blk = sfs_alloc(SFS_BASE_BLOCK);
	if (!blk)
		return -ENOMEM;
	err = io->read(io->dev, addr, blk);
	len = err ? 0 : sfs_record_env_len(blk);
	sfs_free(blk);
	if (err)
		return err;
	if (len == 0)
		return -EUCLEAN;
	io->retire_block(io->dev, addr, cow_round_up(len));
	return 0;
}

int sfs_cow_read_frag(const struct sfs_cow_io *io, const struct sfs_record *rec,
		      u32 frag, u8 *plain, u32 *plain_len)
{
	const struct sfs_stream *s = &rec->content;
	const struct sfs_frag *f;
	const u8 *data;
	u32 fragsize, logical, got = 0;
	u8 *buf, *pt;
	int err;

	if (!s->present || frag >= s->nfrags)
		return -EINVAL;
	f = &s->frags[frag];
	fragsize = 1u << s->fragsize_exp;
	logical = frag == s->nfrags - 1 ? s->last_frag_len : fragsize;
	*plain_len = logical;
	if (sfs_frag_is_hole(f)) {
		if (sfs_frag_is_missing(f))
			return -EIO;
		memset(plain, 0, logical);
		return 0;
	}
	if (f->len == 0 || f->len > fragsize + SFS_GCM_TAG_LEN)
		return -EUCLEAN;
	pt = sfs_alloc((size_t)fragsize + SFS_GCM_TAG_LEN);
	if (!pt)
		return -ENOMEM;
	err = sfs_cow_read_stored(io, f->addr, f->len, &buf, &data);
	if (!err)
		err = sfs_open_frag(io->crypto, rec->uuid, frag, f, data, pt,
				    &got);
	if (!err) {
		if (got > logical)
			got = logical;
		memcpy(plain, pt, got);
		memset(plain + got, 0, logical - got);
	}
	sfs_free(buf);
	sfs_free(pt);
	return err;
}

/* ── Records from before v14 ────────────────────────────────────────────── */

static int lift_content(const struct sfs_cow_io *io, struct sfs_record *rec)
{
	struct sfs_stream *s = &rec->content;
	u8 *plain;
	u32 i, len;
	int err = 0;

	if (!s->present || s->nfrags == 0)
		return 0;
	plain = sfs_alloc((size_t)1 << s->fragsize_exp);
	if (!plain)
		return -ENOMEM;
	for (i = 0; i < s->nfrags && !err; i++) {
		struct sfs_frag *f = &s->frags[i];

		if (f->version == 0) {
			memset(f->mac, 0, sizeof(f->mac));
			continue;
		}
		err = sfs_cow_read_frag(io, rec, i, plain, &len);
		if (!err)
			err = sfs_frag_mac(io->crypto, rec->uuid,
					   SFS_STREAM_CONTENT, i, f->version,
					   plain, len, f->mac);
	}
	sfs_free(plain);
	return err;
}

static int lift_meta(const struct sfs_cow_io *io, struct sfs_record *rec)
{
	struct sfs_stream *s = &rec->meta;
	u8 *blob;
	u32 len;
	int err;

	if (!s->present || s->nfrags == 0 || s->frags[0].version == 0)
		return 0;
	err = sfs_meta_open_stream(io->crypto, io->read, io->dev, rec, &blob,
				   &len);
	if (err)
		return err;
	err = sfs_frag_mac(io->crypto, rec->uuid, SFS_STREAM_META, 0,
			   s->frags[0].version, blob, len, s->frags[0].mac);
	sfs_free(blob);
	return err;
}

int sfs_cow_lift(const struct sfs_cow_io *io, struct sfs_record *rec,
		 int content)
{
	u8 *binding = NULL;
	u32 binding_len = 0;
	int err;

	if (rec->form == SFS_REC_FORM_V14)
		return 0;
	err = content ? lift_content(io, rec) : 0;
	if (!err)
		err = lift_meta(io, rec);
	if (!err && io->names) {
		struct sfs_names names = { 0 };

		/* The names are not changed: an empty version vector. */
		err = io->names(io->dev, rec->uuid, &names);
		if (!err && names.n)
			err = sfs_binding_encode_as(&names, NULL, 0, &binding,
						    &binding_len);
		sfs_names_free(&names);
	}
	if (err)
		return err;
	rec->form = SFS_REC_FORM_V14;
	rec->write_epoch = io->crypto->key_epoch;
	rec->sig = NULL;
	rec->alt_payload = NULL;
	rec->alt_payload_len = 0;
	/* The slot of the old signed part holds the binding now. */
	sfs_free(rec->own[SFS_REC_OWN_ALT]);
	rec->own[SFS_REC_OWN_ALT] = binding;
	rec->binding = binding;
	rec->binding_len = binding_len;
	return 0;
}

/* ── One change of a unit ───────────────────────────────────────────────── */

/* A slot that is overwritten once its undo image is durable. */
struct cow_slot {
	u64 addr;
	u8 *buf;
	u32 len;
};

/* Sealed bytes that wait for that (store/write.rs INPLACE_BATCH_BYTES). */
#define COW_SLOT_BYTES (64u * 1024 * 1024)
/* Plaintext that is sealed in one go, and the most fragments of it. */
#define COW_QUEUE_BYTES (16u * 1024 * 1024)
#define COW_QUEUE_FRAGS 64

struct cow_run {
	const struct sfs_cow_io *io;
	const struct sfs_cow_change *ch;
	struct sfs_record old;	/* the head; zeros for a new unit */
	struct sfs_stream meta;	/* sealed anew, if ch->attr */
	u8 *vv;			/* of the content, bumped */
	u32 vv_len;
	u64 ver;		/* the dot of this change */
	u8 *pins;		/* copy of the pins; bits are cleared here */
	struct sfs_frag *frags;	/* new content */
	struct cow_slot *slots;
	u32 nslots;
	u64 slot_bytes;
	/* New fragments on their way from plaintext to their place. */
	struct sfs_cow_seal *queue;
	s64 *queue_ts;
	u32 nqueue, queue_max;
	u8 exp;			/* of the new cut */
	int recut;		/* it is not the old one */
};

static void run_free(struct cow_run *r)
{
	u32 i;

	for (i = 0; i < r->nslots; i++)
		sfs_free(r->slots[i].buf);
	sfs_free(r->slots);
	for (i = 0; r->queue && i < r->queue_max; i++) {
		sfs_free(r->queue[i].plain);
		sfs_free(r->queue[i].sealed);
	}
	sfs_free(r->queue);
	sfs_free(r->queue_ts);
	sfs_free(r->frags);
	sfs_free(r->pins);
	sfs_free(r->vv);
	sfs_meta_stream_free(&r->meta);
	sfs_record_free(&r->old);
}

static int run_open(struct cow_run *r, const struct sfs_cow_io *io,
		    const struct sfs_cow_change *ch, int content)
{
	int err;

	memset(r, 0, sizeof(*r));
	r->io = io;
	r->ch = ch;
	if (ch->head) {
		err = sfs_cow_load_record(io, ch->head, &r->old);
		if (err)
			return err;
		if (memcmp(r->old.uuid, ch->uuid, SFS_UUID_LEN) != 0) {
			sfs_record_free(&r->old);
			return -EUCLEAN;
		}
		err = sfs_cow_lift(io, &r->old, content);
		if (err)
			sfs_record_free(&r->old);
		return err;
	}
	if (!ch->binding)
		return -EINVAL;
	r->old.form = SFS_REC_FORM_V14;
	memcpy(r->old.uuid, ch->uuid, SFS_UUID_LEN);
	return 0;
}

/* Bump the version vector of `s` for this change. */
static int run_bump(struct cow_run *r, const struct sfs_stream *s)
{
	const u8 *vv = s->present ? s->vv : NULL;
	u32 len = vv ? s->vv_len : 0;
	u64 sync = 0;
	int n;

	r->vv = sfs_alloc((size_t)len + 12);
	if (!r->vv)
		return -ENOMEM;
	n = sfs_vv_bump(vv, len, r->ch->alias, r->vv, &sync);
	if (n < 0)
		return n;
	r->vv_len = (u32)n;
	r->ver = sfs_pack_dot(r->ch->alias, sync);
	return 0;
}

static int run_meta(struct cow_run *r)
{
	if (!r->ch->attr)
		return 0;
	return sfs_meta_stage(r->io, r->ch->uuid, r->ch->alias,
			      r->old.meta.present ? &r->old.meta : NULL,
			      r->ch->attr, r->ch->attr_len, &r->meta);
}

/* Whether this time is later than the one `rec` has for its entries. That one
 * never goes back: the clock may have, or another machine wrote it. */
static int ec_is_later(const struct sfs_record *rec, s64 secs, u32 nsec)
{
	return !rec->has_entries_changed || secs > rec->ec_secs ||
	       (secs == rec->ec_secs && nsec > rec->ec_nsec);
}

/*
 * Write the record: the old one with the new streams, `content` (NULL: none).
 * `replaces`: in the place of the head, whose predecessor becomes its own.
 */
static int run_put(struct cow_run *r, const struct sfs_stream *content,
		   int replaces, u64 *rec_addr)
{
	const struct sfs_cow_change *ch = r->ch;
	struct sfs_record rec = r->old;

	memset(&rec.content, 0, sizeof(rec.content));
	if (content)
		rec.content = *content;
	if (ch->attr)
		rec.meta = r->meta;
	if (ch->has_ec && !content &&
	    ec_is_later(&rec, ch->ec_secs, ch->ec_nsec)) {
		rec.has_entries_changed = 1;
		rec.ec_secs = ch->ec_secs;
		rec.ec_nsec = ch->ec_nsec;
	}
	if (ch->binding) {
		rec.binding = ch->binding;
		rec.binding_len = ch->binding_len;
		if (sfs_binding_count(ch->binding) == 0) {
			rec.has_entries_changed = 1;
			rec.ec_secs = r->io->now(r->io->dev);
			rec.ec_nsec = 0;
		}
	}
	if (ch->head && !replaces) {
		rec.has_parent = 1;
		rec.parent = ch->head;
	}
	rec.superseded = NULL;
	rec.superseded_count = 0;
	return sfs_cow_put_record(r->io, &rec, SFS_COW_FRESH, rec_addr);
}

/* The new record took the place of the head: free that one, and its metadata
 * block if the change made another; not when the record below names it too. */
static int run_retire_head(struct cow_run *r, u64 below)
{
	const struct sfs_stream *meta = &r->old.meta;

	if (r->ch->attr && meta->present && meta->nfrags &&
	    !sfs_frag_is_hole(&meta->frags[0]) && meta->frags[0].addr != below)
		cow_retire(r->io, meta->frags[0].addr, meta->frags[0].len);
	return sfs_cow_retire_record(r->io, r->ch->head);
}

/* ── Pins (unit.rs CommitBitmap: fragment 0 is bit 7 of byte 0) ─────────── */

struct pin_it {
	u8 *p;
	u32 left;
};

/* Next pin: its commit id, bits_len and bits. The parser checked the lengths. */
static u8 *pin_next(struct pin_it *it, u32 *bits_len, u8 **bits)
{
	u8 *p = it->p;

	if (it->left == 0)
		return NULL;
	*bits_len = sfs_le32(p + 16);
	*bits = p + 20;
	it->p = p + 20 + *bits_len;
	it->left--;
	return p;
}

/*
 * Clear fragment `frag` in every pin of r->pins. *commits is a fresh array of
 * the ids that had it, NULL for none.
 */
static int run_unpin(struct cow_run *r, u32 frag, u8 **commits, u32 *n)
{
	struct pin_it it = { r->pins, r->old.content.pins_count };
	u8 mask = (u8)(0x80 >> (frag % 8));
	u32 bits_len;
	u8 *id, *bits;

	*commits = NULL;
	*n = 0;
	if (!r->pins)
		return 0;
	while ((id = pin_next(&it, &bits_len, &bits))) {
		if (frag / 8 >= bits_len || !(bits[frag / 8] & mask))
			continue;
		if (!*commits) {
			*commits = sfs_alloc((size_t)r->old.content.pins_count
					     * 16);
			if (!*commits)
				return -ENOMEM;
		}
		memcpy(*commits + (size_t)*n * 16, id, 16);
		(*n)++;
		bits[frag / 8] &= (u8)~mask;
	}
	return 0;
}

/* Cut every bitmap to `max_bits_len` bytes; returns the new length. */
static u32 pins_cut(u8 *pins, u32 count, u32 max_bits_len)
{
	struct pin_it it = { pins, count };
	u32 bits_len, out = 0;
	u8 *id, *bits;

	while ((id = pin_next(&it, &bits_len, &bits))) {
		if (bits_len > max_bits_len)
			bits_len = max_bits_len;
		memmove(pins + out, id, 16);
		sfs_put32(pins + out + 16, bits_len);
		memmove(pins + out + 20, bits, bits_len);
		out += 20 + bits_len;
	}
	return out;
}

static int run_copy_pins(struct cow_run *r)
{
	const struct sfs_stream *s = &r->old.content;

	if (!s->pins_count)
		return 0;
	r->pins = sfs_alloc(s->pins_len);
	if (!r->pins)
		return -ENOMEM;
	memcpy(r->pins, s->pins, s->pins_len);
	return 0;
}

/* ── Fragments ──────────────────────────────────────────────────────────── */

/*
 * Copy old fragment `frag` to the tail as it is stored. inplace_addr != 0 makes
 * the copy the undo image of the slot there. The bytes are not durable yet.
 */
static int run_to_tail(struct cow_run *r, u32 frag, const u8 *commits,
		       u32 ncommits, s64 ts, u64 inplace_addr)
{
	const struct sfs_cow_io *io = r->io;
	const struct sfs_frag *f = &r->old.content.frags[frag];
	struct sfs_tail_hdr h;
	const u8 *data;
	u8 *stored, *blk;
	u64 size, addr;
	int err;

	memset(&h, 0, sizeof(h));
	memcpy(h.uuid, r->old.uuid, SFS_UUID_LEN);
	h.frag = frag;
	h.length = f->len;
	h.old_version = f->version;
	h.ncommits = ncommits;
	h.ts = ts ? ts : io->now(io->dev);
	h.inplace_addr = inplace_addr;
	h.target_commit_seq = io->commit_seq + 1;
	h.suite = f->suite;
	memcpy(h.tag, f->tag, f->tag_len);

	size = sfs_tail_size(&h);
	if (size > 0xffffffffu)
		return -EFBIG;
	err = sfs_cow_read_stored(io, f->addr, f->len, &stored, &data);
	if (err)
		return err;
	blk = sfs_alloc(size);
	if (!blk) {
		err = -ENOMEM;
		goto out;
	}
	sfs_tail_encode_head(blk, &h, commits);
	memcpy(blk + sfs_tail_data_off(&h), data, f->len);
	sfs_tail_seal(blk, &h);
	addr = io->alloc_tail(io->dev, size);
	err = addr ? sfs_cow_write_content(io, addr, blk, size) : -ENOSPC;
out:
	sfs_free(blk);
	sfs_free(stored);
	return err;
}

/* Keep old fragment `frag` in the tail (see drop_old); its block goes back with
 * the commit unless it is about to be overwritten in place. */
static int run_evict(struct cow_run *r, u32 frag, s64 ts, u64 inplace_addr)
{
	const struct sfs_frag *f = &r->old.content.frags[frag];
	u8 *commits;
	u32 n;
	int err = run_unpin(r, frag, &commits, &n);

	if (!err && !sfs_frag_is_hole(f)) {
		if (n || inplace_addr || !r->io->drop_old)
			err = run_to_tail(r, frag, commits, n, ts,
					  inplace_addr);
		if (!err && !inplace_addr)
			cow_retire(r->io, f->addr, f->len);
	}
	sfs_free(commits);
	return err;
}

/* Make the undo images durable, then overwrite the slots that wait. */
static int run_apply_slots(struct cow_run *r)
{
	const struct sfs_cow_io *io = r->io;
	u32 i;
	int err = 0;

	if (r->nslots && io->flush)
		err = io->flush(io->dev);
	for (i = 0; i < r->nslots; i++) {
		if (!err)
			err = sfs_cow_write_content(io, r->slots[i].addr,
						r->slots[i].buf,
						r->slots[i].len);
		sfs_free(r->slots[i].buf);
	}
	r->nslots = 0;
	r->slot_bytes = 0;
	return err;
}

/* Store sealed fragment `q`, in the slot of the old one if it fits. */
static int run_store(struct cow_run *r, const struct sfs_cow_seal *q, s64 ts)
{
	const struct sfs_stream *os = &r->old.content;
	const struct sfs_frag *old = !r->recut && q->frag < os->nfrags
				     ? &os->frags[q->frag] : NULL;
	struct sfs_frag *f = &r->frags[q->frag];
	struct cow_slot *slot;
	int err;

	*f = q->f;
	/* Whole blocks only: a packed block has other fragments in it. And the
	 * undo image goes to the tail as well, whose room may be what is
	 * missing (drop_old). */
	if (!old || sfs_frag_is_hole(old) || r->io->drop_old ||
	    f->len < SFS_BASE_BLOCK ||
	    old->len < SFS_BASE_BLOCK ||
	    cow_round_up(old->len) != cow_round_up(f->len)) {
		err = old ? run_evict(r, q->frag, ts, 0) : 0;
		return err ? err : sfs_cow_place(r->io, q->sealed, f->len,
						 &f->addr);
	}

	err = run_evict(r, q->frag, ts, old->addr);
	if (err)
		return err;
	f->addr = old->addr;
	slot = &r->slots[r->nslots];
	slot->buf = sfs_alloc(f->len);
	if (!slot->buf)
		return -ENOMEM;
	memcpy(slot->buf, q->sealed, f->len);
	slot->addr = f->addr;
	slot->len = f->len;
	r->nslots++;
	r->slot_bytes += f->len;
	return r->slot_bytes >= COW_SLOT_BYTES ? run_apply_slots(r) : 0;
}

int sfs_cow_seal_one(struct sfs_crypto *c, const u8 uuid[16], u64 version,
		     struct sfs_cow_seal *q)
{
	q->f.addr = 0;
	return sfs_seal_frag(c, sfs_write_suite(c->content_cipher), uuid,
			     q->frag, version, q->plain, q->len, q->sealed,
			     &q->f);
}

/* Seal and store what waits. */
static int run_flush_queue(struct cow_run *r)
{
	const struct sfs_cow_io *io = r->io;
	u32 i;
	int err = 0;

	if (r->nqueue > 1 && io->seal_many)
		err = io->seal_many(io->dev, r->old.uuid, r->ver, r->queue,
				    r->nqueue);
	else
		for (i = 0; i < r->nqueue && !err; i++)
			err = sfs_cow_seal_one(io->crypto, r->old.uuid, r->ver,
					       &r->queue[i]);
	for (i = 0; i < r->nqueue && !err; i++)
		err = run_store(r, &r->queue[i], r->queue_ts[i]);
	r->nqueue = 0;
	return err;
}

/* Prepare for `want` (1 at least) new fragments of 1 << exp bytes. */
static int run_open_queue(struct cow_run *r, u8 exp, int recut, u32 want)
{
	u32 max = COW_QUEUE_BYTES >> exp;

	max = max < 1 ? 1 : max > COW_QUEUE_FRAGS ? COW_QUEUE_FRAGS : max;
	r->exp = exp;
	r->recut = recut;
	r->queue_max = want < max ? want : max;
	r->queue = sfs_zalloc(r->queue_max * sizeof(*r->queue));
	r->queue_ts = sfs_alloc(r->queue_max * sizeof(*r->queue_ts));
	return r->queue && r->queue_ts ? 0 : -ENOMEM;
}

/* Room for the plaintext of the next fragment, which run_queue() then adds. */
static int run_next(struct cow_run *r, u8 **plain)
{
	struct sfs_cow_seal *q;
	int err = r->nqueue == r->queue_max ? run_flush_queue(r) : 0;

	if (err)
		return err;
	q = &r->queue[r->nqueue];
	if (!q->plain)
		q->plain = sfs_alloc((size_t)1 << r->exp);
	if (!q->sealed)
		q->sealed = sfs_alloc((size_t)1 << r->exp);
	*plain = q->plain;
	return q->plain && q->sealed ? 0 : -ENOMEM;
}

static void run_queue(struct cow_run *r, u32 frag, u32 len, s64 ts)
{
	u32 min = sfs_min_plaintext(sfs_write_suite(
						r->io->crypto->content_cipher));
	struct sfs_cow_seal *q = &r->queue[r->nqueue];

	q->frag = frag;
	q->len = r->io->pad_blocks ? 1u << r->exp : len < min ? min : len;
	memset(q->plain + len, 0, q->len - len);
	r->queue_ts[r->nqueue++] = ts;
}

/* The first `len` bytes of the written fragment `d`. */
static int run_written(struct cow_run *r, const struct sfs_cow_frag *d, u8 *out,
		       u32 len)
{
	if (!d->plain)
		return r->ch->plain(r->ch->plain_ud, d->frag, out, len);
	memcpy(out, d->plain, len);
	return 0;
}

/* The bytes [at, at + len) of the old content into `out`, cut at `limit`;
 * zeros where there is nothing, and in fragments that are written: `d` is the first
 * of those in here. `frag` is room for an old fragment. */
static int run_old_bytes(struct cow_run *r, u64 at, u32 len, u64 limit,
			 u32 d, u8 *frag, u8 *out)
{
	const struct sfs_cow_change *ch = r->ch;
	const struct sfs_stream *s = &r->old.content;
	u64 end = at + len < limit ? at + len : limit;
	u32 i;

	memset(out, 0, len);
	if (at >= end)
		return 0;
	for (i = (u32)(at >> s->fragsize_exp); i < s->nfrags; i++) {
		u64 start = (u64)i << s->fragsize_exp, lo, hi;
		u32 got;
		int err;

		if (start >= end)
			break;
		if (d < ch->ndirty && ch->dirty[d].frag == i) {
			d++;
			continue;
		}
		err = sfs_cow_read_frag(r->io, &r->old, i, frag, &got);
		if (err)
			return err;
		lo = start > at ? start : at;
		hi = start + got < end ? start + got : end;
		if (lo < hi)
			memcpy(out + (lo - at), frag + (lo - start),
			       (size_t)(hi - lo));
	}
	return 0;
}

static u32 last_frag_len(u64 size, u8 exp)
{
	u32 rem = (u32)(size & ((1ULL << exp) - 1));

	return size == 0 ? 0 : rem ? rem : 1u << exp;
}

static u32 frag_count(u64 size, u8 exp)
{
	return (u32)((size + (1ULL << exp) - 1) >> exp);
}

/*
 * The content outgrew its fragment size (stage_rechunk): cut the whole stream
 * anew. Every fragment gets the one new dot. An old fragment a commit pins goes
 * to the tail, the blocks of the others back with the commit; they are the same
 * version in another cut.
 *
 * A new fragment nobody ever wrote to stays a hole, so that one byte into a
 * file that was made 100 GiB long costs one fragment. If all are holes, the last
 * one is sealed: the content needs a version of its own.
 */
static int run_rechunk(struct cow_run *r, struct sfs_stream *out)
{
	const struct sfs_cow_change *ch = r->ch;
	const struct sfs_cow_io *io = r->io;
	const struct sfs_stream *os = &r->old.content;
	u16 suite = sfs_write_suite(io->crypto->content_cipher);
	u8 oexp = os->fragsize_exp;
	u8 exp = sfs_cow_fragsize_exp(io, ch->final_size);
	u32 n = frag_count(ch->final_size, exp), i, d = 0, o = 0, sealed = 0;
	u8 *part, *work;
	int err;

	r->frags = sfs_zalloc((size_t)n * sizeof(*r->frags));
	part = sfs_alloc((size_t)1 << oexp);
	err = r->frags && part ? run_open_queue(r, exp, 1, n) : -ENOMEM;
	if (err)
		goto out;
	for (i = 0; i < os->nfrags; i++) {
		const struct sfs_frag *f = &os->frags[i];
		u8 *commits;
		u32 k;

		err = run_unpin(r, i, &commits, &k);
		if (!err && k && !sfs_frag_is_hole(f))
			err = run_to_tail(r, i, commits, k, 0, 0);
		sfs_free(commits);
		if (err)
			goto out;
	}
	for (i = 0; i < n; i++) {
		u64 at = (u64)i << exp;
		u32 len = i == n - 1 ? last_frag_len(ch->final_size, exp)
				     : 1u << exp;
		int any = d < ch->ndirty &&
			  ((u64)ch->dirty[d].frag << oexp) < at + len;

		/* Old fragments in here that still count. */
		for (; o < os->nfrags && ((u64)o << oexp) < at + len; o++)
			any |= (!sfs_frag_is_hole(&os->frags[o]) ||
				sfs_frag_is_missing(&os->frags[o])) &&
			       ((u64)o << oexp) < ch->min_size;
		if (!any && (i < n - 1 || sealed)) {
			r->frags[i].suite = suite;
			continue;
		}
		sealed++;
		err = run_next(r, &work);
		if (!err)
			err = run_old_bytes(r, at, len, ch->min_size, d, part,
					    work);
		/* An old fragment lies in one new one: the size only grows. */
		for (; d < ch->ndirty && !err; d++) {
			u64 start = (u64)ch->dirty[d].frag << oexp;
			u64 end = start + (1ULL << oexp);

			if (start >= at + len)
				break;
			if (end > at + len)
				end = at + len;
			err = run_written(r, &ch->dirty[d], work + (start - at),
					  (u32)(end - start));
		}
		if (err)
			goto out;
		run_queue(r, i, len, 0);
		sfs_cond_resched();
	}
	err = run_flush_queue(r);
	if (err)
		goto out;
	for (i = 0; i < os->nfrags; i++)
		if (!sfs_frag_is_hole(&os->frags[i]))
			cow_retire(io, os->frags[i].addr, os->frags[i].len);
	out->fragsize_exp = exp;
	out->nfrags = n;
	/* No fragment is what a commit has at its index. */
	out->pins_count = os->pins_count;
	out->pins_len = pins_cut(r->pins, os->pins_count, 0);
out:
	sfs_free(part);
	return err;
}

/* Change the content in the cut it has. */
static int run_fold(struct cow_run *r, struct sfs_stream *out)
{
	const struct sfs_cow_change *ch = r->ch;
	const struct sfs_stream *os = &r->old.content;
	u16 suite = sfs_write_suite(r->io->crypto->content_cipher);
	u64 old_size = sfs_stream_size(os);
	u8 exp = os->nfrags ? os->fragsize_exp
			    : sfs_cow_fragsize_exp(r->io, ch->final_size);
	u32 n = frag_count(ch->final_size, exp);
	u32 keep = frag_count(ch->min_size, exp), i, d;
	int resized = ch->final_size != old_size || ch->min_size != old_size;
	u8 *part = NULL, *work;
	int err;

	if (keep > os->nfrags)
		keep = os->nfrags;
	r->frags = sfs_zalloc((size_t)n * sizeof(*r->frags));
	r->slots = sfs_alloc((size_t)(ch->ndirty + 2) * sizeof(*r->slots));
	part = sfs_alloc((size_t)1 << exp);
	err = r->frags && r->slots && part
	      ? run_open_queue(r, exp, 0, ch->ndirty + 2) : -ENOMEM;
	if (err)
		goto out;
	for (i = 0; i < n; i++) {
		if (i < keep)
			r->frags[i] = os->frags[i];
		else
			r->frags[i].suite = suite;	/* a hole */
	}

	for (i = 0, d = 0; i < n; i++) {
		u32 len = i == n - 1 ? last_frag_len(ch->final_size, exp)
				     : 1u << exp;
		u64 at = (u64)i << exp;

		if (d < ch->ndirty && ch->dirty[d].frag == i) {
			err = run_next(r, &work);
			if (!err)
				err = run_written(r, &ch->dirty[d], work, len);
			if (!err)
				run_queue(r, i, len, ch->dirty[d].ts);
			d++;
		} else if (resized &&
			   (i == n - 1 ||
			    (i == keep - 1 && ch->min_size < old_size &&
			     at + len > ch->min_size &&
			     !sfs_frag_is_hole(&r->frags[i])))) {
			/* The last fragment, and the one the truncate cut: what
			 * it stores behind the cut must not come back. */
			err = run_next(r, &work);
			if (!err)
				err = run_old_bytes(r, at, len, ch->min_size,
						    ch->ndirty, part, work);
			if (!err)
				run_queue(r, i, len, 0);
		} else if (i >= keep && i < os->nfrags) {
			err = run_evict(r, i, 0, 0);
		} else {
			continue;
		}
		if (err)
			goto out;
		sfs_cond_resched();
	}
	err = run_flush_queue(r);
	for (; i < os->nfrags && !err; i++) {
		err = run_evict(r, i, 0, 0);
		sfs_cond_resched();
	}
	if (!err)
		err = run_apply_slots(r);
	if (err)
		goto out;
	out->fragsize_exp = n ? exp : SFS_FRAGSIZE_FLOOR_EXP;
	out->nfrags = n;
	if (n && os->pins_count) {
		out->pins_count = os->pins_count;
		out->pins_len = pins_cut(r->pins, os->pins_count,
					 keep < os->nfrags ? (keep + 7) / 8
							   : 0xffffffffu);
	}
out:
	sfs_free(part);
	return err;
}

/* Whether two records hold the same content (gc.rs same_content). */
static int same_content(const struct sfs_stream *a, const struct sfs_stream *b)
{
	u32 i;

	if (a->fragsize_exp != b->fragsize_exp || a->nfrags != b->nfrags ||
	    a->last_frag_len != b->last_frag_len)
		return 0;
	for (i = 0; i < a->nfrags; i++)
		if (a->frags[i].version != b->frags[i].version)
			return 0;
	return 1;
}

/*
 * Whether a record with other attributes, or with the first content, may take
 * the place of `rec` instead of following it (write_meta, parent_for): older
 * attributes are read through a commit only, and nothing else needs the record
 * unless it is the only one with this content. If so, *below is the metadata
 * block of the predecessor, which may be the same one.
 */
static int may_replace(const struct sfs_cow_io *io,
		       const struct sfs_record *rec, u64 *below)
{
	struct sfs_record prev;
	int yes, err;

	*below = 0;
	if (!io->retire_block || io->has_commits || rec->strains_count)
		return 0;
	if (!rec->has_parent)
		return !rec->content.present || rec->content.nfrags == 0;
	err = sfs_cow_load_record(io, rec->parent, &prev);
	if (err)
		return err;
	yes = !rec->content.present || rec->content.nfrags == 0 ||
	      (prev.content.present && same_content(&prev.content,
						    &rec->content));
	if (prev.meta.present && prev.meta.nfrags)
		*below = prev.meta.frags[0].addr;
	sfs_record_free(&prev);
	return yes;
}

int sfs_cow_commit_unit(const struct sfs_cow_io *io,
			const struct sfs_cow_change *in, u64 *rec_addr)
{
	struct sfs_cow_change ch = *in;
	struct sfs_stream content;
	struct cow_run r;
	u64 old_size, kept = 0, kept_len = 0, below = 0;
	u32 i;
	u8 exp;
	int err, replaces = 0;

	*rec_addr = 0;
	if (ch.final_size > SFS_MAX_UNIT_SIZE)
		return -EFBIG;
	/* Cut to nothing, the old fragments are only moved to the tail. */
	err = run_open(&r, io, &ch, ch.min_size != 0);
	if (err)
		return err;
	old_size = sfs_stream_size(&r.old.content);
	if (ch.min_size > old_size)
		ch.min_size = old_size;
	if (ch.min_size > ch.final_size)
		ch.min_size = ch.final_size;
	/* A head without content, as a file is created, is read through a
	 * commit only (Rust parent_for). */
	if (ch.head && !ch.binding && !r.old.content.nfrags) {
		replaces = may_replace(io, &r.old, &below);
		if (replaces < 0) {
			err = replaces;
			goto out;
		}
	}
	exp = r.old.content.nfrags ? r.old.content.fragsize_exp
				   : sfs_cow_fragsize_exp(io, ch.final_size);
	for (i = 0; i < ch.ndirty; i++) {
		if (ch.dirty[i].frag >= frag_count(ch.final_size, exp) ||
		    (i && ch.dirty[i].frag <= ch.dirty[i - 1].frag)) {
			err = -EINVAL;
			goto out;
		}
	}

	memset(&content, 0, sizeof(content));
	content.present = 1;
	if (ch.head || ch.final_size) {
		err = run_bump(&r, &r.old.content);
		if (err)
			goto out;
		content.vv = r.vv;
		content.vv_len = r.vv_len;
	} else {
		content.vv = (const u8 *)"\0";	/* a new, empty file */
		content.vv_len = 2;
	}
	err = run_copy_pins(&r);
	if (err)
		goto out;
	/* Where only gaps are left, the content would take those that are long
	 * enough for the record. */
	if (io->give_back && io->max_exp && io->max_exp < SFS_MAX_FRAGSIZE_EXP) {
		kept_len = SFS_COW_RECORD_COST((ch.final_size >> (exp <
				io->max_exp ? exp : io->max_exp)) + 1);
		kept = io->alloc(io->dev, kept_len);
	}
	if (r.old.content.nfrags && ch.final_size &&
	    sfs_cow_fragsize_exp(io, ch.final_size) >
	    r.old.content.fragsize_exp)
		err = run_rechunk(&r, &content);
	else
		err = run_fold(&r, &content);
	if (!err)
		err = run_meta(&r);
	if (kept)
		io->give_back(io->dev, kept, kept_len);
	if (err)
		goto out;
	content.frags = r.frags;
	content.last_frag_len = last_frag_len(ch.final_size,
					      content.fragsize_exp);
	content.pins = content.pins_count ? r.pins : NULL;
	/* A removed file that is still open: the record keeps since when. */
	if (!r.old.binding || sfs_binding_count(r.old.binding))
		r.old.has_entries_changed = 0;
	err = run_put(&r, &content, replaces, rec_addr);
	if (!err && replaces)
		err = run_retire_head(&r, below);
out:
	run_free(&r);
	return err;
}

/* ── Attributes and names ───────────────────────────────────────────────── */

int sfs_cow_commit_local(const struct sfs_cow_io *io,
			 const struct sfs_cow_change *ch, u64 *rec_addr)
{
	struct sfs_stream *content, *meta;
	struct cow_run r;
	u64 below = 0;
	int err, replaces = 0;

	*rec_addr = 0;
	if (!ch->attr && !ch->binding)
		return -EINVAL;
	err = run_open(&r, io, ch, 1);
	if (err)
		return err;
	content = &r.old.content;
	meta = &r.old.meta;
	if (ch->head) {
		/* The sync compares the vector of the content if there is one:
		 * without a dot there it would not see the change. */
		struct sfs_stream *s = content->present ? content : meta;

		if (ch->attr && !ch->binding) {
			replaces = may_replace(io, &r.old, &below);
			if (replaces < 0) {
				err = replaces;
				goto out;
			}
		}
		if (s == content || (s->present && !ch->attr)) {
			err = run_bump(&r, s);
			if (err)
				goto out;
			s->vv = r.vv;
			s->vv_len = r.vv_len;
		}
	} else if (!ch->attr) {
		/* A directory without attributes: an empty stream. One nobody
		 * created is the same on every replica and carries a dot, so
		 * that the sync sends it. */
		meta->present = 1;
		meta->fragsize_exp = SFS_FRAGSIZE_FLOOR_EXP;
		meta->vv = (const u8 *)"\0";
		meta->vv_len = 2;
		if (ch->alias == SFS_IMPLICIT_ALIAS) {
			err = run_bump(&r, meta);
			if (err)
				goto out;
			meta->vv = r.vv;
			meta->vv_len = r.vv_len;
		}
	}
	err = run_meta(&r);
	if (!err)
		err = run_put(&r, content->present ? content : NULL, replaces,
			      rec_addr);
	if (!err && replaces)
		err = run_retire_head(&r, below);
out:
	run_free(&r);
	return err;
}

int sfs_cow_set_entries_changed(const struct sfs_cow_io *io, u64 head,
				s64 secs, u32 nsec, u64 *rec_addr)
{
	struct sfs_record rec;
	int err;

	*rec_addr = head;
	err = sfs_cow_load_record(io, head, &rec);
	if (err)
		return err;
	if (rec.content.present || !ec_is_later(&rec, secs, nsec))
		goto out;
	rec.has_entries_changed = 1;
	rec.ec_secs = secs;
	rec.ec_nsec = nsec;
	err = sfs_cow_put_record(io, &rec, SFS_COW_PRESERVE, rec_addr);
	if (!err)
		err = sfs_cow_retire_record(io, head);
out:
	sfs_record_free(&rec);
	return err;
}
