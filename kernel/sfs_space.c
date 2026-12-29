// SPDX-License-Identifier: GPL-2.0
/*
 * sfs free space of the forward region. See sfs_space.h.
 */
#include "sfs_space.h"
#include "sfs_encode.h"
#include "sfs_port.h"
#include "sfs_record.h"

static u64 sp_round_up(u64 n)
{
	return n ? (n + SFS_BASE_BLOCK - 1) & ~((u64)SFS_BASE_BLOCK - 1)
		 : SFS_BASE_BLOCK;
}

/* ── What the walk collects ─────────────────────────────────────────────── */

struct sp_ival {
	u64 start, end;
};

struct sp_stack {
	u64 *v;
	u32 n, cap;
};

struct sp_walk {
	const struct sfs_space *s;
	struct sp_ival *iv;
	u32 niv, iv_cap;
	/* Addresses of the records seen: open addressing, 0 = free slot. */
	u64 *seen;
	u32 nseen, seen_cap;
	struct sp_stack heads, older;
};

static int sp_push(struct sp_stack *l, u64 v)
{
	if (l->n == l->cap) {
		u32 ncap = l->cap ? l->cap * 2 : 64;
		u64 *nv = sfs_alloc((size_t)ncap * sizeof(*nv));

		if (!nv)
			return -ENOMEM;
		if (l->v) {
			memcpy(nv, l->v, (size_t)l->n * sizeof(*nv));
			sfs_free(l->v);
		}
		l->v = nv;
		l->cap = ncap;
	}
	l->v[l->n++] = v;
	return 0;
}

static int sp_live(struct sp_walk *w, u64 start, u64 end)
{
	/* Neighbours come one after the other: keep the array short. */
	if (w->niv && w->iv[w->niv - 1].end == start) {
		w->iv[w->niv - 1].end = end;
		return 0;
	}
	if (w->niv == w->iv_cap) {
		u32 ncap = w->iv_cap ? w->iv_cap * 2 : 256;
		struct sp_ival *nv = sfs_alloc((size_t)ncap * sizeof(*nv));

		if (!nv)
			return -ENOMEM;
		if (w->iv) {
			memcpy(nv, w->iv, (size_t)w->niv * sizeof(*nv));
			sfs_free(w->iv);
		}
		w->iv = nv;
		w->iv_cap = ncap;
	}
	w->iv[w->niv].start = start;
	w->iv[w->niv].end = end;
	w->niv++;
	return 0;
}

static u32 seen_slot(const u64 *v, u32 cap, u64 addr)
{
	u32 i = (u32)(((addr >> 12) * 0x9E3779B97F4A7C15ULL) >> 32) & (cap - 1);

	while (v[i] && v[i] != addr)
		i = (i + 1) & (cap - 1);
	return i;
}

/* 1: `addr` is new, 0: seen before. */
static int sp_see(struct sp_walk *w, u64 addr)
{
	u32 i;

	if (addr == 0)
		return -EUCLEAN;
	if (w->nseen * 2 >= w->seen_cap) {
		u32 ncap = w->seen_cap ? w->seen_cap * 2 : 1024;
		u64 *nv = sfs_zalloc((size_t)ncap * sizeof(*nv));

		if (!nv)
			return -ENOMEM;
		for (i = 0; i < w->seen_cap; i++)
			if (w->seen[i])
				nv[seen_slot(nv, ncap, w->seen[i])] =
					w->seen[i];
		sfs_free(w->seen);
		w->seen = nv;
		w->seen_cap = ncap;
	}
	i = seen_slot(w->seen, w->seen_cap, addr);
	if (w->seen[i])
		return 0;
	w->seen[i] = addr;
	w->nseen++;
	return 1;
}

static void sp_free(struct sp_walk *w)
{
	sfs_free(w->iv);
	sfs_free(w->seen);
	sfs_free(w->heads.v);
	sfs_free(w->older.v);
}

/* ── The walk ───────────────────────────────────────────────────────────── */

static int sp_stream(struct sp_walk *w, const struct sfs_stream *s)
{
	u32 i;
	int err;

	if (!s->present)
		return 0;
	for (i = 0; i < s->nfrags; i++) {
		const struct sfs_frag *f = &s->frags[i];
		u64 start = f->addr - f->addr % SFS_BASE_BLOCK;

		if (sfs_frag_is_hole(f))
			continue;
		/* A packed fragment holds its whole block. */
		err = sp_live(w, start, sp_round_up(f->addr + f->len));
		if (err)
			return err;
	}
	return 0;
}

static int sp_record(struct sp_walk *w, u64 addr, int is_head)
{
	const struct sfs_space *s = w->s;
	struct sfs_record rec;
	u64 env;
	u32 i;
	int err = sp_see(w, addr);

	if (err <= 0)
		return err;
	/* Space accounting: the signature does not matter. */
	err = sfs_record_load(s->crypto, s->read, s->dev, addr, 0, &rec, &env);
	if (err)
		return err;
	err = sp_live(w, addr, addr + sp_round_up(env));
	if (!err && is_head)
		err = sp_stream(w, &rec.content);
	if (!err)
		err = sp_stream(w, &rec.meta);
	for (i = 0; i < rec.strains_count && !err; i++)
		err = sp_push(is_head ? &w->heads : &w->older,
			      sfs_le64(rec.strains + (size_t)i * 8));
	if (!err && rec.has_parent)
		err = sp_push(&w->older, rec.parent);
	sfs_record_free(&rec);
	sfs_cond_resched();
	return err;
}

static int sp_unit_cb(void *ud, const u8 *key, u32 klen, const u8 *val,
		      u32 vlen)
{
	struct sp_walk *w = ud;
	int err;

	(void)key;
	(void)klen;
	if (vlen != 8)
		return -EUCLEAN;
	/* The heads first: an older record can name one that is still a strain
	 * of the head. */
	err = sp_push(&w->heads, sfs_le64(val));
	while (!err && (w->heads.n || w->older.n)) {
		if (w->heads.n)
			err = sp_record(w, w->heads.v[--w->heads.n], 1);
		else
			err = sp_record(w, w->older.v[--w->older.n], 0);
	}
	return err;
}

static int sp_node_cb(void *ud, u64 addr, int is_leaf)
{
	(void)is_leaf;
	return sp_live(ud, addr, addr + SFS_TRIE_PAIR_SIZE);
}

static int ival_cmp(const void *pa, const void *pb)
{
	const struct sp_ival *a = pa, *b = pb;

	return a->start < b->start ? -1 : a->start > b->start;
}

static int sp_flist(struct sp_walk *w, const struct sfs_flist *l)
{
	u32 i;
	int err = 0;

	for (i = 0; i < l->n && !err; i++)
		err = sp_live(w, l->v[i].addr, l->v[i].addr + l->v[i].len);
	return err;
}

static int sp_collect(struct sp_walk *w, const struct sfs_falloc *fa)
{
	const struct sfs_space *s = w->s;
	u32 i;
	int err;

	err = sfs_trie_walk_nodes(s->dev, s->read, s->crypto, s->key_root,
				  sp_node_cb, w);
	if (!err)
		err = sfs_trie_walk_nodes(s->dev, s->read, s->crypto,
					  s->id_root, sp_node_cb, w);
	if (!err)
		err = sfs_trie_scan(s->dev, s->read, s->crypto, s->id_root,
				    (const u8 *)"", 0, sp_unit_cb, w);
	if (!err)
		err = sp_live(w, s->hdr->key_ring_addr, s->hdr->key_ring_addr +
			      sp_round_up(s->hdr->key_ring_len));
	if (!err && s->hdr->wset_addr && s->hdr->wset_len)
		err = sp_live(w, s->hdr->wset_addr, s->hdr->wset_addr +
			      sp_round_up(s->hdr->wset_len));
	if (!err)
		err = sp_flist(w, &fa->deferred);
	if (!err)
		err = sp_flist(w, &fa->deferred_live);
	for (i = 0; i < fa->deferred_part.n && !err; i++) {
		const struct sfs_fext *e = &fa->deferred_part.v[i];

		err = sp_live(w, e->addr - e->addr % SFS_BASE_BLOCK,
			      sp_round_up(e->addr + e->len));
	}
	return err;
}

int sfs_space_rebuild(const struct sfs_space *s, struct sfs_falloc *fa)
{
	struct sp_walk w;
	u64 end = SFS_DATA_REGION_START;
	u32 i;
	int err;

	memset(&w, 0, sizeof(w));
	w.s = s;
	err = sp_collect(&w, fa);
	if (err)
		goto out;
	sfs_sort(w.iv, w.niv, sizeof(*w.iv), ival_cmp);
	for (i = 0; i < w.niv; i++)
		if (w.iv[i].end > end)
			end = w.iv[i].end;
	if (end > fa->cap) {
		err = -EUCLEAN;		/* in use above the tail */
		goto out;
	}

	sfs_falloc_reset_forward(fa, end);
	end = SFS_DATA_REGION_START;
	for (i = 0; i < w.niv; i++) {
		/* Not on a list, a gap is lost for this session, no more. */
		if (w.iv[i].start > end)
			sfs_falloc_free(fa, end, w.iv[i].start - end,
					SFS_FREG_LIVE);
		if (w.iv[i].end > end)
			end = w.iv[i].end;
	}
out:
	sp_free(&w);
	return err;
}

void sfs_space_tail(struct sfs_falloc *fa, const struct sfs_evlist *blocks,
		    u64 end)
{
	u64 at = fa->cap;
	u32 i;

	/* Ascending by address. A gap that finds no room on the list is lost
	 * for this session. */
	for (i = 0; i < blocks->n; i++) {
		if (blocks->v[i].addr > at)
			sfs_falloc_free(fa, at, blocks->v[i].addr - at,
					SFS_FREG_TAIL);
		if (blocks->v[i].addr + sp_round_up(blocks->v[i].total) > at)
			at = blocks->v[i].addr + sp_round_up(blocks->v[i].total);
	}
	if (end > at)
		sfs_falloc_free(fa, at, end - at, SFS_FREG_TAIL);
}

/* ── The list between two sessions ──────────────────────────────────────── */

/*
 * magic8 ‖ sealed_len u32 ‖ nonce12 ‖ ct ‖ tag16 (sealed_len = ct + tag), the
 * rest of the last block zero; key K_m, AAD = magic8 ‖ header body. Plain are pairs
 * of u64: the end of the tail ‖ number of its parts in use (0 ‖ 0: not described)
 * with SFSL_ALL if no free extent is missing, these parts, the free extents of the forward region; both as address ‖ length.
 */
#define SFSL_MAGIC "\x73\x66\x73\x6c\x00\x66\x32\x00" /* "sfsl\0f2\0" */
#define SFSL_HEAD  (8 + 4 + SFS_GCM_NONCE_LEN)
#define SFSL_MAX   (1u << 20)
#define SFSL_PAIR  16
#define SFSL_ALL   (1ULL << 63)

static void sfsl_aad(u8 aad[8 + SFS_HEADER_BODY_LEN],
		     const u8 body[SFS_HEADER_BODY_LEN])
{
	memcpy(aad, SFSL_MAGIC, 8);
	memcpy(aad + 8, body, SFS_HEADER_BODY_LEN);
}

static u64 sp_tail_end(const struct sfs_header *h, u64 dev_len)
{
	return h->wal_region_offset ? h->wal_region_offset :
				      dev_len - dev_len % SFS_BASE_BLOCK;
}

static int longest_first(const void *pa, const void *pb)
{
	const struct sfs_fext *a = pa, *b = pb;

	return a->len > b->len ? -1 : a->len < b->len;
}

/* The free extents of the forward region before `frontier`, down to parts of pack
 * blocks, on *ext. */
static int sp_forward(const struct sfs_falloc *fa, u64 frontier,
		      struct sfs_fext **ext, u32 *count)
{
	/* The dead parts of pack blocks with what is left of the open ones. */
	struct sfs_fext rest[SFS_PACK_N];
	struct sfs_flist open = { .v = rest, .cap = SFS_PACK_N };
	const struct sfs_flist *lists[4] = {
		&fa->free_r[SFS_FREG_HEAD], &fa->free_r[SFS_FREG_LIVE],
		&fa->dead, &open,
	};
	u32 n = 0, i, k;

	for (i = 0; i < SFS_PACK_N; i++)
		if (fa->pack[i].base && fa->pack[i].used < SFS_BASE_BLOCK) {
			rest[open.n].addr = fa->pack[i].base + fa->pack[i].used;
			rest[open.n++].len = SFS_BASE_BLOCK - fa->pack[i].used;
		}
	for (k = 0; k < 4; k++)
		n += lists[k]->n;
	*ext = sfs_alloc((size_t)(n + 1) * sizeof(**ext));
	if (!*ext)
		return -ENOMEM;
	n = 0;
	for (k = 0; k < 4; k++) {
		for (i = 0; i < lists[k]->n; i++) {
			struct sfs_fext e = lists[k]->v[i];

			if (e.addr >= frontier)
				continue;
			if (e.len > frontier - e.addr)
				e.len = frontier - e.addr;
			(*ext)[n++] = e;
		}
	}
	*count = n;
	return 0;
}

static u8 *put_pair(u8 *p, u64 a, u64 b)
{
	sfs_put64(p, a);
	sfs_put64(p + 8, b);
	return p + SFSL_PAIR;
}

int sfs_space_save(const struct sfs_space *s,
		   const u8 body[SFS_HEADER_BODY_LEN], u64 dev_len,
		   const struct sfs_falloc *fa, int all,
		   int (*write)(void *dev, u64 addr, const u8 *data, u64 len))
{
	u64 frontier = s->hdr->frontier, end = s->hdr->tail_low, room;
	u64 tail_end = sp_tail_end(s->hdr, dev_len), at, stop;
	u8 aad[8 + SFS_HEADER_BODY_LEN];
	struct sfs_fext *ext = NULL;
	u32 n, max, i, used = 0, len, sealed = 0;
	u8 *plain = NULL, *blob = NULL, *p;
	int err;

	if (fa->cap < end)
		end = fa->cap;
	/* One block stays zero below the tail: the open looks there for what an
	 * interrupted write left. */
	if (end < frontier + 2 * SFS_BASE_BLOCK)
		return 0;
	room = end - frontier - SFS_BASE_BLOCK;
	if (room > SFSL_MAX)
		room = SFSL_MAX;
	max = (u32)(room - SFSL_HEAD - SFS_GCM_TAG_LEN) / SFSL_PAIR - 1;

	/* All of the tail or nothing: what is missing would be taken for free,
	 * and a gap that is missing would stay in use. */
	for (at = fa->cap, i = 0;
	     sfs_falloc_tail_used(fa, tail_end, &i, &at, &stop); at = stop)
		used++;
	if (fa->free_r[SFS_FREG_TAIL].lost || used > max / 2) {
		tail_end = 0;
		used = 0;
	}
	err = sp_forward(fa, frontier, &ext, &n);
	if (err)
		return err;
	/* Without the list the next open would read the tail from the bound of the
	 * header on, also where nothing is in use any more. */
	if (n == 0 && s->hdr->tail_low >= tail_end)
		goto out;
	if (n > max - used) {
		sfs_sort(ext, n, sizeof(*ext), longest_first);
		n = max - used;
		all = 0;
	}
	if (sfs_falloc_lost(fa))
		all = 0;
	len = (1 + used + n) * SFSL_PAIR;
	plain = sfs_alloc(len);
	blob = sfs_alloc((size_t)SFSL_HEAD + len + SFS_GCM_TAG_LEN);
	if (!plain || !blob) {
		err = -ENOMEM;
		goto out;
	}
	p = put_pair(plain, tail_end, used | (all ? SFSL_ALL : 0));
	for (at = fa->cap, i = 0;
	     used && sfs_falloc_tail_used(fa, tail_end, &i, &at, &stop);
	     at = stop)
		p = put_pair(p, at, stop - at);
	for (i = 0; i < n; i++)
		p = put_pair(p, ext[i].addr, ext[i].len);
	memcpy(blob, SFSL_MAGIC, 8);
	sfs_put32(blob + 8, len + SFS_GCM_TAG_LEN);
	err = sfs_rand_bytes(blob + 12, SFS_GCM_NONCE_LEN);
	if (err)
		goto out;
	sfsl_aad(aad, body);
	err = sfs_meta_seal(s->crypto, blob + 12, aad, sizeof(aad), plain, len,
			    blob + SFSL_HEAD, &sealed);
	if (!err)
		err = write(s->dev, frontier, blob, (u64)SFSL_HEAD + sealed);
	if (!err)
		err = (int)(1 + used + n);
out:
	sfs_free(blob);
	sfs_free(plain);
	sfs_free(ext);
	return err;
}

int sfs_space_void(const struct sfs_space *s,
		   int (*write)(void *dev, u64 addr, const u8 *data, u64 len),
		   int (*flush)(void *dev))
{
	u8 *zero = sfs_zalloc(SFS_BASE_BLOCK);
	int err = zero ? write(s->dev, s->hdr->frontier, zero, SFS_BASE_BLOCK)
		       : -ENOMEM;

	sfs_free(zero);
	return err ? err : flush(s->dev);
}

/* The list for this header. 1: `*plain` has its `*len` bytes, 0: none, or it
 * belongs to another state of the container; negative: I/O error, -ENOMEM. */
static int sfsl_read(const struct sfs_space *s,
		     const u8 body[SFS_HEADER_BODY_LEN], u64 dev_len,
		     u8 **plain, u32 *len)
{
	u64 at = s->hdr->frontier, size, off;
	u8 aad[8 + SFS_HEADER_BODY_LEN];
	u8 *blob;
	u32 sealed;
	int err;

	if (at % SFS_BASE_BLOCK || at + SFS_BASE_BLOCK > dev_len)
		return 0;
	blob = sfs_alloc(SFS_BASE_BLOCK);
	if (!blob)
		return -ENOMEM;
	err = s->read(s->dev, at, blob);
	if (err)
		goto out;
	sealed = sfs_le32(blob + 8);
	size = sp_round_up((u64)SFSL_HEAD + sealed);
	if (memcmp(blob, SFSL_MAGIC, 8) != 0 || sealed > SFSL_MAX ||
	    sealed < SFS_GCM_TAG_LEN + SFSL_PAIR || size > dev_len - at)
		goto out;		/* none */
	sfs_free(blob);
	blob = sfs_alloc(size);
	*plain = sfs_alloc(sealed);
	if (!blob || !*plain) {
		err = -ENOMEM;
		goto out;
	}
	for (off = 0; off < size && !err; off += SFS_BASE_BLOCK)
		err = s->read(s->dev, at + off, blob + off);
	if (err)
		goto out;
	sfsl_aad(aad, body);
	err = sfs_meta_open(s->crypto, blob + 12, aad, sizeof(aad),
			    blob + SFSL_HEAD, sealed, *plain, len) == 0;
out:
	sfs_free(blob);
	return err;
}

/* The parts of the tail in use on a list, *used in number from the second pair on;
 * 0: it does not say, or not for a tail in [tail_low, end). */
static int sfsl_tail(const u8 *plain, u32 len, u64 tail_low, u64 end, u32 *used)
{
	u32 pairs = len / SFSL_PAIR, i;
	u64 n = pairs ? sfs_le64(plain + 8) & ~SFSL_ALL : 0, at = tail_low;

	*used = 0;
	if (!pairs || n >= pairs)
		return 0;
	/* The free extents come behind, also when the tail does not fit. */
	*used = (u32)n;
	if (sfs_le64(plain) != end)
		return 0;
	for (i = 1; i <= n; i++) {
		u64 a = sfs_le64(plain + (size_t)i * SFSL_PAIR);
		u64 l = sfs_le64(plain + (size_t)i * SFSL_PAIR + 8);

		if (a < at || a > end || l == 0 || l > end - a ||
		    (a | l) % SFS_BASE_BLOCK)
			return 0;
		at = a + l;
	}
	return 1;
}

/* The tail of `fa` from a list. */
static int adopt_tail(const struct sfs_tail_io *io, const struct sfs_header *h,
		      const u8 *plain, u32 used, u64 end, struct sfs_falloc *fa)
{
	u64 cap = used ? sfs_le64(plain + SFSL_PAIR) : end, at = cap;
	u32 i;
	int err = 0;

	sfs_falloc_destroy(fa);
	sfs_falloc_init(fa, h->frontier, cap);
	for (i = 1; i <= used; i++) {
		u64 a = sfs_le64(plain + (size_t)i * SFSL_PAIR);

		if (a > at)
			sfs_falloc_free(fa, at, a - at, SFS_FREG_TAIL);
		at = a + sfs_le64(plain + (size_t)i * SFSL_PAIR + 8);
	}
	if (end > at)
		sfs_falloc_free(fa, at, end - at, SFS_FREG_TAIL);
	/* As in sfs_tail_recover(): the lower end of the tail was dropped. */
	if (io->write && cap > h->tail_low &&
	    cap >= h->frontier + SFS_BASE_BLOCK) {
		u8 *zero = sfs_zalloc(SFS_BASE_BLOCK);

		err = zero ? io->write(io->dev, cap - SFS_BASE_BLOCK, zero,
				       SFS_BASE_BLOCK) : -ENOMEM;
		sfs_free(zero);
	}
	return err;
}

/* The head record of the last unit asked for. */
struct sp_head {
	const struct sfs_space *s;
	struct sfs_record rec;
	u8 uuid[SFS_UUID_LEN];
	int state;		/* 1: `rec`, 0: nothing yet, -ENOENT: no such
				 * unit, else it does not read */
};

/* sfs_tail_io.names. A head that does not read says nothing against the image. */
static int head_names(void *ctx, const struct sfs_evb *b)
{
	struct sp_head *h = ctx;
	const struct sfs_space *s = h->s;
	const struct sfs_frag *f;
	u8 val[SFS_TRIE_MAX_VAL_LEN];
	u32 vlen;

	if (!h->state || memcmp(h->uuid, b->uuid, SFS_UUID_LEN) != 0) {
		if (h->state == 1)
			sfs_record_free(&h->rec);
		memcpy(h->uuid, b->uuid, SFS_UUID_LEN);
		h->state = sfs_trie_lookup(s->dev, s->read, s->crypto,
					   s->hdr->id_root, b->uuid,
					   SFS_UUID_LEN, val, &vlen);
		if (!h->state)
			h->state = vlen != 8 ? -EUCLEAN :
				sfs_record_load(s->crypto, s->read, s->dev,
						sfs_le64(val), 0, &h->rec, NULL);
		if (!h->state)
			h->state = 1;
	}
	if (h->state != 1)
		return h->state != -ENOENT;
	if (b->frag >= h->rec.content.nfrags)
		return 0;
	f = &h->rec.content.frags[b->frag];
	return f->version == b->old_version && f->addr == b->inplace_addr &&
	       f->len == b->length;
}

int sfs_space_open(const struct sfs_space *s, const struct sfs_tail_io *dev_io,
		   const u8 body[SFS_HEADER_BODY_LEN], u64 dev_len,
		   struct sfs_falloc *fa, u32 *undone, int *listed)
{
	struct sp_head head = { .s = s };
	struct sfs_tail_io tio = *dev_io, *io = &tio;
	struct sfs_evlist blocks = { 0 };
	u64 end = sp_tail_end(s->hdr, dev_len), tail_low;
	u32 len = 0, used = 0, i;
	u8 *plain = NULL;
	int err;

	tio.names = head_names;
	tio.ctx = &head;
	*listed = SFS_LIST_NONE;
	*undone = 0;
	err = sfsl_read(s, body, dev_len, &plain, &len);
	if (err == 1) {
		*listed = sfs_le64(plain + 8) & SFSL_ALL ? SFS_LIST_ALL :
							   SFS_LIST_SOME;
	} else if (err < 0 && (io->write || err == -ENOMEM)) {
		goto out;
	} else {
		/* Nothing of the container lies there: a mount that only reads
		 * can do without. */
		len = 0;
	}
	if (sfsl_tail(plain, len, s->hdr->tail_low, end, &used)) {
		err = adopt_tail(io, s->hdr, plain, used, end, fa);
	} else {
		err = sfs_tail_recover(io, s->hdr, s->hdr->frontier,
				       dev_len - dev_len % SFS_BASE_BLOCK,
				       &blocks, &tail_low, undone);
		if (head.state == 1)
			sfs_record_free(&head.rec);
		if (err)
			goto out;
		sfs_falloc_destroy(fa);
		sfs_falloc_init(fa, s->hdr->frontier, tail_low);
		sfs_space_tail(fa, &blocks, end);
		sfs_evlist_free(&blocks);
	}
	for (i = 1 + used; !err && i < len / SFSL_PAIR; i++) {
		u64 from = sfs_le64(plain + (size_t)i * SFSL_PAIR);
		u64 to = from + sfs_le64(plain + (size_t)i * SFSL_PAIR + 8);

		if (from >= SFS_DATA_REGION_START && to > from &&
		    to <= fa->frontier)
			sfs_falloc_adopt(fa, from, to - from);
	}
out:
	sfs_free(plain);
	return err;
}
