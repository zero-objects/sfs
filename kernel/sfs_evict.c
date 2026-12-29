// SPDX-License-Identifier: GPL-2.0
/*
 * sfs eviction. See sfs_evict.h.
 */
#include "sfs_evict.h"
#include "sfs_binding.h"
#include "sfs_encode.h"
#include "sfs_port.h"
#include "sfs_record.h"

static u64 ev_round_up(u64 n)
{
	if (n == 0)
		return SFS_BASE_BLOCK;
	return (n + SFS_BASE_BLOCK - 1) & ~((u64)SFS_BASE_BLOCK - 1);
}

/* i64 saturating_sub. */
static s64 ev_sat_sub(s64 a, s64 b)
{
	s64 r;

	if (!__builtin_sub_overflow(a, b, &r))
		return r;
	return a < 0 ? (s64)(~0ULL ^ (~0ULL >> 1)) : (s64)(~0ULL >> 1);
}

/* ── Strategy (retention.rs apply_strategy) ─────────────────────────────── */

/* Seconds a removed unit keeps its content (Engine::gc), or -1 for good. That
 * strategy also keeps every old version, whatever the need for space. */
static s64 ev_keep_removed(u8 eviction_code)
{
	switch (eviction_code) {
	case SFS_EVICT_TIME_MACHINE:
		return SFS_SECS_PER_MONTH;
	case SFS_EVICT_HORIZON_24H:
		return SFS_SECS_PER_DAY;
	default:
		return -1;
	}
}

/* Schedule::DEFAULT bucket. band 0 = FullRes (slot =
 * exact timestamp), 1 = Hour, 2 = Day, 3 = Month, 4 = Year. */
static void ev_bucket(s64 age, s64 ts, u8 *band, s64 *slot)
{
	if (age < SFS_SECS_PER_HOUR) {
		*band = 0;
		*slot = ts;
	} else if (age < 24 * SFS_SECS_PER_HOUR) {
		*band = 1;
		*slot = ts / SFS_SECS_PER_HOUR;
	} else if (age < 14 * SFS_SECS_PER_DAY) {
		*band = 2;
		*slot = ts / SFS_SECS_PER_DAY;
	} else if (age < SFS_SECS_PER_YEAR) {
		*band = 3;
		*slot = ts / SFS_SECS_PER_MONTH;
	} else {
		*band = 4;
		*slot = ts / SFS_SECS_PER_YEAR;
	}
}

struct ev_key {
	const u8 *uuid;
	u32 frag;
	u8  band;
	s64 slot;
	s64 ts;
	u64 version;
	u32 idx;    /* scan index (ascending address) */
};

/* Group by (uuid, frag, band, slot); within a group the WINNER first:
 * largest ts, within a second the largest version. Where a copy lies says
 * nothing about its age: new ones fill the gaps of dropped ones. */
static int ev_key_cmp(const void *pa, const void *pb)
{
	const struct ev_key *a = pa, *b = pb;
	int c = memcmp(a->uuid, b->uuid, SFS_UUID_LEN);

	if (c)
		return c;
	if (a->frag != b->frag)
		return a->frag < b->frag ? -1 : 1;
	if (a->band != b->band)
		return a->band < b->band ? -1 : 1;
	if (a->slot != b->slot)
		return a->slot < b->slot ? -1 : 1;
	if (a->ts != b->ts)
		return a->ts > b->ts ? -1 : 1;   /* newest first */
	if (a->version != b->version)
		return a->version > b->version ? -1 : 1;
	if (a->idx != b->idx)
		return a->idx < b->idx ? -1 : 1; /* earliest scan index first */
	return 0;
}

/*
 * TimeMachine drop pass over the blocks with idx in [0, n) whose pin state
 * says they participate. `use_pins != 0` ⇒ pinned blocks are exempt (real
 * pass); `use_pins == 0` ⇒ everyone competes (what only a pin keeps). Sets
 * drop[i] = 1 for losers.
 */
static int ev_time_machine(const struct sfs_evlist *l, s64 now, int use_pins,
			   u8 *drop)
{
	struct ev_key *k;
	u32 i, m = 0;

	memset(drop, 0, l->n);
	if (l->n == 0)
		return 0;
	k = sfs_alloc((size_t)l->n * sizeof(*k));
	if (!k)
		return -ENOMEM;

	for (i = 0; i < l->n; i++) {
		const struct sfs_evb *b = &l->v[i];
		s64 age;

		if (use_pins && b->ncommits)
			continue;   /* pinned: survives unconditionally */
		age = ev_sat_sub(now, b->ts);
		k[m].uuid = b->uuid;
		k[m].frag = b->frag;
		ev_bucket(age, b->ts, &k[m].band, &k[m].slot);
		k[m].ts = b->ts;
		k[m].version = b->old_version;
		k[m].idx = i;
		m++;
	}

	sfs_sort(k, m, sizeof(*k), ev_key_cmp);

	for (i = 0; i < m; i++) {
		int winner = (i == 0) ||
			memcmp(k[i].uuid, k[i - 1].uuid, SFS_UUID_LEN) != 0 ||
			k[i].frag != k[i - 1].frag ||
			k[i].band != k[i - 1].band ||
			k[i].slot != k[i - 1].slot;

		if (!winner)
			drop[k[i].idx] = 1;
	}

	sfs_free(k);
	return 0;
}

int sfs_evict_decide(struct sfs_evlist *l, u8 eviction_code, s64 now,
		     struct sfs_evict_report *rep)
{
	u32 i;
	int err = 0;

	memset(rep, 0, sizeof(*rep));
	rep->scanned = l->n;

	for (i = 0; i < l->n; i++)
		l->v[i].drop = 0;

	switch (eviction_code) {
	case SFS_EVICT_TIME_MACHINE: {
		u8 *drop, *shadow;

		if (l->n == 0)
			break;
		drop = sfs_alloc(l->n);
		shadow = sfs_alloc(l->n);
		if (!drop || !shadow) {
			sfs_free(drop);
			sfs_free(shadow);
			return -ENOMEM;
		}
		err = ev_time_machine(l, now, 1, drop);
		if (!err)
			err = ev_time_machine(l, now, 0, shadow);
		if (!err) {
			for (i = 0; i < l->n; i++) {
				l->v[i].drop = drop[i];
				if (l->v[i].ncommits && shadow[i])
					rep->pinned_kept++;
			}
		}
		sfs_free(drop);
		sfs_free(shadow);
		if (err)
			return err;
		break;
	}
	case SFS_EVICT_HORIZON_24H:
		for (i = 0; i < l->n; i++) {
			s64 age = ev_sat_sub(now, l->v[i].ts);

			if (age >= SFS_SECS_PER_DAY) {
				if (l->v[i].ncommits)
					rep->pinned_kept++;
				else
					l->v[i].drop = 1;
			}
		}
		break;
	default:
		/* KeepAll + unknown codes: drop nothing. */
		break;
	}

	for (i = 0; i < l->n; i++) {
		if (l->v[i].drop) {
			rep->dropped++;
			rep->bytes_reclaimed += ev_round_up(l->v[i].total);
		}
	}
	rep->kept = rep->scanned - rep->dropped;
	return 0;
}

/* Oldest first. */
struct ev_age {
	s64 ts;
	u64 version;
	u32 i;
};

static int ev_age_cmp(const void *pa, const void *pb)
{
	const struct ev_age *a = pa, *b = pb;

	if (a->ts != b->ts)
		return a->ts < b->ts ? -1 : 1;
	if (a->version != b->version)
		return a->version < b->version ? -1 : 1;
	return a->i < b->i ? -1 : a->i > b->i;
}

int sfs_evict_pressure_cap(struct sfs_evlist *l, u8 eviction_code,
			   struct sfs_evict_report *rep, u64 reclaim_target)
{
	struct ev_age *v;
	u32 i, n = 0;

	if (rep->bytes_reclaimed >= reclaim_target || l->n == 0 ||
	    ev_keep_removed(eviction_code) < 0)
		return 0;
	v = sfs_alloc((size_t)l->n * sizeof(*v));
	if (!v)
		return -ENOMEM;
	for (i = 0; i < l->n; i++)
		if (!l->v[i].drop && !l->v[i].ncommits)
			v[n++] = (struct ev_age){ l->v[i].ts,
						  l->v[i].old_version, i };
	sfs_sort(v, n, sizeof(*v), ev_age_cmp);
	for (i = 0; i < n && rep->bytes_reclaimed < reclaim_target; i++) {
		l->v[v[i].i].drop = 1;
		rep->dropped++;
		rep->bytes_reclaimed += ev_round_up(l->v[v[i].i].total);
	}
	rep->kept = rep->scanned - rep->dropped;
	sfs_free(v);
	return 0;
}

/* ── The content of removed units ───────────────────────────────────────── */

/* Whether a commit pins fragment `frag`, which is bit 7 of byte 0 for the first
 * one. */
static int ev_pinned(const struct sfs_stream *s, u32 frag)
{
	const u8 *p = s->pins;
	u32 i;

	for (i = 0; i < s->pins_count; i++) {
		u32 len = sfs_le32(p + 16);

		if (frag / 8 < len && (p[20 + frag / 8] & (0x80 >> (frag % 8))))
			return 1;
		p += 20 + (size_t)len;
	}
	return 0;
}

struct ev_removed_scan {
	const struct sfs_evict_chain_io *io;
	u64 id_root;
	s64 now;
	struct sfs_evremoved *r;
};

static int ev_removed_cb(void *ud, const u8 *key, u32 klen, const u8 *val,
			 u32 vlen)
{
	struct ev_removed_scan *s = ud;
	const struct sfs_catcow_io *cat = s->io->cat;
	struct sfs_evremoved *r = s->r;
	struct sfs_evunit u = { .ts = s->now };
	struct sfs_record rec;
	u8 addr[SFS_TRIE_MAX_VAL_LEN];
	u32 alen, i;
	int err;

	(void)key;
	(void)klen;
	if (vlen != SFS_UUID_LEN)
		return -EUCLEAN;
	r->seen++;
	memcpy(u.uuid, val, SFS_UUID_LEN);
	err = sfs_trie_lookup(cat->dev, cat->read, cat->crypto, s->id_root,
			      val, SFS_UUID_LEN, addr, &alen);
	if (err == -ENOENT)
		return 0;
	if (err)
		return err;
	if (alen != 8)
		return -EUCLEAN;
	err = sfs_cow_load_record(s->io->cow, sfs_le64(addr), &rec);
	if (err)
		return err;
	/* A key without its tombstone, or a conflict nobody has settled. */
	if (!rec.binding || sfs_binding_count(rec.binding) != 0 ||
	    rec.strains_count)
		goto out;
	if (rec.has_entries_changed)
		u.ts = rec.ec_secs;
	for (i = 0; i < rec.content.nfrags; i++) {
		const struct sfs_frag *f = &rec.content.frags[i];

		if (sfs_frag_is_hole(f) || ev_pinned(&rec.content, i))
			continue;
		u.bytes += f->len < SFS_BASE_BLOCK ? f->len :
						     ev_round_up(f->len);
	}
	/* What it was before is in a record of its own. */
	if (rec.has_parent && !s->io->cow->has_commits)
		u.bytes += SFS_BASE_BLOCK;
	if (!u.bytes)
		goto out;	/* released already */
	if (r->n == r->cap) {
		u32 cap = r->cap ? 2 * r->cap : 64;
		struct sfs_evunit *v = sfs_alloc((size_t)cap * sizeof(*v));

		if (!v) {
			err = -ENOMEM;
			goto out;
		}
		if (r->n)
			memcpy(v, r->v, (size_t)r->n * sizeof(*v));
		sfs_free(r->v);
		r->v = v;
		r->cap = cap;
	}
	r->v[r->n++] = u;
out:
	sfs_record_free(&rec);
	sfs_cond_resched();
	return err;
}

static int evunit_cmp(const void *pa, const void *pb)
{
	const struct sfs_evunit *a = pa, *b = pb;

	if (a->ts != b->ts)
		return a->ts < b->ts ? -1 : 1;
	return memcmp(a->uuid, b->uuid, SFS_UUID_LEN);
}

int sfs_evict_removed(const struct sfs_evict_chain_io *io, u64 key_root,
		      u64 id_root, s64 now, struct sfs_evremoved *r)
{
	struct ev_removed_scan s = { io, id_root, now, r };
	int err = sfs_trie_scan(io->cat->dev, io->cat->read, io->cat->crypto,
				key_root, (const u8 *)SFS_REMOVED_PREFIX,
				sizeof(SFS_REMOVED_PREFIX) - 1, ev_removed_cb,
				&s);

	if (!err)
		sfs_sort(r->v, r->n, sizeof(*r->v), evunit_cmp);
	return err;
}

u32 sfs_evict_removed_choose(const struct sfs_evremoved *r, u8 eviction_code,
			     s64 now, u64 target)
{
	s64 keep = ev_keep_removed(eviction_code);
	u64 bytes = 0;
	u32 n;

	if (keep < 0)
		return 0;
	for (n = 0; n < r->n; n++) {
		if (ev_sat_sub(now, r->v[n].ts) < keep && bytes >= target)
			break;
		bytes += r->v[n].bytes;
	}
	return n;
}

/* ── Older records of a unit ────────────────────────────────────────────── */

struct sfs_evkey {
	u8  uuid[SFS_UUID_LEN];
	u32 frag;
	u64 version;
};

static int evkey_cmp(const void *pa, const void *pb)
{
	const struct sfs_evkey *a = pa, *b = pb;
	int c = memcmp(a->uuid, b->uuid, SFS_UUID_LEN);

	if (c)
		return c;
	if (a->frag != b->frag)
		return a->frag < b->frag ? -1 : 1;
	return a->version < b->version ? -1 : a->version > b->version;
}

static int evindex_build(const struct sfs_evlist *l, struct sfs_evindex *x)
{
	u32 i;

	x->n = 0;
	x->v = sfs_alloc((size_t)l->n * sizeof(*x->v));
	if (!x->v)
		return -ENOMEM;
	for (i = 0; i < l->n; i++) {
		struct sfs_evkey *k = &x->v[x->n];

		if (l->v[i].drop)
			continue;
		memset(k, 0, sizeof(*k));
		memcpy(k->uuid, l->v[i].uuid, SFS_UUID_LEN);
		k->frag = l->v[i].frag;
		k->version = l->v[i].old_version;
		x->n++;
	}
	sfs_sort(x->v, x->n, sizeof(*x->v), evkey_cmp);
	return 0;
}

static int evindex_has(const struct sfs_evindex *x, const u8 uuid[16],
		       u32 frag, u64 version)
{
	struct sfs_evkey k;
	u32 lo = 0, hi = x->n;

	memset(&k, 0, sizeof(k));
	memcpy(k.uuid, uuid, SFS_UUID_LEN);
	k.frag = frag;
	k.version = version;
	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		int c = evkey_cmp(&x->v[mid], &k);

		if (c == 0)
			return 1;
		if (c < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return 0;
}

/* A record of the chain, newest first. */
struct ch_rec {
	u64 addr;
	u64 env;		/* length on disk */
	u64 state;		/* version of its content (state_version) */
	u8  id[32];		/* hash of the geometry and versions */
	u64 meta_addr;
	u32 meta_len;
	u8  has_content;	/* at least one fragment */
	u8  readable;
	u8  keep;
};

/* StreamMeta::state_version: the highest fragment version, or the latest dot of
 * the version vector when a merge made a later one. */
static u64 state_version(const struct sfs_stream *s)
{
	u64 best = 0, dot = 0;
	u32 i, n;

	for (i = 0; i < s->nfrags; i++)
		if (s->frags[i].version > best)
			best = s->frags[i].version;
	n = s->vv_len >= 2 ? sfs_le16(s->vv) : 0;
	for (i = 0; i < n; i++) {
		u16 alias = sfs_le16(s->vv + 2 + (size_t)i * 10);
		u64 sync = sfs_le64(s->vv + 4 + (size_t)i * 10);

		if (alias != SFS_IMPLICIT_ALIAS &&
		    sfs_pack_dot(alias, sync) > dot)
			dot = sfs_pack_dot(alias, sync);
	}
	return dot >> 16 > best >> 16 ? dot : best;
}

static int ch_describe(const struct sfs_evict_chain_io *io, struct ch_rec *r,
		       const struct sfs_record *rec,
		       const struct sfs_record *head)
{
	const struct sfs_stream *s = &rec->content, *h = &head->content;
	u8 geo[5], *ver;
	u32 i;
	int err;

	if (rec->meta.present && rec->meta.nfrags &&
	    !sfs_frag_is_hole(&rec->meta.frags[0])) {
		r->meta_addr = rec->meta.frags[0].addr;
		r->meta_len = rec->meta.frags[0].len;
	}
	if (!s->present || s->nfrags == 0)
		return 0;
	r->has_content = 1;
	r->readable = 1;
	r->state = state_version(s);
	ver = sfs_alloc((size_t)s->nfrags * 8);
	if (!ver)
		return -ENOMEM;
	for (i = 0; i < s->nfrags; i++) {
		const struct sfs_frag *f = &s->frags[i];

		sfs_put64(ver + (size_t)i * 8, f->version);
		if (f->version == 0)
			continue;
		if (sfs_frag_is_hole(f) ||
		    !((h->present && i < h->nfrags &&
		       h->frags[i].version == f->version &&
		       !sfs_frag_is_hole(&h->frags[i])) ||
		      evindex_has(&io->kept, rec->uuid, i, f->version)))
			r->readable = 0;
	}
	geo[0] = s->fragsize_exp;
	sfs_put32(geo + 1, s->last_frag_len);
	err = io->cow->crypto->be->sha256(geo, sizeof(geo), ver, s->nfrags * 8,
					  NULL, 0, r->id);
	sfs_free(ver);
	return err;
}

static int ch_same(const struct ch_rec *a, const struct ch_rec *b)
{
	return a->has_content && b->has_content &&
	       memcmp(a->id, b->id, sizeof(a->id)) == 0;
}

/* Which records stay. Versions only grow, so the records with one content lie
 * in a row. */
static void ch_choose(struct ch_rec *r, u32 n)
{
	u32 i = 0;

	r[0].keep = 1;
	while (i < n) {
		u32 end = i + 1, k;
		u64 named;
		int have;

		if (!r[i].has_content) {
			i++;
			continue;
		}
		while (end < n && ch_same(&r[i], &r[end]))
			end++;
		/* The content is listed under the version of the oldest record
		 * of the row: keep one that has it, and the newest. */
		named = r[end - 1].state;
		if (r[i].readable)
			r[i].keep = 1;
		have = r[i].keep && r[i].state == named;
		for (k = i + 1; k < end && !have; k++) {
			if (r[k].readable && r[k].state == named)
				r[k].keep = have = 1;
		}
		i = end;
	}
}

/* All of the chain, or only its head. */
static int ch_load(const struct sfs_evict_chain_io *io, u64 head_addr,
		   const struct sfs_record *head, int all, struct ch_rec **out,
		   u32 *n)
{
	const struct sfs_cow_io *cow = io->cow;
	struct ch_rec *v = NULL, *nv;
	u32 cap = 0;
	u64 addr = head_addr;
	int err;

	for (*n = 0; addr; (*n)++) {
		struct sfs_record rec;

		if (*n >= SFS_MAX_CHAIN) {
			err = -EUCLEAN;
			goto fail;
		}
		if (*n == cap) {
			u32 ncap = cap ? cap * 2 : 16;

			nv = sfs_zalloc((size_t)ncap * sizeof(*nv));
			if (!nv) {
				err = -ENOMEM;
				goto fail;
			}
			if (v)
				memcpy(nv, v, (size_t)*n * sizeof(*nv));
			sfs_free(v);
			v = nv;
			cap = ncap;
		}
		v[*n].addr = addr;
		err = sfs_record_load(cow->crypto, cow->read, cow->dev, addr, 1,
				      &rec, &v[*n].env);
		if (err)
			goto fail;
		err = ch_describe(io, &v[*n], &rec, head);
		addr = all && rec.has_parent ? rec.parent : 0;
		sfs_record_free(&rec);
		if (err)
			goto fail;
		sfs_cond_resched();
	}
	*out = v;
	return 0;
fail:
	sfs_free(v);
	return err;
}

/*
 * Whether dropped record `i` gives its metadata block back. Records that share
 * one lie in a row (a change of the content keeps it, a change of the metadata
 * makes another): it goes with the oldest of the row, if none of them stays.
 */
static int frees_meta(const struct ch_rec *r, u32 n, u32 i)
{
	u64 addr = r[i].meta_addr;
	u32 k;

	if (addr == 0 || (i + 1 < n && r[i + 1].meta_addr == addr))
		return 0;
	for (k = i + 1; k-- > 0 && r[k].meta_addr == addr;)
		if (r[k].keep)
			return 0;
	return 1;
}

/* Drop the content of `rec` that no commit pins. */
static int release_content(const struct sfs_cow_io *cow, struct sfs_record *rec,
			   int *packed)
{
	int any = 0;
	u32 i;

	for (i = 0; i < rec->content.nfrags; i++) {
		struct sfs_frag *f = &rec->content.frags[i];

		if (sfs_frag_is_hole(f) || ev_pinned(&rec->content, i))
			continue;
		/* The block of a packed one is free with its last part; the
		 * records tell whether it is. */
		if (f->len < SFS_BASE_BLOCK)
			*packed = 1;
		cow->retire_block(cow->dev, f->addr, f->len);
		f->addr = 0;
		f->len = 0;
		f->tag_len = 0;
		any = 1;
	}
	return any;
}

/*
 * Take the records out of the chain of `uuid` that nothing needs; with `packed`
 * its content first (see sfs_evict_release_unit). *new_head = the head record,
 * moved or not.
 */
static int compact_unit(const struct sfs_evict_chain_io *io, const u8 uuid[16],
			u64 head_addr, int *packed, u64 *id_root, u64 *new_head)
{
	const struct sfs_cow_io *cow = io->cow;
	struct sfs_record head;
	struct ch_rec *r = NULL;
	u64 parent = 0;
	u32 n = 0, i, dropped = 0;
	int released, whole, err;
	u8 val[8];

	*new_head = head_addr;
	err = sfs_cow_load_record(cow, head_addr, &head);
	if (err)
		return err;
	released = packed && release_content(cow, &head, packed);
	/* The strains share the older records, and commits name metadata in
	 * them. */
	whole = head.has_parent && !head.strains_count && !cow->has_commits;
	if (!released && !whole)
		goto out;
	err = ch_load(io, head_addr, &head, whole, &r, &n);
	if (err)
		goto out;
	if (whole)
		ch_choose(r, n);
	else {
		r[0].keep = 1;
		parent = head.has_parent ? head.parent : 0;
	}
	for (i = 0; i < n; i++)
		dropped += !r[i].keep;
	if (!released && !dropped)
		goto out;

	/* The new chain, oldest record first: a record is written again when
	 * the one below it changed. */
	for (i = n; i-- > 0;) {
		struct sfs_record older, *rec = &head;
		u64 addr;

		if (!r[i].keep) {
			cow->retire_block(cow->dev, r[i].addr,
					  ev_round_up(r[i].env));
			if (frees_meta(r, n, i))
				cow->retire_block(cow->dev, r[i].meta_addr,
						  r[i].meta_len);
			continue;
		}
		if (i) {
			rec = &older;
			err = sfs_cow_load_record(cow, r[i].addr, rec);
			if (err)
				goto out;
		}
		if ((i ? !rec->strains_count : !released) &&
		    (rec->has_parent ? rec->parent : 0) == parent) {
			parent = r[i].addr;
			if (i)
				sfs_record_free(rec);
			continue;
		}
		rec->has_parent = parent != 0;
		rec->parent = parent;
		rec->superseded = NULL;
		rec->superseded_count = 0;
		/* Those of an older record are resolved. They share the records
		 * below it, which may be gone now. */
		if (i)
			rec->strains_count = 0;
		err = sfs_cow_put_record(cow, rec, SFS_COW_PRESERVE, &addr);
		if (i)
			sfs_record_free(rec);
		if (err)
			goto out;
		cow->retire_block(cow->dev, r[i].addr, ev_round_up(r[i].env));
		parent = addr;
	}
	if (parent != head_addr) {
		sfs_put64(val, parent);
		err = sfs_catcow_put(io->cat, *id_root, uuid, SFS_UUID_LEN, val,
				     8, id_root);
		if (!err)
			*new_head = parent;
	}
out:
	sfs_free(r);
	sfs_record_free(&head);
	return err;
}

int sfs_evict_release_unit(const struct sfs_evict_chain_io *io,
			   const u8 uuid[SFS_UUID_LEN], u64 *id_root,
			   int *packed, u32 *units)
{
	u8 val[SFS_TRIE_MAX_VAL_LEN];
	u64 head, new_head;
	u32 vlen;
	int err;

	if (!io->cow->retire_block)
		return -EINVAL;
	err = sfs_trie_lookup(io->cat->dev, io->cat->read, io->cat->crypto,
			      *id_root, uuid, SFS_UUID_LEN, val, &vlen);
	if (!err && vlen != 8)
		err = -EUCLEAN;
	if (err)
		return err;
	head = sfs_le64(val);
	err = compact_unit(io, uuid, head, packed, id_root, &new_head);
	if (!err)
		*units += new_head != head;
	return err;
}

static int uuid_cmp(const void *a, const void *b)
{
	return memcmp(a, b, SFS_UUID_LEN);
}

int sfs_evict_compact(struct sfs_evict_chain_io *io, const struct sfs_evlist *l,
		      u64 *id_root, u32 *units)
{
	u8 val[SFS_TRIE_MAX_VAL_LEN], *u;
	u32 n = 0, i, vlen;
	int err = 0;

	*units = 0;
	if (io->cow->has_commits || !io->cow->retire_block)
		return 0;
	for (i = 0; i < l->n; i++)
		n += l->v[i].drop;
	if (!n)
		return 0;
	u = sfs_alloc((size_t)n * SFS_UUID_LEN);
	if (!u)
		return -ENOMEM;
	for (i = n = 0; i < l->n; i++)
		if (l->v[i].drop)
			memcpy(u + (size_t)n++ * SFS_UUID_LEN, l->v[i].uuid,
			       SFS_UUID_LEN);
	sfs_sort(u, n, SFS_UUID_LEN, uuid_cmp);
	err = evindex_build(l, &io->kept);
	for (i = 0; i < n && !err; i++) {
		const u8 *uuid = u + (size_t)i * SFS_UUID_LEN;
		u64 head, new_head;

		if (i && memcmp(uuid, uuid - SFS_UUID_LEN, SFS_UUID_LEN) == 0)
			continue;
		err = sfs_trie_lookup(io->cat->dev, io->cat->read,
				      io->cat->crypto, *id_root, uuid,
				      SFS_UUID_LEN, val, &vlen);
		if (err == -ENOENT) {
			err = 0;
			continue;
		}
		if (!err && vlen != 8)
			err = -EUCLEAN;
		if (err)
			break;
		head = sfs_le64(val);
		err = compact_unit(io, uuid, head, NULL, id_root, &new_head);
		if (err || new_head == head)
			continue;
		(*units)++;
		if (io->moved)
			err = io->moved(io->ud, uuid, new_head);
		sfs_cond_resched();
	}
	sfs_free(io->kept.v);
	io->kept.v = NULL;
	io->kept.n = 0;
	sfs_free(u);
	return err;
}

/* ── The space of what was dropped ──────────────────────────────────────── */

int sfs_evict_release(const struct sfs_evlist *l, u64 end,
		      struct sfs_falloc *fa, void *dev,
		      int (*write)(void *dev, u64 addr, const u8 *data,
				   u64 len))
{
	u8 *blk = sfs_zalloc(SFS_BASE_BLOCK);
	u64 low = end;
	u32 i;
	int err = 0;

	if (!blk)
		return -ENOMEM;
	for (i = 0; i < l->n; i++)
		if (!l->v[i].drop && l->v[i].addr < low)
			low = l->v[i].addr;
	memcpy(blk, SFS_TAIL_FREED, SFS_MAGIC_LEN);
	for (i = 0; i < l->n && !err; i++) {
		if (!l->v[i].drop)
			continue;
		err = write(dev, l->v[i].addr, blk, SFS_BASE_BLOCK);
		sfs_cond_resched();
	}
	if (!err && low > fa->cap) {
		memset(blk, 0, SFS_BASE_BLOCK);
		err = write(dev, low - SFS_BASE_BLOCK, blk, SFS_BASE_BLOCK);
	}
	sfs_free(blk);
	if (err)
		return err;	/* nothing given back: the copies stay */

	sfs_falloc_raise_cap(fa, low);
	for (i = 0; i < l->n; i++) {
		u64 len = ev_round_up(l->v[i].total);

		if (!l->v[i].drop)
			continue;
		if (l->v[i].addr >= low)
			sfs_falloc_free(fa, l->v[i].addr, len, SFS_FREG_TAIL);
		sfs_falloc_note_freed(fa, l->v[i].addr, len);
	}
	return 0;
}
