// SPDX-License-Identifier: GPL-2.0
/*
 * sfs defrag. See sfs_defrag.h.
 */
#include "sfs_defrag.h"
#include "sfs_encode.h"
#include "sfs_meta.h"
#include "sfs_port.h"
#include "sfs_record.h"
#include "sfs_trie.h"

static u64 df_round_up(u64 n)
{
	if (n == 0)
		return SFS_BASE_BLOCK;
	return (n + SFS_BASE_BLOCK - 1) & ~((u64)SFS_BASE_BLOCK - 1);
}

/* The units with a path, 16 bytes each. */
struct df_units {
	u8 *v;
	u32 n, cap;
};

static int df_key_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct df_units *l = ud;

	(void)key;
	(void)klen;
	if (vlen != SFS_UUID_LEN)
		return -EUCLEAN;
	if (l->n == l->cap) {
		u32 ncap = l->cap ? l->cap * 2 : 64;
		u8 *nv = sfs_alloc((size_t)ncap * SFS_UUID_LEN);

		if (!nv)
			return -ENOMEM;
		if (l->v) {
			memcpy(nv, l->v, (size_t)l->n * SFS_UUID_LEN);
			sfs_free(l->v);
		}
		l->v = nv;
		l->cap = ncap;
	}
	memcpy(l->v + (size_t)l->n * SFS_UUID_LEN, val, SFS_UUID_LEN);
	l->n++;
	return 0;
}

/* All units, also those without a path. */
static int df_id_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	(void)val;
	return klen == SFS_UUID_LEN && vlen == 8
		       ? df_key_cb(ud, NULL, 0, key, klen) : -EUCLEAN;
}

struct df_run {
	struct sfs_defrag_io *io;
	struct sfs_defrag_report *rep;
	/* What ends above it moves. 0: all content, and nothing else. */
	u64 limit;
	u64 meta_from, meta_to;		/* the metadata block moved last */
};

static int df_above(const struct df_run *r, u64 addr, u64 len)
{
	return df_round_up(addr + len) > r->limit;
}

static int df_meta_above(const struct df_run *r, const struct sfs_record *rec)
{
	const struct sfs_frag *f = rec->meta.frags;

	return rec->meta.present && rec->meta.nfrags && !sfs_frag_is_hole(f) &&
	       df_above(r, f->addr, f->len);
}

/* Content: to the first gap that takes it, if that lies below. */
static int df_frag(struct df_run *r, struct sfs_frag *f, int *moved)
{
	const struct sfs_cow_io *cow = r->io->cow;
	int packed = f->len < SFS_BASE_BLOCK;
	u64 from = f->addr, to;
	const u8 *data;
	u8 *buf;
	int err;

	if (sfs_frag_is_hole(f) || (packed && !r->limit) ||
	    !df_above(r, from, f->len))
		return 0;
	to = sfs_falloc_peek(r->io->fa, f->len, SFS_FREG_LIVE);
	if (to == 0 || to >= from)
		return 0;
	err = sfs_cow_read_stored(cow, from, f->len, &buf, &data);
	if (err)
		return err;
	err = sfs_cow_place(cow, data, f->len, &f->addr);
	sfs_free(buf);
	if (err)
		return err;
	cow->retire_block(cow->dev, from, f->len);
	if (!packed)
		r->rep->bytes_freed += df_round_up(f->len);
	*moved = 1;
	r->rep->blocks_moved++;
	r->rep->bytes_moved += f->len;
	sfs_cond_resched();
	return 0;
}

/* Records that share a metadata block lie in a row. */
static int df_meta(struct df_run *r, struct sfs_record *rec, int older)
{
	const struct sfs_cow_io *cow = r->io->cow;
	struct sfs_frag *f = rec->meta.frags;
	u64 from;
	int err;

	if (!df_meta_above(r, rec))
		return 0;
	from = f->addr;
	if (from == r->meta_from) {
		f->addr = r->meta_to;
		return 0;
	}
	err = sfs_meta_move(cow, rec);
	/* The rotation of a key leaves old metadata that no longer opens. */
	if (err == -EBADMSG && older)
		return 0;
	if (err)
		return err;
	cow->retire_block(cow->dev, from, f->len);
	r->meta_from = from;
	r->meta_to = f->addr;
	return 0;
}

/* `rec`, changed, in place of the record at `from`. */
static int df_put(struct df_run *r, struct sfs_record *rec, u64 from, u64 *to)
{
	int err;

	rec->superseded = NULL;
	rec->superseded_count = 0;
	err = sfs_cow_put_record(r->io->cow, rec, SFS_COW_PRESERVE, to);
	return err ? err : sfs_cow_retire_record(r->io->cow, from);
}

struct df_older {
	u64 addr;
	int moves;
};

/* The records from `addr` down, newest first. */
static int df_list(const struct df_run *r, u64 addr, struct df_older **out,
		   u32 *n)
{
	const struct sfs_cow_io *cow = r->io->cow;
	u32 cap = 0;

	while (addr) {
		struct sfs_record rec;
		u64 env;
		int err;

		if (*n == cap) {
			u32 ncap = cap ? cap * 2 : 16;
			struct df_older *nv = sfs_alloc((size_t)ncap *
							sizeof(*nv));

			if (!nv)
				return -ENOMEM;
			if (*n)
				memcpy(nv, *out, (size_t)*n * sizeof(*nv));
			sfs_free(*out);
			*out = nv;
			cap = ncap;
		}
		if (*n == SFS_MAX_CHAIN)
			return -EUCLEAN;
		err = sfs_record_load(cow->crypto, cow->read, cow->dev, addr, 0,
				      &rec, &env);
		if (err)
			return err;
		(*out)[*n].addr = addr;
		/* Strains are resolved here, and share the records below. */
		(*out)[(*n)++].moves = df_above(r, addr, env) ||
				       df_meta_above(r, &rec) ||
				       rec.strains_count;
		addr = rec.has_parent ? rec.parent : 0;
		sfs_record_free(&rec);
		sfs_cond_resched();
	}
	return 0;
}

/* The records below `head`, the oldest first: one is written again when it
 * moves, and when the one below it did. */
static int df_chain(struct df_run *r, struct sfs_record *head, int *changed)
{
	struct df_older *v = NULL;
	u64 below = 0;
	u32 n = 0;
	int err = 0;

	if (head->has_parent)
		err = df_list(r, head->parent, &v, &n);
	while (!err && n-- > 0) {
		struct sfs_record rec;

		if (!below && !v[n].moves)
			continue;
		err = sfs_cow_load_record(r->io->cow, v[n].addr, &rec);
		if (err)
			break;
		if (below)
			rec.parent = below;
		rec.strains_count = 0;
		err = df_meta(r, &rec, 1);
		if (!err)
			err = df_put(r, &rec, v[n].addr, &below);
		sfs_record_free(&rec);
	}
	if (!err && below) {
		head->parent = below;
		*changed = 1;
	}
	sfs_free(v);
	return err;
}

static int df_unit(struct df_run *r, const u8 uuid[16])
{
	struct sfs_defrag_io *io = r->io;
	const struct sfs_cow_io *cow = io->cow;
	struct sfs_record rec;
	u8 val[SFS_TRIE_MAX_VAL_LEN];
	u32 vlen = 0, i;
	u64 head, addr, env;
	int err, changed = 0;

	err = sfs_trie_lookup(io->cat->dev, io->cat->read, io->cat->crypto,
			      io->id_root, uuid, SFS_UUID_LEN, val, &vlen);
	if (err == -ENOENT)
		return 0;
	if (err)
		return err;
	if (vlen != 8)
		return -EUCLEAN;
	head = sfs_le64(val);
	err = sfs_record_load(cow->crypto, cow->read, cow->dev, head, 1, &rec,
			      &env);
	if (err)
		return err;
	if (rec.strains_count)
		goto out;
	for (i = 0; rec.content.present && i < rec.content.nfrags && !err; i++)
		err = df_frag(r, &rec.content.frags[i], &changed);
	if (!err && r->limit) {
		changed |= df_above(r, head, env) || df_meta_above(r, &rec);
		err = df_chain(r, &rec, &changed);
		if (!err)
			err = df_meta(r, &rec, 0);
	}
	if (err || !changed)
		goto out;
	err = df_put(r, &rec, head, &addr);
	if (err)
		goto out;
	sfs_put64(val, addr);
	err = sfs_catcow_put(io->cat, io->id_root, uuid, SFS_UUID_LEN, val, 8,
			     &io->id_root);
	if (!err && io->unit_moved)
		err = io->unit_moved(io->ud, uuid, addr);
	r->rep->units_moved++;
out:
	sfs_record_free(&rec);
	return err;
}

/* Whether what lies above `limit` fits into the gaps below, with some to spare
 * for the records and nodes that change with it. */
static int df_fits(const struct sfs_falloc *fa, u64 limit)
{
	const struct sfs_flist *l = &fa->free_r[SFS_FREG_LIVE];
	u64 gaps = 0, used = fa->frontier - limit;
	u32 i;

	for (i = 0; i < l->n; i++) {
		u64 start = l->v[i].addr, end = start + l->v[i].len;

		if (start < limit)
			gaps += (end < limit ? end : limit) - start;
		if (end > limit)
			used -= end - (start > limit ? start : limit);
	}
	return used + used / 8 <= gaps;
}

/* The lowest limit that leaves no more than `room` bytes before the tail. */
static u64 df_limit(const struct sfs_falloc *fa, u64 room)
{
	u64 lo = SFS_DATA_REGION_START / SFS_BASE_BLOCK;
	u64 hi = fa->frontier / SFS_BASE_BLOCK;

	if (room < fa->cap && (fa->cap - room) / SFS_BASE_BLOCK > lo)
		lo = (fa->cap - room) / SFS_BASE_BLOCK;
	while (lo < hi) {
		u64 mid = lo + (hi - lo) / 2;

		if (df_fits(fa, mid * SFS_BASE_BLOCK))
			hi = mid;
		else
			lo = mid + 1;
	}
	return lo * SFS_BASE_BLOCK;
}

int sfs_defrag_run(struct sfs_defrag_io *io, struct sfs_defrag_report *rep)
{
	struct sfs_space space = {
		.dev = io->cat->dev,
		.read = io->cat->read,
		.crypto = io->cat->crypto,
		.hdr = io->hdr,
		.key_root = io->key_root,
		.id_root = io->id_root,
	};
	struct df_run r = { .io = io, .rep = rep };
	struct df_units units = { 0 };
	u32 i;
	int err;

	memset(rep, 0, sizeof(*rep));
	if (!io->cow->retire_block)
		return -EINVAL;
	err = sfs_space_rebuild(&space, io->fa);
	if (err)
		return err;
	/* First fit, what df_frag() looks for. */
	io->fa->tight = 0;
	if (io->room) {
		r.limit = df_limit(io->fa, io->room);
		if (r.limit >= io->fa->frontier)
			return 0;	/* there is as much, or no gap */
		/* An open pack block lies at the end. */
		sfs_falloc_close_packs(io->fa);
	}
	err = sfs_trie_scan(io->cat->dev, io->cat->read, io->cat->crypto,
			    r.limit ? io->id_root : io->key_root,
			    (const u8 *)"", 0, r.limit ? df_id_cb : df_key_cb,
			    &units);
	for (i = 0; i < units.n && !err; i++) {
		err = df_unit(&r, units.v + (size_t)i * SFS_UUID_LEN);
		sfs_cond_resched();
	}
	sfs_free(units.v);
	if (!err && r.limit)
		err = sfs_catcow_compact(io->cat, io->key_root, r.limit,
					 io->fa->cap, &io->key_root);
	if (!err && r.limit)
		err = sfs_catcow_compact(io->cat, io->id_root, r.limit,
					 io->fa->cap, &io->id_root);
	return err;
}
