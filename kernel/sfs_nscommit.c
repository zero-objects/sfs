// SPDX-License-Identifier: GPL-2.0
/*
 * sfs namespace commit. See sfs_nscommit.h.
 */
#include "sfs_nscommit.h"
#include "sfs_encode.h"
#include "sfs_port.h"
#include "sfs_record.h"
#include "sfs_trie.h"

/* A name one unit loses or gets. The name bytes belong to the overlay. */
struct sfs_nsop {
	u8 uuid[SFS_UUID_LEN];
	struct sfs_name name;
	u8 what;
};
#define OP_CLEAR 0	/* all names; sorts before the others of the unit */
#define OP_LOSE  1
#define OP_GET   2

#define MAX_DIR_DEPTH 4096

/* ── Catalog access ─────────────────────────────────────────────────────── */

/* 1: *uuid is set, 0: no such key. */
static int catalog_get(struct sfs_nscommit *c, u64 root, const u8 *key, u32 len,
		   u8 uuid[SFS_UUID_LEN])
{
	u8 val[SFS_TRIE_MAX_VAL_LEN];
	u32 vlen = 0;
	int err = sfs_trie_lookup(c->cat->dev, c->cat->read, c->cat->crypto,
				  root, key, len, val, &vlen);

	if (err == -ENOENT)
		return 0;
	if (err)
		return err;
	if (vlen != SFS_UUID_LEN)
		return -EUCLEAN;
	memcpy(uuid, val, SFS_UUID_LEN);
	return 1;
}

/* *head = the record of `uuid`, 0: it has none. */
static int head_get(struct sfs_nscommit *c, const u8 uuid[SFS_UUID_LEN],
		    u64 *head)
{
	u8 val[SFS_TRIE_MAX_VAL_LEN];
	u32 vlen = 0;
	int err = sfs_trie_lookup(c->cat->dev, c->cat->read, c->cat->crypto,
				  c->id_root, uuid, SFS_UUID_LEN, val, &vlen);

	*head = 0;
	if (err == -ENOENT)
		return 0;
	if (err)
		return err;
	if (vlen != 8)
		return -EUCLEAN;
	*head = sfs_le64(val);
	return 0;
}

static int head_put(struct sfs_nscommit *c, const u8 uuid[SFS_UUID_LEN],
		    u64 head)
{
	u8 val[8];
	int err;

	sfs_put64(val, head);
	err = sfs_catcow_put(c->cat, c->id_root, uuid, SFS_UUID_LEN, val, 8,
			     &c->id_root);
	if (!err && c->moved)
		err = c->moved(c->ud, uuid, head);
	return err;
}

static int catalog_put(struct sfs_nscommit *c, const u8 *key, u32 len,
		   const u8 uuid[SFS_UUID_LEN])
{
	return sfs_catcow_put(c->cat, c->key_root, key, len, uuid,
			      SFS_UUID_LEN, &c->key_root);
}

static int key_remove(struct sfs_nscommit *c, const u8 *key, u32 len)
{
	int removed;

	/* An absent key is fine: its unit was never committed. */
	return sfs_catcow_remove(c->cat, c->key_root, key, len, &c->key_root,
				 &removed);
}

/* ── Names from the catalog, for a unit without a binding ───────────────── */

/* Keys found by a scan: { unit index u32, len u32, bytes }… */
struct found {
	u8 *v;
	size_t n, cap;
	const struct sfs_nschange *ch;	/* sorted by uuid */
	u32 nch;
};

static struct sfs_nschange *change_find(const struct sfs_nschange *ch, u32 n,
					const u8 uuid[SFS_UUID_LEN])
{
	u32 lo = 0, hi = n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		int d = memcmp(ch[mid].uuid, uuid, SFS_UUID_LEN);

		if (d == 0)
			return (struct sfs_nschange *)&ch[mid];
		if (d < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

static int found_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct found *f = ud;
	struct sfs_nschange *ch;
	u8 *p;

	if (vlen != SFS_UUID_LEN)
		return -EUCLEAN;
	ch = change_find(f->ch, f->nch, val);
	if (!ch || ch->binding || sfs_key_is_bookkeeping(key, klen))
		return 0;
	if (f->cap - f->n < (size_t)klen + 8) {
		size_t ncap = f->cap * 2 + klen + 4096;

		p = sfs_alloc(ncap);
		if (!p)
			return -ENOMEM;
		if (f->n)
			memcpy(p, f->v, f->n);
		sfs_free(f->v);
		f->v = p;
		f->cap = ncap;
	}
	p = f->v + f->n;
	sfs_put32(p, (u32)(ch - f->ch));
	sfs_put32(p + 4, klen);
	memcpy(p + 8, key, klen);
	f->n += (size_t)klen + 8;
	return 0;
}

/* ── Directories ────────────────────────────────────────────────────────── */

static int name_is(const u8 *binding, const struct sfs_name *want)
{
	u32 i, n = sfs_binding_count(binding);

	for (i = 0; i < n; i++) {
		struct sfs_name e;

		if (sfs_binding_name(binding, i, &e))
			return 0;
		if (e.len == want->len &&
		    memcmp(e.parent, want->parent, SFS_UUID_LEN) == 0 &&
		    memcmp(e.name, want->name, e.len) == 0)
			return 1;
	}
	return 0;
}

/*
 * The uuid sfs gives a directory it creates at `path` itself, and its record:
 * 0 for none, else a tombstone (*old_vv: of its names) or one that has the
 * name already. A renamed directory keeps its uuid, so the next one of the path
 * is taken then.
 */
static int implicit_slot(struct sfs_nscommit *c, const u8 *path, u32 len,
			 const struct sfs_name *entry, u8 uuid[SFS_UUID_LEN],
			 u64 *head, struct sfs_record *rec)
{
	u32 n;
	int err;

	for (n = 0; ; n++) {
		err = sfs_implicit_uuid(c->cow->crypto, path, len, n, uuid);
		if (!err)
			err = head_get(c, uuid, head);
		if (err || !*head)
			return err;
		err = sfs_cow_load_record(c->cow, *head, rec);
		if (err)
			return err;
		/* Without a binding its names are the keys of the catalog; this
		 * path is none of them, and a directory made from a path has
		 * no other before v14. */
		if (!rec->binding || sfs_binding_count(rec->binding) == 0 ||
		    name_is(rec->binding, entry))
			return 0;
		sfs_record_free(rec);
	}
}

/* A unit for the directory at `path`, which has none. */
static int make_dir(struct sfs_nscommit *c, const u8 *path, u32 len,
		    const u8 parent[SFS_UUID_LEN], u8 uuid[SFS_UUID_LEN])
{
	struct sfs_cow_change ch = { .uuid = uuid, .alias = SFS_IMPLICIT_ALIAS };
	u8 removed[SFS_REMOVED_KEY_LEN];
	struct sfs_names names = { 0 };
	struct sfs_record rec;
	struct sfs_name entry;
	const u8 *vv = NULL;
	u32 dir_len, vv_len = 0;
	u8 *binding = NULL;
	u64 head, addr;
	int err;

	sfs_key_split(path, len, &dir_len, &entry.name, &entry.len);
	memcpy(entry.parent, parent, SFS_UUID_LEN);
	if (entry.len == 0)
		return -EUCLEAN;
	memset(&rec, 0, sizeof(rec));
	err = implicit_slot(c, path, len, &entry, uuid, &head, &rec);
	if (err)
		return err;
	/* The same record on every replica that makes it; one that was removed
	 * comes back as a change of this one. */
	if (head) {
		ch.head = head;
		ch.alias = c->alias;
		if (rec.binding)
			vv = sfs_binding_vv(rec.binding, &vv_len);
	}
	err = sfs_names_add(&names, entry.parent, entry.name, entry.len);
	if (!err)
		err = sfs_binding_encode(&names, vv, vv_len, ch.alias, &binding,
					 &ch.binding_len);
	ch.binding = binding;
	if (!err)
		err = sfs_cow_commit_local(c->cow, &ch, &addr);
	if (!err)
		err = head_put(c, uuid, addr);
	if (!err && head) {
		sfs_removed_key(uuid, removed);
		err = key_remove(c, removed, sizeof(removed));
	}
	if (!err)
		err = catalog_put(c, path, len, uuid);
	if (!err && memcmp(parent, sfs_flat_parent, SFS_UUID_LEN) != 0)
		err = sfs_ns_touch(&c->times, parent, c->now, c->now_nsec);
	sfs_free(binding);
	sfs_names_free(&names);
	sfs_record_free(&rec);
	return err;
}

/* The uuid of the directory of a key. The keys come sorted, so the last answer
 * is the next one more often than not. */
struct dir_cache {
	const u8 *path;
	u32 len;
	u8 uuid[SFS_UUID_LEN];
	int valid;
};

/*
 * Parent and last part of `key`, in the catalog at `root`; with `create`, the
 * directories missing on the way get a unit (in c->key_root).
 */
static int entry_of(struct sfs_nscommit *c, u64 root, int create,
		    const u8 *key, u32 klen, struct dir_cache *dc,
		    struct sfs_name *out)
{
	u32 dir_len, at;
	int r;

	if (!sfs_key_split(key, klen, &dir_len, &out->name, &out->len)) {
		memcpy(out->parent, sfs_flat_parent, SFS_UUID_LEN);
		return 0;
	}
	if (out->len == 0)
		return -EUCLEAN;
	if (dir_len == 0) {
		memcpy(out->parent, sfs_root_parent, SFS_UUID_LEN);
		return 0;
	}
	if (dc->valid && dc->len == dir_len &&
	    memcmp(dc->path, key, dir_len) == 0)
		goto done;
	dc->path = key;
	dc->len = dir_len;
	dc->valid = 0;
	r = catalog_get(c, create ? c->key_root : root, key, dir_len, dc->uuid);
	if (r < 0)
		return r;
	if (r == 0 && !create) {
		/* Never had a unit: the uuid it would have. */
		r = sfs_implicit_uuid(c->cow->crypto, key, dir_len, 0,
				      dc->uuid);
		if (r)
			return r;
	} else if (r == 0) {
		u8 parent[SFS_UUID_LEN];

		memcpy(parent, sfs_root_parent, SFS_UUID_LEN);
		for (at = 1; at <= dir_len; at++) {
			if (at < dir_len && key[at] != '/')
				continue;
			r = catalog_get(c, c->key_root, key, at, dc->uuid);
			if (r == 0)
				r = make_dir(c, key, at, parent, dc->uuid);
			if (r < 0)
				return r;
			memcpy(parent, dc->uuid, SFS_UUID_LEN);
		}
	}
	dc->valid = 1;
done:
	memcpy(out->parent, dc->uuid, SFS_UUID_LEN);
	return 0;
}

/* ── Which names change ─────────────────────────────────────────────────── */

static int op_push(struct sfs_nscommit *c, const u8 uuid[SFS_UUID_LEN],
		   const struct sfs_name *name, u8 what)
{
	struct sfs_nsop *op;

	if (c->nops == c->ops_cap) {
		u32 ncap = c->ops_cap ? c->ops_cap * 2 : 32;

		op = sfs_alloc((size_t)ncap * sizeof(*op));
		if (!op)
			return -ENOMEM;
		if (c->ops) {
			memcpy(op, c->ops, (size_t)c->nops * sizeof(*op));
			sfs_free(c->ops);
		}
		c->ops = op;
		c->ops_cap = ncap;
	}
	op = &c->ops[c->nops++];
	memcpy(op->uuid, uuid, SFS_UUID_LEN);
	op->name = *name;
	op->what = what;
	return 0;
}

/* By unit, then name: what is lost and got again is adjacent. */
static int op_cmp(const void *pa, const void *pb)
{
	const struct sfs_nsop *a = pa, *b = pb;
	int d = memcmp(a->uuid, b->uuid, SFS_UUID_LEN);

	if (!d)
		d = (b->what == OP_CLEAR) - (a->what == OP_CLEAR);
	if (!d)
		d = memcmp(a->name.parent, b->name.parent, SFS_UUID_LEN);
	if (!d)
		d = sfs_key_cmp(a->name.name, a->name.len, b->name.name,
				b->name.len);
	return d ? d : (int)a->what - (int)b->what;
}

/* What the committed catalog has at `key` loses that name. */
static int op_lost(struct sfs_nscommit *c, u64 root, const struct sfs_ns_key *k,
		   struct dir_cache *dc)
{
	u8 uuid[SFS_UUID_LEN];
	struct sfs_name name;
	int r = catalog_get(c, root, k->key, k->len, uuid);

	if (r <= 0)
		return r;
	r = entry_of(c, root, 0, k->key, k->len, dc, &name);
	return r ? r : op_push(c, uuid, &name, OP_LOSE);
}

static int collect_ops(struct sfs_nscommit *c)
{
	const struct sfs_ns *ns = c->ns;
	struct dir_cache dc = { 0 };
	u64 root = c->key_root;
	struct sfs_name name;
	u32 i, k, n = 0;
	int err;

	for (i = 0; i < ns->removed_n; i++) {
		err = op_lost(c, root, &ns->removed[i], &dc);
		if (err)
			return err;
		sfs_cond_resched();
	}
	dc.valid = 0;
	for (i = 0; i < ns->added_n; i++) {
		err = op_lost(c, root, &ns->added[i], &dc);
		if (err)
			return err;
		sfs_cond_resched();
	}

	for (i = 0; i < ns->removed_n; i++) {
		err = key_remove(c, ns->removed[i].key, ns->removed[i].len);
		if (err)
			return err;
	}
	for (i = 0; i < ns->added_n; i++) {
		err = catalog_put(c, ns->added[i].key, ns->added[i].len,
			      ns->added[i].uuid);
		if (err)
			return err;
	}

	dc.valid = 0;
	for (i = 0; i < ns->added_n; i++) {
		err = entry_of(c, 0, 1, ns->added[i].key, ns->added[i].len,
			       &dc, &name);
		if (!err)
			err = op_push(c, ns->added[i].uuid, &name, OP_GET);
		if (err)
			return err;
		sfs_cond_resched();
	}

	if (!c->nops)
		return 0;
	sfs_sort(c->ops, c->nops, sizeof(*c->ops), op_cmp);
	/* A name that is lost and got again stays. */
	for (i = 0; i < c->nops; i = k) {
		const struct sfs_nsop *a = &c->ops[i];

		k = i + 1;
		if (a->what == OP_LOSE && k < c->nops &&
		    c->ops[k].what == OP_GET &&
		    memcmp(a->uuid, c->ops[k].uuid, SFS_UUID_LEN) == 0 &&
		    memcmp(a->name.parent, c->ops[k].name.parent,
			   SFS_UUID_LEN) == 0 &&
		    sfs_key_cmp(a->name.name, a->name.len, c->ops[k].name.name,
				c->ops[k].name.len) == 0) {
			k++;
			continue;
		}
		c->ops[n++] = *a;
	}
	c->nops = n;
	return 0;
}

/* ── Directories that are one with another ──────────────────────────────── */

struct key_search {
	const u8 *uuid;
	u8 *key;		/* the first path of it, len 0: none */
	u32 len, cap;
};

static int key_search_cb(void *ud, const u8 *key, u32 klen, const u8 *val,
			 u32 vlen)
{
	struct key_search *s = ud;

	if (s->len || vlen != SFS_UUID_LEN || klen > s->cap ||
	    memcmp(val, s->uuid, SFS_UUID_LEN) != 0 ||
	    sfs_key_is_bookkeeping(key, klen))
		return 0;
	memcpy(s->key, key, klen);
	s->len = klen;
	return 0;
}

/*
 * The path the names of directory `dir` give it: ends at buf + cap. Its length;
 * 0 when it has none, because a directory on the way is not there.
 */
static int dir_path(struct sfs_nscommit *c, u64 key_root,
		    const u8 dir[SFS_UUID_LEN], u8 *buf, u32 cap)
{
	u8 cur[SFS_UUID_LEN];
	u32 at = cap, depth;

	memcpy(cur, dir, SFS_UUID_LEN);
	for (depth = 0; depth < MAX_DIR_DEPTH; depth++) {
		struct key_search s = { .uuid = cur, .key = buf, .cap = at };
		struct sfs_record rec;
		struct sfs_name e = { .len = 0 };
		u64 head;
		int flat, root, err = head_get(c, cur, &head);

		if (err || !head)
			return err;
		err = sfs_cow_load_record(c->cow, head, &rec);
		if (err)
			return err;
		if (!rec.binding) {
			/* From before v14: its key is its path. */
			sfs_record_free(&rec);
			err = sfs_trie_scan(c->cat->dev, c->cat->read,
					    c->cat->crypto, key_root,
					    (const u8 *)"", 0, key_search_cb,
					    &s);
			if (err || !s.len)
				return err;
			memmove(buf + at - s.len, buf, s.len);
			return (int)(cap - at + s.len);
		}
		if (sfs_binding_count(rec.binding) == 0) {
			sfs_record_free(&rec);
			return 0;
		}
		err = sfs_binding_name(rec.binding, 0, &e);
		flat = !err && memcmp(e.parent, sfs_flat_parent,
				      SFS_UUID_LEN) == 0;
		root = !err && memcmp(e.parent, sfs_root_parent,
				      SFS_UUID_LEN) == 0;
		if (!err && e.len + 1 > at)
			err = -EUCLEAN;	/* longer than any key */
		if (!err) {
			at -= e.len;
			memcpy(buf + at, e.name, e.len);
			if (!flat)
				buf[--at] = '/';
			memcpy(cur, e.parent, SFS_UUID_LEN);
		}
		sfs_record_free(&rec);
		if (err)
			return err;
		if (flat || root)
			return (int)(cap - at);
	}
	return 0;
}

static int merged_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct sfs_nscommit *c = ud;
	struct sfs_merged *v;

	(void)key;
	if (klen != SFS_MERGED_KEY_LEN || vlen != SFS_UUID_LEN)
		return -EUCLEAN;
	/* There are few of them. */
	v = sfs_zalloc(((size_t)c->nmerged + 1) * sizeof(*v));
	if (!v)
		return -ENOMEM;
	if (c->nmerged)
		memcpy(v, c->merged, (size_t)c->nmerged * sizeof(*v));
	sfs_free(c->merged);
	c->merged = v;
	memcpy(v[c->nmerged++].uuid, val, SFS_UUID_LEN);
	return 0;
}

static int load_merged(struct sfs_nscommit *c, u64 key_root)
{
	u32 cap = SFS_TRIE_MAX_KEY_LEN + 1, i, n = 0;
	u8 *buf;
	int r;

	r = sfs_trie_scan(c->cat->dev, c->cat->read, c->cat->crypto, key_root,
			  (const u8 *)SFS_MERGED_PREFIX, SFS_MERGED_PREFIX_LEN,
			  merged_cb, c);
	if (r || !c->nmerged)
		return r;
	buf = sfs_alloc(cap);
	if (!buf)
		return -ENOMEM;
	for (i = 0; i < c->nmerged; i++) {
		struct sfs_merged *m = &c->merged[i];

		r = dir_path(c, key_root, m->uuid, buf, cap);
		if (r > 0)
			r = catalog_get(c, key_root, buf + cap - r, (u32)r,
				    m->holder);
		if (r < 0)
			break;
		if (r)	/* without a path it is one with nothing here */
			c->merged[n++] = *m;
	}
	c->nmerged = n;
	sfs_free(buf);
	return r < 0 ? r : 0;
}

int sfs_merged_load(const struct sfs_cow_io *cow,
		    const struct sfs_catcow_io *cat, u64 key_root, u64 id_root,
		    struct sfs_merged **v, u32 *n)
{
	struct sfs_nscommit c = {
		.cow = cow, .cat = (struct sfs_catcow_io *)cat,
		.key_root = key_root, .id_root = id_root,
	};
	int err = load_merged(&c, key_root);

	if (err) {
		sfs_free(c.merged);
		c.merged = NULL;
		c.nmerged = 0;
	}
	*v = c.merged;
	*n = c.nmerged;
	return err;
}

/* Where the directory with the path loses its name, the others lose theirs;
 * where it gets one, they get the same. */
static int merged_ops(struct sfs_nscommit *c)
{
	const struct sfs_name none = { .len = 0 };
	u32 i, k, n = c->nops;
	int err = 0;

	for (i = 0; i < c->nmerged && !err; i++) {
		const struct sfs_merged *m = &c->merged[i];
		int lost = 0;

		for (k = 0; k < n && !err; k++) {
			struct sfs_name name = c->ops[k].name;

			if (memcmp(c->ops[k].uuid, m->holder, SFS_UUID_LEN))
				continue;
			if (!lost)
				err = op_push(c, m->uuid, &none, OP_CLEAR);
			lost = 1;
			if (!err && c->ops[k].what == OP_GET)
				err = op_push(c, m->uuid, &name, OP_GET);
		}
	}
	if (!err && c->nops != n)
		sfs_sort(c->ops, c->nops, sizeof(*c->ops), op_cmp);
	return err;
}

/* ── The new bindings ───────────────────────────────────────────────────── */

static int group_ops(struct sfs_nscommit *c)
{
	u32 i, n = 0;

	for (i = 0; i < c->nops; i++)
		n += i == 0 || memcmp(c->ops[i].uuid, c->ops[i - 1].uuid,
				      SFS_UUID_LEN) != 0;
	if (!n)
		return 0;
	c->ch = sfs_zalloc((size_t)n * sizeof(*c->ch));
	if (!c->ch)
		return -ENOMEM;
	for (i = 0; i < c->nops; i++) {
		struct sfs_nschange *ch;

		if (i == 0 || memcmp(c->ops[i].uuid, c->ops[i - 1].uuid,
				     SFS_UUID_LEN) != 0) {
			ch = &c->ch[c->nch++];
			memcpy(ch->uuid, c->ops[i].uuid, SFS_UUID_LEN);
			ch->op = i;
		}
		c->ch[c->nch - 1].nops++;
	}
	return 0;
}

/* Take over the binding the unit has; *derive: it has a record without one. */
static int load_binding(struct sfs_nscommit *c, struct sfs_nschange *ch,
			int *derive)
{
	struct sfs_record rec;
	u64 head;
	int err = head_get(c, ch->uuid, &head);

	if (err || !head)
		return err;
	err = sfs_cow_load_record(c->cow, head, &rec);
	if (err)
		return err;
	if (rec.binding) {
		ch->binding = sfs_alloc(rec.binding_len);
		if (ch->binding) {
			memcpy(ch->binding, rec.binding, rec.binding_len);
			ch->binding_len = rec.binding_len;
			ch->was_removed = sfs_binding_count(rec.binding) == 0;
		} else {
			err = -ENOMEM;
		}
	} else {
		*derive = 1;
	}
	sfs_record_free(&rec);
	return err;
}

/* The name may be an entry of the directory with the path, or of one that is one
 * with it. */
static void lose_name(const struct sfs_nscommit *c, struct sfs_names *names,
		      const struct sfs_name *name)
{
	u32 i;

	if (sfs_names_del(names, name->parent, name->name, name->len))
		return;
	for (i = 0; i < c->nmerged; i++)
		if (memcmp(c->merged[i].holder, name->parent,
			   SFS_UUID_LEN) == 0 &&
		    sfs_names_del(names, c->merged[i].uuid, name->name,
				  name->len))
			return;
}

static int new_binding(struct sfs_nscommit *c, struct sfs_nschange *ch,
		       u64 root, const struct found *f)
{
	struct dir_cache dc = { 0 };
	struct sfs_names names = { 0 };
	const u8 *vv = NULL;
	u32 vv_len = 0, i, len = 0;
	u8 *old = ch->binding, *enc = NULL;
	size_t at;
	int err = 0;

	if (old) {
		vv = sfs_binding_vv(old, &vv_len);
		err = sfs_names_from(&names, old);
	}
	for (at = 0; !old && at < f->n && !err;) {
		u32 idx = sfs_le32(f->v + at), klen = sfs_le32(f->v + at + 4);
		const u8 *key = f->v + at + 8;
		struct sfs_name name;

		at += (size_t)klen + 8;
		if (idx != (u32)(ch - c->ch))
			continue;
		err = entry_of(c, root, 0, key, klen, &dc, &name);
		if (!err)
			err = sfs_names_add(&names, name.parent, name.name,
					    name.len);
	}
	for (i = ch->op; i < ch->op + ch->nops && !err; i++) {
		const struct sfs_nsop *op = &c->ops[i];

		if (op->what == OP_GET)
			err = sfs_names_add(&names, op->name.parent,
					    op->name.name, op->name.len);
		else if (op->what == OP_CLEAR)
			names.n = 0;
		else
			lose_name(c, &names, &op->name);
	}
	if (!err)
		err = sfs_binding_encode(&names, vv, vv_len, c->alias, &enc,
					 &len);
	sfs_names_free(&names);
	if (err)
		return err;
	sfs_free(old);
	ch->binding = enc;
	ch->binding_len = len;
	return 0;
}

int sfs_nscommit_begin(struct sfs_nscommit *c)
{
	struct found f = { 0 };
	u64 root = c->key_root;
	int err, derive = 0;
	u32 i;

	c->ops = NULL;
	c->nops = c->ops_cap = 0;
	c->ch = NULL;
	c->nch = 0;
	c->merged = NULL;
	c->nmerged = 0;
	sfs_ns_init(&c->times);
	for (i = 0; i < c->ns->times_n; i++) {
		const struct sfs_ns_time *t = &c->ns->times[i];

		err = sfs_ns_touch(&c->times, t->dir, t->secs, t->nsec);
		if (err)
			return err;
	}
	err = load_merged(c, root);
	if (!err)
		err = collect_ops(c);
	if (!err)
		err = merged_ops(c);
	if (!err)
		err = group_ops(c);
	for (i = 0; i < c->nch && !err; i++) {
		err = load_binding(c, &c->ch[i], &derive);
		sfs_cond_resched();
	}
	if (!err && derive) {
		f.ch = c->ch;
		f.nch = c->nch;
		err = sfs_trie_scan(c->cat->dev, c->cat->read, c->cat->crypto,
				    root, (const u8 *)"", 0, found_cb, &f);
	}
	for (i = 0; i < c->nch && !err; i++)
		err = new_binding(c, &c->ch[i], root, &f);
	sfs_free(f.v);
	return err;
}

void sfs_nscommit_take(struct sfs_nscommit *c, const u8 uuid[16],
		       const u8 **binding, u32 *len)
{
	struct sfs_nschange *ch = change_find(c->ch, c->nch, uuid);

	*binding = NULL;
	*len = 0;
	if (!ch || ch->taken)
		return;
	ch->taken = 1;
	*binding = ch->binding;
	*len = ch->binding_len;
}

void sfs_nscommit_dir_time(const struct sfs_nscommit *c, const u8 uuid[16],
			   struct sfs_cow_change *ch)
{
	const struct sfs_ns_time *t = sfs_ns_time_of(&c->times, uuid);

	ch->has_ec = t != NULL;
	if (t) {
		ch->ec_secs = t->secs;
		ch->ec_nsec = t->nsec;
	}
}

/* ── The records ────────────────────────────────────────────────────────── */

int sfs_nscommit_set_attr(struct sfs_nscommit *c, const u8 uuid[16],
			  const u8 *attr, u32 attr_len)
{
	u32 i;
	int err = 0;

	for (i = 0; i < c->nmerged && !err; i++) {
		struct sfs_cow_change ch = {
			.uuid = c->merged[i].uuid,
			.alias = c->alias,
			.attr = attr,
			.attr_len = attr_len,
		};
		u64 addr;

		if (memcmp(c->merged[i].holder, uuid, SFS_UUID_LEN) != 0)
			continue;
		sfs_nscommit_take(c, ch.uuid, &ch.binding, &ch.binding_len);
		sfs_nscommit_dir_time(c, ch.uuid, &ch);
		err = head_get(c, ch.uuid, &ch.head);
		if (!err && !ch.head)
			err = -EUCLEAN;
		if (!err)
			err = sfs_cow_commit_local(c->cow, &ch, &addr);
		if (!err)
			err = head_put(c, ch.uuid, addr);
	}
	return err;
}

static int write_change(struct sfs_nscommit *c, struct sfs_nschange *ch)
{
	u8 key[SFS_REMOVED_KEY_LEN], merged[SFS_MERGED_KEY_LEN];
	int gone = sfs_binding_count(ch->binding) == 0;
	int err = 0;

	if (!ch->taken) {
		struct sfs_cow_change cow = {
			.uuid = ch->uuid,
			.alias = c->alias,
			.binding = ch->binding,
			.binding_len = ch->binding_len,
		};
		u64 addr;

		err = head_get(c, ch->uuid, &cow.head);
		/* A key that names a unit nobody wrote. */
		if (!err && !cow.head)
			err = -EUCLEAN;
		if (!err)
			sfs_nscommit_dir_time(c, ch->uuid, &cow);
		if (!err)
			err = sfs_cow_commit_local(c->cow, &cow, &addr);
		if (!err)
			err = head_put(c, ch->uuid, addr);
	}
	if (err || gone == ch->was_removed)
		return err;
	c->nremoved += gone;
	if (gone && c->nmerged) {
		sfs_merged_key(ch->uuid, merged);
		err = key_remove(c, merged, sizeof(merged));
		if (err)
			return err;
	}
	sfs_removed_key(ch->uuid, key);
	return gone ? catalog_put(c, key, sizeof(key), ch->uuid)
		    : key_remove(c, key, sizeof(key));
}

int sfs_nscommit_root_unit(struct sfs_nscommit *c, u8 uuid[SFS_UUID_LEN])
{
	const u8 *key = (const u8 *)SFS_ROOT_KEY;
	int r = catalog_get(c, c->key_root, key, SFS_ROOT_KEY_LEN, uuid);

	if (r == 0)
		r = make_dir(c, key, SFS_ROOT_KEY_LEN, sfs_flat_parent, uuid);
	return r < 0 ? r : 0;
}

int sfs_nscommit_finish(struct sfs_nscommit *c)
{
	u32 i;
	int err = 0;

	for (i = 0; i < c->nch && !err; i++) {
		err = write_change(c, &c->ch[i]);
		sfs_cond_resched();
	}
	for (i = 0; i < c->times.times_n && !err; i++) {
		const struct sfs_ns_time *t = &c->times.times[i];
		u8 uuid[SFS_UUID_LEN];
		u64 head, addr;

		memcpy(uuid, t->dir, SFS_UUID_LEN);
		if (memcmp(uuid, sfs_root_parent, SFS_UUID_LEN) == 0)
			err = sfs_nscommit_root_unit(c, uuid);
		if (!err)
			err = head_get(c, uuid, &head);
		/* A directory that came and went before this commit. */
		if (err || !head)
			continue;
		err = sfs_cow_set_entries_changed(c->cow, head, t->secs,
						  t->nsec, &addr);
		if (!err && addr != head)
			err = head_put(c, uuid, addr);
		sfs_cond_resched();
	}
	return err;
}

void sfs_nscommit_free(struct sfs_nscommit *c)
{
	u32 i;

	for (i = 0; i < c->nch; i++)
		sfs_free(c->ch[i].binding);
	sfs_free(c->ch);
	sfs_free(c->ops);
	sfs_free(c->merged);
	c->merged = NULL;
	c->nmerged = 0;
	sfs_ns_clear(&c->times);
	c->ch = NULL;
	c->nch = 0;
	c->ops = NULL;
	c->nops = c->ops_cap = 0;
}
