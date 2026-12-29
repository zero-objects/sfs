// SPDX-License-Identifier: GPL-2.0
/*
 * sfs catalog-trie writer. Port of catalog/trie.rs: put_returning_old,
 * remove_returning_old, fill, build, compact. See sfs_catalog.h.
 *
 * No recursion: keys go up to SFS_TRIE_MAX_KEY_LEN bytes, and a trie of keys
 * within keys is as deep.
 */
#include "sfs_port.h"
#include "sfs_catalog.h"
#include "sfs_encode.h"

#define NSLOTS SFS_TRIE_INT_FANOUT
/* `remove` joins a leaf smaller than this with the one beside it … */
#define SMALL_LEAF (SFS_TRIE_PAYLOAD_CAP / 4)
/* … when both together leave some room. */
#define JOINED_LEAF_MAX (SFS_TRIE_PAYLOAD_CAP / 4 * 3)

/* ── Working state of one operation ─────────────────────────────────────── */

/*
 * An internal node in memory. Nodes on the way down are linked by `up`, with
 * the slots [lo, hi] of the child the way goes on to and `end`, the number of
 * key bytes up to the node's slots.
 */
struct tint {
	struct tint *up;
	u64 addr;
	u32 lo, hi, end;
	int term_len;			/* -1: no value */
	u8  term[SFS_TRIE_MAX_VAL_LEN];
	u32 prefix_len;
	u8  prefix[SFS_TRIE_MAX_KEY_LEN];
	u64 slots[NSLOTS];
};

/* A rewritten subtree on the way up to the root. */
struct sub {
	u64 addr;			/* a leaf on disk; 0: none */
	struct tint *node;		/* an internal node not written yet */
};

/* The entries of one or more leaves, keys expanded. */
struct ents {
	struct sfs_cat_entry *v;
	u32 n;
	void *mem[4];
	u32 nmem;
};

struct cat {
	struct sfs_catcow_io *io;
	struct tint *path;		/* deepest node first */
	struct sfs_trie_node nd;
	u8 blk[SFS_TRIE_NODE_SIZE];
	u8 payload[SFS_TRIE_PAYLOAD_CAP];
};

static struct cat *cat_new(struct sfs_catcow_io *io)
{
	struct cat *t = sfs_alloc(sizeof(*t));

	if (t) {
		t->io = io;
		t->path = NULL;
	}
	return t;
}

static struct tint *tint_new(void)
{
	struct tint *n = sfs_zalloc(sizeof(*n));

	if (n)
		n->term_len = -1;
	return n;
}

static void tint_free_list(struct tint *n)
{
	while (n) {
		struct tint *up = n->up;

		sfs_free(n);
		n = up;
	}
}

static void cat_free(struct cat *t)
{
	if (!t)
		return;
	tint_free_list(t->path);
	sfs_free(t);
}

static void retire(struct cat *t, u64 addr)
{
	if (addr && t->io->retire)
		t->io->retire(t->io->dev, addr);
}

static int read_node(struct cat *t, u64 addr)
{
	return sfs_trie_read_node(t->io->dev, t->io->read, t->io->crypto, addr,
				  t->blk, &t->nd);
}

/* The node read last, an internal one. */
static struct tint *tint_decode(struct cat *t, u64 addr)
{
	struct tint *n = tint_new();
	const u8 *p;
	u32 i;

	if (!n)
		return NULL;
	n->addr = addr;
	n->term_len = sfs_int_term(&t->nd, &p);
	if (n->term_len > 0)
		memcpy(n->term, p, (size_t)n->term_len);
	p = sfs_int_prefix(&t->nd, &n->prefix_len);
	memcpy(n->prefix, p, n->prefix_len);
	for (i = 0; i < NSLOTS; i++)
		n->slots[i] = sfs_int_child(&t->nd, i);
	return n;
}

static void set_term(struct tint *n, const u8 *val, u32 vlen)
{
	n->term_len = (int)vlen;
	memcpy(n->term, val, vlen);
}

/* The child at `slot` and the slots [*lo, *hi] it has. */
static u64 child_at(const struct tint *n, u32 slot, u32 *lo, u32 *hi)
{
	u64 addr = n->slots[slot];

	*lo = *hi = slot;
	if (addr) {
		while (*lo > 0 && n->slots[*lo - 1] == addr)
			(*lo)--;
		while (*hi + 1 < NSLOTS && n->slots[*hi + 1] == addr)
			(*hi)++;
	}
	return addr;
}

static void fill_slots(struct tint *n, u32 lo, u32 hi, u64 addr)
{
	while (lo <= hi)
		n->slots[lo++] = addr;
}

/* The leaf at `addr` in the slots lo..=hi and the free ones around them. */
static void set_leaf(struct tint *n, u32 lo, u32 hi, u64 addr)
{
	while (lo > 0 && n->slots[lo - 1] == 0)
		lo--;
	while (hi + 1 < NSLOTS && n->slots[hi + 1] == 0)
		hi++;
	fill_slots(n, lo, hi, addr);
}

/* Number of children, up to two; *first is the first one's slot. */
static u32 count_children(const struct tint *n, u32 *first)
{
	u32 i, count = 0;
	u64 last = 0;

	for (i = 0; i < NSLOTS && count < 2; i++) {
		if (n->slots[i] == 0 || n->slots[i] == last) {
			if (n->slots[i] == 0)
				last = 0;
			continue;
		}
		if (count++ == 0)
			*first = i;
		last = n->slots[i];
	}
	return count;
}

/* `child`, the only child (at `slot`) of `parent`, in the place of both.
 * 0: the joined prefix does not fit into a node. */
static int join(struct tint *child, const struct tint *parent, u32 slot)
{
	u32 add = parent->prefix_len + 1;

	if (add + child->prefix_len > SFS_TRIE_MAX_PREFIX_LEN)
		return 0;
	memmove(child->prefix + add, child->prefix, child->prefix_len);
	memcpy(child->prefix, parent->prefix, parent->prefix_len);
	child->prefix[add - 1] = (u8)slot;
	child->prefix_len += add;
	return 1;
}

/* ── Writing nodes ──────────────────────────────────────────────────────── */

static int write_node(struct cat *t, u8 kind, u32 len, u64 *out)
{
	struct sfs_catcow_io *io = t->io;
	u64 addr = io->alloc(io->dev, SFS_TRIE_PAIR_SIZE);
	int i, err;

	if (addr == 0)
		return -ENOSPC;
	for (i = 1; i >= 0; i--) {	/* backup first */
		u64 at = addr + (u64)i * SFS_BASE_BLOCK;

		err = sfs_enc_trie_node(io->crypto, t->blk, at, kind,
					t->payload, len);
		if (!err)
			err = io->emit(io->dev, at, t->blk);
		if (err)
			return err;
	}
	io->nodes_written++;
	*out = addr;
	return 0;
}

static u32 tint_payload(const struct tint *n, const u8 *prefix, u32 plen,
			u8 *p)
{
	u32 i;

	memset(p, 0, SFS_TRIE_INT_CHILDREN_OFF);
	if (n->term_len >= 0) {
		p[SFS_TRIE_INT_TERM_PRESENT_OFF] = 1;
		p[SFS_TRIE_INT_TERM_VAL_LEN_OFF] = (u8)n->term_len;
		memcpy(p + SFS_TRIE_INT_TERM_VAL_OFF, n->term,
		       (size_t)n->term_len);
	}
	for (i = 0; i < NSLOTS; i++)
		sfs_put64(p + SFS_TRIE_INT_CHILDREN_OFF + i * 8, n->slots[i]);
	if (plen == 0)
		return SFS_TRIE_INT_PAYLOAD_LEN;
	sfs_put16(p + SFS_TRIE_INT_PAYLOAD_LEN, (u16)plen);
	memcpy(p + SFS_TRIE_INT_PAYLOAD_LEN + 2, prefix, plen);
	return SFS_TRIE_INT_PAYLOAD_LEN + 2 + plen;
}

/* Write `n`; a prefix longer than a node holds goes over several. */
static int write_internal(struct cat *t, struct tint *n, u64 *out)
{
	u32 len = n->prefix_len, from;
	int err;

	for (;;) {
		u8 slot;

		from = len > SFS_TRIE_MAX_PREFIX_LEN ?
			len - SFS_TRIE_MAX_PREFIX_LEN : 0;
		err = write_node(t, SFS_TRIE_KIND_INTERNAL,
				 tint_payload(n, n->prefix + from, len - from,
					      t->payload), out);
		if (err || from == 0)
			return err;
		/* The node above: one child, no value. */
		len = from - 1;
		slot = n->prefix[len];
		n->term_len = -1;
		memset(n->slots, 0, sizeof(n->slots));
		n->slots[slot] = *out;
	}
}

/* ── Entries ────────────────────────────────────────────────────────────── */

static void ents_free(struct ents *e)
{
	while (e->nmem)
		sfs_free(e->mem[--e->nmem]);
	sfs_free(e->v);
	memset(e, 0, sizeof(*e));
}

/* The entries of the leaf read last, room for one more. */
static int ents_decode(struct cat *t, struct ents *e)
{
	struct sfs_leaf_iter it;
	size_t bytes = 0;
	u32 n = 0;
	u8 *p;
	int r;

	memset(e, 0, sizeof(*e));
	r = sfs_leaf_open(&t->nd, &it);
	if (r)
		return r;
	while ((r = sfs_leaf_next(&it)) > 0) {
		bytes += it.common_len + it.rest_len + it.val_len;
		n++;
	}
	if (r)
		return r;
	e->v = sfs_alloc((size_t)(n + 1) * sizeof(*e->v));
	p = sfs_alloc(bytes);
	if (!e->v || !p) {
		sfs_free(p);
		ents_free(e);
		return -ENOMEM;
	}
	e->mem[e->nmem++] = p;
	(void)sfs_leaf_open(&t->nd, &it);
	while (sfs_leaf_next(&it) > 0) {
		struct sfs_cat_entry *x = &e->v[e->n++];

		x->key = p;
		x->klen = it.common_len + it.rest_len;
		memcpy(p, it.common, it.common_len);
		memcpy(p + it.common_len, it.rest, it.rest_len);
		p += x->klen;
		x->val = p;
		x->vlen = it.val_len;
		memcpy(p, it.val, it.val_len);
		p += it.val_len;
	}
	return 0;
}

/* Index of the first key that is not smaller; *hit: it is `key`. */
static u32 ents_find(const struct ents *e, const u8 *key, u32 klen, int *hit)
{
	u32 lo = 0, hi = e->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (sfs_key_cmp(e->v[mid].key, e->v[mid].klen, key, klen) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	*hit = lo < e->n &&
	       sfs_key_cmp(e->v[lo].key, e->v[lo].klen, key, klen) == 0;
	return lo;
}

static u32 common_len(const struct sfs_cat_entry *v, u32 n)
{
	const struct sfs_cat_entry *a = &v[0], *b = &v[n - 1];
	u32 max = a->klen < b->klen ? a->klen : b->klen, i = 0;

	while (i < max && a->key[i] == b->key[i])
		i++;
	return i;
}

/* Payload length of a leaf with these entries (at least one). */
static size_t leaf_len(const struct sfs_cat_entry *v, u32 n)
{
	size_t len = 0;
	u32 i, common;

	if (n == 1)
		return (size_t)3 + v->klen + v->vlen;
	common = common_len(v, n);
	for (i = 0; i < n; i++)
		len += 3 + v[i].klen - common + v[i].vlen;
	return 4 + common + len;
}

static int fits(const struct sfs_cat_entry *v, u32 n)
{
	return leaf_len(v, n) <= SFS_TRIE_PAYLOAD_CAP;
}

static u8 *put_entry(u8 *p, const struct sfs_cat_entry *x, u32 common)
{
	sfs_put16(p, (u16)(x->klen - common));
	p[2] = (u8)x->vlen;
	memcpy(p + 3, x->key + common, x->klen - common);
	p += 3 + x->klen - common;
	memcpy(p, x->val, x->vlen);
	return p + x->vlen;
}

/* Write the leaf with these entries (at least one, they fit). */
static int write_leaf(struct cat *t, const struct sfs_cat_entry *v, u32 n,
		      u64 *out)
{
	u8 *p = t->payload;
	u32 common, i;

	if (n == 1) {
		p = put_entry(p, v, 0);
		return write_node(t, SFS_TRIE_KIND_LEAF, (u32)(p - t->payload),
				  out);
	}
	common = common_len(v, n);
	sfs_put16(p, (u16)n);
	sfs_put16(p + 2, (u16)common);
	memcpy(p + 4, v->key, common);
	p += 4 + common;
	for (i = 0; i < n; i++)
		p = put_entry(p, &v[i], common);
	return write_node(t, SFS_TRIE_KIND_LEAVES, (u32)(p - t->payload), out);
}

/* Where to split entries whose keys differ in the byte at `at`: between two
 * values of that byte, as near to the middle as they allow. */
static u32 middle(const struct sfs_cat_entry *v, u32 n, u32 at)
{
	size_t total = 0, left = 0, best = ~(size_t)0;
	u32 i, best_i = 1;

	for (i = 0; i < n; i++)
		total += 3 + v[i].klen + v[i].vlen;
	for (i = 1; i < n; i++) {
		size_t right, diff;

		left += 3 + v[i - 1].klen + v[i - 1].vlen;
		if (v[i].key[at] == v[i - 1].key[at])
			continue;
		right = total - left;
		diff = left > right ? left - right : right - left;
		if (diff < best) {
			best = diff;
			best_i = i;
		}
	}
	return best_i;
}

/*
 * The node for these entries (at least two), which share `at` bytes, without
 * its children. *skip = 1 when the first one ends at the node; *end = the key
 * bytes up to its slots.
 */
static struct tint *over(const struct sfs_cat_entry *v, u32 n, u32 at,
			 u32 *skip, u32 *end)
{
	struct tint *node = tint_new();

	if (!node)
		return NULL;
	*end = common_len(v, n);
	node->prefix_len = *end - at;
	memcpy(node->prefix, v->key + at, node->prefix_len);
	*skip = v->klen == *end;
	if (*skip)
		set_term(node, v->val, v->vlen);
	return node;
}

/* ── Many entries into the slots of a node ──────────────────────────────── */

struct work {
	struct work *next;
	struct tint *to;
	const struct sfs_cat_entry *v;	/* NULL: write the last open node */
	u32 n, at, lo, hi;		/* … and link it at slot `lo` */
};

static int push_work(struct work **list, struct tint *to,
		     const struct sfs_cat_entry *v, u32 n, u32 at, u32 lo,
		     u32 hi)
{
	struct work *w = sfs_alloc(sizeof(*w));

	if (!w)
		return -ENOMEM;
	w->next = *list;
	w->to = to;
	w->v = v;
	w->n = n;
	w->at = at;
	w->lo = lo;
	w->hi = hi;
	*list = w;
	return 0;
}

/*
 * `node` with the entries (all longer than `at` bytes and equal in them) in its
 * slots lo..=hi, which are selected by the byte at `at`.
 */
static int fill(struct cat *t, struct tint *node,
		const struct sfs_cat_entry *v, u32 n, u32 at, u32 lo, u32 hi)
{
	struct work *list = NULL;
	struct tint *open = NULL;	/* nodes under construction, last first */
	int err;

	/* The entries can come from a leaf that is not in its place. */
	if (n && (common_len(v, n) < at || v[0].klen <= at ||
		  v[0].key[at] < lo || v[n - 1].key[at] > hi))
		return -EUCLEAN;
	if (n == 0) {
		fill_slots(node, lo, hi, 0);
		return 0;
	}
	err = push_work(&list, node, v, n, at, lo, hi);
	while (!err && list) {
		struct work w = *list;
		struct work *done = list;
		u32 first, last;
		u64 addr;

		list = done->next;
		sfs_free(done);
		if (!w.v) {
			struct tint *child = open;

			open = child->up;
			err = write_internal(t, child, &addr);
			sfs_free(child);
			if (!err)
				w.to->slots[w.lo] = addr;
			continue;
		}
		fill_slots(w.to, w.lo, w.hi, 0);
		if (w.n == 0)
			continue;
		first = w.v[0].key[w.at];
		last = w.v[w.n - 1].key[w.at];
		if (fits(w.v, w.n)) {
			err = write_leaf(t, w.v, w.n, &addr);
			if (!err)
				fill_slots(w.to, w.lo, w.hi, addr);
		} else if (first == last) {
			u32 skip, end;
			struct tint *below = over(w.v, w.n, w.at + 1, &skip,
						  &end);

			if (!below) {
				err = -ENOMEM;
				break;
			}
			below->up = open;
			open = below;
			err = push_work(&list, w.to, NULL, 0, 0, first, first);
			if (!err)
				err = push_work(&list, below, w.v + skip,
						w.n - skip, end, 0,
						NSLOTS - 1);
		} else {
			u32 cut_at = middle(w.v, w.n, w.at);
			u32 cut = w.v[cut_at - 1].key[w.at];

			err = push_work(&list, w.to, w.v + cut_at,
					w.n - cut_at, w.at, cut + 1, w.hi);
			if (!err)
				err = push_work(&list, w.to, w.v, cut_at, w.at,
						w.lo, cut);
		}
	}
	while (list) {
		struct work *w = list;

		list = w->next;
		sfs_free(w);
	}
	tint_free_list(open);
	return err;
}

/* The subtree with all entries. */
static int build(struct cat *t, const struct sfs_cat_entry *v, u32 n,
		 struct sub *out)
{
	u32 skip, end;
	int err;

	out->addr = 0;
	out->node = NULL;
	if (n && fits(v, n))
		return write_leaf(t, v, n, &out->addr);
	out->node = n ? over(v, n, 0, &skip, &end) : tint_new();
	if (!out->node)
		return -ENOMEM;
	if (n == 0)
		return 0;
	err = fill(t, out->node, v + skip, n - skip, end, 0, NSLOTS - 1);
	if (err) {
		sfs_free(out->node);
		out->node = NULL;
	}
	return err;
}

/* ── Way down and up ────────────────────────────────────────────────────── */

/* The child of the last node on the path; checks what was read into t->nd. */
static int enter(struct cat *t, u64 addr)
{
	int err = read_node(t, addr);

	if (!err && t->nd.kind == SFS_TRIE_KIND_INTERNAL && t->path &&
	    t->path->lo != t->path->hi)
		err = -EUCLEAN;	/* an internal node in several slots */
	return err;
}

static u32 matching(const struct tint *n, const u8 *rest, u32 len)
{
	u32 i = 0;

	while (i < n->prefix_len && i < len && n->prefix[i] == rest[i])
		i++;
	return i;
}

/*
 * `node` with the subtree `s` in the slots lo..=hi: a node of its own, or, when
 * nothing else is below it, joined with the subtree. Takes both over; *s is the
 * result.
 */
static int under(struct cat *t, struct sub *s, struct tint *node, u32 lo,
		 u32 hi)
{
	u32 first;
	int alone, err = 0;

	fill_slots(node, lo, hi, 0);
	alone = node->term_len < 0 && count_children(node, &first) == 0;
	if (s->node) {
		u64 addr = 0;

		if (alone && join(s->node, node, lo)) {
			sfs_free(node);
			return 0;
		}
		err = write_internal(t, s->node, &addr);
		sfs_free(s->node);
		node->slots[lo] = addr;
	} else if (alone) {		/* a leaf, or nothing, moves up */
		sfs_free(node);
		return 0;
	} else if (s->addr) {
		set_leaf(node, lo, hi, s->addr);
	}
	s->addr = 0;
	s->node = node;
	return err;
}

/* Pop the deepest node of the path. */
static struct tint *path_pop(struct cat *t)
{
	struct tint *n = t->path;

	t->path = n->up;
	n->up = NULL;
	return n;
}

static int write_root(struct cat *t, struct sub *s, u64 *root)
{
	int err = 0;

	if (!s->node && !s->addr) {
		/* Nothing is left: a fresh empty internal root. */
		s->node = tint_new();
		if (!s->node)
			return -ENOMEM;
	}
	if (s->node)
		err = write_internal(t, s->node, &s->addr);
	if (!err)
		*root = s->addr;
	return err;
}

/* ── put ────────────────────────────────────────────────────────────────── */

/* The key goes into the leaf read last (at `addr`). *old = the node whose
 * place `s` takes. */
static int put_in_leaf(struct cat *t, u64 addr, const struct sfs_cat_entry *x,
		       struct sub *s, u64 *old, int *same)
{
	struct tint *node;
	struct ents e;
	int hit, err;
	u32 i;

	err = ents_decode(t, &e);
	if (err)
		return err;
	i = ents_find(&e, x->key, x->klen, &hit);
	if (hit && e.v[i].vlen == x->vlen &&
	    memcmp(e.v[i].val, x->val, x->vlen) == 0) {
		*same = 1;
		goto out;
	}
	if (!hit) {
		memmove(e.v + i + 1, e.v + i, (size_t)(e.n - i) * sizeof(*e.v));
		e.n++;
	}
	e.v[i] = *x;
	*old = addr;
	if (fits(e.v, e.n)) {
		err = write_leaf(t, e.v, e.n, &s->addr);
		goto out;
	}
	/* Too many for one leaf: several in the slots it had. */
	if (!t->path) {
		err = build(t, e.v, e.n, s);
		goto out;
	}
	node = path_pop(t);
	s->node = node;
	err = fill(t, node, e.v, e.n, node->end, node->lo, node->hi);
	retire(t, addr);
	*old = node->addr;
out:
	ents_free(&e);
	return err;
}

/* The key leaves `node` within its prefix, after `m` bytes; `rest` is the key
 * from the prefix on. Takes `node` over. */
static int put_branch(struct cat *t, struct tint *node, u32 m,
		      const struct sfs_cat_entry *x, const u8 *rest, u32 len,
		      struct sub *s)
{
	struct tint *branch = tint_new();
	u8 slot = node->prefix[m];
	u64 addr;
	int err = -ENOMEM;

	if (branch) {
		branch->prefix_len = m;
		memcpy(branch->prefix, node->prefix, m);
		node->prefix_len -= m + 1;
		memmove(node->prefix, node->prefix + m + 1, node->prefix_len);
		err = write_internal(t, node, &addr);
	}
	sfs_free(node);
	if (err)
		goto fail;
	branch->slots[slot] = addr;
	if (len > m) {
		err = write_leaf(t, x, 1, &addr);
		if (err)
			goto fail;
		set_leaf(branch, rest[m], rest[m], addr);
	} else {
		set_term(branch, x->val, x->vlen);
	}
	s->node = branch;
	return 0;
fail:
	sfs_free(branch);
	return err;
}

static int put_down(struct cat *t, u64 root, const struct sfs_cat_entry *x,
		    struct sub *s, u64 *old, int *same)
{
	u64 next = root;
	u32 at = 0;
	int err;

	for (;;) {
		struct tint *n;
		u32 m;

		err = enter(t, next);
		if (err)
			return err;
		if (t->nd.kind != SFS_TRIE_KIND_INTERNAL)
			return put_in_leaf(t, next, x, s, old, same);
		n = tint_decode(t, next);
		if (!n)
			return -ENOMEM;
		m = matching(n, x->key + at, x->klen - at);
		if (m < n->prefix_len) {
			*old = next;
			return put_branch(t, n, m, x, x->key + at,
					  x->klen - at, s);
		}
		at += m;
		if (at == x->klen) {
			*same = n->term_len == (int)x->vlen &&
				memcmp(n->term, x->val, x->vlen) == 0;
			set_term(n, x->val, x->vlen);
			s->node = n;
			*old = next;
			return 0;
		}
		n->end = at;
		next = child_at(n, x->key[at], &n->lo, &n->hi);
		n->up = t->path;
		t->path = n;
		if (next == 0)
			return write_leaf(t, x, 1, &s->addr);
		at++;
	}
}

int sfs_catcow_put(struct sfs_catcow_io *io, u64 root,
		   const u8 *key, u32 klen, const u8 *val, u32 vlen,
		   u64 *new_root)
{
	struct sfs_cat_entry x = { key, val, klen, vlen };
	struct sub s = { 0, NULL };
	struct cat *t;
	u64 old = 0;
	int same = 0, err;

	if (klen > SFS_TRIE_MAX_KEY_LEN)
		return -ENAMETOOLONG;
	if (vlen > SFS_TRIE_MAX_VAL_LEN)
		return -EINVAL;
	t = cat_new(io);
	if (!t)
		return -ENOMEM;
	if (root)
		err = put_down(t, root, &x, &s, &old, &same);
	else
		err = write_leaf(t, &x, 1, &s.addr);
	if (err || same) {
		if (!err)
			*new_root = root;
		goto out;
	}
	retire(t, old);
	while (t->path) {
		struct tint *n = path_pop(t);
		u64 addr = n->addr;

		err = under(t, &s, n, n->lo, n->hi);
		if (err)
			goto out;
		retire(t, addr);
	}
	err = write_root(t, &s, new_root);
out:
	sfs_free(s.node);
	cat_free(t);
	return err;
}

/* ── remove ─────────────────────────────────────────────────────────────── */

/*
 * Adds to `e`, a small leaf in the slots of `above`, those of the leaves beside
 * it as far as there is room, and their slots.
 */
static int take_neighbours(struct cat *t, struct tint *above, struct ents *e)
{
	/* The children as they are now: right of the leaf, then left. */
	u32 slot[2] = { above->hi, above->lo };
	int k;

	for (k = 0; k < 2; k++) {
		struct sfs_cat_entry *both;
		struct ents o;
		u32 lo, hi, s = slot[k];
		u64 addr = 0;
		int err;

		/* The next child on this side, over free slots. */
		while (!addr) {
			if (k == 0 ? ++s >= NSLOTS : s-- == 0)
				break;
			addr = above->slots[s];
		}
		if (!addr)
			continue;
		(void)child_at(above, s, &lo, &hi);
		err = read_node(t, addr);
		if (err)
			return err;
		if (t->nd.kind == SFS_TRIE_KIND_INTERNAL) {
			if (lo != hi)
				return -EUCLEAN;
			continue;
		}
		err = ents_decode(t, &o);
		if (err)
			return err;
		both = sfs_alloc((size_t)(e->n + o.n) * sizeof(*both));
		if (!both) {
			ents_free(&o);
			return -ENOMEM;
		}
		memcpy(both + (k ? o.n : 0), e->v, (size_t)e->n * sizeof(*both));
		memcpy(both + (k ? 0 : e->n), o.v, (size_t)o.n * sizeof(*both));
		{
			const struct sfs_cat_entry *a = k ? &o.v[o.n - 1]
							  : &e->v[e->n - 1];
			const struct sfs_cat_entry *b = k ? e->v : o.v;

			if (sfs_key_cmp(a->key, a->klen, b->key, b->klen) >= 0)
				err = -EUCLEAN;	/* keys out of order */
		}
		if (err || leaf_len(both, e->n + o.n) > JOINED_LEAF_MAX) {
			sfs_free(both);
			ents_free(&o);
			if (err)
				return err;
			continue;
		}
		sfs_free(e->v);
		e->v = both;
		e->n += o.n;
		e->mem[e->nmem++] = o.mem[0];
		o.nmem = 0;
		ents_free(&o);
		if (lo < above->lo)
			above->lo = lo;
		if (hi > above->hi)
			above->hi = hi;
		retire(t, addr);
	}
	return 0;
}

/*
 * `node` after its value or a child is gone: nothing, a leaf, its last child in
 * its place, or the node itself. `key` are the `klen` key bytes up to its
 * slots. Takes `node` over; *s is the result.
 */
static int after_remove(struct cat *t, struct tint *node, const u8 *key,
			u32 klen, struct sub *s)
{
	struct sfs_cat_entry *v;
	struct tint *child;
	struct ents e;
	u32 first = 0, lo, hi, n;
	u64 addr = 0;
	int err = 0;

	s->addr = 0;
	s->node = node;
	n = count_children(node, &first);
	if (n > 1)
		return 0;
	if (n == 0 && node->term_len < 0) {
		s->node = NULL;
		sfs_free(node);
		return 0;
	}
	memset(&e, 0, sizeof(e));
	if (n == 1) {
		addr = child_at(node, first, &lo, &hi);
		err = read_node(t, addr);
		if (err)
			return err;
		if (t->nd.kind == SFS_TRIE_KIND_INTERNAL) {
			if (lo != hi)
				return -EUCLEAN;
			if (node->term_len >= 0)
				return 0;
			child = tint_decode(t, addr);
			if (!child)
				return -ENOMEM;
			if (!join(child, node, lo)) {
				sfs_free(child);
				return 0;
			}
			retire(t, addr);
			s->node = child;
			sfs_free(node);
			return 0;
		}
		if (node->term_len < 0) {
			/* A leaf holds its whole keys. */
			s->addr = addr;
			s->node = NULL;
			sfs_free(node);
			return 0;
		}
		err = ents_decode(t, &e);
		if (err)
			return err;
	}

	/* The value of the node and a leaf: one leaf when both fit. */
	v = sfs_alloc((size_t)(e.n + 1) * sizeof(*v));
	if (!v) {
		ents_free(&e);
		return -ENOMEM;
	}
	v[0].key = key;
	v[0].klen = klen;
	v[0].val = node->term;
	v[0].vlen = (u32)node->term_len;
	if (e.n) {
		memcpy(v + 1, e.v, (size_t)e.n * sizeof(*v));
		if (sfs_key_cmp(key, klen, v[1].key, v[1].klen) >= 0)
			err = -EUCLEAN;
	}
	if (!err && fits(v, e.n + 1)) {
		err = write_leaf(t, v, e.n + 1, &s->addr);
		if (!err) {
			retire(t, addr);
			s->node = NULL;
			sfs_free(node);
		}
	}
	sfs_free(v);
	ents_free(&e);
	return err;
}

/* Down to the key; *s = what is left of the node that held it, *old = that
 * node. *hit = 0: the key is absent, nothing was written. */
static int remove_down(struct cat *t, u64 root, const u8 *key, u32 klen,
		       struct sub *s, u64 *old, int *hit)
{
	u64 next = root;
	u32 at = 0;
	int err;

	*hit = 0;
	for (;;) {
		struct tint *n;
		u32 m;

		err = enter(t, next);
		if (err)
			return err;
		*old = next;
		if (t->nd.kind != SFS_TRIE_KIND_INTERNAL) {
			struct ents e;
			u32 i;

			err = ents_decode(t, &e);
			if (err)
				return err;
			i = ents_find(&e, key, klen, hit);
			if (*hit) {
				e.n--;
				memmove(e.v + i, e.v + i + 1,
					(size_t)(e.n - i) * sizeof(*e.v));
				if (t->path && e.n &&
				    leaf_len(e.v, e.n) < SMALL_LEAF)
					err = take_neighbours(t, t->path, &e);
				if (!err && e.n)
					err = write_leaf(t, e.v, e.n, &s->addr);
			}
			ents_free(&e);
			return err;
		}
		n = tint_decode(t, next);
		if (!n)
			return -ENOMEM;
		m = matching(n, key + at, klen - at);
		at += m;
		if (m < n->prefix_len || (at == klen && n->term_len < 0)) {
			sfs_free(n);
			return 0;
		}
		if (at == klen) {
			*hit = 1;
			n->term_len = -1;
			return after_remove(t, n, key, klen, s);
		}
		n->end = at;
		next = child_at(n, key[at], &n->lo, &n->hi);
		n->up = t->path;
		t->path = n;
		if (next == 0)
			return 0;
		at++;
	}
}

int sfs_catcow_remove(struct sfs_catcow_io *io, u64 root,
		      const u8 *key, u32 klen, u64 *new_root, int *removed)
{
	struct sub s = { 0, NULL };
	struct cat *t;
	u64 old = 0;
	int err;

	*removed = 0;
	*new_root = root;
	if (root == 0 || klen > SFS_TRIE_MAX_KEY_LEN)
		return 0;
	t = cat_new(io);
	if (!t)
		return -ENOMEM;
	err = remove_down(t, root, key, klen, &s, &old, removed);
	if (err || !*removed)
		goto out;
	retire(t, old);
	while (t->path) {
		struct tint *n = path_pop(t);
		u64 addr = n->addr;
		u32 end = n->end;

		if (s.node || (s.addr && n->term_len < 0)) {
			err = under(t, &s, n, n->lo, n->hi);
		} else {
			fill_slots(n, n->lo, n->hi, 0);
			if (s.addr)
				set_leaf(n, n->lo, n->hi, s.addr);
			err = after_remove(t, n, key, end, &s);
		}
		if (err)
			goto out;
		retire(t, addr);
	}
	err = write_root(t, &s, new_root);
out:
	sfs_free(s.node);
	cat_free(t);
	return err;
}

/* ── compact ────────────────────────────────────────────────────────────── */

struct node_list {
	u64 *addr, *moved;	/* moved[i]: the copy of addr[i], or 0 */
	u32 n, cap;
};

static int list_node(void *ud, u64 addr, int is_leaf)
{
	struct node_list *l = ud;

	(void)is_leaf;
	if (l->n == l->cap) {
		u32 cap = l->cap ? l->cap * 2 : 256;
		u64 *a = sfs_alloc((size_t)cap * sizeof(*a));

		if (!a)
			return -ENOMEM;
		if (l->n)
			memcpy(a, l->addr, (size_t)l->n * sizeof(*a));
		sfs_free(l->addr);
		l->addr = a;
		l->cap = cap;
	}
	l->addr[l->n++] = addr;
	return 0;
}

int sfs_catcow_compact(struct sfs_catcow_io *io, u64 root, u64 from, u64 to,
		       u64 *new_root)
{
	struct node_list l;
	struct cat *t = NULL;
	u32 i;
	int err;

	*new_root = root;
	memset(&l, 0, sizeof(l));
	err = sfs_trie_walk_nodes(io->dev, io->read, io->crypto, root,
				  list_node, &l);
	if (err || l.n == 0)
		goto out;
	err = -ENOMEM;
	t = cat_new(io);
	l.moved = sfs_zalloc((size_t)l.n * sizeof(*l.moved));
	if (!t || !l.moved)
		goto out;

	/*
	 * A parent comes before its children in the walk, so backwards every
	 * child is done before its parent. A node's children lie behind it in
	 * the list, in slot order: its own next, then each behind the subtree of
	 * the one before.
	 */
	err = 0;
	for (i = l.n; i-- > 0 && !err; ) {
		int changed = l.addr[i] >= from && l.addr[i] < to;
		struct tint *n;

		sfs_cond_resched();
		err = read_node(t, l.addr[i]);
		if (err)
			break;
		if (t->nd.kind != SFS_TRIE_KIND_INTERNAL) {
			if (!changed)
				continue;
			memcpy(t->payload, t->nd.payload, t->nd.payload_len);
			err = write_node(t, t->nd.kind, t->nd.payload_len,
					 &l.moved[i]);
		} else {
			u32 at = i + 1, slot;

			n = tint_decode(t, l.addr[i]);
			if (!n) {
				err = -ENOMEM;
				break;
			}
			for (slot = 0; slot < NSLOTS; slot++) {
				u64 child = n->slots[slot];

				if (!child)
					continue;
				while (at < l.n && l.addr[at] != child)
					at++;
				if (at == l.n) {
					err = -EUCLEAN;
					break;
				}
				if (l.moved[at]) {
					n->slots[slot] = l.moved[at];
					changed = 1;
				}
			}
			if (!err && changed)
				err = write_internal(t, n, &l.moved[i]);
			sfs_free(n);
		}
		if (!err && changed)
			retire(t, l.addr[i]);
	}
	if (!err && l.moved[0])
		*new_root = l.moved[0];
out:
	cat_free(t);
	sfs_free(l.moved);
	sfs_free(l.addr);
	return err;
}

int sfs_catcow_build(struct sfs_catcow_io *io, const struct sfs_cat_entry *v,
		     u32 n, u64 *root)
{
	struct sub s = { 0, NULL };
	struct cat *t = cat_new(io);
	u32 i;
	int err = 0;

	if (!t)
		return -ENOMEM;
	for (i = 0; i < n && !err; i++) {
		if (v[i].klen > SFS_TRIE_MAX_KEY_LEN)
			err = -ENAMETOOLONG;
		else if (v[i].vlen > SFS_TRIE_MAX_VAL_LEN ||
			 (i && sfs_key_cmp(v[i - 1].key, v[i - 1].klen,
					   v[i].key, v[i].klen) >= 0))
			err = -EINVAL;
	}
	if (!err)
		err = build(t, v, n, &s);
	if (!err)
		err = write_root(t, &s, root);
	sfs_free(s.node);
	cat_free(t);
	return err;
}
