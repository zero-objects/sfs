// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_triecow — the catalogs and the space their changes take.
 *
 *   A  A change writes the nodes on its way, not the catalog: node pairs per
 *      commit are counted for new, removed and renamed names.
 *   B  300 renames in a container without room to grow: nodes that a commit
 *      replaced are used again. No commit writes to a block of the active
 *      catalogs before its own header is there.
 *   C  Random keys against a model: insert, replace, remove, look up, list,
 *      move away from a range of the container, and build in one go.
 *
 * Usage: sfs_triecow <container> [<seed>]   (a copy of golden-gcm, changed in
 *                                            place; <container>.expect for
 *                                            sfs_cowcheck.sh)
 */
#include "sfs_mut.h"
#include "sfs_test.h"

static struct sfs_mut m;

/* ── The blocks of the active catalogs ──────────────────────────────────── */

struct nodes {
	u64 *v;
	u32 n, cap;
};

static int node_cb(void *ud, u64 addr, int is_leaf)
{
	struct nodes *s = ud;

	(void)is_leaf;
	if (s->n == s->cap) {
		s->cap = s->cap ? s->cap * 2 : 1024;
		s->v = realloc(s->v, s->cap * sizeof(*s->v));
	}
	s->v[s->n++] = addr;
	return 0;
}

static int u64_cmp(const void *a, const void *b)
{
	u64 x = *(const u64 *)a, y = *(const u64 *)b;

	return x < y ? -1 : x > y;
}

static struct nodes g_active;

static void read_active(void)
{
	struct ct *c = &m.c;

	g_active.n = 0;
	CHECK(sfs_trie_walk_nodes(c, ct_read_block, &c->crypto,
				  c->hdr.key_root, node_cb, &g_active) == 0 &&
	      sfs_trie_walk_nodes(c, ct_read_block, &c->crypto, c->hdr.id_root,
				  node_cb, &g_active) == 0, "walk");
	sfs_sort(g_active.v, g_active.n, sizeof(u64), u64_cmp);
}

/* The state changes with the write of the header. */
static int guard(void *ud, u64 addr, const u8 *data, u64 len)
{
	u64 at;

	(void)ud;
	(void)data;
	if (addr < SFS_DATA_REGION_START) {
		g_active.n = 0;
		return 0;
	}
	for (at = addr & ~(u64)(SFS_BASE_BLOCK - 1); at < addr + len;
	     at += SFS_BASE_BLOCK) {
		u64 primary = at, backup = at - SFS_BASE_BLOCK;

		CHECK(!bsearch(&primary, g_active.v, g_active.n, sizeof(u64),
			       u64_cmp) &&
		      !bsearch(&backup, g_active.v, g_active.n, sizeof(u64),
			       u64_cmp),
		      "a write to node %llu of the active catalog",
		      (unsigned long long)at);
	}
	return 0;
}

/* ── A, B ───────────────────────────────────────────────────────────────── */

static u64 commit_nodes(const char *what)
{
	u64 n;

	m.c.cat.nodes_written = 0;
	CHECK(sfs_mut_publish(&m) == 0, "%s", what);
	n = m.c.cat.nodes_written;
	printf("  %s: %llu node pairs\n", what, (unsigned long long)n);
	return n;
}

static void names(void)
{
	char path[64], to[64];
	u64 n;
	u32 i;

	sfs_mut_mkdir(&m, "/cow");
	commit_nodes("a directory");
	for (i = 0; i < 64; i++) {
		snprintf(path, sizeof(path), "/cow/d%03u", i);
		CHECK(sfs_mut_mkdir(&m, path) == 0, "%s", path);
	}
	/* Two catalogs, a handful of levels each. */
	n = commit_nodes("64 new names");
	CHECK(n <= 64 * 2 * 6, "%llu node pairs", (unsigned long long)n);
	CHECK(sfs_mut_mkdir(&m, "/cow/one-more") == 0, "mkdir");
	n = commit_nodes("one new name");
	CHECK(n <= 16, "%llu node pairs", (unsigned long long)n);
	for (i = 0; i < 64; i += 2) {
		snprintf(path, sizeof(path), "/cow/d%03u", i);
		CHECK(sfs_mut_unlink(&m, path) == 0, "%s", path);
	}
	commit_nodes("32 names removed");
	CHECK(sfs_mut_rename(&m, "/cow/d001", "/cow/r001") == 0, "rename");
	commit_nodes("one name changed");

	/* B. Room for a few commits only. */
	CHECK(sfs_mut_reopen(&m) == 0, "remount");
	m.c.on_write = guard;
	{
		u64 cap = m.c.fa.cap, start = m.c.fa.frontier, warm = 0;

		if (cap - start > (4u << 20))
			m.c.fa.cap = start + (4u << 20);
		for (i = 0; i < 300 && !g_fail; i++) {
			snprintf(path, sizeof(path), "/cow/m%u", i - 1);
			snprintf(to, sizeof(to), "/cow/m%u", i);
			CHECK(sfs_mut_rename(&m, i ? path : "/cow/r001", to) ==
			      0, "rename %u", i);
			read_active();
			CHECK(sfs_mut_publish(&m) == 0, "commit %u", i);
			if (i == 100)
				warm = m.c.fa.frontier;
		}
		CHECK(m.c.fa.frontier <= warm + (1u << 20),
		      "200 renames took %llu bytes",
		      (unsigned long long)(m.c.fa.frontier - warm));
		printf("  300 renames: %llu bytes above the start\n",
		       (unsigned long long)(m.c.fa.frontier - start));
	}
	m.c.on_write = NULL;
}

/* ── C ──────────────────────────────────────────────────────────────────── */

struct pair {
	u8 key[600];
	u32 klen;
	u8 val[16];
	u32 vlen;
};

static struct pair *g_model;
static u32 g_n;
static u64 g_rng;

static u32 rnd(u32 n)
{
	return (u32)(test_rng(&g_rng) % n);
}

static int pair_cmp(const void *a, const void *b)
{
	const struct pair *x = a, *y = b;

	return sfs_key_cmp(x->key, x->klen, y->key, y->klen);
}

static u32 find_pair(const struct pair *p)
{
	u32 i;

	for (i = 0; i < g_n && pair_cmp(&g_model[i], p) != 0; i++)
		;
	return i;
}

static void random_key(struct pair *p)
{
	static const u32 commons[] = { 0, 1, 30, 200, 500 };
	u32 i, common = commons[rnd(5)];

	/* Families with a common beginning, ends that begin alike. */
	memset(p->key, 'a' + (int)rnd(2), common);
	p->klen = common + 1 + rnd(common == 500 ? 90 : 6);
	for (i = common; i < p->klen; i++)
		p->key[i] = rnd(3) ? (u8)('a' + rnd(3)) :
			    rnd(3) ? (u8)rnd(256) : '/';
	p->vlen = rnd(8) ? 16 : rnd(17);
	for (i = 0; i < p->vlen; i++)
		p->val[i] = (u8)rnd(256);
}

struct listing {
	const u8 *prefix;
	u32 plen, at, bad, n;
};

static int list_cb(void *ud, const u8 *k, u32 kl, const u8 *v, u32 vl)
{
	struct listing *l = ud;

	while (l->at < g_n &&
	       (g_model[l->at].klen < l->plen ||
		(l->plen &&
		 memcmp(g_model[l->at].key, l->prefix, l->plen) != 0)))
		l->at++;
	if (l->at >= g_n || g_model[l->at].klen != kl ||
	    memcmp(g_model[l->at].key, k, kl) != 0 ||
	    g_model[l->at].vlen != vl || memcmp(g_model[l->at].val, v, vl) != 0)
		l->bad++;
	l->at++;
	l->n++;
	return 0;
}

/* Length of `p`'s key up to and with the first '/' behind `plen`, 0: none. */
static u32 dir_of(const struct pair *p, u32 plen)
{
	u32 i;

	for (i = plen; i < p->klen; i++)
		if (p->key[i] == '/')
			return i + 1;
	return 0;
}

/* The same as list_cb for sfs_trie_list(): one line for all below a '/'. */
struct dir_listing {
	const u8 *prefix;
	u32 plen, at, bad;
	const struct pair *dir;		/* the last directory */
	u32 dir_len;
};

static int dir_cb(void *ud, const u8 *k, u32 kl, const u8 *v, u32 vl)
{
	struct dir_listing *l = ud;
	const struct pair *p;

	if (!v && l->dir && l->dir_len == kl &&
	    memcmp(l->dir->key, k, kl) == 0)
		return 0;
	while (l->at < g_n &&
	       (g_model[l->at].klen < l->plen ||
		(l->plen &&
		 memcmp(g_model[l->at].key, l->prefix, l->plen) != 0) ||
		(l->dir && g_model[l->at].klen >= l->dir_len &&
		 memcmp(g_model[l->at].key, l->dir->key, l->dir_len) == 0)))
		l->at++;
	p = &g_model[l->at];
	if (l->at >= g_n) {
		l->bad++;
		return 0;
	}
	if (dir_of(p, l->plen)) {
		l->dir = p;
		l->dir_len = dir_of(p, l->plen);
		l->bad += v || kl != l->dir_len || memcmp(p->key, k, kl) != 0;
	} else {
		l->bad += !v || kl != p->klen || memcmp(p->key, k, kl) != 0 ||
			  vl != p->vlen || memcmp(p->val, v, vl) != 0;
	}
	l->at++;
	return 0;
}

static void compare(u64 root, const u8 *prefix, u32 plen, const char *what)
{
	struct dir_listing d = { .prefix = prefix, .plen = plen };
	struct ct *c = &m.c;
	struct listing l = { .prefix = prefix, .plen = plen };
	u32 i, want = 0;
	int err;

	sfs_sort(g_model, g_n, sizeof(*g_model), pair_cmp);
	for (i = 0; i < g_n; i++)
		want += g_model[i].klen >= plen &&
			(!plen || memcmp(g_model[i].key, prefix, plen) == 0);
	err = sfs_trie_scan(c, ct_read_block, &c->crypto, root, prefix, plen,
			    list_cb, &l);
	CHECK(err == 0 && l.bad == 0 && l.n == want,
	      "%s: list of %u bytes: %d, %u wrong, %u of %u", what, plen, err,
	      l.bad, l.n, want);
	err = sfs_trie_list(c, ct_read_block, &c->crypto, root, prefix, plen,
			    dir_cb, &d);
	for (; d.at < g_n; d.at++)
		d.bad += g_model[d.at].klen >= plen &&
			 memcmp(g_model[d.at].key, prefix, plen) == 0 &&
			 !(d.dir && g_model[d.at].klen >= d.dir_len &&
			   memcmp(g_model[d.at].key, d.dir->key,
				  d.dir_len) == 0);
	CHECK(err == 0 && d.bad == 0, "%s: directory of %u bytes: %d, %u wrong",
	      what, plen, err, d.bad);
}

static void random_trie(u64 seed)
{
	struct ct *c = &m.c;
	struct sfs_cat_entry *e;
	u64 root = 0, other, lo;
	u32 i, k, steps = 6000;
	int err;

	g_rng = (seed + 1) * 0x9E3779B97F4A7C15ULL;
	g_model = calloc(steps + 1, sizeof(*g_model));
	ct_begin(c);
	for (i = 0; i < steps && !g_fail; i++) {
		struct pair *p = &g_model[g_n], q;
		u8 val[SFS_TRIE_MAX_VAL_LEN];
		u32 vlen = 0;
		int removed = 0;

		random_key(p);
		q = *p;
		k = find_pair(&q);
		err = sfs_trie_lookup(c, ct_read_block, &c->crypto, root,
				      q.key, q.klen, val, &vlen);
		CHECK(k == g_n ? err == -ENOENT :
		      err == 0 && vlen == g_model[k].vlen &&
		      memcmp(val, g_model[k].val, vlen) == 0,
		      "step %u: lookup: %d", i, err);
		/* More removals at the end, down to nothing. */
		if (rnd(100) < (i < steps / 2 ? 25u : 70u)) {
			if (g_n && rnd(4)) {
				k = rnd(g_n);
				q = g_model[k];
			}
			err = sfs_catcow_remove(&c->cat, root, q.key, q.klen,
						&other, &removed);
			CHECK(err == 0 && removed == (k < g_n),
			      "step %u: remove: %d, %d", i, err, removed);
			CHECK(removed || other == root, "step %u: an absent "
			      "key changed the root", i);
			if (k < g_n)
				g_model[k] = g_model[--g_n];
		} else {
			err = sfs_catcow_put(&c->cat, root, q.key, q.klen,
					     q.val, q.vlen, &other);
			CHECK(err == 0, "step %u: put: %d", i, err);
			if (k < g_n)
				g_model[k] = q;
			else
				g_n++;
		}
		root = other;
		if (i % 97 == 0) {
			struct pair r;

			random_key(&r);
			compare(root, r.key, 0, "all");
			compare(root, r.key, 1 + rnd(r.klen), "some");
		}
		if (i == steps / 2) {
			/* Away from the first half of what was written. */
			lo = c->hdr.frontier;
			err = sfs_catcow_compact(&c->cat, root, lo,
						 lo + (c->fa.frontier - lo) / 2,
						 &other);
			CHECK(err == 0, "compact: %d", err);
			g_active.n = 0;
			CHECK(sfs_trie_walk_nodes(c, ct_read_block, &c->crypto,
						  other, node_cb, &g_active) ==
			      0, "walk");
			root = other;
			compare(root, NULL, 0, "moved");
			/* In one go: the same content. */
			e = calloc(g_n, sizeof(*e));
			for (k = 0; k < g_n; k++)
				e[k] = (struct sfs_cat_entry){
					g_model[k].key, g_model[k].val,
					g_model[k].klen, g_model[k].vlen,
				};
			err = sfs_catcow_build(&c->cat, e, g_n, &other);
			CHECK(err == 0, "build: %d", err);
			compare(other, NULL, 0, "built");
			free(e);
			printf("  random keys: %u after %u steps\n", g_n, i);
		}
	}
	compare(root, NULL, 0, "end");
	while (g_n && !g_fail) {
		int removed;

		g_n--;
		err = sfs_catcow_remove(&c->cat, root, g_model[g_n].key,
					g_model[g_n].klen, &root, &removed);
		CHECK(err == 0 && removed, "remove: %d", err);
	}
	/* Rust leaves an empty node as well. */
	compare(root, NULL, 0, "empty");
	ct_abort(c);
	free(g_model);
}

int main(int argc, char **argv)
{
	char expect[600];

	if (argc != 2 && argc != 3) {
		fprintf(stderr, "usage: %s <container> [<seed>]\n", argv[0]);
		return 2;
	}
	if (sfs_mut_open(&m, argv[1], 64, NULL))
		return 1;
	names();
	CHECK(sfs_mut_reopen(&m) == 0, "remount");
	random_trie(argc > 2 ? strtoull(argv[2], NULL, 0) : 1);
	CHECK(sfs_mut_verify_committed(&m) == 0, "the container");
	snprintf(expect, sizeof(expect), "%s.expect", argv[1]);
	CHECK(sfs_mut_emit_expect(&m, expect) == 0, "%s", expect);
	sfs_mut_close(&m);
	free(g_active.v);
	return test_result("triecow");
}
