// SPDX-License-Identifier: GPL-2.0
/*
 * sfs catalog-trie reader. Port of catalog/trie.rs (get, scan_prefix,
 * visit_nodes). A mounted image is attacker-controlled input: every walk ends
 * at the first node it reaches twice and at a key longer than any key can be.
 */
#include "sfs_port.h"
#include "sfs_trie.h"
#include "sfs_encode.h"

int sfs_key_cmp(const u8 *a, u32 alen, const u8 *b, u32 blen)
{
	u32 n = alen < blen ? alen : blen;
	int c = n ? memcmp(a, b, n) : 0;

	if (c)
		return c;
	return alen < blen ? -1 : alen > blen;
}

/* ── Node read (primary/backup) ─────────────────────────────────────────── */

static int node_open(struct sfs_crypto *c, const u8 *blk, u64 addr,
		     struct sfs_trie_node *nd)
{
	u32 ct_len = sfs_le16(blk + SFS_TRIE_GCM_CTLEN_OFF);
	u8 aad[9];
	int err;

	if (memcmp(blk + SFS_TRIE_MAGIC_OFF, SFS_TRIE_MAGIC, 4) != 0 ||
	    ct_len < SFS_GCM_TAG_LEN ||
	    ct_len > SFS_TRIE_NODE_SIZE - SFS_TRIE_GCM_CT_OFF)
		return -EBADMSG;
	nd->kind = blk[SFS_TRIE_KIND_OFF];
	sfs_put64(aad, addr);
	aad[8] = nd->kind;
	err = sfs_meta_open(c, blk + SFS_TRIE_GCM_NONCE_OFF, aad, sizeof(aad),
			    blk + SFS_TRIE_GCM_CT_OFF, ct_len, nd->payload,
			    &nd->payload_len);
	if (err)
		return err;
	memset(nd->payload + nd->payload_len, 0,
	       sizeof(nd->payload) - nd->payload_len);
	return 0;
}

int sfs_trie_read_node(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		       u64 addr, u8 *blk, struct sfs_trie_node *nd)
{
	const u8 *term;
	u32 plen;
	int err;

	err = read(dev, addr, blk);
	if (!err)
		err = node_open(c, blk, addr, nd);
	if (err) {
		err = read(dev, addr + SFS_BASE_BLOCK, blk);
		if (!err)
			err = node_open(c, blk, addr + SFS_BASE_BLOCK, nd);
	}
	if (err)
		return err;
	if (nd->kind == SFS_TRIE_KIND_LEAF || nd->kind == SFS_TRIE_KIND_LEAVES)
		return 0;
	if (nd->kind != SFS_TRIE_KIND_INTERNAL ||
	    nd->payload_len < SFS_TRIE_INT_PAYLOAD_LEN ||
	    sfs_int_term(nd, &term) > SFS_TRIE_MAX_VAL_LEN)
		return -EUCLEAN;
	sfs_int_prefix(nd, &plen);
	if (plen > SFS_TRIE_MAX_PREFIX_LEN ||
	    (plen && SFS_TRIE_INT_PAYLOAD_LEN + 2 + plen > nd->payload_len))
		return -EUCLEAN;
	return 0;
}

/* ── Leaves ─────────────────────────────────────────────────────────────── */

int sfs_leaf_open(const struct sfs_trie_node *nd, struct sfs_leaf_iter *it)
{
	memset(it, 0, sizeof(*it));
	it->p = nd->payload;
	it->end = nd->payload_len;
	it->left = 1;
	it->first = 1;
	it->common = nd->payload;
	if (nd->kind == SFS_TRIE_KIND_LEAF)
		return 0;
	if (nd->kind != SFS_TRIE_KIND_LEAVES || it->end < 4)
		return -EUCLEAN;
	it->left = sfs_le16(it->p);
	it->common_len = sfs_le16(it->p + 2);
	it->common = it->p + 4;
	it->at = 4 + it->common_len;
	if (it->left < 2 || it->at > it->end)
		return -EUCLEAN;
	return 0;
}

int sfs_leaf_next(struct sfs_leaf_iter *it)
{
	const u8 *last = it->rest;
	u32 last_len = it->rest_len;

	if (it->left == 0)
		return 0;
	if (it->end - it->at < 3)
		return -EUCLEAN;
	it->rest_len = sfs_le16(it->p + it->at);
	it->val_len = it->p[it->at + 2];
	it->at += 3;
	if (it->common_len + it->rest_len > SFS_TRIE_MAX_KEY_LEN ||
	    it->val_len > SFS_TRIE_MAX_VAL_LEN ||
	    it->rest_len + it->val_len > it->end - it->at)
		return -EUCLEAN;
	it->rest = it->p + it->at;
	it->val = it->rest + it->rest_len;
	it->at += it->rest_len + it->val_len;
	if (!it->first && sfs_key_cmp(last, last_len, it->rest,
				      it->rest_len) >= 0)
		return -EUCLEAN;
	it->first = 0;
	it->left--;
	return 1;
}

/* Whether the slot next to `slot` holds the same child: an internal node in
 * several slots is no trie, its keys would depend on the way to it. */
static int in_several_slots(const struct sfs_trie_node *nd, u32 slot)
{
	u64 child = sfs_int_child(nd, slot);

	return (slot > 0 && sfs_int_child(nd, slot - 1) == child) ||
	       (slot + 1 < SFS_TRIE_INT_FANOUT &&
		sfs_int_child(nd, slot + 1) == child);
}

/* ── Lookup ─────────────────────────────────────────────────────────────── */

static int leaf_find(const struct sfs_trie_node *nd, const u8 *key,
		     u32 key_len, u8 *val_out, u32 *val_len)
{
	struct sfs_leaf_iter it;
	int r, cmp;

	r = sfs_leaf_open(nd, &it);
	if (r)
		return r;
	if (key_len < it.common_len ||
	    memcmp(key, it.common, it.common_len) != 0)
		return -ENOENT;
	key += it.common_len;
	key_len -= it.common_len;
	while ((r = sfs_leaf_next(&it)) > 0) {
		cmp = sfs_key_cmp(key, key_len, it.rest, it.rest_len);
		if (cmp > 0)
			continue;
		if (cmp < 0)
			break;
		memcpy(val_out, it.val, it.val_len);
		*val_len = it.val_len;
		return 0;
	}
	return r < 0 ? r : -ENOENT;
}

int sfs_trie_lookup(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		    u64 root_addr, const u8 *key, u32 key_len,
		    u8 *val_out, u32 *val_len)
{
	struct sfs_trie_node *nd;
	u64 addr = root_addr;
	int several = 0;
	u32 at = 0;
	u8 *blk;
	int r;

	if (root_addr == 0)
		return -ENOENT;
	nd = sfs_alloc(sizeof(*nd));
	blk = sfs_alloc(SFS_TRIE_NODE_SIZE);
	if (!nd || !blk) {
		r = -ENOMEM;
		goto out;
	}

	/* At least one key byte per level: the key's length bounds the loop. */
	for (;;) {
		const u8 *p;
		u32 plen;

		r = sfs_trie_read_node(dev, read, c, addr, blk, nd);
		if (r)
			break;
		if (nd->kind != SFS_TRIE_KIND_INTERNAL) {
			r = leaf_find(nd, key, key_len, val_out, val_len);
			break;
		}
		if (several) {
			r = -EUCLEAN;
			break;
		}
		p = sfs_int_prefix(nd, &plen);
		r = -ENOENT;
		if (plen > key_len - at || memcmp(p, key + at, plen) != 0)
			break;
		at += plen;
		if (at == key_len) {
			int vlen = sfs_int_term(nd, &p);

			if (vlen >= 0) {
				memcpy(val_out, p, (size_t)vlen);
				*val_len = (u32)vlen;
				r = 0;
			}
			break;
		}
		addr = sfs_int_child(nd, key[at]);
		if (addr == 0)
			break;
		several = in_several_slots(nd, key[at]);
		at++;
	}
out:
	sfs_free(blk);
	sfs_free(nd);
	return r;
}

/* ── The set of visited nodes ───────────────────────────────────────────── */

struct addr_set {
	u64 *v;			/* open addressing, 0 = free */
	size_t cap, n;		/* cap is a power of two */
};

static size_t addr_slot(const struct addr_set *s, u64 addr)
{
	size_t i = (size_t)((addr >> 12) * 0x9E3779B97F4A7C15ULL >> 20) &
		   (s->cap - 1);

	while (s->v[i] && s->v[i] != addr)
		i = (i + 1) & (s->cap - 1);
	return i;
}

/* 0, -EUCLEAN when `addr` was visited before, -ENOMEM. */
static int addr_visit(struct addr_set *s, u64 addr)
{
	size_t i;

	if (s->n * 2 >= s->cap) {
		struct addr_set big;

		big.cap = s->cap ? s->cap * 2 : 64;
		big.n = s->n;
		big.v = sfs_zalloc(big.cap * sizeof(u64));
		if (!big.v)
			return -ENOMEM;
		for (i = 0; i < s->cap; i++)
			if (s->v[i])
				big.v[addr_slot(&big, s->v[i])] = s->v[i];
		sfs_free(s->v);
		*s = big;
	}
	i = addr_slot(s, addr);
	if (s->v[i])
		return -EUCLEAN;
	s->v[i] = addr;
	s->n++;
	return 0;
}

/* ── Depth-first walk ───────────────────────────────────────────────────── */

struct dfs_frame {
	struct dfs_frame *up;
	u32 key_len;		/* key bytes up to this node's slots */
	u32 next;		/* next slot to look at */
	u64 slots[SFS_TRIE_INT_FANOUT];
};

struct dfs {
	void *dev;
	sfs_block_read_fn read;
	struct sfs_crypto *c;
	const u8 *prefix;
	u32 prefix_len;
	sfs_trie_emit_fn emit;
	sfs_trie_node_fn node;
	void *ud;
	int list;		/* sfs_trie_list(): nothing behind a '/' */

	struct dfs_frame *top;
	struct addr_set seen;
	u8 blk[SFS_TRIE_NODE_SIZE];
	struct sfs_trie_node nd;
	u8 key[SFS_TRIE_MAX_DEPTH + SFS_TRIE_MAX_PREFIX_LEN + 1];
	u8 leaf_key[SFS_TRIE_MAX_KEY_LEN];
};

static int has_prefix(const struct dfs *d, const u8 *key, u32 len)
{
	return len >= d->prefix_len &&
	       memcmp(key, d->prefix, d->prefix_len) == 0;
}

/* sfs_trie_list(): the length of `key` up to and with the first '/' behind the
 * prefix, 0 for none. */
static u32 below_dir(const struct dfs *d, const u8 *key, u32 len)
{
	u32 i;

	for (i = d->prefix_len; d->list && i < len; i++)
		if (key[i] == '/')
			return i + 1;
	return 0;
}

static int dfs_leaf(struct dfs *d)
{
	u32 dir, last_dir = 0;
	struct sfs_leaf_iter it;
	int r;

	if (!d->emit)
		return 0;
	r = sfs_leaf_open(&d->nd, &it);
	if (r)
		return r;
	if (it.common_len <= SFS_TRIE_MAX_KEY_LEN)
		memcpy(d->leaf_key, it.common, it.common_len);
	while ((r = sfs_leaf_next(&it)) > 0) {
		/* The entries are sorted: those of one directory follow each
		 * other. */
		if (last_dir && it.common_len + it.rest_len >= last_dir &&
		    (last_dir <= it.common_len ||
		     memcmp(d->leaf_key + it.common_len, it.rest,
			    last_dir - it.common_len) == 0))
			continue;
		memcpy(d->leaf_key + it.common_len, it.rest, it.rest_len);
		if (!has_prefix(d, d->leaf_key, it.common_len + it.rest_len))
			continue;
		dir = below_dir(d, d->leaf_key, it.common_len + it.rest_len);
		last_dir = dir;
		r = dir ? d->emit(d->ud, d->leaf_key, dir, NULL, 0) :
			  d->emit(d->ud, d->leaf_key,
				  it.common_len + it.rest_len, it.val,
				  it.val_len);
		if (r)
			return r;
	}
	return r;
}

/* Enter the node at `addr`; `len` key bytes lead to it. */
static int dfs_enter(struct dfs *d, u64 addr, u32 len, int several)
{
	struct dfs_frame *f;
	const u8 *p;
	u32 plen, i, n;
	int r;

	sfs_cond_resched();
	r = addr_visit(&d->seen, addr);
	if (r)
		return r;
	r = sfs_trie_read_node(d->dev, d->read, d->c, addr, d->blk, &d->nd);
	if (r)
		return r;
	if (d->node) {
		r = d->node(d->ud, addr, d->nd.kind != SFS_TRIE_KIND_INTERNAL);
		if (r)
			return r;
	}
	if (d->nd.kind != SFS_TRIE_KIND_INTERNAL)
		return dfs_leaf(d);
	if (several)
		return -EUCLEAN;

	p = sfs_int_prefix(&d->nd, &plen);
	memcpy(d->key + len, p, plen);
	len += plen;
	if (len > SFS_TRIE_MAX_KEY_LEN)
		return -EUCLEAN;	/* no key is this long */
	n = len < d->prefix_len ? len : d->prefix_len;
	if (memcmp(d->key, d->prefix, n) != 0)
		return 0;
	n = below_dir(d, d->key, len);
	if (n)
		return d->emit(d->ud, d->key, n, NULL, 0);

	f = sfs_alloc(sizeof(*f));
	if (!f)
		return -ENOMEM;
	f->up = d->top;
	f->key_len = len;
	f->next = 0;
	for (i = 0; i < SFS_TRIE_INT_FANOUT; i++)
		f->slots[i] = sfs_int_child(&d->nd, i);
	d->top = f;
	/* The value of a key that ends here comes before those below it. */
	if (len >= d->prefix_len && d->emit) {
		int vlen = sfs_int_term(&d->nd, &p);

		if (vlen >= 0)
			return d->emit(d->ud, d->key, len, p, (u32)vlen);
	}
	return 0;
}

static int dfs_run(struct dfs *d, u64 root)
{
	int r = dfs_enter(d, root, 0, 0);

	while (!r && d->top) {
		struct dfs_frame *f = d->top;
		u32 slot = f->next, last = SFS_TRIE_INT_FANOUT - 1, end;

		if (f->key_len < d->prefix_len) {
			/* Still in the prefix: one slot leads on. */
			last = d->prefix[f->key_len];
			if (slot < last)
				slot = last;
		}
		while (slot <= last && f->slots[slot] == 0)
			slot++;
		if (slot > last) {
			d->top = f->up;
			sfs_free(f);
			continue;
		}
		end = slot;
		while (end + 1 < SFS_TRIE_INT_FANOUT &&
		       f->slots[end + 1] == f->slots[slot])
			end++;
		f->next = end + 1;
		d->key[f->key_len] = (u8)slot;
		if (d->list && slot == '/' && end == slot &&
		    f->key_len >= d->prefix_len &&
		    !(slot > 0 && f->slots[slot - 1] == f->slots[slot])) {
			r = d->emit(d->ud, d->key, f->key_len + 1, NULL, 0);
			continue;
		}
		r = dfs_enter(d, f->slots[slot], f->key_len + 1,
			      end != slot || (slot > 0 && f->slots[slot - 1] ==
					      f->slots[slot]));
	}
	while (d->top) {
		struct dfs_frame *f = d->top;

		d->top = f->up;
		sfs_free(f);
	}
	return r;
}

static int trie_dfs(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		    u64 root, const u8 *prefix, u32 prefix_len, int list,
		    sfs_trie_emit_fn emit, sfs_trie_node_fn node, void *ud)
{
	struct dfs *d;
	int r;

	if (root == 0)
		return 0;
	if (prefix_len > SFS_TRIE_MAX_KEY_LEN)
		return -ENAMETOOLONG;
	d = sfs_alloc(sizeof(*d));
	if (!d)
		return -ENOMEM;
	d->dev = dev;
	d->read = read;
	d->c = c;
	d->prefix = prefix_len ? prefix : d->key;	/* none: any pointer */
	d->prefix_len = prefix_len;
	d->emit = emit;
	d->node = node;
	d->ud = ud;
	d->list = list;
	d->top = NULL;
	memset(&d->seen, 0, sizeof(d->seen));
	r = dfs_run(d, root);
	sfs_free(d->seen.v);
	sfs_free(d);
	return r;
}

int sfs_trie_scan(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		  u64 root_addr, const u8 *prefix, u32 prefix_len,
		  sfs_trie_emit_fn cb, void *ud)
{
	return trie_dfs(dev, read, c, root_addr, prefix, prefix_len, 0, cb,
			NULL, ud);
}

int sfs_trie_list(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		  u64 root_addr, const u8 *prefix, u32 prefix_len,
		  sfs_trie_emit_fn cb, void *ud)
{
	return trie_dfs(dev, read, c, root_addr, prefix, prefix_len, 1, cb,
			NULL, ud);
}

int sfs_trie_walk_nodes(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
			u64 root_addr, sfs_trie_node_fn cb, void *ud)
{
	return trie_dfs(dev, read, c, root_addr, (const u8 *)"", 0, 0, NULL,
			cb, ud);
}
