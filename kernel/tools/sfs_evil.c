// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_evil — containers with valid seals and a content no writer produces.
 *
 * Who has the key can write anything, and a mounted container is input: the
 * readers have to end with an error on it, without a hang, a crash or a read
 * past a buffer.
 *
 *   sfs_evil craft <mode> <out>        one container, for a mount in the VM
 *   sfs_evil check <dir>               all modes, read with the code of the
 *                                      module; 20 seconds for each
 *   sfs_evil mutate <container> <n>    n changes of the plaintext of its
 *                                      records and catalog nodes, one at a
 *                                      time, through the parsers (build with
 *                                      SAN=1 to see reads past a buffer)
 *
 * Modes: cycle    a catalog node that is its own child
 *        dag      40 levels of nodes with 256 references each to the next
 *        deep     a chain of 1500 nodes
 *        prefix   a node whose prefix is longer than any key
 *        fexp     a record with fragments of 2^200 bytes
 *        frags    a record with more fragments than bytes
 *        short    a record that ends in the middle of a field
 *        binding  a record whose names are cut off
 */
#include <signal.h>
#include <unistd.h>

#include "sfs_test.h"

static void die(const char *what, int err)
{
	fprintf(stderr, "sfs_evil: %s: %d\n", what, err);
	exit(1);
}

static u64 take(struct ct *c, u64 len)
{
	u64 addr = c->cow.alloc(c, len);

	if (!addr)
		die("alloc", -ENOSPC);
	return addr;
}

/* Primary and backup of a node with this payload. */
static void put_node(struct ct *c, u64 addr, u8 kind, const u8 *payload,
		     u32 len)
{
	u8 blk[SFS_TRIE_NODE_SIZE];
	int i, err = 0;

	for (i = 0; i < 2 && !err; i++) {
		u64 at = addr + (u64)i * SFS_BASE_BLOCK;

		err = sfs_enc_trie_node(&c->crypto, blk, at, kind, payload,
					len);
		if (!err)
			err = ct_write(c, at, blk, sizeof(blk));
	}
	if (err)
		die("node", err);
}

static void put_internal(struct ct *c, u64 addr, const u64 *children,
			 const u8 *prefix, u32 prefix_len, u32 claimed)
{
	u8 p[SFS_TRIE_NODE_SIZE] = { 0 };
	u32 i, len = SFS_TRIE_INT_PAYLOAD_LEN;

	for (i = 0; i < SFS_TRIE_INT_FANOUT; i++)
		sfs_put64(p + SFS_TRIE_INT_CHILDREN_OFF + i * 8, children[i]);
	if (claimed) {
		sfs_put16(p + len, (u16)claimed);
		memcpy(p + len + 2, prefix, prefix_len);
		len += 2 + prefix_len;
	}
	put_node(c, addr, SFS_TRIE_KIND_INTERNAL, p, len);
}

/* A record of one file as encoded bytes. */
static u8 *plain_record(u32 *len)
{
	static struct sfs_frag frag = {
		.version = 65536, .addr = 0x4000, .len = 100,
		.suite = SFS_CIPHER_NONE,
	};
	static const u8 vv[] = { 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 };
	struct sfs_record r = {
		.form = SFS_REC_FORM_V14, .written_commit = 2,
		.written_number = 1,
		.content = {
			.present = 1, .fragsize_exp = 12, .last_frag_len = 100,
			.nfrags = 1, .frags = &frag, .vv = vv,
			.vv_len = sizeof(vv),
		},
	};
	struct sfs_names names = { 0 };
	u8 *binding = NULL, *out = NULL;
	int err;

	memset(frag.mac, 0x33, sizeof(frag.mac));
	memset(r.uuid, 0xe1, sizeof(r.uuid));
	err = sfs_names_add(&names, sfs_root_parent, (const u8 *)"evil", 4);
	if (!err)
		err = sfs_binding_encode(&names, NULL, 0, 0, &binding,
					 &r.binding_len);
	r.binding = binding;
	if (!err)
		err = sfs_record_encode(&r, &out, len);
	if (err)
		die("record", err);
	sfs_names_free(&names);
	sfs_free(binding);
	return out;
}

/* Seal `rec` with a right crc as the head of /evil. */
static void put_record(struct ct *c, u8 *rec, u32 len)
{
	u8 uuid[16], *env = malloc(len + SFS_REC_ENV_OVERHEAD);
	u64 addr = take(c, len + SFS_REC_ENV_OVERHEAD);
	u32 total;
	int err;

	memset(uuid, 0xe1, sizeof(uuid));
	sfs_put32(rec + len - 4, sfs_crc32(rec, len - 4));
	err = sfs_enc_record_seal(&c->crypto, env, addr, rec, len, &total);
	if (!err)
		err = ct_write(c, addr, env, total);
	if (!err)
		err = ct_put_head(c, uuid, addr);
	if (!err)
		err = ct_put_key(c, "/evil", uuid);
	if (err)
		die("record", err);
	free(env);
}

/* Offset of the one place where `what` is in `rec`. */
static u32 find(const u8 *rec, u32 len, const void *what, u32 n)
{
	const u8 *at = memmem(rec, len, what, n);

	if (!at || memmem(at + 1, len - (u32)(at + 1 - rec), what, n))
		die("field of the record", -ENOENT);
	return (u32)(at - rec);
}

static void craft(const char *mode, const char *path)
{
	static const struct ct_new plain = {
		.content_cipher = SFS_CIPHER_NONE,
	};
	u64 children[SFS_TRIE_INT_FANOUT] = { 0 };
	struct ct c;
	u64 at, next;
	u32 len, i, k;
	u8 *rec;
	int err;

	err = ct_create(path, 32ull << 20, &plain);
	if (!err)
		err = ct_open(&c, path, CT_RW, NULL);
	if (err)
		die(path, err);
	ct_begin(&c);
	if (strcmp(mode, "cycle") == 0) {
		at = take(&c, SFS_TRIE_PAIR_SIZE);
		for (i = 0; i < SFS_TRIE_INT_FANOUT; i++)
			children[i] = at;
		put_internal(&c, at, children, NULL, 0, 0);
		c.key_root = at;
	} else if (strcmp(mode, "dag") == 0 || strcmp(mode, "deep") == 0) {
		int wide = strcmp(mode, "dag") == 0;

		for (k = 0, next = 0; k < (wide ? 40u : 1500u); k++) {
			at = take(&c, SFS_TRIE_PAIR_SIZE);
			for (i = 0; i < SFS_TRIE_INT_FANOUT; i++)
				children[i] = wide || i == '/' ? next : 0;
			put_internal(&c, at, children, NULL, 0, 0);
			next = at;
		}
		c.key_root = next;
	} else if (strcmp(mode, "prefix") == 0) {
		u8 prefix[64];

		memset(prefix, '/', sizeof(prefix));
		at = take(&c, SFS_TRIE_PAIR_SIZE);
		put_internal(&c, at, children, prefix, sizeof(prefix), 60000);
		c.key_root = at;
	} else {
		rec = plain_record(&len);
		if (strcmp(mode, "fexp") == 0) {
			/* exp u8 ‖ last length u32 ‖ count u32 */
			static const u8 geometry[] = {
				12, 100, 0, 0, 0,
			};

			rec[find(rec, len, geometry, sizeof(geometry))] = 200;
		} else if (strcmp(mode, "frags") == 0) {
			static const u8 geometry[] = {
				12, 100, 0, 0, 0,
			};
			u32 off = find(rec, len, geometry, sizeof(geometry));

			sfs_put32(rec + off + 5, 0x7fffffff);
		} else if (strcmp(mode, "short") == 0) {
			len -= 30;
		} else if (strcmp(mode, "binding") == 0) {
			u32 off = find(rec, len, "evil", 4);

			sfs_put16(rec + off - 2, 40000);
		} else {
			fprintf(stderr, "no mode '%s'\n", mode);
			exit(2);
		}
		put_record(&c, rec, len);
		sfs_free(rec);
	}
	err = ct_commit(&c);
	if (err)
		die("commit", err);
	ct_close(&c);
}

/* ── Reading them ───────────────────────────────────────────────────────── */

static const char *g_what = "";

static void too_long(int sig)
{
	(void)sig;
	dprintf(2, "  FAIL: %s does not end\n", g_what);
	_exit(1);
}

static int count_cb(void *ud, const u8 *k, u32 kl, const u8 *v, u32 vl)
{
	(void)k; (void)kl; (void)v; (void)vl;
	(*(u64 *)ud)++;
	return 0;
}

static void check(const char *dir)
{
	static const char *const modes[] = {
		"cycle", "dag", "deep", "prefix", "fexp", "frags", "short",
		"binding",
	};
	char path[512];
	u32 i;

	signal(SIGALRM, too_long);
	for (i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
		struct sfs_record rec;
		struct ct c;
		u64 n = 0, head;
		u8 uuid[16];
		int scan, look, all, err;

		g_what = modes[i];
		snprintf(path, sizeof(path), "%s/evil-%s.sfs", dir, modes[i]);
		craft(modes[i], path);
		alarm(20);
		err = ct_open(&c, path, CT_RO, NULL);
		CHECK(err == 0, "%s: open: %d", modes[i], err);
		if (err)
			continue;
		scan = sfs_trie_scan(&c, ct_read_block, &c.crypto,
				     c.hdr.key_root, (const u8 *)"/", 1,
				     count_cb, &n);
		look = ct_uuid(&c, "/evil", uuid);
		if (!look) {
			look = ct_record_of(&c, "/evil", &head, &rec);
			if (!look)
				sfs_record_free(&rec);
		}
		all = ct_check(&c);
		alarm(0);
		CHECK(look != 0, "%s: /evil is there", modes[i]);
		/* A chain that long is allowed: it only has to end. */
		CHECK(all != 0 || strcmp(modes[i], "deep") == 0,
		      "%s: nothing found", modes[i]);
		printf("  %s: list %d, lookup %d, check %d\n", modes[i], scan,
		       look, all);
		ct_close(&c);
	}
}

/* ── Mutated plaintexts ─────────────────────────────────────────────────── */

static u64 g_rng = 88172645463325252ull;

/* Change `p` (room for `cap` bytes); returns the new length. */
static u32 mutate(u8 *p, u32 len, u32 cap)
{
	static const u8 bytes[] = { 0, 1, 2, 0x7f, 0x80, 0xfe, 0xff };
	u32 n = 1 + (u32)(test_rng(&g_rng) % 4), at;

	while (n--) {
		at = (u32)(test_rng(&g_rng) % len);
		switch (test_rng(&g_rng) % 5) {
		case 0:
			p[at] ^= (u8)(1u << (test_rng(&g_rng) % 8));
			break;
		case 1:
			p[at] = bytes[test_rng(&g_rng) % sizeof(bytes)];
			break;
		case 2:
			if (at + 4 <= len)
				sfs_put32(p + at, (u32)test_rng(&g_rng));
			break;
		case 3:		/* shorter */
			len -= (u32)(test_rng(&g_rng) % (len - len / 2));
			break;
		default:	/* longer */
			at = (u32)(test_rng(&g_rng) % 64);
			if (len + at <= cap) {
				memset(p + len, 0, at);
				len += at;
			}
		}
	}
	return len;
}

struct addrs {
	u64 v[4096];
	u32 n;
};

static int addr_cb(void *ud, const u8 *k, u32 kl, const u8 *v, u32 vl)
{
	struct addrs *a = ud;

	(void)k; (void)kl;
	if (vl == 8 && a->n < 4096)
		a->v[a->n++] = sfs_le64(v);
	return 0;
}

static int node_cb(void *ud, u64 addr, int is_leaf)
{
	struct addrs *a = ud;

	(void)is_leaf;
	if (a->n < 4096)
		a->v[a->n++] = addr;
	return 0;
}

struct mem_node {
	u64 addr;
	u8 blk[2][SFS_BASE_BLOCK];
};

static int mem_read(void *dev, u64 addr, u8 *buf)
{
	struct mem_node *m = dev;

	if (addr != m->addr && addr != m->addr + SFS_BASE_BLOCK)
		return -EIO;
	memcpy(buf, m->blk[addr != m->addr], SFS_BASE_BLOCK);
	return 0;
}

static u64 mutate_record(struct ct *c, u64 addr)
{
	struct sfs_record rec, bad;
	struct sfs_names names = { 0 };
	u8 *plain = NULL, *buf, *env;
	u32 len, total;
	u64 parsed = 0;

	if (ct_record(c, addr, &rec))
		return 0;
	if (sfs_record_encode(&rec, &plain, &len))
		die("encode", -EINVAL);
	buf = malloc(len + 256);
	env = malloc(len + 256 + SFS_REC_ENV_OVERHEAD);
	memcpy(buf, plain, len);
	len = mutate(buf, len, len + 256);
	if (len >= 4 && test_rng(&g_rng) % 8)
		sfs_put32(buf + len - 4, sfs_crc32(buf, len - 4));
	if (sfs_enc_record_seal(&c->crypto, env, addr, buf, len, &total))
		die("seal", -EINVAL);
	/* Signatures would stop nearly all of them. */
	if (sfs_record_parse_noverify(&c->crypto, env, total, addr, &bad) ==
	    0) {
		u8 *again = NULL;
		u32 again_len;

		parsed++;
		(void)sfs_record_size(&bad);
		if (bad.binding)
			(void)sfs_names_from(&names, bad.binding);
		sfs_names_free(&names);
		if (sfs_record_encode(&bad, &again, &again_len) == 0)
			sfs_free(again);
		sfs_record_free(&bad);
	}
	free(env);
	free(buf);
	sfs_free(plain);
	sfs_record_free(&rec);
	return parsed;
}

static u64 mutate_node(struct ct *c, u64 addr)
{
	static struct sfs_trie_node nd, bad;
	static struct mem_node m;
	u8 blk[SFS_BASE_BLOCK], payload[SFS_TRIE_NODE_SIZE], key[64], val[32];
	u32 len, i, vlen, max = SFS_TRIE_NODE_SIZE - 20 - SFS_GCM_TAG_LEN;
	u64 n = 0;
	u8 kind;

	if (sfs_trie_read_node(c, ct_read_block, &c->crypto, addr, blk, &nd))
		die("node", -EUCLEAN);
	memcpy(payload, nd.payload, sizeof(payload));
	len = mutate(payload, nd.payload_len, max);
	kind = nd.kind;
	if (test_rng(&g_rng) % 16 == 0)
		kind = (u8)(test_rng(&g_rng) % 4);
	m.addr = addr;
	for (i = 0; i < 2; i++)
		if (sfs_enc_trie_node(&c->crypto, m.blk[i],
				      addr + (u64)i * SFS_BASE_BLOCK, kind,
				      payload, len))
			die("seal", -EINVAL);
	if (sfs_trie_read_node(&m, mem_read, &c->crypto, addr, blk, &bad))
		return 0;
	/* Children are out of reach of mem_read, or lead back to it. */
	(void)sfs_trie_scan(&m, mem_read, &c->crypto, addr, (const u8 *)"", 0,
			    count_cb, &n);
	for (i = 0; i < 4; i++) {
		sfs_put64(key + 0, test_rng(&g_rng));
		key[0] = i & 1 ? '/' : key[0];
		(void)sfs_trie_lookup(&m, mem_read, &c->crypto, addr, key,
				      (u32)(test_rng(&g_rng) % 9), val, &vlen);
	}
	return 1;
}

static void mutate_all(const char *path, u64 rounds)
{
	static struct addrs recs, nodes;
	u64 i, r = 0, n = 0;
	struct ct c;

	if (ct_open(&c, path, CT_RO, NULL))
		exit(1);
	if (sfs_trie_scan(&c, ct_read_block, &c.crypto, c.hdr.id_root,
			  (const u8 *)"", 0, addr_cb, &recs) ||
	    sfs_trie_walk_nodes(&c, ct_read_block, &c.crypto, c.hdr.key_root,
				node_cb, &nodes) ||
	    sfs_trie_walk_nodes(&c, ct_read_block, &c.crypto, c.hdr.id_root,
				node_cb, &nodes))
		die("catalogs", -EUCLEAN);
	signal(SIGALRM, too_long);
	g_what = "a mutated container";
	alarm(600);
	for (i = 0; i < rounds; i++) {
		r += mutate_record(&c, recs.v[test_rng(&g_rng) % recs.n]);
		n += mutate_node(&c, nodes.v[test_rng(&g_rng) % nodes.n]);
	}
	alarm(0);
	printf("  %llu mutations each: %llu records and %llu nodes were "
	       "still read\n", (unsigned long long)rounds,
	       (unsigned long long)r, (unsigned long long)n);
	ct_close(&c);
}

int main(int argc, char **argv)
{
	if (argc == 4 && strcmp(argv[1], "craft") == 0) {
		craft(argv[2], argv[3]);
		return 0;
	}
	if (argc == 3 && strcmp(argv[1], "check") == 0)
		check(argv[2]);
	else if (argc == 4 && strcmp(argv[1], "mutate") == 0)
		mutate_all(argv[2], strtoull(argv[3], NULL, 0));
	else {
		fprintf(stderr, "usage: %s craft <mode> <out> | check <dir> | "
			"mutate <container> <n>\n", argv[0]);
		return 2;
	}
	return test_result("evil");
}
