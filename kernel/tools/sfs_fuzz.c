// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_fuzz — random operations on a container and on the model of sfs_mut.
 *
 * What is checked at every publish is described in sfs_mut.h. Next to the
 * operations of a file system in a small tree of directories (create, write,
 * truncate, extend, link, rename of files and of whole directories, unlink,
 * rmdir, mkdir, symlink, chmod) the sequence has remounts, power cuts after a
 * random number of writes, retention with a clock ahead of time or a limit for
 * the size of the history, defragmentation and discard.
 *
 * The same seed gives the same operations. Record nonces and uuids are random,
 * so addresses can differ between two runs with one seed; the trace printed on
 * a failure is a script for `sfs_mut --script`, apart from the lines "crash",
 * "reopen" and "evict", which it understands too.
 *
 * Usage: sfs_fuzz <container> <seed> <operations> [--sign-seed HEX]
 *                 [--grow MIB] [--manifest FILE] [--expect FILE]
 */
#include <stdarg.h>

#include "sfs_mut.h"
#include "sfs_test.h"

static u64 g_rng;

static u32 rnd(u32 n)
{
	return n ? (u32)(test_rng(&g_rng) % n) : 0;
}

static char **g_trace;
static size_t g_trace_n, g_trace_cap;

static void trace(const char *fmt, ...)
{
	char line[2 * SFS_MUT_MAXPATH + 64];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	if (g_trace_n == g_trace_cap) {
		g_trace_cap = g_trace_cap ? g_trace_cap * 2 : 1024;
		g_trace = realloc(g_trace, g_trace_cap * sizeof(*g_trace));
		if (!g_trace)
			abort();
	}
	g_trace[g_trace_n++] = strdup(line);
}

/* A random name of a unit of `kind` (-1: any); NULL if there is none. */
static const char *pick(struct sfs_mut *m, int kind)
{
	u32 i, n = 0, k;

	for (i = 0; i < m->nunits; i++)
		if (kind < 0 || (int)m->units[i]->kind == kind)
			n += m->units[i]->nnames;
	k = rnd(n);
	for (i = 0; n && i < m->nunits; i++) {
		if (kind >= 0 && (int)m->units[i]->kind != kind)
			continue;
		if (k < m->units[i]->nnames)
			return m->units[i]->names[k];
		k -= m->units[i]->nnames;
	}
	return NULL;
}

/* A name in a random directory: new, or now and then one that is in use. */
static void new_name(struct sfs_mut *m, char out[SFS_MUT_MAXPATH])
{
	const char *dir = rnd(4) ? pick(m, SFS_MK_DIR) : NULL;

	if (!dir || strlen(dir) > SFS_MUT_MAXPATH - 80)
		dir = "";
	switch (rnd(12)) {
	case 0:		/* long, so that catalog nodes get long prefixes */
		snprintf(out, SFS_MUT_MAXPATH,
			 "%s/a-rather-long-common-beginning-of-a-name-%u", dir,
			 rnd(40));
		break;
	case 1:
		snprintf(out, SFS_MUT_MAXPATH, "%s/n", dir);
		break;
	default:
		snprintf(out, SFS_MUT_MAXPATH, "%s/n%u", dir, rnd(400));
	}
}

/* Sizes around the bounds of a block and a fragment, and any other. */
static u32 some_len(u32 max)
{
	static const u32 bounds[] = {
		0, 1, 15, 16, 17, 4095, 4096, 4097, 8192, 65535, 65536, 65537,
	};
	u32 v;

	if (rnd(4) == 0) {
		v = bounds[rnd(sizeof(bounds) / sizeof(bounds[0]))];
		return v < max ? v : max;
	}
	return rnd(rnd(3) ? max / 8 + 1 : max + 1);
}

#define MAXLEN 120000u

/* What a file system may answer to an operation. */
static int is_answer(int err)
{
	return err == -EEXIST || err == -ENOENT || err == -ENOTDIR ||
	       err == -EISDIR || err == -ENOTEMPTY || err == -EINVAL ||
	       err == -ENAMETOOLONG || err == -EPERM;
}

static int one_operation(struct sfs_mut *m)
{
	char to[SFS_MUT_MAXPATH], from[SFS_MUT_MAXPATH];
	const char *p;
	u32 choice = rnd(100), a, b, s = rnd(256);
	struct sfs_mut_unit *u;

	new_name(m, to);
	if (choice < 18) {
		a = some_len(MAXLEN);
		trace("create %s %u %u", to, a, s);
		return sfs_mut_create(m, to, a, s);
	}
	if (choice < 26) {
		trace("mkdir %s", to);
		return sfs_mut_mkdir(m, to);
	}
	if (choice < 29) {
		p = pick(m, -1);
		trace("symlink %s %s", to, p ? p : "/nowhere");
		return sfs_mut_symlink(m, to, p ? p : "/nowhere");
	}

	p = pick(m, choice < 62 ? (int)SFS_MK_FILE : -1);
	if (!p)
		return 0;
	/* The operation can move the names the pointer is one of. */
	snprintf(from, sizeof(from), "%s", p);
	u = sfs_mut_find(m, from);
	if (choice < 46) {
		a = rnd(4) ? some_len((u32)u->len) : some_len((u32)u->len +
							      70000);
		b = 1 + some_len(30000);
		trace("write %s %u %u %u", from, a, b, s);
		return sfs_mut_write(m, from, a, b, s);
	}
	if (choice < 54) {
		a = some_len((u32)u->len);
		trace("truncate %s %u", from, a);
		return sfs_mut_truncate(m, from, a);
	}
	if (choice < 62) {
		a = (u32)u->len + 1 + some_len(60000);
		trace("extend %s %u", from, a);
		return sfs_mut_extend(m, from, a);
	}
	if (choice < 74) {
		/* Now and then onto something that exists. */
		if (rnd(5) == 0 && (p = pick(m, -1)) != NULL)
			snprintf(to, sizeof(to), "%s", p);
		trace("rename %s %s", from, to);
		return sfs_mut_rename(m, from, to);
	}
	if (choice < 80) {
		trace("link %s %s", from, to);
		return sfs_mut_link(m, from, to);
	}
	if (choice < 93) {
		trace("unlink %s", from);
		return sfs_mut_unlink(m, from);
	}
	a = 0400 | rnd(0400);
	trace("chmod %s %o", from, a);
	return sfs_mut_chmod(m, from, a);
}

/* Something a mount does besides its operations. */
static int one_event(struct sfs_mut *m)
{
	u64 bytes = 0;
	u32 a, b;
	int err;

	switch (rnd(8)) {
	case 0:
		trace("reopen");
		return sfs_mut_reopen(m);
	case 1:
	case 2:
	case 3:
		/* A commit of a few operations has 10 to 60 writes; a larger
		 * number lets it end. */
		a = rnd(70);
		trace("crash %u", a);
		return sfs_mut_crash(m, a);
	case 4:
		trace("publish");
		err = sfs_mut_publish(m);
		if (err)
			return err;
		if (rnd(2)) {
			trace("defrag");
			return sfs_mut_defrag(m, NULL);
		}
		a = (u32)(m->c.fa.cap - m->c.fa.frontier) + (65536u << rnd(9));
		trace("sink %u", a);
		return sfs_mut_sink(m, a, NULL);
	case 5:
	case 6: {
		static const u32 ages[] = {
			0, 3600, 86400, 40 * 86400, 800 * 86400u,
		};

		trace("publish");
		err = sfs_mut_publish(m);
		if (err)
			return err;
		a = ages[rnd(5)];
		b = rnd(3) ? 0 : 65536u << rnd(6);
		trace("evict %u %u", a, b);
		return sfs_mut_evict(m, a, b);
	}
	default:
		trace("publish");
		err = sfs_mut_publish(m);
		if (err)
			return err;
		trace("trim");
		return sfs_mut_trim(m, &bytes);
	}
}

/* No room for a commit: what a mount would do is to give history up. */
static int make_room(struct sfs_mut *m)
{
	int err;

	/* The window is open; the retention works on what is committed. */
	trace("# no space: history is dropped");
	err = sfs_mut_evict(m, 100000ull * 86400, 1);
	return err ? err : sfs_mut_publish(m);
}

int main(int argc, char **argv)
{
	const char *seed = NULL, *manifest = NULL, *expect = NULL;
	u64 grow = 96, n, i, no_space = 0;
	struct sfs_mut m;
	size_t t;
	int k, err;

	if (argc < 4) {
		fprintf(stderr, "usage: %s <container> <seed> <operations> "
			"[--sign-seed HEX] [--grow MIB] [--manifest FILE] "
			"[--expect FILE]\n", argv[0]);
		return 2;
	}
	/* Neighbouring seeds should not begin alike. */
	g_rng = (strtoull(argv[2], NULL, 0) + 1) * 0x9E3779B97F4A7C15ULL;
	n = strtoull(argv[3], NULL, 0);
	for (k = 4; k + 1 < argc; k += 2) {
		if (strcmp(argv[k], "--sign-seed") == 0) {
			seed = argv[k + 1];
		} else if (strcmp(argv[k], "--grow") == 0) {
			grow = strtoull(argv[k + 1], NULL, 10);
		} else if (strcmp(argv[k], "--manifest") == 0) {
			manifest = argv[k + 1];
		} else if (strcmp(argv[k], "--expect") == 0) {
			expect = argv[k + 1];
		} else {
			fprintf(stderr, "unknown option %s\n", argv[k]);
			return 2;
		}
	}
	err = sfs_mut_open(&m, argv[1], grow, seed);
	if (err) {
		fprintf(stderr, "%s: %d\n", argv[1], err);
		return 1;
	}
	for (i = 0; i < n && !m.fail; i++) {
		err = one_operation(&m);
		if (is_answer(err))
			err = 0;
		if (!err && rnd(8) == 0) {
			trace("publish");
			err = sfs_mut_publish(&m);
		}
		if (!err && rnd(40) == 0)
			err = one_event(&m);
		if (err == -ENOSPC) {
			no_space++;
			err = make_room(&m);
		}
		if (err) {
			fprintf(stderr, "operation %llu: %d\n",
				(unsigned long long)i, err);
			m.fail = 1;
		}
	}
	if (!m.fail && (err = sfs_mut_publish(&m)) != 0) {
		fprintf(stderr, "last commit: %d\n", err);
		m.fail = 1;
	}
	if (!m.fail && (err = sfs_mut_reopen(&m)) != 0) {
		fprintf(stderr, "last remount: %d\n", err);
		m.fail = 1;
	}
	if (!m.fail && manifest && sfs_mut_emit_manifest(&m, manifest))
		m.fail = 1;
	if (!m.fail && expect && sfs_mut_emit_expect(&m, expect))
		m.fail = 1;

	if (m.fail) {
		fprintf(stderr, "== operations (seed %s) ==\n", argv[2]);
		for (t = 0; t < g_trace_n; t++)
			fprintf(stderr, "%s\n", g_trace[t]);
	}
	printf("== sfs_fuzz seed %s: %s; %llu commits, %llu crashes, %llu "
	       "slots put back, %llu times no space, %u units ==\n", argv[2],
	       m.fail ? "FAIL" : "PASS", (unsigned long long)m.publishes,
	       (unsigned long long)m.crashes, (unsigned long long)m.undone,
	       (unsigned long long)no_space, m.nunits);
	k = m.fail;
	sfs_mut_close(&m);
	for (t = 0; t < g_trace_n; t++)
		free(g_trace[t]);
	free(g_trace);
	return k ? 1 : 0;
}
