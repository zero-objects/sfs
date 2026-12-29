/* SPDX-License-Identifier: GPL-2.0 */
/* What the test programs of the harness share. */
#ifndef _SFS_TEST_H
#define _SFS_TEST_H

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sfs_ct.h"

/* The programs are one file each. */
static int g_fail;

#define CHECK(cond, ...) do { \
	if (!(cond)) { \
		printf("  FAIL %s:%d: ", __FILE__, __LINE__); \
		printf(__VA_ARGS__); \
		printf("\n"); \
		g_fail = 1; \
	} \
} while (0)

static inline int test_result(const char *name)
{
	printf("== %s: %s ==\n", name, g_fail ? "FAIL" : "PASS");
	return g_fail ? 1 : 0;
}

/* xorshift64*: the same sequence for the same seed everywhere. */
static inline u64 test_rng(u64 *state)
{
	u64 x = *state;

	x ^= x >> 12;
	x ^= x << 25;
	x ^= x >> 27;
	*state = x;
	return x * 0x2545F4914F6CDD1DULL;
}

/* The version `sfs-cat --version` and a commit know a content by. */
static inline u64 content_version(const struct sfs_record *rec)
{
	u64 v = 0;
	u32 i;

	for (i = 0; rec->content.present && i < rec->content.nfrags; i++)
		if (rec->content.frags[i].version > v)
			v = rec->content.frags[i].version;
	return v;
}

/* Number of tail blocks. */
static inline u32 tail_blocks(struct ct *c)
{
	struct sfs_evlist l = { 0 };
	u32 n;

	if (sfs_evict_scan(c, ct_read_direct, c->fa.cap,
			   c->hdr.wal_region_offset ? c->hdr.wal_region_offset
						    : c->size, 0, &l, NULL, NULL))
		return ~0u;
	n = l.n;
	sfs_evlist_free(&l);
	return n;
}

#endif /* _SFS_TEST_H */
