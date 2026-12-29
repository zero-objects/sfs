// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_alloctest — where the free space of a container begins and ends.
 *
 * golden-history has a tail with history. The bounds found at open must be
 * those of a Rust open (#live_hwm, #tail_low in the manifest), also without the
 * hint in the header; the allocator must not go beyond them; and a commit must
 * leave the tail as it is, byte by byte.
 *
 * Usage: sfs_alloctest <container> <manifest>   (changed in place)
 */
#include <unistd.h>

#include "sfs_test.h"

static u64 anchor(const char *manifest, const char *name)
{
	char line[8192], key[64];
	unsigned long long v = 0, x;
	FILE *f = fopen(manifest, "r");

	while (f && fgets(line, sizeof(line), f))
		if (sscanf(line, "#%63s\t%llu", key, &x) == 2 &&
		    strcmp(key, name) == 0)
			v = x;
	if (f)
		fclose(f);
	CHECK(v != 0, "%s has no #%s", manifest, name);
	return v;
}

/* A pack block is free with its last part, also when the parts die in several
 * mounts; no byte in use counts as dead (alloc.rs has the same test). */
static void parts(void)
{
	u64 base = 16 * SFS_BASE_BLOCK, a[3], b, end;
	struct sfs_falloc f, g;
	u32 i;

	sfs_falloc_init(&f, base, 64 * SFS_BASE_BLOCK);
	sfs_falloc_begin(&f);
	for (i = 0; i < 3; i++)
		a[i] = sfs_falloc_alloc_packed(&f, 1000, SFS_PACK_CONTENT);
	b = sfs_falloc_alloc_packed(&f, 2000, SFS_PACK_CONTENT);
	CHECK(a[0] == base && a[2] == base + 2000 && b == base + SFS_BASE_BLOCK,
	      "places in the pack blocks");
	sfs_falloc_publish(&f);

	sfs_falloc_begin(&f);
	sfs_falloc_retire_block(&f, a[1], 1000);
	CHECK(f.dead.n == 1, "free before the commit");
	sfs_falloc_abort(&f);
	sfs_falloc_begin(&f);
	sfs_falloc_retire_block(&f, a[0], 1000);
	sfs_falloc_retire_block(&f, a[1], 1000);
	sfs_falloc_publish(&f);
	CHECK(sfs_falloc_free_bytes(&f, SFS_FREG_LIVE) == 0,
	      "a block with a part in use is free");

	/* The next mount takes the parts over. */
	sfs_falloc_init(&g, f.frontier, f.cap);
	for (i = 0; i < f.dead.n; i++)
		sfs_falloc_adopt(&g, f.dead.v[i].addr, f.dead.v[i].len);
	sfs_falloc_begin(&g);
	sfs_falloc_retire_block(&g, a[2], 1000);
	sfs_falloc_publish(&g);
	CHECK(sfs_falloc_free_bytes(&g, SFS_FREG_LIVE) == SFS_BASE_BLOCK &&
	      g.dead.n == 0, "the block did not come back");
	sfs_falloc_begin(&g);
	CHECK(sfs_falloc_alloc(&g, 1, SFS_FREG_LIVE) == base, "another block");
	sfs_falloc_abort(&g);

	/* An extent over whole blocks with a part at each end. */
	sfs_falloc_destroy(&g);
	end = base + 4 * SFS_BASE_BLOCK;
	sfs_falloc_init(&g, end, 64 * SFS_BASE_BLOCK);
	sfs_falloc_adopt(&g, base + 100, 3 * SFS_BASE_BLOCK);
	CHECK(sfs_falloc_free_bytes(&g, SFS_FREG_LIVE) == 2 * SFS_BASE_BLOCK &&
	      g.dead.n == 2, "ends of an extent");
	sfs_falloc_adopt(&g, base, 100);
	sfs_falloc_adopt(&g, base + 3 * SFS_BASE_BLOCK + 100,
			 SFS_BASE_BLOCK - 100);
	CHECK(sfs_falloc_free_bytes(&g, SFS_FREG_LIVE) == 4 * SFS_BASE_BLOCK &&
	      g.dead.n == 0, "the rest of both ends");
	sfs_falloc_destroy(&g);
	sfs_falloc_destroy(&f);
}

/* Small files that are removed give whole blocks back, though their metadata
 * stay (alloc.rs has the same test). */
static void kinds(void)
{
	u64 base = 16 * SFS_BASE_BLOCK, c[12], m[12];
	struct sfs_falloc f;
	u32 i;

	sfs_falloc_init(&f, base, 64 * SFS_BASE_BLOCK);
	sfs_falloc_begin(&f);
	for (i = 0; i < 12; i++) {
		c[i] = sfs_falloc_alloc_packed(&f, 3000, SFS_PACK_CONTENT);
		m[i] = sfs_falloc_alloc_packed(&f, 200, SFS_PACK_META);
	}
	sfs_falloc_publish(&f);
	CHECK(f.frontier == base + 13 * SFS_BASE_BLOCK && m[1] == m[0] + 200,
	      "one block for the metadata");
	sfs_falloc_begin(&f);
	for (i = 0; i < 12; i++)
		sfs_falloc_retire_block(&f, c[i], 3000);
	sfs_falloc_publish(&f);
	CHECK(sfs_falloc_free_bytes(&f, SFS_FREG_LIVE) == 11 * SFS_BASE_BLOCK,
	      "blocks of removed content");
	sfs_falloc_close_packs(&f);
	sfs_falloc_begin(&f);
	CHECK(sfs_falloc_alloc_packed(&f, 10, SFS_PACK_META) %
	      SFS_BASE_BLOCK == 0, "a closed block goes on");
	sfs_falloc_abort(&f);
	sfs_falloc_destroy(&f);
}

int main(int argc, char **argv)
{
	u64 tail_low, hwm, room, len, a, b, forward = 0;
	u8 *before, *after, blk[SFS_BASE_BLOCK];
	struct sfs_evlist l = { 0 };
	struct sfs_tail_io io;
	struct sfs_header h;
	struct ct c;
	u32 undone = 0, i;
	int err;

	if (argc != 3) {
		fprintf(stderr, "usage: %s <container> <manifest>\n", argv[0]);
		return 2;
	}
	parts();
	kinds();
	tail_low = anchor(argv[2], "tail_low");
	hwm = anchor(argv[2], "live_hwm");
	err = ct_open(&c, argv[1], CT_RW, NULL);
	if (err)
		return 1;
	CHECK(c.fa.frontier == hwm, "the forward region ends at %llu, in Rust "
	      "at %llu", (unsigned long long)c.fa.frontier,
	      (unsigned long long)hwm);
	CHECK(c.fa.cap == tail_low, "the tail begins at %llu, in Rust at %llu",
	      (unsigned long long)c.fa.cap, (unsigned long long)tail_low);
	CHECK(tail_low < c.size, "no history");

	/* Without the hint the whole space has to be searched. */
	h = c.hdr;
	h.tail_low = 0;
	io = (struct sfs_tail_io){ .dev = &c, .read = ct_read_direct };
	err = sfs_tail_recover(&io, &h, h.frontier, c.size, &l, &a, &undone);
	CHECK(err == 0 && a == tail_low && undone == 0,
	      "search: %d, the tail begins at %llu", err,
	      (unsigned long long)a);

	/* Up to the tail, and not one block into it. */
	len = c.size - tail_low;
	before = malloc(len);
	after = malloc(len);
	CHECK(pread(c.fd, before, len, (off_t)tail_low) == (ssize_t)len,
	      "read of the tail");
	ct_begin(&c);
	room = c.fa.cap - c.fa.frontier;
	CHECK(sfs_falloc_alloc(&c.fa, room + 1, SFS_FREG_LIVE) == 0,
	      "more than there is");
	a = sfs_falloc_alloc(&c.fa, room, SFS_FREG_LIVE);
	CHECK(a == hwm, "all there is: %llu", (unsigned long long)a);
	/* What is left are the gaps: in the forward region those Rust put on the
	 * list when it closed, in the tail those between two blocks. */
	while ((b = sfs_falloc_alloc(&c.fa, 1, SFS_FREG_LIVE)) != 0) {
		forward += SFS_BASE_BLOCK;
		CHECK(b >= SFS_DATA_REGION_START && b < hwm,
		      "a gap at %llu", (unsigned long long)b);
	}
	CHECK(c.space_listed || forward == 0, "gaps without a list");
	/* Two free neighbours of both forward regions are one gap. */
	CHECK(room >= 2 * SFS_BASE_BLOCK &&
	      sfs_falloc_free(&c.fa, a, SFS_BASE_BLOCK, SFS_FREG_HEAD) == 0 &&
	      sfs_falloc_free(&c.fa, a + SFS_BASE_BLOCK, SFS_BASE_BLOCK,
			      SFS_FREG_LIVE) == 0 &&
	      sfs_falloc_alloc(&c.fa, 2 * SFS_BASE_BLOCK, SFS_FREG_HEAD) == a &&
	      sfs_falloc_alloc(&c.fa, 1, SFS_FREG_LIVE) == 0,
	      "two neighbours are no gap");
	while ((b = sfs_falloc_alloc_tail(&c.fa, 1)) != 0) {
		CHECK(b >= tail_low && b < c.size, "a tail block at %llu",
		      (unsigned long long)b);
		for (i = 0; i < l.n; i++)
			CHECK(b + SFS_BASE_BLOCK <= l.v[i].addr ||
			      b >= l.v[i].addr + l.v[i].total,
			      "history at %llu given away",
			      (unsigned long long)b);
	}
	sfs_evlist_free(&l);
	printf("  free in the forward region: %llu bytes\n",
	       (unsigned long long)forward);
	memset(blk, 0xee, sizeof(blk));
	CHECK(ct_write(&c, a + room - SFS_BASE_BLOCK, blk, sizeof(blk)) == 0,
	      "write");
	CHECK(ct_commit(&c) == 0, "commit");
	CHECK(pread(c.fd, after, len, (off_t)tail_low) == (ssize_t)len &&
	      memcmp(before, after, len) == 0, "the tail changed");
	free(before);
	free(after);
	ct_close(&c);

	/* The block below the tail is not zero now, so the next open searches
	 * from the frontier, which meets the tail. */
	err = ct_open(&c, argv[1], CT_RW, NULL);
	CHECK(err == 0 && c.fa.cap == tail_low && c.fa.frontier == tail_low,
	      "open of the full container: %d", err);
	if (!err)
		ct_close(&c);
	return test_result("alloctest");
}
