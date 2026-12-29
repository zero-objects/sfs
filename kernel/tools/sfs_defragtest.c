// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_defragtest — content moves into the gaps below it.
 *
 * Files are written with blocks between them that nothing names, as a crash
 * leaves them. The pass is repeated until nothing moves. Every block then lies
 * at its old place or below, contents, versions and signatures are the same,
 * and what was freed is used again. A file with history keeps it.
 *
 * Then room is made before the tail: all that lies at the end goes into gaps in
 * front, whatever it is, and nothing below that moves.
 *
 * Usage: sfs_defragtest <container> [<sign seed hex>]
 *        (changed in place; <container>.expect for sfs_cowcheck.sh)
 */
#include "sfs_mut.h"
#include "sfs_test.h"

#define NFILES 12u
#define MAX_ROUNDS 1000u

static struct sfs_mut m;

static void load(const char *path, struct sfs_record *rec);

/* A gap in front, then files of every kind behind it: large, small enough to
 * share a block, with attributes, with history, removed. */
static void room_before_the_tail(void)
{
	struct sfs_defrag_report rep;
	struct sfs_record low, rec;
	char path[32];
	u64 room, start, end;
	u32 i;

	CHECK(sfs_mut_create(&m, "/low", 100000, 60) == 0 &&
	      sfs_mut_publish(&m) == 0, "/low");
	load("/low", &low);
	/* Nobody names what is taken here, so it is free for the pass, but not
	 * for the files: they go behind it. */
	CHECK(ct_find_free(&m.c) == 0 &&
	      sfs_falloc_alloc(&m.c.fa, 64 * 65536, SFS_FREG_LIVE) != 0,
	      "a gap");
	while (sfs_falloc_peek(&m.c.fa, 1, SFS_FREG_LIVE))
		sfs_falloc_alloc(&m.c.fa, 1, SFS_FREG_LIVE);
	start = m.c.fa.frontier;
	for (i = 0; i < 24; i++) {
		snprintf(path, sizeof(path), "/top%u", i);
		CHECK(sfs_mut_create(&m, path, i % 3 ? 900 * i : 70000 + i,
				     70 + i) == 0 &&
		      sfs_mut_chmod(&m, path, 0600 + i % 8) == 0 &&
		      sfs_mut_publish(&m) == 0, "%s", path);
		if (i % 4 == 0)
			CHECK(sfs_mut_write(&m, path, 10, 50, i) == 0 &&
			      sfs_mut_chmod(&m, path, 0640) == 0 &&
			      sfs_mut_publish(&m) == 0, "%s again", path);
		if (i % 5 == 0)
			CHECK(sfs_mut_unlink(&m, path) == 0 &&
			      sfs_mut_publish(&m) == 0, "%s removed", path);
	}
	/* All of them, and a second time, for which there is nothing to do. */
	end = m.c.fa.frontier;
	room = m.c.fa.cap - start;
	for (i = 0; i < 2; i++) {
		CHECK(sfs_mut_sink(&m, room, &rep) == 0, "room");
		CHECK(i ? rep.units_moved == 0 : rep.units_moved > 0,
		      "%u: %llu units moved", i,
		      (unsigned long long)rep.units_moved);
		CHECK(m.c.fa.cap - m.c.fa.frontier >= room,
		      "%llu bytes before the tail, not %llu",
		      (unsigned long long)(m.c.fa.cap - m.c.fa.frontier),
		      (unsigned long long)room);
	}
	printf("  the end went from %llu to %llu\n", (unsigned long long)end,
	       (unsigned long long)m.c.fa.frontier);
	load("/low", &rec);
	CHECK(rec.content.frags[0].addr == low.content.frags[0].addr,
	      "/low moved");
	sfs_record_free(&rec);
	sfs_record_free(&low);
}

static void load(const char *path, struct sfs_record *rec)
{
	u64 head;
	int err = ct_record_of(&m.c, path, &head, rec);

	CHECK(err == 0, "%s: %d", path, err);
	if (err)
		exit(test_result("defragtest"));
}

int main(int argc, char **argv)
{
	struct sfs_record before[NFILES], hist, rec;
	struct sfs_defrag_report rep;
	char path[32], expect[600];
	u64 moved = 0, top, a;
	u32 i, k, round;

	if (argc != 2 && argc != 3) {
		fprintf(stderr, "usage: %s <container> [<sign seed hex>]\n",
			argv[0]);
		return 2;
	}
	if (sfs_mut_open(&m, argv[1], 32, argc == 3 ? argv[2] : NULL))
		return 1;
	for (i = 0; i < NFILES; i++) {
		CHECK(sfs_falloc_alloc(&m.c.fa, (3 + i % 5) * 65536,
				       SFS_FREG_LIVE) != 0, "a gap");
		snprintf(path, sizeof(path), "/frag%u", i);
		CHECK(sfs_mut_create(&m, path, 60000 + 7000 * i, i) == 0 &&
		      sfs_mut_publish(&m) == 0, "%s", path);
	}
	CHECK(sfs_falloc_alloc(&m.c.fa, 5 * 65536, SFS_FREG_LIVE) != 0, "a gap");
	CHECK(sfs_mut_create(&m, "/history", 70000, 50) == 0 &&
	      sfs_mut_publish(&m) == 0 &&
	      sfs_mut_write(&m, "/history", 100, 30000, 51) == 0 &&
	      sfs_mut_publish(&m) == 0, "/history");
	for (i = 0; i < NFILES; i++) {
		snprintf(path, sizeof(path), "/frag%u", i);
		load(path, &before[i]);
	}
	load("/history", &hist);
	top = m.c.fa.frontier;

	/* What was freed is free with the commit, so the content comes down in
	 * steps. No address ever goes up: it has to end. */
	for (round = 0; round < MAX_ROUNDS; round++) {
		memset(&rep, 0, sizeof(rep));
		CHECK(sfs_mut_defrag(&m, &rep) == 0, "round %u", round);
		if (g_fail || !rep.bytes_moved)
			break;
		moved += rep.bytes_moved;
	}
	printf("  %u rounds, %llu bytes moved\n", round,
	       (unsigned long long)moved);
	CHECK(round < MAX_ROUNDS, "it does not end");
	CHECK(moved > 0, "nothing moved");

	for (i = 0; i < NFILES; i++) {
		u32 lower = 0;

		snprintf(path, sizeof(path), "/frag%u", i);
		load(path, &rec);
		CHECK(rec.content.nfrags == before[i].content.nfrags &&
		      !rec.has_parent, "%s: %u fragments", path,
		      rec.content.nfrags);
		for (k = 0; k < rec.content.nfrags &&
		     k < before[i].content.nfrags; k++) {
			const struct sfs_frag *x = &before[i].content.frags[k];
			const struct sfs_frag *y = &rec.content.frags[k];

			CHECK(y->addr <= x->addr, "%s: fragment %u went up",
			      path, k);
			CHECK(y->version == x->version && y->len == x->len &&
			      memcmp(y->mac, x->mac, 32) == 0 &&
			      memcmp(y->tag, x->tag, x->tag_len) == 0,
			      "%s: fragment %u changed", path, k);
			lower += y->addr < x->addr;
		}
		CHECK(lower, "%s stayed where it was", path);
		CHECK(!rec.sig == !before[i].sig &&
		      (!rec.sig || memcmp(rec.sig, before[i].sig, 64) == 0),
		      "%s was signed again", path);
		sfs_record_free(&rec);
		sfs_record_free(&before[i]);
	}
	load("/history", &rec);
	CHECK(rec.has_parent && rec.content.nfrags == hist.content.nfrags,
	      "/history lost its history");
	CHECK(rec.parent == hist.parent, "/history has another parent");
	for (k = 0; k < rec.content.nfrags; k++)
		CHECK(rec.content.frags[k].addr < hist.content.frags[k].addr &&
		      rec.content.frags[k].version ==
		      hist.content.frags[k].version,
		      "/history: fragment %u", k);
	sfs_record_free(&rec);

	/* The old places are free. */
	ct_begin(&m.c);
	a = sfs_falloc_alloc(&m.c.fa, 65536, SFS_FREG_LIVE);
	CHECK(a && a < top, "%llu is above the old end %llu",
	      (unsigned long long)a, (unsigned long long)top);
	sfs_falloc_free(&m.c.fa, a, 65536, SFS_FREG_LIVE);
	ct_abort(&m.c);
	CHECK(sfs_mut_create(&m, "/after", 200000, 9) == 0 &&
	      sfs_mut_publish(&m) == 0, "a file in the freed space");
	CHECK(m.c.fa.frontier <= top, "it did not go there");
	room_before_the_tail();

	snprintf(expect, sizeof(expect), "%s.expect", argv[1]);
	CHECK(sfs_mut_emit_expect(&m, expect) == 0, "%s", expect);
	{
		FILE *f = fopen(expect, "a");
		u8 old[70000];
		char sum[65];

		/* Its older version, before the overwrite. */
		ct_pattern(old, 0, sizeof(old), 50);
		ct_sha256(old, sizeof(old), sum);
		if (f)
			fprintf(f, "ver\t/history\t65536\t70000\t%s\n", sum);
		CHECK(f && fclose(f) == 0, "%s", expect);
	}
	sfs_record_free(&hist);
	sfs_mut_close(&m);
	return test_result("defragtest");
}
