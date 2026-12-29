// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_evicttest — which history goes, and what is then left of it.
 *
 * Overwrites with a scripted clock put copies of every age into the tail.
 *
 *   1. For each strategy the decision equals that of the Rust code, copy by
 *      copy (`sfs-evict` prints it).
 *   2. With the time machine applied, exactly the copies it drops are gone, the
 *      tail begins where a new open finds it, and the space is used again.
 *   3. A removed file keeps its content for a while, and for less without room.
 *   4. A version whose copy stayed can be read. One whose copy went reads as
 *      the newest below it (not checked where only one from before the test is
 *      left), or not at all if there is none, or if the file has strains: then
 *      its older records stay. Written to <container>.expect for
 *      sfs_cowcheck.sh, which asks Rust.
 *
 * Usage: sfs_evicttest <container> <dir of the Rust tools> [<sign seed hex>]
 *        (a copy of golden-gcm, -signed-gcm, -strain or -resolved, changed in
 *        place)
 */
#include <time.h>
#include <unistd.h>

#include "sfs_mut.h"
#include "sfs_test.h"

#define FILE_1 "/len4096"	/* one fragment, so one copy is a version */
#define HOUR 3600ll
#define DAY 86400ll

static struct sfs_mut m;

/* Seconds before now, oldest first. In pairs that share a bucket, and two at
 * one time. */
static const s64 g_ages[] = {
	800 * DAY, 790 * DAY, 400 * DAY, 200 * DAY, 199 * DAY, 45 * DAY,
	44 * DAY, 10 * DAY + 5 * HOUR, 10 * DAY + 4 * HOUR, 3 * DAY,
	20 * HOUR + 900, 20 * HOUR + 600, 5 * HOUR, 3000, 1500, 1500,
};
#define NAGES (sizeof(g_ages) / sizeof(g_ages[0]))

static struct {
	u64 version, len;
	char sum[65];
} g_state[NAGES];

static u64 version_now(void)
{
	struct sfs_record rec;
	u64 head, v;

	if (ct_record_of(&m.c, FILE_1, &head, &rec)) {
		CHECK(0, "%s", FILE_1);
		return 0;
	}
	v = content_version(&rec);
	sfs_record_free(&rec);
	return v;
}

static int scan(struct sfs_evlist *l)
{
	memset(l, 0, sizeof(*l));
	return sfs_evict_scan(&m.c, ct_read_direct, m.c.fa.cap, m.c.size, 0, l,
			      NULL, NULL);
}

/* The decision of the Rust code for the same container. */
static void compare(const char *bins, int code, s64 now)
{
	struct sfs_evict_report rep;
	struct sfs_evlist l;
	char cmd[1200], line[512];
	unsigned long long addr, ts, kept = ~0ull, dropped = 0;
	unsigned int frag, commits, drop;
	u32 at = 0;
	FILE *p;
	int err = scan(&l);

	if (!err)
		err = sfs_evict_decide(&l, (u8)code, now, &rep);
	CHECK(err == 0, "decision: %d", err);
	snprintf(cmd, sizeof(cmd), "'%s/sfs-evict' --now %lld --code %d "
		 "--frontier %llu --cap %llu '%s'", bins, (long long)now, code,
		 (unsigned long long)m.c.fa.cap, (unsigned long long)m.c.size,
		 m.path);
	p = popen(cmd, "r");
	while (p && fgets(line, sizeof(line), p)) {
		if (sscanf(line, "blk addr=%llu uuid=%*s frag=%u ts=%llu "
			   "commits=%u drop=%u", &addr, &frag, &ts, &commits,
			   &drop) == 5) {
			CHECK(at < l.n && l.v[at].addr == addr &&
			      l.v[at].frag == frag &&
			      l.v[at].ts == (s64)ts &&
			      l.v[at].ncommits == commits,
			      "code %d: copy %u at %llu", code, at, addr);
			if (at < l.n)
				CHECK(l.v[at].drop == drop, "code %d: the copy "
				      "at %llu, %lld s old: drop %u, in Rust "
				      "%u", code, addr,
				      (long long)(now - (s64)ts),
				      l.v[at].drop, drop);
			at++;
		}
		sscanf(line, "scanned=%*u kept=%llu dropped=%llu", &kept,
		       &dropped);
	}
	CHECK(p && pclose(p) == 0, "%s", cmd);
	CHECK(at == l.n && kept == rep.kept && dropped == rep.dropped,
	      "code %d: %u copies, %llu dropped; in Rust %u, %llu", code, l.n,
	      (unsigned long long)rep.dropped, at, dropped);
	printf("  strategy %d: %llu of %llu dropped\n", code,
	       (unsigned long long)rep.dropped,
	       (unsigned long long)rep.scanned);
	sfs_evlist_free(&l);
}

static void apply(s64 now)
{
	struct sfs_evict_report rep;
	struct sfs_evlist want, got;
	u64 cap;
	u32 i, k = 0;

	CHECK(scan(&want) == 0 &&
	      sfs_evict_decide(&want, SFS_EVICT_TIME_MACHINE, now, &rep) == 0,
	      "decision");
	CHECK(rep.dropped && rep.kept, "%llu dropped, %llu kept",
	      (unsigned long long)rep.dropped, (unsigned long long)rep.kept);
	/* The same second, more or less: no age above is near a bound. */
	CHECK(sfs_mut_evict(&m, 0, 0) == 0, "retention");
	CHECK(scan(&got) == 0, "scan");
	for (i = 0; i < want.n; i++) {
		if (want.v[i].drop)
			continue;
		CHECK(k < got.n && got.v[k].addr == want.v[i].addr,
		      "the copy at %llu is gone",
		      (unsigned long long)want.v[i].addr);
		k++;
	}
	CHECK(k == got.n, "%u copies are left, not %u", got.n, k);
	sfs_evlist_free(&got);
	sfs_evlist_free(&want);

	cap = m.c.fa.cap;
	CHECK(sfs_mut_reopen(&m) == 0 && m.c.fa.cap == cap,
	      "the tail begins at %llu, after a remount at %llu",
	      (unsigned long long)cap, (unsigned long long)m.c.fa.cap);
	/* As after a crash, without the list of free blocks. */
	ct_close(&m.c);
	CHECK(ct_open(&m.c, m.path, CT_RW, m.seed) == 0 && m.c.fa.cap == cap &&
	      m.c.undone == 0, "after a crash at %llu, %u slots put back",
	      (unsigned long long)m.c.fa.cap, m.c.undone);
}

/* The list a clean end leaves names the gaps of the tail as a scan finds them, and a
 * crash after it was taken over is taken back: the undo images lie in these gaps. */
static void listed(void)
{
	const struct sfs_flist *gaps = &m.c.fa.free_r[SFS_FREG_TAIL];
	struct sfs_flist had = { 0 };
	u64 undone = m.undone, i;

	CHECK(sfs_mut_reopen(&m) == 0 && gaps->n, "%u gaps", gaps->n);
	/* A session that begins without a list knows the gaps of the tail only, and
	 * its own list says so, until somebody has looked for the others. */
	ct_begin(&m.c);
	ct_close(&m.c);
	CHECK(ct_open(&m.c, m.path, CT_RW, m.seed) == 0 &&
	      m.c.space_listed == SFS_LIST_NONE, "a list after a crash");
	CHECK(sfs_mut_reopen(&m) == 0 && m.c.space_listed == SFS_LIST_SOME,
	      "the list says %d", m.c.space_listed);
	CHECK(ct_find_free(&m.c) == 0 && sfs_mut_reopen(&m) == 0 &&
	      m.c.space_listed == SFS_LIST_ALL, "the list says %d",
	      m.c.space_listed);
	had.n = gaps->n;
	had.v = malloc(gaps->n * sizeof(*gaps->v));
	memcpy(had.v, gaps->v, gaps->n * sizeof(*gaps->v));
	ct_begin(&m.c);
	ct_close(&m.c);
	CHECK(ct_open(&m.c, m.path, CT_RW, m.seed) == 0 && !m.c.space_listed,
	      "the list is still there");
	CHECK(gaps->n == had.n &&
	      memcmp(gaps->v, had.v, had.n * sizeof(*had.v)) == 0,
	      "%u gaps, with the list %u", gaps->n, had.n);
	free(had.v);
	for (i = 0; i < 14; i++) {
		CHECK(sfs_mut_reopen(&m) == 0, "reopen");
		CHECK(sfs_mut_write(&m, FILE_1, 0, 4096, (u32)i + 300) == 0 &&
		      sfs_mut_crash(&m, i) == 0, "crash at write %llu",
		      (unsigned long long)i);
	}
	CHECK(m.undone > undone, "no slot was put back");
	CHECK(sfs_mut_reopen(&m) == 0, "reopen");
}

/* What a file that holds a container leaves in a container without encryption when
 * the power fails: undo images that say nothing about this one. */
static void foreign(void)
{
	struct ct *c = &m.c;
	struct sfs_tail_hdr h = { .length = 4096, .old_version = 1, .ts = 1,
				  .suite = SFS_CIPHER_NONE };
	struct sfs_record rec;
	u8 blk[2 * SFS_BASE_BLOCK] = { 0 }, slot[4096], now[4096];
	u64 head, at, free;
	u32 i;

	CHECK(sfs_mut_reopen(&m) == 0 &&
	      ct_record_of(c, FILE_1, &head, &rec) == 0, FILE_1);
	at = rec.content.frags[0].addr;
	free = c->fa.cap - c->fa.frontier;
	CHECK(at % SFS_BASE_BLOCK == 0 && free > 4 * sizeof(blk), "the layout");
	CHECK(pread(c->fd, slot, sizeof(slot), (off_t)at) == sizeof(slot),
	      "read");
	h.inplace_addr = at;
	h.target_commit_seq = c->hdr.commit_seq + 100;
	ct_begin(c);
	/* No such unit, then one that has another version. */
	for (i = 0; i < 2; i++) {
		if (i) {
			memcpy(h.uuid, rec.uuid, SFS_UUID_LEN);
			h.old_version = rec.content.frags[0].version + 1;
		}
		sfs_tail_encode_head(blk, &h, NULL);
		memset(blk + sfs_tail_data_off(&h), 'X', h.length);
		sfs_tail_seal(blk, &h);
		CHECK(pwrite(c->fd, blk, sizeof(blk),
			     (off_t)(c->hdr.frontier + SFS_BASE_BLOCK +
				     i * sizeof(blk))) == sizeof(blk), "write");
	}
	/* Something below the tail: the open looks at everything. */
	CHECK(pwrite(c->fd, blk + 8, 100, (off_t)(c->hdr.tail_low -
						  SFS_BASE_BLOCK)) == 100,
	      "write");
	sfs_record_free(&rec);
	ct_close(c);
	CHECK(ct_open(c, m.path, CT_RW, m.seed) == 0 && c->undone == 0,
	      "%u slots put back", c->undone);
	CHECK(pread(c->fd, now, sizeof(now), (off_t)at) == sizeof(now) &&
	      memcmp(now, slot, sizeof(now)) == 0, "the slot was overwritten");
	CHECK(ct_check(c) == 0, "the container");
	CHECK(sfs_mut_reopen(&m) == 0, "reopen");
}

/* Of several versions of one second the last stays, wherever its copy lies: the
 * copies of these fill the gaps from apply(). */
static void same_second(const char *bins, s64 now)
{
	struct sfs_evict_report rep;
	struct sfs_evlist l;
	u64 last = 0, kept = 0;
	u32 i, n = 0;

	m.c.clock = now - 1000;
	for (i = 0; i < 4; i++) {
		last = version_now();
		CHECK(sfs_mut_write(&m, FILE_1, 0, 4096, i + 200) == 0 &&
		      sfs_mut_publish(&m) == 0, "overwrite %u", i);
	}
	m.c.clock = now;
	compare(bins, SFS_EVICT_TIME_MACHINE, now);
	compare(bins, SFS_EVICT_TIME_MACHINE, now + 7 * HOUR);
	CHECK(scan(&l) == 0 &&
	      sfs_evict_decide(&l, SFS_EVICT_TIME_MACHINE, now, &rep) == 0,
	      "decision");
	for (i = 0; i < l.n; i++) {
		if (l.v[i].ts != now - 1000)
			continue;
		n++;
		if (!l.v[i].drop)
			kept = l.v[i].old_version;
	}
	CHECK(n == 4 && kept == last, "of %u versions %llu stays, not %llu", n,
	      (unsigned long long)kept, (unsigned long long)last);
	sfs_evlist_free(&l);
}

static u64 room(void)
{
	return m.c.fa.cap - m.c.fa.frontier +
	       sfs_falloc_free_bytes(&m.c.fa, SFS_FREG_LIVE) +
	       sfs_falloc_free_bytes(&m.c.fa, SFS_FREG_HEAD);
}

/* The content of removed files: which goes when, and what is left. */
static void removed(s64 now)
{
	static const char *const path[] = { "/gone-1", "/gone-2", "/gone-3" };
	struct ct *c = &m.c;
	struct sfs_evict_chain_io io = { .cow = &c->cow, .cat = &c->cat };
	struct sfs_evremoved r = { 0 };
	struct sfs_record rec;
	u8 uuid[3][16], val[SFS_TRIE_MAX_VAL_LEN];
	u64 before;
	u32 i, k, vlen, at[3] = { 0 }, had = 0, units = 0;
	int packed = 0;

	CHECK(sfs_evict_removed(&io, c->key_root, c->id_root, now, &r) == 0,
	      "scan");
	had = r.n;
	sfs_free(r.v);
	memset(&r, 0, sizeof(r));
	/* 40 and 2 days ago, and now; the last one is small, so packed. */
	for (i = 0; i < 3; i++) {
		CHECK(sfs_mut_create(&m, path[i], i == 2 ? 700 : 300000, i) == 0,
		      "%s", path[i]);
		CHECK(ct_uuid(c, path[i], uuid[i]) == 0 ||
		      sfs_mut_publish(&m) == 0, "%s", path[i]);
	}
	CHECK(sfs_mut_publish(&m) == 0, "publish");
	/* One with an older version in the tail. */
	CHECK(sfs_mut_write(&m, path[1], 1000, 100000, 9) == 0 &&
	      sfs_mut_publish(&m) == 0, "write %s", path[1]);
	for (i = 0; i < 3; i++)
		CHECK(ct_uuid(c, path[i], uuid[i]) == 0, "%s", path[i]);
	for (i = 0; i < 3; i++) {
		c->clock = now - (i == 0 ? 40 * DAY : i == 1 ? 2 * DAY : 0);
		CHECK(sfs_mut_unlink(&m, path[i]) == 0 &&
		      sfs_mut_publish(&m) == 0, "unlink %s", path[i]);
	}
	c->clock = now;
	CHECK(sfs_evict_removed(&io, c->key_root, c->id_root, now, &r) == 0 &&
	      r.n == had + 3, "%u removed units with content, not %u", r.n,
	      had + 3);
	for (i = 0; i < r.n; i++)
		for (k = 0; k < 3; k++)
			if (memcmp(r.v[i].uuid, uuid[k], 16) == 0)
				at[k] = i + 1;
	CHECK(at[0] && at[0] < at[1] && at[1] < at[2], "the order");
	CHECK(sfs_evict_removed_choose(&r, SFS_EVICT_TIME_MACHINE, now, 0) ==
	      at[0], "time machine");
	CHECK(sfs_evict_removed_choose(&r, SFS_EVICT_HORIZON_24H, now, 0) ==
	      at[1], "horizon");
	CHECK(sfs_evict_removed_choose(&r, SFS_EVICT_KEEP_ALL, now, 1 << 30) ==
	      0, "keep all");
	CHECK(sfs_evict_removed_choose(&r, SFS_EVICT_TIME_MACHINE, now,
				       1 << 30) == r.n, "without room");

	before = room();
	ct_begin(c);
	for (i = 0; i < r.n; i++)
		CHECK(sfs_evict_release_unit(&io, r.v[i].uuid, &c->id_root,
					     &packed, &units) == 0,
		      "release %u", i);
	CHECK(units == r.n, "%u units of %u changed", units, r.n);
	CHECK(ct_commit(c) == 0, "commit");
	CHECK(packed, "a file of 700 bytes is not packed");
	CHECK(room() >= before + 2 * 300000, "room: %llu, before %llu",
	      (unsigned long long)room(), (unsigned long long)before);
	for (i = 0; i < 3; i++) {
		CHECK(sfs_trie_lookup(c, ct_read_block, &c->crypto, c->id_root,
				      uuid[i], 16, val, &vlen) == 0 &&
		      sfs_cow_load_record(&c->cow, sfs_le64(val), &rec) == 0,
		      "the tombstone of %s", path[i]);
		for (k = 0; k < rec.content.nfrags; k++)
			CHECK(rec.content.frags[k].version == 0 ||
			      sfs_frag_is_missing(&rec.content.frags[k]),
			      "%s: fragment %u", path[i], k);
		CHECK(!rec.has_parent, "%s: a record of what it was", path[i]);
		sfs_record_free(&rec);
	}
	sfs_free(r.v);
	memset(&r, 0, sizeof(r));
	CHECK(sfs_evict_removed(&io, c->key_root, c->id_root, now, &r) == 0 &&
	      r.n == 0, "%u units still have content or history", r.n);
	sfs_free(r.v);
	CHECK(sfs_mut_reopen(&m) == 0, "reopen");
}

int main(int argc, char **argv)
{
	char expect[600];
	struct sfs_evlist l;
	struct sfs_mut_unit *u;
	struct sfs_record rec;
	u64 head;
	int strains, older, below = -1;
	s64 now;
	FILE *f;
	u32 i, k, had;
	u8 uuid[16];

	if (argc != 3 && argc != 4) {
		fprintf(stderr, "usage: %s <container> <dir of the Rust tools> "
			"[<sign seed hex>]\n", argv[0]);
		return 2;
	}
	if (sfs_mut_open(&m, argv[1], 16, argc == 4 ? argv[3] : NULL))
		return 1;
	now = m.c.clock;
	had = tail_blocks(&m.c);
	CHECK(had != ~0u, "scan");
	CHECK(ct_record_of(&m.c, FILE_1, &head, &rec) == 0, FILE_1);
	older = rec.has_parent;
	sfs_record_free(&rec);
	for (i = 0; i < NAGES; i++) {
		u = sfs_mut_find(&m, FILE_1);
		g_state[i].version = version_now();
		g_state[i].len = u->len;
		ct_sha256(u->bytes, u->len, g_state[i].sum);
		m.c.clock = now - g_ages[i];
		CHECK(sfs_mut_write(&m, FILE_1, 0, 4096, i + 100) == 0 &&
		      sfs_mut_publish(&m) == 0, "overwrite %u", i);
	}
	m.c.clock = now;
	CHECK(tail_blocks(&m.c) == had + NAGES, "%u copies, %u before",
	      tail_blocks(&m.c), had);

	compare(argv[2], SFS_EVICT_TIME_MACHINE, now);
	compare(argv[2], SFS_EVICT_KEEP_ALL, now);
	compare(argv[2], SFS_EVICT_HORIZON_24H, now);
	compare(argv[2], 200, now);
	compare(argv[2], SFS_EVICT_TIME_MACHINE, now + 7 * HOUR);
	compare(argv[2], SFS_EVICT_TIME_MACHINE, now + 300 * DAY);
	apply(now);
	listed();
	foreign();
	same_second(argv[2], now);
	removed(now);

	snprintf(expect, sizeof(expect), "%s.expect", argv[1]);
	CHECK(sfs_mut_emit_expect(&m, expect) == 0, "%s", expect);
	CHECK(scan(&l) == 0 && ct_uuid(&m.c, FILE_1, uuid) == 0 &&
	      ct_record_of(&m.c, FILE_1, &head, &rec) == 0, "scan");
	strains = rec.strains_count != 0;
	sfs_record_free(&rec);
	f = fopen(expect, "a");
	for (i = 0; f && i < NAGES; i++) {
		for (k = 0; k < l.n &&
		     (l.v[k].old_version != g_state[i].version ||
		      memcmp(l.v[k].uuid, uuid, 16) != 0); k++)
			;
		if (k < l.n)
			below = i;
		if (k < l.n || (below >= 0 && !strains))
			fprintf(f, "ver\t%s\t%llu\t%llu\t%s\n", FILE_1,
				(unsigned long long)g_state[i].version,
				(unsigned long long)g_state[below].len,
				g_state[below].sum);
		else if (strains || !older)
			fprintf(f, "negver\t%s\t%llu\n", FILE_1,
				(unsigned long long)g_state[i].version);
	}
	CHECK(f && fclose(f) == 0, "%s", expect);
	sfs_evlist_free(&l);
	CHECK(sfs_mut_verify_committed(&m) == 0, "the container");
	sfs_mut_close(&m);
	return test_result("evicttest");
}
