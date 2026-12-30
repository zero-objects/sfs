// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_cowtest — the record a changed unit gets.
 *
 * sfs_mut checks contents, names and attributes after every commit. This looks
 * at what that does not see: which fragments got a new version and which are
 * the old ones, the version vector, the parent, the number of the record, the
 * copies in the tail, and the pins of a commit.
 *
 *   sfs_cowtest <container> content <path>      cuts, gaps and growth of one file
 *   sfs_cowtest <container> pinned              golden-pinned
 *   sfs_cowtest <container> names               attributes, names, directories
 *   sfs_cowtest <container> rechunk <path>      growth into another fragment size
 *   sfs_cowtest <container> nospace <path>      a commit that does not fit
 *   sfs_cowtest <container> huge                /len100 becomes a hole of 1 TiB
 *   sfs_cowtest <container> missing <path>      a fragment whose block is not here
 * [--sign-seed HEX] for a signed container.
 *
 * Writes <container>.expect with the older versions as well, for sfs_cowcheck.sh:
 * Rust must read each from the tail, as `sfs-cat --version` does.
 */
#include <sys/resource.h>

#include "sfs_mut.h"
#include "sfs_test.h"

static struct sfs_mut m;

/* An older version of a file. */
static struct old_version {
	char path[SFS_MUT_MAXPATH];
	u64 version, len;
	char sum[65];
	int gone;	/* the retention pass took it */
} g_old[32];
static u32 g_nold;

struct before {
	struct sfs_record rec;
	u64 head;
	u32 tail;
};

static void load(const char *path, struct sfs_record *rec, u64 *head)
{
	int err = ct_record_of(&m.c, path, head, rec);

	CHECK(err == 0, "%s: record: %d", path, err);
	if (err)
		exit(test_result("cowtest"));
}

/* The state before a step; its content is an older version afterwards. */
static struct before before(const char *path)
{
	struct sfs_mut_unit *u = sfs_mut_find(&m, path);
	struct old_version *o = &g_old[g_nold++];
	struct before b;

	load(path, &b.rec, &b.head);
	b.tail = tail_blocks(&m.c);
	snprintf(o->path, sizeof(o->path), "%s", path);
	o->version = content_version(&b.rec);
	o->len = u->len;
	ct_sha256(u->bytes, u->len, o->sum);
	return b;
}

/* What every successor has. `what` names the step. */
static void check_successor(const char *what, const struct sfs_stream *old,
			    const struct sfs_stream *new,
			    const struct sfs_record *rec, u64 old_head,
			    u64 *dot)
{
	u8 vv[4096];
	u64 sync = 0;
	int len = sfs_vv_bump(old->vv, old->vv_len, 0, vv, &sync);

	CHECK(len > 0 && new->vv_len == (u32)len &&
	      memcmp(new->vv, vv, new->vv_len) == 0,
	      "%s: the version vector is not one step ahead", what);
	CHECK(rec->has_parent && rec->parent == old_head,
	      "%s: parent %llu, not %llu", what,
	      (unsigned long long)rec->parent, (unsigned long long)old_head);
	CHECK(rec->form == SFS_REC_FORM_V14, "%s: form %u", what, rec->form);
	CHECK(rec->written_commit == m.c.hdr.commit_seq &&
	      rec->written_number > 0,
	      "%s: record %llu/%u of commit %llu", what,
	      (unsigned long long)rec->written_commit, rec->written_number,
	      (unsigned long long)m.c.hdr.commit_seq);
	*dot = sfs_pack_dot(0, sync);
}

/*
 * After a step: the fragments of `fresh` (ending with ~0) have the one new
 * version, those of `holes` are holes, all others are what they were. A copy of
 * each replaced or cut fragment is in the tail.
 */
static void check_step(const char *what, const char *path, struct before *b,
		       const u32 *fresh, const u32 *holes)
{
	struct sfs_record rec;
	const struct sfs_stream *o = &b->rec.content, *n;
	u32 i, k, copies = 0, tail;
	u64 head, dot;

	CHECK(sfs_mut_publish(&m) == 0, "%s: commit", what);
	load(path, &rec, &head);
	n = &rec.content;
	check_successor(what, o, n, &rec, b->head, &dot);
	CHECK(rec.strains_count == b->rec.strains_count &&
	      (!rec.strains_count ||
	       memcmp(rec.strains, b->rec.strains,
		      (size_t)rec.strains_count * 8) == 0),
	      "%s: %u strains, not the %u there were", what, rec.strains_count,
	      b->rec.strains_count);
	for (i = 0; i < n->nfrags; i++) {
		int is_fresh = 0, is_hole = 0;

		for (k = 0; fresh[k] != ~0u; k++)
			is_fresh |= fresh[k] == i;
		for (k = 0; holes && holes[k] != ~0u; k++)
			is_hole |= holes[k] == i;
		if (is_fresh)
			CHECK(n->frags[i].version == dot && n->frags[i].addr,
			      "%s: fragment %u has version %llu, not %llu",
			      what, i, (unsigned long long)n->frags[i].version,
			      (unsigned long long)dot);
		else if (is_hole)
			CHECK(sfs_frag_is_hole(&n->frags[i]) &&
			      n->frags[i].version == 0,
			      "%s: fragment %u is no hole", what, i);
		else
			CHECK(i < o->nfrags &&
			      n->frags[i].version == o->frags[i].version &&
			      n->frags[i].addr == o->frags[i].addr &&
			      n->frags[i].len == o->frags[i].len &&
			      memcmp(n->frags[i].mac, o->frags[i].mac, 32) == 0,
			      "%s: fragment %u changed", what, i);
	}
	for (i = 0; i < o->nfrags; i++)
		copies += !sfs_frag_is_hole(&o->frags[i]) &&
			  (i >= n->nfrags ||
			   n->frags[i].version != o->frags[i].version);
	tail = tail_blocks(&m.c);
	CHECK(tail == b->tail + copies, "%s: %u new copies in the tail, not %u",
	      what, tail - b->tail, copies);
	printf("  %s: %u fragments, version %llu, %u copies\n", what, n->nfrags,
	       (unsigned long long)dot, copies);
	sfs_record_free(&rec);
	sfs_record_free(&b->rec);
}

#define FRAGS(...) (const u32[]){ __VA_ARGS__, ~0u }

/* A file of at least 5 fragments. */
static void content(const char *path)
{
	struct sfs_mut_unit *u = sfs_mut_find(&m, path);
	struct before b;
	struct sfs_record rec;
	u64 fs, len, head;
	u32 last, end;

	CHECK(u != NULL, "%s is not there", path);
	if (!u)
		return;
	load(path, &rec, &head);
	fs = 1ULL << rec.content.fragsize_exp;
	last = rec.content.nfrags - 1;
	sfs_record_free(&rec);
	CHECK(last >= 4, "%s: %u fragments are too few", path, last + 1);
	len = u->len;

	b = before(path);
	sfs_mut_write(&m, path, fs / 2, 50, 1);
	sfs_mut_write(&m, path, 2 * fs - 10, 20, 2);
	sfs_mut_write(&m, path, len - 5, 10, 3);
	/* Five bytes longer, which may be the beginning of a new fragment. */
	end = (u32)((len + 4) / fs);
	check_step("three writes", path, &b, FRAGS(0, 1, 2, last, end), NULL);
	last = end;

	b = before(path);
	sfs_mut_write(&m, path, (last + 4) * fs + 100, 33, 4);
	check_step("a write behind a gap", path, &b, FRAGS(last + 4),
		   FRAGS(last + 1, last + 2, last + 3));

	b = before(path);
	sfs_mut_truncate(&m, path, fs + fs / 2 + 7);
	sfs_mut_extend(&m, path, 6 * fs);
	sfs_mut_write(&m, path, 4 * fs + 100, 50, 5);
	check_step("a cut, growth and a write", path, &b, FRAGS(1, 4, 5),
		   FRAGS(2, 3));

	b = before(path);
	sfs_mut_truncate(&m, path, 0);
	sfs_mut_write(&m, path, 0, 5000, 6);
	check_step("a cut to nothing and a write", path, &b, FRAGS(0), NULL);

	b = before(path);
	sfs_mut_truncate(&m, path, 1234);
	check_step("a cut", path, &b, FRAGS(0), NULL);

	/* One size more, by a hole: another version all the same. */
	b = before(path);
	sfs_mut_extend(&m, path, 3 * fs);
	check_step("growth by a hole", path, &b, FRAGS(2), FRAGS(1));

	b = before(path);
	sfs_mut_truncate(&m, path, 2 * fs);
	check_step("a cut at the bound of a fragment", path, &b, FRAGS(1),
		   NULL);
}

/*
 * Growth over the bound of a fragment size: all fragments are new. It is the
 * same version in another cut, so the old blocks go back and are no history.
 */
static void rechunk(const char *path)
{
	struct sfs_mut_unit *u = sfs_mut_find(&m, path);
	struct before b;
	struct sfs_record rec;
	u64 head, len, dot;
	u32 i, tail;
	u8 exp;

	CHECK(u != NULL, "%s is not there", path);
	if (!u)
		return;
	b = before(path);
	g_nold = 0;
	exp = b.rec.content.fragsize_exp;
	for (len = u->len; sfs_derive_fragsize_exp(len) == exp; len *= 2)
		;
	sfs_mut_write(&m, path, len - 100, 100, 9);
	CHECK(sfs_mut_publish(&m) == 0, "commit");
	load(path, &rec, &head);
	check_successor("growth", &b.rec.content, &rec.content, &rec, b.head,
			&dot);
	CHECK(rec.content.fragsize_exp == sfs_derive_fragsize_exp(len),
	      "fragments of 2^%u", rec.content.fragsize_exp);
	for (i = 0; i < rec.content.nfrags; i++)
		CHECK(rec.content.frags[i].version == dot ||
		      sfs_frag_is_hole(&rec.content.frags[i]),
		      "fragment %u has an older version", i);
	tail = tail_blocks(&m.c);
	CHECK(tail == b.tail, "%u copies in the tail", tail - b.tail);
	printf("  2^%u to 2^%u: %u fragments\n", exp, rec.content.fragsize_exp,
	       rec.content.nfrags);
	sfs_record_free(&rec);
	sfs_record_free(&b.rec);
}

struct zeros {
	u64 bytes, other;
};

static int zeros_cb(void *ud, const u8 *p, u32 len)
{
	struct zeros *z = ud;
	u32 i;

	for (i = 0; i < len; i++)
		z->other += p[i] != 0;
	z->bytes += len;
	return 0;
}

/*
 * A small file made 100 GiB long, one byte in the middle, then a hole of 1 TiB:
 * the record has fragments of 4 MiB, and only what was written has blocks.
 * Memory stays in the megabytes. Not in the model, which holds all bytes.
 */
static void huge(void)
{
	const u64 gib = 1ULL << 30, big = 100 * gib;
	struct ct *c = &m.c;
	struct sfs_cow_change ch = { 0 };
	struct sfs_cow_frag one = { 0 };
	struct sfs_record rec;
	struct zeros z = { 0 };
	struct rusage ru;
	u8 *frag = calloc(1, 1 << 22), uuid[16];
	u64 head, addr;
	u32 i, k, blocks;

	CHECK(ct_uuid(c, "/len100", uuid) == 0, "/len100");
	for (k = 0; k < 4; k++) {
		load("/len100", &rec, &head);
		ch = (struct sfs_cow_change){ .uuid = uuid, .head = head,
			.min_size = sfs_record_size(&rec) };
		sfs_record_free(&rec);
		ch.final_size = k == 0 ? big : k == 1 ? big : k == 2 ? 1024 * gib
				: SFS_MAX_UNIT_SIZE + 1;
		if (k == 1) {
			frag[77] = 1;
			one.frag = 12800;
			one.plain = frag;
			ch.dirty = &one;
			ch.ndirty = 1;
		}
		ct_begin(c);
		if (k == 3) {
			CHECK(sfs_cow_commit_unit(&c->cow, &ch, &addr) ==
			      -EFBIG, "more than SFS_MAX_UNIT_SIZE");
			ct_abort(c);
			break;
		}
		CHECK(sfs_cow_commit_unit(&c->cow, &ch, &addr) == 0 &&
		      ct_put_head(c, uuid, addr) == 0 && ct_commit(c) == 0,
		      "step %u", k);
		load("/len100", &rec, &head);
		for (i = 0, blocks = 0; i < rec.content.nfrags; i++)
			blocks += !sfs_frag_is_hole(&rec.content.frags[i]);
		CHECK(rec.content.fragsize_exp == 22 &&
		      rec.content.nfrags == ch.final_size >> 22,
		      "%u fragments of 2^%u", rec.content.nfrags,
		      rec.content.fragsize_exp);
		CHECK(blocks <= 1 + k, "step %u: %u fragments have blocks", k,
		      blocks);
		CHECK(sfs_record_size(&rec) == ch.final_size, "size");
		if (k == 0) {
			/* 100 bytes of the pattern, zeros behind; the last
			 * fragment is a hole. */
			CHECK(sfs_frag_is_hole(&rec.content.frags[
						rec.content.nfrags - 1]),
			      "the last fragment was written");
			CHECK(ct_content_each(c, &rec, zeros_cb, &z) == 0 &&
			      z.bytes == big && z.other <= 100,
			      "%llu bytes, %llu not zero",
			      (unsigned long long)z.bytes,
			      (unsigned long long)z.other);
		}
		sfs_record_free(&rec);
	}
	free(frag);
	getrusage(RUSAGE_SELF, &ru);
#ifdef __APPLE__
	ru.ru_maxrss /= 1024;
#endif
	CHECK(ru.ru_maxrss < 600 * 1024, "%ld KiB of memory",
	      (long)ru.ru_maxrss);
	printf("  a hole of 1 TiB: %ld KiB of memory at most\n",
	       (long)ru.ru_maxrss);
	CHECK(ct_check(c) == 0, "the container");
}

/*
 * A sync that is not finished: fragment 1 has a version and no block. Its bytes
 * are unknown, so a reader gets an error and no commit takes them for zeros; the
 * rest of the file, and the fragment once it is written, are as usual.
 */
static void missing(const char *path)
{
	struct ct *c = &m.c;
	struct sfs_cow_frag one = { .frag = 1 };
	struct sfs_cow_change ch = { 0 };
	struct sfs_record rec;
	struct zeros z = { 0 };
	u8 *frag, uuid[16];
	u32 fs, got, k;
	u64 head, addr;

	CHECK(ct_uuid(c, path, uuid) == 0, "%s", path);
	load(path, &rec, &head);
	fs = 1u << rec.content.fragsize_exp;
	CHECK(rec.content.nfrags > 2, "%u fragments", rec.content.nfrags);
	frag = malloc(fs);
	if (!frag || rec.content.nfrags < 3)
		return;
	rec.content.frags[1].addr = 0;
	rec.content.frags[1].len = 0;
	rec.content.frags[1].tag_len = 0;
	ct_begin(c);
	CHECK(sfs_cow_put_record(&c->cow, &rec, SFS_COW_PRESERVE, &addr) == 0 &&
	      ct_put_head(c, uuid, addr) == 0 && ct_commit(c) == 0, "commit");
	sfs_record_free(&rec);

	load(path, &rec, &head);
	CHECK(sfs_frag_is_missing(&rec.content.frags[1]), "it has a block");
	CHECK(sfs_cow_read_frag(&c->cow, &rec, 1, frag, &got) == -EIO,
	      "a fragment without its block was read");
	CHECK(sfs_cow_read_frag(&c->cow, &rec, 0, frag, &got) == 0 &&
	      got == fs, "the fragment before it");
	CHECK(ct_content_each(c, &rec, zeros_cb, &z) == -EIO, "the content");

	/* Growth into another fragment size, and a cut inside the fragment. */
	for (k = 0; k < 2; k++) {
		ch = (struct sfs_cow_change){ .uuid = uuid, .head = head };
		ch.min_size = k ? fs + 100 : sfs_record_size(&rec);
		ch.final_size = k ? fs + 100 : 1ULL << 32;
		ct_begin(c);
		CHECK(sfs_cow_commit_unit(&c->cow, &ch, &addr) == -EIO,
		      "%s took the fragment for zeros", k ? "a cut" : "growth");
		ct_abort(c);
	}

	/* Another fragment changes: this one stays as it is. */
	memset(frag, 0x5a, fs);
	for (k = 2; k > 0; k--) {
		one.frag = k;
		one.plain = frag;
		ch = (struct sfs_cow_change){ .uuid = uuid, .head = head,
			.min_size = sfs_record_size(&rec),
			.final_size = sfs_record_size(&rec),
			.dirty = &one, .ndirty = 1 };
		ct_begin(c);
		CHECK(sfs_cow_commit_unit(&c->cow, &ch, &addr) == 0 &&
		      ct_put_head(c, uuid, addr) == 0 && ct_commit(c) == 0,
		      "fragment %u", k);
		sfs_record_free(&rec);
		load(path, &rec, &head);
		CHECK(sfs_frag_is_missing(&rec.content.frags[1]) == (k == 2),
		      "after fragment %u", k);
	}
	CHECK(sfs_cow_read_frag(&c->cow, &rec, 1, frag, &got) == 0 &&
	      frag[0] == 0x5a && frag[got - 1] == 0x5a, "the written bytes");
	sfs_record_free(&rec);
	free(frag);
	CHECK(ct_check(c) == 0, "the container");
}

/*
 * A commit that runs out of space has overwritten slots of the committed state
 * by then. They are put back at once: the next commit that succeeds would take
 * their undo images for history. What the failed one had taken is free again.
 */
static void nospace(const char *path)
{
	struct ct *c = &m.c;
	struct before b = before(path);
	u64 fs = 1ULL << b.rec.content.fragsize_exp, cap = c->fa.cap;
	u32 i, slots = 0;

	for (i = 0; i < 2; i++)
		slots += b.rec.content.frags[i].len >= SFS_BASE_BLOCK;
	CHECK(slots == 2, "%s has no slots of its own", path);
	sfs_mut_write(&m, path, 0, (u32)(2 * fs), 7);
	CHECK(sfs_mut_create(&m, "/too-big", c->size, 1) == 0, "create");
	CHECK(sfs_mut_publish(&m) == -ENOSPC, "it did not run out of space");
	CHECK(c->undone == slots, "%u slots put back, not %u", c->undone,
	      slots);
	CHECK(c->fa.cap == cap, "the tail begins at %llu, not %llu",
	      (unsigned long long)c->fa.cap, (unsigned long long)cap);
	CHECK(ct_check(c) == 0, "after the failed commit");
	/* A commit of something else, which must not touch it either. */
	ct_begin(c);
	CHECK(ct_commit(c) == 0 && ct_check(c) == 0, "after the next commit");
	/* The window is still open: without the large file it fits. */
	CHECK(sfs_mut_truncate(&m, "/too-big", 5000) == 0 &&
	      sfs_mut_publish(&m) == 0, "the same changes with room for them");
	sfs_record_free(&b.rec);
}

/* The bit of fragment `i` in the first pin; fragment 0 is bit 7 of byte 0. */
static int pin_bit(const struct sfs_stream *s, u32 i)
{
	u32 len = sfs_le32(s->pins + 16);

	return i / 8 < len && ((s->pins[20 + i / 8] >> (7 - i % 8)) & 1);
}

/* A commit holds the fragments: an overwrite takes its bits, and the copies in
 * the tail name the commit, so that nothing drops them. */
static void pinned(void)
{
	const char *path = "/pinned.bin";
	struct before b = before(path);
	struct sfs_evlist l = { 0 };
	struct sfs_record rec;
	const struct sfs_stream *o = &b.rec.content, *n;
	u64 fs = 1ULL << o->fragsize_exp, head;
	u8 commit[16], blk[SFS_BASE_BLOCK];
	u32 i, held = 0;

	CHECK(o->pins_count == 1, "%u pins", o->pins_count);
	if (o->pins_count != 1)
		return;
	memcpy(commit, o->pins, 16);
	for (i = 0; i < o->nfrags; i++)
		CHECK(pin_bit(o, i), "fragment %u is not pinned", i);

	sfs_mut_write(&m, path, fs + 10, 20, 1);
	sfs_mut_write(&m, path, 3 * fs + 10, 20, 2);
	CHECK(sfs_mut_publish(&m) == 0, "commit");
	load(path, &rec, &head);
	n = &rec.content;
	CHECK(n->pins_count == 1 && memcmp(n->pins, commit, 16) == 0,
	      "the pin of the commit is gone");
	for (i = 0; n->pins_count && i < n->nfrags; i++)
		CHECK(pin_bit(n, i) == (i != 1 && i != 3),
		      "fragment %u: bit %d", i, pin_bit(n, i));

	CHECK(sfs_evict_scan(&m.c, ct_read_direct, m.c.fa.cap, m.c.size, 0, &l,
			     NULL, NULL) == 0, "tail");
	for (i = 0; i < l.n; i++) {
		if (l.v[i].old_version != o->frags[1].version)
			continue;
		CHECK(l.v[i].frag == 1 || l.v[i].frag == 3,
		      "a copy of fragment %u", l.v[i].frag);
		CHECK(l.v[i].ncommits == 1, "%u commits", l.v[i].ncommits);
		CHECK(ct_read_direct(&m.c, l.v[i].addr, blk) == 0 &&
		      memmem(blk, sizeof(blk), commit, 16),
		      "the copy does not name the commit");
		held++;
	}
	CHECK(held == 2, "%u pinned copies, not 2", held);
	sfs_evlist_free(&l);
	sfs_record_free(&rec);
	sfs_record_free(&b.rec);

	/* A cut takes pinned fragments as well. */
	b = before(path);
	sfs_mut_truncate(&m, path, fs / 2);
	CHECK(sfs_mut_publish(&m) == 0, "commit of the cut");
	sfs_record_free(&b.rec);
	/* However old: what the commit holds stays. The version between the
	 * commit and the cut has one copy nothing holds. */
	CHECK(sfs_mut_evict(&m, 4000ull * 86400, 1) == 0, "retention");
	g_old[g_nold - 1].gone = 1;
}

/* The names of `rec` as text "parent-first-byte/name ...". */
static u32 binding_names(const struct sfs_record *rec)
{
	struct sfs_names n = { 0 };
	u32 count = 0;

	CHECK(rec->binding != NULL, "no binding");
	if (rec->binding &&
	    sfs_names_from(&n, rec->binding) == 0)
		count = n.n;
	sfs_names_free(&n);
	return count;
}

static void names(void)
{
	struct sfs_record a, z;
	u64 head_a, head_z, dot;
	u8 dir[16], file[16], uuid[16];
	char removed[SFS_REMOVED_KEY_LEN + 1];
	int err;

	/* Attributes alone: the fragments are the old ones. The vector of the
	 * content is one step ahead as well, so that a sync sees the change. */
	load("/hello.txt", &a, &head_a);
	sfs_mut_chmod(&m, "/hello.txt", 0600);
	CHECK(sfs_mut_publish(&m) == 0, "commit");
	load("/hello.txt", &z, &head_z);
	check_successor("chmod", &a.meta, &z.meta, &z, head_a, &dot);
	CHECK(z.meta.nfrags == 1 && z.meta.frags[0].version == dot,
	      "version of the attributes");
	check_successor("chmod, content", &a.content, &z.content, &z, head_a,
			&dot);
	CHECK(z.content.nfrags == a.content.nfrags &&
	      memcmp(z.content.frags, a.content.frags,
		     a.content.nfrags * sizeof(*a.content.frags)) == 0,
	      "chmod touched the content");
	sfs_record_free(&a);

	/* A second name, and the first one away. */
	CHECK(sfs_mut_link(&m, "/hello.txt", "/dir/second") == 0 &&
	      sfs_mut_publish(&m) == 0, "link");
	load("/dir/second", &a, &head_a);
	CHECK(binding_names(&a) == 2, "%u names", binding_names(&a));
	sfs_record_free(&a);
	CHECK(sfs_mut_unlink(&m, "/hello.txt") == 0 &&
	      sfs_mut_publish(&m) == 0, "unlink");
	load("/dir/second", &a, &head_a);
	CHECK(binding_names(&a) == 1, "%u names", binding_names(&a));
	CHECK(memcmp(a.uuid, z.uuid, 16) == 0, "another unit");
	sfs_record_free(&a);
	sfs_record_free(&z);

	/* A directory moves: its record changes, those below it do not. */
	CHECK(ct_uuid(&m.c, "/dir/sub/deep.bin", file) == 0, "deep.bin");
	CHECK(ct_uuid(&m.c, "/dir", dir) == 0, "/dir");
	CHECK(ct_head(&m.c, file, &head_a) == 0, "head");
	CHECK(sfs_mut_rename(&m, "/dir", "/moved") == 0 &&
	      sfs_mut_publish(&m) == 0, "rename");
	CHECK(ct_uuid(&m.c, "/moved", uuid) == 0 &&
	      memcmp(uuid, dir, 16) == 0, "the directory is another unit");
	CHECK(ct_uuid(&m.c, "/moved/sub/deep.bin", uuid) == 0 &&
	      memcmp(uuid, file, 16) == 0, "deep.bin did not move");
	CHECK(ct_uuid(&m.c, "/dir/sub/deep.bin", uuid) == -ENOENT, "old path");
	CHECK(ct_head(&m.c, file, &head_z) == 0 && head_a == head_z,
	      "a record below the directory was written again");

	/* Removed: a record without names, under its own key. */
	CHECK(ct_uuid(&m.c, "/len16", uuid) == 0, "/len16");
	CHECK(sfs_mut_unlink(&m, "/len16") == 0 && sfs_mut_publish(&m) == 0,
	      "unlink");
	sfs_removed_key(uuid, (u8 *)removed);
	removed[SFS_REMOVED_KEY_LEN] = 0;
	load(removed, &a, &head_a);
	CHECK(binding_names(&a) == 0 && memcmp(a.uuid, uuid, 16) == 0,
	      "the removed unit");
	sfs_record_free(&a);

	/* A new directory with a file; both in one commit. */
	CHECK(sfs_mut_mkdir(&m, "/new") == 0 &&
	      sfs_mut_create(&m, "/new/file", 100, 3) == 0 &&
	      sfs_mut_symlink(&m, "/new/link", "file") == 0 &&
	      sfs_mut_publish(&m) == 0, "mkdir");
	load("/new", &a, &head_a);
	CHECK(a.has_entries_changed && !a.has_parent, "the new directory");

	/* The clock was set back: the directory keeps the later time, also when
	 * its attributes change in the same commit. */
	m.c.clock -= 3600;
	CHECK(sfs_mut_create(&m, "/new/late", 10, 4) == 0 &&
	      sfs_mut_chmod(&m, "/new", 0700) == 0 &&
	      sfs_mut_publish(&m) == 0, "a commit with an earlier clock");
	m.c.clock += 3600;
	load("/new", &z, &head_z);
	CHECK(z.has_entries_changed && z.ec_secs == a.ec_secs &&
	      z.ec_nsec == a.ec_nsec, "the time of its entries went back");
	sfs_record_free(&a);
	sfs_record_free(&z);

	/* An empty file gets its first content: the record takes the place of
	 * the one it was created with, once. Small metadata shares a block. */
	CHECK(sfs_mut_create(&m, "/new/empty", 0, 0) == 0 &&
	      sfs_mut_publish(&m) == 0, "create");
	load("/new/empty", &a, &head_a);
	CHECK(!a.has_parent && a.content.nfrags == 0, "the empty file");
	CHECK(sfs_mut_write(&m, "/new/empty", 0, 5000, 7) == 0 &&
	      sfs_mut_publish(&m) == 0, "first content");
	load("/new/empty", &z, &head_z);
	CHECK(!z.has_parent && head_z != head_a, "the empty state stays");
	CHECK(z.meta.nfrags == 1 && z.meta.frags[0].len < SFS_BASE_BLOCK &&
	      z.meta.frags[0].addr / SFS_BASE_BLOCK ==
	      (z.meta.frags[0].addr + z.meta.frags[0].len - 1) / SFS_BASE_BLOCK,
	      "the metadata lies in two blocks");
	sfs_record_free(&a);
	sfs_record_free(&z);
	CHECK(sfs_mut_write(&m, "/new/empty", 0, 5000, 8) == 0 &&
	      sfs_mut_publish(&m) == 0, "second content");
	load("/new/empty", &a, &head_a);
	CHECK(a.has_parent && a.parent == head_z, "the first content is gone");
	sfs_record_free(&a);
	err = sfs_mut_unlink(&m, "/new");
	CHECK(err == -ENOTEMPTY, "rmdir of a directory with entries: %d", err);
}

int main(int argc, char **argv)
{
	const char *path = argc > 3 ? argv[3] : "", *seed = NULL;
	char expect[600];
	FILE *f;
	u32 i;
	int k, err;

	for (k = 3; k + 1 < argc; k++)
		if (strcmp(argv[k], "--sign-seed") == 0)
			seed = argv[k + 1];
	if (argc < 3) {
		fprintf(stderr, "usage: %s <container> content|pinned|names|"
			"rechunk|nospace|huge|missing [<path>] "
			"[--sign-seed HEX]\n", argv[0]);
		return 2;
	}
	err = sfs_mut_open(&m, argv[1], 96, seed);
	if (err)
		return 1;
	if (strcmp(argv[2], "content") == 0)
		content(path);
	else if (strcmp(argv[2], "pinned") == 0)
		pinned();
	else if (strcmp(argv[2], "names") == 0)
		names();
	else if (strcmp(argv[2], "rechunk") == 0)
		rechunk(path);
	else if (strcmp(argv[2], "nospace") == 0)
		nospace(path);
	else if (strcmp(argv[2], "huge") == 0) {
		huge();
		sfs_mut_close(&m);
		return test_result("cowtest");
	} else if (strcmp(argv[2], "missing") == 0) {
		missing(path);
		sfs_mut_close(&m);
		return test_result("cowtest");
	} else
		return 2;
	CHECK(sfs_mut_verify_committed(&m) == 0, "the container");

	snprintf(expect, sizeof(expect), "%s.expect", argv[1]);
	CHECK(sfs_mut_emit_expect(&m, expect) == 0, "%s", expect);
	f = fopen(expect, "a");
	for (i = 0; f && i < g_nold; i++)
		if (g_old[i].gone)
			fprintf(f, "negver\t%s\t%llu\n", g_old[i].path,
				(unsigned long long)g_old[i].version);
		else
			fprintf(f, "ver\t%s\t%llu\t%llu\t%s\n", g_old[i].path,
				(unsigned long long)g_old[i].version,
				(unsigned long long)g_old[i].len, g_old[i].sum);
	CHECK(f && fclose(f) == 0, "%s", expect);
	sfs_mut_close(&m);
	return test_result("cowtest");
}
