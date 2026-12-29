// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_waltest — the first commit on a container with pending WAL records.
 *
 * Folds them as the module does: one new record per unit, the id catalog, and
 * one header commit that also says up to which record the WAL is done. Then the
 * container alone must hold what the manifest says, and the WAL has nothing to
 * replay. A power cut before the header leaves the WAL as it was.
 *
 * Then it writes records of its own, as an fsync in the module does, and leaves
 * them there: Rust has to read them.
 *
 * Usage: sfs_waltest <container> <manifest>   (golden-wal, changed in place;
 *                                              <container>.expect for
 *                                              sfs_cowcheck.sh)
 */
#include "sfs_test.h"

static int replay(struct ct *c, struct sfs_wal_overlay *ov)
{
	memset(ov, 0, sizeof(*ov));
	return sfs_wal_replay(c, ct_read_block, &c->crypto,
			      c->hdr.wal_region_offset, c->size,
			      c->hdr.wal_applied_seq, ov);
}

static int fold(struct ct *c, const struct sfs_wal_overlay *ov)
{
	u64 head, addr;
	u32 i;
	int err = 0;

	ct_begin(c);
	for (i = 0; i < ov->n && !err; i++) {
		err = ct_head(c, ov->u[i].uuid, &head);
		if (!err)
			err = sfs_wal_checkpoint_unit(&c->cow, &ov->u[i], head,
						      &addr);
		if (!err)
			err = ct_put_head(c, ov->u[i].uuid, addr);
	}
	if (err) {
		ct_abort(c);
		return err;
	}
	sfs_put64(c->body + SFS_H_WAL_APPLIED_SEQ_OFF, ov->max_seq);
	err = ct_commit(c);
	if (!err)
		c->hdr.wal_applied_seq = ov->max_seq;
	return err;
}

/* Records behind each other in the region, from its start. */
struct log {
	u8 buf[128 << 10];
	u64 at, seq;
};

static int add(struct ct *c, struct log *l, u16 suite, const u8 uuid[16],
	       u64 off, const u8 *data, u32 len)
{
	u64 n = sfs_wal_record_len(suite, len);
	int err;

	if (!n || l->at + n > sizeof(l->buf))
		return -EINVAL;
	memcpy(l->buf + l->at + SFS_WAL_PREFIX_LEN, data, len);
	err = sfs_wal_encode(&c->crypto, suite, uuid, l->seq++, off, len,
			     l->buf + l->at);
	l->at += n;
	return err;
}

/* `path` with writes that are only in the WAL; *all and *len become what it holds
 * then. */
static int write_records(struct ct *c, const char *path, u16 suite, u8 **all,
			 u64 *len)
{
	static struct log l;
	struct sfs_wal_overlay ov;
	struct sfs_record rec;
	u8 data[5000], *now;
	u64 head, i, torn;
	int err;

	for (i = 0; i < sizeof(data); i++)
		data[i] = (u8)(i * 7 + suite);
	err = ct_record_of(c, path, &head, &rec);
	if (err)
		return err;
	now = realloc(*all, *len + 90);
	if (!now)
		return -ENOMEM;
	*all = now;
	memset(&l, 0, sizeof(l));
	l.seq = c->hdr.wal_applied_seq + 1 + SFS_WAL_SEQ_GAP;
	err = add(c, &l, suite, rec.uuid, 10, data, 5000);
	memcpy(now + 10, data, 5000);
	if (!err)
		err = add(c, &l, suite, rec.uuid, *len - 10, data, 100);
	memcpy(now + *len - 10, data, 100);
	*len += 90;
	if (!err)
		err = add(c, &l, suite, rec.uuid, 4093, data + 50, 7);
	memcpy(now + 4093, data + 50, 7);
	/* A power cut in the next fsync, which had two: the second one is whole. */
	torn = l.at;
	if (!err)
		err = add(c, &l, suite, rec.uuid, 0, data, 300);
	if (!err)
		err = add(c, &l, suite, rec.uuid, 6000, data, 300);
	l.buf[torn + 100] ^= 1;
	if (!err)
		err = ct_write_direct(c, c->hdr.wal_region_offset, l.buf,
				      sizeof(l.buf));
	if (!err)
		err = replay(c, &ov);
	if (!err) {
		CHECK(ov.nrec == 3 && ov.n == 1, "suite %u: %u records of %u units",
		      suite, ov.nrec, ov.n);
		sfs_wal_overlay_free(&ov);
	}
	/* The next session writes where the torn one was. What is behind it stays
	 * gone. */
	l.buf[torn + 100] ^= 1;
	i = l.at;
	l.at = torn;
	l.seq = c->hdr.wal_applied_seq + 1 + 2 * SFS_WAL_SEQ_GAP;
	if (!err)
		err = add(c, &l, suite, rec.uuid, 0, data + 1, 300);
	memcpy(now, data + 1, 300);
	l.at = i;
	if (!err)
		err = ct_write_direct(c, c->hdr.wal_region_offset, l.buf,
				      sizeof(l.buf));
	if (!err)
		err = replay(c, &ov);
	if (!err) {
		CHECK(ov.nrec == 4, "suite %u: %u records", suite, ov.nrec);
		sfs_wal_overlay_free(&ov);
	}
	sfs_record_free(&rec);
	return err;
}

int main(int argc, char **argv)
{
	static const u16 suites[] = { SFS_CIPHER_NONE, SFS_CIPHER_GCM_NT,
				      SFS_CIPHER_XTS };
	char line[4096], expect[600], *f[3], *p, sum[65];
	struct sfs_wal_overlay ov;
	struct sfs_record rec;
	struct ct c;
	FILE *in, *out;
	u32 pending, i;
	u64 head, len, cut;
	u8 *all;
	int err, n;

	if (argc != 3) {
		fprintf(stderr, "usage: %s <container> <manifest>\n", argv[0]);
		return 2;
	}
	/* The power goes at every write of the fold in turn. */
	for (cut = 0;; cut++) {
		if (ct_open(&c, argv[1], CT_RW, NULL))
			return 1;
		CHECK(c.fa.cap <= c.hdr.wal_region_offset,
		      "the space to write in reaches into the WAL");
		CHECK(replay(&c, &ov) == 0 && ov.nrec > 0 && ov.n > 0,
		      "before write %llu: %u records",
		      (unsigned long long)cut, ov.nrec);
		pending = ov.nrec;
		c.write_limit = c.writes + cut;
		err = fold(&c, &ov);
		sfs_wal_overlay_free(&ov);
		if (!err)
			break;
		CHECK(err == -EIO, "fold: %d", err);
		ct_close(&c);
		if (g_fail || cut > 1000)
			return test_result("waltest");
	}
	printf("  %u records folded, %llu cuts before\n", pending,
	       (unsigned long long)cut);
	ct_close(&c);

	if (ct_open(&c, argv[1], CT_RW, NULL))
		return 1;
	CHECK(replay(&c, &ov) == 0 && ov.nrec == 0, "%u records are left",
	      ov.nrec);
	sfs_wal_overlay_free(&ov);
	in = fopen(argv[2], "r");
	snprintf(expect, sizeof(expect), "%s.expect", argv[1]);
	out = fopen(expect, "w");
	CHECK(in && out, "%s, %s", argv[2], expect);
	while (in && out && fgets(line, sizeof(line), in)) {
		line[strcspn(line, "\n")] = 0;
		p = line;
		for (n = 0; n < 3 && (f[n] = strsep(&p, "\t")); n++)
			;
		if (n < 3 || f[0][0] != '/')
			continue;
		err = ct_record_of(&c, f[0], &head, &rec);
		if (!err) {
			err = ct_content(&c, &rec, &all, &len);
			sfs_record_free(&rec);
		}
		CHECK(err == 0, "%s: %d", f[0], err);
		if (err)
			continue;
		ct_sha256(all, len, sum);
		CHECK(strcmp(sum, f[2]) == 0 && len == strtoull(f[1], NULL, 10),
		      "%s: %llu bytes, content %s", f[0],
		      (unsigned long long)len, sum);
		/* A record names its suite, so any of them will do. */
		for (i = 0; i < 3 && len > 5000; i++) {
			err = write_records(&c, f[0], suites[i], &all, &len);
			CHECK(err == 0, "suite %u: records: %d", suites[i], err);
			CHECK(replay(&c, &ov) == 0 && ov.n == 1, "replay");
			if (!g_fail && i < 2)
				err = fold(&c, &ov);
			sfs_wal_overlay_free(&ov);
			if (g_fail || i == 2)
				break;
			CHECK(err == 0, "suite %u: fold: %d", suites[i], err);
			free(all);
			err = err ? err : ct_record_of(&c, f[0], &head, &rec);
			if (err)
				return test_result("waltest");
			err = ct_content(&c, &rec, &all, &len);
			sfs_record_free(&rec);
		}
		ct_sha256(all, len, sum);
		fprintf(out, "cur\t%s\t%llu\t%s\n", f[0],
			(unsigned long long)len, sum);
		free(all);
	}
	if (in)
		fclose(in);
	if (out)
		fclose(out);
	CHECK(ct_check(&c) == 0, "the container");
	ct_close(&c);
	return test_result("waltest");
}
