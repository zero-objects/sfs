// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_verify — read containers the Rust engine wrote, with the parsers of the
 * module, and compare with what sfs-mkgolden says is in them.
 *
 *   sfs_verify <golden dir> [variant ...]      golden-<variant>.sfs/.manifest;
 *                                              without a list all of them, the
 *                                              vectors and damaged containers
 *   sfs_verify --image <container> <manifest>  one container
 *   sfs_verify --cat <container> <path>        SHA-256 of one file
 *   sfs_verify --check <container>             ct_check() only
 *
 * Manifest: "<path>\t<size>\t<sha256>", "<path>\tDIR\t-" and lines with '#':
 *   #attr <path> <perm octal> <type> [<uid>:<gid> [<secs>.<nsec>]]
 *   #type <path> <type>         #fragexp <path> <exp>
 *   #ls <prefix> <path,path,..> every key below the prefix, no other
 *   #neg <path>                 no such key
 *   #merged <path>              a second directory is one with it
 *   #walpending <n>             #walmaxseq <n>
 *   #key <hex>                  root key, if it is not the usual one
 * (fields are separated by tabs).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <fcntl.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "sfs_test.h"

/* ── Vectors ────────────────────────────────────────────────────────────── */

/* The value of `name=` in a line, cut at the next space. */
static char *field(char *line, const char *name)
{
	size_t n = strlen(name);
	char *p = line;

	while ((p = strstr(p, name)) != NULL) {
		if (p > line && (p[-1] == ' ' || p[-1] == '\0') && p[n] == '=')
			return p + n + 1;
		p += n;
	}
	return NULL;
}

struct bytes {
	u8 *p;
	u32 len;
};

static struct bytes field_hex(char *line, const char *name)
{
	struct bytes b = { NULL, 0 };
	char *v = field(line, name), *hex;
	size_t n;

	if (!v)
		return b;
	n = strcspn(v, " \n");
	hex = strndup(v, n);
	b.len = (u32)(n / 2);
	b.p = malloc(b.len + 1);
	if (hex && b.p && ct_hex(hex, b.p, b.len) != 0)
		b.len = 0;
	free(hex);
	return b;
}

static u64 field_num(char *line, const char *name)
{
	char *v = field(line, name);

	return v ? strtoull(v, NULL, 10) : 0;
}

/* One line of crypto-vectors.txt: 1 good, 0 bad, -1 none. */
static int crypto_vector(struct sfs_crypto *c, const u8 key[32],
			 const u8 uuid[16], char *line)
{
	struct sfs_blockctx ctx = {
		.frag = 3, .version = 0x10007,
		.key_epoch = field_num(line, "ep"),
	};
	struct bytes pt = field_hex(line, "pt"), ct = field_hex(line, "ct");
	struct bytes mac = field_hex(line, "mac"), aad = field_hex(line, "aad");
	struct bytes nonce = field_hex(line, "nonce");
	struct bytes body = field_hex(line, "body"), tag = field_hex(line, "tag");
	u8 *out = malloc(pt.len + ct.len + 64), got[32];
	u32 len = 0;
	int ok = -1;

	memcpy(ctx.uuid, uuid, 16);
	c->key_epoch = ctx.key_epoch;
	if (strncmp(line, "HMAC ", 5) == 0) {
		ok = sfs_header_mac(&sfs_openssl_backend, key, body.p, body.len,
				    got) == 0 && memcmp(got, mac.p, 32) == 0;
	} else if (strncmp(line, "FMAC ", 5) == 0) {
		ok = sfs_frag_mac(c, uuid, (u8)field_num(line, "stream"),
				  (u32)field_num(line, "frag"),
				  field_num(line, "ver"), pt.p, pt.len,
				  got) == 0 && memcmp(got, mac.p, 32) == 0;
	} else if (strncmp(line, "META ", 5) == 0) {
		ok = sfs_meta_seal(c, nonce.p, aad.p, aad.len, pt.p, pt.len,
				   out, &len) == 0 &&
		     len == ct.len && memcmp(out, ct.p, len) == 0 &&
		     sfs_meta_open(c, nonce.p, aad.p, aad.len, ct.p, ct.len,
				   out, &len) == 0 &&
		     len == pt.len && memcmp(out, pt.p, len) == 0;
	} else if (strncmp(line, "XTS ", 4) == 0 ||
		   strncmp(line, "GCM ", 4) == 0 ||
		   strncmp(line, "GCMRT ", 6) == 0 ||
		   strncmp(line, "GCMNT ", 6) == 0) {
		u16 suite = line[0] == 'X' ? SFS_CIPHER_XTS :
			    line[3] == ' ' ? SFS_CIPHER_GCM :
			    line[3] == 'R' ? SFS_CIPHER_GCM_RT :
					     SFS_CIPHER_GCM_NT;

		ok = sfs_decrypt_fragment(c, suite, &ctx, ct.p, ct.len, tag.p,
					  out, &len) == 0 &&
		     len >= pt.len && memcmp(out, pt.p, pt.len) == 0;
		/* A wrong tag must not open. */
		if (ok && tag.len) {
			tag.p[tag.len - 1] ^= 1;
			ok = sfs_decrypt_fragment(c, suite, &ctx, ct.p, ct.len,
						  tag.p, out, &len) != 0;
		}
	}
	free(pt.p); free(ct.p); free(mac.p); free(aad.p);
	free(nonce.p); free(body.p); free(tag.p); free(out);
	return ok;
}

static void check_crypto_vectors(const char *dir)
{
	static char line[1 << 17];
	char path[512];
	struct sfs_crypto c;
	u8 key[32], uuid[16];
	int i, ok, good = 0, total = 0, macs = 0, nt = 0;
	FILE *f;

	for (i = 0; i < 32; i++)
		key[i] = (u8)i;
	for (i = 0; i < 16; i++)
		uuid[i] = (u8)(0xa0 + i);
	snprintf(path, sizeof(path), "%s/crypto-vectors.txt", dir);
	f = fopen(path, "r");
	CHECK(f != NULL, "%s: %s", path, strerror(errno));
	if (!f)
		return;
	CHECK(sfs_crypto_init(&c, &sfs_openssl_backend, key, SFS_CIPHER_GCM,
			      SFS_CIPHER_XTS, 0) == 0, "crypto init");
	while (fgets(line, sizeof(line), f)) {
		struct bytes k_int = field_hex(line, "k_int");

		if (k_int.p) {
			memcpy(c.k_int, k_int.p, 32);
			c.k_int_ready = 1;
			free(k_int.p);
			continue;
		}
		ok = crypto_vector(&c, key, uuid, line);
		if (ok < 0)
			continue;
		total++;
		good += ok;
		macs += strncmp(line, "FMAC ", 5) == 0;
		nt += strncmp(line, "GCMNT ", 6) == 0;
		CHECK(ok, "vector: %.60s", line);
	}
	fclose(f);
	CHECK(macs && nt, "no fragment MAC or no suite 4 among the vectors");
	printf("  crypto vectors: %d/%d\n", good, total);
}

static void check_fragexp_vectors(const char *dir)
{
	char path[512], line[256];
	unsigned long long size;
	unsigned int exp, n = 0;
	FILE *f;

	snprintf(path, sizeof(path), "%s/fragexp-vectors.txt", dir);
	f = fopen(path, "r");
	CHECK(f != NULL, "%s: %s", path, strerror(errno));
	while (f && fgets(line, sizeof(line), f)) {
		if (sscanf(line, "FEXP size=%llu exp=%u", &size, &exp) != 2)
			continue;
		n++;
		CHECK(sfs_derive_fragsize_exp(size) == exp,
		      "fragment size of %llu: %u, not %u", size,
		      sfs_derive_fragsize_exp(size), exp);
	}
	if (f)
		fclose(f);
	CHECK(n, "no fragment size vectors");
	printf("  fragment size vectors: %u\n", n);
}

/* ── One container ──────────────────────────────────────────────────────── */

static int hash_cb(void *ud, const u8 *p, u32 len)
{
	return EVP_DigestUpdate(ud, p, len) == 1 ? 0 : -EIO;
}

/* SHA-256 of a file, a fragment at a time; with what the WAL holds. */
static int hash_file(struct ct *c, const struct sfs_wal_overlay *wal,
		     const struct sfs_record *rec, u64 *size, char hex[65])
{
	const struct sfs_wal_unit *u = wal ? sfs_wal_overlay_unit(wal, rec->uuid)
					   : NULL;
	EVP_MD_CTX *md = EVP_MD_CTX_new();
	u8 *all, digest[32];
	u64 len, end;
	int err;

	*size = sfs_record_size(rec);
	if (!md || EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1) {
		err = -ENOMEM;
	} else if (!u) {
		err = ct_content_each(c, rec, hash_cb, md);
	} else {
		end = sfs_wal_unit_max_end(u);
		err = ct_content(c, rec, &all, &len);
		if (!err) {
			if (end > len) {
				all = realloc(all, end);
				memset(all + len, 0, end - len);
				len = end;
			}
			sfs_wal_apply(u, all, 0, len);
			err = hash_cb(md, all, (u32)len);
			*size = len;
			free(all);
		}
	}
	if (!err)
		EVP_DigestFinal_ex(md, digest, NULL);
	EVP_MD_CTX_free(md);
	if (!err)
		ct_hexstr(digest, 32, hex);
	return err;
}

static const char *type_of(const struct sfs_record *rec, u32 kind)
{
	return kind == SFS_ATTR_KIND_SYMLINK ? "symlink"
	     : rec->content.present ? "file" : "dir";
}

/* `f`: the fields after the path. */
static void check_attr(struct ct *c, const struct sfs_record *rec,
		       const char *path, char **f, int nf)
{
	struct sfs_attr at = { 0 };
	u32 kind = rec->content.present ? SFS_ATTR_KIND_FILE
					: SFS_ATTR_KIND_DIR;
	unsigned int uid, gid, nsec;
	long long secs;
	int err;

	err = sfs_meta_read_attr(&c->crypto, ct_read_block, c, rec, &at, &kind);
	if (err == -ENOENT) {	/* what a mount shows for a unit without any */
		at.mode = rec->content.present ? SFS_MODE_FILE_DEFAULT
					       : SFS_MODE_DIR_DEFAULT;
		err = 0;
	}
	CHECK(err == 0, "%s: attributes: %d", path, err);
	if (nf > 0)
		CHECK((at.mode & 07777) == strtoul(f[0], NULL, 8),
		      "%s: mode %o, not %s", path, at.mode & 07777, f[0]);
	if (nf > 1)
		CHECK(strcmp(type_of(rec, kind), f[1]) == 0, "%s: %s, not %s",
		      path, type_of(rec, kind), f[1]);
	if (nf > 2 && sscanf(f[2], "%u:%u", &uid, &gid) == 2)
		CHECK(at.uid == uid && at.gid == gid, "%s: owner %u:%u, not %s",
		      path, at.uid, at.gid, f[2]);
	if (nf > 3 && sscanf(f[3], "%lld.%u", &secs, &nsec) == 2)
		CHECK(at.mtime == secs && at.mtime_nsec == nsec,
		      "%s: mtime %lld.%09u, not %s", path, (long long)at.mtime,
		      at.mtime_nsec, f[3]);
}

struct key_list {
	char **v;
	size_t n, cap;
};

static int key_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct key_list *l = ud;

	(void)val;
	(void)vlen;
	if (klen >= 5 && memcmp(key, ".sfs/", 5) == 0)
		return 0;
	if (l->n == l->cap) {
		l->cap = l->cap ? l->cap * 2 : 1024;
		l->v = realloc(l->v, l->cap * sizeof(*l->v));
	}
	l->v[l->n] = strndup((const char *)key, klen);
	return l->v[l->n++] ? 0 : -ENOMEM;
}

static int str_cmp(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

/* A name-by-name comparison; a count hides an error in a subdirectory. */
static void check_ls(struct ct *c, const char *prefix, char *names)
{
	struct key_list l = { 0 };
	char *tok, *save = NULL;
	size_t i, want = 0;
	int err;

	err = sfs_trie_scan(c, ct_read_block, &c->crypto, c->hdr.key_root,
			    (const u8 *)prefix, (u32)strlen(prefix), key_cb,
			    &l);
	CHECK(err == 0, "scan of '%s': %d", prefix, err);
	if (l.n)
		sfs_sort(l.v, l.n, sizeof(*l.v), str_cmp);
	for (tok = strtok_r(names, ",", &save); tok;
	     tok = strtok_r(NULL, ",", &save)) {
		want++;
		CHECK(l.n && bsearch(&tok, l.v, l.n, sizeof(*l.v), str_cmp),
		      "'%s' is not listed", tok);
	}
	CHECK(want == l.n, "%zu keys below '%s', not %zu", l.n, prefix, want);
	for (i = 0; i < l.n; i++)
		free(l.v[i]);
	free(l.v);
}

static void check_is_merged(struct ct *c, const char *path)
{
	struct sfs_merged *m;
	u8 uuid[16];
	u32 n = 0, i, hits = 0;

	CHECK(ct_uuid(c, path, uuid) == 0, "%s: not there", path);
	CHECK(sfs_merged_load(&c->cow, &c->cat, c->hdr.key_root,
			      c->hdr.id_root, &m, &n) == 0,
	      "merged directories");
	for (i = 0; i < n; i++)
		hits += memcmp(m[i].holder, uuid, 16) == 0;
	CHECK(hits, "no directory is one with %s", path);
	sfs_free(m);
}

struct expect {
	struct ct *c;
	struct sfs_wal_overlay wal;
	int files, attrs;
};

static void check_line(struct expect *x, char *line)
{
	struct ct *c = x->c;
	struct sfs_record rec;
	char *f[6], *p = line, hex[65];
	u64 head, size;
	int n = 0, err;

	while (n < 6 && (f[n] = strsep(&p, "\t")) != NULL)
		n++;
	if (strcmp(f[0], "#walpending") == 0 && n > 1) {
		CHECK(x->wal.nrec == strtoull(f[1], NULL, 10),
		      "%u WAL records, not %s", x->wal.nrec, f[1]);
		return;
	}
	if (strcmp(f[0], "#walmaxseq") == 0 && n > 1) {
		CHECK(x->wal.max_seq == strtoull(f[1], NULL, 10),
		      "last WAL record %llu, not %s",
		      (unsigned long long)x->wal.max_seq, f[1]);
		return;
	}
	if (strcmp(f[0], "#ls") == 0 && n > 2) {
		check_ls(c, f[1], f[2]);
		return;
	}
	if (strcmp(f[0], "#neg") == 0 && n > 1) {
		u8 uuid[16];

		CHECK(ct_uuid(c, f[1], uuid) == -ENOENT, "%s is there", f[1]);
		return;
	}
	if (strcmp(f[0], "#merged") == 0 && n > 1) {
		check_is_merged(c, f[1]);
		return;
	}
	if (f[0][0] == '#' && strcmp(f[0], "#attr") != 0 &&
	    strcmp(f[0], "#type") != 0 && strcmp(f[0], "#fragexp") != 0)
		return;		/* for others */
	if (n < 3)
		return;

	err = ct_record_of(c, f[0][0] == '#' ? f[1] : f[0], &head, &rec);
	CHECK(err == 0, "%s %s: %d", f[0], f[1], err);
	if (err)
		return;
	if (strcmp(f[0], "#attr") == 0) {
		check_attr(c, &rec, f[1], f + 2, n - 2);
		x->attrs++;
	} else if (strcmp(f[0], "#type") == 0) {
		struct sfs_attr at;
		u32 kind = 0;

		(void)sfs_meta_read_attr(&c->crypto, ct_read_block, c, &rec,
					 &at, &kind);
		CHECK(strcmp(type_of(&rec, kind), f[2]) == 0, "%s: %s, not %s",
		      f[1], type_of(&rec, kind), f[2]);
	} else if (strcmp(f[0], "#fragexp") == 0) {
		CHECK(rec.content.fragsize_exp == strtoul(f[2], NULL, 10),
		      "%s: fragments of 2^%u, not 2^%s", f[1],
		      rec.content.fragsize_exp, f[2]);
	} else if (strcmp(f[1], "DIR") == 0) {
		CHECK(!rec.content.present, "%s: not a directory", f[0]);
	} else {
		err = hash_file(c, &x->wal, &rec, &size, hex);
		CHECK(err == 0, "%s: read: %d", f[0], err);
		if (!err) {
			CHECK(size == strtoull(f[1], NULL, 10),
			      "%s: %llu bytes, not %s", f[0],
			      (unsigned long long)size, f[1]);
			CHECK(strcmp(hex, f[2]) == 0, "%s: content", f[0]);
		}
		x->files++;
	}
	sfs_record_free(&rec);
}

static void check_image(const char *path, const char *manifest)
{
	/* The list of names of a large directory is one line. */
	static char line[1 << 20];
	struct ct c;
	struct expect x = { .c = &c };
	FILE *f = fopen(manifest, "r");
	int err;

	CHECK(f != NULL, "%s: %s", manifest, strerror(errno));
	if (!f)
		return;
	while (fgets(line, sizeof(line), f)) {
		line[strcspn(line, "\n")] = 0;
		if (strncmp(line, "#key\t", 5) == 0)
			setenv("SFS_CT_KEY", line + 5, 1);
	}
	rewind(f);
	err = ct_open(&c, path, CT_RO, NULL);
	unsetenv("SFS_CT_KEY");
	CHECK(err == 0, "%s: %d", path, err);
	if (err) {
		fclose(f);
		return;
	}
	if (c.hdr.wal_region_offset) {
		err = sfs_wal_replay(&c, ct_read_block, &c.crypto,
				     c.hdr.wal_region_offset, c.size,
				     c.hdr.wal_applied_seq, &x.wal);
		CHECK(err == 0, "WAL: %d", err);
	}
	while (fgets(line, sizeof(line), f)) {
		line[strcspn(line, "\n")] = 0;
		if (line[0])
			check_line(&x, line);
	}
	fclose(f);
	err = ct_check(&c);
	CHECK(err == 0, "%s: check: %d", path, err);
	printf("  %d files, %d attributes; content suite %u, signing mode %u\n",
	       x.files, x.attrs, c.hdr.content_cipher, c.crypto.sign_mode);
	sfs_wal_overlay_free(&x.wal);
	ct_close(&c);
}

static void check_variant(const char *dir, const char *variant)
{
	char path[512], manifest[512];

	printf("- golden-%s\n", variant);
	snprintf(path, sizeof(path), "%s/golden-%s.sfs", dir, variant);
	snprintf(manifest, sizeof(manifest), "%s/golden-%s.manifest", dir,
		 variant);
	check_image(path, manifest);
}

/* ── Containers that must not be read ───────────────────────────────────── */

static int copy_file(const char *from, const char *to)
{
	u8 buf[65536];
	FILE *a = fopen(from, "rb"), *b = fopen(to, "wb");
	size_t n;
	int err = a && b ? 0 : -errno;

	while (!err && (n = fread(buf, 1, sizeof(buf), a)) > 0)
		if (fwrite(buf, 1, n, b) != n)
			err = -EIO;
	if (a)
		fclose(a);
	if (b && fclose(b))
		err = -EIO;
	return err;
}

/*
 * A signed record with one byte changed, sealed again with the right key: only
 * the signature can tell. The copy with the changed signature stays on disk for
 * the test in the VM.
 */
static void check_bad_signature(const char *dir, const char *variant)
{
	char from[512], to[512];
	struct sfs_record rec, bad;
	struct ct c;
	u64 head;
	int pass, err;

	snprintf(from, sizeof(from), "%s/golden-%s.sfs", dir, variant);
	printf("- golden-%s, damaged records\n", variant);
	for (pass = 0; pass < 2; pass++) {
		u8 *plain = NULL, *sealed, *at;
		u32 len = 0, total = 0;

		snprintf(to, sizeof(to), "%s/golden-%s-%s.sfs", dir, variant,
			 pass ? "tampered-payload" : "tampered");
		err = copy_file(from, to);
		CHECK(err == 0, "copy to %s: %d", to, err);
		err = ct_open(&c, to, CT_RO, NULL);
		CHECK(err == 0, "%s: %d", to, err);
		if (err)
			return;
		err = ct_record_of(&c, "/hello.txt", &head, &rec);
		CHECK(err == 0 && rec.sig, "/hello.txt: %d, signed %d", err,
		      rec.sig != NULL);
		err = sfs_record_encode(&rec, &plain, &len);
		CHECK(err == 0, "encode: %d", err);
		sealed = malloc(len + 64);
		if (err || !sealed || !rec.sig)
			return;
		/* Find the bytes in the encoded record. */
		if (pass == 0) {
			at = memmem(plain, len, rec.sig, 64);
		} else {
			at = memmem(plain, len, rec.content.frags[0].mac, 32);
		}
		CHECK(at != NULL, "bytes to change");
		if (at)
			at[7] ^= 1;
		sfs_put32(plain + len - 4, sfs_crc32(plain, len - 4));
		err = sfs_enc_record_seal(&c.crypto, sealed, head, plain, len,
					  &total);
		CHECK(err == 0, "seal: %d", err);
		if (!err) {
			int fd = open(to, O_WRONLY);

			CHECK(pwrite(fd, sealed, total, (off_t)head) ==
			      (ssize_t)total, "write");
			close(fd);
			err = ct_record(&c, head, &bad);
			CHECK(err == -EUCLEAN, "%s: the record is %d", to, err);
			if (!err)
				sfs_record_free(&bad);
		}
		free(sealed);
		sfs_free(plain);
		sfs_record_free(&rec);
		ct_close(&c);
	}
}

/* Containers from before v14 are not read and not changed. */
static void check_old_formats(const char *dir)
{
	static const int versions[] = { 12, 13 };
	char path[512], before[65], after[65];
	u32 i;

	for (i = 0; i < 2; i++) {
		struct ct c;
		u8 *bytes;
		long n;
		FILE *f;
		int err, mode;

		snprintf(path, sizeof(path), "%s/golden-v%d.sfs", dir,
			 versions[i]);
		printf("- golden-v%d is refused\n", versions[i]);
		for (mode = CT_RO; mode <= CT_RW; mode++) {
			f = fopen(path, "rb");
			CHECK(f != NULL, "%s: %s", path, strerror(errno));
			if (!f)
				return;
			fseek(f, 0, SEEK_END);
			n = ftell(f);
			rewind(f);
			bytes = malloc((size_t)n + 1);
			CHECK(fread(bytes, 1, (size_t)n, f) == (size_t)n,
			      "read");
			fclose(f);
			ct_sha256(bytes, (u64)n, mode ? after : before);
			free(bytes);
			err = ct_open(&c, path, mode, NULL);
			CHECK(err == -EPROTONOSUPPORT, "open: %d", err);
			if (!err)
				ct_close(&c);
		}
		CHECK(strcmp(before, after) == 0, "%s was changed", path);
	}
}

/* ── ───────────────────────────────────────────────────────────────────── */

static int cat(const char *image, const char *path)
{
	struct sfs_record rec;
	struct ct c;
	char hex[65];
	u64 head, size;
	int err = ct_open(&c, image, CT_RO, NULL);

	if (err)
		return 1;
	err = ct_record_of(&c, path, &head, &rec);
	if (!err) {
		err = hash_file(&c, NULL, &rec, &size, hex);
		sfs_record_free(&rec);
	}
	if (err)
		fprintf(stderr, "%s: %s\n", path, strerror(-err));
	else
		printf("%s\n", hex);
	ct_close(&c);
	return err ? 1 : 0;
}

static int check_only(const char *image)
{
	struct ct c;
	int n;

	if (ct_open(&c, image, CT_RO, NULL))
		return 1;
	n = ct_check(&c);
	ct_close(&c);
	printf("%s: %s\n", image, n ? "FAIL" : "clean");
	return n ? 1 : 0;
}

int main(int argc, char **argv)
{
	static const char *const all[] = {
		"none", "xts", "gcm", "history", "pinned", "wal", "merged",
		"signed-xts", "signed-gcm", "writerset", "writerset-removed",
		"lifted-v13", "lifted-signed", "strain", "resolved",
	};
	int i;

	if (argc >= 4 && strcmp(argv[1], "--image") == 0) {
		printf("- %s\n", argv[2]);
		check_image(argv[2], argv[3]);
		return test_result("sfs_verify");
	}
	if (argc == 4 && strcmp(argv[1], "--cat") == 0)
		return cat(argv[2], argv[3]);
	if (argc == 3 && strcmp(argv[1], "--check") == 0)
		return check_only(argv[2]);
	if (argc < 2 || argv[1][0] == '-') {
		fprintf(stderr, "usage: %s <golden dir> [variant ...]\n"
			"       %s --image <container> <manifest>\n"
			"       %s --cat <container> <path>\n"
			"       %s --check <container>\n", argv[0], argv[0],
			argv[0], argv[0]);
		return 2;
	}
	for (i = 2; i < argc; i++)
		check_variant(argv[1], argv[i]);
	if (argc == 2) {
		check_crypto_vectors(argv[1]);
		check_fragexp_vectors(argv[1]);
		for (i = 0; i < (int)(sizeof(all) / sizeof(all[0])); i++)
			check_variant(argv[1], all[i]);
		check_bad_signature(argv[1], "signed-gcm");
		check_bad_signature(argv[1], "writerset");
		check_old_formats(argv[1]);
	}
	return test_result("sfs_verify");
}
