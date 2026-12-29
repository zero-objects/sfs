// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_mkfs — make a container (format v14) and, if wanted, put files into it.
 *
 *   sfs_mkfs [--cipher none|xts|gcm|gcm-nt] [--size BYTES[K|M|G]] [--pad]
 *            <container> [<path> <data> ...]
 *
 * <container>: a file, made or overwritten, or a block device, whose old
 * content is discarded. <data>: a file name, @literal, or "" for none. The
 * directories on the way to a path are made too.
 *
 * --size is for files: without it an existing file keeps its size, a new one
 * gets 64 MiB. --cipher is the suite of the content (default none); gcm is
 * the nonce-per-write suite, as gcm-nt. Metadata is always GCM. --pad stores
 * whole fragments only (pad_blocks).
 *
 * The root key is the one of the test containers, or SFS_CT_KEY (sfs_ct.h).
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "sfs_ct.h"

#define NEW_FILE_SIZE (64ULL << 20)

static int usage(const char *me)
{
	fprintf(stderr, "usage: %s [--cipher none|xts|gcm|gcm-nt] "
		"[--size BYTES[K|M|G]] [--pad] <container> [<path> <data> ...]\n"
		"  <data>: a file name, @literal, or \"\" for none\n", me);
	return 2;
}

static int parse_size(const char *s, u64 *out)
{
	char *end;
	unsigned long long v = strtoull(s, &end, 10);

	switch (*end) {
	case 'G': v <<= 10; /* fall through */
	case 'M': v <<= 10; /* fall through */
	case 'K': v <<= 10; end++; break;
	default: break;
	}
	*out = v;
	return end == s || *end ? -EINVAL : 0;
}

static u8 *load_data(const char *arg, u64 *len)
{
	FILE *f;
	long n;
	u8 *b;

	if (arg[0] == '@' || arg[0] == '\0') {
		if (arg[0])
			arg++;
		*len = strlen(arg);
		b = malloc(*len + 1);
		if (b)
			memcpy(b, arg, *len);
		return b;
	}
	f = fopen(arg, "rb");
	if (!f || fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0) {
		perror(arg);
		if (f)
			fclose(f);
		return NULL;
	}
	rewind(f);
	b = malloc((size_t)n + 1);
	if (b && fread(b, 1, (size_t)n, f) != (size_t)n) {
		perror(arg);
		free(b);
		b = NULL;
	}
	fclose(f);
	*len = (u64)n;
	return b;
}

/* A new file with this content, under the binding the names give it. */
static int put_file(struct ct *c, const char *path, const u8 *data, u64 len)
{
	u8 exp = sfs_derive_fragsize_exp(len), uuid[SFS_UUID_LEN];
	u32 n = (u32)((len + (1ULL << exp) - 1) >> exp), i;
	struct sfs_cow_change ch = { .uuid = uuid, .final_size = len };
	struct sfs_cow_frag *frags;
	u64 addr;
	u8 *last;
	int err;

	if (sfs_ns_lookup(&c->ns, (const u8 *)path, (u32)strlen(path), uuid) !=
	    SFS_NS_ADDED)
		return -EINVAL;
	frags = calloc(n + 1, sizeof(*frags));
	last = calloc(1, (size_t)1 << exp);
	if (!frags || !last) {
		err = -ENOMEM;
		goto out;
	}
	for (i = 0; i < n; i++) {
		u64 at = (u64)i << exp;

		frags[i].frag = i;
		frags[i].plain = data + at;
		if (len - at < (1ULL << exp)) {
			memcpy(last, data + at, len - at);
			frags[i].plain = last;
		}
	}
	ch.dirty = frags;
	ch.ndirty = n;
	sfs_nscommit_take(&c->nc, uuid, &ch.binding, &ch.binding_len);
	err = sfs_cow_commit_unit(&c->cow, &ch, &addr);
	if (!err)
		err = ct_put_head(c, uuid, addr);
	if (!err)
		printf("  + %s: %llu bytes, %u fragments\n", path,
		       (unsigned long long)len, n);
out:
	free(last);
	free(frags);
	return err;
}

static int fill(const char *container, char **pair, int npairs)
{
	struct ct c;
	u8 uuid[SFS_UUID_LEN];
	int i, err = ct_open(&c, container, CT_RW, NULL);

	if (err)
		return err;
	/* The unit with the attributes and times of the root, as every writer
	 * makes it. */
	err = sfs_ns_touch(&c.ns, sfs_root_parent, c.cow.now(&c), 0);
	for (i = 0; i < npairs && !err; i++) {
		err = sfs_rand_bytes(uuid, sizeof(uuid));
		if (!err)
			err = sfs_ns_add(&c.ns, (const u8 *)pair[2 * i],
					 (u32)strlen(pair[2 * i]), uuid);
	}
	ct_begin(&c);
	if (!err)
		err = ct_ns_begin(&c, 0);
	for (i = 0; i < npairs && !err; i++) {
		u64 len;
		u8 *data = load_data(pair[2 * i + 1], &len);

		err = data ? put_file(&c, pair[2 * i], data, len) : -ENOENT;
		free(data);
	}
	if (!err)
		err = ct_ns_finish(&c);
	ct_ns_free(&c);
	if (!err)
		err = ct_commit(&c);
	if (err)
		fprintf(stderr, "%s: %s\n", container, strerror(-err));
	ct_close(&c);
	return err;
}

int main(int argc, char **argv)
{
	struct ct_new how = { .content_cipher = SFS_CIPHER_NONE };
	struct stat st;
	u64 size = 0;
	int i;

	for (i = 1; i < argc && strncmp(argv[i], "--", 2) == 0; i++) {
		const char *v = i + 1 < argc ? argv[i + 1] : "";

		if (strcmp(argv[i], "--pad") == 0) {
			how.pad_blocks = 1;
			continue;
		}
		if (strcmp(argv[i], "--size") == 0) {
			if (parse_size(v, &size))
				return usage(argv[0]);
		} else if (strcmp(argv[i], "--cipher") == 0) {
			if (strcmp(v, "none") == 0)
				how.content_cipher = SFS_CIPHER_NONE;
			else if (strcmp(v, "xts") == 0)
				how.content_cipher = SFS_CIPHER_XTS;
			else if (strcmp(v, "gcm") == 0 ||
				 strcmp(v, "gcm-nt") == 0)
				how.content_cipher = SFS_CIPHER_GCM_NT;
			else
				return usage(argv[0]);
		} else {
			return usage(argv[0]);
		}
		i++;
	}
	if (i >= argc || (argc - i) % 2 == 0)
		return usage(argv[0]);
	if (size == 0 && (stat(argv[i], &st) != 0 ||
			  (S_ISREG(st.st_mode) && st.st_size == 0)))
		size = NEW_FILE_SIZE;

	if (ct_create(argv[i], size, &how) ||
	    fill(argv[i], argv + i + 1, (argc - i - 1) / 2))
		return 1;
	printf("%s: sfs v%u container, %d file(s)\n", argv[i],
	       SFS_FORMAT_VERSION, (argc - i - 1) / 2);
	return 0;
}
