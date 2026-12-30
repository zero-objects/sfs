// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_ct — an open container in userspace. See sfs_ct.h.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifdef __linux__
#include <linux/fs.h>
#endif
#include <openssl/sha.h>

#include "sfs_ct.h"

/* ── Small helpers ──────────────────────────────────────────────────────── */

u64 ct_round_up(u64 n)
{
	return n ? (n + SFS_BASE_BLOCK - 1) & ~((u64)SFS_BASE_BLOCK - 1)
		 : SFS_BASE_BLOCK;
}

int ct_hex(const char *hex, u8 *out, u32 len)
{
	u32 i;

	if (!hex || strlen(hex) != (size_t)len * 2)
		return -EINVAL;
	for (i = 0; i < len; i++) {
		unsigned int v;

		if (sscanf(hex + 2 * i, "%2x", &v) != 1)
			return -EINVAL;
		out[i] = (u8)v;
	}
	return 0;
}

void ct_hexstr(const u8 *b, u32 len, char *out)
{
	static const char digits[] = "0123456789abcdef";
	u32 i;

	for (i = 0; i < len; i++) {
		out[2 * i] = digits[b[i] >> 4];
		out[2 * i + 1] = digits[b[i] & 15];
	}
	out[2 * len] = 0;
}

void ct_sha256(const u8 *b, u64 len, char out[65])
{
	u8 d[32];

	SHA256(b, len, d);
	ct_hexstr(d, 32, out);
}

void ct_pattern(u8 *b, u64 from, u64 len, u32 seed)
{
	u64 i;

	for (i = 0; i < len; i++)
		b[i] = (u8)((u8)((from + i) * 31) + (u8)seed);
}

void ct_root_key(u8 key[32])
{
	const char *env = getenv("SFS_CT_KEY");

	if (env && ct_hex(env, key, 32) == 0)
		return;
	memset(key, 0x42, 32);
}

static int complain(const char *path, int err, const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "%s: ", path);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fprintf(stderr, " (%d: %s)\n", err, strerror(-err));
	return err;
}

/* ── I/O ────────────────────────────────────────────────────────────────── */

/* Bytes [addr, addr + len) went into the cache, or around it. */
static void wrote(struct ct *c, u64 addr, u64 len, int cached)
{
	u64 b;

	for (b = addr / SFS_BASE_BLOCK; b * SFS_BASE_BLOCK < addr + len; b++) {
		struct ct_dirty *d = &c->dirty[b];
		u64 at = b * SFS_BASE_BLOCK;
		u32 from = addr > at ? (u32)(addr - at) : 0;

		if (!cached)
			d->flushes = 0;
		else if (d->flushes != c->flushes || from < d->from)
			*d = (struct ct_dirty){ c->flushes, from };
	}
}

/* `dirty` for a container of the size it has now. */
static int track(struct ct *c, u64 old_size)
{
	struct ct_dirty *d = calloc(c->size / SFS_BASE_BLOCK + 1, sizeof(*d));

	if (!d)
		return -ENOMEM;
	if (c->dirty)
		memcpy(d, c->dirty, old_size / SFS_BASE_BLOCK * sizeof(*d));
	else
		c->flushes = 1;
	free(c->dirty);
	c->dirty = d;
	return 0;
}

/* A mount would get the old bytes here and not know it. An error is not enough
 * to find that: a scan takes it for a damaged block, and goes on. */
static int read_as(struct ct *c, u64 addr, u8 *buf, u64 len, int cached)
{
	u64 b;

	if (addr + len > c->size || addr + len < addr)
		return -EIO;
	for (b = addr / SFS_BASE_BLOCK;
	     c->dirty && !cached && b * SFS_BASE_BLOCK < addr + len; b++)
		if (c->dirty[b].flushes == c->flushes &&
		    addr + len > b * SFS_BASE_BLOCK + c->dirty[b].from) {
			fprintf(stderr, "block %llu is read around the cache, "
				"which holds newer bytes\n",
				(unsigned long long)b);
			abort();
		}
	return pread(c->fd, buf, len, (off_t)addr) == (ssize_t)len ? 0 : -EIO;
}

int ct_read_block(void *d, u64 addr, u8 *buf)
{
	return read_as(d, addr, buf, SFS_BASE_BLOCK, 1);
}

int ct_read_direct(void *d, u64 addr, u8 *buf)
{
	return read_as(d, addr, buf, SFS_BASE_BLOCK, 0);
}

static int raw_write(struct ct *c, u64 addr, const u8 *data, u64 len)
{
	if (!c->writable)
		return -EROFS;
	if (addr + len > c->size || addr + len < addr)
		return -EIO;
	if (c->writes++ >= c->write_limit)
		return -EIO;
	if (c->on_write && c->on_write(c->ud, addr, data, len))
		return -EIO;
	return pwrite(c->fd, data, len, (off_t)addr) == (ssize_t)len ? 0 : -EIO;
}

static int write_as(struct ct *d, u64 addr, const u8 *data, u64 len,
		    int cached)
{
	u64 whole = len & ~((u64)SFS_BASE_BLOCK - 1);
	u8 last[SFS_BASE_BLOCK];
	int err = 0;

	if (d->dirty && addr + len <= d->size)
		wrote(d, addr, len, cached);
	if (whole)
		err = raw_write(d, addr, data, whole);
	if (!err && len > whole) {
		memset(last, 0, sizeof(last));
		memcpy(last, data + whole, len - whole);
		err = raw_write(d, addr + whole, last, sizeof(last));
	}
	return err;
}

int ct_write(void *d, u64 addr, const u8 *data, u64 len)
{
	return write_as(d, addr, data, len, 1);
}

int ct_write_direct(void *d, u64 addr, const u8 *data, u64 len)
{
	return write_as(d, addr, data, len, 0);
}

static int io_write_packed(void *d, u64 addr, const u8 *data, u64 len)
{
	struct ct *c = d;

	if (c->dirty && addr + len <= c->size)
		wrote(c, addr, len, 1);
	return raw_write(d, addr, data, len);
}

static int io_read_bulk(void *d, u64 addr, u8 *buf, u64 len)
{
	return read_as(d, addr, buf, len, 0);
}

static u64 io_alloc(void *d, u64 len)
{
	return sfs_falloc_alloc(&((struct ct *)d)->fa, len, SFS_FREG_LIVE);
}

static u64 io_alloc_tail(void *d, u64 len)
{
	return sfs_falloc_alloc_tail(&((struct ct *)d)->fa, len);
}

static u64 io_alloc_packed(void *d, u64 len, int what)
{
	return sfs_falloc_alloc_packed(&((struct ct *)d)->fa, len, what);
}

static void io_retire(void *d, u64 addr, u64 len)
{
	sfs_falloc_retire_block(&((struct ct *)d)->fa, addr, len);
}

static s64 io_now(void *d)
{
	struct ct *c = d;

	return c->clock ? c->clock : (s64)time(NULL);
}

static int io_flush(void *d)
{
	/* pwrite calls take effect in order */
	((struct ct *)d)->flushes++;
	return 0;
}

static u64 cat_alloc(void *d, u64 len)
{
	return sfs_falloc_alloc(&((struct ct *)d)->fa, len, SFS_FREG_HEAD);
}

static int cat_emit(void *d, u64 addr, const u8 *blk)
{
	return ct_write(d, addr, blk, SFS_TRIE_NODE_SIZE);
}

static void cat_retire(void *d, u64 addr)
{
	sfs_falloc_retire_node(&((struct ct *)d)->fa, addr);
}

/* ── Open and close ─────────────────────────────────────────────────────── */

static int device_size(int fd, u64 *size)
{
	struct stat st;

	if (fstat(fd, &st) != 0)
		return -errno;
	*size = (u64)st.st_size;
#ifdef __linux__
	if (S_ISBLK(st.st_mode)) {
		uint64_t n = 0;

		if (ioctl(fd, BLKGETSIZE64, &n) != 0)
			return -errno;
		*size = n;
	}
#endif
	*size -= *size % SFS_BASE_BLOCK;
	return 0;
}

static int sha512_adapter(void *priv, const u8 *p1, u32 l1, const u8 *p2,
			  u32 l2, const u8 *p3, u32 l3, u8 out[64])
{
	(void)priv;
	return sfs_openssl_backend.sha512(p1, l1, p2, l2, p3, l3, out);
}

/* The signing key, and whether the container lets it write. */
static int open_signing(struct ct *c, const char *path, const char *seed_hex)
{
	u8 seed[32];
	int err;

	if (!seed_hex)
		return c->writable
		       ? complain(path, -EKEYREJECTED,
				  "a signed container needs a seed") : 0;
	err = ct_hex(seed_hex, seed, 32);
	if (!err)
		err = sfs_ed25519_expand(sha512_adapter, NULL, seed, &c->key);
	if (err)
		return complain(path, err, "signing seed");
	if (c->crypto.sign_mode == SFS_SIGN_SIGNED
	    ? memcmp(c->key.pub, c->crypto.writer_pubkey, 32) != 0
	    : !(c->wset && sfs_wset_contains(c->wset, c->key.pub)))
		return complain(path, -EPERM, "the seed is not of a writer");
	c->crypto.sign_key = &c->key;
	return 0;
}

static void set_io(struct ct *c)
{
	c->cow = (struct sfs_cow_io){
		.dev = c,
		.read = ct_read_block,
		.write = ct_write,
		.alloc = io_alloc,
		.alloc_tail = io_alloc_tail,
		.alloc_packed = io_alloc_packed,
		.write_packed = io_write_packed,
		.write_content = ct_write_direct,
		.read_bulk = io_read_bulk,
		.now = io_now,
		.flush = io_flush,
		.retire_block = io_retire,
		.crypto = &c->crypto,
		.written = &c->written,
		.commit_seq = c->hdr.commit_seq,
		.pad_blocks = c->hdr.pad_blocks,
	};
	c->cow.has_commits = memcmp(c->hdr.commit_head, sfs_root_parent,
				    SFS_UUID_LEN) != 0;
	c->cat = (struct sfs_catcow_io){
		.dev = c,
		.read = ct_read_block,
		.crypto = &c->crypto,
		.alloc = cat_alloc,
		.emit = cat_emit,
		.retire = cat_retire,
	};
}

static struct sfs_space space_of(struct ct *c)
{
	return (struct sfs_space){
		.dev = c,
		.read = ct_read_block,
		.crypto = &c->crypto,
		.hdr = &c->hdr,
		.key_root = c->hdr.key_root,
		.id_root = c->hdr.id_root,
	};
}

/* Recovery and the allocator, as at an rw mount and after a failed commit. */
static int open_space(struct ct *c)
{
	struct sfs_tail_io io = {
		.dev = c, .read = ct_read_direct, .write = ct_write_direct,
		.flush = io_flush,
	};
	struct sfs_space space = space_of(c);
	int err;

	/* As sfs_open_space() of the driver: what a commit left in the cache
	 * goes out first, the tail is read around it. */
	io_flush(c);
	err = sfs_space_open(&space, &io, c->body, c->size, &c->fa,
			     &c->undone, &c->space_listed);

	c->list_there = !err && c->space_listed != SFS_LIST_NONE;
	c->complete = !err && c->space_listed == SFS_LIST_ALL;
	return err;
}

static int open_fd(struct ct *c, const char *path, const char *seed_hex)
{
	u8 root_key[32], s0[SFS_BASE_BLOCK], s1[SFS_BASE_BLOCK];
	int err = device_size(c->fd, &c->size);

	if (!err)
		err = track(c, 0);

	if (!err)
		err = ct_read_block(c, 0, s0);
	if (!err)
		err = ct_read_block(c, SFS_BASE_BLOCK, s1);
	if (err)
		return complain(path, err, "header slots");
	ct_root_key(root_key);
	err = sfs_header_parse(&sfs_openssl_backend, root_key, s0, s1, &c->hdr,
			       c->body);
	if (err == -EPROTONOSUPPORT &&
	    sfs_header_upgradable(c->hdr.format_version))
		return complain(path, err, "format v%u, convert it with "
				"`sfs upgrade`", c->hdr.format_version);
	if (err)
		return complain(path, err, "header");
	c->slot = memcmp(c->body, s0, SFS_HEADER_BODY_LEN) == 0 ? 0 : 1;

	err = sfs_crypto_init(&c->crypto, &sfs_openssl_backend, root_key,
			      c->hdr.cipher, c->hdr.content_cipher,
			      c->hdr.key_epoch);
	if (err)
		return complain(path, err, "keys");
	err = sfs_keyring_load(&c->crypto, &c->hdr, ct_read_block, c);
	if (err)
		return complain(path, err, "key ring");
	err = sfs_sign_ctx_init(&c->crypto, &c->hdr, c->body, ct_read_block, c,
				&c->wset, &c->wset_blob);
	if (err)
		return complain(path, err, "Writer-Set");
	if (c->crypto.sign_mode != SFS_SIGN_UNSIGNED) {
		err = open_signing(c, path, seed_hex);
		if (err)
			return err;
	}
	set_io(c);
	c->key_root = c->hdr.key_root;
	c->id_root = c->hdr.id_root;
	err = c->writable ? open_space(c) : 0;
	return err ? complain(path, err, "recovery") : 0;
}

int ct_open(struct ct *c, const char *path, int mode, const char *seed_hex)
{
	int err;

	memset(c, 0, sizeof(*c));
	sfs_ns_init(&c->ns);
	c->writable = mode == CT_RW;
	c->write_limit = ~0ULL;
	c->fd = open(path, c->writable ? O_RDWR : O_RDONLY);
	if (c->fd < 0)
		return complain(path, -errno, "open");
	err = open_fd(c, path, seed_hex);
	if (err)
		ct_close(c);
	return err;
}

void ct_close(struct ct *c)
{
	sfs_ns_clear(&c->ns);
	sfs_falloc_destroy(&c->fa);
	sfs_sign_buf_free(c->wset);
	sfs_sign_buf_free(c->wset_blob);
	c->wset = NULL;
	c->wset_blob = NULL;
	free(c->dirty);
	c->dirty = NULL;
	if (c->fd >= 0)
		close(c->fd);
	c->fd = -1;
}

int ct_close_clean(struct ct *c)
{
	struct sfs_space space = space_of(c);
	int n = 0;

	if (c->writable)
		n = sfs_space_save(&space, c->body, c->size, &c->fa, c->complete,
				   ct_write);
	ct_close(c);
	return n < 0 ? n : 0;
}

/* ── New container ──────────────────────────────────────────────────────── */

/* A device that was in use must not show old tail blocks to a recovery. */
static int wipe(int fd, u64 size)
{
#ifdef __linux__
	struct stat st;

	if (fstat(fd, &st) == 0 && S_ISBLK(st.st_mode)) {
		uint64_t range[2] = { 0, size };
		u8 blk[SFS_BASE_BLOCK], zero[SFS_BASE_BLOCK] = { 0 };

		/* Discard is quick; a device that then reads zeros is clean.
		 * One that does not has to be written over. */
		if (ioctl(fd, BLKDISCARD, &range) == 0 &&
		    pread(fd, blk, sizeof(blk), (off_t)(size - sizeof(blk))) ==
			    (ssize_t)sizeof(blk) &&
		    memcmp(blk, zero, sizeof(blk)) == 0 &&
		    pread(fd, blk, sizeof(blk), 0) == (ssize_t)sizeof(blk) &&
		    memcmp(blk, zero, sizeof(blk)) == 0)
			return 0;
		return ioctl(fd, BLKZEROOUT, &range) == 0 ? 0 : -errno;
	}
#endif
	if (ftruncate(fd, 0) != 0 || ftruncate(fd, (off_t)size) != 0)
		return -errno;
	return 0;
}

int ct_create(const char *path, u64 size, const struct ct_new *how)
{
	u8 root_key[32], ring[SFS_BASE_BLOCK] = { 0 }, slot[SFS_BASE_BLOCK];
	u8 body[SFS_HEADER_BODY_LEN];
	struct sfs_commit_head head;
	struct sfs_header h;
	struct sfs_crypto crypto;
	int fd, err;

	fd = open(path, O_RDWR | O_CREAT, 0644);
	if (fd < 0)
		return complain(path, -errno, "open");
	if (size == 0) {
		err = device_size(fd, &size);
		if (err)
			goto out;
	}
	size -= size % SFS_BASE_BLOCK;
	if (size < 16 * SFS_BASE_BLOCK) {
		err = -ENOSPC;
		goto out;
	}
	err = wipe(fd, size);
	if (err)
		goto out;

	ct_root_key(root_key);
	memset(&h, 0, sizeof(h));
	h.max_fragsize_exp = SFS_MAX_FRAGSIZE_EXP;
	h.pad_blocks = how->pad_blocks;
	h.content_cipher = how->content_cipher;
	h.key_ring_addr = SFS_DATA_REGION_START;
	h.key_ring_len = SFS_KEYRING_NEW_LEN;
	err = sfs_rand_bytes(h.salt, sizeof(h.salt));
	if (!err)
		err = sfs_crypto_init(&crypto, &sfs_openssl_backend, root_key,
				      SFS_CIPHER_GCM, h.content_cipher, 0);
	if (!err)
		err = sfs_keyring_new(&crypto, ring);
	if (err)
		goto out;
	sfs_enc_header_body(body, &h, how->eviction_code);
	head = (struct sfs_commit_head){
		.commit_seq = 1,
		.tail_low = size,
		.frontier = SFS_DATA_REGION_START + SFS_BASE_BLOCK,
	};
	err = sfs_enc_header_commit(&crypto, slot, body, &head);
	if (!err &&
	    (pwrite(fd, ring, sizeof(ring), SFS_DATA_REGION_START) !=
		     (ssize_t)sizeof(ring) ||
	     fsync(fd) != 0 ||
	     pwrite(fd, slot, sizeof(slot), 0) != (ssize_t)sizeof(slot) ||
	     fsync(fd) != 0))
		err = -EIO;
out:
	close(fd);
	return err ? complain(path, err, "create") : 0;
}

/* ── Room to write in ───────────────────────────────────────────────────── */

int ct_grow(struct ct *c, u64 bytes)
{
	u64 from = c->fa.cap, len = c->size - from;
	u8 *tail, *zero;
	int err = -EIO;

	if (c->hdr.wal_region_offset)
		return -EINVAL;		/* the WAL region has its place */
	bytes = ct_round_up(bytes);
	tail = malloc(len + 1);
	zero = calloc(1, len + 1);
	if (!tail || !zero) {
		err = -ENOMEM;
		goto out;
	}
	if (pread(c->fd, tail, len, (off_t)from) != (ssize_t)len ||
	    ftruncate(c->fd, (off_t)(c->size + bytes)) != 0)
		goto out;
	c->size += bytes;
	if (track(c, c->size - bytes)) {
		err = -ENOMEM;
		goto out;
	}
	if (pwrite(c->fd, zero, len, (off_t)from) != (ssize_t)len ||
	    pwrite(c->fd, tail, len, (off_t)(from + bytes)) != (ssize_t)len)
		goto out;
	c->fa.cap += bytes;
	ct_begin(c);
	err = ct_commit(c);
out:
	free(tail);
	free(zero);
	return err;
}

/* ── Transactions ───────────────────────────────────────────────────────── */

void ct_begin(struct ct *c)
{
	c->key_root = c->hdr.key_root;
	c->id_root = c->hdr.id_root;
	if (c->list_there) {
		struct sfs_space space = space_of(c);

		/* It fails after a simulated power cut only, and so does all
		 * that follows. */
		sfs_space_void(&space, ct_write, io_flush);
		c->list_there = 0;
	}
	sfs_falloc_begin(&c->fa);
}

int ct_commit(struct ct *c)
{
	struct sfs_commit_head head = {
		.key_root = c->key_root,
		.id_root = c->id_root,
		.commit_seq = c->hdr.commit_seq + 1,
		.tail_low = c->fa.cap,
		.frontier = c->fa.frontier,
	};
	u8 slot[SFS_BASE_BLOCK];
	int err;

	if (c->dead)
		return -EIO;
	err = sfs_enc_header_commit(&c->crypto, slot, c->body, &head);
	io_flush(c);
	if (!err)
		err = ct_write(c, (u64)(c->slot ^ 1) * SFS_BASE_BLOCK, slot,
			       sizeof(slot));
	io_flush(c);
	if (err) {
		ct_abort(c);
		return err;
	}
	c->slot ^= 1;
	memcpy(c->body, slot, SFS_HEADER_BODY_LEN);
	c->hdr.key_root = head.key_root;
	c->hdr.id_root = head.id_root;
	c->hdr.commit_seq = head.commit_seq;
	c->hdr.tail_low = head.tail_low;
	c->hdr.frontier = head.frontier;
	c->hdr.changes_root = SFS_CHANGES_UNKNOWN;
	c->cow.commit_seq = head.commit_seq;
	sfs_falloc_publish(&c->fa);
	return 0;
}

void ct_abort(struct ct *c)
{
	int err;

	sfs_falloc_abort(&c->fa);
	c->key_root = c->hdr.key_root;
	c->id_root = c->hdr.id_root;
	/* Slots that were overwritten are put back, and what the commit had
	 * taken is free again. After a power cut nothing is written. */
	err = open_space(c);
	if (!err && !c->complete)
		err = ct_find_free(c);
	if (err)
		c->dead = 1;
}

int ct_find_free(struct ct *c)
{
	struct sfs_space space = space_of(c);
	int err = sfs_space_rebuild(&space, &c->fa);

	if (!err)
		c->complete = 1;
	return err;
}

int ct_ns_begin(struct ct *c, u16 alias)
{
	int err;

	memset(&c->nc, 0, sizeof(c->nc));
	c->nc.cow = &c->cow;
	c->nc.cat = &c->cat;
	c->nc.ns = &c->ns;
	c->nc.alias = alias;
	c->nc.now = io_now(c);
	c->nc.key_root = c->key_root;
	c->nc.id_root = c->id_root;
	err = sfs_nscommit_begin(&c->nc);
	c->key_root = c->nc.key_root;
	c->id_root = c->nc.id_root;
	return err;
}

int ct_ns_finish(struct ct *c)
{
	int err;

	c->nc.key_root = c->key_root;
	c->nc.id_root = c->id_root;
	err = sfs_nscommit_finish(&c->nc);
	c->key_root = c->nc.key_root;
	c->id_root = c->nc.id_root;
	return err;
}

void ct_ns_free(struct ct *c)
{
	sfs_nscommit_free(&c->nc);
}

int ct_ns_commit(struct ct *c, u16 alias)
{
	int err;

	ct_begin(c);
	err = ct_ns_begin(c, alias);
	if (!err)
		err = ct_ns_finish(c);
	ct_ns_free(c);
	if (err) {
		ct_abort(c);
		return err;
	}
	err = ct_commit(c);
	if (!err)
		sfs_ns_clear(&c->ns);
	return err;
}

/* ── Access ─────────────────────────────────────────────────────────────── */

static int lookup(struct ct *c, u64 root, const u8 *key, u32 len, u8 *val,
		  u32 want)
{
	u8 v[SFS_TRIE_MAX_VAL_LEN];
	u32 vlen = 0;
	int err = sfs_trie_lookup(c, ct_read_block, &c->crypto, root, key, len,
				  v, &vlen);

	if (err)
		return err;
	if (vlen != want)
		return -EUCLEAN;
	memcpy(val, v, want);
	return 0;
}

int ct_uuid(struct ct *c, const char *path, u8 uuid[16])
{
	return lookup(c, c->key_root, (const u8 *)path, (u32)strlen(path), uuid,
		      SFS_UUID_LEN);
}

int ct_head(struct ct *c, const u8 uuid[16], u64 *head)
{
	u8 v[8];
	int err = lookup(c, c->id_root, uuid, SFS_UUID_LEN, v, 8);

	*head = err ? 0 : sfs_le64(v);
	return err;
}

int ct_put_head(struct ct *c, const u8 uuid[16], u64 head)
{
	u8 v[8];

	sfs_put64(v, head);
	return sfs_catcow_put(&c->cat, c->id_root, uuid, SFS_UUID_LEN, v, 8,
			      &c->id_root);
}

int ct_put_key(struct ct *c, const char *path, const u8 uuid[16])
{
	return sfs_catcow_put(&c->cat, c->key_root, (const u8 *)path,
			      (u32)strlen(path), uuid, SFS_UUID_LEN,
			      &c->key_root);
}

int ct_record(struct ct *c, u64 addr, struct sfs_record *rec)
{
	return sfs_cow_load_record(&c->cow, addr, rec);
}

int ct_record_of(struct ct *c, const char *path, u64 *head,
		 struct sfs_record *rec)
{
	u8 uuid[SFS_UUID_LEN];
	int err = ct_uuid(c, path, uuid);

	if (!err)
		err = ct_head(c, uuid, head);
	return err ? err : ct_record(c, *head, rec);
}

int ct_content_each(struct ct *c, const struct sfs_record *rec,
		    int (*cb)(void *ud, const u8 *p, u32 len), void *ud)
{
	const struct sfs_stream *s = &rec->content;
	u32 i, len;
	u8 *plain;
	int err = 0;

	if (!s->present || s->nfrags == 0)
		return 0;
	plain = malloc(((size_t)1 << s->fragsize_exp) + SFS_FRAG_TAG_MAX);
	if (!plain)
		return -ENOMEM;
	for (i = 0; i < s->nfrags && !err; i++) {
		err = sfs_cow_read_frag(&c->cow, rec, i, plain, &len);
		if (!err)
			err = cb(ud, plain, len);
	}
	free(plain);
	return err;
}

struct gather {
	u8 *p;
	u64 at, size;
};

static int gather_cb(void *ud, const u8 *p, u32 len)
{
	struct gather *g = ud;

	if (len > g->size - g->at)
		return -EUCLEAN;
	memcpy(g->p + g->at, p, len);
	g->at += len;
	return 0;
}

int ct_content(struct ct *c, const struct sfs_record *rec, u8 **out, u64 *len)
{
	struct gather g = { .size = sfs_record_size(rec) };
	int err;

	*out = NULL;
	*len = g.size;
	g.p = malloc(g.size + 1);
	if (!g.p)
		return -ENOMEM;
	err = ct_content_each(c, rec, gather_cb, &g);
	if (!err && g.at != g.size)
		err = -EUCLEAN;
	if (err) {
		free(g.p);
		return err;
	}
	*out = g.p;
	return 0;
}

/* ── Checks ─────────────────────────────────────────────────────────────── */

struct owned {
	u64 start, end;
	const char *what;
	u8 uuid[SFS_UUID_LEN];
	u8 packed;		/* shares its block with others */
};

/* Which unit a key names; sorted by uuid. */
struct named {
	u8 uuid[SFS_UUID_LEN];
	u8 removed;		/* by its tombstone key */
	u8 merged;		/* by the key of a directory that is one with
				 * another */
};

struct named_list {
	struct named *v;
	size_t n, cap;
};

struct check {
	struct ct *c;
	struct sfs_merged *merged;
	u32 nmerged;
	struct owned *v;
	u64 n, cap;
	int found;
	int is_id;	/* node callback: which catalog */
	struct named_list names;
};

static void report(struct check *k, const char *fmt, ...)
{
	va_list ap;

	k->found++;
	fprintf(stderr, "  check: ");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static int own(struct check *k, u64 start, u64 end, const char *what,
	       const u8 *uuid, int packed)
{
	struct owned *o;

	if (k->n == k->cap) {
		u64 ncap = k->cap ? k->cap * 2 : 1024;

		o = realloc(k->v, ncap * sizeof(*o));
		if (!o)
			return -ENOMEM;
		k->v = o;
		k->cap = ncap;
	}
	o = &k->v[k->n++];
	memset(o, 0, sizeof(*o));
	o->start = start;
	o->end = end;
	o->what = what;
	o->packed = (u8)packed;
	if (uuid)
		memcpy(o->uuid, uuid, SFS_UUID_LEN);
	return 0;
}

static int own_stream(struct check *k, const struct sfs_record *rec,
		      const struct sfs_stream *s, const char *what)
{
	u32 i;
	int err = 0;

	for (i = 0; s->present && i < s->nfrags && !err; i++) {
		const struct sfs_frag *f = &s->frags[i];
		int packed = f->len < SFS_BASE_BLOCK;

		if (sfs_frag_is_hole(f))
			continue;
		err = own(k, f->addr, packed ? f->addr + f->len
			  : f->addr + ct_round_up(f->len), what, rec->uuid,
			  packed);
	}
	return err;
}

/* The MAC of every fragment of a head, over what a reader gets. */
static int check_macs(struct check *k, const struct sfs_record *rec)
{
	const struct sfs_stream *s = &rec->content;
	struct ct *c = k->c;
	char id[33];
	u8 *buf, mac[32];
	u32 i, len;
	int err = 0;

	if (rec->form != SFS_REC_FORM_V14)
		return 0;
	ct_hexstr(rec->uuid, SFS_UUID_LEN, id);
	if (s->present && s->nfrags) {
		buf = malloc(((size_t)1 << s->fragsize_exp) + SFS_FRAG_TAG_MAX);
		if (!buf)
			return -ENOMEM;
		for (i = 0; i < s->nfrags; i++) {
			const struct sfs_frag *f = &s->frags[i];

			if (f->version == 0)
				continue;
			/* A removed unit whose content was released. */
			if (sfs_frag_is_missing(f) && rec->binding &&
			    sfs_binding_count(rec->binding) == 0)
				continue;
			err = sfs_cow_read_frag(&c->cow, rec, i, buf, &len);
			if (err) {
				report(k, "%s fragment %u: read %d", id, i, err);
				continue;
			}
			err = sfs_frag_mac(&c->crypto, rec->uuid,
					   SFS_STREAM_CONTENT, i, f->version,
					   buf, len, mac);
			if (err || memcmp(mac, f->mac, 32) != 0)
				report(k, "%s fragment %u: MAC", id, i);
		}
		free(buf);
	}
	s = &rec->meta;
	if (s->present && s->nfrags && s->frags[0].version) {
		err = sfs_meta_open_stream(&c->crypto, ct_read_block, c, rec,
					   &buf, &len);
		if (err) {
			report(k, "%s metadata: read %d", id, err);
			return 0;
		}
		err = sfs_frag_mac(&c->crypto, rec->uuid, SFS_STREAM_META, 0,
				   s->frags[0].version, buf, len, mac);
		if (err || memcmp(mac, s->frags[0].mac, 32) != 0)
			report(k, "%s metadata: MAC", id);
		sfs_free(buf);
	}
	return 0;
}

static int binding_has(const u8 *b, const u8 parent[16], const u8 *name,
		       u32 len)
{
	struct sfs_name e;
	u32 i;

	for (i = 0; i < sfs_binding_count(b); i++)
		if (sfs_binding_name(b, i, &e) == 0 && e.len == len &&
		    memcmp(e.parent, parent, SFS_UUID_LEN) == 0 &&
		    memcmp(e.name, name, len) == 0)
			return 1;
	return 0;
}

/* Does the binding give the entry of directory `parent` this name? Its parent
 * may also be a directory that is one with `parent`. */
static int entry_named(const struct check *k, const u8 *b, const u8 parent[16],
		       const u8 *name, u32 len)
{
	u32 i;

	if (binding_has(b, parent, name, len))
		return 1;
	for (i = 0; i < k->nmerged; i++)
		if (memcmp(k->merged[i].holder, parent, SFS_UUID_LEN) == 0 &&
		    binding_has(b, k->merged[i].uuid, name, len))
			return 1;
	return 0;
}

static int meta_of(struct ct *c, const u8 uuid[16], u8 **meta, u32 *len)
{
	struct sfs_record rec;
	u64 head;
	int err = ct_head(c, uuid, &head);

	*meta = NULL;
	*len = 0;
	if (!err)
		err = ct_record(c, head, &rec);
	if (err)
		return err;
	err = sfs_meta_open_stream(&c->crypto, ct_read_block, c, &rec, meta,
				   len);
	sfs_record_free(&rec);
	return err == -ENOENT ? 0 : err;
}

/* Directories that are one have the same metadata. */
static void check_merged(struct check *k)
{
	u32 i, alen, blen;
	u8 *a, *b = NULL;

	for (i = 0; i < k->nmerged; i++) {
		const struct sfs_merged *m = &k->merged[i];
		char id[33];
		int err;

		ct_hexstr(m->uuid, SFS_UUID_LEN, id);
		err = meta_of(k->c, m->uuid, &a, &alen);
		if (!err)
			err = meta_of(k->c, m->holder, &b, &blen);
		if (err || alen != blen || (alen && memcmp(a, b, alen) != 0))
			report(k, "merged directory %s: metadata (%d)", id, err);
		sfs_free(a);
		sfs_free(b);
		b = NULL;
	}
}

/* One key of the catalog against the binding of its unit. */
static int check_key(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct check *k = ud;
	struct ct *c = k->c;
	struct sfs_record rec;
	const u8 *name;
	u8 parent[SFS_UUID_LEN], rkey[SFS_REMOVED_KEY_LEN];
	u32 dir_len, name_len;
	u64 head;
	int err;

	if (vlen != SFS_UUID_LEN) {
		report(k, "key %.*s: value of %u bytes", (int)klen, key, vlen);
		return 0;
	}
	err = ct_head(c, val, &head);
	if (!err)
		err = ct_record(c, head, &rec);
	if (err) {
		report(k, "key %.*s: no record (%d)", (int)klen, key, err);
		return 0;
	}
	if (klen == SFS_REMOVED_KEY_LEN &&
	    memcmp(key, SFS_REMOVED_PREFIX, SFS_REMOVED_PREFIX_LEN) == 0) {
		sfs_removed_key(val, rkey);
		if (memcmp(key, rkey, klen) != 0 || !rec.binding ||
		    sfs_binding_count(rec.binding) != 0)
			report(k, "key %.*s: no tombstone", (int)klen, key);
		goto out;
	}
	if (klen >= SFS_MERGED_PREFIX_LEN &&
	    memcmp(key, SFS_MERGED_PREFIX, SFS_MERGED_PREFIX_LEN) == 0) {
		u8 mkey[SFS_MERGED_KEY_LEN];
		u32 i;

		sfs_merged_key(val, mkey);
		for (i = 0; i < k->nmerged; i++)
			if (memcmp(k->merged[i].uuid, val, SFS_UUID_LEN) == 0)
				break;
		if (klen != sizeof(mkey) || memcmp(key, mkey, klen) != 0 ||
		    i == k->nmerged ||
		    memcmp(k->merged[i].holder, val, SFS_UUID_LEN) == 0)
			report(k, "key %.*s: one with no directory", (int)klen,
			       key);
		goto out;
	}
	if (!rec.binding)
		goto out;	/* from before v14: the keys are its names */
	if (!sfs_key_split(key, klen, &dir_len, &name, &name_len)) {
		memcpy(parent, sfs_flat_parent, SFS_UUID_LEN);
	} else if (dir_len == 0) {
		memcpy(parent, sfs_root_parent, SFS_UUID_LEN);
	} else if (lookup(c, c->hdr.key_root, key, dir_len, parent,
			  SFS_UUID_LEN)) {
		report(k, "key %.*s: no unit for its directory", (int)klen, key);
		goto out;
	}
	if (!entry_named(k, rec.binding, parent, name, name_len))
		report(k, "key %.*s: not in the binding", (int)klen, key);
out:
	sfs_record_free(&rec);
	return 0;
}

static int collect_key(void *ud, const u8 *key, u32 klen, const u8 *val,
		       u32 vlen)
{
	struct named_list *l = ud;

	if (vlen != SFS_UUID_LEN)
		return 0;
	if (l->n == l->cap) {
		size_t ncap = l->cap ? l->cap * 2 : 1024;
		struct named *v = realloc(l->v, ncap * sizeof(*v));

		if (!v)
			return -ENOMEM;
		l->v = v;
		l->cap = ncap;
	}
	memcpy(l->v[l->n].uuid, val, SFS_UUID_LEN);
	l->v[l->n].removed = klen >= SFS_REMOVED_PREFIX_LEN &&
			     memcmp(key, SFS_REMOVED_PREFIX,
				    SFS_REMOVED_PREFIX_LEN) == 0;
	l->v[l->n].merged = !l->v[l->n].removed &&
			    sfs_key_is_bookkeeping(key, klen);
	l->n++;
	return 0;
}

static int named_cmp(const void *a, const void *b)
{
	return memcmp(a, b, SFS_UUID_LEN);
}

static void count_keys(const struct named_list *l, const u8 uuid[16],
		       u32 *paths, u32 *removed, u32 *merged)
{
	size_t lo = 0, hi = l->n;

	while (lo < hi) {
		size_t mid = lo + (hi - lo) / 2;

		if (memcmp(l->v[mid].uuid, uuid, SFS_UUID_LEN) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	for (*paths = *removed = *merged = 0; lo < l->n &&
	     memcmp(l->v[lo].uuid, uuid, SFS_UUID_LEN) == 0; lo++) {
		*(l->v[lo].removed ? removed : l->v[lo].merged ? merged
							       : paths) += 1;
	}
}

static int check_unit(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct check *k = ud;
	struct ct *c = k->c;
	u64 addr, depth;
	char id[33];
	int err = 0;

	if (klen != SFS_UUID_LEN || vlen != 8) {
		report(k, "id catalog: entry of %u/%u bytes", klen, vlen);
		return 0;
	}
	ct_hexstr(key, SFS_UUID_LEN, id);
	addr = sfs_le64(val);
	for (depth = 0; addr && !err; depth++) {
		struct sfs_record rec;
		u64 env;

		err = sfs_record_load(&c->crypto, ct_read_block, c, addr, 1,
				      &rec, &env);
		if (err) {
			report(k, "%s record %llu, %llu below the head: %d", id,
			       (unsigned long long)addr,
			       (unsigned long long)depth, err);
			return 0;
		}
		if (memcmp(rec.uuid, key, SFS_UUID_LEN) != 0)
			report(k, "%s record %llu is of another unit", id,
			       (unsigned long long)addr);
		err = own(k, addr, addr + ct_round_up(env), "record", key, 0);
		if (!err && depth == 0) {
			u32 paths, removed, merged;

			err = own_stream(k, &rec, &rec.content, "content");
			if (!err)
				err = check_macs(k, &rec);
			count_keys(&k->names, key, &paths, &removed, &merged);
			/* A merged directory has its name and no path. */
			if (!err && rec.binding &&
			    (paths + merged != sfs_binding_count(rec.binding) ||
			     removed != (paths + merged == 0) ||
			     (merged && (paths || rec.content.present))))
				report(k, "%s has %u names, %u paths, %u "
				       "tombstone keys, %u merged keys", id,
				       sfs_binding_count(rec.binding), paths,
				       removed, merged);
		}
		if (!err)
			err = own_stream(k, &rec, &rec.meta, "metadata");
		addr = rec.has_parent ? rec.parent : 0;
		sfs_record_free(&rec);
	}
	return err;
}

static int check_node(void *ud, u64 addr, int is_leaf)
{
	struct check *k = ud;

	(void)is_leaf;
	return own(k, addr, addr + SFS_TRIE_PAIR_SIZE,
		   k->is_id ? "id catalog" : "key catalog", NULL, 0);
}

static int owned_cmp(const void *pa, const void *pb)
{
	const struct owned *a = pa, *b = pb;

	if (a->start != b->start)
		return a->start < b->start ? -1 : 1;
	return a->end < b->end ? -1 : a->end > b->end;
}

/* Two records of one chain may name the same metadata block, and packed
 * fragments share a block (own ranges inside it). */
static void check_overlaps(struct check *k)
{
	const struct owned *top = NULL;
	u64 i;

	sfs_sort(k->v, k->n, sizeof(*k->v), owned_cmp);
	for (i = 0; i < k->n; i++) {
		const struct owned *o = &k->v[i];
		int same = top && o->start == top->start && o->end == top->end &&
			   strcmp(o->what, "metadata") == 0 &&
			   strcmp(top->what, "metadata") == 0 &&
			   memcmp(o->uuid, top->uuid, SFS_UUID_LEN) == 0;

		if (top && o->start < top->end && !same) {
			char a[33], b[33];

			ct_hexstr(top->uuid, SFS_UUID_LEN, a);
			ct_hexstr(o->uuid, SFS_UUID_LEN, b);
			report(k, "blocks used twice: %s %s [%llu,%llu) and "
			       "%s %s [%llu,%llu)", top->what, a,
			       (unsigned long long)top->start,
			       (unsigned long long)top->end, o->what, b,
			       (unsigned long long)o->start,
			       (unsigned long long)o->end);
		}
		if (!top || o->end > top->end)
			top = o;
	}
}

int ct_check(struct ct *c)
{
	struct check k = { .c = c };
	const struct sfs_header *h = &c->hdr;
	struct sfs_evlist tail = { 0 };
	u64 cap = h->wal_region_offset ? h->wal_region_offset : c->size;
	u64 i;
	int err;

	c->key_root = h->key_root;
	c->id_root = h->id_root;
	err = own(&k, h->key_ring_addr,
		  h->key_ring_addr + ct_round_up(h->key_ring_len), "key ring",
		  NULL, 0);
	if (!err && h->wset_addr && h->wset_len)
		err = own(&k, h->wset_addr, h->wset_addr +
			  ct_round_up(h->wset_len), "Writer-Set", NULL, 0);
	if (!err)
		err = sfs_trie_walk_nodes(c, ct_read_block, &c->crypto,
					  h->key_root, check_node, &k);
	if (!err)
		err = sfs_trie_scan(c, ct_read_block, &c->crypto, h->key_root,
				    (const u8 *)"", 0, collect_key, &k.names);
	if (k.names.n)
		sfs_sort(k.names.v, k.names.n, sizeof(*k.names.v), named_cmp);
	if (!err)
		err = sfs_merged_load(&c->cow, &c->cat, h->key_root, h->id_root,
				      &k.merged, &k.nmerged);
	k.is_id = 1;
	if (!err)
		err = sfs_trie_walk_nodes(c, ct_read_block, &c->crypto,
					  h->id_root, check_node, &k);
	if (!err)
		err = sfs_trie_scan(c, ct_read_block, &c->crypto, h->id_root,
				    (const u8 *)"", 0, check_unit, &k);
	if (!err)
		err = sfs_trie_scan(c, ct_read_block, &c->crypto, h->key_root,
				    (const u8 *)"", 0, check_key, &k);
	if (!err)
		check_merged(&k);
	for (i = 0; i < k.n && !err; i++)
		if (k.v[i].end > h->frontier)
			report(&k, "%s [%llu,%llu) is above the frontier %llu",
			       k.v[i].what, (unsigned long long)k.v[i].start,
			       (unsigned long long)k.v[i].end,
			       (unsigned long long)h->frontier);
	if (!err)
		err = sfs_evict_scan(c, ct_read_block, h->tail_low, cap, 0,
				     &tail, NULL, NULL);
	for (i = 0; i < tail.n && !err; i++)
		err = own(&k, tail.v[i].addr, tail.v[i].addr +
			  ct_round_up(tail.v[i].total), "tail block",
			  tail.v[i].uuid, 0);
	sfs_evlist_free(&tail);
	if (!err)
		check_overlaps(&k);
	free(k.v);
	free(k.names.v);
	sfs_free(k.merged);
	return err ? err : k.found;
}
