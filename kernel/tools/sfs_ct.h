/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs_ct — an open container in userspace, for every tool of the harness.
 *
 * Does what the module does at mount and at a commit, over pread/pwrite, and
 * calls the same portable code (kernel/sfs_*.c). No tool parses or writes a
 * header, a record or a catalog node on its own.
 */
#ifndef _SFS_CT_H
#define _SFS_CT_H

#include <stdio.h>
#include "../sfs_format.h"
#include "../sfs_binding.h"
#include "../sfs_catalog.h"
#include "../sfs_cow.h"
#include "../sfs_crypto.h"
#include "../sfs_defrag.h"
#include "../sfs_ed25519.h"
#include "../sfs_encode.h"
#include "../sfs_evict.h"
#include "../sfs_falloc.h"
#include "../sfs_header.h"
#include "../sfs_keyring.h"
#include "../sfs_meta.h"
#include "../sfs_ns.h"
#include "../sfs_nscommit.h"
#include "../sfs_port.h"
#include "../sfs_record.h"
#include "../sfs_sign.h"
#include "../sfs_space.h"
#include "../sfs_tail.h"
#include "../sfs_trie.h"
#include "../sfs_wal.h"
#include "sfs_backend_openssl.h"

/* The root key of every test container (sfs-core PHASE1_KEY), unless the
 * environment names another one in SFS_CT_KEY (64 hex digits). */
void ct_root_key(u8 key[32]);

struct ct {
	int fd;
	int writable;
	u64 size;		/* usable bytes, whole blocks */
	struct sfs_header hdr;	/* active header */
	u8  body[SFS_HEADER_BODY_LEN];
	int slot;		/* where it is */
	struct sfs_crypto crypto;
	struct sfs_ed25519_key key;
	struct sfs_wset *wset;
	u8 *wset_blob;

	/* Writable only. */
	struct sfs_falloc fa;
	struct sfs_written written;
	struct sfs_cow_io cow;
	struct sfs_catcow_io cat;
	struct sfs_ns ns;
	struct sfs_nscommit nc;
	u64 key_root, id_root;	/* of the open transaction */
	u32 undone;		/* slots recovery put back at open */
	int space_listed;	/* the free list of the last session: SFS_LIST_* */
	int list_there;		/* it is not erased */
	int complete;		/* `fa` knows every gap */
	int dead;		/* a failed commit could not be undone */
	s64 clock;		/* time for new records; 0: the real one */

	/* The driver has two ways to the device: the buffer cache for metadata,
	 * bios for content. For each block since which flush, and from which
	 * byte on, the cache holds what the device does not: reading that
	 * around the cache is an error. The other way round is none, the
	 * driver drops from the cache what it writes around it. */
	struct ct_dirty {
		u32 flushes;	/* 0: written around the cache, or never */
		u32 from;
	} *dirty;
	u32 flushes;

	/* Test hooks. */
	u64 writes;		/* pwrite calls so far */
	u64 write_limit;	/* every write from this one on fails: a power
				 * cut (~0: never) */
	/* Before a write. Non-zero: the write fails. */
	int (*on_write)(void *ud, u64 addr, const u8 *data, u64 len);
	void *ud;
};


#define CT_RO 0
#define CT_RW 1

/*
 * Open `path` (key: ct_root_key). `seed_hex`: 64 hex digits of the Ed25519
 * seed to sign with, needed to write a signed container; else NULL. Prints
 * what is wrong to stderr and returns a negative errno; `c` is closed then.
 */
int ct_open(struct ct *c, const char *path, int mode, const char *seed_hex);

/* Without the free list for the next session, like after a crash. */
void ct_close(struct ct *c);
/* Writes that list first: a clean unmount. 0 or a negative errno. */
int ct_close_clean(struct ct *c);

/* A new empty container of `size` bytes at `path` (a block device: 0 for its
 * size). Not open afterwards. */
struct ct_new {
	u16 content_cipher;
	u8 pad_blocks;
	u8 eviction_code;
};
int ct_create(const char *path, u64 size, const struct ct_new *how);

/* Move the end of the container file up by `bytes`, and the tail with it. The
 * driver never does this; test containers come without room to write in. */
int ct_grow(struct ct *c, u64 bytes);

/* ── A transaction: one header commit ─────────────────────────────────── */

void ct_begin(struct ct *c);
/* Commit c->key_root and c->id_root. On an error the old state is active. */
int ct_commit(struct ct *c);
void ct_abort(struct ct *c);
/* Every gap goes on the list, and the frontier down to the last block in use. */
int ct_find_free(struct ct *c);

/* Fold c->ns into the open transaction: begin before the changed units are
 * written, finish after. ct_ns_finish() also takes the entries out of c->ns
 * when `consume` is set. ct_ns_free() in any case. */
int ct_ns_begin(struct ct *c, u16 alias);
int ct_ns_finish(struct ct *c);
void ct_ns_free(struct ct *c);
/* Begin, fold c->ns, commit; c->ns is empty then. */
int ct_ns_commit(struct ct *c, u16 alias);

/* ── Access ───────────────────────────────────────────────────────────── */

int ct_read_block(void *c, u64 addr, u8 *buf);
/* The same around the cache, for the tail. */
int ct_read_direct(void *c, u64 addr, u8 *buf);
int ct_write(void *c, u64 addr, const u8 *data, u64 len);
int ct_write_direct(void *c, u64 addr, const u8 *data, u64 len);

/* The roots are those of the open transaction, or the committed ones.
 * -ENOENT if there is none. */
int ct_uuid(struct ct *c, const char *path, u8 uuid[16]);
int ct_head(struct ct *c, const u8 uuid[16], u64 *head);
int ct_put_head(struct ct *c, const u8 uuid[16], u64 head);
int ct_put_key(struct ct *c, const char *path, const u8 uuid[16]);
int ct_record(struct ct *c, u64 addr, struct sfs_record *rec);
/* Head record of a path. */
int ct_record_of(struct ct *c, const char *path, u64 *head,
		 struct sfs_record *rec);
/* The whole content of a record (malloc); what a parent record names and the
 * tail holds is not looked up. */
int ct_content(struct ct *c, const struct sfs_record *rec, u8 **out, u64 *len);
/* Calls `cb` for each piece instead. */
int ct_content_each(struct ct *c, const struct sfs_record *rec,
		    int (*cb)(void *ud, const u8 *p, u32 len), void *ud);

/* ── Checks ───────────────────────────────────────────────────────────── */

/*
 * The whole container, committed state: every catalog node, every record of
 * every chain and strain; every fragment MAC of the head records; the binding
 * of every unit against its keys; and that no two owners name the same block.
 * Prints every finding; returns their number, or a negative errno.
 */
int ct_check(struct ct *c);

/* ── Small helpers ────────────────────────────────────────────────────── */

u64 ct_round_up(u64 n);
int ct_hex(const char *hex, u8 *out, u32 len);	/* 0, or -EINVAL */
void ct_hexstr(const u8 *b, u32 len, char *out);
void ct_sha256(const u8 *b, u64 len, char out[65]);
/* The test pattern: byte i = i * 31 + seed (sfs-mkgolden uses the same). */
void ct_pattern(u8 *b, u64 from, u64 len, u32 seed);

#endif /* _SFS_CT_H */
