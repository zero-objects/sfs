/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs catalog-trie reader — public interface (catalog/trie.rs).
 *
 * Two catalogs share this code:
 *   key catalog: raw path bytes  -> 16-byte UUID       (root = header.key_root)
 *   id catalog : 16-byte UUID    -> 8-byte LE rec addr (root = header.id_root)
 *
 * A node is an 8 KiB pair (primary at addr, backup at addr+BASE_BLOCK), each
 * copy GCM-sealed on its own. All node reads go through a caller-supplied block
 * reader so this code is storage-agnostic (kernel bdev / userspace pread).
 *
 * An internal node may begin with a prefix (the key bytes all keys below it
 * share); a leaf holds one key or several, and may hang on a run of slots.
 */
#ifndef _SFS_TRIE_H
#define _SFS_TRIE_H

#include "sfs_format.h"
#include "sfs_crypto.h"

/* Read one BASE_BLOCK (4096 bytes) at absolute container offset `addr` into
 * buf. Return 0 on success, negative on I/O error. */
typedef int (*sfs_block_read_fn)(void *dev, u64 addr, u8 *buf);

/*
 * Look up `key` (key_len bytes) under the trie rooted at root_addr. On a hit,
 * copies the value (<= 16 bytes) into val_out and sets *val_len. Returns 0 on
 * hit, -ENOENT if the key is absent, negative errno on corruption/I/O.
 */
int sfs_trie_lookup(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		    u64 root_addr, const u8 *key, u32 key_len,
		    u8 *val_out, u32 *val_len);

/*
 * Enumerate every (key, value) whose key starts with `prefix` (prefix_len
 * bytes), in lexicographic order, invoking cb for each. cb returns 0 to
 * continue, non-zero to stop the scan early (that value is returned). Used for
 * readdir. `key` is valid during the call only. Returns 0 on full completion,
 * negative errno on corruption/I/O; a node reached twice is -EUCLEAN.
 */
typedef int (*sfs_trie_emit_fn)(void *ud, const u8 *key, u32 key_len,
				const u8 *val, u32 val_len);

int sfs_trie_scan(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		  u64 root_addr, const u8 *prefix, u32 prefix_len,
		  sfs_trie_emit_fn cb, void *ud);

/*
 * The same for one directory: keys that go on behind a '/' after the prefix are
 * not enumerated, and the nodes with nothing else are not read. Instead cb gets
 * the key up to and with that '/' and val == NULL, once or several times. So a
 * listing costs what the directory holds, not what lies below it.
 */
int sfs_trie_list(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		  u64 root_addr, const u8 *prefix, u32 prefix_len,
		  sfs_trie_emit_fn cb, void *ud);

/*
 * Visit every node in the trie, parents first, invoking cb with each node's
 * PRIMARY address and whether it is a leaf. Used by the writer to reconstruct
 * the allocator on an rw mount (every node occupies an 8 KiB pair at addr). cb
 * returns 0 to continue, non-zero to stop early. Returns 0 on full completion,
 * negative errno on corruption/I/O.
 */
typedef int (*sfs_trie_node_fn)(void *ud, u64 addr, int is_leaf);

int sfs_trie_walk_nodes(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
			u64 root_addr, sfs_trie_node_fn cb, void *ud);

/*
 * One decoded logical node (payload already GCM-opened, the rest zero).
 * Heap-allocate (≈4 KiB).
 */
struct sfs_trie_node {
	u8  kind;                          /* SFS_TRIE_KIND_* */
	u8  payload[SFS_TRIE_NODE_SIZE];
	u32 payload_len;
};

/*
 * Read + validate the logical node at `addr` (primary, else backup at
 * addr+BASE_BLOCK) into nd. `blk` is a caller-provided 4096-byte scratch.
 * Returns 0, -EBADMSG when both copies fail, or -EUCLEAN for a payload no
 * writer produces.
 */
int sfs_trie_read_node(void *dev, sfs_block_read_fn read, struct sfs_crypto *c,
		       u64 addr, u8 *blk, struct sfs_trie_node *nd);

/* ── Internal nodes ─────────────────────────────────────────────────────── */

static inline u64 sfs_int_child(const struct sfs_trie_node *nd, u32 slot)
{
	return sfs_le64(nd->payload + SFS_TRIE_INT_CHILDREN_OFF + slot * 8);
}

/* The prefix; its length is checked by sfs_trie_read_node(). */
static inline const u8 *sfs_int_prefix(const struct sfs_trie_node *nd, u32 *len)
{
	*len = sfs_le16(nd->payload + SFS_TRIE_INT_PAYLOAD_LEN);
	return nd->payload + SFS_TRIE_INT_PAYLOAD_LEN + 2;
}

/* The value of the key that ends at this node: length, or -1 for none. */
static inline int sfs_int_term(const struct sfs_trie_node *nd, const u8 **val)
{
	if (nd->payload[SFS_TRIE_INT_TERM_PRESENT_OFF] == 0)
		return -1;
	*val = nd->payload + SFS_TRIE_INT_TERM_VAL_OFF;
	return nd->payload[SFS_TRIE_INT_TERM_VAL_LEN_OFF];
}

/* ── Leaves ─────────────────────────────────────────────────────────────── */

/* Iterates the entries of a leaf of either kind: key = common ‖ rest. */
struct sfs_leaf_iter {
	const u8 *p;
	u32 end, at, left;
	const u8 *common;
	u32 common_len;
	const u8 *rest, *val;
	u32 rest_len, val_len;
	int first;
};

/* 0, or -EUCLEAN for a kind or header no leaf has. */
int sfs_leaf_open(const struct sfs_trie_node *nd, struct sfs_leaf_iter *it);
/* 1: it->rest/val hold the next entry; 0: no more; -EUCLEAN. */
int sfs_leaf_next(struct sfs_leaf_iter *it);

/* Bytewise order of two keys, the shorter one first. */
int sfs_key_cmp(const u8 *a, u32 alen, const u8 *b, u32 blen);

#endif /* _SFS_TRIE_H */
