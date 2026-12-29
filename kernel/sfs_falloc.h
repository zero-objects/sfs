/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs forward-region block allocator — session freelist + bump
 * fallback, the kernel-side mirror of crates/sfs-core/src/container/alloc.rs.
 *
 * Rust model being mirrored (alloc.rs):
 *   - CatalogHead and LiveMid share ONE forward frontier (`live_hwm`,
 *     alloc.rs:425-439); the EvictionTail grows DOWNWARD from `tail_low`.
 *     The kernel equivalent: `frontier` grows up, `cap` (== tail_low, already
 *     bounded by the WAL reservation / device end via the frontier
 *     reconstruction) moves down on tail allocs. A device never grows —
 *     forward/backward collision is honest -ENOSPC (grow_for does not apply).
 *   - Per-REGION freelists (BTreeMap coalescing, alloc.rs Freelist): freed
 *     extents are kept sorted by address, adjacent/overlapping extents merge
 *     on insert, allocation is FIRST-FIT by lowest address and takes from the
 *     front of the chosen extent (first_fit + remove_range, alloc.rs:153/:164).
 *     Region routing is explicit (the caller says which region a block belongs
 *     to — Rust's region_tags map, here trivial because the only freed blocks
 *     are trie node pairs [CatalogHead] and same-commit staging [LiveMid]).
 *   - The lists live in memory. A clean unmount writes them behind the
 *     frontier, and the next mount takes them over (sfs_space.h); after a crash
 *     they start empty, and the first commit that finds no room looks for the
 *     free blocks (sfs_space_rebuild).
 *
 * Reclaim-scope semantics (alloc.rs begin_reclaim_scope:506 /
 * free_reclaimable:534, proven by sfs-core catalog_reclaim tests):
 *   A commit opens a scope with `floor` = the forward frontier at commit
 *   start. Every block at/above the floor was provably allocated WITHIN this
 *   commit, so no committed root can reference it — superseding it mid-commit
 *   returns it to the freelist for immediate reuse (crash-safe: a crash before
 *   the header flip reads back the old roots, which never named it).
 *
 * Kernel EXTENSION beyond Rust (documented, conservative direction argued):
 *   Nodes of the COMMITTED root that a CoW put/remove supersedes (addr <
 *   floor) are NEVER reused before the header flip — they go to a DEFERRED
 *   list that sfs_falloc_publish() releases only AFTER the new header slot is
 *   durable (both commit barriers done). Until that flip the old root's whole
 *   node set stays byte-intact on disk, so a crash at ANY point of the commit
 *   recovers the old catalog completely. After the flip the superseded nodes
 *   are unreferenced by the published root (trie node sets of successive
 *   roots only share the untouched subtrees, which are never retired) and by
 *   nothing else (records/parent chains never point at trie nodes), so
 *   releasing them session-side is crash-safe: a crash mid-NEXT-commit
 *   recovers the freshly published root, which does not name them. Rust
 *   instead leaks these until defrag — the kernel cannot afford that
 *   on a fixed-size device (monotonic growth), hence the extension. A FAILED
 *   commit calls sfs_falloc_abort(): the deferred list is dropped (the old
 *   root stays live, its nodes must stay allocated) — they are re-orphaned,
 *   exactly as conservative as today.
 *
 * Pure portable code (kernel + userspace harness); the caller provides
 * locking (kernel: w_commit_lock).
 */
#ifndef _SFS_FALLOC_H
#define _SFS_FALLOC_H

#include "sfs_format.h"

/* Region ids (alloc.rs Region). The EvictionTail freelist holds the
 * tail slots the retention pass drops; sfs_falloc_alloc_tail serves from it first-fit before moving `cap` down —
 * exactly Rust alloc_aligned's freelist-first order (alloc.rs:407) applied
 * to Region::EvictionTail. */
#define SFS_FREG_HEAD 0   /* CatalogHead: trie node pairs */
#define SFS_FREG_LIVE 1   /* LiveMid: records / content / meta blocks */
#define SFS_FREG_TAIL 2   /* EvictionTail: dropped EvictedBlock slots */
#define SFS_FREG_N    3

/* What shares a block with its like (Rust `Part`). A removed file keeps its
 * metadata and loses its content: in one block, the content of small files would
 * never give a whole block back. */
#define SFS_PACK_CONTENT 0
#define SFS_PACK_META    1
#define SFS_PACK_N       2

struct sfs_fext {
	u64 addr;
	u64 len;    /* bytes, BASE_BLOCK multiple */
};

/* Sorted-by-addr, coalesced extent list (Rust Freelist over a BTreeMap). */
struct sfs_flist {
	struct sfs_fext *v;
	u32 n, cap;
	u8 lost;		/* something found no room on it */
};

#define SFS_FALLOC_NO_FLOOR ((u64)~0ULL)

/* At most so many dead parts of pack blocks are remembered (64 KiB). */
#define SFS_FALLOC_DEAD_MAX 4096

struct sfs_falloc {
	u64 frontier;               /* next free forward byte (live_hwm) */
	u64 cap;                    /* exclusive bound: tail_low */
	struct sfs_flist free_r[SFS_FREG_N];
	u64 floor;                  /* reclaim floor; NO_FLOOR outside a commit */
	struct sfs_flist fresh;     /* below the floor, but taken from a free
				     * list by this commit: no published root
				     * knows it, so a node in it that is
				     * replaced is free at once. Without this
				     * a commit in a container that has only
				     * gaps left needs room for every state
				     * of every node on its way. */
	/* Only gaps are left: take the smallest one that is long enough, so
	 * that the long ones stay for records. */
	u8 tight;
	struct sfs_flist deferred;  /* superseded committed-root node pairs
				     * (HEAD region), released on publish */
	struct sfs_flist deferred_live; /* superseded committed DATA blocks
				     * (LIVE region) freed by a re-chunk (D-2b
				     * Option B, #65): released to the LIVE
				     * freelist on publish, dropped on abort —
				     * the data-block analogue of `deferred`. */
	struct sfs_flist deferred_part; /* the same for parts of pack blocks,
				     * to the byte */
	/*
	 * The bytes of pack blocks nothing names any more, as far as this
	 * mount knows (Rust `dead_parts`). A block that lies in here whole
	 * goes to the LIVE freelist. What is handed out leaves the list, so it
	 * never holds a byte in use.
	 */
	struct sfs_flist dead;

	/*
	 * Discard bookkeeping (kernel addition: the Rust engine
	 * sends no discards). Conservative both-slots rule:
	 * after a publish the LOSER header slot still describes the previous
	 * root, which may reference extents freed BY that publish — an
	 * extent may only be discarded once one FULL publish has passed
	 * since its free (the loser slot then holds a seq that no longer
	 * references it). Explicitly-noted frees only (eviction drops,
	 * chain/defrag frees, deferred retirement) — gap-scan space is
	 * NEVER discarded (it may be loser-referenced orphan history).
	 *
	 *   disc_pend — noted frees of the current publish window;
	 *   disc_ok   — aged one publish: provably unreferenced by BOTH
	 *               slots, safe to hand to blkdev_issue_discard.
	 *
	 * ANY allocation removes its range from both lists (the space is
	 * live again). sfs_falloc_publish ages pend -> ok.
	 */
	struct sfs_flist disc_pend;
	struct sfs_flist disc_ok;

	/*
	 * Sub-block packing (D-2/D-15) — session-RAM sub-allocator
	 * over the LiveMid region. Owns at most one open BASE_BLOCK-aligned
	 * block for each SFS_PACK_* and bump-allocates sub-slots inside it for content fragments
	 * and metadata whose sealed length is 0 < len < BASE_BLOCK. Same places
	 * as core Allocator::alloc_packed (container/alloc.rs). A mount starts
	 * with no open block; the free rest of a block from the last session
	 * comes back through `dead`. base == 0 is the "no open
	 * block" sentinel — addr 0 is the header slot, never a LiveMid block.
	 */
	struct sfs_pack {
		u64 base;           /* open pack block base addr, 0 = none */
		u64 used;           /* bytes bump-allocated in the open block */
	} pack[SFS_PACK_N];
};

/* Initialise with a reconstructed window [frontier, cap). Freelists empty
 * (conservative reopen). Also usable to re-arm an existing struct after
 * sfs_falloc_destroy. */
void sfs_falloc_init(struct sfs_falloc *a, u64 frontier, u64 cap);
void sfs_falloc_destroy(struct sfs_falloc *a);

/*
 * Allocate round_up_block(len) bytes in `region`: freelist first-fit by
 * lowest address, else bump the shared forward frontier. Returns the
 * BASE_BLOCK-aligned address or 0 on ENOSPC (frontier would cross cap).
 */
u64 sfs_falloc_alloc(struct sfs_falloc *a, u64 len, int region);

/*
 * Sub-block packing allocation (D-2/D-15). Bump-allocate a `len`-byte
 * sub-slot (caller guarantees 0 < len < BASE_BLOCK) inside the open pack block
 * for `what` (SFS_PACK_*),
 * opening a fresh BASE_BLOCK LiveMid block from the frontier/freelist when the
 * payload will not fit (used + len > BASE_BLOCK). Returns the sub-slot byte
 * addr (possibly non-BASE_BLOCK-aligned) or 0 on ENOSPC. Places are chosen as in
 * Allocator::alloc_packed.
 */
u64 sfs_falloc_alloc_packed(struct sfs_falloc *a, u64 len, int what);

/* The next part of either kind opens a new block. */
void sfs_falloc_close_packs(struct sfs_falloc *a);

/* EvictionTail allocation: first-fit from the TAIL freelist (alloc.rs:407),
 * else cap -= round_up_block(len); returns the block's address or 0 when the
 * bump would collide with the frontier. */
u64 sfs_falloc_alloc_tail(struct sfs_falloc *a, u64 len);

/* First-fit PEEK (alloc.rs first_fit:545): lowest freelist address in
 * `region` that fits round_up_block(len), without taking it. 0 = none.
 * The defrag pass uses it to decide whether a fragment can move
 * to a strictly lower address before committing to the allocation. */
u64 sfs_falloc_peek(const struct sfs_falloc *a, u64 len, int region);

/* Return [addr, addr+round_up_block(len)) to `region`'s freelist (coalescing
 * insert). 0 or -ENOMEM (extent array growth failed — caller may treat the
 * block as leaked; that is always safe). */
int sfs_falloc_free(struct sfs_falloc *a, u64 addr, u64 len, int region);

/* Take over [addr, addr+len) from the list of the last session: whole blocks to
 * the LIVE freelist, the rest as dead parts of pack blocks. */
void sfs_falloc_adopt(struct sfs_falloc *a, u64 addr, u64 len);

/* Open the commit's reclaim scope: floor = current frontier (kept at the
 * lower value if a scope is somehow already open — alloc.rs:506). */
void sfs_falloc_begin(struct sfs_falloc *a);

/*
 * Supersession hook for one CoW trie node pair (SFS_TRIE_PAIR_SIZE at `addr`):
 *   addr >= floor, or taken from a free list by this commit (`fresh`)
 *                  → allocated within this commit, freed for immediate reuse;
 *   else           → referenced by (or contemporary with) the COMMITTED root:
 *                    deferred until publish (kernel extension, see above).
 * No scope open → no-op (Rust: free_node_cow outside a transaction).
 * Best-effort: on allocation failure the block is silently leaked (safe).
 */
void sfs_falloc_retire_node(struct sfs_falloc *a, u64 addr);

/*
 * Publish-gated deferred free of one superseded DATA block (D-2b Option B, #65):
 * a re-chunk that frees a NON-pinned old fragment parks its `round_up_block(len)`
 * bytes at `addr` here. The block stays byte-intact on disk (never handed to a
 * later alloc) until sfs_falloc_publish() releases it to the LIVE freelist — so a
 * crash / ENOSPC before the header flip leaves the OLD version, which still
 * references it, fully recoverable. sfs_falloc_abort() drops the list (the old
 * root stays live → the block must remain allocated). The data-block analogue of
 * sfs_falloc_retire_node; unlike a node pair there is no floor split — the caller
 * only retires blocks of the COMMITTED version being re-fragmented. Best-effort:
 * on allocation failure the block is silently leaked (safe — reclaimed on the
 * next reopen). No scope open → still parked (published at the next commit).
 */
void sfs_falloc_retire_block(struct sfs_falloc *a, u64 addr, u64 len);

/* Commit published (header flip durable): release every deferred node pair
 * to the HEAD freelist and close the scope. */
void sfs_falloc_publish(struct sfs_falloc *a);

/* Commit failed: drop the deferred list (the committed root stays live — its
 * nodes must remain allocated) and close the scope. Blocks the failed commit
 * allocated and retired above the floor remain in the freelists: they were
 * never referenced by any published header, so reusing them later is safe. */
void sfs_falloc_abort(struct sfs_falloc *a);

/*
 * Forget the free lists of the forward region and set the frontier; the caller
 * then frees every gap below it (sfs_space_rebuild).
 */
void sfs_falloc_reset_forward(struct sfs_falloc *a, u64 frontier);

/* The tail shrank: [old cap, cap) is part of the free middle again. */
void sfs_falloc_raise_cap(struct sfs_falloc *a, u64 cap);

/* Is the tail block at `addr` one that was dropped? */
int sfs_falloc_tail_is_free(const struct sfs_falloc *a, u64 addr);

/* 1: gaps of the forward region found no room on their lists since the last
 * sfs_falloc_reset_forward(). */
int sfs_falloc_lost(const struct sfs_falloc *a);

/*
 * The parts of the tail before `end` that are in use, by address: with *i = 0 and
 * *at = a->cap at first, 1 for [*at, *stop) and 0 after the last one. The next call
 * begins with *at = *stop.
 */
int sfs_falloc_tail_used(const struct sfs_falloc *a, u64 end, u32 *i, u64 *at,
			 u64 *stop);

/* What is free from `start` on is not any more: the tail ends there. */
void sfs_falloc_close_top(struct sfs_falloc *a, u64 start);

/* Total free bytes in `region`'s freelist (tests / diagnostics). */
u64 sfs_falloc_free_bytes(const struct sfs_falloc *a, int region);

/* The largest fragment size for which `need` bytes of content find room: the free
 * extents hold that much in pieces of 1 << exp bytes. SFS_FRAGSIZE_FLOOR_EXP if
 * none does. */
u8 sfs_falloc_fragsize_exp(const struct sfs_falloc *a, u64 need);

/* What the publish of the open commit gives back. */
u64 sfs_falloc_replaced(const struct sfs_falloc *a);

/* ── Discard tracking ─────────────────────────────────────────────────────
 *
 * Note a just-freed extent as a future discard candidate (coalescing insert
 * into disc_pend; best-effort — an insert failure only loses a discard).
 * Call at the free sites that are provably unreferenced by the ACTIVE
 * header (post-publish frees); the aging to disc_ok at the NEXT publish
 * then guarantees the LOSER slot no longer references it either. */
void sfs_falloc_note_freed(struct sfs_falloc *a, u64 addr, u64 len);

/*
 * Drain the aged discard set: invoke cb(ud, addr, len) for every disc_ok
 * extent in ascending address order, removing each entry after a successful
 * callback. Filters: extents that do not intersect [start, start+winlen)
 * are kept for later (FITRIM window; pass 0/~0ULL for everything); extents
 * shorter than minlen bytes are kept as well. A non-zero cb return stops
 * the walk and is returned (already-processed entries stay removed).
 * *bytes_out accumulates the lengths handed to successful callbacks.
 */
int sfs_falloc_take_discardable(struct sfs_falloc *a,
				u64 start, u64 winlen, u64 minlen,
				int (*cb)(void *ud, u64 addr, u64 len),
				void *ud, u64 *bytes_out);

#endif /* _SFS_FALLOC_H */
