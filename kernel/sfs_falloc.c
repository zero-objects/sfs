// SPDX-License-Identifier: GPL-2.0
/*
 * sfs block allocator. See sfs_falloc.h.
 */
#include "sfs_falloc.h"
#include "sfs_port.h"

static u64 fa_round_up(u64 n)
{
	if (n == 0)
		return SFS_BASE_BLOCK;
	return (n + SFS_BASE_BLOCK - 1) & ~((u64)SFS_BASE_BLOCK - 1);
}

/* ── Extent list primitives (Rust Freelist: BTreeMap<addr, len>) ────────── */

/* First index with v[i].addr + v[i].len >= addr (candidate for merging /
 * first extent not entirely below addr). */
static u32 fl_lower_bound(const struct sfs_flist *l, u64 addr)
{
	u32 lo = 0, hi = l->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (l->v[mid].addr + l->v[mid].len < addr)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

static int fl_reserve(struct sfs_flist *l, u32 need)
{
	struct sfs_fext *nv;
	u32 ncap;

	if (l->n + need <= l->cap)
		return 0;
	ncap = l->cap ? l->cap * 2 : 16;
	while (ncap < l->n + need)
		ncap *= 2;
	nv = sfs_alloc((size_t)ncap * sizeof(*nv));
	if (!nv)
		return -ENOMEM;
	if (l->v) {
		memcpy(nv, l->v, (size_t)l->n * sizeof(*nv));
		sfs_free(l->v);
	}
	l->v = nv;
	l->cap = ncap;
	return 0;
}

/* Coalescing insert of [addr, addr+len) — Freelist::insert (alloc.rs:119):
 * merge with a touching/overlapping predecessor and every touching/
 * overlapping successor. */
static int fl_insert(struct sfs_flist *l, u64 addr, u64 len)
{
	u64 start = addr, end = addr + len;
	u32 i, j;
	int r;

	r = fl_reserve(l, 1);
	if (r) {
		l->lost = 1;
		return r;
	}

	i = fl_lower_bound(l, start);
	j = i;
	while (j < l->n && l->v[j].addr <= end) {
		if (l->v[j].addr < start)
			start = l->v[j].addr;
		if (l->v[j].addr + l->v[j].len > end)
			end = l->v[j].addr + l->v[j].len;
		j++;
	}
	if (i == j) {   /* pure insert at i */
		memmove(l->v + i + 1, l->v + i,
			(size_t)(l->n - i) * sizeof(*l->v));
		l->n++;
	} else if (j - i > 1) {   /* collapse the merged run into one slot */
		memmove(l->v + i + 1, l->v + j,
			(size_t)(l->n - j) * sizeof(*l->v));
		l->n -= (j - i - 1);
	}
	l->v[i].addr = start;
	l->v[i].len = end - start;
	return 0;
}

/* First-fit by lowest address; take `need` bytes from the extent's FRONT
 * (first_fit + remove_range, alloc.rs:153/:164). Returns addr or 0. */
static u64 fl_take_at(struct sfs_flist *l, u32 i, u64 need)
{
	u64 addr = l->v[i].addr;

	if (l->v[i].len == need) {
		memmove(l->v + i, l->v + i + 1,
			(size_t)(l->n - i - 1) * sizeof(*l->v));
		l->n--;
	} else {
		l->v[i].addr += need;
		l->v[i].len -= need;
	}
	return addr;
}

static u64 fl_take(struct sfs_flist *l, u64 need)
{
	u32 i;

	for (i = 0; i < l->n; i++)
		if (l->v[i].len >= need)
			return fl_take_at(l, i, need);
	return 0;
}

/* The smallest extent of both lists that is long enough. */
static u64 fl_take_best(struct sfs_flist *a, struct sfs_flist *b, u64 need)
{
	struct sfs_flist *l = a, *in = NULL;
	u64 len = ~0ULL;
	u32 i, at = 0;

	for (;;) {
		for (i = 0; i < l->n && len != need; i++) {
			if (l->v[i].len >= need && l->v[i].len < len) {
				len = l->v[i].len;
				in = l;
				at = i;
			}
		}
		if (l == b)
			break;
		l = b;
	}
	return in ? fl_take_at(in, at, need) : 0;
}

/* Remove the intersection of [addr, addr+len) from `l`, splitting extents
 * where needed (remove_range, alloc.rs:164 — generalised to partial
 * overlaps). Best-effort: if the split insert fails, the WHOLE overlapping
 * extent is dropped instead (for the discard lists this only loses a
 * discard opportunity, never safety). */
static void fl_remove_range(struct sfs_flist *l, u64 addr, u64 len)
{
	u64 end = addr + len;
	u32 i = fl_lower_bound(l, addr);

	while (i < l->n && l->v[i].addr < end) {
		u64 s = l->v[i].addr, e = l->v[i].addr + l->v[i].len;

		if (e <= addr) {
			i++;
			continue;
		}
		/* Overlap: keep [s, addr) and [end, e). */
		if (s < addr && e > end) {
			/* middle cut: shrink in place + insert the tail */
			l->v[i].len = addr - s;
			fl_insert(l, end, e - end);   /* best-effort */
			i++;
		} else if (s < addr) {
			l->v[i].len = addr - s;
			i++;
		} else if (e > end) {
			l->v[i].addr = end;
			l->v[i].len = e - end;
			i++;
		} else {
			memmove(l->v + i, l->v + i + 1,
				(size_t)(l->n - i - 1) * sizeof(*l->v));
			l->n--;
		}
	}
}

static int fl_holds(const struct sfs_flist *l, u64 addr, u64 len)
{
	u32 i = fl_lower_bound(l, addr + 1);

	return i < l->n && l->v[i].addr <= addr &&
	       l->v[i].addr + l->v[i].len >= addr + len;
}

static void fl_clear(struct sfs_flist *l)
{
	sfs_free(l->v);
	l->v = NULL;
	l->n = l->cap = 0;
}

/* ── Public API ─────────────────────────────────────────────────────────── */

void sfs_falloc_init(struct sfs_falloc *a, u64 frontier, u64 cap)
{
	memset(a, 0, sizeof(*a));
	a->frontier = frontier;
	a->cap = cap;
	a->floor = SFS_FALLOC_NO_FLOOR;
}

void sfs_falloc_destroy(struct sfs_falloc *a)
{
	int r;

	for (r = 0; r < SFS_FREG_N; r++)
		fl_clear(&a->free_r[r]);
	fl_clear(&a->deferred);
	fl_clear(&a->deferred_live);
	fl_clear(&a->deferred_part);
	fl_clear(&a->dead);
	fl_clear(&a->fresh);
	fl_clear(&a->disc_pend);
	fl_clear(&a->disc_ok);
}

/* Allocated space is live again: it must never reach the discard sets, nor
 * count as a dead part of a pack block. */
static void fa_undiscard(struct sfs_falloc *a, u64 addr, u64 need)
{
	fl_remove_range(&a->dead, addr, need);
	fl_remove_range(&a->disc_pend, addr, need);
	fl_remove_range(&a->disc_ok, addr, need);
}

/*
 * Close the open pack block when a freed extent overlaps it. Once its bytes
 * are back on a freelist they can be handed to an aligned allocation, and a
 * later bump-continuation would write into the new owner's committed data
 * (found by the seed-8 soak: defrag's gap scan legitimately freed an open
 * pack block whose occupants were superseded — the surviving cursor then
 * packed a fragment into another unit's freshly committed content).
 */
static void fa_pack_close_if_freed(struct sfs_falloc *a, u64 addr, u64 len)
{
	struct sfs_pack *p;

	for (p = a->pack; p < a->pack + SFS_PACK_N; p++)
		if (p->base && addr < p->base + SFS_BASE_BLOCK &&
		    addr + len > p->base)
			p->base = p->used = 0;
}

void sfs_falloc_close_packs(struct sfs_falloc *a)
{
	memset(a->pack, 0, sizeof(a->pack));
}

/* Nothing names [addr, addr+len) of a pack block any more. A block all of whose
 * bytes are dead is free. What finds no room on the list comes back with the
 * next mount. */
static void fa_part_died(struct sfs_falloc *a, u64 addr, u64 len)
{
	u64 start, end;
	u32 i;

	if (a->dead.n >= SFS_FALLOC_DEAD_MAX) {
		a->dead.lost = 1;
		return;
	}
	if (fl_insert(&a->dead, addr, len))
		return;
	i = fl_lower_bound(&a->dead, addr + 1);
	start = fa_round_up(a->dead.v[i].addr);
	end = a->dead.v[i].addr + a->dead.v[i].len;
	end -= end % SFS_BASE_BLOCK;
	if (start >= end)
		return;
	fl_remove_range(&a->dead, start, end - start);
	fa_pack_close_if_freed(a, start, end - start);
	fl_insert(&a->free_r[SFS_FREG_LIVE], start, end - start);
	fl_insert(&a->disc_pend, start, end - start);
}

/* The two forward regions share their space: a rebuild puts every gap into the
 * LIVE list. */
static u64 fa_take(struct sfs_falloc *a, u64 need, int region)
{
	struct sfs_flist *other = &a->free_r[region == SFS_FREG_HEAD ?
					     SFS_FREG_LIVE : SFS_FREG_HEAD];
	u64 addr;

	if (a->tight)
		return fl_take_best(&a->free_r[region], other, need);
	addr = fl_take(&a->free_r[region], need);
	return addr ? addr : fl_take(other, need);
}

/* Neighbours on different lists are one gap. */
static void fa_join(struct sfs_falloc *a)
{
	struct sfs_flist *head = &a->free_r[SFS_FREG_HEAD];

	while (head->n) {
		const struct sfs_fext *e = &head->v[head->n - 1];

		if (fl_insert(&a->free_r[SFS_FREG_LIVE], e->addr, e->len))
			return;
		head->n--;
	}
}

u64 sfs_falloc_alloc(struct sfs_falloc *a, u64 len, int region)
{
	u64 need = fa_round_up(len);
	u64 addr = fa_take(a, need, region);

	if (!addr && a->frontier + need > a->cap) {
		fa_join(a);
		addr = fa_take(a, need, region);
	}
	if (!addr) {
		if (a->frontier + need > a->cap)
			return 0;   /* ENOSPC: frontier would cross tail_low */
		addr = a->frontier;
		a->frontier += need;
	}
	/* Not on the list, it counts as one of the published root. */
	if (a->floor != SFS_FALLOC_NO_FLOOR && addr < a->floor)
		fl_insert(&a->fresh, addr, need);
	fa_undiscard(a, addr, need);
	return addr;
}

u64 sfs_falloc_alloc_packed(struct sfs_falloc *a, u64 len, int what)
{
	struct sfs_pack *p = &a->pack[what];
	u64 addr;

	/* Continue the open block iff the payload still fits; else open a
	 * fresh whole BASE_BLOCK LiveMid block (frontier or freelist reuse,
	 * exactly like a normal aligned content alloc). Mirror of the core
	 * PackAllocator's deterministic bump/open-block rule. */
	if (!p->base || p->used + len > (u64)SFS_BASE_BLOCK) {
		u64 blk = sfs_falloc_alloc(a, SFS_BASE_BLOCK, SFS_FREG_LIVE);

		if (!blk)
			return 0;
		/* Nothing will use the rest of the block before. */
		if (p->base && p->used < SFS_BASE_BLOCK)
			fl_insert(&a->deferred_part, p->base + p->used,
				  SFS_BASE_BLOCK - p->used);
		p->base = blk;
		p->used = 0;
	}
	addr = p->base + p->used;
	fl_remove_range(&a->dead, addr, len);
	p->used += len;
	return addr;
}

u64 sfs_falloc_alloc_tail(struct sfs_falloc *a, u64 len)
{
	u64 need = fa_round_up(len);
	u64 addr = fl_take(&a->free_r[SFS_FREG_TAIL], need);

	if (!addr) {   /* no dropped-slot reuse (alloc.rs:407) */
		if (a->cap < need || a->cap - need < a->frontier)
			return 0;
		a->cap -= need;
		addr = a->cap;
	}
	fa_undiscard(a, addr, need);
	return addr;
}

u64 sfs_falloc_peek(const struct sfs_falloc *a, u64 len, int region)
{
	u64 need = fa_round_up(len);
	const struct sfs_flist *l = &a->free_r[region];
	u32 i;

	for (i = 0; i < l->n; i++)
		if (l->v[i].len >= need)
			return l->v[i].addr;
	return 0;
}

int sfs_falloc_free(struct sfs_falloc *a, u64 addr, u64 len, int region)
{
	fa_pack_close_if_freed(a, addr, fa_round_up(len));
	return fl_insert(&a->free_r[region], addr, fa_round_up(len));
}

void sfs_falloc_adopt(struct sfs_falloc *a, u64 addr, u64 len)
{
	u64 end = addr + len, first = fa_round_up(addr);
	u64 last = end - end % SFS_BASE_BLOCK;

	if (first < last)
		sfs_falloc_free(a, first, last - first, SFS_FREG_LIVE);
	/* What is left of it at both ends lies in pack blocks. */
	if (addr < first)
		fa_part_died(a, addr, (end < first ? end : first) - addr);
	if (last < first)
		last = first;
	if (last < end)
		fa_part_died(a, last, end - last);
}

void sfs_falloc_begin(struct sfs_falloc *a)
{
	if (a->floor == SFS_FALLOC_NO_FLOOR || a->frontier < a->floor)
		a->floor = a->frontier;
}

void sfs_falloc_retire_node(struct sfs_falloc *a, u64 addr)
{
	if (a->floor == SFS_FALLOC_NO_FLOOR)
		return;   /* no scope: Rust free_node_cow no-op */
	if (addr >= a->floor ||
	    fl_holds(&a->fresh, addr, SFS_TRIE_PAIR_SIZE)) {
		/* Allocated within this commit — immediate reuse (Rust
		 * free_reclaimable). Failure = safe leak. */
		fa_pack_close_if_freed(a, addr, SFS_TRIE_PAIR_SIZE);
		fl_remove_range(&a->fresh, addr, SFS_TRIE_PAIR_SIZE);
		fl_insert(&a->free_r[SFS_FREG_HEAD], addr, SFS_TRIE_PAIR_SIZE);
	} else {
		/* Committed-root node: MUST stay intact until the header flip
		 * publishes the successor root. Failure = safe leak. */
		fl_insert(&a->deferred, addr, SFS_TRIE_PAIR_SIZE);
	}
}

void sfs_falloc_retire_block(struct sfs_falloc *a, u64 addr, u64 len)
{
	/* Committed DATA block superseded by a re-chunk (D-2b Option B): defer
	 * until the header flip regardless of the reclaim floor — the block
	 * belongs to the committed version being re-fragmented and must stay
	 * intact until publish. Failure = safe leak (reclaimed on reopen). */
	if (len < SFS_BASE_BLOCK)
		fl_insert(&a->deferred_part, addr, len);
	else
		fl_insert(&a->deferred_live, addr, fa_round_up(len));
}

void sfs_falloc_publish(struct sfs_falloc *a)
{
	u32 i;

	/* Age the discard candidates FIRST (11.3 both-slots rule): extents
	 * noted during the window that ends with THIS publish become
	 * discardable only at the NEXT one. */
	for (i = 0; i < a->disc_pend.n; i++)
		fl_insert(&a->disc_ok, a->disc_pend.v[i].addr,
			  a->disc_pend.v[i].len);   /* failure = lost discard */
	a->disc_pend.n = 0;

	for (i = 0; i < a->deferred.n; i++) {
		fa_pack_close_if_freed(a, a->deferred.v[i].addr,
				       a->deferred.v[i].len);
		fl_insert(&a->free_r[SFS_FREG_HEAD], a->deferred.v[i].addr,
			  a->deferred.v[i].len);   /* failure = safe leak */
		/* Retirement becomes a discard candidate too: it was
		 * superseded by the commit THIS publish made durable, so it
		 * enters pend now and ages at the NEXT publish. */
		fl_insert(&a->disc_pend, a->deferred.v[i].addr,
			  a->deferred.v[i].len);
	}
	a->deferred.n = 0;

	/* D-2b Option B (#65): the header flip is durable, so no committed root
	 * references the re-chunk's superseded non-pinned DATA blocks any more —
	 * release them to the LIVE freelist and age them for discard exactly as
	 * the node pairs above. */
	for (i = 0; i < a->deferred_live.n; i++) {
		fa_pack_close_if_freed(a, a->deferred_live.v[i].addr,
				       a->deferred_live.v[i].len);
		fl_insert(&a->free_r[SFS_FREG_LIVE], a->deferred_live.v[i].addr,
			  a->deferred_live.v[i].len);   /* failure = safe leak */
		fl_insert(&a->disc_pend, a->deferred_live.v[i].addr,
			  a->deferred_live.v[i].len);
	}
	a->deferred_live.n = 0;

	for (i = 0; i < a->deferred_part.n; i++)
		fa_part_died(a, a->deferred_part.v[i].addr,
			     a->deferred_part.v[i].len);
	a->deferred_part.n = 0;

	a->fresh.n = 0;
	a->floor = SFS_FALLOC_NO_FLOOR;
}

void sfs_falloc_abort(struct sfs_falloc *a)
{
	a->deferred.n = 0;
	/* Old root stays live → its re-chunked DATA blocks must remain allocated. */
	a->deferred_live.n = 0;
	a->deferred_part.n = 0;
	a->fresh.n = 0;
	a->floor = SFS_FALLOC_NO_FLOOR;
}

int sfs_falloc_tail_is_free(const struct sfs_falloc *a, u64 addr)
{
	return fl_holds(&a->free_r[SFS_FREG_TAIL], addr, SFS_BASE_BLOCK);
}

int sfs_falloc_lost(const struct sfs_falloc *a)
{
	return a->free_r[SFS_FREG_HEAD].lost || a->free_r[SFS_FREG_LIVE].lost ||
	       a->dead.lost || a->deferred.lost || a->deferred_live.lost ||
	       a->deferred_part.lost;
}

int sfs_falloc_tail_used(const struct sfs_falloc *a, u64 end, u32 *i, u64 *at,
			 u64 *stop)
{
	const struct sfs_flist *l = &a->free_r[SFS_FREG_TAIL];

	while (*i < l->n && l->v[*i].addr <= *at) {
		if (l->v[*i].addr + l->v[*i].len > *at)
			*at = l->v[*i].addr + l->v[*i].len;
		++*i;
	}
	*stop = *i < l->n && l->v[*i].addr < end ? l->v[*i].addr : end;
	return *at < *stop;
}

void sfs_falloc_close_top(struct sfs_falloc *a, u64 start)
{
	fl_remove_range(&a->free_r[SFS_FREG_TAIL], start, ~0ULL - start);
	fa_undiscard(a, start, ~0ULL - start);
	if (a->cap > start)
		a->cap = start;
}

u64 sfs_falloc_free_bytes(const struct sfs_falloc *a, int region)
{
	u64 total = 0;
	u32 i;

	for (i = 0; i < a->free_r[region].n; i++)
		total += a->free_r[region].v[i].len;
	return total;
}

u8 sfs_falloc_fragsize_exp(const struct sfs_falloc *a, u64 need)
{
	u8 exp;

	for (exp = SFS_MAX_FRAGSIZE_EXP; exp > SFS_FRAGSIZE_FLOOR_EXP; exp--) {
		u64 room = (a->cap - a->frontier) >> exp;
		u32 i;
		int r;

		for (r = SFS_FREG_HEAD; r <= SFS_FREG_LIVE; r++)
			for (i = 0; i < a->free_r[r].n &&
				    room << exp < need; i++)
				room += a->free_r[r].v[i].len >> exp;
		if (room << exp >= need)
			break;
	}
	return exp;
}

u64 sfs_falloc_replaced(const struct sfs_falloc *a)
{
	u64 total = 0;
	u32 i;

	for (i = 0; i < a->deferred.n; i++)
		total += a->deferred.v[i].len;
	for (i = 0; i < a->deferred_live.n; i++)
		total += a->deferred_live.v[i].len;
	return total;
}

void sfs_falloc_raise_cap(struct sfs_falloc *a, u64 cap)
{
	if (cap <= a->cap)
		return;
	fl_remove_range(&a->free_r[SFS_FREG_TAIL], a->cap, cap - a->cap);
	a->cap = cap;
}

void sfs_falloc_reset_forward(struct sfs_falloc *a, u64 frontier)
{
	a->free_r[SFS_FREG_HEAD].n = 0;
	a->free_r[SFS_FREG_LIVE].n = 0;
	/* Who walked the container found also what these had lost. */
	a->free_r[SFS_FREG_HEAD].lost = 0;
	a->free_r[SFS_FREG_LIVE].lost = 0;
	a->dead.lost = 0;
	a->deferred.lost = 0;
	a->deferred_live.lost = 0;
	a->deferred_part.lost = 0;
	a->frontier = frontier;
	fa_pack_close_if_freed(a, frontier, ~(u64)0 - frontier);
}

void sfs_falloc_note_freed(struct sfs_falloc *a, u64 addr, u64 len)
{
	fl_insert(&a->disc_pend, addr, fa_round_up(len));   /* best-effort */
}

int sfs_falloc_take_discardable(struct sfs_falloc *a,
				u64 start, u64 winlen, u64 minlen,
				int (*cb)(void *ud, u64 addr, u64 len),
				void *ud, u64 *bytes_out)
{
	u64 wend = winlen > ~0ULL - start ? ~0ULL : start + winlen;
	u32 i = 0;
	int r;

	*bytes_out = 0;
	while (i < a->disc_ok.n) {
		u64 addr = a->disc_ok.v[i].addr, len = a->disc_ok.v[i].len;

		if (addr + len <= start || addr >= wend || len < minlen) {
			i++;   /* outside the window / below minlen: keep */
			continue;
		}
		r = cb(ud, addr, len);
		if (r)
			return r;
		*bytes_out += len;
		memmove(a->disc_ok.v + i, a->disc_ok.v + i + 1,
			(size_t)(a->disc_ok.n - i - 1) *
			sizeof(*a->disc_ok.v));
		a->disc_ok.n--;
	}
	return 0;
}
