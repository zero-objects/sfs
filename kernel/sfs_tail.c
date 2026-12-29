// SPDX-License-Identifier: GPL-2.0
/*
 * sfs eviction tail: tail blocks, scan and recovery. See sfs_tail.h.
 */
#include "sfs_tail.h"
#include "sfs_encode.h"
#include "sfs_port.h"

static u64 tail_round_up(u64 n)
{
	return n ? (n + SFS_BASE_BLOCK - 1) & ~((u64)SFS_BASE_BLOCK - 1)
		 : SFS_BASE_BLOCK;
}

int sfs_tail_hdr_parse(const u8 *b, struct sfs_tail_hdr *h)
{
	static const u8 no_tag[16];
	int tl = 0;

	if (memcmp(b, SFS_TAIL_MAGIC, SFS_MAGIC_LEN) == 0) {
		h->suite = sfs_le16(b + 68);
		tl = sfs_record_tag_len(h->suite);
		if (tl < 0)
			return -EINVAL;
		h->head_len = SFS_TAIL_FIXED + (u32)tl;
		memcpy(h->tag, b + SFS_TAIL_FIXED, tl);
	} else if (memcmp(b, SFS_TAIL_MAGIC_B3, SFS_MAGIC_LEN) == 0) {
		/* These forms do not name the suite: a tag makes it suite 3,
		 * none the container's metadata suite, which is GCM. */
		h->head_len = SFS_TAIL_FIXED_B3;
		h->suite = SFS_CIPHER_GCM;
		if (memcmp(b + SFS_TAIL_FIXED_B2, no_tag, 16) != 0) {
			h->suite = SFS_CIPHER_GCM_RT;
			tl = 16;
			memcpy(h->tag, b + SFS_TAIL_FIXED_B2, 16);
		}
	} else if (memcmp(b, SFS_TAIL_MAGIC_B2, SFS_MAGIC_LEN) == 0) {
		h->head_len = SFS_TAIL_FIXED_B2;
		h->suite = SFS_CIPHER_GCM;
	} else {
		return -EINVAL;
	}
	h->tag_len = (u8)tl;
	memcpy(h->uuid, b + 8, SFS_UUID_LEN);
	h->frag = sfs_le32(b + 24);
	h->length = sfs_le32(b + 28);
	h->old_version = sfs_le64(b + 32);
	h->ncommits = sfs_le32(b + 40);
	h->ts = (s64)sfs_le64(b + 44);
	h->inplace_addr = sfs_le64(b + 52);
	h->target_commit_seq = sfs_le64(b + 60);
	h->total = (u64)h->head_len + (u64)h->ncommits * 16 + h->length + 4;
	return 0;
}

u64 sfs_tail_size(const struct sfs_tail_hdr *h)
{
	int tl = sfs_record_tag_len(h->suite);

	return (u64)SFS_TAIL_FIXED + (tl > 0 ? (u32)tl : 0) +
	       (u64)h->ncommits * 16 + h->length + 4;
}

void sfs_tail_encode_head(u8 *b, struct sfs_tail_hdr *h, const u8 *commits)
{
	int tl = sfs_record_tag_len(h->suite);

	h->tag_len = tl > 0 ? (u8)tl : 0;
	h->head_len = SFS_TAIL_FIXED + h->tag_len;
	h->total = sfs_tail_size(h);
	memcpy(b, SFS_TAIL_MAGIC, SFS_MAGIC_LEN);
	memcpy(b + 8, h->uuid, SFS_UUID_LEN);
	sfs_put32(b + 24, h->frag);
	sfs_put32(b + 28, h->length);
	sfs_put64(b + 32, h->old_version);
	sfs_put32(b + 40, h->ncommits);
	sfs_put64(b + 44, (u64)h->ts);
	sfs_put64(b + 52, h->inplace_addr);
	sfs_put64(b + 60, h->target_commit_seq);
	sfs_put16(b + 68, h->suite);
	memcpy(b + SFS_TAIL_FIXED, h->tag, h->tag_len);
	if (h->ncommits)
		memcpy(b + h->head_len, commits, (size_t)h->ncommits * 16);
}

void sfs_tail_seal(u8 *b, const struct sfs_tail_hdr *h)
{
	sfs_put32(b + h->total - 4, sfs_crc32(b, (u32)(h->total - 4)));
}

/* ── Scan ───────────────────────────────────────────────────────────────── */

static int evl_push(struct sfs_evlist *l, const struct sfs_evb *b)
{
	if (l->n == l->cap) {
		u32 ncap = l->cap ? l->cap * 2 : 64;
		struct sfs_evb *nv = sfs_alloc((size_t)ncap * sizeof(*nv));

		if (!nv)
			return -ENOMEM;
		if (l->v) {
			memcpy(nv, l->v, (size_t)l->n * sizeof(*nv));
			sfs_free(l->v);
		}
		l->v = nv;
		l->cap = ncap;
	}
	l->v[l->n++] = *b;
	return 0;
}

void sfs_evlist_free(struct sfs_evlist *l)
{
	sfs_free(l->v);
	l->v = NULL;
	l->n = l->cap = 0;
}

/*
 * Check the crc of the block at `addr`, whose first BASE_BLOCK is `first`.
 * Block by block: `total` comes from the device, no buffer of its size.
 */
static int tail_crc_ok(void *dev, sfs_block_read_fn read, u64 addr, u64 total,
		       const u8 *first, u8 *blk)
{
	u64 covered = total - 4;
	u8 stored[4];
	u32 crc = SFS_CRC32_INIT;
	u64 off;

	for (off = 0; off < total; off += SFS_BASE_BLOCK) {
		const u8 *b = first;
		u64 i, lo, hi;

		if (off) {
			if (read(dev, addr + off, blk))
				return 0;
			b = blk;
		}
		if (off < covered) {
			u64 n = covered - off;

			crc = sfs_crc32_update(crc, b,
				(u32)(n < SFS_BASE_BLOCK ? n : SFS_BASE_BLOCK));
		}
		/* The stored crc may lie across a block boundary. */
		lo = off > covered ? off : covered;
		hi = off + SFS_BASE_BLOCK < total ? off + SFS_BASE_BLOCK : total;
		for (i = lo; i < hi; i++)
			stored[i - covered] = b[i - off];
		sfs_cond_resched();
	}
	return (crc ^ SFS_CRC32_XOROUT) == sfs_le32(stored);
}

int sfs_evict_scan(void *dev, sfs_block_read_fn read, u64 from, u64 cap,
		   int heads, struct sfs_evlist *l,
		   int (*should_stop)(void *ud), void *stop_ud)
{
	u8 *first, *blk;
	u64 addr;
	int err = 0;

	if (from >= cap)
		return 0;
	first = sfs_alloc(SFS_BASE_BLOCK);
	blk = sfs_alloc(SFS_BASE_BLOCK);
	if (!first || !blk) {
		err = -ENOMEM;
		goto out;
	}
	for (addr = tail_round_up(from); addr + SFS_BASE_BLOCK <= cap;
	     addr += SFS_BASE_BLOCK) {
		struct sfs_tail_hdr h;
		struct sfs_evb b;

		sfs_cond_resched();
		if (should_stop) {
			err = should_stop(stop_ud);
			if (err)
				break;
		}
		if (read(dev, addr, first) || sfs_tail_hdr_parse(first, &h) ||
		    h.total > cap - addr) {
			heads = 0;	/* damaged */
			continue;
		}
		if (!heads &&
		    !tail_crc_ok(dev, read, addr, h.total, first, blk))
			continue;

		memset(&b, 0, sizeof(b));
		b.addr = addr;
		b.total = h.total;
		memcpy(b.uuid, h.uuid, SFS_UUID_LEN);
		b.frag = h.frag;
		b.length = h.length;
		b.old_version = h.old_version;
		b.ts = h.ts;
		b.ncommits = h.ncommits;
		b.inplace_addr = h.inplace_addr;
		b.target_commit_seq = h.target_commit_seq;
		err = evl_push(l, &b);
		if (err)
			break;
		/* What lies in it is content, whatever it looks like. */
		addr += tail_round_up(h.total) - SFS_BASE_BLOCK;
	}
out:
	sfs_free(first);
	sfs_free(blk);
	return err;
}

/* ── Recovery at open ───────────────────────────────────────────────────── */

/* 1: something is written in the block at `addr`, 0: zeros. */
static int block_used(const struct sfs_tail_io *io, u64 addr)
{
	u8 *b = sfs_alloc(SFS_BASE_BLOCK);
	int err, i;

	if (!b)
		return -ENOMEM;
	err = io->read(io->dev, addr, b);
	for (i = 0; !err && i < SFS_BASE_BLOCK; i++)
		if (b[i])
			err = 1;
	sfs_free(b);
	return err;
}

/* Put the bytes of undo image `b` back into the slot they came from. */
static int undo_one(const struct sfs_tail_io *io, const struct sfs_evb *b)
{
	u64 off = b->total - 4 - b->length, i;
	u8 *buf = sfs_alloc(tail_round_up(b->total));
	int err = 0;

	if (!buf)
		return -ENOMEM;
	for (i = 0; i < b->total && !err; i += SFS_BASE_BLOCK)
		err = io->read(io->dev, b->addr + i, buf + i);
	if (!err)
		err = io->write(io->dev, b->inplace_addr, buf + off, b->length);
	sfs_free(buf);
	return err;
}

/* A committed slot an undo image may name: whole blocks in the forward region. */
static int undo_slot_ok(const struct sfs_evb *b, u64 frontier)
{
	return b->inplace_addr >= SFS_DATA_REGION_START &&
	       b->inplace_addr % SFS_BASE_BLOCK == 0 &&
	       b->inplace_addr <= frontier &&
	       tail_round_up(b->length) <= frontier - b->inplace_addr;
}

int sfs_tail_recover(const struct sfs_tail_io *io, const struct sfs_header *h,
		     u64 frontier, u64 dev_len, struct sfs_evlist *blocks,
		     u64 *tail_low, u32 *undone)
{
	u64 cap = h->wal_region_offset ? h->wal_region_offset : dev_len;
	u64 from, hint = h->tail_low;
	struct sfs_evlist found = { 0 }, above = { 0 };
	int trusted, err;
	u32 i, nundo = 0, nstale = 0;

	*tail_low = cap;
	*undone = 0;
	frontier = tail_round_up(frontier);
	trusted = hint >= frontier && hint <= cap;
	from = trusted ? hint : frontier;
	/* The tail is packed downward and what is below it is zero. A used
	 * block there is what a session wrote that never committed, and undo
	 * images may be among it: look at everything. */
	if (trusted && hint > frontier) {
		err = block_used(io, hint - SFS_BASE_BLOCK);
		if (err < 0)
			return err;
		if (err)
			from = frontier;
	}
	err = sfs_evict_scan(io->dev, io->read, from, cap, 0, &found, NULL,
			     NULL);
	/* A session that moved the WAL region up and crashed left its undo
	 * images above the committed one. */
	if (!err && h->wal_region_offset) {
		u64 wal_end = h->wal_region_offset + 8ULL * 1024 * 1024;

		if (dev_len > wal_end)
			err = sfs_evict_scan(io->dev, io->read, wal_end,
					     dev_len, 0, &above, NULL, NULL);
	}
	if (err)
		goto out;

	for (i = 0; i < found.n + above.n; i++) {
		const struct sfs_evb *b = i < found.n ? &found.v[i]
						      : &above.v[i - found.n];

		if (b->target_commit_seq <= h->commit_seq ||
		    b->inplace_addr == 0 || !undo_slot_ok(b, frontier) ||
		    !io->names || !io->names(io->ctx, b))
			continue;
		if (!io->write) {
			err = -EROFS;
			goto out;
		}
		err = undo_one(io, b);
		if (err)
			goto out;
		nundo++;
	}
	if (nundo && io->flush) {
		err = io->flush(io->dev);
		if (err)
			goto out;
	}

	/* A tail block that no commit covers duplicates a version that is
	 * still live. Kept, a later commit with the same number would take it
	 * for history. Only once the undo images are durable in their slots. */
	for (i = 0; i < found.n; i++) {
		const struct sfs_evb *b = &found.v[i];
		int late = b->target_commit_seq > h->commit_seq;

		if (trusted && (b->addr < hint || late)) {
			static const u8 zero[8];

			/* Below the mark only a later number is a leftover of
			 * this kind; other blocks there are stale copies. */
			if (io->write) {
				err = io->write(io->dev, b->addr, zero, 8);
				if (err)
					goto out;
				nstale++;
			}
			continue;
		}
		err = evl_push(blocks, b);
		if (err)
			goto out;
		if (b->addr < *tail_low)
			*tail_low = b->addr;
	}
	if (nstale && io->flush) {
		err = io->flush(io->dev);
		if (err)
			goto out;
	}
	/* Dropped blocks at the lower end of the tail are part of the free
	 * middle now, and so is what a crash left there. The next open looks at
	 * the block below the tail, as this header has it or the next one. */
	if (io->write && trusted && (*tail_low > hint || from < hint)) {
		u8 *zero = sfs_zalloc(SFS_BASE_BLOCK);

		err = zero ? 0 : -ENOMEM;
		if (!err && from < hint)
			err = io->write(io->dev, hint - SFS_BASE_BLOCK, zero,
					SFS_BASE_BLOCK);
		if (!err && *tail_low > hint)
			err = io->write(io->dev, *tail_low - SFS_BASE_BLOCK,
					zero, SFS_BASE_BLOCK);
		sfs_free(zero);
	}
	*undone = nundo;
out:
	sfs_evlist_free(&found);
	sfs_evlist_free(&above);
	if (err)
		sfs_evlist_free(blocks);
	return err;
}
