// SPDX-License-Identifier: GPL-2.0
/*
 * The block device: the buffer cache for metadata, bios for content, and what
 * runs beside a commit (writes, sealing). See sfs_fs.h.
 */
#include "sfs_fs.h"

#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/buffer_head.h>
#include <linux/completion.h>
#include <linux/cpumask.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/workqueue.h>

/* ── Through the buffer cache ───────────────────────────────────────────── */

int sfs_sb_block_read(void *dev, u64 addr, u8 *buf)
{
	struct super_block *sb = dev;
	struct buffer_head *bh;

	if (addr % SFS_BASE_BLOCK || addr >= bdev_nr_bytes(sb->s_bdev))
		return -EUCLEAN;
	bh = sb_bread(sb, addr >> 12);
	if (!bh)
		return -EIO;
	memcpy(buf, bh->b_data, SFS_BASE_BLOCK);
	brelse(bh);
	return 0;
}

int sfs_write_blocks(struct super_block *sb, u64 addr, const u8 *data, u64 len)
{
	u64 off;

	for (off = 0; off < len; off += SFS_BASE_BLOCK) {
		u32 n = min_t(u64, SFS_BASE_BLOCK, len - off);
		struct buffer_head *bh = sb_getblk(sb, (addr + off) >> 12);

		if (!bh)
			return -EIO;
		lock_buffer(bh);
		memcpy(bh->b_data, data + off, n);
		memset(bh->b_data + n, 0, SFS_BASE_BLOCK - n);
		set_buffer_uptodate(bh);
		unlock_buffer(bh);
		mark_buffer_dirty(bh);
		brelse(bh);
	}
	return 0;
}

int sfs_write_part(struct super_block *sb, u64 addr, const u8 *data, u32 len)
{
	u32 off = addr % SFS_BASE_BLOCK;
	struct buffer_head *bh;

	if (off + len > SFS_BASE_BLOCK)
		return -EINVAL;
	bh = sb_bread(sb, addr >> 12);
	if (!bh)
		return -EIO;
	lock_buffer(bh);
	memcpy(bh->b_data + off, data, len);
	unlock_buffer(bh);
	mark_buffer_dirty(bh);
	brelse(bh);
	return 0;
}

int sfs_barrier(struct super_block *sb)
{
	int err = sync_blockdev(sb->s_bdev);

	return err ? err : blkdev_issue_flush(sb->s_bdev);
}

/* ── Around it ──────────────────────────────────────────────────────────── */

struct bio_wait {
	atomic_t pending;
	struct completion done;
	blk_status_t status;
};

static void direct_end_io(struct bio *bio)
{
	struct bio_wait *w = bio->bi_private;

	if (bio->bi_status)
		WRITE_ONCE(w->status, bio->bi_status);
	if (atomic_dec_and_test(&w->pending))
		complete(&w->done);
	bio_put(bio);
}

/* `len` bytes, whole pages, from or into a buffer that begins with one. */
static int direct_pages(struct super_block *sb, u64 addr, u8 *buf, u64 len,
			blk_opf_t op)
{
	struct bio_wait w = { .pending = ATOMIC_INIT(1) };
	bool vmapped = is_vmalloc_addr(buf);
	struct blk_plug plug;
	u64 at = 0;

	init_completion(&w.done);
	blk_start_plug(&plug);
	while (at < len) {
		struct bio *bio = bio_alloc(sb->s_bdev,
					    bio_max_segs((len - at) >>
							 PAGE_SHIFT),
					    op, GFP_NOFS);

		bio->bi_iter.bi_sector = (addr + at) >> 9;
		for (; at < len; at += PAGE_SIZE) {
			struct page *page = vmapped ? vmalloc_to_page(buf + at)
						    : virt_to_page(buf + at);

			if (bio_add_page(bio, page, PAGE_SIZE, 0) != PAGE_SIZE)
				break;
		}
		atomic_inc(&w.pending);
		bio->bi_private = &w;
		bio->bi_end_io = direct_end_io;
		submit_bio(bio);
	}
	blk_finish_plug(&plug);
	if (!atomic_dec_and_test(&w.pending))
		wait_for_completion_io(&w.done);
	return blk_status_to_errno(READ_ONCE(w.status));
}

/*
 * The part of a buffer that is no whole page, and all of one that does not begin
 * with a page (what kmalloc() gives for an odd size may not), goes through a page
 * of its own.
 */
static int direct_rw(struct super_block *sb, u64 addr, u8 *buf, u64 len,
		     blk_opf_t op)
{
	u64 at = PAGE_ALIGNED(buf) ? len & PAGE_MASK : 0;
	void *page;
	int err;

	BUILD_BUG_ON(PAGE_SIZE != SFS_BASE_BLOCK);
	if (addr % SFS_BASE_BLOCK || len > bdev_nr_bytes(sb->s_bdev) ||
	    addr > bdev_nr_bytes(sb->s_bdev) - len)
		return -EUCLEAN;
	err = at ? direct_pages(sb, addr, buf, at, op) : 0;
	if (err || at == len)
		return err;
	page = (void *)__get_free_page(GFP_NOFS);
	if (!page)
		return -ENOMEM;
	for (; at < len && !err; at += PAGE_SIZE) {
		size_t n = min_t(u64, PAGE_SIZE, len - at);

		if (op_is_write(op)) {
			memcpy(page, buf + at, n);
			memset(page + n, 0, PAGE_SIZE - n);
		}
		err = direct_pages(sb, addr + at, page, PAGE_SIZE, op);
		if (!err && !op_is_write(op))
			memcpy(buf + at, page, n);
	}
	free_page((unsigned long)page);
	return err;
}

int sfs_read_direct(struct super_block *sb, u64 addr, u8 *buf, u64 len)
{
	return direct_rw(sb, addr, buf, len, REQ_OP_READ);
}

/* What the buffer cache still holds for these blocks is from before: from their
 * last use, or from a program that reads the device. */
static void forget_blocks(struct super_block *sb, u64 addr, u64 len)
{
	struct address_space *mapping = sb->s_bdev->bd_mapping;
	u64 at;

	if (!mapping->nrpages ||
	    !invalidate_inode_pages2_range(mapping, addr >> PAGE_SHIFT,
					   (addr + len - 1) >> PAGE_SHIFT))
		return;
	/* A folio with other blocks in it that wait to be written. */
	for (at = addr; at < addr + len; at += SFS_BASE_BLOCK) {
		struct buffer_head *bh = sb_find_get_block(sb, at >> 12);

		if (!bh)
			continue;
		lock_buffer(bh);
		clear_buffer_uptodate(bh);
		unlock_buffer(bh);
		brelse(bh);
	}
}

int sfs_write_direct(struct super_block *sb, u64 addr, const u8 *data, u64 len)
{
	int err;

	if (len == 0)
		return 0;
	/* Written after this, the old bytes would replace the new ones; read
	 * after it, they would be taken for them. */
	clean_bdev_aliases(sb->s_bdev, addr >> 12,
			   DIV_ROUND_UP_ULL(len, SFS_BASE_BLOCK));
	err = direct_rw(sb, addr, (u8 *)data, len, REQ_OP_WRITE);
	forget_blocks(sb, addr, len);
	return err;
}

int sfs_write_durable(struct super_block *sb, u64 addr, const u8 *data, u64 len)
{
	return direct_rw(sb, addr, (u8 *)data, len, REQ_OP_WRITE | REQ_FUA);
}

#define SCAN_CHUNK (1u << 20)

int sfs_scan_reader_init(struct sfs_scan_reader *r, struct super_block *sb)
{
	r->sb = sb;
	r->from = r->len = 0;
	r->buf = kvmalloc(SCAN_CHUNK, GFP_NOFS);
	return r->buf ? 0 : -ENOMEM;
}

void sfs_scan_reader_free(struct sfs_scan_reader *r)
{
	kvfree(r->buf);
	r->buf = NULL;
}

int sfs_scan_read(void *reader, u64 addr, u8 *buf)
{
	struct sfs_scan_reader *r = reader;
	u64 end = bdev_nr_bytes(r->sb->s_bdev) & ~(u64)(SFS_BASE_BLOCK - 1);
	int err;

	if (addr < r->from || addr - r->from >= r->len) {
		if (addr % SFS_BASE_BLOCK || addr >= end)
			return -EUCLEAN;
		r->len = r->len && addr == r->from + r->len ?
			 min_t(u64, 2 * r->len, SCAN_CHUNK) : SFS_BASE_BLOCK;
		r->len = min_t(u64, r->len, end - addr);
		r->from = addr;
		err = sfs_read_direct(r->sb, addr, r->buf, r->len);
		if (err) {
			/* One bad block must not hide its neighbours. */
			r->len = 0;
			return sfs_read_direct(r->sb, addr, buf,
					       SFS_BASE_BLOCK);
		}
	}
	memcpy(buf, r->buf + (addr - r->from), SFS_BASE_BLOCK);
	return 0;
}

/* ── Writes beside the commit ───────────────────────────────────────────── */

/* A write smaller than this waits for its buffer to fill if the next one goes on
 * where it ends. */
#define PIPE_BUF_MIN (256u << 10)

struct pipe_buf {
	struct work_struct work;
	struct completion done;
	struct super_block *sb;
	u8 *data;
	u32 cap;
	u64 addr;
	u32 len;
	bool busy;
	int err;
};

struct sfs_pipe {
	struct super_block *sb;
	struct pipe_buf b[2];
	unsigned int cur;	/* the one that fills */
	int err;		/* the first one */
};

static void pipe_work(struct work_struct *work)
{
	struct pipe_buf *b = container_of(work, struct pipe_buf, work);

	b->err = sfs_write_direct(b->sb, b->addr, b->data, b->len);
	complete(&b->done);
}

struct sfs_pipe *sfs_pipe_new(struct super_block *sb)
{
	struct sfs_pipe *p = kzalloc(sizeof(*p), GFP_NOFS);
	int i;

	if (!p)
		return NULL;
	p->sb = sb;
	for (i = 0; i < 2; i++) {
		p->b[i].sb = sb;
		INIT_WORK(&p->b[i].work, pipe_work);
		init_completion(&p->b[i].done);
	}
	return p;
}

static int pipe_wait(struct sfs_pipe *p, struct pipe_buf *b)
{
	if (b->busy) {
		wait_for_completion(&b->done);
		b->busy = false;
		b->len = 0;
		if (b->err && !p->err)
			p->err = b->err;
	}
	return p->err;
}

/* Send what the current buffer holds and turn to the other one. */
static int pipe_send(struct sfs_pipe *p)
{
	struct pipe_buf *b = &p->b[p->cur];

	if (b->len == 0)
		return p->err;
	reinit_completion(&b->done);
	b->busy = true;
	/* Not one of the system: a commit waits for it, also when memory is short. */
	queue_work(sfs_read_wq, &b->work);
	p->cur ^= 1;
	return pipe_wait(p, &p->b[p->cur]);
}

int sfs_pipe_write(struct sfs_pipe *p, u64 addr, const u8 *data, u64 len)
{
	struct pipe_buf *b = &p->b[p->cur];
	u64 need = round_up(len, SFS_BASE_BLOCK);

	if (len == 0 || p->err)
		return p->err;
	if (need > U32_MAX)
		return -EFBIG;
	if (b->len && (b->addr + b->len != addr || b->len + need > b->cap)) {
		if (pipe_send(p))
			return p->err;
		b = &p->b[p->cur];
	}
	if (b->cap < need) {
		kvfree(b->data);
		b->cap = max_t(u32, need, PIPE_BUF_MIN);
		b->data = kvmalloc(b->cap, GFP_NOFS);
		if (!b->data) {
			b->cap = 0;
			return -ENOMEM;
		}
	}
	if (b->len == 0)
		b->addr = addr;
	memcpy(b->data + b->len, data, len);
	memset(b->data + b->len + len, 0, need - len);
	b->len += need;
	return b->len >= PIPE_BUF_MIN ? pipe_send(p) : 0;
}

int sfs_pipe_drain(struct sfs_pipe *p)
{
	pipe_send(p);
	pipe_wait(p, &p->b[0]);
	return pipe_wait(p, &p->b[1]);
}

int sfs_pipe_drain_range(struct sfs_pipe *p, u64 addr, u64 len)
{
	int i;

	for (i = 0; i < 2; i++)
		if (p->b[i].len && addr < p->b[i].addr + p->b[i].len &&
		    p->b[i].addr < addr + len)
			return sfs_pipe_drain(p);
	return p->err;
}

void sfs_pipe_free(struct sfs_pipe *p)
{
	if (!p)
		return;
	pipe_wait(p, &p->b[0]);
	pipe_wait(p, &p->b[1]);
	kvfree(p->b[0].data);
	kvfree(p->b[1].data);
	kfree(p);
}

/* ── Sealing on all CPUs ────────────────────────────────────────────────── */

struct seal_all {
	struct sfs_crypto *c;
	const u8 *uuid;
	u64 version;
	struct sfs_cow_seal *v;
	u32 n;
	atomic_t next;
	atomic_t running;
	struct completion done;
	int err;
};

struct seal_worker {
	struct work_struct work;
	struct seal_all *all;
};

static void seal_run(struct seal_all *a)
{
	u32 i;

	while ((i = atomic_fetch_inc(&a->next)) < a->n) {
		int err = sfs_cow_seal_one(a->c, a->uuid, a->version, &a->v[i]);

		if (err)
			WRITE_ONCE(a->err, err);
	}
	if (atomic_dec_and_test(&a->running))
		complete(&a->done);
}

static void seal_work(struct work_struct *work)
{
	seal_run(container_of(work, struct seal_worker, work)->all);
}

int sfs_seal_parallel(struct sfs_crypto *c, const u8 uuid[16], u64 version,
		      struct sfs_cow_seal *v, u32 n)
{
	u32 i, workers = n ? min3(n, num_online_cpus(), 64u) - 1 : 0;
	struct seal_worker *w = NULL;
	struct seal_all all = {
		.c = c, .uuid = uuid, .version = version, .v = v, .n = n,
		.next = ATOMIC_INIT(0),
	};

	init_completion(&all.done);
	if (workers)
		w = kmalloc_array(workers, sizeof(*w), GFP_NOFS);
	if (!w)
		workers = 0;
	/* This thread works as well, so it is enough without any other. */
	atomic_set(&all.running, workers + 1);
	for (i = 0; i < workers; i++) {
		w[i].all = &all;
		INIT_WORK(&w[i].work, seal_work);
		queue_work(sfs_read_wq, &w[i].work);
	}
	seal_run(&all);
	wait_for_completion(&all.done);
	kfree(w);
	return READ_ONCE(all.err);
}
