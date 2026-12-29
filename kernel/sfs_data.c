// SPDX-License-Identifier: GPL-2.0
/*
 * sfs file content: the read side of the page cache (.read_folio, .readahead)
 * and the operations of a file on a read-only mount.
 *
 * Content is stored in fragments of 4 KiB to 4 MiB, each sealed as one unit. An
 * inode keeps where they are (struct sfs_geom, sfs_inode.c), so a read never
 * looks at the record. There are three ways into the page cache:
 *
 *   sfs_aops_none   read-only mount, plaintext, whole blocks: mpage maps a file
 *                   block to a block of the container;
 *   sfs_aops_par    everything else: runs of fragments that follow each other on
 *                   disk are read into the folios with one bio and opened in
 *                   place on a workqueue, so one stream uses all CPUs. What does
 *                   not fit that (a fragment that shares its block, a window
 *                   that begins inside a fragment) takes the third way;
 *   sfs_aops        one fragment after the other through a buffer. All of a file
 *                   with pending WAL writes, and every single folio.
 *
 * A fragment without a block is a hole and reads as zeros if its version is 0.
 * With a version it is one a sync has not delivered yet: its bytes are unknown,
 * so the read fails with -EIO.
 *
 * A reader takes its view of the inode (struct sfs_view) when its folios are in
 * the page cache and locked. So none of them can be one that a commit writes at
 * that time: the view shows what they have to hold, whatever is committed later.
 * Only the blocks may change under the reader; that is what sfs_view_stands() is
 * asked for after every read, and -EAGAIN stands for in here.
 */
#include "sfs_fs.h"

#include <linux/bio.h>
#include <linux/blkdev.h>
#include <linux/buffer_head.h>
#include <linux/errno.h>
#include <linux/gfp.h>
#include <linux/highmem.h>
#include <linux/kernel.h>
#include <linux/math.h>
#include <linux/migrate.h>
#include <linux/minmax.h>
#include <linux/mpage.h>
#include <linux/pagemap.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/workqueue.h>

static u64 geom_frag_len(const struct sfs_geom *g, u32 frag)
{
	return frag == g->nfrags - 1 ? g->last_frag_len
				     : 1ULL << g->fragsize_exp;
}

/*
 * How many bytes of a fragment are stored. That may be fewer than it is long:
 * a file that got longer behind it does not write it again. What follows them in
 * its last block can be another fragment, also of another file.
 */
static u64 geom_stored_len(const struct sfs_geom *g, u32 frag)
{
	const struct sfs_frag *f = &g->frags[frag];
	u32 tag = f->suite == SFS_CIPHER_GCM ? SFS_GCM_TAG_LEN : 0;

	return f->len > tag ? min(geom_frag_len(g, frag), (u64)f->len - tag) :
			      0;
}

static void folio_fill_zero(struct folio *folio)
{
	folio_zero_range(folio, 0, folio_size(folio));
	folio_mark_uptodate(folio);
}

/* ── One fragment after the other ───────────────────────────────────────── */

/* Buffers for one fragment, and which one `plain` holds: a fragment can back
 * 1024 folios, which come in order. */
struct sfs_scratch {
	u8 *stored, *plain;
	u64 frag;		/* U64_MAX: none */
	u32 len;
	u32 cap;		/* of each buffer */
};

#define SFS_SCRATCH_NONE ((struct sfs_scratch){ .frag = U64_MAX })

static void scratch_free(struct sfs_scratch *s)
{
	kvfree(s->stored);
	kvfree(s->plain);
	*s = SFS_SCRATCH_NONE;
}

/* The plaintext of fragment `frag`, which has a block, into s->plain. Whether the
 * block still belonged to it is for the caller to say. */
static int scratch_load(struct super_block *sb, const struct sfs_geom *g,
			u32 frag, struct sfs_scratch *s)
{
	const struct sfs_frag *f = &g->frags[frag];
	u32 cap = (1u << g->fragsize_exp) + SFS_GCM_TAG_LEN;
	u32 off = f->addr % SFS_BASE_BLOCK;
	int err;

	if (s->frag == frag)
		return 0;
	/* A commit may have cut the file anew since the last view: into larger
	 * fragments than the buffers were made for. */
	if (s->cap < cap) {
		scratch_free(s);
		s->stored = kvmalloc(cap, GFP_NOFS);
		s->plain = kvmalloc(cap, GFP_NOFS);
		if (!s->stored || !s->plain)
			return -ENOMEM;
		s->cap = cap;
	}
	/* One that shares its block lies in that block. */
	if (f->len == 0 || f->len > cap ||
	    (off && off + f->len > SFS_BASE_BLOCK))
		return -EUCLEAN;
	s->frag = U64_MAX;
	err = sfs_read_direct(sb, f->addr - off, s->stored, off + f->len);
	if (!err)
		err = sfs_open_frag(&SFS_SB(sb)->crypto, g->uuid, frag, f,
				    s->stored + off, s->plain, &s->len);
	if (!err)
		s->frag = frag;
	return err;
}

int sfs_read_old_frag(struct super_block *sb, const struct sfs_geom *g,
		      u32 frag, u64 cut, u8 *out, u32 len)
{
	struct sfs_scratch s = SFS_SCRATCH_NONE;
	u64 start = (u64)frag << g->fragsize_exp;
	u32 n = 0;
	int err = 0;

	if (frag < g->nfrags && start < cut) {
		const struct sfs_frag *f = &g->frags[frag];

		if (sfs_frag_is_missing(f))
			return -EIO;
		if (!sfs_frag_is_hole(f)) {
			err = scratch_load(sb, g, frag, &s);
			n = min3((u64)min(s.len, len), cut - start,
				 geom_frag_len(g, frag));
			if (!err)
				memcpy(out, s.plain, n);
		}
	}
	memset(out + n, 0, len - n);
	scratch_free(&s);
	return err;
}

/* Writes that wait in the WAL, in the order they were made. */
static void wal_apply_folio(const struct sfs_wal_unit *u, struct folio *folio)
{
	u64 pos = folio_pos(folio), end = pos + folio_size(folio);
	u32 i;

	for (i = 0; u && i < u->n; i++) {
		const struct sfs_wal_write *w = &u->w[i];
		u64 from = max(w->off, pos), to = min(w->off + w->len, end);

		if (from < to)
			memcpy_to_folio(folio, from - pos,
					(const char *)w->data + (from - w->off),
					to - from);
	}
}

/*
 * Fill a folio of any size and mark it uptodate; the caller unlocks it. Zeros
 * where the file has no fragment, or a hole, or was cut. -EAGAIN: the view does
 * not stand any more.
 */
static int sfs_fill_folio(struct folio *folio, const struct sfs_view *v,
			  struct sfs_scratch *s)
{
	struct inode *inode = folio->mapping->host;
	const struct sfs_geom *g = v->geom;
	u64 pos = folio_pos(folio);
	u64 end = min(pos + folio_size(folio), v->cut);
	u64 i;
	int err;

	folio_zero_range(folio, 0, folio_size(folio));
	for (i = g ? pos >> g->fragsize_exp : 0; g && i < g->nfrags; i++) {
		const struct sfs_frag *f = &g->frags[i];
		u64 start = i << g->fragsize_exp;
		u64 from = max(start, pos);
		u64 to = min(start + geom_frag_len(g, i), end);

		if (start >= end)
			break;
		if (from >= to)
			continue;
		if (sfs_frag_is_hole(f)) {
			if (sfs_frag_is_missing(f))
				return -EIO;
			continue;
		}
		if (s->frag != i) {
			err = scratch_load(inode->i_sb, g, i, s);
			if (!sfs_view_stands(SFS_I(inode), v, i)) {
				s->frag = U64_MAX;
				return -EAGAIN;
			}
			if (err)
				return err;
		}
		/* What a fragment stores may end before its length does. */
		if (to > start + s->len)
			to = start + s->len;
		if (from < to)
			memcpy_to_folio(folio, from - pos,
					(const char *)s->plain + (from - start),
					to - from);
	}
	wal_apply_folio(SFS_I(inode)->wal, folio);
	folio_mark_uptodate(folio);
	return 0;
}

/*
 * The other folios of the fragment `folio` lies in, new and locked, as far as
 * they are not there. A fragment is opened as one: who takes pages in no order
 * (mmap, a write of part of a page) would open it again for each of them. Waits
 * for nothing, as the caller has `folio` locked.
 */
static unsigned int grab_fragment(struct folio *folio, u8 exp,
				  struct folio ***out)
{
	struct address_space *mapping = folio->mapping;
	u64 pos = folio_pos(folio), start = pos >> exp << exp;
	u64 end = min_t(u64, start + (1ULL << exp),
			round_up(i_size_read(mapping->host), PAGE_SIZE));
	pgoff_t i = start >> PAGE_SHIFT, stop = end >> PAGE_SHIFT;
	unsigned int n = 0;
	struct folio **v;

	*out = NULL;
	if (exp <= PAGE_SHIFT || folio_size(folio) >= 1ULL << exp || i >= stop)
		return 0;
	v = kvmalloc_array(stop - i, sizeof(*v),
			   GFP_NOFS | __GFP_NORETRY | __GFP_NOWARN);
	if (!v)
		return 0;
	*out = v;
	for (; i < stop; i++) {
		struct folio *f;

		if (folio_contains(folio, i))
			continue;
		f = __filemap_get_folio(mapping, i, FGP_LOCK | FGP_CREAT |
					FGP_NOFS | FGP_NOWAIT,
					mapping_gfp_mask(mapping));
		if (f == ERR_PTR(-ENOMEM))
			break;
		if (IS_ERR(f))
			continue;
		if (!folio_test_uptodate(f) && folio_nr_pages(f) == 1) {
			v[n++] = f;
			continue;
		}
		i = folio_next_index(f) - 1;
		folio_unlock(f);
		folio_put(f);
	}
	return n;
}

/* Fill those that lie in the fragment `s` holds (none: `s` is NULL), and let all
 * of them go. */
static void put_fragment(struct folio **f, unsigned int n,
			 const struct sfs_view *v, struct sfs_scratch *s)
{
	unsigned int i;

	for (i = 0; i < n; i++) {
		if (s && folio_pos(f[i]) >> v->geom->fragsize_exp == s->frag)
			sfs_fill_folio(f[i], v, s);
		folio_unlock(f[i]);
		folio_put(f[i]);
	}
}

static int sfs_read_folio(struct file *file, struct folio *folio)
{
	struct inode *inode = folio->mapping->host;
	struct sfs_inode_info *si = SFS_I(inode);
	struct sfs_scratch s = SFS_SCRATCH_NONE;
	struct folio **more = NULL;
	unsigned int n = 0;
	struct sfs_view v;
	int err = 0;

	if (folio_pos(folio) >= i_size_read(inode)) {
		folio_fill_zero(folio);
		goto out;
	}
	/* The view has to be younger than all of them (readahead_view). */
	n = grab_fragment(folio, READ_ONCE(si->frag_exp), &more);
	do {
		err = sfs_view_get(si, &v);
		if (err) {
			put_fragment(more, n, NULL, NULL);
			break;
		}
		err = sfs_fill_folio(folio, &v, &s);
		put_fragment(more, n, &v,
			     err || s.frag == U64_MAX ? NULL : &s);
		n = 0;
		if (err == -EAGAIN)
			sfs_view_wait(si, &v);
		sfs_view_put(&v);
	} while (err == -EAGAIN);
	kvfree(more);
	scratch_free(&s);
	if (err)
		pr_err_ratelimited("sfs: inode %llu: read at %lld: %d\n",
				   (u64)inode->i_ino, folio_pos(folio), err);
out:
	folio_unlock(folio);
	return err == -EBADMSG ? -EIO : err;
}

/* Whole fragments: each is opened as one. */
static void sfs_readahead_whole(struct readahead_control *ractl,
				const struct sfs_geom *g)
{
	u64 mask = (1ULL << g->fragsize_exp) - 1;
	u64 pos = readahead_pos(ractl), end = pos + readahead_length(ractl);
	u64 from = pos & ~mask;
	u64 to = min((end + mask) & ~mask,
		     (u64)round_up(i_size_read(ractl->mapping->host),
				   PAGE_SIZE));

	if (from < to && (from < pos || to > end))
		readahead_expand(ractl, from, to - from);
}

/* What stays not uptodate here is read again by read_folio, which reports the
 * error. */
static void fill_and_unlock(struct folio *folio, const struct sfs_view *v,
			    struct sfs_scratch *s)
{
	int err = sfs_fill_folio(folio, v, s);

	if (err && err != -EAGAIN)
		pr_err_ratelimited("sfs: inode %llu: readahead at %lld: %d\n",
				   (u64)folio->mapping->host->i_ino,
				   folio_pos(folio), err);
	folio_unlock(folio);
}

/* Extend the window, then take the view: it has to be younger than all folios of
 * the window. An error: read_folio will meet it again. */
static int readahead_view(struct readahead_control *ractl, struct sfs_view *v)
{
	struct sfs_inode_info *si = SFS_I(ractl->mapping->host);
	int err = sfs_view_get(si, v);

	if (err || !v->geom)
		return err;
	sfs_readahead_whole(ractl, v->geom);
	sfs_view_put(v);
	return sfs_view_get(si, v);
}

static void readahead_serial(struct readahead_control *ractl,
			     const struct sfs_view *v)
{
	struct sfs_scratch s = SFS_SCRATCH_NONE;
	struct folio *folio;

	while ((folio = readahead_folio(ractl)) != NULL)
		fill_and_unlock(folio, v, &s);
	scratch_free(&s);
}

static void sfs_readahead(struct readahead_control *ractl)
{
	struct sfs_view v;

	if (readahead_view(ractl, &v))
		return;
	readahead_serial(ractl, &v);
	sfs_view_put(&v);
}

const struct address_space_operations sfs_aops = {
	.read_folio  = sfs_read_folio,
	.readahead   = sfs_readahead,
	.write_begin = sfs_write_begin,
	.write_end   = sfs_write_end,
	.dirty_folio = sfs_dirty_folio,
	.writepages  = sfs_writepages,
	.migrate_folio = filemap_migrate_folio,
};

/* ── Many fragments at once ─────────────────────────────────────────────── */

/*
 * Folios are of one page here (sfs_set_aops), so a folio belongs to one
 * fragment. A bio has at least this many pages if the fragments are smaller and
 * follow each other: larger requests, but still enough work items for all CPUs.
 */
#define SFS_RUN_PAGES 16

struct sfs_run_frag {
	u32 frag;
	u32 npages;		/* of the file */
	u32 nextra;		/* behind them: the tag of suite 1, or padding */
	u64 end;		/* of what is stored, as an offset in the file */
	u8 aad[SFS_BLOCKCTX_LEN];
	u8 tag[SFS_GCM_TAG_LEN];
};

/* Fragments that follow each other on disk; the context of their bio. */
struct sfs_run {
	struct work_struct work;
	struct bio *bio;
	struct super_block *sb;
	struct sfs_inode_info *si;	/* there as long as folios are locked */
	struct sfs_geom *geom;		/* a reference */
	u64 seq;			/* the rest of the view */
	struct page **pages;		/* in the order of the disk */
	struct sfs_run_frag *frags;
	struct scatterlist *sg;
	unsigned int npages, nfrags, cap;
	u64 addr;			/* of the first block */
};

static void run_free(struct sfs_run *r)
{
	if (!r)
		return;
	sfs_geom_put(r->geom);
	kvfree(r->pages);
	kvfree(r->frags);
	kvfree(r->sg);
	kfree(r);
}

static struct sfs_run *run_new(struct inode *inode, const struct sfs_view *v)
{
	struct sfs_run *r = kzalloc(sizeof(*r), GFP_NOFS);
	struct sfs_geom *g = v->geom;

	if (!r)
		return NULL;
	/* One page more for the tag of a fragment of suite 1. */
	r->cap = max_t(unsigned int, SFS_RUN_PAGES,
		       (1u << (g->fragsize_exp - PAGE_SHIFT)) + 1);
	r->pages = kvmalloc_array(r->cap, sizeof(*r->pages), GFP_NOFS);
	r->frags = kvmalloc_array(SFS_RUN_PAGES, sizeof(*r->frags), GFP_NOFS);
	r->sg = kvmalloc_array(r->cap + 2, sizeof(*r->sg), GFP_NOFS);
	if (!r->pages || !r->frags || !r->sg) {
		run_free(r);
		return NULL;
	}
	r->sb = inode->i_sb;
	r->si = SFS_I(inode);
	refcount_inc(&g->ref);
	r->geom = g;
	r->seq = v->seq;
	return r;
}

/* Open a fragment in the pages it was read into. */
static int run_open_frag(struct sfs_run *r, struct sfs_run_frag *rf,
			 struct page **pages)
{
	const struct sfs_frag *f = &r->geom->frags[rf->frag];
	struct sfs_crypto *c = &SFS_SB(r->sb)->crypto;
	struct sfs_blockctx ctx = {
		.frag = rf->frag, .version = f->version,
		.key_epoch = c->key_epoch,
	};
	u8 iv[16];
	u32 left = f->len, n = 0, i;
	int gcm = f->suite == SFS_CIPHER_GCM_NT ||
		  f->suite == SFS_CIPHER_GCM_RT;
	int err = 0;

	if (f->suite == SFS_CIPHER_NONE)
		return 0;
	memcpy(ctx.uuid, r->geom->uuid, SFS_UUID_LEN);
	sfs_blockctx_bytes(&ctx, rf->aad);
	/* Suite 4 binds the place of the fragment as additional data. */
	sg_init_table(r->sg, rf->npages + rf->nextra + (gcm ? 1 : 0) +
			     (f->suite == SFS_CIPHER_GCM_NT ? 1 : 0));
	if (f->suite == SFS_CIPHER_GCM_NT)
		sg_set_buf(&r->sg[n++], rf->aad, sizeof(rf->aad));
	for (i = 0; i < rf->npages + rf->nextra; i++) {
		u32 part = min_t(u32, left, PAGE_SIZE);

		sg_set_page(&r->sg[n++], pages[i], part, 0);
		left -= part;
	}
	if (gcm) {
		memcpy(rf->tag, f->tag + f->tag_len - SFS_GCM_TAG_LEN,
		       SFS_GCM_TAG_LEN);
		sg_set_buf(&r->sg[n++], rf->tag, sizeof(rf->tag));
	}

	switch (f->suite) {
	case SFS_CIPHER_XTS:
		err = sfs_xts_tweak(c, rf->aad, iv);
		return err ? err : sfs_kcrypto_xts_decrypt_sg(c, iv, r->sg,
							      f->len);
	case SFS_CIPHER_GCM_NT:
		return sfs_kcrypto_gcm_open_mount_sg(c, f->tag, r->sg,
						     sizeof(rf->aad), f->len);
	case SFS_CIPHER_GCM_RT:
	case SFS_CIPHER_GCM:
		err = sfs_gcm_derived_nonce(c, rf->aad, iv);
		return err ? err : sfs_kcrypto_gcm_open_mount_sg(c, iv, r->sg,
				0, f->suite == SFS_CIPHER_GCM ?
				f->len - SFS_GCM_TAG_LEN : f->len);
	default:
		return -EUCLEAN;
	}
}

static void run_work(struct work_struct *work)
{
	struct sfs_run *r = container_of(work, struct sfs_run, work);
	int io_err = blk_status_to_errno(r->bio->bi_status);
	const struct sfs_view v = { .geom = r->geom, .seq = r->seq };
	struct page **pages = r->pages;
	unsigned int i, k;

	for (i = 0; i < r->nfrags; i++) {
		struct sfs_run_frag *rf = &r->frags[i];
		int err = io_err ? io_err : run_open_frag(r, rf, pages);

		if (!sfs_view_stands(r->si, &v, rf->frag))
			err = -EAGAIN;	/* read_folio takes over */
		else if (err)
			pr_err_ratelimited("sfs: fragment %u at %llu: %d\n",
					   rf->frag,
					   r->geom->frags[rf->frag].addr, err);
		for (k = 0; k < rf->npages; k++) {
			struct folio *folio = page_folio(pages[k]);
			u64 pos = folio_pos(folio);

			if (!err && pos + PAGE_SIZE > rf->end) {
				size_t from = rf->end > pos ? rf->end - pos : 0;

				folio_zero_range(folio, from, PAGE_SIZE - from);
			}
			folio_end_read(folio, !err);
		}
		for (; k < rf->npages + rf->nextra; k++)
			__free_page(pages[k]);
		pages += rf->npages + rf->nextra;
	}
	bio_put(r->bio);
	run_free(r);
}

static void run_end_io(struct bio *bio)
{
	struct sfs_run *r = bio->bi_private;

	queue_work(sfs_read_wq, &r->work);
}

/* Read *run; the work frees it. More than BIO_MAX_VECS pages (4 MiB have 1024)
 * go into several bios, of which the last completes when all have. */
static void run_submit(struct sfs_run **run)
{
	struct sfs_run *r = *run;
	struct bio *bio = NULL;
	unsigned int i;

	*run = NULL;
	if (!r)
		return;
	for (i = 0; i < r->npages; i++) {
		if (i % BIO_MAX_VECS == 0) {
			struct bio *next = bio_alloc(r->sb->s_bdev,
				min_t(unsigned int, r->npages - i,
				      BIO_MAX_VECS),
				REQ_OP_READ | REQ_RAHEAD, GFP_NOFS);

			next->bi_iter.bi_sector =
				(r->addr + ((u64)i << PAGE_SHIFT)) >> 9;
			if (bio) {
				bio_chain(bio, next);
				submit_bio(bio);
			}
			bio = next;
		}
		__bio_add_page(bio, r->pages[i], PAGE_SIZE, 0);
	}
	INIT_WORK(&r->work, run_work);
	r->bio = bio;
	bio->bi_private = r;
	bio->bi_end_io = run_end_io;
	submit_bio(bio);
}

/*
 * The `n` folios of the window that belong to fragment `frag`, in order: into
 * the run, or through the buffer if the fragment is none for a run.
 */
static void run_add(struct sfs_run **run, const struct sfs_view *v, u64 frag,
		    struct folio **folios, unsigned int n, loff_t isize,
		    struct sfs_scratch *s)
{
	const struct sfs_geom *g = v->geom;
	const struct sfs_frag *f;
	struct sfs_run_frag *rf;
	unsigned int blocks, extra, i;
	struct sfs_run *r = *run;
	struct page *spare = NULL;
	u64 start = frag << g->fragsize_exp;

	if (frag >= g->nfrags)
		goto single;
	f = &g->frags[frag];
	blocks = DIV_ROUND_UP(f->len, PAGE_SIZE);
	if (sfs_frag_is_hole(f) || f->addr % SFS_BASE_BLOCK || f->len == 0 ||
	    f->len > (1u << g->fragsize_exp) + SFS_GCM_TAG_LEN ||
	    (u64)folio_pos(folios[0]) != start ||
	    n != DIV_ROUND_UP(geom_frag_len(g, frag), PAGE_SIZE) ||
	    blocks < n || blocks > n + 1)
		goto single;
	extra = blocks - n;
	if (extra) {
		spare = alloc_page(GFP_NOFS);
		if (!spare)
			goto single;
	}

	if (r && (r->addr + ((u64)r->npages << PAGE_SHIFT) != f->addr ||
		  r->npages + blocks > r->cap || r->npages >= SFS_RUN_PAGES)) {
		run_submit(run);
		r = NULL;
	}
	if (!r) {
		r = *run = run_new(folios[0]->mapping->host, v);
		if (!r) {
			if (spare)
				__free_page(spare);
			goto single;
		}
		r->addr = f->addr;
	}
	for (i = 0; i < n; i++)
		r->pages[r->npages++] = folio_page(folios[i], 0);
	if (extra)
		r->pages[r->npages++] = spare;
	rf = &r->frags[r->nfrags++];
	rf->frag = frag;
	rf->npages = n;
	rf->nextra = extra;
	rf->end = min_t(u64, start + geom_stored_len(g, frag), isize);
	return;

single:
	for (i = 0; i < n; i++)
		fill_and_unlock(folios[i], v, s);
}

static void sfs_readahead_par(struct readahead_control *ractl)
{
	loff_t isize = i_size_read(ractl->mapping->host);
	struct sfs_scratch s = SFS_SCRATCH_NONE;
	struct folio **batch = NULL, *folio;
	struct sfs_run *run = NULL;
	const struct sfs_geom *g;
	struct sfs_view v;
	unsigned int n = 0;
	u64 frag = 0;

	if (readahead_view(ractl, &v))
		return;
	g = v.geom;
	/* Behind a cut that waits for its commit, what is stored is not what the
	 * file holds. */
	if (g && v.cut == U64_MAX)
		batch = kvmalloc_array(1u << (g->fragsize_exp - PAGE_SHIFT),
				       sizeof(*batch), GFP_NOFS);
	if (!batch) {
		readahead_serial(ractl, &v);
		sfs_view_put(&v);
		return;
	}

	while ((folio = readahead_folio(ractl)) != NULL) {
		u64 pos = folio_pos(folio);

		if (n && pos >> g->fragsize_exp != frag) {
			run_add(&run, &v, frag, batch, n, isize, &s);
			n = 0;
		}
		if (pos >= (u64)isize) {
			folio_fill_zero(folio);
			folio_unlock(folio);
			continue;
		}
		frag = pos >> g->fragsize_exp;
		/* A file that grew has zeros behind its last fragment. */
		if (frag < g->nfrags &&
		    pos >= (frag << g->fragsize_exp) + geom_frag_len(g, frag)) {
			fill_and_unlock(folio, &v, &s);
			continue;
		}
		batch[n++] = folio;
	}
	if (n)
		run_add(&run, &v, frag, batch, n, isize, &s);
	run_submit(&run);
	kvfree(batch);
	scratch_free(&s);
	sfs_view_put(&v);
}

const struct address_space_operations sfs_aops_par = {
	.read_folio  = sfs_read_folio,
	.readahead   = sfs_readahead_par,
	.write_begin = sfs_write_begin,
	.write_end   = sfs_write_end,
	.dirty_folio = sfs_dirty_folio,
	.writepages  = sfs_writepages,
	.migrate_folio = filemap_migrate_folio,
};

/* ── Plaintext on a read-only mount ─────────────────────────────────────── */

/*
 * The bytes of a block of the file are those of a block of the container, so
 * mpage can do the rest. Nothing changes the geometry without a commit.
 *
 * Except for a block that is not filled: what else is in it can belong to another
 * file. It is an error here, so readahead leaves its folio alone, and read_folio
 * fills that through a buffer.
 */
static int sfs_get_block(struct inode *inode, sector_t iblock,
			 struct buffer_head *bh, int create)
{
	const struct sfs_geom *g = SFS_I(inode)->geom;
	u32 shift, in_frag, blocks, stored;
	const struct sfs_frag *f;
	u64 frag;

	if (create)
		return -EROFS;
	if (!g)
		return 0;
	shift = g->fragsize_exp - 12;
	frag = (u64)iblock >> shift;
	/* Not mapped: zeros. */
	if (frag >= g->nfrags)
		return 0;
	f = &g->frags[frag];
	if (sfs_frag_is_hole(f))
		return sfs_frag_is_missing(f) ? -EIO : 0;
	in_frag = (u32)iblock & ((1u << shift) - 1);
	stored = geom_stored_len(g, frag);
	blocks = stored / SFS_BASE_BLOCK;
	if (f->addr % SFS_BASE_BLOCK)
		return -EIO;
	if (in_frag >= blocks)
		return in_frag == blocks && stored % SFS_BASE_BLOCK ? -EAGAIN :
								      0;
	map_bh(bh, inode->i_sb, (sector_t)(f->addr >> 12) + in_frag);
	bh->b_size = (size_t)(blocks - in_frag) << 12;
	return 0;
}

static int sfs_read_folio_none(struct file *file, struct folio *folio)
{
	struct buffer_head bh = { .b_size = SFS_BASE_BLOCK };

	if (sfs_get_block(folio->mapping->host, folio->index, &bh, 0) == -EAGAIN)
		return sfs_read_folio(file, folio);
	return mpage_read_folio(folio, sfs_get_block);
}

static void sfs_readahead_none(struct readahead_control *rac)
{
	mpage_readahead(rac, sfs_get_block);
}

const struct address_space_operations sfs_aops_none = {
	.read_folio = sfs_read_folio_none,
	.readahead  = sfs_readahead_none,
	/* mpage gives a folio it cannot map buffers. */
	.invalidate_folio = block_invalidate_folio,
};

const struct file_operations sfs_file_ro_ops = {
	.llseek		= generic_file_llseek,
	.read_iter	= generic_file_read_iter,
	.mmap		= generic_file_readonly_mmap,
	.splice_read	= filemap_splice_read,
	.unlocked_ioctl	= sfs_fs_ioctl,
	.compat_ioctl	= sfs_fs_ioctl,
};
