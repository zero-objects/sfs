/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs.ko: what the parts of the module that know the VFS share. Kernel only;
 * the format code (sfs_cow.h, sfs_trie.h, …) does not include it.
 *
 *   sfs_super.c    mount, unmount, options
 *   sfs_inode.c    inodes: from a record, and the places of their content
 *   sfs_namei.c    names: lookup, create, link, unlink, rename
 *   sfs_dir.c      readdir
 *   sfs_data.c     content into the page cache
 *   sfs_file.c     writes into the page cache, truncate, attributes, fsync
 *   sfs_commit.c   everything pending into one header commit
 *   sfs_maint.c    eviction, defrag, trim
 *   sfs_io.c       block device
 *
 * Nothing goes to disk outside a commit. Changed content waits in the page
 * cache, changed names in sbi->ns, and every inode with something to write is on
 * sbi->w_dirty with a reference.
 *
 * Locks, outer first:
 *
 *   maint_lock      one eviction or defrag at a time
 *   w_commit_lock   the allocator, and all writes to the device
 *   ns_sem          the committed roots with what they reach, sbi->ns, and the
 *                   paths of the dentries: who holds it for reading can go from
 *                   a path to a record; the commit takes it for writing to
 *                   exchange the roots
 *   w_lock, si->lock, si->xattr_lock   short, nothing inside
 *
 * i_rwsem, invalidate_lock and folio locks are outside of all of these. The
 * commit locks dirty folios only, and it does so before it announces what it
 * replaces, so a reader may wait for a commit with a folio locked
 * (sfs_view_wait).
 */
#ifndef _SFS_FS_H
#define _SFS_FS_H

#include <linux/atomic.h>
#include <linux/fs.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/refcount.h>
#include <linux/rwsem.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/wait.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>

#include "sfs_compat.h"
#include "sfs_port.h"
#include "sfs_format.h"
#include "sfs_crypto.h"
#include "sfs_header.h"
#include "sfs_trie.h"
#include "sfs_record.h"
#include "sfs_sign.h"
#include "sfs_cow.h"
#include "sfs_catalog.h"
#include "sfs_ns.h"
#include "sfs_falloc.h"
#include "sfs_space.h"
#include "sfs_wal.h"
#include "sfs_ioctl.h"

/* statfs f_type and s_magic: "sfs\0". The magic of a container is SFS_MAGIC. */
#define SFS_SUPER_MAGIC 0x73667300u

/* A mounted container (sb->s_fs_info). */
struct sfs_sb_info {
	struct super_block *sb;
	struct sfs_header hdr;		/* the active one */
	u8 hdr_body[SFS_HEADER_BODY_LEN];	/* its bytes, for the next one */
	unsigned int hdr_slot;		/* where it is: 0 or 1 */
	struct sfs_crypto crypto;

	struct mutex maint_lock;
	struct mutex w_commit_lock;
	struct workqueue_struct *w_wq;	/* only for commits of this mount */

	/* Under w_commit_lock. */
	struct sfs_falloc w_falloc;
	struct sfs_written w_written;
	bool w_listed;			/* w_falloc knows every free block */
	bool w_list_there;		/* the list of the last mount is not
					 * erased (sfs_space_void) */
	unsigned long evict_next;	/* jiffies: no automatic eviction before */
	u64 evict_left;			/* bytes the last vain one left */
	unsigned long sink_next;	/* ... and no sfs_maint_sink() */
	atomic_t w_removed;		/* units removed since the last one */
	u32 w_tombs;			/* removed units it saw */
	/* The log (sfs_log.c). */
	u64 log_seq;			/* of the next record */
	u64 log_at;			/* its place in the region */
	u64 log_round;			/* counts how often that began at 0 */
	bool log_off;			/* a write failed: a commit first */
	bool log_begun;			/* the header knows of log_seq */
	bool log_never;			/* no region can be made */
	unsigned long log_retry;	/* jiffies: no new region before */
	u8 log_last[SFS_BASE_BLOCK];	/* the block it begins in, up to there */

	/* Writes are possible. Goes from true to false once: at unmount, or when
	 * the state on disk is not known any more (w_dead). */
	bool w_enabled;
	bool w_dead;

	spinlock_t w_lock;		/* w_dirty, w_list and w_state */
	struct list_head w_dirty;
	wait_queue_head_t w_wait;	/* a commit let go of an inode */
	atomic64_t w_dirty_bytes;	/* what a commit would write, roughly */
	atomic64_t w_free_bytes;	/* after the last commit */
	atomic64_t w_old_bytes;		/* the same, of old versions */
	/* Of it outside the tail, in pieces of 4 KiB, 8 KiB … 4 MiB. */
	u64 w_room[SFS_MAX_FRAGSIZE_EXP - SFS_FRAGSIZE_FLOOR_EXP + 1];
	u64 w_gap;			/* the largest piece of that */
	u8 w_exp;			/* fragments of this size can fill it */
	bool w_full;			/* the last commit found no room */
	unsigned long w_full_at;	/* jiffies: when that was */
	bool w_counted;			/* w_units has all of them */
	atomic64_t w_units;		/* units that are not removed */
	struct delayed_work w_work;	/* a commit nobody asked for */

	struct rw_semaphore ns_sem;
	struct sfs_ns ns;		/* names changed since the last commit */

	/* Writes in the WAL that no commit has folded in: only on a read-only
	 * mount, where they stay. */
	struct sfs_wal_overlay wal_ov;

	/* Signed containers (sfs_sign.h). */
	struct sfs_wset *wset;
	u8 *wset_blob;
	struct xarray sig_cache;	/* addresses of verified records */
	struct sfs_ed25519_key sign_key;

	/* Mount options. */
	bool evict_auto;
	bool insecure_test_key;
};

/*
 * Where the committed content of an inode is. Readers hold a reference, so a
 * commit can give the inode another one at any time.
 */
struct sfs_geom {
	refcount_t ref;
	u8 uuid[SFS_UUID_LEN];
	u8 fragsize_exp;
	u32 nfrags;
	u32 last_frag_len;
	struct sfs_frag *frags;
	struct sfs_record rec;		/* owns frags */
};

/* w_state */
#define SFS_W_LISTED 1u		/* on w_dirty, with a reference */
#define SFS_W_NEW    2u		/* has no record yet */
#define SFS_W_ATTR   4u		/* attributes or xattrs changed */
#define SFS_W_BAD    8u		/* its content cannot be written */

struct sfs_inode_info {
	u8 uuid[SFS_UUID_LEN];		/* sfs_root_parent for the root */

	spinlock_t lock;		/* the next ones, up to c_min */
	struct sfs_geom *geom;		/* NULL: no content is committed */
	bool geom_bad;			/* it could not be loaded */
	u64 geom_seq;			/* counts what makes a view invalid */
	/* Fragments the running commit overwrites: those listed, and all from
	 * replaced_from on. */
	const struct sfs_cow_frag *replaced;
	u32 nreplaced;
	u32 replaced_from;
	/* The smallest size since the last commit: what is committed at or
	 * beyond it reads as zeros. min_size is for the next commit, c_min is
	 * what the running one took over. U64_MAX: none. */
	u64 min_size;
	u64 c_min;

	/* What was written since the last commit or fsync, for the log; l_all:
	 * nobody knows, or it is too much. */
	struct sfs_extents l_new;
	bool l_all;
	struct xarray l_known;		/* fragments whose old content opens */

	struct list_head w_list;
	unsigned int w_state;
	bool w_keep_exp;		/* one of its fragments is broken */

	/* Under w_commit_lock: the committed size, and when the stored blocks of
	 * a fragment were written (seconds; none: not in this session, but at
	 * w_date at the latest). */
	u64 disk_size;
	u64 log_end;			/* the same with the records of */
	u64 log_round;			/* ... this round of the log */
	struct xarray w_frag_ts;
	s64 w_date;
	u8 frag_exp;			/* of the content, 0 for none */

	bool implicit;			/* a directory without a unit; ns_sem */

	struct mutex xattr_lock;
	u8 *xattr_sec;			/* count and entries as in the record */
	u32 xattr_sec_len;

	const struct sfs_wal_unit *wal;	/* pending in the WAL, or NULL */

	struct inode vfs_inode;
};

static inline struct sfs_sb_info *SFS_SB(struct super_block *sb)
{
	return sb->s_fs_info;
}

static inline struct sfs_inode_info *SFS_I(struct inode *inode)
{
	return container_of(inode, struct sfs_inode_info, vfs_inode);
}

static inline bool sfs_is_root(const struct inode *inode)
{
	return memcmp(SFS_I((struct inode *)inode)->uuid, sfs_root_parent,
		      SFS_UUID_LEN) == 0;
}

/* ── sfs_super.c ────────────────────────────────────────────────────────── */

extern struct kmem_cache *sfs_inode_cachep;
/* Opens fragments and seals them, on all CPUs. */
extern struct workqueue_struct *sfs_read_wq;
/* Commits nobody waits for, and the references a commit gives back. */
extern struct workqueue_struct *sfs_commit_wq;

/* ── sfs_kcrypto.c ──────────────────────────────────────────────────────── */

extern const struct sfs_crypto_backend sfs_kcrypto_backend;
int sfs_kcrypto_init(void);
void sfs_kcrypto_exit(void);
/* Does xts(aes) of this kernel do what the format needs? */
int sfs_kcrypto_selftest(void);
/* The keyed transforms of a mount; after sfs_keyring_load(). */
int sfs_kcrypto_setup(struct sfs_crypto *c);
void sfs_kcrypto_teardown(struct sfs_crypto *c);
struct scatterlist;
int sfs_kcrypto_xts_decrypt_sg(struct sfs_crypto *c, const u8 iv[16],
			       struct scatterlist *sg, u32 len);

/* ── sfs_io.c ───────────────────────────────────────────────────────────── */

/*
 * Two ways to the device. Metadata (records, catalog nodes, attributes, blocks
 * several fragments share) goes through the buffer cache, content and the
 * eviction tail around it. A block changes sides only while it is free: a direct
 * write drops its dirty buffer first.
 */

/* One block through the buffer cache (sfs_block_read_fn, dev: super_block). */
int sfs_sb_block_read(void *dev, u64 addr, u8 *buf);
/* `len` bytes through the buffer cache, the last block padded with zeros. */
int sfs_write_blocks(struct super_block *sb, u64 addr, const u8 *data, u64 len);
/* `len` bytes inside one block; the rest of it stays. */
int sfs_write_part(struct super_block *sb, u64 addr, const u8 *data, u32 len);
/* The same as sfs_write_blocks() and its counterpart around the cache. */
int sfs_write_direct(struct super_block *sb, u64 addr, const u8 *data, u64 len);
int sfs_read_direct(struct super_block *sb, u64 addr, u8 *buf, u64 len);
/* The same as sfs_write_direct(), and these bytes are on the device then, also
 * after a power cut; for blocks the buffer cache never holds. */
int sfs_write_durable(struct super_block *sb, u64 addr, const u8 *data, u64 len);
/* All that was written is on the device, also after a power cut. */
int sfs_barrier(struct super_block *sb);

/* Reads blocks around the cache: in order up to a megabyte at a time, else one. */
struct sfs_scan_reader {
	struct super_block *sb;
	u8 *buf;
	u64 from, len;
};
int sfs_scan_reader_init(struct sfs_scan_reader *r, struct super_block *sb);
void sfs_scan_reader_free(struct sfs_scan_reader *r);
int sfs_scan_read(void *reader, u64 addr, u8 *buf);

/* Direct writes that overlap with the preparation of the next one. */
struct sfs_pipe;
struct sfs_pipe *sfs_pipe_new(struct super_block *sb);
int sfs_pipe_write(struct sfs_pipe *p, u64 addr, const u8 *data, u64 len);
/* Wait for all, or for those that touch the range; the first error stays. */
int sfs_pipe_drain(struct sfs_pipe *p);
int sfs_pipe_drain_range(struct sfs_pipe *p, u64 addr, u64 len);
void sfs_pipe_free(struct sfs_pipe *p);

/* sfs_cow_io.seal_many on all CPUs. */
int sfs_seal_parallel(struct sfs_crypto *c, const u8 uuid[16], u64 version,
		      struct sfs_cow_seal *v, u32 n);

/* ── sfs_inode.c ────────────────────────────────────────────────────────── */

void sfs_inode_init_info(struct sfs_inode_info *si);

/* The inode of a unit; from its record if it is not in memory. */
struct inode *sfs_iget(struct super_block *sb, const u8 uuid[SFS_UUID_LEN]);
struct inode *sfs_iget_root(struct super_block *sb);
/* A directory without a unit: only keys below its path say that it is there. Its
 * uuid is the one it gets with the next commit that writes a name in it. ns_sem
 * held. */
int sfs_implicit_dir(struct super_block *sb, const char *path, u32 len,
		     u8 uuid[SFS_UUID_LEN]);
struct inode *sfs_iget_implicit(struct super_block *sb,
				const u8 uuid[SFS_UUID_LEN]);
/* An inode for a new unit, hashed and dirty (SFS_W_NEW), with one reference. */
struct inode *sfs_new_inode(struct mnt_idmap *idmap, struct inode *dir,
			    umode_t mode);
/* The inode if it is in memory, with a reference. Does not wait for one that is
 * on its way in or out. */
struct inode *sfs_ilookup(struct super_block *sb, const u8 uuid[SFS_UUID_LEN]);

/* Address of the head record of a unit in the id catalog at `root`. -ENOENT. */
int sfs_find_head(struct super_block *sb, u64 root, const u8 uuid[SFS_UUID_LEN],
		  u64 *head);

/* The geometry of the record at `head`; *g is NULL when it has no content. */
int sfs_geom_load(struct super_block *sb, u64 head,
		  const u8 uuid[SFS_UUID_LEN], struct sfs_geom **g, u64 *size);
void sfs_geom_put(struct sfs_geom *g);
/* Give the inode another geometry (it takes over the reference): every view
 * from before is invalid. NULL with `bad`: reads fail with -EIO. */
void sfs_geom_install(struct sfs_inode_info *si, struct sfs_geom *g, bool bad);

/* Which address_space_operations fit the content. */
void sfs_set_aops(struct inode *inode, const struct sfs_geom *g);

/*
 * What a reader goes by: the geometry with the cut that belongs to it. While it
 * reads, a commit may overwrite the slot of a fragment, and later commits may
 * use its blocks for something else. So what was read counts only if
 * sfs_view_stands() says so afterwards; if not, whatever came out of the read
 * means nothing, also an error. sfs_view_wait() then returns when a new view is
 * worth a try.
 */
struct sfs_view {
	struct sfs_geom *geom;		/* NULL: zeros */
	u64 seq;
	u64 cut;			/* zeros from here on */
};
int sfs_view_get(struct sfs_inode_info *si, struct sfs_view *v);
void sfs_view_put(struct sfs_view *v);
bool sfs_view_stands(struct sfs_inode_info *si, const struct sfs_view *v,
		     u32 frag);
void sfs_view_wait(struct sfs_inode_info *si, const struct sfs_view *v);

extern const struct inode_operations sfs_symlink_inode_ops;

/* ── sfs_namei.c ────────────────────────────────────────────────────────── */

extern const struct inode_operations sfs_dir_inode_ops;
extern const struct inode_operations sfs_dir_ro_inode_ops;

/* The key of a dentry ("/a/b", "/" for the root) into a buffer to kfree(). The
 * caller holds ns_sem as long as the key must be true. */
char *sfs_path_of(struct dentry *dentry, u32 *len);
/* Key to uuid, as the mount sees it. ns_sem held. -ENOENT. */
int sfs_find_key(struct super_block *sb, const char *path, u32 len,
		 u8 uuid[SFS_UUID_LEN]);
/* Is there a key below the directory `path`? 1, 0 or an error. ns_sem held. */
int sfs_has_entries(struct super_block *sb, const char *path, u32 len);
/* Give a directory that has none a unit with the next commit, so that it can
 * hold attributes. Anything else stays as it is. */
int sfs_make_explicit(struct dentry *dentry);

/* ── sfs_dir.c ──────────────────────────────────────────────────────────── */

extern const struct file_operations sfs_dir_ops;

/* ── sfs_data.c ─────────────────────────────────────────────────────────── */

extern const struct address_space_operations sfs_aops;
extern const struct address_space_operations sfs_aops_par;
extern const struct address_space_operations sfs_aops_none;
extern const struct file_operations sfs_file_ro_ops;

/*
 * The plaintext of fragment `frag` of `g`, without the changes of the page
 * cache: `len` bytes, zeros where nothing is stored and from `cut` on. For the
 * commit, which knows that the slot still holds it.
 */
int sfs_read_old_frag(struct super_block *sb, const struct sfs_geom *g,
		      u32 frag, u64 cut, u8 *out, u32 len);

/* ── sfs_file.c ─────────────────────────────────────────────────────────── */

extern const struct inode_operations sfs_file_inode_ops;
extern const struct inode_operations sfs_file_ro_inode_ops;
extern const struct file_operations sfs_file_ops;

/* The inode has something to write (SFS_W_NEW, SFS_W_ATTR, 0 for content). Never
 * sleeps, never fails. The caller holds a reference. */
void sfs_mark_dirty(struct inode *inode, unsigned int bits);

int sfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
		struct iattr *attr);
int sfs_fsync(struct file *file, loff_t start, loff_t end, int datasync);

int sfs_write_begin(sfs_wb_file_t wbf, struct address_space *mapping,
		    loff_t pos, unsigned int len, struct folio **foliop,
		    void **fsdata);
int sfs_write_end(sfs_wb_file_t wbf, struct address_space *mapping,
		  loff_t pos, unsigned int len, unsigned int copied,
		  struct folio *folio, void *fsdata);
bool sfs_dirty_folio(struct address_space *mapping, struct folio *folio);
/* The same; *counted goes up by what w_dirty_bytes does. */
bool sfs_count_dirty_folio(struct address_space *mapping, struct folio *folio,
			   u64 *counted);
int sfs_writepages(struct address_space *mapping,
		   struct writeback_control *wbc);

/* ── sfs_commit.c ───────────────────────────────────────────────────────── */

/* Write everything that is pending. 0 also when nothing is. */
int sfs_commit(struct super_block *sb);
/* Room for `len` more bytes and what waits already, or -ENOSPC. May commit; no
 * locks but i_rwsem and mmap_lock may be held. */
int sfs_make_room(struct super_block *sb, u64 len);
/* What a commit needs at most, about: for a changed unit its record, its
 * attributes and two nodes of the id catalog, for a changed name two nodes of the
 * key catalog. Too much only makes the commit come earlier. */
#define SFS_UNIT_COST	(2 * SFS_BASE_BLOCK + 2 * SFS_TRIE_PAIR_SIZE)
#define SFS_NAME_COST	(2 * SFS_TRIE_PAIR_SIZE)
/* Kept free, for the nodes all share and for whoever removes files to get room:
 * a removed unit stays as a tombstone, with a key that is longer than its name. A
 * container of many tiny files could not be emptied without the second part. */
#define SFS_ROOM_RESERVE	(1ull << 20)
#define SFS_UNIT_RESERVE	512
/* A commit leaves this much, or it fails: what makes room (the release of removed
 * units, eviction) is a commit as well. */
#define SFS_ROOM_LAST		(128ull << 10)

static inline bool sfs_has_commits(const struct sfs_sb_info *sbi)
{
	return memchr_inv(sbi->hdr.commit_head, 0,
			  sizeof(sbi->hdr.commit_head)) != NULL;
}

/* The same in a few seconds, without waiting for it. */
void sfs_commit_soon(struct super_block *sb);
void sfs_commit_work(struct work_struct *work);

/*
 * The frame of a header commit. begin … publish or abort, all under
 * w_commit_lock; what is written in between counts only after publish.
 */
struct sfs_txn {
	struct super_block *sb;
	struct sfs_pipe *pipe;
	struct sfs_cow_io cow;
	struct sfs_catcow_io cat;
	u64 key_root, id_root;		/* in: committed; to be published */
	u64 wal_applied_seq;		/* the same */
	u64 wal_region;			/* the same */
	const struct sfs_ns *ns;	/* names that are in key_root now */
	bool used;			/* something was allocated */
};
int sfs_txn_begin(struct sfs_txn *t, struct super_block *sb);
int sfs_txn_publish(struct sfs_txn *t);	/* aborts on an error */
void sfs_txn_abort(struct sfs_txn *t);
int sfs_txn_put_head(struct sfs_txn *t, const u8 uuid[SFS_UUID_LEN], u64 head);

/* The state the active header describes: undo what a commit that never finished
 * has overwritten, and set up the allocator. Without `may_write` -EROFS when
 * there is something to undo. */
int sfs_open_space(struct super_block *sb, bool may_write);
/* Fold what the WAL holds into the units, as one commit. */
int sfs_fold_wal(struct super_block *sb);
/* Write the list of free blocks for the next mount. */
void sfs_save_space(struct super_block *sb);
/* Bytes a commit can still place, as far as the allocator knows; and count them
 * again after a change (w_commit_lock). */
/* The header on the device is the one this mount goes by; if not, the mount stops
 * writing. w_commit_lock held. */
int sfs_check_header(struct super_block *sb);
u64 sfs_free_bytes(struct super_block *sb);
u64 sfs_old_bytes(struct super_block *sb);
/* The upper end of the tail. */
u64 sfs_tail_end(struct super_block *sb);
void sfs_count_free(struct super_block *sb);
/* Make it know all of them: after a crash there is no list, and the catalogs
 * have to be walked. */
int sfs_find_free(struct super_block *sb);
/* Count the units once, for the reserve. */
int sfs_count_units(struct super_block *sb);
int sfs_find_free_locked(struct super_block *sb);	/* w_commit_lock held */

/*
 * iput() for later. The last reference may go with it, which can wait for the
 * flusher; and the flusher may wait for w_commit_lock, or be the one that asked
 * for the commit.
 */
struct sfs_puts {
	struct work_struct work;
	u32 n;
	struct inode *v[];
};
struct sfs_puts *sfs_put_later(u32 n);
void sfs_put_add(struct sfs_puts *p, struct inode *inode);
void sfs_put_run(struct sfs_puts *p);	/* also for NULL */

/* ── sfs_log.c ──────────────────────────────────────────────────────────── */

/* An fsync without a commit: true when what the file has is durable. */
bool sfs_log_fsync(struct inode *inode, bool datasync);
/* [start, end) of the file is written. The folio is locked, and dirty already. */
void sfs_log_note(struct inode *inode, u64 start, u64 end);
/* A commit takes over what was noted; `all`: the next fsync has to be one. */
void sfs_log_forget(struct sfs_inode_info *si, bool all);
/* The mount can write now. */
void sfs_log_open(struct sfs_sb_info *sbi);
/* A commit has written what the records say. w_commit_lock held. */
void sfs_log_applied(struct sfs_sb_info *sbi);

/* ── sfs_maint.c ────────────────────────────────────────────────────────── */

/* `target`: with 0 what the policy drops, else more until that many bytes. */
int sfs_maint_evict(struct super_block *sb, s64 now, u64 target,
		    struct sfs_ioc_evict *rep);
int sfs_maint_defrag(struct super_block *sb, struct sfs_ioc_defrag *rep);
int sfs_maint_trim(struct super_block *sb, u64 start, u64 winlen, u64 minlen,
		   struct sfs_ioc_trim *rep);
/* After a commit: evict when less than an eighth of the container is free, or
 * `full`. True if something went; its room can be at the end of the container, where
 * only old versions go. */
bool sfs_maint_auto(struct super_block *sb, bool full);
/* A commit found no room although there is some: the old version of what it
 * replaces goes to the tail when a sfs commit names it, and that takes only what
 * is free behind all live data. Moves what lies at the end into the gaps in
 * front. True if there is more behind now. How much the versions take only the
 * commit knows: *room, 0 at first, says how much the call aimed at, and the next
 * one wants more. */
bool sfs_maint_sink(struct super_block *sb, u64 *room);

/* ── sfs_ioctl.c, sfs_export.c, sfs_xattr.c, sfs_acl.c ──────────────────── */

long sfs_fs_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
extern const struct export_operations sfs_export_ops;

extern const struct xattr_handler * const sfs_xattr_handlers[];
ssize_t sfs_listxattr(struct dentry *dentry, char *buffer, size_t size);
/* Set the attribute `name` ("user.x"), or remove it with value == NULL; flags:
 * XATTR_CREATE, XATTR_REPLACE. sfs_xattr_put() changes the inode in memory only,
 * for one that is not on the dirty list yet. */
int sfs_xattr_put(struct inode *inode, const char *name, const void *value,
		  size_t size, int flags);
int sfs_xattr_store(struct dentry *dentry, const char *name, const void *value,
		    size_t size, int flags);

struct posix_acl;
#ifdef CONFIG_FS_POSIX_ACL
struct posix_acl *sfs_get_acl(struct inode *inode, int type, bool rcu);
int sfs_set_acl(struct mnt_idmap *idmap, struct dentry *dentry,
		struct posix_acl *acl, int type);
/* The ACLs a new inode of `dir` inherits, before it is reachable. */
int sfs_acl_inherit(struct inode *dir, struct inode *inode);
#else
static inline int sfs_acl_inherit(struct inode *dir, struct inode *inode)
{
	return 0;
}
#endif

#endif /* _SFS_FS_H */
