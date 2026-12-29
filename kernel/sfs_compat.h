/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs_compat.h — kernel-version compatibility shims for the sfs driver.
 *
 * The driver's runtime target is Linux 6.12 (the series it is measured on).
 * These wrappers keep it compiling up to current mainline; the practice test
 * (tools/practice) runs on 6.12 and on 7.3.
 * Add one wrapper per upstream API break; never sprinkle #if into call sites.
 */
#ifndef SFS_COMPAT_H
#define SFS_COMPAT_H

#include <linux/version.h>
#include <linux/fs.h>
#include <linux/namei.h>
#include <linux/dcache.h>
#include <linux/stringhash.h>
#include <linux/mnt_idmapping.h>

/*
 * lookup_one_positive_unlocked() signature history:
 *   <= v6.15: (struct mnt_idmap *, const char *name, struct dentry *base, int len)
 *   >= v6.16: (struct mnt_idmap *, struct qstr *name, struct dentry *base)
 * and the even older plain lookup_positive_unlocked(name, base, len) — which the
 * driver used originally — was removed upstream. One stable (name, len) wrapper.
 */
static inline struct dentry *
sfs_lookup_one_positive(struct mnt_idmap *idmap, const char *name,
			struct dentry *base, int len)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
	struct qstr q = QSTR_INIT(name, len);

	q.hash = full_name_hash(base, name, len);
	return lookup_one_positive_unlocked(idmap, &q, base);
#else
	return lookup_one_positive_unlocked(idmap, name, base, len);
#endif
}

/*
 * address_space_operations .write_begin/.write_end changed their first argument
 * from (struct file *) to (const struct kiocb *) in v6.17. sfs_wb_file_t is that
 * first-arg type; sfs_wb_file() recovers the struct file * the callbacks use.
 * This keeps the call sites (sfs_file.c, sfs_fs.h) free of #if.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
typedef const struct kiocb *sfs_wb_file_t;
static inline struct file *sfs_wb_file(const struct kiocb *iocb)
{
	return iocb->ki_filp;
}
#else
typedef struct file *sfs_wb_file_t;
static inline struct file *sfs_wb_file(struct file *file)
{
	return file;
}
#endif

/* v6.19 wraps inode->i_state. */
static inline bool sfs_inode_is_new(struct inode *inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
	return inode_state_read_once(inode) & I_NEW;
#else
	return READ_ONCE(inode->i_state) & I_NEW;
#endif
}

/* v7.1 makes inode numbers u64, also for the callback of find_inode_nowait(). */
typedef typeof(((struct inode *)NULL)->i_ino) sfs_ino_t;

/* v7.1 renames the header of folio batches. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 1, 0)
#include <linux/folio_batch.h>
#else
#include <linux/pagevec.h>
#endif

/* v7.3 drops the last argument of ->create, which nobody needed. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
#define SFS_CREATE_EXCL
#else
#define SFS_CREATE_EXCL	, bool excl
#endif

#endif /* SFS_COMPAT_H */
