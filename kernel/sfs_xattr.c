// SPDX-License-Identifier: GPL-2.0
/*
 * Extended attributes. An inode holds them in the form its record has them
 * (count and entries); every change makes a new section, and the next commit
 * writes it with the other attributes.
 *
 * The user, trusted and security namespaces are stored as they come: who may
 * change them is the business of the VFS and the LSMs. Of the system namespace
 * there are the two POSIX ACLs (sfs_acl.c).
 */
#include "sfs_fs.h"

#include <linux/slab.h>
#include <linux/string.h>
#include <linux/xattr.h>

#include "sfs_meta.h"

/* The section with `name` changed, in a buffer to kvfree(); NULL: none is left. */
static int changed_section(const struct sfs_inode_info *si, const char *name,
			   u32 name_len, const void *value, u32 size, u8 **out,
			   u32 *out_len)
{
	static const struct sfs_attr none;
	u32 cap = SFS_ATTR_V2_SYMLINK_OFF + 2 + si->xattr_sec_len + 4;
	u32 new_cap = cap + 2 + name_len + 4 + size + 8, len, new_len = 0;
	u8 *blob = kvmalloc(cap, GFP_NOFS), *new = kvmalloc(new_cap, GFP_NOFS);
	const u8 *sec;
	int err = -ENOMEM;

	*out = NULL;
	*out_len = 0;
	if (!blob || !new)
		goto out;
	/* The codec works on whole attribute records. */
	len = sfs_attr_encode_x(&none, SFS_ATTR_KIND_FILE, si->xattr_sec,
				si->xattr_sec_len, blob, cap);
	err = len ? sfs_xattr_reencode(blob, len, name, name_len, value, size,
				       new, new_cap, &new_len) : -EINVAL;
	if (!err)
		err = sfs_xattr_section_bytes(new, new_len, &sec, out_len);
	if (err == -ENODATA && new_len) {
		err = 0;
	} else if (!err && *out_len) {
		*out = kvmemdup(sec, *out_len, GFP_NOFS);
		if (!*out)
			err = -ENOMEM;
	}
out:
	kvfree(new);
	kvfree(blob);
	return err;
}

int sfs_xattr_put(struct inode *inode, const char *name, const void *value,
		  size_t size, int flags)
{
	struct sfs_inode_info *si = SFS_I(inode);
	u32 name_len = strlen(name), len = 0;
	u8 *sec;
	int err;

	if (size > SFS_XATTR_MAX_TOTAL)
		return -E2BIG;
	mutex_lock(&si->xattr_lock);
	err = si->xattr_sec ? sfs_xattr_sec_get(si->xattr_sec,
						si->xattr_sec_len, name,
						name_len, NULL, 0, &len) :
			      -ENODATA;
	if ((err == 0 || err == -ERANGE) && (flags & XATTR_CREATE))
		err = -EEXIST;
	else if (err == -ENODATA && !(flags & XATTR_REPLACE) && value)
		err = 0;
	else if (err == -ERANGE)
		err = 0;
	if (!err)
		err = changed_section(si, name, name_len, value, size, &sec,
				      &len);
	if (!err) {
		kvfree(si->xattr_sec);
		si->xattr_sec = sec;
		si->xattr_sec_len = len;
	}
	mutex_unlock(&si->xattr_lock);
	return err;
}

int sfs_xattr_store(struct dentry *dentry, const char *name, const void *value,
		    size_t size, int flags)
{
	struct inode *inode = d_inode(dentry);
	int err;

	if (!READ_ONCE(SFS_SB(inode->i_sb)->w_enabled))
		return READ_ONCE(SFS_SB(inode->i_sb)->w_dead) ? -EIO : -EROFS;
	err = sfs_make_explicit(dentry);
	if (!err)
		err = sfs_xattr_put(inode, name, value, size, flags);
	if (err)
		return err;
	inode_set_ctime_current(inode);
	sfs_mark_dirty(inode, SFS_W_ATTR);
	return 0;
}

/* "user." and "x" to "user.x", as it is stored. */
static int sfs_xattr_full_name(const char *prefix, const char *name,
			       char *full, size_t cap)
{
	int flen = snprintf(full, cap, "%s%s", prefix, name);

	if (flen <= 0 || flen >= (int)cap)
		return -ERANGE;
	return flen;
}

/* getxattr: the length of the value, which is copied if there is a buffer. */
static int sfs_xattr_kget(const struct xattr_handler *handler,
			  struct dentry *unused, struct inode *inode,
			  const char *name, void *buffer, size_t size)
{
	struct sfs_inode_info *si = SFS_I(inode);
	char full[XATTR_NAME_MAX + 1];
	u32 vlen = 0;
	int flen, ret;

	flen = sfs_xattr_full_name(handler->prefix, name, full, sizeof(full));
	if (flen < 0)
		return flen;

	mutex_lock(&si->xattr_lock);
	if (!si->xattr_sec || si->xattr_sec_len < 4) {
		mutex_unlock(&si->xattr_lock);
		return -ENODATA;
	}
	ret = sfs_xattr_sec_get(si->xattr_sec, si->xattr_sec_len, full,
				(u32)flen, buffer, buffer ? (u32)size : 0,
				&vlen);
	mutex_unlock(&si->xattr_lock);

	if (ret == 0)
		return (int)vlen;                 /* copied into buffer */
	if (ret == -ERANGE && !buffer)
		return (int)vlen;                 /* size probe (size == 0) */
	return ret;                               /* -ENODATA / -ERANGE / -EINVAL */
}

/* setxattr, and removexattr with value == NULL. */
static int sfs_xattr_kset(const struct xattr_handler *handler,
			  struct mnt_idmap *idmap, struct dentry *dentry,
			  struct inode *inode, const char *name,
			  const void *value, size_t size, int flags)
{
	char full[XATTR_NAME_MAX + 1];
	int flen;

	flen = sfs_xattr_full_name(handler->prefix, name, full, sizeof(full));
	if (flen < 0)
		return flen;
	return sfs_xattr_store(dentry, full, value, size, flags);
}

static const struct xattr_handler sfs_xattr_user_handler = {
	.prefix = XATTR_USER_PREFIX,
	.get    = sfs_xattr_kget,
	.set    = sfs_xattr_kset,
};

static const struct xattr_handler sfs_xattr_trusted_handler = {
	.prefix = XATTR_TRUSTED_PREFIX,
	.get    = sfs_xattr_kget,
	.set    = sfs_xattr_kset,
};

static const struct xattr_handler sfs_xattr_security_handler = {
	.prefix = XATTR_SECURITY_PREFIX,
	.get    = sfs_xattr_kget,
	.set    = sfs_xattr_kset,
};

const struct xattr_handler * const sfs_xattr_handlers[] = {
	&sfs_xattr_user_handler,
	&sfs_xattr_trusted_handler,
	&sfs_xattr_security_handler,
	NULL,
};

/* ->listxattr: NUL-separated stored names, or the total size on a probe. */
ssize_t sfs_listxattr(struct dentry *dentry, char *buffer, size_t size)
{
	struct sfs_inode_info *si = SFS_I(d_inode(dentry));
	u32 out = 0;
	int ret;

	mutex_lock(&si->xattr_lock);
	if (!si->xattr_sec || si->xattr_sec_len < 4) {
		mutex_unlock(&si->xattr_lock);
		return 0;
	}
	ret = sfs_xattr_sec_list(si->xattr_sec, si->xattr_sec_len, buffer,
				 buffer ? (u32)size : 0, &out);
	mutex_unlock(&si->xattr_lock);

	if (ret == -ERANGE && !buffer)
		return (ssize_t)out;              /* size probe */
	if (ret)
		return ret;
	return (ssize_t)out;
}
