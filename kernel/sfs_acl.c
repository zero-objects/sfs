// SPDX-License-Identifier: GPL-2.0
/*
 * POSIX ACLs: stored as the extended attributes system.posix_acl_access and
 * system.posix_acl_default, in the form getxattr() gives. Without
 * CONFIG_FS_POSIX_ACL they stay in the container and mean nothing.
 */
#include "sfs_fs.h"

#ifdef CONFIG_FS_POSIX_ACL
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/slab.h>
#include <linux/xattr.h>

#include "sfs_meta.h"

static const char *sfs_acl_xattr_name(int type)
{
	switch (type) {
	case ACL_TYPE_ACCESS:
		return XATTR_NAME_POSIX_ACL_ACCESS;
	case ACL_TYPE_DEFAULT:
		return XATTR_NAME_POSIX_ACL_DEFAULT;
	default:
		return NULL;
	}
}

/* ->get_inode_acl: NULL without one, then the permission bits decide. The
 * attributes are behind a mutex, so not under RCU. */
struct posix_acl *sfs_get_acl(struct inode *inode, int type, bool rcu)
{
	struct sfs_inode_info *si = SFS_I(inode);
	const char *name = sfs_acl_xattr_name(type);
	u32 nlen, vlen = 0;
	u8 *buf;
	struct posix_acl *acl;
	int ret;

	if (rcu)
		return ERR_PTR(-ECHILD);
	if (!name)
		return ERR_PTR(-EINVAL);
	nlen = (u32)strlen(name);

	mutex_lock(&si->xattr_lock);
	if (!si->xattr_sec || si->xattr_sec_len < 4) {
		mutex_unlock(&si->xattr_lock);
		return NULL;
	}
	/* Size probe: -ERANGE (found, val_len set) / -ENODATA (absent) / 0 (empty). */
	ret = sfs_xattr_sec_get(si->xattr_sec, si->xattr_sec_len, name, nlen,
				NULL, 0, &vlen);
	if (ret == -ENODATA || (ret == 0 && vlen == 0)) {
		mutex_unlock(&si->xattr_lock);
		return NULL;
	}
	if (ret != -ERANGE && ret != 0) {
		mutex_unlock(&si->xattr_lock);
		return ERR_PTR(ret);
	}
	buf = kmalloc(vlen, GFP_NOFS);
	if (!buf) {
		mutex_unlock(&si->xattr_lock);
		return ERR_PTR(-ENOMEM);
	}
	ret = sfs_xattr_sec_get(si->xattr_sec, si->xattr_sec_len, name, nlen,
				buf, vlen, &vlen);
	mutex_unlock(&si->xattr_lock);
	if (ret != 0) {
		kfree(buf);
		return ERR_PTR(ret);
	}

	acl = posix_acl_from_xattr(&init_user_ns, buf, vlen);
	kfree(buf);
	return acl;
}

/* The value of the attribute, to kfree(); NULL without an ACL. */
static void *acl_value(const struct posix_acl *acl, size_t *size)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 0, 0)
	void *value;

	*size = 0;
	if (!acl)
		return NULL;
	value = posix_acl_to_xattr(&init_user_ns, acl, size, GFP_NOFS);
	return value ? value : ERR_PTR(-ENOMEM);
#else
	void *value;
	int n;

	*size = 0;
	if (!acl)
		return NULL;
	*size = posix_acl_xattr_size(acl->a_count);
	value = kmalloc(*size, GFP_NOFS);
	if (!value)
		return ERR_PTR(-ENOMEM);
	n = posix_acl_to_xattr(&init_user_ns, acl, value, *size);
	if (n < 0) {
		kfree(value);
		return ERR_PTR(n);
	}
	return value;
#endif
}

int sfs_set_acl(struct mnt_idmap *idmap, struct dentry *dentry,
		struct posix_acl *acl, int type)
{
	const char *name = sfs_acl_xattr_name(type);
	struct inode *inode = d_inode(dentry);
	umode_t mode = inode->i_mode;
	size_t size;
	void *value;
	int err;

	if (!name)
		return -EINVAL;
	/* The permission bits are part of the access ACL, and one that says no
	 * more than they do is not stored. */
	if (type == ACL_TYPE_ACCESS && acl) {
		err = posix_acl_update_mode(idmap, inode, &mode, &acl);
		if (err)
			return err;
	}
	value = acl_value(acl, &size);
	if (IS_ERR(value))
		return PTR_ERR(value);
	err = sfs_xattr_store(dentry, name, value, size, 0);
	kfree(value);
	if (err == -ENODATA && !acl)
		err = 0;	/* there was none */
	if (err)
		return err;
	if (mode != inode->i_mode) {
		inode->i_mode = mode;
		inode_set_ctime_current(inode);
		sfs_mark_dirty(inode, SFS_W_ATTR);
	}
	set_cached_acl(inode, type, acl);
	return 0;
}

static int put_inherited(struct inode *inode, int type, struct posix_acl *acl)
{
	size_t size;
	void *value = acl_value(acl, &size);
	int err;

	if (IS_ERR(value))
		return PTR_ERR(value);
	err = value ? sfs_xattr_put(inode, sfs_acl_xattr_name(type), value,
				    size, 0) : 0;
	kfree(value);
	if (!err)
		set_cached_acl(inode, type, acl);
	return err;
}

int sfs_acl_inherit(struct inode *dir, struct inode *inode)
{
	struct posix_acl *default_acl, *acl;
	int err;

	/* Also applies the umask if `dir` has no default ACL. */
	err = posix_acl_create(dir, &inode->i_mode, &default_acl, &acl);
	if (err)
		return err;
	err = put_inherited(inode, ACL_TYPE_DEFAULT, default_acl);
	if (!err)
		err = put_inherited(inode, ACL_TYPE_ACCESS, acl);
	posix_acl_release(default_acl);
	posix_acl_release(acl);
	return err;
}
#endif /* CONFIG_FS_POSIX_ACL */
