// SPDX-License-Identifier: GPL-2.0
/*
 * Names. The key catalog maps whole paths ("/a/b") to units, so every operation
 * here goes from a dentry to its path and changes sbi->ns; the next commit folds
 * that into the catalog and into the units (sfs_nscommit.c).
 *
 * A path is true only as long as ns_sem is held: a rename of any directory above
 * changes it. So the path is made and used in one critical section, and a rename
 * moves the dentry in the same one that moves the keys
 * (FS_RENAME_DOES_D_MOVE).
 *
 * An inode with a new name is on the dirty list before the name is in sbi->ns.
 * The other way round a commit could meet a name of a unit nobody writes.
 */
#include "sfs_fs.h"

#include <linux/dcache.h>
#include <linux/namei.h>
#include <linux/slab.h>

/* Names that wait for a commit: beyond this one is made. */
#define SFS_NS_MANY 32768u

char *sfs_path_of(struct dentry *dentry, u32 *len)
{
	char *buf = kmalloc(PATH_MAX, GFP_NOFS), *p;

	if (!buf)
		return ERR_PTR(-ENOMEM);
	p = dentry_path_raw(dentry, buf, PATH_MAX);
	if (IS_ERR(p)) {
		kfree(buf);
		return p;
	}
	*len = strlen(p);
	if (*len > SFS_TRIE_MAX_KEY_LEN) {
		kfree(buf);
		return ERR_PTR(-ENAMETOOLONG);
	}
	memmove(buf, p, *len + 1);
	return buf;
}

int sfs_find_key(struct super_block *sb, const char *path, u32 len,
		 u8 uuid[SFS_UUID_LEN])
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	u8 val[SFS_TRIE_MAX_VAL_LEN];
	u32 vlen = 0;
	int err;

	switch (sfs_ns_lookup(&sbi->ns, (const u8 *)path, len, uuid)) {
	case SFS_NS_ADDED:
		return 0;
	case SFS_NS_REMOVED:
		return -ENOENT;
	}
	err = sfs_trie_lookup(sb, sfs_sb_block_read, &sbi->crypto,
			      sbi->hdr.key_root, (const u8 *)path, len, val,
			      &vlen);
	if (err)
		return err;
	if (vlen != SFS_UUID_LEN)
		return -EUCLEAN;
	memcpy(uuid, val, SFS_UUID_LEN);
	return 0;
}

/* "/a" to "/a/", what the keys below it begin with. */
static char *prefix_of(const char *path, u32 len, u32 *plen)
{
	char *p = kmalloc(len + 2, GFP_NOFS);

	if (!p)
		return NULL;
	memcpy(p, path, len);
	*plen = len;
	if (len > 1)
		p[(*plen)++] = '/';
	p[*plen] = '\0';
	return p;
}

static int entry_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	return !sfs_ns_is_removed(ud, key, klen);
}

int sfs_has_entries(struct super_block *sb, const char *path, u32 len)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	char *prefix;
	u32 plen;
	int r = 1;

	prefix = prefix_of(path, len, &plen);
	if (!prefix)
		return -ENOMEM;
	if (!sfs_ns_added_has_prefix(&sbi->ns, (const u8 *)prefix, plen))
		r = sfs_trie_scan(sb, sfs_sb_block_read, &sbi->crypto,
				  sbi->hdr.key_root, (const u8 *)prefix, plen,
				  entry_cb, &sbi->ns);
	kfree(prefix);
	return r;
}

static struct dentry *sfs_lookup(struct inode *dir, struct dentry *dentry,
				 unsigned int flags)
{
	struct super_block *sb = dir->i_sb;
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct inode *inode = NULL;
	u8 uuid[SFS_UUID_LEN];
	bool implicit = false;
	char *path;
	u32 len;
	int err;

	if (dentry->d_name.len > NAME_MAX)
		return ERR_PTR(-ENAMETOOLONG);
	down_read(&sbi->ns_sem);
	path = sfs_path_of(dentry, &len);
	if (IS_ERR(path)) {
		err = PTR_ERR(path);
		goto out;
	}
	err = sfs_find_key(sb, path, len, uuid);
	if (err == -ENOENT) {
		int r = sfs_has_entries(sb, path, len);

		if (r > 0) {
			implicit = true;
			r = sfs_implicit_dir(sb, path, len, uuid);
			err = r;
		} else if (r < 0) {
			err = r;
		}
	}
	kfree(path);
out:
	up_read(&sbi->ns_sem);
	/* No key is that long. */
	if (err == -ENAMETOOLONG)
		err = -ENOENT;
	if (!err)
		inode = implicit ? sfs_iget_implicit(sb, uuid) :
				   sfs_iget(sb, uuid);
	else if (err != -ENOENT)
		return ERR_PTR(err == -EBADMSG ? -EIO : err);
	return d_splice_alias(inode, dentry);
}

/* ── Changes ────────────────────────────────────────────────────────────── */

/* The entries of `dir` change now. ns_sem held for writing. */
static int touch_dir(struct inode *dir)
{
	struct timespec64 ts = inode_set_ctime_current(dir);

	inode_set_mtime_to_ts(dir, ts);
	return sfs_ns_touch(&SFS_SB(dir->i_sb)->ns, SFS_I(dir)->uuid,
			    ts.tv_sec, ts.tv_nsec);
}

/* The end of an operation; ns_sem is not held any more. `units`: how many came or,
 * less than 0, went. If the commit fails, all is still pending, and fsync reports
 * it. */
static void names_changed(struct super_block *sb, int units)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	/* With the record of the unit: what is removed gets a new one. */
	u64 waits = atomic64_add_return(SFS_UNIT_COST + SFS_NAME_COST,
					&sbi->w_dirty_bytes);

	atomic64_add(units, &sbi->w_units);
	sfs_commit_soon(sb);
	/* It would try again with one name more each time. */
	if (READ_ONCE(sbi->w_full) &&
	    time_before(jiffies, READ_ONCE(sbi->w_full_at) + HZ))
		return;
	/* A removal needs room as well. They are one commit, which has to fit:
	 * where there is little room, it comes before they are too many. */
	if (waits + SFS_ROOM_RESERVE / 4 > sfs_free_bytes(sb))
		sfs_commit(sb);
	if (READ_ONCE(sbi->ns.added_n) > SFS_NS_MANY ||
	    READ_ONCE(sbi->ns.removed_n) > SFS_NS_MANY)
		sfs_commit(sb);
}

static int add_name(struct inode *dir, struct dentry *dentry,
		    struct inode *inode)
{
	struct sfs_sb_info *sbi = SFS_SB(dir->i_sb);
	char *path;
	u32 len;
	int err;

	down_write(&sbi->ns_sem);
	path = sfs_path_of(dentry, &len);
	if (IS_ERR(path)) {
		err = PTR_ERR(path);
	} else {
		err = sfs_ns_add(&sbi->ns, (const u8 *)path, len,
				 SFS_I(inode)->uuid);
		if (!err)
			err = touch_dir(dir);
		if (err)
			sfs_ns_forget_added(&sbi->ns, (const u8 *)path, len);
		kfree(path);
	}
	up_write(&sbi->ns_sem);
	return err;
}

static int remove_name(struct inode *dir, struct dentry *dentry)
{
	struct sfs_sb_info *sbi = SFS_SB(dir->i_sb);
	char *path;
	u32 len;
	int err;

	down_write(&sbi->ns_sem);
	path = sfs_path_of(dentry, &len);
	if (IS_ERR(path)) {
		err = PTR_ERR(path);
		goto out;
	}
	err = d_is_dir(dentry) ? sfs_has_entries(dir->i_sb, path, len) : 0;
	if (err > 0)
		err = -ENOTEMPTY;
	if (!err)
		err = touch_dir(dir);
	if (!err)
		err = sfs_ns_remove(&sbi->ns, (const u8 *)path, len);
	kfree(path);
out:
	up_write(&sbi->ns_sem);
	return err == -EBADMSG ? -EIO : err;
}

/* Writes are possible, or why not. */
static int may_change(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);

	if (READ_ONCE(sbi->w_enabled))
		return 0;
	return READ_ONCE(sbi->w_dead) ? -EIO : -EROFS;
}

/* A new unit at `dentry`; `target`: for a symbolic link, taken over. */
static int new_unit(struct mnt_idmap *idmap, struct inode *dir,
		    struct dentry *dentry, umode_t mode, char *target)
{
	struct inode *inode;
	int err = may_change(dir->i_sb);

	/* Not at the expense of an unlink, which has to find room. */
	if (!err)
		err = sfs_make_room(dir->i_sb, SFS_UNIT_COST + SFS_NAME_COST);
	if (err) {
		kfree(target);
		return err;
	}
	inode = sfs_new_inode(idmap, dir, mode);
	if (IS_ERR(inode)) {
		kfree(target);
		return PTR_ERR(inode);
	}
	if (target) {
		inode->i_link = target;
		i_size_write(inode, strlen(target));
		inode->i_blocks = (i_size_read(inode) + 511) >> 9;
	}
	err = add_name(dir, dentry, inode);
	if (err) {
		/* The next commit drops it from the dirty list. */
		clear_nlink(inode);
		iput(inode);
		return err;
	}
	d_instantiate(dentry, inode);
	names_changed(dir->i_sb, 1);
	return 0;
}

static int sfs_create(struct mnt_idmap *idmap, struct inode *dir,
		      struct dentry *dentry, umode_t mode SFS_CREATE_EXCL)
{
	return new_unit(idmap, dir, dentry, S_IFREG | (mode & 07777), NULL);
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 15, 0)
static struct dentry *sfs_mkdir(struct mnt_idmap *idmap, struct inode *dir,
				struct dentry *dentry, umode_t mode)
{
	return ERR_PTR(new_unit(idmap, dir, dentry, S_IFDIR | (mode & 07777),
				NULL));
}
#else
static int sfs_mkdir(struct mnt_idmap *idmap, struct inode *dir,
		     struct dentry *dentry, umode_t mode)
{
	return new_unit(idmap, dir, dentry, S_IFDIR | (mode & 07777), NULL);
}
#endif

static int sfs_symlink(struct mnt_idmap *idmap, struct inode *dir,
		       struct dentry *dentry, const char *target)
{
	char *copy = kstrdup(target, GFP_KERNEL);

	if (!copy)
		return -ENOMEM;
	return new_unit(idmap, dir, dentry, S_IFLNK | 0777, copy);
}

static int sfs_link(struct dentry *old_dentry, struct inode *dir,
		    struct dentry *dentry)
{
	struct inode *inode = d_inode(old_dentry);
	int err = may_change(dir->i_sb);

	if (!err)
		err = sfs_make_room(dir->i_sb, SFS_UNIT_COST + SFS_NAME_COST);
	if (err)
		return err;
	sfs_mark_dirty(inode, SFS_W_ATTR);
	err = add_name(dir, dentry, inode);
	if (err)
		return err;
	inode_set_ctime_current(inode);
	inc_nlink(inode);
	sfs_mark_dirty(inode, SFS_W_ATTR);
	ihold(inode);
	d_instantiate(dentry, inode);
	names_changed(dir->i_sb, 0);
	return 0;
}

static int sfs_unlink(struct inode *dir, struct dentry *dentry)
{
	struct inode *inode = d_inode(dentry);
	int err = may_change(dir->i_sb);

	if (!err)
		err = remove_name(dir, dentry);
	if (err)
		return err;
	inode_set_ctime_to_ts(inode, inode_get_ctime(dir));
	drop_nlink(inode);
	if (inode->i_nlink)
		sfs_mark_dirty(inode, SFS_W_ATTR);
	names_changed(dir->i_sb, inode->i_nlink ? 0 : -1);
	return 0;
}

static int sfs_rmdir(struct inode *dir, struct dentry *dentry)
{
	struct inode *inode = d_inode(dentry);
	int err = may_change(dir->i_sb);

	if (!err)
		err = remove_name(dir, dentry);
	if (err)
		return err;
	inode_set_ctime_to_ts(inode, inode_get_ctime(dir));
	clear_nlink(inode);
	names_changed(dir->i_sb, -1);
	return 0;
}

int sfs_make_explicit(struct dentry *dentry)
{
	struct inode *inode = d_inode(dentry);
	struct sfs_inode_info *si = SFS_I(inode);
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);
	u8 uuid[SFS_UUID_LEN];
	char *path;
	u32 len;
	int err = 0;

	if (!READ_ONCE(si->implicit) || !inode->i_nlink)
		return 0;
	down_write(&sbi->ns_sem);
	if (!si->implicit)
		goto out;
	path = sfs_path_of(dentry, &len);
	if (IS_ERR(path)) {
		err = PTR_ERR(path);
		goto out;
	}
	err = sfs_find_key(inode->i_sb, path, len, uuid);
	if (!err && memcmp(uuid, si->uuid, SFS_UUID_LEN) != 0) {
		/* A directory above got another name, and a commit has made a
		 * unit for this path since. Look it up again. */
		d_drop(dentry);
		err = -ESTALE;
	} else if (err == -ENOENT) {
		sfs_mark_dirty(inode, SFS_W_NEW);
		err = sfs_ns_add(&sbi->ns, (const u8 *)path, len, si->uuid);
	}
	if (!err)
		si->implicit = false;
	kfree(path);
out:
	up_write(&sbi->ns_sem);
	return err;
}

/* ── Rename ─────────────────────────────────────────────────────────────── */

/* The keys below a directory that moves, for a scan of the catalog. */
struct tree_move {
	struct sfs_ns *ns;		/* the new overlay */
	const struct sfs_ns *old;
	const char *to;			/* new prefix */
	u32 from_len, to_len;
	u8 *key;
};

static int move_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct tree_move *m = ud;
	u32 rest = klen - m->from_len;

	if (vlen != SFS_UUID_LEN)
		return -EUCLEAN;
	if (sfs_ns_lookup(m->old, key, klen, NULL) != SFS_NS_NONE)
		return 0;	/* gone, or added again: comes later */
	if ((u64)m->to_len + rest > SFS_TRIE_MAX_KEY_LEN)
		return -ENAMETOOLONG;
	memcpy(m->key, m->to, m->to_len);
	memcpy(m->key + m->to_len, key + m->from_len, rest);
	return sfs_ns_move(m->ns, key, klen, m->key, m->to_len + rest, val);
}

/*
 * Directory `uuid` goes from `from` to `to`, with every key below it. Done on a
 * copy of the overlay, so that an error in the middle leaves nothing behind.
 */
static int move_tree(struct super_block *sb, const char *from, u32 from_len,
		     const char *to, u32 to_len, const u8 uuid[SFS_UUID_LEN])
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct tree_move m = { .old = &sbi->ns };
	char *old_prefix = prefix_of(from, from_len, &m.from_len);
	char *new_prefix = prefix_of(to, to_len, &m.to_len);
	struct sfs_ns ns;
	u32 i;
	int err;

	sfs_ns_init(&ns);
	m.ns = &ns;
	m.to = new_prefix;
	m.key = kmalloc(SFS_TRIE_MAX_KEY_LEN, GFP_NOFS);
	err = old_prefix && new_prefix && m.key ? 0 : -ENOMEM;
	if (!err)
		err = sfs_ns_snapshot(&ns, &sbi->ns);
	if (!err)
		err = sfs_trie_scan(sb, sfs_sb_block_read, &sbi->crypto,
				    sbi->hdr.key_root, (const u8 *)old_prefix,
				    m.from_len, move_cb, &m);
	i = err ? 0 : sfs_ns_added_lower_bound(&sbi->ns,
					       (const u8 *)old_prefix,
					       m.from_len);
	for (; !err; i++) {
		const struct sfs_ns_key *k = sfs_ns_added_at(&sbi->ns, i);
		u32 rest;

		if (!k || k->len < m.from_len ||
		    memcmp(k->key, old_prefix, m.from_len) != 0)
			break;
		rest = k->len - m.from_len;
		if ((u64)m.to_len + rest > SFS_TRIE_MAX_KEY_LEN) {
			err = -ENAMETOOLONG;
			break;
		}
		memcpy(m.key, m.to, m.to_len);
		memcpy(m.key + m.to_len, k->key + m.from_len, rest);
		err = sfs_ns_move(&ns, k->key, k->len, m.key, m.to_len + rest,
				  k->uuid);
	}
	if (!err)
		err = sfs_ns_move(&ns, (const u8 *)from, from_len,
				  (const u8 *)to, to_len, uuid);
	if (!err)
		swap(sbi->ns, ns);
	sfs_ns_clear(&ns);
	kfree(m.key);
	kfree(new_prefix);
	kfree(old_prefix);
	return err;
}

static int sfs_rename(struct mnt_idmap *idmap, struct inode *old_dir,
		      struct dentry *old_dentry, struct inode *new_dir,
		      struct dentry *new_dentry, unsigned int flags)
{
	struct super_block *sb = old_dir->i_sb;
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct inode *inode = d_inode(old_dentry);
	struct inode *target = d_inode(new_dentry);
	struct sfs_inode_info *si = SFS_I(inode);
	char *from = NULL, *to = NULL;
	u32 from_len, to_len;
	int err;

	/* The VFS has seen to RENAME_NOREPLACE. */
	if (flags & ~RENAME_NOREPLACE)
		return -EINVAL;
	err = may_change(sb);
	if (err)
		return err;

	down_write(&sbi->ns_sem);
	from = sfs_path_of(old_dentry, &from_len);
	to = sfs_path_of(new_dentry, &to_len);
	if (IS_ERR(from) || IS_ERR(to)) {
		err = IS_ERR(from) ? PTR_ERR(from) : PTR_ERR(to);
		goto out;
	}
	if (target && S_ISDIR(target->i_mode)) {
		err = sfs_has_entries(sb, to, to_len);
		if (err > 0)
			err = -ENOTEMPTY;
		if (err)
			goto out;
	}
	err = touch_dir(old_dir);
	if (!err && new_dir != old_dir)
		err = touch_dir(new_dir);
	if (err)
		goto out;
	/* The time of the change, and a directory without a unit gets one: it
	 * would be another one at the new path. */
	sfs_mark_dirty(inode, SFS_W_ATTR | (si->implicit ? SFS_W_NEW : 0));
	if (S_ISDIR(inode->i_mode))
		err = move_tree(sb, from, from_len, to, to_len, si->uuid);
	else
		err = sfs_ns_move(&sbi->ns, (const u8 *)from, from_len,
				  (const u8 *)to, to_len, si->uuid);
	if (err)
		goto out;
	si->implicit = false;
	inode_set_ctime_current(inode);
	if (target) {
		inode_set_ctime_current(target);
		if (S_ISDIR(target->i_mode))
			clear_nlink(target);
		else
			drop_nlink(target);
		if (target->i_nlink)
			sfs_mark_dirty(target, SFS_W_ATTR);
	}
	d_move(old_dentry, new_dentry);
out:
	up_write(&sbi->ns_sem);
	if (!IS_ERR(from))
		kfree(from);
	if (!IS_ERR(to))
		kfree(to);
	if (!err)
		names_changed(sb, target && !target->i_nlink ? -1 : 0);
	return err == -EBADMSG ? -EIO : err;
}

const struct inode_operations sfs_dir_inode_ops = {
	.lookup		= sfs_lookup,
	.create		= sfs_create,
	.link		= sfs_link,
	.mkdir		= sfs_mkdir,
	.symlink	= sfs_symlink,
	.unlink		= sfs_unlink,
	.rmdir		= sfs_rmdir,
	.rename		= sfs_rename,
	.setattr	= sfs_setattr,
	.listxattr	= sfs_listxattr,
#ifdef CONFIG_FS_POSIX_ACL
	.get_inode_acl	= sfs_get_acl,
	.set_acl	= sfs_set_acl,
#endif
};

const struct inode_operations sfs_dir_ro_inode_ops = {
	.lookup		= sfs_lookup,
	.listxattr	= sfs_listxattr,
#ifdef CONFIG_FS_POSIX_ACL
	.get_inode_acl	= sfs_get_acl,
#endif
};
