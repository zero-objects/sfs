// SPDX-License-Identifier: GPL-2.0
/*
 * readdir. The entries of a directory are the keys that begin with its path and
 * a '/', up to the next '/'. An open directory takes them all at its beginning,
 * so what is made or removed meanwhile does not move the others.
 *
 * The position of an entry is a hash of its name. It stays the same whatever
 * else changes in the directory, also for the next open: an NFS server opens it
 * for every call and goes on at a position from before.
 */
#include "sfs_fs.h"

#include <linux/dcache.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/xxhash.h>

struct dir_entry {
	u64 pos;		/* 2 and more; ascending */
	u64 ino;
	u32 name, len;		/* in dir_list.names */
	bool key;		/* the entry has a key, ino is from there */
	bool dir;		/* there are keys below it */
};

struct dir_list {
	struct dir_entry *v;
	u32 n, cap;
	char *names;
	u32 names_len, names_cap;
	/* While the list is made. */
	struct super_block *sb;
	const struct sfs_ns *ns;
	u32 prefix_len;
};

static void list_free(struct dir_list *l)
{
	if (!l)
		return;
	kvfree(l->v);
	kvfree(l->names);
	kfree(l);
}

/* A buffer of twice the size with the first `used` bytes, or NULL. */
static void *grown(void *old, size_t used, size_t size)
{
	void *new = kvmalloc(size, GFP_KERNEL);

	if (new && old)
		memcpy(new, old, used);
	if (new)
		kvfree(old);
	return new;
}

static int entry_add(struct dir_list *l, const u8 *name, u32 len, u64 ino,
		    bool key, bool dir)
{
	struct dir_entry *e;

	/* Nobody could ask for one that long. */
	if (len == 0 || len > NAME_MAX)
		return 0;
	if (l->n == l->cap) {
		u32 cap = l->cap ? l->cap * 2 : 64;

		e = grown(l->v, l->n * sizeof(*e), cap * sizeof(*e));
		if (!e)
			return -ENOMEM;
		l->v = e;
		l->cap = cap;
	}
	if (l->names_cap - l->names_len < len) {
		u32 cap = max(l->names_cap * 2, 4096u);
		char *names = grown(l->names, l->names_len, cap);

		if (!names)
			return -ENOMEM;
		l->names = names;
		l->names_cap = cap;
	}
	memcpy(l->names + l->names_len, name, len);
	e = &l->v[l->n++];
	e->pos = 2 + (xxh64(name, len, 0) >> 2);
	e->ino = ino;
	e->name = l->names_len;
	e->len = len;
	e->key = key;
	e->dir = dir;
	l->names_len += len;
	return 0;
}

static int list_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct dir_list *l = ud;
	const u8 *name = key + l->prefix_len;
	u32 len = klen - l->prefix_len;

	if (!val)
		return entry_add(l, name, len - 1, 0, false, true);
	/* Gone, or the overlay has it again. */
	if (sfs_ns_lookup(l->ns, key, klen, NULL) != SFS_NS_NONE)
		return 0;
	if (vlen != SFS_UUID_LEN)
		return -EUCLEAN;
	return entry_add(l, name, len, sfs_le64(val), true, false);
}

/* What waits for a commit. */
static int list_pending(struct dir_list *l, const char *prefix)
{
	u32 i = sfs_ns_added_lower_bound(l->ns, (const u8 *)prefix,
					 l->prefix_len);
	const struct sfs_ns_key *k;
	int err = 0;

	for (; !err && (k = sfs_ns_added_at(l->ns, i)) != NULL; i++) {
		const u8 *name = k->key + l->prefix_len, *slash;
		u32 len = k->len - l->prefix_len;

		if (k->len < l->prefix_len ||
		    memcmp(k->key, prefix, l->prefix_len) != 0)
			break;
		slash = memchr(name, '/', len);
		if (!slash)
			err = entry_add(l, name, len, sfs_le64(k->uuid), true,
				       false);
		else if (!l->n || !l->v[l->n - 1].dir ||
			 l->v[l->n - 1].len != slash - name ||
			 memcmp(l->names + l->v[l->n - 1].name, name,
				slash - name) != 0)
			err = entry_add(l, name, slash - name, 0, false, true);
	}
	return err;
}

static int entry_cmp(const void *pa, const void *pb, const void *names)
{
	const struct dir_entry *a = pa, *b = pb;

	if (a->pos != b->pos)
		return a->pos < b->pos ? -1 : 1;
	return sfs_key_cmp((const u8 *)names + a->name, a->len,
			   (const u8 *)names + b->name, b->len);
}

/* An entry that has only keys below it: is one of them still there, and which
 * number does the directory have? 1, 0 or an error. */
static int implicit_entry(struct dir_list *l, const char *prefix,
			  struct dir_entry *e)
{
	u8 uuid[SFS_UUID_LEN];
	u32 len = l->prefix_len + e->len;
	char *path = kmalloc(len + 1, GFP_KERNEL);
	int r;

	if (!path)
		return -ENOMEM;
	memcpy(path, prefix, l->prefix_len);
	memcpy(path + l->prefix_len, l->names + e->name, e->len);
	path[len] = '\0';
	r = sfs_has_entries(l->sb, path, len);
	if (r > 0) {
		int err = sfs_implicit_dir(l->sb, path, len, uuid);

		if (err)
			r = err;
		else
			e->ino = sfs_le64(uuid);
	}
	kfree(path);
	return r;
}

/* Sort, and make one entry of what has the same name. */
static int list_finish(struct dir_list *l, const char *prefix)
{
	u32 i, k, n = 0;
	int r;

	sort_r(l->v, l->n, sizeof(*l->v), entry_cmp, NULL, l->names);
	for (i = 0; i < l->n; i = k) {
		struct dir_entry e = l->v[i];

		for (k = i + 1; k < l->n && l->v[k].len == e.len &&
		     memcmp(l->names + l->v[k].name, l->names + e.name,
			    e.len) == 0; k++) {
			if (l->v[k].key)
				e.ino = l->v[k].ino;
			e.key |= l->v[k].key;
			e.dir |= l->v[k].dir;
		}
		if (!e.key) {
			r = implicit_entry(l, prefix, &e);
			if (r < 0)
				return r;
			if (r == 0)
				continue;
		}
		if (n && e.pos <= l->v[n - 1].pos)
			e.pos = l->v[n - 1].pos + 1;
		l->v[n++] = e;
	}
	l->n = n;
	return 0;
}

static struct dir_list *list_make(struct dentry *dentry)
{
	struct super_block *sb = dentry->d_sb;
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct dir_list *l = kzalloc(sizeof(*l), GFP_KERNEL);
	char *prefix;
	u32 len;
	int err;

	if (!l)
		return ERR_PTR(-ENOMEM);
	down_read(&sbi->ns_sem);
	prefix = sfs_path_of(dentry, &len);
	if (IS_ERR(prefix)) {
		err = PTR_ERR(prefix);
		goto out;
	}
	if (len > 1)
		prefix[len++] = '/';	/* there is room: sfs_path_of() */
	l->sb = sb;
	l->ns = &sbi->ns;
	l->prefix_len = len;
	err = sfs_trie_list(sb, sfs_sb_block_read, &sbi->crypto,
			    sbi->hdr.key_root, (const u8 *)prefix, len, list_cb,
			    l);
	if (!err)
		err = list_pending(l, prefix);
	if (!err)
		err = list_finish(l, prefix);
	kfree(prefix);
out:
	up_read(&sbi->ns_sem);
	if (err) {
		list_free(l);
		return ERR_PTR(err == -EBADMSG ? -EIO : err);
	}
	return l;
}

static int sfs_readdir(struct file *file, struct dir_context *ctx)
{
	struct dir_list *l = file->private_data;
	u32 lo = 0, hi;

	if (ctx->pos == 0 || !l) {
		file->private_data = NULL;
		list_free(l);
		if (IS_DEADDIR(file_inode(file)))
			return -ENOENT;
		l = list_make(file_dentry(file));
		if (IS_ERR(l))
			return PTR_ERR(l);
		file->private_data = l;
	}
	if (!dir_emit_dots(file, ctx))
		return 0;
	for (hi = l->n; lo < hi; ) {
		u32 mid = lo + (hi - lo) / 2;

		if (l->v[mid].pos < (u64)ctx->pos)
			lo = mid + 1;
		else
			hi = mid;
	}
	for (; lo < l->n; lo++) {
		const struct dir_entry *e = &l->v[lo];

		ctx->pos = e->pos;
		/* What an entry with a key is, only its record says. */
		if (!dir_emit(ctx, l->names + e->name, e->len, e->ino,
			      e->dir ? DT_DIR : DT_UNKNOWN))
			return 0;
	}
	ctx->pos = S64_MAX;
	return 0;
}

static int sfs_dir_release(struct inode *inode, struct file *file)
{
	list_free(file->private_data);
	return 0;
}

/* Positions are hashes, no byte offsets. */
static loff_t sfs_dir_llseek(struct file *file, loff_t offset, int whence)
{
	return generic_file_llseek_size(file, offset, whence, S64_MAX, S64_MAX);
}

const struct file_operations sfs_dir_ops = {
	.llseek		= sfs_dir_llseek,
	.read		= generic_read_dir,
	.iterate_shared	= sfs_readdir,
	.release	= sfs_dir_release,
	.fsync		= sfs_fsync,
	.unlocked_ioctl	= sfs_fs_ioctl,
	.compat_ioctl	= sfs_fs_ioctl,
};
