// SPDX-License-Identifier: GPL-2.0
/*
 * NFS export. A file handle is the uuid of the unit, and for a connectable one
 * that of the directory it was found in; both stay the same through renames. The
 * way up is the binding in the record: a name and the directory it is in.
 *
 * Two things have no uuid to go by. A directory without a unit (containers from
 * before v14) gets a handle with its path, which is good as long as it has that
 * path and does not exceed the size of a handle. And a unit whose record is from
 * before v14 has no binding: its names are found by a scan of the catalog.
 */
#include "sfs_fs.h"

#include <linux/dcache.h>
#include <linux/exportfs.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "sfs_encode.h"

/* Above the types of exportfs.h. */
#define SFS_FH_PATH	0x81	/* length u16, path */
#define SFS_FH_UNIT	0x82	/* uuid */
#define SFS_FH_PARENT	0x83	/* uuid, uuid of the directory */

#define SFS_FH_UNIT_WORDS	(SFS_UUID_LEN / 4)
#define SFS_FH_PARENT_WORDS	(2 * SFS_UUID_LEN / 4)

static int encode_path(struct inode *inode, u8 *fh, int *max_words)
{
	struct dentry *dentry = d_find_alias(inode);
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);
	int words, type = FILEID_INVALID;
	char *path;
	u32 len;

	if (!dentry)
		return FILEID_INVALID;
	down_read(&sbi->ns_sem);
	path = sfs_path_of(dentry, &len);
	up_read(&sbi->ns_sem);
	dput(dentry);
	if (IS_ERR(path))
		return FILEID_INVALID;
	words = DIV_ROUND_UP(2 + len, 4);
	if (words <= *max_words) {
		memset(fh, 0, words * 4);
		sfs_put16(fh, (u16)len);
		memcpy(fh + 2, path, len);
		type = SFS_FH_PATH;
	}
	*max_words = words;
	kfree(path);
	return type;
}

static int sfs_encode_fh(struct inode *inode, __u32 *fh, int *max_words,
			 struct inode *parent)
{
	int words = SFS_FH_UNIT_WORDS;

	if (READ_ONCE(SFS_I(inode)->implicit))
		return encode_path(inode, (u8 *)fh, max_words);
	if (parent && READ_ONCE(SFS_I(parent)->implicit))
		parent = NULL;
	if (parent)
		words = SFS_FH_PARENT_WORDS;
	if (*max_words < words) {
		*max_words = words;
		return FILEID_INVALID;
	}
	*max_words = words;
	memcpy(fh, SFS_I(inode)->uuid, SFS_UUID_LEN);
	if (!parent)
		return SFS_FH_UNIT;
	memcpy(fh + SFS_FH_UNIT_WORDS, SFS_I(parent)->uuid, SFS_UUID_LEN);
	return SFS_FH_PARENT;
}

static struct dentry *unit_dentry(struct super_block *sb,
				  const u8 uuid[SFS_UUID_LEN])
{
	struct inode *inode = memcmp(uuid, sfs_root_parent, SFS_UUID_LEN) == 0 ?
				      sfs_iget_root(sb) : sfs_iget(sb, uuid);

	if (IS_ERR(inode))
		return PTR_ERR(inode) == -ENOENT ? ERR_PTR(-ESTALE) :
						   ERR_CAST(inode);
	if (!inode->i_nlink) {
		iput(inode);
		return ERR_PTR(-ESTALE);
	}
	return d_obtain_alias(inode);
}

/* The dentry at `path`, one part after the other from the root. */
static struct dentry *walk_path(struct super_block *sb, const char *path,
				u32 len)
{
	struct dentry *at = dget(sb->s_root), *next;
	u32 i = 0, start;

	while (i < len) {
		for (start = ++i; i < len && path[i] != '/'; i++)
			;
		if (i == start)
			break;
		next = sfs_lookup_one_positive(&nop_mnt_idmap, path + start, at,
					       i - start);
		dput(at);
		if (IS_ERR(next))
			return next;
		at = next;
	}
	return at;
}

static struct dentry *sfs_fh_to_dentry(struct super_block *sb, struct fid *fid,
				       int words, int type)
{
	const u8 *fh = (const u8 *)fid;
	u32 len;

	if (type == SFS_FH_PATH) {
		len = words > 0 ? sfs_le16(fh) : 0;
		if (len == 0 || 2 + len > (u32)words * 4 || fh[2] != '/')
			return NULL;
		return walk_path(sb, (const char *)fh + 2, len);
	}
	if ((type != SFS_FH_UNIT && type != SFS_FH_PARENT) ||
	    words < SFS_FH_UNIT_WORDS)
		return NULL;
	return unit_dentry(sb, fh);
}

static struct dentry *sfs_fh_to_parent(struct super_block *sb, struct fid *fid,
				       int words, int type)
{
	if (type != SFS_FH_PARENT || words < SFS_FH_PARENT_WORDS)
		return NULL;
	return unit_dentry(sb, (const u8 *)fid + SFS_UUID_LEN);
}

/* ── The way up ─────────────────────────────────────────────────────────── */

struct key_search {
	const struct sfs_ns *ns;
	const u8 *uuid;
	char *path;		/* the answer, or NULL */
	u32 len;
};

static int key_search_cb(void *ud, const u8 *key, u32 klen, const u8 *val,
			 u32 vlen)
{
	struct key_search *s = ud;

	if (vlen != SFS_UUID_LEN || klen == 0 || key[0] != '/' ||
	    memcmp(val, s->uuid, SFS_UUID_LEN) != 0 ||
	    sfs_ns_is_removed(s->ns, key, klen))
		return 0;
	s->path = kmemdup(key, klen, GFP_NOFS);
	s->len = klen;
	return s->path ? 1 : -ENOMEM;
}

/* The directory of the path of unit `uuid`, found in the overlay or, if `scan`,
 * by a scan of the catalog. 1: found, *implicit: it has no unit. ns_sem held. */
static int parent_by_path(struct super_block *sb, const u8 uuid[SFS_UUID_LEN],
			  bool scan, u8 parent[SFS_UUID_LEN], bool *implicit)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct key_search s = { .ns = &sbi->ns, .uuid = uuid };
	int r = 0;
	u32 i;

	for (i = 0; r == 0 && i < sbi->ns.added_n; i++) {
		const struct sfs_ns_key *k = &sbi->ns.added[i];

		r = key_search_cb(&s, k->key, k->len, k->uuid, SFS_UUID_LEN);
	}
	if (r == 0 && scan)
		r = sfs_trie_scan(sb, sfs_sb_block_read, &sbi->crypto,
				  sbi->hdr.key_root, (const u8 *)"/", 1,
				  key_search_cb, &s);
	if (r <= 0)
		return r;
	while (s.len && s.path[s.len - 1] != '/')
		s.len--;
	if (s.len <= 1) {
		memcpy(parent, sfs_root_parent, SFS_UUID_LEN);
	} else {
		r = sfs_find_key(sb, s.path, --s.len, parent);
		if (r == -ENOENT) {
			*implicit = true;
			r = sfs_implicit_dir(sb, s.path, s.len, parent);
		}
		r = r ? r : 1;
	}
	kfree(s.path);
	return r;
}

static struct dentry *sfs_get_parent(struct dentry *child)
{
	struct super_block *sb = child->d_sb;
	struct sfs_sb_info *sbi = SFS_SB(sb);
	const u8 *uuid = SFS_I(d_inode(child))->uuid;
	u8 parent[SFS_UUID_LEN];
	struct sfs_record rec;
	struct sfs_name name;
	struct inode *inode;
	bool implicit = false;
	u64 head;
	int r;

	down_read(&sbi->ns_sem);
	r = parent_by_path(sb, uuid, false, parent, &implicit);
	if (r == 0)
		r = sfs_find_head(sb, sbi->hdr.id_root, uuid, &head);
	else
		goto out;
	if (!r)
		r = sfs_record_load(&sbi->crypto, sfs_sb_block_read, sb, head,
				    1, &rec, NULL);
	if (r)
		goto out;
	if (rec.binding && sfs_binding_count(rec.binding)) {
		r = sfs_binding_name(rec.binding, 0, &name);
		if (!r) {
			memcpy(parent, name.parent, SFS_UUID_LEN);
			r = 1;
		}
	} else if (!rec.binding) {
		r = parent_by_path(sb, uuid, true, parent, &implicit);
	}
	sfs_record_free(&rec);
out:
	up_read(&sbi->ns_sem);
	if (r <= 0)
		return ERR_PTR(r && r != -ENOENT ? r : -ESTALE);
	if (!implicit)
		return unit_dentry(sb, parent);
	inode = sfs_iget_implicit(sb, parent);
	return IS_ERR(inode) ? ERR_CAST(inode) : d_obtain_alias(inode);
}

const struct export_operations sfs_export_ops = {
	.encode_fh    = sfs_encode_fh,
	.fh_to_dentry = sfs_fh_to_dentry,
	.fh_to_parent = sfs_fh_to_parent,
	.get_parent   = sfs_get_parent,
};
