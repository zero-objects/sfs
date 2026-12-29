// SPDX-License-Identifier: GPL-2.0
/*
 * Inodes: from a record, and for something new; the places of the content and
 * how readers go by them while commits change them.
 *
 * The identity of an inode is the uuid of its unit, whatever its names are. What
 * it is follows from the record: with a content stream a file, or a symbolic
 * link if the attributes say so; without one a directory. The type bits of the
 * stored mode are not looked at, so no container can make a device node.
 */
#include "sfs_fs.h"

#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/uuid.h>

#include "sfs_meta.h"

/* ── Geometry and views ─────────────────────────────────────────────────── */

void sfs_geom_put(struct sfs_geom *g)
{
	if (!g || !refcount_dec_and_test(&g->ref))
		return;
	sfs_record_free(&g->rec);
	kfree(g);
}

/* Takes over what `rec` owns if it returns 0. */
static int geom_new(struct sfs_record *rec, struct sfs_geom **out)
{
	struct sfs_geom *g = kzalloc(sizeof(*g), GFP_NOFS);

	if (!g)
		return -ENOMEM;
	refcount_set(&g->ref, 1);
	memcpy(g->uuid, rec->uuid, SFS_UUID_LEN);
	g->fragsize_exp = rec->content.fragsize_exp;
	g->nfrags = rec->content.nfrags;
	g->last_frag_len = rec->content.last_frag_len;
	g->rec = *rec;
	g->frags = g->rec.content.frags;
	memset(rec, 0, sizeof(*rec));
	*out = g;
	return 0;
}

/* The record at `head`, which has to be that of `uuid`. */
static int load_head(struct super_block *sb, u64 head,
		     const u8 uuid[SFS_UUID_LEN], struct sfs_record *rec)
{
	int err = sfs_record_load(&SFS_SB(sb)->crypto, sfs_sb_block_read, sb,
				  head, 1, rec, NULL);

	if (!err && memcmp(rec->uuid, uuid, SFS_UUID_LEN) != 0) {
		sfs_record_free(rec);
		err = -EUCLEAN;
	}
	return err;
}

int sfs_geom_load(struct super_block *sb, u64 head,
		  const u8 uuid[SFS_UUID_LEN], struct sfs_geom **g, u64 *size)
{
	struct sfs_record rec;
	int err;

	*g = NULL;
	*size = 0;
	err = load_head(sb, head, uuid, &rec);
	if (err)
		return err;
	if (rec.content.present) {
		*size = sfs_record_size(&rec);
		err = geom_new(&rec, g);
	}
	sfs_record_free(&rec);
	return err;
}

void sfs_geom_install(struct sfs_inode_info *si, struct sfs_geom *g, bool bad)
{
	struct sfs_geom *old;

	spin_lock(&si->lock);
	old = si->geom;
	si->geom = g;
	si->geom_bad = bad;
	si->replaced = NULL;
	si->nreplaced = 0;
	si->replaced_from = U32_MAX;
	si->c_min = U64_MAX;
	WRITE_ONCE(si->frag_exp, g ? g->fragsize_exp : 0);
	WRITE_ONCE(si->geom_seq, si->geom_seq + 1);
	spin_unlock(&si->lock);
	sfs_geom_put(old);
	wake_up_all(&SFS_SB(si->vfs_inode.i_sb)->w_wait);
}

int sfs_view_get(struct sfs_inode_info *si, struct sfs_view *v)
{
	int err = 0;

	spin_lock(&si->lock);
	v->geom = si->geom;
	v->seq = si->geom_seq;
	v->cut = min(si->min_size, si->c_min);
	if (si->geom_bad)
		err = -EIO;
	else if (v->geom)
		refcount_inc(&v->geom->ref);
	spin_unlock(&si->lock);
	return err;
}

void sfs_view_put(struct sfs_view *v)
{
	sfs_geom_put(v->geom);
	v->geom = NULL;
}

static bool is_replaced(const struct sfs_inode_info *si, u32 frag)
{
	u32 lo = 0, hi = si->nreplaced;

	if (frag >= si->replaced_from)
		return true;
	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (si->replaced[mid].frag == frag)
			return true;
		if (si->replaced[mid].frag < frag)
			lo = mid + 1;
		else
			hi = mid;
	}
	return false;
}

bool sfs_view_stands(struct sfs_inode_info *si, const struct sfs_view *v,
		     u32 frag)
{
	bool stands;

	spin_lock(&si->lock);
	stands = si->geom_seq == v->seq && !is_replaced(si, frag);
	spin_unlock(&si->lock);
	return stands;
}

void sfs_view_wait(struct sfs_inode_info *si, const struct sfs_view *v)
{
	wait_event(SFS_SB(si->vfs_inode.i_sb)->w_wait,
		   READ_ONCE(si->geom_seq) != v->seq);
}

/* ── Filling an inode ───────────────────────────────────────────────────── */

void sfs_inode_init_info(struct sfs_inode_info *si)
{
	memset(si->uuid, 0, SFS_UUID_LEN);
	spin_lock_init(&si->lock);
	si->geom = NULL;
	si->geom_bad = false;
	si->geom_seq = 0;
	si->replaced = NULL;
	si->nreplaced = 0;
	si->replaced_from = U32_MAX;
	si->min_size = U64_MAX;
	si->c_min = U64_MAX;
	memset(&si->l_new, 0, sizeof(si->l_new));
	si->l_all = false;
	xa_init(&si->l_known);
	INIT_LIST_HEAD(&si->w_list);
	si->w_state = 0;
	si->w_keep_exp = false;
	si->disk_size = 0;
	si->log_end = 0;
	si->log_round = 0;
	xa_init(&si->w_frag_ts);
	si->w_date = 0;
	si->frag_exp = 0;
	si->implicit = false;
	mutex_init(&si->xattr_lock);
	si->xattr_sec = NULL;
	si->xattr_sec_len = 0;
	si->wal = NULL;
}

void sfs_set_aops(struct inode *inode, const struct sfs_geom *g)
{
	struct address_space *mapping = inode->i_mapping;
	struct sfs_sb_info *sbi = SFS_SB(inode->i_sb);
	bool direct = !sbi->w_enabled && !SFS_I(inode)->wal;
	u16 suite = sbi->hdr.content_cipher;
	u32 i;

	/* mpage knows only blocks that hold the bytes of the file. */
	for (i = 0; g && i < g->nfrags; i++) {
		const struct sfs_frag *f = &g->frags[i];

		if (sfs_frag_is_hole(f))
			continue;
		suite = f->suite;
		if (suite != SFS_CIPHER_NONE || f->addr % SFS_BASE_BLOCK)
			direct = false;
		if (!direct)
			break;
	}
	if (SFS_I(inode)->wal)
		mapping->a_ops = &sfs_aops;
	else if (suite != SFS_CIPHER_NONE)
		mapping->a_ops = &sfs_aops_par;
	else
		mapping->a_ops = direct ? &sfs_aops_none : &sfs_aops;

	/* The other two map a fragment to folios of one page each. */
	if (mapping->a_ops == &sfs_aops)
		mapping_set_large_folios(mapping);
	/* A commit reads folios without their lock while they are under
	 * writeback. */
	if (sbi->w_enabled)
		mapping_set_stable_writes(mapping);
}

static void set_ops(struct inode *inode)
{
	bool rw = SFS_SB(inode->i_sb)->w_enabled;

	switch (inode->i_mode & S_IFMT) {
	case S_IFREG:
		inode->i_op = rw ? &sfs_file_inode_ops : &sfs_file_ro_inode_ops;
		inode->i_fop = rw ? &sfs_file_ops : &sfs_file_ro_ops;
		break;
	case S_IFDIR:
		inode->i_op = rw ? &sfs_dir_inode_ops : &sfs_dir_ro_inode_ops;
		inode->i_fop = &sfs_dir_ops;
		break;
	case S_IFLNK:
		inode->i_op = &sfs_symlink_inode_ops;
		break;
	}
}

static void apply_attr(struct inode *inode, const struct sfs_attr *at)
{
	inode->i_mode = (inode->i_mode & S_IFMT) | (at->mode & 07777);
	i_uid_write(inode, at->uid);
	i_gid_write(inode, at->gid);
	inode_set_atime(inode, at->atime, at->atime_nsec);
	inode_set_mtime(inode, at->mtime, at->mtime_nsec);
	inode_set_ctime(inode, at->ctime, at->ctime_nsec);
}

/* The entries of a directory changed at this time: also its own times, unless
 * they are from later. */
static void apply_entries_changed(struct inode *inode, s64 secs, u32 nsec)
{
	struct timespec64 ts = { .tv_sec = secs, .tv_nsec = nsec };
	struct timespec64 ctime = inode_get_ctime(inode);

	if (timespec64_compare(&ts, &ctime) > 0) {
		inode_set_mtime_to_ts(inode, ts);
		inode_set_ctime_to_ts(inode, ts);
	}
}

static void apply_pending_time(struct inode *inode)
{
	const struct sfs_ns_time *t =
		sfs_ns_time_of(&SFS_SB(inode->i_sb)->ns, SFS_I(inode)->uuid);

	if (t)
		apply_entries_changed(inode, t->secs, t->nsec);
}

/* Attributes, extended ones and the kind that the metadata names. A unit without
 * any, or with bytes another program stored there, keeps the defaults. */
static int read_attr(struct inode *inode, const struct sfs_record *rec,
		     u32 *kind)
{
	struct sfs_inode_info *si = SFS_I(inode);
	u32 blob_len = 0, sec_len = 0;
	const u8 *sec = NULL;
	struct sfs_attr at;
	u8 *blob = NULL;
	int err;

	*kind = SFS_ATTR_KIND_FILE;
	err = sfs_meta_open_stream(&SFS_SB(inode->i_sb)->crypto,
				   sfs_sb_block_read, inode->i_sb, rec, &blob,
				   &blob_len);
	if (err)
		return err == -ENOENT ? 0 : err;
	if (sfs_attr_parse(blob, blob_len, &at, kind) == 0) {
		apply_attr(inode, &at);
		if (sfs_xattr_section_bytes(blob, blob_len, &sec, &sec_len) == 0
		    && sec_len) {
			si->xattr_sec = kvmemdup(sec, sec_len, GFP_NOFS);
			if (!si->xattr_sec)
				err = -ENOMEM;
			else
				si->xattr_sec_len = sec_len;
		}
	} else {
		*kind = SFS_ATTR_KIND_FILE;
	}
	sfs_free(blob);
	return err;
}

/* The target of a symbolic link is its content. */
static int read_target(struct inode *inode, const struct sfs_geom *g, u64 size)
{
	u32 i, fragsize = 1u << g->fragsize_exp;
	char *target;
	int err = 0;

	if (size == 0 || size >= PATH_MAX)
		return -EUCLEAN;
	target = kzalloc(size + 1, GFP_NOFS);
	if (!target)
		return -ENOMEM;
	for (i = 0; i < g->nfrags && !err; i++) {
		u64 off = (u64)i * fragsize;

		if (off < size)
			err = sfs_read_old_frag(inode->i_sb, g, i, U64_MAX,
						target + off,
						min_t(u64, fragsize,
						      size - off));
	}
	sfs_wal_apply(SFS_I(inode)->wal, target, 0, size);
	/* readlink() ends at the first of them. */
	if (!err && strlen(target) != size)
		err = -EUCLEAN;
	if (err) {
		kfree(target);
		return err;
	}
	inode->i_link = target;
	return 0;
}

static void init_defaults(struct inode *inode, umode_t mode)
{
	inode->i_mode = mode;
	set_nlink(inode, 1);
	i_uid_write(inode, 0);
	i_gid_write(inode, 0);
	inode_set_atime(inode, 0, 0);
	inode_set_mtime(inode, 0, 0);
	inode_set_ctime(inode, 0, 0);
}

static void set_size(struct inode *inode, u64 size)
{
	i_size_write(inode, size);
	inode->i_blocks = (size + 511) >> 9;
}

/* Fill the inode from its record. ns_sem held. */
static int read_unit(struct inode *inode, u64 head)
{
	struct sfs_inode_info *si = SFS_I(inode);
	struct super_block *sb = inode->i_sb;
	struct sfs_geom *g = NULL;
	struct sfs_record rec;
	u64 size;
	u32 kind;
	int err;

	err = load_head(sb, head, si->uuid, &rec);
	if (err)
		return err;
	err = -ESTALE;
	if (rec.binding && sfs_binding_count(rec.binding) == 0)
		goto out;	/* removed */

	init_defaults(inode, rec.content.present ? S_IFREG | 0644 :
						   S_IFDIR | 0755);
	err = read_attr(inode, &rec, &kind);
	if (err)
		goto out;
	if (!rec.content.present) {
		if (rec.has_entries_changed)
			apply_entries_changed(inode, rec.ec_secs, rec.ec_nsec);
		apply_pending_time(inode);
		set_ops(inode);
		goto out;
	}

	if (rec.binding)
		set_nlink(inode, sfs_binding_count(rec.binding));
	/* A record does not say when it was written. */
	si->w_date = ktime_get_real_seconds() - 1;
	if (inode_get_ctime(inode).tv_sec > 0)
		si->w_date = min_t(s64, si->w_date,
				   inode_get_ctime(inode).tv_sec);
	size = sfs_record_size(&rec);
	si->disk_size = size;
	/* Writes in the WAL can make it longer. */
	si->wal = sfs_wal_overlay_unit(&SFS_SB(sb)->wal_ov, si->uuid);
	if (si->wal)
		size = max(size, sfs_wal_unit_max_end(si->wal));
	set_size(inode, size);
	err = geom_new(&rec, &g);
	if (err)
		goto out;
	if (kind == SFS_ATTR_KIND_SYMLINK) {
		inode->i_mode = S_IFLNK | (inode->i_mode & 07777);
		err = read_target(inode, g, size);
		sfs_geom_put(g);
	} else {
		sfs_set_aops(inode, g);
		/* A defrag may have done the same a moment ago. */
		sfs_geom_install(si, g, false);
	}
	set_ops(inode);
out:
	sfs_record_free(&rec);
	return err;
}

/* ── Finding an inode ───────────────────────────────────────────────────── */

static int inode_test(struct inode *inode, void *uuid)
{
	return memcmp(SFS_I(inode)->uuid, uuid, SFS_UUID_LEN) == 0;
}

static void set_uuid(struct inode *inode, const u8 uuid[SFS_UUID_LEN])
{
	memcpy(SFS_I(inode)->uuid, uuid, SFS_UUID_LEN);
	/* The number a FUSE mount and readdir give it as well. */
	inode->i_ino = sfs_le64(uuid);
}

static int inode_set(struct inode *inode, void *uuid)
{
	set_uuid(inode, uuid);
	return 0;
}

static int match_nowait(struct inode *inode, sfs_ino_t ino, void *uuid)
{
	return inode->i_ino == ino && inode_test(inode, uuid) && igrab(inode);
}

struct inode *sfs_ilookup(struct super_block *sb, const u8 uuid[SFS_UUID_LEN])
{
	return find_inode_nowait(sb, sfs_le64(uuid), match_nowait,
				 (void *)uuid);
}

int sfs_find_head(struct super_block *sb, u64 root, const u8 uuid[SFS_UUID_LEN],
		  u64 *head)
{
	u8 val[SFS_TRIE_MAX_VAL_LEN];
	u32 len = 0;
	int err;

	err = sfs_trie_lookup(sb, sfs_sb_block_read, &SFS_SB(sb)->crypto, root,
			      uuid, SFS_UUID_LEN, val, &len);
	if (err)
		return err;
	if (len != 8)
		return -EUCLEAN;
	*head = sfs_le64(val);
	return 0;
}

/* Who gets I_NEW takes ns_sem afterwards. So nobody may hold it here, where one
 * waits for another's I_NEW. */
static struct inode *iget_locked_uuid(struct super_block *sb,
				      const u8 uuid[SFS_UUID_LEN])
{
	struct inode *inode = iget5_locked(sb, sfs_le64(uuid), inode_test,
					   inode_set, (void *)uuid);

	return inode ? inode : ERR_PTR(-ENOMEM);
}

static struct inode *iget_done(struct inode *inode, int err)
{
	if (err) {
		iget_failed(inode);
		return ERR_PTR(err == -EBADMSG ? -EIO : err);
	}
	unlock_new_inode(inode);
	return inode;
}

struct inode *sfs_iget(struct super_block *sb, const u8 uuid[SFS_UUID_LEN])
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct inode *inode = iget_locked_uuid(sb, uuid);
	u64 head;
	int err;

	if (IS_ERR(inode) || !sfs_inode_is_new(inode))
		return inode;
	down_read(&sbi->ns_sem);
	err = sfs_find_head(sb, sbi->hdr.id_root, uuid, &head);
	if (!err)
		err = read_unit(inode, head);
	up_read(&sbi->ns_sem);
	if (err && err != -ESTALE && err != -ENOENT)
		pr_err_ratelimited("sfs: unit %*phN: %d\n", SFS_UUID_LEN, uuid,
				   err);
	return iget_done(inode, err);
}

int sfs_implicit_dir(struct super_block *sb, const char *path, u32 len,
		     u8 uuid[SFS_UUID_LEN])
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_record rec;
	bool taken = true;
	u64 head;
	u32 n;
	int err;

	for (n = 0; taken; n++) {
		err = sfs_implicit_uuid(&sbi->crypto, (const u8 *)path, len, n,
					uuid);
		if (!err)
			err = sfs_find_head(sb, sbi->hdr.id_root, uuid, &head);
		if (err)
			return err == -ENOENT ? 0 : err;
		err = load_head(sb, head, uuid, &rec);
		if (err)
			return err;
		taken = rec.binding && sfs_binding_count(rec.binding) != 0;
		sfs_record_free(&rec);
	}
	return 0;
}

struct inode *sfs_iget_implicit(struct super_block *sb,
				const u8 uuid[SFS_UUID_LEN])
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct inode *inode = iget_locked_uuid(sb, uuid);

	if (IS_ERR(inode) || !sfs_inode_is_new(inode))
		return inode;
	SFS_I(inode)->implicit = true;
	init_defaults(inode, S_IFDIR | 0755);
	down_read(&sbi->ns_sem);
	apply_pending_time(inode);
	up_read(&sbi->ns_sem);
	set_ops(inode);
	return iget_done(inode, 0);
}

/* The root has a unit for its attributes only once it was given some. */
static int read_root(struct inode *inode)
{
	struct super_block *sb = inode->i_sb;
	struct sfs_sb_info *sbi = SFS_SB(sb);
	u8 val[SFS_TRIE_MAX_VAL_LEN];
	struct sfs_record rec;
	u32 len = 0, kind;
	u64 head;
	int err;

	init_defaults(inode, S_IFDIR | 0755);
	set_ops(inode);
	err = sfs_trie_lookup(sb, sfs_sb_block_read, &sbi->crypto,
			      sbi->hdr.key_root, (const u8 *)SFS_ROOT_KEY,
			      SFS_ROOT_KEY_LEN, val, &len);
	if (err)
		return err == -ENOENT ? 0 : err;
	if (len != SFS_UUID_LEN)
		return -EUCLEAN;
	err = sfs_find_head(sb, sbi->hdr.id_root, val, &head);
	if (!err)
		err = load_head(sb, head, val, &rec);
	if (err)
		return err == -ENOENT ? -EUCLEAN : err;
	err = read_attr(inode, &rec, &kind);
	if (rec.has_entries_changed)
		apply_entries_changed(inode, rec.ec_secs, rec.ec_nsec);
	sfs_record_free(&rec);
	return err;
}

struct inode *sfs_iget_root(struct super_block *sb)
{
	struct inode *inode = iget_locked_uuid(sb, sfs_root_parent);

	if (IS_ERR(inode) || !sfs_inode_is_new(inode))
		return inode;
	return iget_done(inode, read_root(inode));
}

/* ── New ones ───────────────────────────────────────────────────────────── */

struct inode *sfs_new_inode(struct mnt_idmap *idmap, struct inode *dir,
			    umode_t mode)
{
	struct inode *inode = new_inode(dir->i_sb);
	u8 uuid[SFS_UUID_LEN];
	int err;

	if (!inode)
		return ERR_PTR(-ENOMEM);
	generate_random_uuid(uuid);
	set_uuid(inode, uuid);
	inode_init_owner(idmap, inode, dir, mode);
	simple_inode_init_ts(inode);
	err = sfs_acl_inherit(dir, inode);
	if (err) {
		iput(inode);
		return ERR_PTR(err);
	}
	if (S_ISREG(inode->i_mode))
		sfs_set_aops(inode, NULL);
	set_ops(inode);
	__insert_inode_hash(inode, sfs_le64(uuid));
	sfs_mark_dirty(inode, SFS_W_NEW | SFS_W_ATTR);
	return inode;
}

const struct inode_operations sfs_symlink_inode_ops = {
	.get_link   = simple_get_link,
	.setattr    = sfs_setattr,
	.listxattr  = sfs_listxattr,
};
