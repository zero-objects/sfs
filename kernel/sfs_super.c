// SPDX-License-Identifier: GPL-2.0
/*
 * Mount and unmount, options, the module.
 *
 * A mount takes containers of format v14. One of v12 or v13 is refused as it is;
 * `sfs upgrade` converts it. A sealed archive (sfs pack) has an index instead of
 * catalogs and is for the user space tools.
 *
 * Without write access asked for, or without the key a signed container needs, a
 * mount only reads. What a commit that never finished has overwritten is put
 * back before anything is read; a mount that must not write refuses a container
 * where that is due.
 */
#include "sfs_fs.h"

#include <linux/blkdev.h>
#include <linux/dcache.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/hex.h>
#include <linux/key.h>
#include <linux/module.h>
#include <linux/pagemap.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <keys/user-type.h>

#include "sfs_ed25519.h"
#include "sfs_keyring.h"

/* The root key of test containers (PHASE1_KEY, 32 times this). Everybody knows
 * it, so it is used only when it is asked for. */
#define SFS_TEST_KEY_BYTE 0x42

/* The index of a sealed archive begins with this (archive.rs). */
static const u8 sealed_magic[8] = { 's', 'f', 's', 'x', 0, 'i', '1', 0 };

struct kmem_cache *sfs_inode_cachep;
struct workqueue_struct *sfs_read_wq;
struct workqueue_struct *sfs_commit_wq;

/* ── Options ────────────────────────────────────────────────────────────── */

struct sfs_mount_opts {
	u8 root_key[32];
	bool have_key;
	u8 sign_seed[32];		/* Ed25519 (RFC 8032) */
	bool have_sign_key;
	char *key_desc, *sign_key_desc;	/* keys of type "user" */
	bool evict_off;
	bool insecure_test_key;
};

enum sfs_param {
	Opt_key, Opt_sign_key, Opt_keyid, Opt_sign_keyid, Opt_evict,
	Opt_insecure_test_key,
};

static const struct fs_parameter_spec sfs_fs_parameters[] = {
	fsparam_string("key", Opt_key),
	fsparam_string("sign_key", Opt_sign_key),
	fsparam_string("keyid", Opt_keyid),
	fsparam_string("sign_keyid", Opt_sign_keyid),
	fsparam_string("evict", Opt_evict),
	fsparam_flag("insecure_test_key", Opt_insecure_test_key),
	{}
};

static int take_hex(struct fs_context *fc, const char *name, const char *hex,
		    u8 out[32], bool *have)
{
	if (strlen(hex) != 64 || hex2bin(out, hex, 32))
		return invalf(fc, "sfs: %s= has to be 64 hex digits", name);
	*have = true;
	return 0;
}

static int take_desc(struct fs_context *fc, const char *name,
		     struct fs_parameter *param, char **out)
{
	if (!param->string[0])
		return invalf(fc, "sfs: %s= needs the description of a key",
			      name);
	kfree(*out);
	*out = param->string;
	param->string = NULL;
	return 0;
}

static int sfs_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct sfs_mount_opts *o = fc->fs_private;
	struct fs_parse_result result;
	int opt = fs_parse(fc, sfs_fs_parameters, param, &result);

	if (opt < 0)
		return opt;
	switch (opt) {
	case Opt_key:
		return take_hex(fc, "key", param->string, o->root_key,
				&o->have_key);
	case Opt_sign_key:
		return take_hex(fc, "sign_key", param->string, o->sign_seed,
				&o->have_sign_key);
	case Opt_keyid:
		return take_desc(fc, "keyid", param, &o->key_desc);
	case Opt_sign_keyid:
		return take_desc(fc, "sign_keyid", param, &o->sign_key_desc);
	case Opt_evict:
		if (strcmp(param->string, "auto") == 0)
			o->evict_off = false;
		else if (strcmp(param->string, "off") == 0)
			o->evict_off = true;
		else
			return invalf(fc, "sfs: evict= is auto or off");
		return 0;
	case Opt_insecure_test_key:
		o->insecure_test_key = true;
		return 0;
	}
	return -EINVAL;
}

/*
 * The 32 bytes of a key of type "user" in the keyrings of the process that
 * mounts. So the key is in no mount option:
 *   keyctl padd user sfs:vol @s < key; mount -t sfs -o keyid=sfs:vol …
 */
static int key_from_keyring(struct fs_context *fc, const char *desc, u8 out[32])
{
#ifdef CONFIG_KEYS
	const struct user_key_payload *upl;
	struct key *key = request_key(&key_type_user, desc, NULL);
	int err = 0;

	if (IS_ERR(key))
		return invalf(fc, "sfs: no user key '%s' (%ld)", desc,
			      PTR_ERR(key));
	down_read(&key->sem);
	upl = user_key_payload_locked(key);
	if (upl && upl->datalen == 32)
		memcpy(out, upl->data, 32);
	else
		err = invalf(fc, "sfs: key '%s' has not 32 bytes", desc);
	up_read(&key->sem);
	key_put(key);
	return err;
#else
	return invalf(fc, "sfs: this kernel has no keyrings");
#endif
}

static int find_keys(struct super_block *sb, struct fs_context *fc,
		     u8 root_key[32])
{
	struct sfs_mount_opts *o = fc->fs_private;
	int err;

	if (!o->have_key && o->key_desc) {
		err = key_from_keyring(fc, o->key_desc, o->root_key);
		if (err)
			return err;
		o->have_key = true;
	}
	if (!o->have_sign_key && o->sign_key_desc) {
		err = key_from_keyring(fc, o->sign_key_desc, o->sign_seed);
		if (err)
			return err;
		o->have_sign_key = true;
	}
	if (o->have_key) {
		memcpy(root_key, o->root_key, 32);
		return 0;
	}
	if (!o->insecure_test_key)
		return invalf(fc, "sfs: no key: key=, keyid= (or insecure_test_key for a test)");
	memset(root_key, SFS_TEST_KEY_BYTE, 32);
	SFS_SB(sb)->insecure_test_key = true;
	return 0;
}

/* ── Superblock operations ──────────────────────────────────────────────── */

static struct inode *sfs_alloc_inode(struct super_block *sb)
{
	struct sfs_inode_info *si = alloc_inode_sb(sb, sfs_inode_cachep,
						   GFP_KERNEL);

	if (!si)
		return NULL;
	sfs_inode_init_info(si);
	return &si->vfs_inode;
}

/* Runs after a grace period, maybe after the unmount: no SFS_SB() here. */
static void sfs_free_inode(struct inode *inode)
{
	struct sfs_inode_info *si = SFS_I(inode);

	if (S_ISLNK(inode->i_mode))
		kfree(inode->i_link);
	sfs_geom_put(si->geom);
	kvfree(si->xattr_sec);
	kmem_cache_free(sfs_inode_cachep, si);
}

static void sfs_evict_inode(struct inode *inode)
{
	truncate_inode_pages_final(&inode->i_data);
	clear_inode(inode);
	/* free_inode is too late: it runs in a softirq, and a commit takes this
	 * lock with softirqs on. */
	xa_destroy(&SFS_I(inode)->w_frag_ts);
	xa_destroy(&SFS_I(inode)->l_known);
	sfs_log_forget(SFS_I(inode), false);
}

static int sfs_sync_fs(struct super_block *sb, int wait)
{
	return wait ? sfs_commit(sb) : 0;
}

/* What is left of a mount, or of one that failed half-way. */
static void free_sbi(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);

	sfs_ns_clear(&sbi->ns);
	sfs_falloc_destroy(&sbi->w_falloc);
	sfs_wal_overlay_free(&sbi->wal_ov);
	xa_destroy(&sbi->sig_cache);
	sfs_sign_buf_free(sbi->wset);
	sfs_sign_buf_free(sbi->wset_blob);
	sfs_ed25519_key_wipe(&sbi->sign_key);
	sfs_kcrypto_teardown(&sbi->crypto);
	memzero_explicit(&sbi->crypto, sizeof(sbi->crypto));
	if (sbi->w_wq)
		destroy_workqueue(sbi->w_wq);
	kfree(sbi);
	sb->s_fs_info = NULL;
}

static void sfs_put_super(struct super_block *sb)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_inode_info *si, *tmp;
	bool could_write = sbi->w_enabled;
	LIST_HEAD(left);

	cancel_delayed_work_sync(&sbi->w_work);
	/* The last commit was that of sync_fs. If it failed, there are inodes
	 * left; iput() would try once more to write them. */
	WRITE_ONCE(sbi->w_enabled, false);
	spin_lock(&sbi->w_lock);
	list_splice_init(&sbi->w_dirty, &left);
	spin_unlock(&sbi->w_lock);
	if (!list_empty(&left) || !sfs_ns_empty(&sbi->ns))
		pr_err("sfs: %s: unmounted with changes that could not be written\n",
		       sb->s_id);
	list_for_each_entry_safe(si, tmp, &left, w_list) {
		list_del_init(&si->w_list);
		truncate_inode_pages(&si->vfs_inode.i_data, 0);
		iput(&si->vfs_inode);
	}
	flush_workqueue(sfs_commit_wq);
	if (could_write)
		sfs_save_space(sb);
	free_sbi(sb);
}

static int sfs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	u64 id = huge_encode_dev(sb->s_bdev->bd_dev);

	buf->f_type = SFS_SUPER_MAGIC;
	buf->f_bsize = SFS_BASE_BLOCK;
	buf->f_namelen = NAME_MAX;
	buf->f_blocks = bdev_nr_bytes(sb->s_bdev) >> 12;
	buf->f_bfree = buf->f_bavail = sfs_free_bytes(sb) >> 12;
	buf->f_fsid = u64_to_fsid(id);
	return 0;
}

static int sfs_show_options(struct seq_file *m, struct dentry *root)
{
	struct sfs_sb_info *sbi = SFS_SB(root->d_sb);

	/* No key is shown, but that it is no secret one is. */
	if (sbi->insecure_test_key)
		seq_puts(m, ",insecure_test_key");
	if (!sbi->evict_auto)
		seq_puts(m, ",evict=off");
	return 0;
}

static const struct super_operations sfs_super_ops = {
	.alloc_inode	= sfs_alloc_inode,
	.free_inode	= sfs_free_inode,
	.evict_inode	= sfs_evict_inode,
	.statfs		= sfs_statfs,
	.sync_fs	= sfs_sync_fs,
	.put_super	= sfs_put_super,
	.show_options	= sfs_show_options,
};

/* ── Mount ──────────────────────────────────────────────────────────────── */

/* A record at one address stays the same while it is in use, so one check of its
 * signature is enough. Blocks that were given back hold records this mount wrote
 * and signed. */
static int sig_cached(void *priv, u64 addr)
{
	return xa_load(priv, addr >> 12) != NULL;
}

static int sig_cache_put(void *priv, u64 addr)
{
	return xa_err(xa_store(priv, addr >> 12, xa_mk_value(1), GFP_NOFS));
}

static int sha512_fn(void *priv, const u8 *p1, u32 l1, const u8 *p2, u32 l2,
		     const u8 *p3, u32 l3, u8 out[64])
{
	return sfs_kcrypto_backend.sha512(p1, l1, p2, l2, p3, l3, out);
}

/*
 * A sealed archive has the header of v12, and `sfs upgrade` does not take it.
 * Its index begins anywhere, not at a block. The header is not authenticated
 * here; this decides about the message only. `buf` holds two blocks.
 */
static bool is_sealed_archive(struct super_block *sb,
			      const struct sfs_header *hdr, u8 *buf)
{
	u64 at = round_down(hdr->key_root, SFS_BASE_BLOCK);
	u32 off = hdr->key_root - at;

	if (hdr->format_version != SFS_FORMAT_VERSION_V12 || !hdr->key_root ||
	    sfs_sb_block_read(sb, at, buf))
		return false;
	if (off > SFS_BASE_BLOCK - sizeof(sealed_magic) &&
	    sfs_sb_block_read(sb, at + SFS_BASE_BLOCK, buf + SFS_BASE_BLOCK))
		return false;
	return memcmp(buf + off, sealed_magic, sizeof(sealed_magic)) == 0;
}

static int read_header(struct super_block *sb, struct fs_context *fc,
		       const u8 root_key[32])
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	u8 *slots = kvmalloc(2 * SFS_BASE_BLOCK, GFP_KERNEL);
	int err;

	if (!slots)
		return -ENOMEM;
	err = sfs_sb_block_read(sb, 0, slots);
	if (!err)
		err = sfs_sb_block_read(sb, SFS_BASE_BLOCK,
					slots + SFS_BASE_BLOCK);
	if (err) {
		errorf(fc, "sfs: the header cannot be read");
		goto out;
	}
	err = sfs_header_parse(&sfs_kcrypto_backend, root_key, slots,
			       slots + SFS_BASE_BLOCK, &sbi->hdr,
			       sbi->hdr_body);
	if (err == -EPROTONOSUPPORT &&
	    is_sealed_archive(sb, &sbi->hdr, slots)) {
		errorf(fc, "sfs: a sealed archive cannot be mounted by the kernel; use sfs-mount or sfs unpack");
		err = -EOPNOTSUPP;
	} else if (err == -EPROTONOSUPPORT) {
		if (sfs_header_upgradable(sbi->hdr.format_version))
			errorf(fc, "sfs: container of format v%u: this driver takes v%u, `sfs upgrade` converts it",
			       sbi->hdr.format_version, SFS_FORMAT_VERSION);
		else
			errorf(fc, "sfs: container of format v%u is not supported",
			       sbi->hdr.format_version);
	} else if (err) {
		errorf(fc, "sfs: no sfs container, a damaged header, or the wrong key");
		/* What mount(8) says for these: "wrong fs type, bad option,
		 * bad superblock". */
		err = -EINVAL;
	}
	sbi->hdr_slot = memcmp(slots, sbi->hdr_body, SFS_HEADER_BODY_LEN) != 0;
out:
	kvfree(slots);
	return err;
}

static int open_crypto(struct super_block *sb, struct fs_context *fc,
		       const u8 root_key[32])
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_crypto *c = &sbi->crypto;
	int err;

	err = sfs_crypto_init(c, &sfs_kcrypto_backend, root_key,
			      sbi->hdr.cipher, sbi->hdr.content_cipher,
			      sbi->hdr.key_epoch);
	if (!err && sbi->hdr.content_cipher == SFS_CIPHER_XTS)
		err = sfs_kcrypto_selftest();
	if (err) {
		errorf(fc, "sfs: the ciphers of this container do not work here (%d)",
		       err);
		return err;
	}
	err = sfs_keyring_load(c, &sbi->hdr, sfs_sb_block_read, sb);
	if (err) {
		errorf(fc, "sfs: the key ring cannot be read (%d)", err);
		return err;
	}
	err = sfs_kcrypto_setup(c);
	if (err)
		return err;
	err = sfs_sign_ctx_init(c, &sbi->hdr, sbi->hdr_body, sfs_sb_block_read,
				sb, &sbi->wset, &sbi->wset_blob);
	if (err) {
		errorf(fc, "sfs: the list of writers is missing or not valid (%d)",
		       err);
		return err;
	}
	if (c->sign_mode != SFS_SIGN_UNSIGNED) {
		c->sig_cached = sig_cached;
		c->sig_cache_put = sig_cache_put;
		c->sig_cache_priv = &sbi->sig_cache;
	}
	return 0;
}

/* May this mount write to a signed container? */
static bool may_sign(struct super_block *sb, const struct sfs_mount_opts *o)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	struct sfs_crypto *c = &sbi->crypto;
	bool known;

	if (c->sign_mode == SFS_SIGN_UNSIGNED)
		return true;
	if (!o->have_sign_key) {
		pr_warn("sfs: %s: signed container without sign_key=, read-only\n",
			sb->s_id);
		return false;
	}
	if (sfs_ed25519_expand(sha512_fn, NULL, o->sign_seed, &sbi->sign_key))
		return false;
	known = c->sign_mode == SFS_SIGN_SIGNED ?
			memcmp(sbi->sign_key.pub, c->writer_pubkey, 32) == 0 :
			sfs_wset_contains(sbi->wset, sbi->sign_key.pub);
	if (!known) {
		pr_warn("sfs: %s: sign_key= is no writer of this container, read-only\n",
			sb->s_id);
		sfs_ed25519_key_wipe(&sbi->sign_key);
		return false;
	}
	c->sign_key = &sbi->sign_key;
	return true;
}

static int open_container(struct super_block *sb, struct fs_context *fc)
{
	struct sfs_sb_info *sbi = SFS_SB(sb);
	bool ro = sb_rdonly(sb);
	u8 root_key[32];
	int err;

	err = find_keys(sb, fc, root_key);
	if (!err)
		err = read_header(sb, fc, root_key);
	if (!err)
		err = open_crypto(sb, fc, root_key);
	memzero_explicit(root_key, sizeof(root_key));
	if (err)
		return err;

	err = sfs_open_space(sb, !ro);
	if (err == -EROFS) {
		errorf(fc, "sfs: a commit was interrupted; mount it writable once");
		return err;
	}
	if (err) {
		errorf(fc, "sfs: the container cannot be recovered (%d)", err);
		return err;
	}
	if (sbi->hdr.wal_region_offset) {
		struct sfs_scan_reader r;

		/* The log is written around the buffer cache. */
		err = sfs_scan_reader_init(&r, sb);
		if (!err) {
			err = sfs_wal_replay(&r, sfs_scan_read, &sbi->crypto,
					     sbi->hdr.wal_region_offset,
					     bdev_nr_bytes(sb->s_bdev),
					     sbi->hdr.wal_applied_seq,
					     &sbi->wal_ov);
			sfs_scan_reader_free(&r);
		}
		if (err) {
			errorf(fc, "sfs: the WAL cannot be read (%d)", err);
			return err;
		}
	}
	if (ro || !may_sign(sb, fc->fs_private))
		return 0;
	sbi->w_enabled = true;
	err = sfs_fold_wal(sb);
	if (!err) {
		sfs_log_open(sbi);
		return 0;
	}
	/* Reading works without it. */
	sbi->w_enabled = false;
	if (sbi->w_dead)
		return err;
	pr_warn("sfs: %s: the WAL cannot be put in place (%d), read-only\n",
		sb->s_id, err);
	return 0;
}

static int sfs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	struct sfs_mount_opts *o = fc->fs_private;
	struct sfs_sb_info *sbi;
	struct inode *root;
	int err;

	if (sb_set_blocksize(sb, SFS_BASE_BLOCK) != SFS_BASE_BLOCK)
		return invalf(fc, "sfs: the device has blocks of more than 4096 bytes");
	sbi = kzalloc(sizeof(*sbi), GFP_KERNEL);
	if (!sbi)
		return -ENOMEM;
	sb->s_fs_info = sbi;
	sbi->sb = sb;
	mutex_init(&sbi->maint_lock);
	mutex_init(&sbi->w_commit_lock);
	spin_lock_init(&sbi->w_lock);
	INIT_LIST_HEAD(&sbi->w_dirty);
	init_waitqueue_head(&sbi->w_wait);
	INIT_DELAYED_WORK(&sbi->w_work, sfs_commit_work);
	init_rwsem(&sbi->ns_sem);
	sfs_ns_init(&sbi->ns);
	sfs_falloc_init(&sbi->w_falloc, 0, 0);
	xa_init(&sbi->sig_cache);
	sbi->evict_next = jiffies;
	sbi->sink_next = jiffies;
	sbi->evict_auto = !o->evict_off;

	sb->s_magic = SFS_SUPER_MAGIC;
	sb->s_flags |= SB_NOATIME;
	/* Files from before v14 can be longer than SFS_MAX_UNIT_SIZE; the
	 * writes check that. */
	sb->s_maxbytes = MAX_LFS_FILESIZE;
	sb->s_max_links = SFS_BINDING_MAX_NAMES;
	sb->s_time_gran = 1;
	sb->s_op = &sfs_super_ops;
	sb->s_xattr = sfs_xattr_handlers;
	sb->s_export_op = &sfs_export_ops;
#ifdef CONFIG_FS_POSIX_ACL
	sb->s_flags |= SB_POSIXACL;
#endif

	err = -ENOMEM;
	sbi->w_wq = alloc_ordered_workqueue("sfs_commit/%s", WQ_MEM_RECLAIM,
					    sb->s_id);
	if (!sbi->w_wq)
		goto out;
	err = open_container(sb, fc);
	if (err)
		goto out;
	if (!sbi->w_enabled)
		sb->s_flags |= SB_RDONLY;
	root = sfs_iget_root(sb);
	if (IS_ERR(root)) {
		err = PTR_ERR(root);
		errorf(fc, "sfs: the root directory cannot be read (%d)", err);
		goto out;
	}
	sb->s_root = d_make_root(root);
	if (sb->s_root) {
		if (sbi->insecure_test_key)
			pr_warn("sfs: %s: mounted with the public test key, nothing in it is secret\n",
				sb->s_id);
		return 0;
	}
	err = -ENOMEM;
out:
	/* Without s_root nobody calls put_super. */
	free_sbi(sb);
	return err == -EBADMSG ? -EIO : err;
}

static int sfs_get_tree(struct fs_context *fc)
{
	return get_tree_bdev(fc, sfs_fill_super);
}

static int sfs_reconfigure(struct fs_context *fc)
{
	struct super_block *sb = fc->root->d_sb;

	/* A mount that began read-only has not recovered anything and knows no
	 * free blocks. */
	if (!(fc->sb_flags & SB_RDONLY) && !SFS_SB(sb)->w_enabled)
		return invalf(fc, "sfs: unmount it and mount it writable");
	return sync_filesystem(sb);
}

static void sfs_free_fs_context(struct fs_context *fc)
{
	struct sfs_mount_opts *o = fc->fs_private;

	if (!o)
		return;
	kfree(o->key_desc);
	kfree(o->sign_key_desc);
	kfree_sensitive(o);
}

static const struct fs_context_operations sfs_context_ops = {
	.parse_param	= sfs_parse_param,
	.get_tree	= sfs_get_tree,
	.reconfigure	= sfs_reconfigure,
	.free		= sfs_free_fs_context,
};

static int sfs_init_fs_context(struct fs_context *fc)
{
	fc->fs_private = kzalloc(sizeof(struct sfs_mount_opts), GFP_KERNEL);
	if (!fc->fs_private)
		return -ENOMEM;
	fc->ops = &sfs_context_ops;
	return 0;
}

/* ── Module ─────────────────────────────────────────────────────────────── */

static struct file_system_type sfs_fs_type = {
	.owner		= THIS_MODULE,
	.name		= "sfs",
	.init_fs_context = sfs_init_fs_context,
	.parameters	= sfs_fs_parameters,
	.kill_sb	= kill_block_super,
	/* A rename moves the dentry together with the keys (sfs_namei.c). */
	.fs_flags	= FS_REQUIRES_DEV | FS_RENAME_DOES_D_MOVE,
};
MODULE_ALIAS_FS("sfs");

static void slab_init(void *p)
{
	inode_init_once(&((struct sfs_inode_info *)p)->vfs_inode);
}

static void free_all(void)
{
	if (sfs_commit_wq)
		destroy_workqueue(sfs_commit_wq);
	if (sfs_read_wq)
		destroy_workqueue(sfs_read_wq);
	/* sfs_free_inode() runs after a grace period. */
	rcu_barrier();
	kmem_cache_destroy(sfs_inode_cachep);
}

static int __init sfs_init(void)
{
	int err = -ENOMEM;

	sfs_inode_cachep = kmem_cache_create("sfs_inode_cache",
					     sizeof(struct sfs_inode_info), 0,
					     SLAB_RECLAIM_ACCOUNT |
						     SLAB_ACCOUNT,
					     slab_init);
	/* Both have to work when memory is short. */
	sfs_read_wq = alloc_workqueue("sfs_read",
				      WQ_UNBOUND | WQ_HIGHPRI | WQ_MEM_RECLAIM,
				      0);
	sfs_commit_wq = alloc_workqueue("sfs_commit",
					WQ_UNBOUND | WQ_MEM_RECLAIM, 0);
	if (!sfs_inode_cachep || !sfs_read_wq || !sfs_commit_wq)
		goto out;
	err = sfs_kcrypto_init();
	if (err)
		goto out;
	err = register_filesystem(&sfs_fs_type);
	if (!err)
		return 0;
	sfs_kcrypto_exit();
out:
	free_all();
	return err;
}

static void __exit sfs_exit(void)
{
	unregister_filesystem(&sfs_fs_type);
	free_all();
	sfs_kcrypto_exit();
}

module_init(sfs_init);
module_exit(sfs_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("sfs, a versioned and encrypted filesystem");
MODULE_AUTHOR("sfs project");
