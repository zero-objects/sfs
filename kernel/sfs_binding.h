/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs binding — the names of a unit, as its record holds them (unit.rs
 * Binding, version/store/binding.rs).
 *
 * A name is an entry in a directory: the directory's uuid and the last part of
 * the path. The key catalog maps whole paths to uuids and is derived data; the
 * binding is what is signed and synced. Wire form:
 *   names_count u16 ‖ names_count × (parent16 ‖ name_len u16 ‖ name) ‖
 *   vv_len u32 ‖ vv
 * strictly ascending by (parent, name). No names: a tombstone, the unit is
 * removed; its uuid then has the key ".sfs/removed/<uuid hex>".
 */
#ifndef _SFS_BINDING_H
#define _SFS_BINDING_H

#include "sfs_format.h"
#include "sfs_crypto.h"

/* Parent of the entries of the root directory. */
extern const u8 sfs_root_parent[SFS_UUID_LEN];
/* Parent of a key that is no path (does not begin with '/'). */
extern const u8 sfs_flat_parent[SFS_UUID_LEN];

/* Key of the unit with the attributes and times of the root directory. */
#define SFS_ROOT_KEY     ".sfs/root"
#define SFS_ROOT_KEY_LEN 9
/* Key prefix of tombstones; the 32 lowercase hex digits of the uuid follow. */
#define SFS_REMOVED_PREFIX     ".sfs/removed/"
#define SFS_REMOVED_PREFIX_LEN 13
#define SFS_REMOVED_KEY_LEN    (SFS_REMOVED_PREFIX_LEN + 32)
/* The same for a directory that is one with the directory at its path: two
 * replicas made both, and a sync found them alike. The other one has the path;
 * the entries at it name the one or the other as their parent. */
#define SFS_MERGED_PREFIX      ".sfs/merged/"
#define SFS_MERGED_PREFIX_LEN  12
#define SFS_MERGED_KEY_LEN     (SFS_MERGED_PREFIX_LEN + 32)

struct sfs_name {
	u8 parent[SFS_UUID_LEN];
	const u8 *name;
	u32 len;
};

/* A set of names under construction. `name` pointers are borrowed. */
struct sfs_names {
	struct sfs_name *v;
	u32 n, cap;
};

/* Length of the binding at `b` (at most `avail` bytes), or -EUCLEAN. */
int sfs_binding_check(const u8 *b, u32 avail);
/* Number of names; 0 for NULL. */
u32 sfs_binding_count(const u8 *b);
/* The version vector inside a checked binding. */
const u8 *sfs_binding_vv(const u8 *b, u32 *vv_len);
/* Name `i` of a checked binding (walks from the start). */
int sfs_binding_name(const u8 *b, u32 i, struct sfs_name *out);

/* Take over the names of a checked binding (NULL: none). 0 or -ENOMEM. */
int sfs_names_from(struct sfs_names *s, const u8 *b);
/* Add a name; one that is already there is not added twice. */
int sfs_names_add(struct sfs_names *s, const u8 parent[16], const u8 *name,
		  u32 len);
/* Remove a name. 1: it was there. */
int sfs_names_del(struct sfs_names *s, const u8 parent[16], const u8 *name,
		  u32 len);
void sfs_names_free(struct sfs_names *s);

/*
 * Encode the set with version vector `vv` (NULL: empty) bumped for `alias`.
 * *out is a fresh buffer (sfs_free). 0, -ENOMEM, -EMLINK (more names than the
 * format holds), -EUCLEAN.
 */
int sfs_binding_encode(const struct sfs_names *s, const u8 *vv, u32 vv_len,
		       u16 alias, u8 **out, u32 *out_len);
/* The same with the version vector as it is (NULL: empty): no change. */
int sfs_binding_encode_as(const struct sfs_names *s, const u8 *vv, u32 vv_len,
			  u8 **out, u32 *out_len);

/* Split a key at its last '/': parent path length and last part. Returns 0
 * for a key that is no path (its whole is the name, under sfs_flat_parent). */
int sfs_key_split(const u8 *key, u32 len, u32 *dir_len, const u8 **name,
		  u32 *name_len);

/*
 * uuid of a directory nobody created, from its path: hash128(
 * "sfs-implicit-dir-v1\0" ‖ path [‖ 0 ‖ n u32 LE]); n counts up while the uuid
 * belongs to a unit with another name. Every replica derives the same.
 */
int sfs_implicit_uuid(const struct sfs_crypto *c, const u8 *path, u32 len,
		      u32 n, u8 out[SFS_UUID_LEN]);

void sfs_removed_key(const u8 uuid[SFS_UUID_LEN], u8 out[SFS_REMOVED_KEY_LEN]);
void sfs_merged_key(const u8 uuid[SFS_UUID_LEN], u8 out[SFS_MERGED_KEY_LEN]);
/* Is `key` one of these two, and so not a name of its unit? */
int sfs_key_is_bookkeeping(const u8 *key, u32 len);

#endif /* _SFS_BINDING_H */
