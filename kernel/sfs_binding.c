// SPDX-License-Identifier: GPL-2.0
/* sfs binding codec and name sets. See sfs_binding.h. */
#include "sfs_port.h"
#include "sfs_binding.h"
#include "sfs_encode.h"
#include "sfs_record.h"   /* version vectors */

const u8 sfs_root_parent[SFS_UUID_LEN];
const u8 sfs_flat_parent[SFS_UUID_LEN] = {
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

/* Order of (parent, name): bytes, the shorter name first. */
static int name_cmp(const u8 *pa, const u8 *a, u32 alen,
		    const u8 *pb, const u8 *b, u32 blen)
{
	u32 n = alen < blen ? alen : blen;
	int c = memcmp(pa, pb, SFS_UUID_LEN);

	if (!c && n)
		c = memcmp(a, b, n);
	if (c)
		return c;
	return alen < blen ? -1 : alen > blen;
}

int sfs_binding_check(const u8 *b, u32 avail)
{
	const u8 *last = NULL;
	u32 last_len = 0, off, n, i, vv_len;

	if (avail < 2)
		return -EUCLEAN;
	n = sfs_le16(b);
	if (n > SFS_BINDING_MAX_NAMES)
		return -EUCLEAN;
	off = 2;
	for (i = 0; i < n; i++) {
		const u8 *e = b + off;
		u32 len;

		if (avail - off < 18)
			return -EUCLEAN;
		len = sfs_le16(e + 16);
		off += 18;
		if (len == 0 || len > avail - off)
			return -EUCLEAN;
		off += len;
		if (memcmp(e, sfs_flat_parent, SFS_UUID_LEN) != 0 &&
		    memchr(e + 18, '/', len))
			return -EUCLEAN;
		if (last && name_cmp(last, last + 18, last_len, e, e + 18,
				     len) >= 0)
			return -EUCLEAN;
		last = e;
		last_len = len;
	}
	if (avail - off < 4)
		return -EUCLEAN;
	vv_len = sfs_le32(b + off);
	off += 4;
	if (vv_len > avail - off || sfs_vv_check(b + off, vv_len))
		return -EUCLEAN;
	return (int)(off + vv_len);
}

u32 sfs_binding_count(const u8 *b)
{
	return b ? sfs_le16(b) : 0;
}

/* Offset of entry `i` (i == count: of the vector's length). */
static u32 entry_off(const u8 *b, u32 i)
{
	u32 off = 2;

	while (i--)
		off += 18 + sfs_le16(b + off + 16);
	return off;
}

const u8 *sfs_binding_vv(const u8 *b, u32 *vv_len)
{
	u32 off = entry_off(b, sfs_le16(b));

	*vv_len = sfs_le32(b + off);
	return b + off + 4;
}

static void entry_name(const u8 *e, struct sfs_name *out)
{
	memcpy(out->parent, e, SFS_UUID_LEN);
	out->len = sfs_le16(e + 16);
	out->name = e + 18;
}

int sfs_binding_name(const u8 *b, u32 i, struct sfs_name *out)
{
	if (i >= sfs_binding_count(b))
		return -ENOENT;
	entry_name(b + entry_off(b, i), out);
	return 0;
}

static int names_grow(struct sfs_names *s, u32 cap)
{
	struct sfs_name *v;

	if (cap <= s->cap)
		return 0;
	v = sfs_alloc((size_t)cap * sizeof(*v));
	if (!v)
		return -ENOMEM;
	if (s->n)
		memcpy(v, s->v, (size_t)s->n * sizeof(*v));
	sfs_free(s->v);
	s->v = v;
	s->cap = cap;
	return 0;
}

int sfs_names_from(struct sfs_names *s, const u8 *b)
{
	u32 n = sfs_binding_count(b), off = 2, i;

	memset(s, 0, sizeof(*s));
	if (names_grow(s, n + 4))
		return -ENOMEM;
	for (i = 0; i < n; i++) {
		entry_name(b + off, &s->v[i]);
		off += 18 + s->v[i].len;
	}
	s->n = n;
	return 0;
}

/* Index of the first name that is not smaller; *hit: it is equal. */
static u32 names_find(const struct sfs_names *s, const u8 parent[16],
		      const u8 *name, u32 len, int *hit)
{
	u32 lo = 0, hi = s->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		const struct sfs_name *m = &s->v[mid];

		if (name_cmp(m->parent, m->name, m->len, parent, name, len) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	*hit = lo < s->n && name_cmp(s->v[lo].parent, s->v[lo].name,
				     s->v[lo].len, parent, name, len) == 0;
	return lo;
}

int sfs_names_add(struct sfs_names *s, const u8 parent[16], const u8 *name,
		  u32 len)
{
	int hit;
	u32 i = names_find(s, parent, name, len, &hit);

	if (hit)
		return 0;
	if (s->n == s->cap && names_grow(s, s->cap ? s->cap * 2 : 4))
		return -ENOMEM;
	memmove(s->v + i + 1, s->v + i, (size_t)(s->n - i) * sizeof(*s->v));
	memcpy(s->v[i].parent, parent, SFS_UUID_LEN);
	s->v[i].name = name;
	s->v[i].len = len;
	s->n++;
	return 0;
}

int sfs_names_del(struct sfs_names *s, const u8 parent[16], const u8 *name,
		  u32 len)
{
	int hit;
	u32 i = names_find(s, parent, name, len, &hit);

	if (!hit)
		return 0;
	memmove(s->v + i, s->v + i + 1,
		(size_t)(s->n - i - 1) * sizeof(*s->v));
	s->n--;
	return 1;
}

void sfs_names_free(struct sfs_names *s)
{
	sfs_free(s->v);
	memset(s, 0, sizeof(*s));
}

int sfs_binding_encode_as(const struct sfs_names *s, const u8 *vv, u32 vv_len,
			  u8 **out, u32 *out_len)
{
	size_t cap = 2 + 4;
	u8 *buf, *p;
	u32 i;

	*out = NULL;
	if (s->n > SFS_BINDING_MAX_NAMES)
		return -EMLINK;
	if (!vv) {
		vv = (const u8 *)"\0";
		vv_len = 2;
	}
	cap += vv_len;
	for (i = 0; i < s->n; i++)
		cap += 18 + s->v[i].len;
	buf = sfs_alloc(cap);
	if (!buf)
		return -ENOMEM;
	sfs_put16(buf, (u16)s->n);
	p = buf + 2;
	for (i = 0; i < s->n; i++) {
		memcpy(p, s->v[i].parent, SFS_UUID_LEN);
		sfs_put16(p + 16, (u16)s->v[i].len);
		memcpy(p + 18, s->v[i].name, s->v[i].len);
		p += 18 + s->v[i].len;
	}
	sfs_put32(p, vv_len);
	memcpy(p + 4, vv, vv_len);
	*out = buf;
	*out_len = (u32)cap;
	return 0;
}

int sfs_binding_encode(const struct sfs_names *s, const u8 *vv, u32 vv_len,
		       u16 alias, u8 **out, u32 *out_len)
{
	u64 sync;
	u8 *bumped;
	int n;

	*out = NULL;
	bumped = sfs_alloc((size_t)(vv ? vv_len : 0) + 12);
	if (!bumped)
		return -ENOMEM;
	n = sfs_vv_bump(vv, vv_len, alias, bumped, &sync);
	if (n >= 0)
		n = sfs_binding_encode_as(s, bumped, (u32)n, out, out_len);
	sfs_free(bumped);
	return n;
}

int sfs_key_split(const u8 *key, u32 len, u32 *dir_len, const u8 **name,
		  u32 *name_len)
{
	u32 at = len;

	if (len == 0 || key[0] != '/') {
		*dir_len = 0;
		*name = key;
		*name_len = len;
		return 0;
	}
	while (key[at - 1] != '/')
		at--;
	*dir_len = at - 1;
	*name = key + at;
	*name_len = len - at;
	return 1;
}

int sfs_implicit_uuid(const struct sfs_crypto *c, const u8 *path, u32 len,
		      u32 n, u8 out[SFS_UUID_LEN])
{
	static const char domain[] = "sfs-implicit-dir-v1";	/* with its NUL */
	u8 digest[32], tail[5];
	int err;

	if (!c->be->sha256)
		return -EINVAL;
	tail[0] = 0;
	sfs_put32(tail + 1, n);
	err = c->be->sha256((const u8 *)domain, sizeof(domain), path, len,
			    tail, n ? sizeof(tail) : 0, digest);
	if (!err)
		memcpy(out, digest, SFS_UUID_LEN);
	return err;
}

static void hex_key(const char *prefix, u32 prefix_len,
		    const u8 uuid[SFS_UUID_LEN], u8 *out)
{
	static const char hex[] = "0123456789abcdef";
	int i;

	memcpy(out, prefix, prefix_len);
	for (i = 0; i < SFS_UUID_LEN; i++) {
		out[prefix_len + 2 * i] = hex[uuid[i] >> 4];
		out[prefix_len + 2 * i + 1] = hex[uuid[i] & 15];
	}
}

void sfs_removed_key(const u8 uuid[SFS_UUID_LEN], u8 out[SFS_REMOVED_KEY_LEN])
{
	hex_key(SFS_REMOVED_PREFIX, SFS_REMOVED_PREFIX_LEN, uuid, out);
}

void sfs_merged_key(const u8 uuid[SFS_UUID_LEN], u8 out[SFS_MERGED_KEY_LEN])
{
	hex_key(SFS_MERGED_PREFIX, SFS_MERGED_PREFIX_LEN, uuid, out);
}

int sfs_key_is_bookkeeping(const u8 *key, u32 len)
{
	return (len >= SFS_REMOVED_PREFIX_LEN &&
		memcmp(key, SFS_REMOVED_PREFIX, SFS_REMOVED_PREFIX_LEN) == 0) ||
	       (len >= SFS_MERGED_PREFIX_LEN &&
		memcmp(key, SFS_MERGED_PREFIX, SFS_MERGED_PREFIX_LEN) == 0);
}
