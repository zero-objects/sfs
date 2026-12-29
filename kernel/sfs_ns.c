// SPDX-License-Identifier: GPL-2.0
/*
 * sfs namespace overlay: sorted arrays. See sfs_ns.h.
 */
#include "sfs_ns.h"
#include "sfs_port.h"

/* Raw-byte lexicographic order — identical to the catalog trie's scan
 * order (memcmp on the common prefix, then shorter-first). */
static int ns_cmp(const u8 *a, u32 alen, const u8 *b, u32 blen)
{
	u32 n = alen < blen ? alen : blen;
	int c = n ? memcmp(a, b, n) : 0;

	if (c)
		return c;
	return alen < blen ? -1 : (alen > blen ? 1 : 0);
}

/* First index in arr[0..n) whose key is >= (key,len). */
static u32 ns_lower_bound(const struct sfs_ns_key *arr, u32 n,
			  const u8 *key, u32 len)
{
	u32 lo = 0, hi = n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (ns_cmp(arr[mid].key, arr[mid].len, key, len) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

static int ns_find(const struct sfs_ns_key *arr, u32 n,
		   const u8 *key, u32 len, u32 *pos)
{
	u32 i = ns_lower_bound(arr, n, key, len);

	*pos = i;
	return i < n && ns_cmp(arr[i].key, arr[i].len, key, len) == 0;
}

static void ns_erase(struct sfs_ns_key *arr, u32 *n, u32 i)
{
	sfs_free(arr[i].key);
	memmove(arr + i, arr + i + 1, (size_t)(*n - i - 1) * sizeof(*arr));
	(*n)--;
}

/* Room for one more. */
static int ns_reserve(struct sfs_ns_key **arr, u32 n, u32 *cap)
{
	u32 ncap = *cap ? *cap * 2 : 16;
	struct sfs_ns_key *na;

	if (n < *cap)
		return 0;
	na = sfs_alloc((size_t)ncap * sizeof(*na));
	if (!na)
		return -ENOMEM;
	if (*arr)
		memcpy(na, *arr, (size_t)n * sizeof(*na));
	sfs_free(*arr);
	*arr = na;
	*cap = ncap;
	return 0;
}

static u8 *ns_dup(const u8 *key, u32 len)
{
	u8 *copy = sfs_alloc(len ? len : 1);

	if (copy)
		memcpy(copy, key, len);
	return copy;
}

/* Put `key`, which now belongs to the array, in its place; there is room. An
 * equal key gives way. */
static void ns_put(struct sfs_ns_key *arr, u32 *n, u8 *key, u32 len,
		   const u8 *uuid)
{
	u32 i;

	if (ns_find(arr, *n, key, len, &i)) {
		sfs_free(arr[i].key);
	} else {
		memmove(arr + i + 1, arr + i, (size_t)(*n - i) * sizeof(*arr));
		(*n)++;
	}
	arr[i].key = key;
	arr[i].len = len;
	if (uuid)
		memcpy(arr[i].uuid, uuid, SFS_UUID_LEN);
	else
		memset(arr[i].uuid, 0, SFS_UUID_LEN);
}

static void ns_drop(struct sfs_ns_key *arr, u32 *n, const u8 *key, u32 len)
{
	u32 i;

	if (ns_find(arr, *n, key, len, &i))
		ns_erase(arr, n, i);
}

void sfs_ns_init(struct sfs_ns *ns)
{
	ns->removed = NULL;
	ns->removed_n = ns->removed_cap = 0;
	ns->added = NULL;
	ns->added_n = ns->added_cap = 0;
	ns->times = NULL;
	ns->times_n = ns->times_cap = 0;
}

void sfs_ns_clear(struct sfs_ns *ns)
{
	u32 i;

	for (i = 0; i < ns->removed_n; i++)
		sfs_free(ns->removed[i].key);
	for (i = 0; i < ns->added_n; i++)
		sfs_free(ns->added[i].key);
	sfs_free(ns->removed);
	sfs_free(ns->added);
	sfs_free(ns->times);
	sfs_ns_init(ns);
}

int sfs_ns_empty(const struct sfs_ns *ns)
{
	return ns->removed_n == 0 && ns->added_n == 0 && ns->times_n == 0;
}

int sfs_ns_remove(struct sfs_ns *ns, const u8 *key, u32 len)
{
	u8 *copy = ns_dup(key, len);
	int err = copy ? ns_reserve(&ns->removed, ns->removed_n,
				    &ns->removed_cap) : -ENOMEM;

	if (err) {
		sfs_free(copy);
		return err;
	}
	/* The key may be in the catalog as well (a replaced rename target), so
	 * the removal is noted also when it ends a pending `add`. For a key the
	 * catalog does not have it does nothing. */
	ns_drop(ns->added, &ns->added_n, key, len);
	ns_put(ns->removed, &ns->removed_n, copy, len, NULL);
	return 0;
}

int sfs_ns_add(struct sfs_ns *ns, const u8 *key, u32 len,
	       const u8 uuid[SFS_UUID_LEN])
{
	u8 *copy = ns_dup(key, len);
	int err = copy ? ns_reserve(&ns->added, ns->added_n, &ns->added_cap) :
			 -ENOMEM;

	if (err) {
		sfs_free(copy);
		return err;
	}
	ns_drop(ns->removed, &ns->removed_n, key, len);
	ns_put(ns->added, &ns->added_n, copy, len, uuid);
	return 0;
}

int sfs_ns_move(struct sfs_ns *ns, const u8 *from, u32 from_len, const u8 *to,
		u32 to_len, const u8 uuid[SFS_UUID_LEN])
{
	u8 *gone = ns_dup(from, from_len), *came = ns_dup(to, to_len);
	int err = gone && came ? 0 : -ENOMEM;

	if (!err)
		err = ns_reserve(&ns->removed, ns->removed_n, &ns->removed_cap);
	if (!err)
		err = ns_reserve(&ns->added, ns->added_n, &ns->added_cap);
	if (err) {
		sfs_free(gone);
		sfs_free(came);
		return err;
	}
	ns_drop(ns->added, &ns->added_n, from, from_len);
	ns_put(ns->removed, &ns->removed_n, gone, from_len, NULL);
	ns_drop(ns->removed, &ns->removed_n, to, to_len);
	ns_put(ns->added, &ns->added_n, came, to_len, uuid);
	return 0;
}

int sfs_ns_lookup(const struct sfs_ns *ns, const u8 *key, u32 len,
		  u8 uuid_out[SFS_UUID_LEN])
{
	u32 i;

	if (ns_find(ns->added, ns->added_n, key, len, &i)) {
		if (uuid_out)
			memcpy(uuid_out, ns->added[i].uuid, SFS_UUID_LEN);
		return SFS_NS_ADDED;
	}
	if (ns_find(ns->removed, ns->removed_n, key, len, &i))
		return SFS_NS_REMOVED;
	return SFS_NS_NONE;
}

int sfs_ns_is_removed(const struct sfs_ns *ns, const u8 *key, u32 len)
{
	u32 i;

	return ns_find(ns->removed, ns->removed_n, key, len, &i);
}

void sfs_ns_forget_added(struct sfs_ns *ns, const u8 *key, u32 len)
{
	ns_drop(ns->added, &ns->added_n, key, len);
}

static u32 time_lower_bound(const struct sfs_ns *ns, const u8 *dir, int *hit)
{
	u32 lo = 0, hi = ns->times_n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (memcmp(ns->times[mid].dir, dir, SFS_UUID_LEN) < 0)
			lo = mid + 1;
		else
			hi = mid;
	}
	*hit = lo < ns->times_n &&
	       memcmp(ns->times[lo].dir, dir, SFS_UUID_LEN) == 0;
	return lo;
}

const struct sfs_ns_time *sfs_ns_time_of(const struct sfs_ns *ns,
					 const u8 dir[SFS_UUID_LEN])
{
	int hit;
	u32 i = time_lower_bound(ns, dir, &hit);

	return hit ? &ns->times[i] : NULL;
}

int sfs_ns_touch(struct sfs_ns *ns, const u8 dir[SFS_UUID_LEN], s64 secs,
		 u32 nsec)
{
	struct sfs_ns_time *t;
	int hit;
	u32 i = time_lower_bound(ns, dir, &hit);

	if (hit) {
		t = &ns->times[i];
		if (secs > t->secs || (secs == t->secs && nsec > t->nsec)) {
			t->secs = secs;
			t->nsec = nsec;
		}
		return 0;
	}
	if (ns->times_n == ns->times_cap) {
		u32 ncap = ns->times_cap ? ns->times_cap * 2 : 16;

		t = sfs_alloc((size_t)ncap * sizeof(*t));
		if (!t)
			return -ENOMEM;
		if (ns->times) {
			memcpy(t, ns->times, (size_t)ns->times_n * sizeof(*t));
			sfs_free(ns->times);
		}
		ns->times = t;
		ns->times_cap = ncap;
	}
	t = &ns->times[i];
	memmove(t + 1, t, (size_t)(ns->times_n - i) * sizeof(*t));
	memcpy(t->dir, dir, SFS_UUID_LEN);
	t->secs = secs;
	t->nsec = nsec;
	ns->times_n++;
	return 0;
}

u32 sfs_ns_added_lower_bound(const struct sfs_ns *ns, const u8 *pfx, u32 len)
{
	return ns_lower_bound(ns->added, ns->added_n, pfx, len);
}

int sfs_ns_added_has_prefix(const struct sfs_ns *ns, const u8 *pfx, u32 len)
{
	u32 i = sfs_ns_added_lower_bound(ns, pfx, len);

	return i < ns->added_n && ns->added[i].len >= len &&
	       memcmp(ns->added[i].key, pfx, len) == 0;
}

static int ns_copy_arr(const struct sfs_ns_key *src, u32 n,
		       struct sfs_ns_key **dst, u32 *dst_n, u32 *dst_cap)
{
	u32 i;

	*dst = NULL;
	*dst_n = *dst_cap = 0;
	if (n == 0)
		return 0;
	*dst = sfs_alloc((size_t)n * sizeof(**dst));
	if (!*dst)
		return -ENOMEM;
	for (i = 0; i < n; i++) {
		(*dst)[i].key = sfs_alloc(src[i].len ? src[i].len : 1);
		if (!(*dst)[i].key) {
			*dst_n = i;
			return -ENOMEM;
		}
		memcpy((*dst)[i].key, src[i].key, src[i].len);
		(*dst)[i].len = src[i].len;
		memcpy((*dst)[i].uuid, src[i].uuid, SFS_UUID_LEN);
	}
	*dst_n = *dst_cap = n;
	return 0;
}

int sfs_ns_snapshot(struct sfs_ns *dst, const struct sfs_ns *src)
{
	int err;

	sfs_ns_init(dst);
	err = ns_copy_arr(src->removed, src->removed_n,
			  &dst->removed, &dst->removed_n, &dst->removed_cap);
	if (!err)
		err = ns_copy_arr(src->added, src->added_n,
				  &dst->added, &dst->added_n, &dst->added_cap);
	if (!err && src->times_n) {
		dst->times = sfs_alloc((size_t)src->times_n *
				       sizeof(*dst->times));
		if (dst->times) {
			memcpy(dst->times, src->times,
			       (size_t)src->times_n * sizeof(*dst->times));
			dst->times_n = dst->times_cap = src->times_n;
		} else {
			err = -ENOMEM;
		}
	}
	if (err)
		sfs_ns_clear(dst);
	return err;
}

/* Drop the entries that `gone` has as well; both are sorted. */
static void ns_subtract(struct sfs_ns_key *arr, u32 *n,
			const struct sfs_ns_key *gone, u32 ngone, int uuids)
{
	u32 i, k = 0, kept = 0;

	for (i = 0; i < *n; i++) {
		int c = 1;

		while (k < ngone &&
		       (c = ns_cmp(gone[k].key, gone[k].len, arr[i].key,
				   arr[i].len)) < 0)
			k++;
		if (k < ngone && c == 0 &&
		    (!uuids || memcmp(gone[k].uuid, arr[i].uuid,
				      SFS_UUID_LEN) == 0))
			sfs_free(arr[i].key);
		else
			arr[kept++] = arr[i];
	}
	*n = kept;
}

void sfs_ns_consume(struct sfs_ns *ns, const struct sfs_ns *snap)
{
	u32 i, pos;

	ns_subtract(ns->removed, &ns->removed_n, snap->removed,
		    snap->removed_n, 0);
	ns_subtract(ns->added, &ns->added_n, snap->added, snap->added_n, 1);
	for (i = 0; i < snap->times_n; i++) {
		const struct sfs_ns_time *t = &snap->times[i];
		int hit;

		pos = time_lower_bound(ns, t->dir, &hit);
		if (!hit || ns->times[pos].secs != t->secs ||
		    ns->times[pos].nsec != t->nsec)
			continue;
		ns->times_n--;
		memmove(ns->times + pos, ns->times + pos + 1,
			(size_t)(ns->times_n - pos) * sizeof(*ns->times));
	}
}
