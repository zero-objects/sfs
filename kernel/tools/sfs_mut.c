// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_mut — changes to a container next to a model of it. See sfs_mut.h.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "sfs_mut.h"

/* ── The model ──────────────────────────────────────────────────────────── */

static struct sfs_mut_unit *unit_new(struct sfs_mut *m)
{
	struct sfs_mut_unit *u;

	if (m->nunits == m->units_cap) {
		u32 ncap = m->units_cap ? m->units_cap * 2 : 64;
		void *v = realloc(m->units, ncap * sizeof(*m->units));

		if (!v)
			return NULL;
		m->units = v;
		m->units_cap = ncap;
	}
	u = calloc(1, sizeof(*u));
	if (u)
		m->units[m->nunits++] = u;
	return u;
}

static void unit_free(struct sfs_mut_unit *u)
{
	sfs_extents_free(&u->written);
	free(u->names);
	free(u->bytes);
	free(u);
}

static int name_add(struct sfs_mut_unit *u, const char *path)
{
	void *v = realloc(u->names, (u->nnames + 1) * sizeof(*u->names));

	if (!v)
		return -ENOMEM;
	u->names = v;
	snprintf(u->names[u->nnames++], SFS_MUT_MAXPATH, "%s", path);
	return 0;
}

static void name_drop(struct sfs_mut_unit *u, const char *path)
{
	u32 i;

	for (i = 0; i < u->nnames; i++) {
		if (strcmp(u->names[i], path) != 0)
			continue;
		if (i != --u->nnames)
			memcpy(u->names[i], u->names[u->nnames],
			       SFS_MUT_MAXPATH);
		return;
	}
}

struct sfs_mut_unit *sfs_mut_find(struct sfs_mut *m, const char *path)
{
	u32 i, k;

	for (i = 0; i < m->nunits; i++)
		for (k = 0; k < m->units[i]->nnames; k++)
			if (strcmp(m->units[i]->names[k], path) == 0)
				return m->units[i];
	return NULL;
}

/* Is `path` below the directory `dir`? */
static int is_below(const char *path, const char *dir)
{
	size_t n = strlen(dir);

	return strncmp(path, dir, n) == 0 && path[n] == '/';
}

static int has_entries(struct sfs_mut *m, const char *dir)
{
	u32 i, k;

	for (i = 0; i < m->nunits; i++)
		for (k = 0; k < m->units[i]->nnames; k++)
			if (is_below(m->units[i]->names[k], dir))
				return 1;
	return 0;
}

static int set_len(struct sfs_mut_unit *u, u64 len)
{
	u8 *v;

	if (len > u->len) {
		v = realloc(u->bytes, len);
		if (!v)
			return -ENOMEM;
		memset(v + u->len, 0, len - u->len);
		u->bytes = v;
	}
	u->len = len;
	return 0;
}

static const char *kind_str(enum sfs_mut_kind k)
{
	return k == SFS_MK_DIR ? "dir" : k == SFS_MK_SYMLINK ? "symlink"
							     : "file";
}

/* ── Name lists ─────────────────────────────────────────────────────────── */

struct name_entry {
	char path[SFS_MUT_MAXPATH];
	u8 uuid[16];
};

struct name_list {
	struct name_entry *v;
	size_t n, cap;
};

static int names_put(struct name_list *l, const u8 *path, u32 len,
		     const u8 uuid[16])
{
	struct name_entry *e;

	/* What the format keeps for itself has no path. */
	if (len >= 5 && memcmp(path, ".sfs/", 5) == 0)
		return 0;
	if (len >= SFS_MUT_MAXPATH)
		return -ENAMETOOLONG;
	if (l->n == l->cap) {
		size_t ncap = l->cap ? l->cap * 2 : 256;

		e = realloc(l->v, ncap * sizeof(*e));
		if (!e)
			return -ENOMEM;
		l->v = e;
		l->cap = ncap;
	}
	e = &l->v[l->n++];
	memcpy(e->path, path, len);
	e->path[len] = 0;
	memcpy(e->uuid, uuid, 16);
	return 0;
}

static int name_cmp(const void *a, const void *b)
{
	return strcmp(((const struct name_entry *)a)->path,
		      ((const struct name_entry *)b)->path);
}

struct key_scan {
	struct name_list *l;
	const struct sfs_ns *ns;	/* what it removes is left out */
};

static int key_cb(void *ud, const u8 *key, u32 klen, const u8 *val, u32 vlen)
{
	struct key_scan *s = ud;
	u8 uuid[16];

	if (vlen != 16)
		return -EUCLEAN;
	/* An added key is taken from the overlay, once. */
	if (s->ns && sfs_ns_lookup(s->ns, key, klen, uuid) != SFS_NS_NONE)
		return 0;
	return names_put(s->l, key, klen, val);
}

/* The committed names, with the overlay `ns` if it is not NULL: what lookup and
 * readdir of a mount show. */
static int container_names(struct sfs_mut *m, const struct sfs_ns *ns,
			   struct name_list *l)
{
	struct key_scan s = { .l = l, .ns = ns };
	u32 i;
	int err;

	err = sfs_trie_scan(&m->c, ct_read_block, &m->c.crypto,
			    m->c.hdr.key_root, (const u8 *)"", 0, key_cb, &s);
	for (i = 0; ns && i < ns->added_n && !err; i++)
		err = names_put(l, ns->added[i].key, ns->added[i].len,
				ns->added[i].uuid);
	return err;
}

/* The names of the model and those of the container must be the same. */
static int compare_names(struct sfs_mut *m, const struct sfs_ns *ns,
			 const char *when)
{
	struct name_list want = { 0 }, got = { 0 };
	size_t a = 0, b = 0;
	u32 i, k;
	int err, bad = 0;

	err = container_names(m, ns, &got);
	for (i = 0; i < m->nunits && !err; i++)
		for (k = 0; k < m->units[i]->nnames && !err; k++)
			err = names_put(&want, (u8 *)m->units[i]->names[k],
					(u32)strlen(m->units[i]->names[k]),
					m->units[i]->uuid);
	if (err) {
		fprintf(stderr, "  [%s] names: %d\n", when, err);
		goto out;
	}
	sfs_sort(want.v, want.n, sizeof(*want.v), name_cmp);
	sfs_sort(got.v, got.n, sizeof(*got.v), name_cmp);
	while (a < want.n || b < got.n) {
		int c = a == want.n ? 1 : b == got.n ? -1
			: strcmp(want.v[a].path, got.v[b].path);

		if (c < 0) {
			fprintf(stderr, "  [%s] '%s' is missing\n", when,
				want.v[a++].path);
			bad = 1;
		} else if (c > 0) {
			fprintf(stderr, "  [%s] '%s' should not be there\n",
				when, got.v[b++].path);
			bad = 1;
		} else {
			if (memcmp(want.v[a].uuid, got.v[b].uuid, 16) != 0) {
				fprintf(stderr, "  [%s] '%s' is another unit\n",
					when, want.v[a].path);
				bad = 1;
			}
			a++;
			b++;
		}
	}
out:
	free(want.v);
	free(got.v);
	if (err || bad)
		m->fail = 1;
	return err ? err : bad ? -EUCLEAN : 0;
}

/* The model as text, one line for a name, sorted. */
static int line_cmp(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

static char *describe(struct sfs_mut *m)
{
	char **lines = NULL, *out = NULL;
	size_t n = 0, cap = 0, size = 1, i;
	u32 u, k;

	for (u = 0; u < m->nunits; u++) {
		const struct sfs_mut_unit *f = m->units[u];
		char sum[65] = "-", id[33];

		if (f->nnames && f->kind != SFS_MK_DIR)
			ct_sha256(f->bytes, f->len, sum);
		ct_hexstr(f->uuid, 16, id);
		for (k = 0; k < f->nnames; k++) {
			char *line = malloc(SFS_MUT_MAXPATH + 256);

			if (n == cap) {
				void *v;

				cap = cap ? cap * 2 : 256;
				v = realloc(lines, cap * sizeof(*lines));
				if (!v) {
					free(line);
					goto out;
				}
				lines = v;
			}
			if (!line)
				goto out;
			size += (size_t)snprintf(line, SFS_MUT_MAXPATH + 256,
				"%s %s %s %o %u:%u %lld.%u %llu %s %lld.%u\n",
				f->names[k], id, kind_str(f->kind), f->mode,
				f->uid, f->gid, (long long)f->mtime,
				f->mtime_nsec, (unsigned long long)f->len, sum,
				(long long)f->ec_secs, f->ec_nsec);
			lines[n++] = line;
		}
	}
	sfs_sort(lines, n, sizeof(*lines), line_cmp);
	out = malloc(size);
	if (!out)
		goto out;
	out[0] = 0;
	for (i = size = 0; i < n; i++) {
		strcpy(out + size, lines[i]);
		size += strlen(lines[i]);
	}
out:
	for (i = 0; i < n; i++)
		free(lines[i]);
	free(lines);
	return out;
}

/* ── From the container into the model ──────────────────────────────────── */

static int load_unit(struct sfs_mut *m, const char *path, const u8 uuid[16])
{
	struct sfs_mut_unit *u = NULL;
	struct sfs_record rec;
	struct sfs_attr at;
	u32 i, kind;
	int err;

	for (i = 0; i < m->nunits && !u; i++)
		if (memcmp(m->units[i]->uuid, uuid, 16) == 0)
			u = m->units[i];
	if (u)
		return name_add(u, path);

	u = unit_new(m);
	if (!u)
		return -ENOMEM;
	memcpy(u->uuid, uuid, 16);
	err = name_add(u, path);
	if (!err)
		err = ct_head(&m->c, uuid, &u->head);
	if (!err)
		err = ct_record(&m->c, u->head, &rec);
	if (err)
		return err;
	kind = rec.content.present ? SFS_ATTR_KIND_FILE : SFS_ATTR_KIND_DIR;
	err = sfs_meta_read_attr(&m->c.crypto, ct_read_block, &m->c, &rec, &at,
				 &kind);
	if (err == 0) {
		u->mode = at.mode;
		u->uid = at.uid;
		u->gid = at.gid;
		u->mtime = at.mtime;
		u->mtime_nsec = at.mtime_nsec;
		u->attr_known = 1;
	} else if (err == -ENOENT) {
		u->mode = rec.content.present ? SFS_MODE_FILE_DEFAULT
					      : SFS_MODE_DIR_DEFAULT;
		err = 0;
	}
	u->kind = kind == SFS_ATTR_KIND_DIR ? SFS_MK_DIR
		: kind == SFS_ATTR_KIND_SYMLINK ? SFS_MK_SYMLINK : SFS_MK_FILE;
	if (u->kind == SFS_MK_DIR) {
		u->ec_secs = rec.has_entries_changed ? rec.ec_secs : 0;
		u->ec_nsec = rec.has_entries_changed ? rec.ec_nsec : 0;
	} else if (!err) {
		err = ct_content(&m->c, &rec, &u->bytes, &u->len);
		u->min_size = u->len;
	}
	sfs_record_free(&rec);
	return err;
}

static void drop_units(struct sfs_mut *m)
{
	u32 i;

	for (i = 0; i < m->nunits; i++)
		unit_free(m->units[i]);
	m->nunits = 0;
}

static int load_model(struct sfs_mut *m)
{
	struct name_list l = { 0 };
	size_t i;
	int err;

	drop_units(m);
	err = container_names(m, NULL, &l);
	for (i = 0; i < l.n && !err; i++) {
		err = load_unit(m, l.v[i].path, l.v[i].uuid);
		if (err)
			fprintf(stderr, "  %s: %d\n", l.v[i].path, err);
	}
	free(l.v);
	free(m->committed);
	m->committed = err ? NULL : describe(m);
	m->pending = 0;
	return err;
}

/* ── Operations ─────────────────────────────────────────────────────────── */

/* The directory `path` is in: its unit, or NULL for the root. */
static int parent_of(struct sfs_mut *m, const char *path,
		     struct sfs_mut_unit **dir)
{
	char p[SFS_MUT_MAXPATH];
	const char *slash = strrchr(path, '/');

	*dir = NULL;
	if (strlen(path) >= SFS_MUT_MAXPATH)
		return -ENAMETOOLONG;
	if (!slash || slash[1] == 0)
		return -EINVAL;
	if (slash == path)
		return 0;
	snprintf(p, sizeof(p), "%.*s", (int)(slash - path), path);
	*dir = sfs_mut_find(m, p);
	if (!*dir)
		return -ENOENT;
	return (*dir)->kind == SFS_MK_DIR ? 0 : -ENOTDIR;
}

/* The entries of `dir` change now. */
static int touch(struct sfs_mut *m, struct sfs_mut_unit *dir)
{
	u32 nsec = (u32)(++m->ops % 1000000000);

	if (dir && (m->c.clock > dir->ec_secs ||
		    (m->c.clock == dir->ec_secs && nsec > dir->ec_nsec))) {
		dir->ec_secs = m->c.clock;
		dir->ec_nsec = nsec;
	}
	m->pending = 1;
	return sfs_ns_touch(&m->c.ns, dir ? dir->uuid : sfs_root_parent,
			    m->c.clock, nsec);
}

static int new_unit(struct sfs_mut *m, const char *path, enum sfs_mut_kind kind,
		    u32 mode, struct sfs_mut_unit **out)
{
	struct sfs_mut_unit *dir, *u;
	int err = parent_of(m, path, &dir);

	if (err)
		return err;
	if (sfs_mut_find(m, path))
		return -EEXIST;
	u = unit_new(m);
	if (!u)
		return -ENOMEM;
	err = sfs_rand_bytes(u->uuid, 16);
	if (!err)
		err = name_add(u, path);
	if (!err)
		err = sfs_ns_add(&m->c.ns, (const u8 *)path, (u32)strlen(path),
				 u->uuid);
	if (!err)
		err = touch(m, dir);
	u->kind = kind;
	u->mode = mode;
	u->mtime = 1000000 + (s64)m->ops;
	u->attr_known = 1;
	*out = u;
	return err;
}

int sfs_mut_create(struct sfs_mut *m, const char *path, u64 len, u32 seed)
{
	struct sfs_mut_unit *u;
	int err = new_unit(m, path, SFS_MK_FILE, SFS_MODE_FILE_DEFAULT, &u);

	if (!err)
		err = set_len(u, len);
	if (!err && len) {
		ct_pattern(u->bytes, 0, len, seed);
		err = sfs_extents_add(&u->written, 0, len);
	}
	return err;
}

int sfs_mut_mkdir(struct sfs_mut *m, const char *path)
{
	struct sfs_mut_unit *u;

	return new_unit(m, path, SFS_MK_DIR, SFS_MODE_DIR_DEFAULT, &u);
}

int sfs_mut_symlink(struct sfs_mut *m, const char *path, const char *target)
{
	struct sfs_mut_unit *u;
	int err = new_unit(m, path, SFS_MK_SYMLINK, 0120777, &u);

	if (!err)
		err = set_len(u, strlen(target));
	if (!err && u->len) {
		memcpy(u->bytes, target, u->len);
		err = sfs_extents_add(&u->written, 0, u->len);
	}
	return err;
}

static int find_file(struct sfs_mut *m, const char *path,
		     struct sfs_mut_unit **u)
{
	*u = sfs_mut_find(m, path);
	if (!*u)
		return -ENOENT;
	return (*u)->kind == SFS_MK_FILE ? 0 :
	       (*u)->kind == SFS_MK_DIR ? -EISDIR : -EINVAL;
}

int sfs_mut_write(struct sfs_mut *m, const char *path, u64 off, u64 len,
		  u32 seed)
{
	struct sfs_mut_unit *u;
	int err = find_file(m, path, &u);

	if (err || !len)
		return err;
	if (off + len > u->len)
		err = set_len(u, off + len);
	if (!err)
		err = sfs_extents_add(&u->written, off, off + len);
	if (err)
		return err;
	ct_pattern(u->bytes + off, 0, len, seed);
	u->dirty_content = 1;
	m->pending = 1;
	return 0;
}

int sfs_mut_truncate(struct sfs_mut *m, const char *path, u64 size)
{
	struct sfs_mut_unit *u;
	int err = find_file(m, path, &u);

	if (!err)
		err = set_len(u, size);
	if (err)
		return err;
	sfs_extents_clamp(&u->written, size);
	if (size < u->min_size)
		u->min_size = size;
	u->dirty_content = 1;
	m->pending = 1;
	return 0;
}

int sfs_mut_extend(struct sfs_mut *m, const char *path, u64 size)
{
	struct sfs_mut_unit *u;
	int err = find_file(m, path, &u);

	if (err || size <= u->len)
		return err;
	u->dirty_content = 1;
	m->pending = 1;
	return set_len(u, size);
}

int sfs_mut_chmod(struct sfs_mut *m, const char *path, u32 mode)
{
	struct sfs_mut_unit *u = sfs_mut_find(m, path);

	if (!u)
		return -ENOENT;
	u->mode = (u->mode & ~07777u) | (mode & 07777u);
	u->attr_known = 1;
	u->dirty_meta = 1;
	m->pending = 1;
	return 0;
}

int sfs_mut_unlink(struct sfs_mut *m, const char *path)
{
	struct sfs_mut_unit *u = sfs_mut_find(m, path), *dir;
	int err;

	if (!u)
		return -ENOENT;
	if (u->kind == SFS_MK_DIR && has_entries(m, path))
		return -ENOTEMPTY;
	err = parent_of(m, path, &dir);
	if (!err)
		err = sfs_ns_remove(&m->c.ns, (const u8 *)path,
				    (u32)strlen(path));
	if (err)
		return err;
	name_drop(u, path);
	return touch(m, dir);
}

int sfs_mut_link(struct sfs_mut *m, const char *from, const char *to)
{
	struct sfs_mut_unit *u = sfs_mut_find(m, from), *dir;
	int err;

	if (!u)
		return -ENOENT;
	if (u->kind == SFS_MK_DIR)
		return -EISDIR;
	err = parent_of(m, to, &dir);
	if (err)
		return err;
	if (sfs_mut_find(m, to))
		return -EEXIST;
	err = sfs_ns_add(&m->c.ns, (const u8 *)to, (u32)strlen(to), u->uuid);
	if (!err)
		err = name_add(u, to);
	return err ? err : touch(m, dir);
}

/* One key moves. */
static int move_key(struct sfs_mut *m, struct sfs_mut_unit *u, char *name,
		    const char *to)
{
	int err = sfs_ns_remove(&m->c.ns, (const u8 *)name, (u32)strlen(name));

	if (!err)
		err = sfs_ns_add(&m->c.ns, (const u8 *)to, (u32)strlen(to),
				 u->uuid);
	snprintf(name, SFS_MUT_MAXPATH, "%s", to);
	return err;
}

int sfs_mut_rename(struct sfs_mut *m, const char *from, const char *to)
{
	struct sfs_mut_unit *u = sfs_mut_find(m, from), *old, *fdir, *tdir;
	char src[SFS_MUT_MAXPATH], path[2 * SFS_MUT_MAXPATH];
	u32 i, k;
	int err;

	if (!u)
		return -ENOENT;
	err = parent_of(m, from, &fdir);
	if (!err)
		err = parent_of(m, to, &tdir);
	if (err)
		return err;
	if (is_below(to, from))
		return -EINVAL;
	old = sfs_mut_find(m, to);
	if (old == u)
		return 0;	/* two names of one unit: POSIX does nothing */
	if (old && u->kind == SFS_MK_DIR && old->kind != SFS_MK_DIR)
		return -ENOTDIR;
	if (old && u->kind != SFS_MK_DIR && old->kind == SFS_MK_DIR)
		return -EISDIR;
	if (old && old->kind == SFS_MK_DIR && has_entries(m, to))
		return -ENOTEMPTY;
	snprintf(src, sizeof(src), "%s", from);	/* may be a name of u */
	if (u->kind == SFS_MK_DIR)
		for (i = 0; i < m->nunits; i++)
			for (k = 0; k < m->units[i]->nnames; k++)
				if (is_below(m->units[i]->names[k], src) &&
				    strlen(m->units[i]->names[k]) -
					    strlen(src) + strlen(to) >=
					    SFS_MUT_MAXPATH)
					return -ENAMETOOLONG;
	if (old)
		name_drop(old, to);
	for (i = 0; i < m->nunits && !err; i++) {
		struct sfs_mut_unit *f = m->units[i];

		for (k = 0; k < f->nnames && !err; k++) {
			if (strcmp(f->names[k], src) == 0)
				err = move_key(m, f, f->names[k], to);
			else if (u->kind == SFS_MK_DIR &&
				 is_below(f->names[k], src)) {
				snprintf(path, sizeof(path), "%s%s", to,
					 f->names[k] + strlen(src));
				err = move_key(m, f, f->names[k], path);
			}
		}
	}
	if (!err)
		err = touch(m, fdir);
	if (!err && tdir != fdir)
		err = touch(m, tdir);
	return err;
}

/* ── Commit ─────────────────────────────────────────────────────────────── */

/* The fragments of `u` that were written, as the commit takes them. */
static int written_frags(struct sfs_mut *m, const struct sfs_mut_unit *u,
			 struct sfs_cow_frag **out, u32 *nout, u64 *fragsize)
{
	u8 exp = sfs_derive_fragsize_exp(u->len);
	struct sfs_record rec;
	u32 i, n;
	int err;

	if (u->head) {
		err = ct_record(&m->c, u->head, &rec);
		if (err)
			return err;
		if (rec.content.nfrags)
			exp = rec.content.fragsize_exp;
		sfs_record_free(&rec);
	}
	*fragsize = 1ULL << exp;
	n = (u32)((u->len + (1ULL << exp) - 1) >> exp);
	*out = calloc(n + 1, sizeof(**out));
	*nout = 0;
	if (!*out)
		return -ENOMEM;
	for (i = 0; i < n; i++) {
		u64 at = (u64)i << exp;

		if (!sfs_extents_intersects(&u->written, at, at + (1ULL << exp)))
			continue;
		/* Every other commit lets the core ask for the bytes. */
		(*out)[*nout].plain = m->publishes % 2 ? u->bytes + at : NULL;
		(*out)[(*nout)++].frag = i;
	}
	return 0;
}

struct plain_of {
	const struct sfs_mut_unit *u;
	u64 fragsize;
};

static int plain_cb(void *ud, u32 frag, u8 *out, u32 len)
{
	const struct plain_of *p = ud;
	u64 at = frag * p->fragsize;

	if (at + len > p->u->len)
		return -EINVAL;
	memcpy(out, p->u->bytes + at, len);
	return 0;
}

static int commit_unit(struct sfs_mut *m, struct sfs_mut_unit *u)
{
	struct ct *c = &m->c;
	struct sfs_cow_change ch = { .uuid = u->uuid, .head = u->head };
	struct sfs_cow_frag *dirty = NULL;
	struct plain_of plain = { .u = u };
	u8 blob[SFS_ATTR_BLOB_LEN];
	u64 addr;
	int err;

	if (!u->head || u->dirty_meta) {
		struct sfs_attr at = {
			.mode = u->mode, .uid = u->uid, .gid = u->gid,
			.nlink = u->kind == SFS_MK_DIR ? 2 : 1,
			.atime = u->mtime, .mtime = u->mtime,
			.ctime = u->mtime, .mtime_nsec = u->mtime_nsec,
		};

		ch.attr_len = sfs_attr_encode(&at,
			u->kind == SFS_MK_DIR ? SFS_ATTR_KIND_DIR :
			u->kind == SFS_MK_SYMLINK ? SFS_ATTR_KIND_SYMLINK :
			SFS_ATTR_KIND_FILE, blob);
		ch.attr = blob;
	}
	sfs_nscommit_take(&c->nc, u->uuid, &ch.binding, &ch.binding_len);
	if (u->kind == SFS_MK_DIR) {
		sfs_nscommit_dir_time(&c->nc, u->uuid, &ch);
		err = sfs_cow_commit_local(&c->cow, &ch, &addr);
		if (!err && ch.attr) {
			c->nc.id_root = c->id_root;
			err = sfs_nscommit_set_attr(&c->nc, u->uuid, ch.attr,
						    ch.attr_len);
			c->id_root = c->nc.id_root;
		}
	} else if (!u->head || u->dirty_content) {
		ch.final_size = u->len;
		ch.min_size = u->head ? u->min_size : 0;
		err = written_frags(m, u, &dirty, &ch.ndirty,
				    &plain.fragsize);
		ch.dirty = dirty;
		ch.plain = plain_cb;
		ch.plain_ud = &plain;
		if (!err)
			err = sfs_cow_commit_unit(&c->cow, &ch, &addr);
		free(dirty);
	} else {
		err = sfs_cow_commit_local(&c->cow, &ch, &addr);
	}
	return err ? err : ct_put_head(c, u->uuid, addr);
}

/* The commit itself, without the checks. */
static int commit_window(struct sfs_mut *m)
{
	struct ct *c = &m->c;
	u32 i;
	int err;

	ct_begin(c);
	err = ct_ns_begin(c, 0);
	for (i = 0; i < m->nunits && !err; i++) {
		struct sfs_mut_unit *u = m->units[i];

		if (u->nnames && (!u->head || u->dirty_content ||
				  u->dirty_meta))
			err = commit_unit(m, u);
	}
	if (!err)
		err = ct_ns_finish(c);
	ct_ns_free(c);
	if (err) {
		ct_abort(c);
		return err;
	}
	return ct_commit(c);
}

/* The commit may have moved a record. A unit without one is new in the window
 * that is still open; after its commit (`published`) every unit has one. */
static int refresh_heads(struct sfs_mut *m, int published)
{
	u32 i;
	int err = 0;

	for (i = 0; i < m->nunits && !err; i++)
		if (published || m->units[i]->head)
			err = ct_head(&m->c, m->units[i]->uuid,
				      &m->units[i]->head);
	return err;
}

int sfs_mut_publish(struct sfs_mut *m)
{
	u32 i, n = 0;
	int err;

	if (!m->pending)
		return 0;
	err = compare_names(m, &m->c.ns, "before the commit");
	if (err)
		return err;
	err = commit_window(m);
	if (err == -ENOSPC)
		return err;	/* the window stays open */
	if (err) {
		fprintf(stderr, "  commit: %d\n", err);
		m->fail = 1;
		return err;
	}
	sfs_ns_clear(&m->c.ns);
	for (i = 0; i < m->nunits; i++) {
		struct sfs_mut_unit *u = m->units[i];

		if (!u->nnames) {
			unit_free(u);
			continue;
		}
		u->dirty_content = u->dirty_meta = 0;
		u->min_size = u->len;
		sfs_extents_free(&u->written);
		m->units[n++] = u;
	}
	m->nunits = n;
	m->pending = 0;
	m->publishes++;
	free(m->committed);
	m->committed = describe(m);
	err = refresh_heads(m, 1);
	if (err) {
		fprintf(stderr, "  a unit is gone after the commit: %d\n", err);
		m->fail = 1;
		return err;
	}
	return sfs_mut_verify_committed(m);
}

static int reopen(struct sfs_mut *m)
{
	s64 clock = m->c.clock;
	int err = ct_open(&m->c, m->path, CT_RW, m->seed);

	if (err) {
		m->fail = 1;
		return err;
	}
	m->c.clock = clock;
	m->undone += m->c.undone;
	return 0;
}

int sfs_mut_crash(struct sfs_mut *m, u64 writes)
{
	char *old, *new = NULL;
	int err;

	if (!m->pending)
		return 0;
	old = m->committed;
	m->committed = NULL;
	new = describe(m);
	m->c.write_limit = m->c.writes + writes;
	err = commit_window(m);
	/* An error besides the power cut is one. */
	if (err && err != -EIO && err != -ENOSPC) {
		fprintf(stderr, "  commit before the crash: %d\n", err);
		m->fail = 1;
	}
	ct_close(&m->c);
	m->crashes++;
	err = reopen(m);
	if (!err)
		err = load_model(m);
	if (!err && m->committed && old && new &&
	    strcmp(m->committed, old) != 0 && strcmp(m->committed, new) != 0) {
		fprintf(stderr, "  after a crash at write %llu the container "
			"holds neither state\n-- before\n%s-- commit\n%s"
			"-- found\n%s", (unsigned long long)writes, old, new,
			m->committed);
		err = -EUCLEAN;
	}
	if (!err)
		err = sfs_mut_verify_committed(m);
	free(old);
	free(new);
	if (err)
		m->fail = 1;
	return err;
}

int sfs_mut_reopen(struct sfs_mut *m)
{
	int err = sfs_mut_publish(m);

	if (!err)
		err = ct_close_clean(&m->c);
	if (!err)
		err = reopen(m);
	if (!err && !m->c.space_listed) {
		fprintf(stderr, "  the free list was not taken over\n");
		err = -EUCLEAN;
	}
	if (!err)
		err = sfs_mut_verify_committed(m);
	if (err && err != -ENOSPC)
		m->fail = 1;
	return err;
}

/* ── Comparison with the committed state ────────────────────────────────── */

static int compare_unit(struct sfs_mut *m, const struct sfs_mut_unit *u)
{
	struct sfs_record rec;
	struct sfs_attr at;
	u32 kind = 0;
	u8 *bytes = NULL;
	u64 len, head;
	int err, bad = 0;

	err = ct_head(&m->c, u->uuid, &head);
	if (!err)
		err = ct_record(&m->c, head, &rec);
	if (err) {
		fprintf(stderr, "  %s: record: %d\n", u->names[0], err);
		return err;
	}
	if (u->attr_known) {
		err = sfs_meta_read_attr(&m->c.crypto, ct_read_block, &m->c,
					 &rec, &at, &kind);
		if (err || at.mode != u->mode || at.uid != u->uid ||
		    at.gid != u->gid || at.mtime != u->mtime ||
		    at.mtime_nsec != u->mtime_nsec) {
			fprintf(stderr, "  %s: attributes (%d)\n", u->names[0],
				err);
			bad = 1;
		}
	}
	if (u->kind == SFS_MK_DIR) {
		if (u->ec_secs && (!rec.has_entries_changed ||
				   rec.ec_secs != u->ec_secs ||
				   rec.ec_nsec != u->ec_nsec)) {
			fprintf(stderr, "  %s: time of its entries\n",
				u->names[0]);
			bad = 1;
		}
		goto out;
	}
	err = ct_content(&m->c, &rec, &bytes, &len);
	if (err || len != u->len ||
	    (len && memcmp(bytes, u->bytes, len) != 0)) {
		char a[65] = "-", b[65];

		if (!err)
			ct_sha256(bytes, len, a);
		ct_sha256(u->bytes, u->len, b);
		fprintf(stderr, "  %s: content (%d): %llu bytes %s, should be "
			"%llu %s\n", u->names[0], err,
			(unsigned long long)(err ? 0 : len), a,
			(unsigned long long)u->len, b);
		bad = 1;
	}
	free(bytes);
out:
	sfs_record_free(&rec);
	return bad ? -EUCLEAN : 0;
}

int sfs_mut_verify_committed(struct sfs_mut *m)
{
	u32 i;
	int err = ct_check(&m->c);

	if (err)
		err = -EUCLEAN;
	if (compare_names(m, NULL, "committed"))
		err = -EUCLEAN;
	for (i = 0; i < m->nunits; i++)
		if (compare_unit(m, m->units[i]))
			err = -EUCLEAN;
	if (err)
		m->fail = 1;
	return err;
}

/* ── Maintenance ────────────────────────────────────────────────────────── */

int sfs_mut_evict(struct sfs_mut *m, u64 age, u64 keep)
{
	struct ct *c = &m->c;
	struct sfs_evict_chain_io io = { .cow = &c->cow, .cat = &c->cat };
	u64 end = c->hdr.wal_region_offset ? c->hdr.wal_region_offset : c->size;
	struct sfs_evict_report rep;
	struct sfs_evlist l = { 0 };
	u64 at = c->fa.cap, stop;
	u32 units = 0, i = 0;
	int err = 0;

	for (; !err && sfs_falloc_tail_used(&c->fa, end, &i, &at, &stop);
	     at = stop)
		err = sfs_evict_scan(c, ct_read_direct, at, stop, 1, &l, NULL,
				     NULL);
	if (!err)
		err = sfs_evict_decide(&l, c->body[SFS_H_EVICTION_CODE_OFF],
				       (s64)time(NULL) + (s64)age, &rep);
	if (err)
		goto out;
	if (keep)
		err = sfs_evict_pressure_cap(&l,
					     c->body[SFS_H_EVICTION_CODE_OFF],
					     &rep, end - c->fa.cap > keep
					     ? end - c->fa.cap - keep : 0);
	if (err)
		goto out;
	ct_begin(c);
	err = sfs_evict_compact(&io, &l, &c->id_root, &units);
	if (err) {
		ct_abort(c);
		goto out;
	}
	err = ct_commit(c);
	if (!err)
		err = sfs_evict_release(&l, end, &c->fa, c,
					ct_write_direct);
	if (!err)
		err = refresh_heads(m, 0);
	if (m->verbose)
		printf("  evict: %llu of %llu dropped, %u units shorter\n",
		       (unsigned long long)rep.dropped,
		       (unsigned long long)rep.scanned, units);
out:
	sfs_evlist_free(&l);
	/* With a window open the model is ahead of what is committed. */
	if (!err && !m->pending)
		err = sfs_mut_verify_committed(m);
	else if (!err && ct_check(c))
		err = -EUCLEAN;
	return err;
}

static int run_defrag(struct sfs_mut *m, u64 room, struct sfs_defrag_report *out)
{
	struct ct *c = &m->c;
	struct sfs_defrag_report rep = { 0 };
	struct sfs_defrag_io io = {
		.cow = &c->cow, .cat = &c->cat, .fa = &c->fa, .hdr = &c->hdr,
		.key_root = c->hdr.key_root, .id_root = c->hdr.id_root,
		.room = room,
	};
	int err;

	ct_begin(c);
	err = sfs_defrag_run(&io, &rep);
	if (err) {
		ct_abort(c);
		return err;
	}
	c->key_root = io.key_root;
	c->id_root = io.id_root;
	if (out)
		*out = rep;
	err = ct_commit(c);
	if (!err && room)
		err = ct_find_free(c);
	if (!err)
		err = refresh_heads(m, 0);
	if (m->verbose)
		printf("  defrag: %llu units, %llu bytes moved\n",
		       (unsigned long long)rep.units_moved,
		       (unsigned long long)rep.bytes_moved);
	return err ? err : sfs_mut_verify_committed(m);
}

int sfs_mut_defrag(struct sfs_mut *m, struct sfs_defrag_report *rep)
{
	return run_defrag(m, 0, rep);
}

int sfs_mut_sink(struct sfs_mut *m, u64 room, struct sfs_defrag_report *rep)
{
	return run_defrag(m, room, rep);
}

/* A mount discards this. Rubbish in it shows a block that is still needed. */
static int discard_cb(void *ud, u64 addr, u64 len)
{
	u8 junk[SFS_BASE_BLOCK];
	u64 at;
	int err = 0;

	memset(junk, 0xdb, sizeof(junk));
	for (at = addr; at < addr + len && !err; at += SFS_BASE_BLOCK)
		err = ct_write_direct(ud, at, junk, SFS_BASE_BLOCK);
	return err;
}

int sfs_mut_trim(struct sfs_mut *m, u64 *bytes)
{
	int err;

	/* The other header slot still names what the last commit freed. */
	ct_begin(&m->c);
	err = ct_commit(&m->c);
	*bytes = 0;
	if (!err)
		err = sfs_falloc_take_discardable(&m->c.fa, 0, ~0ULL, 0,
						  discard_cb, &m->c, bytes);
	return err ? err : sfs_mut_verify_committed(m);
}

/* ── Open and close ─────────────────────────────────────────────────────── */

int sfs_mut_open(struct sfs_mut *m, const char *path, u64 grow_mib,
		 const char *seed)
{
	int err;

	memset(m, 0, sizeof(*m));
	m->path = path;
	m->seed = seed;
	m->c.clock = (s64)time(NULL);
	err = reopen(m);
	if (!err && grow_mib && !m->c.hdr.wal_region_offset)
		err = ct_grow(&m->c, grow_mib << 20);
	if (!err)
		err = load_model(m);
	return err;
}

void sfs_mut_close(struct sfs_mut *m)
{
	drop_units(m);
	free(m->units);
	free(m->committed);
	ct_close(&m->c);
}

/* ── Descriptions for the other checks ──────────────────────────────────── */

static unsigned int content_exp(struct sfs_mut *m, const struct sfs_mut_unit *u)
{
	struct sfs_record rec;
	unsigned int exp;

	if (ct_record(&m->c, u->head, &rec))
		return 0;
	exp = rec.content.present ? rec.content.fragsize_exp : 0;
	sfs_record_free(&rec);
	return exp;
}

int sfs_mut_emit_manifest(struct sfs_mut *m, const char *path)
{
	FILE *f = fopen(path, "w");
	const char *sep = "";
	u32 i, k;

	if (!f)
		return -errno;
	for (i = 0; i < m->nunits; i++) {
		const struct sfs_mut_unit *u = m->units[i];
		char sum[65];

		ct_sha256(u->bytes, u->len, sum);
		for (k = 0; k < u->nnames; k++) {
			const char *p = u->names[k];

			if (u->kind == SFS_MK_DIR)
				fprintf(f, "%s\tDIR\t-\n", p);
			else
				fprintf(f, "%s\t%llu\t%s\n#fragexp\t%s\t%u\n", p,
					(unsigned long long)u->len, sum, p,
					content_exp(m, u));
			fprintf(f, "#type\t%s\t%s\n", p, kind_str(u->kind));
			if (u->attr_known)
				fprintf(f, "#attr\t%s\t%o\t%s\t%u:%u\t%lld.%09u\n",
					p, u->mode & 07777, kind_str(u->kind),
					u->uid, u->gid, (long long)u->mtime,
					u->mtime_nsec);
		}
	}
	/* Every name, so that one too many is seen as well. */
	fprintf(f, "#ls\t\t");
	for (i = 0; i < m->nunits; i++)
		for (k = 0; k < m->units[i]->nnames; k++, sep = ",")
			fprintf(f, "%s%s", sep, m->units[i]->names[k]);
	fputc('\n', f);
	return fclose(f) ? -EIO : 0;
}

int sfs_mut_emit_expect(struct sfs_mut *m, const char *path)
{
	FILE *f = fopen(path, "w");
	u32 i, k;

	if (!f)
		return -errno;
	for (i = 0; i < m->nunits; i++) {
		const struct sfs_mut_unit *u = m->units[i];
		char sum[65];

		ct_sha256(u->bytes, u->len, sum);
		for (k = 0; k < u->nnames; k++) {
			if (u->kind != SFS_MK_DIR)
				fprintf(f, "cur\t%s\t%llu\t%s\n", u->names[k],
					(unsigned long long)u->len, sum);
			/* The `Attr` line of sfs-stat. */
			if (u->attr_known)
				fprintf(f, "attr\t%s\t%s mode=%o uid=%u gid=%u "
					"mtime=%lld.%09u\n", u->names[k],
					kind_str(u->kind), u->mode, u->uid,
					u->gid, (long long)u->mtime,
					u->mtime_nsec);
		}
	}
	return fclose(f) ? -EIO : 0;
}

/* ── Script ─────────────────────────────────────────────────────────────── */

static int run_line(struct sfs_mut *m, const char *line)
{
	char op[32] = "", a[512] = "", b[512] = "", d[64] = "", e[64] = "";
	unsigned long long u, v, w;
	u64 bytes;
	int err;

	sscanf(line, "%31s %511s %511s %63s %63s", op, a, b, d, e);
	u = strtoull(b, NULL, strcmp(op, "chmod") == 0 ? 8 : 10);
	v = strtoull(d, NULL, 10);
	w = strtoull(e, NULL, 10);

	if (strcmp(op, "create") == 0)
		return sfs_mut_create(m, a, u, (u32)v);
	if (strcmp(op, "write") == 0)
		return sfs_mut_write(m, a, u, v, (u32)w);
	if (strcmp(op, "truncate") == 0)
		return sfs_mut_truncate(m, a, u);
	if (strcmp(op, "extend") == 0)
		return sfs_mut_extend(m, a, u);
	if (strcmp(op, "unlink") == 0)
		return sfs_mut_unlink(m, a);
	if (strcmp(op, "rename") == 0)
		return sfs_mut_rename(m, a, b);
	if (strcmp(op, "link") == 0)
		return sfs_mut_link(m, a, b);
	if (strcmp(op, "mkdir") == 0)
		return sfs_mut_mkdir(m, a);
	if (strcmp(op, "symlink") == 0)
		return sfs_mut_symlink(m, a, b);
	if (strcmp(op, "chmod") == 0)
		return sfs_mut_chmod(m, a, (u32)u);
	if (strcmp(op, "crash") == 0)
		return sfs_mut_crash(m, strtoull(a, NULL, 10));
	if (strcmp(op, "reopen") == 0)
		return sfs_mut_reopen(m);
	if (strcmp(op, "verify") == 0)
		return sfs_mut_verify_committed(m);

	err = sfs_mut_publish(m);
	if (strcmp(op, "publish") == 0 || err)
		return err;
	if (strcmp(op, "evict") == 0)
		return sfs_mut_evict(m, strtoull(a, NULL, 10), u);
	if (strcmp(op, "defrag") == 0)
		return sfs_mut_defrag(m, NULL);
	if (strcmp(op, "sink") == 0)
		return sfs_mut_sink(m, strtoull(a, NULL, 10), NULL);
	if (strcmp(op, "trim") == 0)
		return sfs_mut_trim(m, &bytes);
	return -EOPNOTSUPP;
}

int sfs_mut_run_script(struct sfs_mut *m, FILE *script)
{
	char line[2048];
	int no = 0, err;

	while (fgets(line, sizeof(line), script)) {
		no++;
		line[strcspn(line, "\n")] = 0;
		if (line[0] == '#' || line[0] == 0)
			continue;
		err = run_line(m, line);
		if (err) {
			fprintf(stderr, "  line %d: %s: %s\n", no, line,
				strerror(-err));
			return err;
		}
	}
	return 0;
}

#ifndef SFS_MUT_NO_MAIN
int main(int argc, char **argv)
{
	struct sfs_mut m;
	const char *img = NULL, *seed = NULL, *scriptf = NULL;
	const char *manifest = NULL, *expect = NULL;
	u64 grow = 8;
	FILE *script = stdin;
	int i, err;

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--sign-seed") == 0 && i + 1 < argc)
			seed = argv[++i];
		else if (strcmp(argv[i], "--grow") == 0 && i + 1 < argc)
			grow = strtoull(argv[++i], NULL, 10);
		else if (strcmp(argv[i], "--script") == 0 && i + 1 < argc)
			scriptf = argv[++i];
		else if (strcmp(argv[i], "--manifest") == 0 && i + 1 < argc)
			manifest = argv[++i];
		else if (strcmp(argv[i], "--expect") == 0 && i + 1 < argc)
			expect = argv[++i];
		else if (!img)
			img = argv[i];
		else
			img = NULL, i = argc;
	}
	if (!img) {
		fprintf(stderr,
			"usage: %s <container> [--sign-seed HEX] [--grow MIB]\n"
			"       [--script FILE] [--manifest FILE] [--expect FILE]\n"
			"operations, one per line:\n"
			"  create PATH LEN SEED    write PATH OFF LEN SEED\n"
			"  truncate PATH LEN       extend PATH LEN\n"
			"  rename FROM TO          link FROM TO\n"
			"  unlink PATH             mkdir PATH\n"
			"  symlink PATH TARGET     chmod PATH MODE\n"
			"  publish  verify  reopen  crash WRITES\n"
			"  evict [AGE [KEEP]]  defrag  sink ROOM  trim\n", argv[0]);
		return 2;
	}
	if (scriptf) {
		script = fopen(scriptf, "r");
		if (!script) {
			perror(scriptf);
			return 1;
		}
	}
	err = sfs_mut_open(&m, img, grow, seed);
	m.verbose = 1;
	if (!err)
		err = sfs_mut_run_script(&m, script);
	if (!err)
		err = sfs_mut_publish(&m);
	if (!err)
		err = sfs_mut_verify_committed(&m);
	if (!err && manifest)
		err = sfs_mut_emit_manifest(&m, manifest);
	if (!err && expect)
		err = sfs_mut_emit_expect(&m, expect);
	if (scriptf)
		fclose(script);
	printf("== sfs_mut %s: %s (%llu commits) ==\n", img,
	       err || m.fail ? "FAIL" : "PASS",
	       (unsigned long long)m.publishes);
	sfs_mut_close(&m);
	return err || m.fail ? 1 : 0;
}
#endif /* SFS_MUT_NO_MAIN */
