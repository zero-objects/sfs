/* SPDX-License-Identifier: GPL-2.0 */
/*
 * What the portable format code needs from its surroundings: memory, errno,
 * string functions. The kernel module and the userspace harness compile the
 * same .c files over this header.
 *
 * Allocations are GFP_NOFS (the commit path runs under writeback) and may be
 * vmalloc'ed: sizes come from the container.
 */
#ifndef _SFS_PORT_H
#define _SFS_PORT_H

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/printk.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/sort.h>
#include <linux/string.h>
#define sfs_alloc(n)  kvmalloc((n), GFP_NOFS)
#define sfs_zalloc(n) kvzalloc((n), GFP_NOFS)
#define sfs_free(p)   kvfree(p)
#define sfs_cond_resched() cond_resched()
#define sfs_sort(base, n, size, cmp) sort((base), (n), (size), (cmp), NULL)
#define sfs_warn(fmt, ...) pr_warn_ratelimited("sfs: " fmt "\n", ##__VA_ARGS__)
#else
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
/* malloc(0) may return NULL, which would read as a lack of memory. */
static inline size_t sfs_atleast1(size_t n)
{
	return n ? n : 1;
}
#define sfs_alloc(n)  malloc(sfs_atleast1(n))
#define sfs_zalloc(n) calloc(1, sfs_atleast1(n))
#define sfs_free(p)   free(p)
#define sfs_cond_resched() do {} while (0)
/* An empty list has no array, and qsort() wants one. */
#define sfs_sort(base, n, size, cmp) \
	((n) ? qsort((base), (n), (size), (cmp)) : (void)0)
#define sfs_warn(fmt, ...) fprintf(stderr, "sfs: " fmt "\n", ##__VA_ARGS__)
/* Linux errno values; the harness also builds on macOS. */
#ifndef EUCLEAN
#define EUCLEAN 117
#endif
#ifndef EKEYREJECTED
#define EKEYREJECTED 129
#endif
#ifndef ENOKEY
#define ENOKEY 126
#endif
#endif

#endif /* _SFS_PORT_H */
