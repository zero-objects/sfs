// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_bigrec — a record of several MiB.
 *
 * One unit of 120000 fragments, all holes: its record is longer than what the
 * kernel gets as one piece of physical memory (4 MiB), so the module takes the
 * path over vmalloc for it. Written and read here with the same code; the
 * container stays on disk for a mount in the VM (/sparse.huge, all zeros).
 *
 * Usage: sfs_bigrec <out>
 */
#include "sfs_test.h"

#define NFRAGS 120000u

int main(int argc, char **argv)
{
	static const struct ct_new plain = {
		.content_cipher = SFS_CIPHER_NONE,
	};
	static const u8 vv[] = { 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0 };
	struct sfs_record r = {
		.form = SFS_REC_FORM_V14,
		.content = {
			.present = 1, .fragsize_exp = 12, .nfrags = NFRAGS,
			.last_frag_len = SFS_BASE_BLOCK, .vv = vv,
			.vv_len = sizeof(vv),
		},
	}, back;
	struct sfs_names names = { 0 };
	u8 *binding = NULL, raw[SFS_BASE_BLOCK];
	struct ct c;
	u64 addr, head;
	u32 i;
	int err;

	if (argc != 2) {
		fprintf(stderr, "usage: %s <out>\n", argv[0]);
		return 2;
	}
	err = ct_create(argv[1], 64ull << 20, &plain);
	if (!err)
		err = ct_open(&c, argv[1], CT_RW, NULL);
	if (err)
		return 1;
	r.content.frags = calloc(NFRAGS, sizeof(*r.content.frags));
	memset(r.uuid, 0x5a, sizeof(r.uuid));
	err = sfs_names_add(&names, sfs_root_parent,
			    (const u8 *)"sparse.huge", 11);
	if (!err)
		err = sfs_binding_encode(&names, NULL, 0, 0, &binding,
					 &r.binding_len);
	r.binding = binding;
	ct_begin(&c);
	if (!err)
		err = sfs_cow_put_record(&c.cow, &r, SFS_COW_FRESH, &addr);
	if (!err)
		err = ct_put_head(&c, r.uuid, addr);
	if (!err)
		err = ct_put_key(&c, "/sparse.huge", r.uuid);
	if (!err)
		err = ct_commit(&c);
	CHECK(err == 0, "write: %d", err);

	err = ct_record_of(&c, "/sparse.huge", &head, &back);
	CHECK(err == 0 && head == addr, "read: %d", err);
	if (!err) {
		CHECK(ct_read_block(&c, addr, raw) == 0 &&
		      sfs_record_env_len(raw) > (4u << 20),
		      "the record is no longer than 4 MiB");
		CHECK(back.content.nfrags == NFRAGS &&
		      sfs_record_size(&back) == (u64)NFRAGS * SFS_BASE_BLOCK,
		      "%u fragments", back.content.nfrags);
		for (i = 0; i < back.content.nfrags; i++)
			CHECK(sfs_frag_is_hole(&back.content.frags[i]),
			      "fragment %u", i);
		printf("  a record of %llu bytes\n",
		       (unsigned long long)sfs_record_env_len(raw));
		sfs_record_free(&back);
	}
	CHECK(ct_check(&c) == 0, "the container");
	ct_close(&c);
	free(r.content.frags);
	sfs_free(binding);
	sfs_names_free(&names);
	return test_result("bigrec");
}
