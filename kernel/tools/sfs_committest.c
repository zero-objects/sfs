// SPDX-License-Identifier: GPL-2.0
/*
 * sfs_committest — a header commit changes what it should and nothing else.
 *
 * The header has fields the driver does not interpret (identity, Writer-Set,
 * pending WAL, salt, commit head, key ring). A commit must hand them on byte by
 * byte. Here they are filled with patterns, and the slot a commit writes is
 * compared with the body it started from.
 *
 * Usage: sfs_committest <container>   (not changed)
 */
#include "sfs_test.h"

static int in(u32 i, u32 off, u32 len)
{
	return i >= off && i < off + len;
}

int main(int argc, char **argv)
{
	struct sfs_commit_head n = {
		.key_root = 0x1111000, .id_root = 0x2222000,
		.tail_low = 0x3333000, .frontier = 0x4444000,
	};
	u8 body[SFS_HEADER_BODY_LEN], slot[2][SFS_BASE_BLOCK], back[256];
	u8 key[32];
	struct sfs_header h;
	struct ct c;
	u32 i, round;
	int err;

	if (argc != 2) {
		fprintf(stderr, "usage: %s <container>\n", argv[0]);
		return 2;
	}
	if (ct_open(&c, argv[1], CT_RO, NULL))
		return 1;
	ct_root_key(key);
	/* Every byte but the ones a parser needs. */
	memcpy(body, c.body, sizeof(body));
	for (i = 0; i < sizeof(body); i++)
		if (!in(i, 0, SFS_H_KEY_ROOT_OFF) &&
		    !in(i, SFS_H_SIGN_MODE_OFF, 1) &&
		    !in(i, SFS_H_CONTENT_CIPHER_OFF, 2) &&
		    !in(i, SFS_H_COMMIT_SEQ_OFF, 8))
			body[i] = (u8)(i * 37 + 11);
	n.commit_seq = c.hdr.commit_seq;
	err = sfs_enc_header_commit(&c.crypto, slot[0], body, &n);
	CHECK(err == 0, "encode: %d", err);

	for (round = 1; round <= 3; round++) {
		int at = round & 1;

		n.commit_seq++;
		if (round == 3) {
			n.key_root += 0x2000;
			n.id_root += 0x3000;
			n.frontier += 0x5000;
			n.tail_low -= 0x1000;
		}
		err = sfs_enc_header_commit(&c.crypto, slot[at], body, &n);
		CHECK(err == 0, "encode: %d", err);
		err = sfs_header_parse(&sfs_openssl_backend, key, slot[0],
				       slot[1], &h, back);
		CHECK(err == 0, "round %u: parse: %d", round, err);
		CHECK(h.commit_seq == n.commit_seq, "round %u: slot %d is not "
		      "the active one", round, at);
		CHECK(h.key_root == n.key_root && h.id_root == n.id_root &&
		      h.tail_low == n.tail_low && h.frontier == n.frontier,
		      "round %u: the fields of the commit", round);
		CHECK(h.changes_root == SFS_CHANGES_UNKNOWN,
		      "round %u: a change set nobody keeps", round);
		for (i = 0; i < sizeof(body); i++)
			CHECK(back[i] == body[i] ||
			      in(i, SFS_H_KEY_ROOT_OFF, 8) ||
			      in(i, SFS_H_ID_ROOT_OFF, 8) ||
			      in(i, SFS_H_COMMIT_SEQ_OFF, 8) ||
			      in(i, SFS_H_TAIL_LOW_OFF, 8) ||
			      in(i, SFS_H_FRONTIER_OFF, 8) ||
			      in(i, SFS_H_CHANGES_ROOT_OFF, 8),
			      "round %u: byte %u changed", round, i);
		memcpy(body, back, sizeof(body));
	}

	/* The newer slot is torn: the older one counts. */
	slot[1][100] ^= 1;
	err = sfs_header_parse(&sfs_openssl_backend, key, slot[0], slot[1], &h,
			       back);
	CHECK(err == 0 && h.commit_seq == n.commit_seq - 1,
	      "a torn slot: %d, commit %llu", err,
	      (unsigned long long)h.commit_seq);
	slot[1][100] ^= 1;
	/* It has a right crc and a wrong MAC: no way back to the older one. */
	slot[1][100] ^= 1;
	sfs_put32(slot[1] + SFS_HEADER_BODY_LEN,
		  sfs_crc32(slot[1], SFS_HEADER_BODY_LEN));
	err = sfs_header_parse(&sfs_openssl_backend, key, slot[0], slot[1], &h,
			       back);
	CHECK(err == -EBADMSG, "a forged slot: %d", err);
	/* Another key. */
	key[0] ^= 1;
	memset(slot[1], 0, sizeof(slot[1]));
	err = sfs_header_parse(&sfs_openssl_backend, key, slot[0], slot[1], &h,
			       back);
	CHECK(err == -EBADMSG, "another key: %d", err);
	ct_close(&c);
	return test_result("committest");
}
