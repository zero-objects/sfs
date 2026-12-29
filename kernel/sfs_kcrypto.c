// SPDX-License-Identifier: GPL-2.0
/*
 * sfs crypto primitives of the module, on the crypto API of the kernel.
 *
 * struct sfs_crypto_backend (sfs_crypto.h) is what the portable code calls:
 * HMAC-SHA256, SHA-256, SHA-512, AES-256-XTS and AES-256-GCM with the caller's
 * key. All key, nonce and tweak derivation is in sfs_crypto.c. The backend of
 * the tools (tools/sfs_backend_openssl.c) gives the same bytes.
 *
 * On top of that every mount has transforms of its own whose keys are set once:
 * content (XTS, GCM) and the fragment MAC. The crypto API allows any number of
 * concurrent requests on one transform as long as nobody calls setkey, so they
 * need no lock and one stream of data uses all CPUs.
 *
 * crypto_alloc_{shash,skcipher,aead} are EXPORT_SYMBOL_GPL.
 */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/mutex.h>
#include <linux/sched.h>
#include <linux/string.h>
#include <linux/scatterlist.h>
#include <linux/minmax.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>

#include <crypto/hash.h>
#include <crypto/skcipher.h>
#include <crypto/aead.h>
#include <linux/crypto.h>

#include "sfs_fs.h"

/*
 * Transforms for the lifetime of the module. The keyed ones serve keys that
 * change from call to call (HKDF, metadata, content before the mount has its
 * own), so setkey and the operation are one critical section.
 */
static struct crypto_shash    *sfs_hmac_tfm;	/* hmac(sha256) */
static struct crypto_skcipher *sfs_xts_tfm;	/* xts(aes) */
static struct crypto_aead     *sfs_gcm_tfm;	/* gcm(aes) */
static struct crypto_shash    *sfs_sha256_tfm;	/* no key, no lock */
static struct crypto_shash    *sfs_sha512_tfm;

static DEFINE_MUTEX(sfs_hmac_lock);
static DEFINE_MUTEX(sfs_xts_lock);
static DEFINE_MUTEX(sfs_gcm_lock);

/* ── Hashes ─────────────────────────────────────────────────────────────── */

struct k_seg {
	const u8 *p;
	u32 len;
};

/* A fragment has up to 4 MiB; the assembler code of a hash runs with preemption
 * off for one update. */
#define K_HASH_STEP (64u * 1024)

static int k_digest(struct crypto_shash *tfm, const struct k_seg *seg, int n,
		    u8 *out)
{
	SHASH_DESC_ON_STACK(desc, tfm);
	int err, i;

	desc->tfm = tfm;
	err = crypto_shash_init(desc);
	for (i = 0; i < n && !err; i++) {
		const u8 *p = seg[i].p;
		u32 left = seg[i].len;

		if (left && !p)
			err = -EINVAL;
		while (left && !err) {
			u32 step = min(left, K_HASH_STEP);

			err = crypto_shash_update(desc, p, step);
			p += step;
			left -= step;
			if (left)
				cond_resched();
		}
	}
	if (!err)
		err = crypto_shash_final(desc, out);
	shash_desc_zero(desc);
	return err;
}

static int sfs_k_hmac_sha256_2(const u8 *key, u32 key_len, const u8 *p1, u32 l1,
			       const u8 *p2, u32 l2, u8 out[32])
{
	const struct k_seg seg[2] = { { p1, l1 }, { p2, l2 } };
	int err;

	if ((!key && key_len) || !out || !sfs_hmac_tfm)
		return -EINVAL;
	mutex_lock(&sfs_hmac_lock);
	err = crypto_shash_setkey(sfs_hmac_tfm, key, key_len);
	if (!err)
		err = k_digest(sfs_hmac_tfm, seg, 2, out);
	mutex_unlock(&sfs_hmac_lock);
	return err;
}

static int sfs_k_hmac_sha256(const u8 *key, u32 key_len, const u8 *msg,
			     u32 msg_len, u8 out[32])
{
	return sfs_k_hmac_sha256_2(key, key_len, msg, msg_len, NULL, 0, out);
}

static int sfs_k_sha256(const u8 *p1, u32 l1, const u8 *p2, u32 l2,
			const u8 *p3, u32 l3, u8 out[32])
{
	const struct k_seg seg[3] = { { p1, l1 }, { p2, l2 }, { p3, l3 } };

	if (!out || !sfs_sha256_tfm)
		return -EINVAL;
	return k_digest(sfs_sha256_tfm, seg, 3, out);
}

static int sfs_k_sha512(const u8 *p1, u32 l1, const u8 *p2, u32 l2,
			const u8 *p3, u32 l3, u8 out[64])
{
	const struct k_seg seg[3] = { { p1, l1 }, { p2, l2 }, { p3, l3 } };

	if (!out || !sfs_sha512_tfm)
		return -EINVAL;
	return k_digest(sfs_sha512_tfm, seg, 3, out);
}

/* ── Buffers for a request ──────────────────────────────────────────────── */

/*
 * A buffer a scatterlist may point to. The caller's can be on the stack or
 * reach into another one, so requests run in place in a copy. Records (up to 64
 * MiB) and fragments (up to 4 MiB) are beyond what kmalloc gives reliably:
 * kvmalloc, with one entry per page if the memory is from vmalloc.
 */
struct k_buf {
	u8 *p;
	u32 len;
	struct scatterlist one, *sg, *many;
};

static int k_buf_alloc(struct k_buf *b, u32 len)
{
	unsigned int n, i;
	u32 off = 0;

	b->many = NULL;
	b->len = len;
	b->p = kvmalloc(len, GFP_NOFS);
	if (!b->p)
		return -ENOMEM;
	if (!is_vmalloc_addr(b->p)) {
		sg_init_one(&b->one, b->p, len);
		b->sg = &b->one;
		return 0;
	}
	n = DIV_ROUND_UP(len, PAGE_SIZE);
	b->many = kvmalloc_array(n, sizeof(*b->many), GFP_NOFS);
	if (!b->many) {
		kvfree(b->p);
		return -ENOMEM;
	}
	sg_init_table(b->many, n);
	for (i = 0; i < n; i++) {
		u32 part = min_t(u32, PAGE_SIZE, len - off);

		sg_set_page(&b->many[i], vmalloc_to_page(b->p + off), part, 0);
		off += part;
	}
	b->sg = b->many;
	return 0;
}

static void k_buf_free(struct k_buf *b)
{
	kvfree(b->many);
	memzero_explicit(b->p, b->len);
	kvfree(b->p);
}

/* ── AES-256-XTS ────────────────────────────────────────────────────────── */

/*
 * One request in place over `sg` with the key `tfm` has. The IV is the raw
 * tweak; xts(aes) steals ciphertext itself where len is no multiple of 16.
 */
static int k_xts_sg(struct crypto_skcipher *tfm, const u8 iv[16],
		    struct scatterlist *sg, u32 len, bool encrypt)
{
	struct skcipher_request *req;
	DECLARE_CRYPTO_WAIT(wait);
	u8 ivbuf[16];
	int err;

	if (len < 16)
		return -EINVAL;
	req = skcipher_request_alloc(tfm, GFP_NOFS);
	if (!req)
		return -ENOMEM;
	memcpy(ivbuf, iv, sizeof(ivbuf));
	skcipher_request_set_callback(req, CRYPTO_TFM_REQ_MAY_SLEEP |
				      CRYPTO_TFM_REQ_MAY_BACKLOG,
				      crypto_req_done, &wait);
	skcipher_request_set_crypt(req, sg, sg, len, ivbuf);
	err = crypto_wait_req(encrypt ? crypto_skcipher_encrypt(req)
				      : crypto_skcipher_decrypt(req), &wait);
	skcipher_request_free(req);
	return err;
}

static int k_xts(struct crypto_skcipher *tfm, const u8 iv[16], const u8 *in,
		 u8 *out, u32 len, bool encrypt)
{
	struct k_buf b;
	int err;

	if (len < 16)
		return -EINVAL;
	err = k_buf_alloc(&b, len);
	if (err)
		return err;
	memcpy(b.p, in, len);
	err = k_xts_sg(tfm, iv, b.sg, len, encrypt);
	if (!err)
		memcpy(out, b.p, len);
	k_buf_free(&b);
	return err;
}

static int k_xts_keyed(const u8 key[64], const u8 iv[16], const u8 *in, u8 *out,
		       u32 len, bool encrypt)
{
	int err;

	if (!key || !iv || !in || !out || !sfs_xts_tfm)
		return -EINVAL;
	mutex_lock(&sfs_xts_lock);
	err = crypto_skcipher_setkey(sfs_xts_tfm, key, 64);
	if (!err)
		err = k_xts(sfs_xts_tfm, iv, in, out, len, encrypt);
	mutex_unlock(&sfs_xts_lock);
	return err;
}

static int sfs_k_xts_decrypt(const u8 key[64], const u8 iv[16], const u8 *in,
			     u8 *out, u32 len)
{
	return k_xts_keyed(key, iv, in, out, len, false);
}

static int sfs_k_xts_encrypt(const u8 key[64], const u8 iv[16], const u8 *in,
			     u8 *out, u32 len)
{
	return k_xts_keyed(key, iv, in, out, len, true);
}

/* ── AES-256-GCM ────────────────────────────────────────────────────────── */

/* One request in place over `sg` = aad ‖ text ‖ tag16, with the key `tfm` has.
 * -EBADMSG if the tag of a decryption is wrong. */
static int k_gcm_sg(struct crypto_aead *tfm, const u8 nonce[12],
		    struct scatterlist *sg, u32 aad_len, u32 len, bool encrypt)
{
	struct aead_request *req;
	DECLARE_CRYPTO_WAIT(wait);
	u8 ivbuf[12];
	int err;

	req = aead_request_alloc(tfm, GFP_NOFS);
	if (!req)
		return -ENOMEM;
	memcpy(ivbuf, nonce, sizeof(ivbuf));
	aead_request_set_callback(req, CRYPTO_TFM_REQ_MAY_SLEEP |
				  CRYPTO_TFM_REQ_MAY_BACKLOG,
				  crypto_req_done, &wait);
	aead_request_set_ad(req, aad_len);
	aead_request_set_crypt(req, sg, sg,
			       encrypt ? len : len + SFS_GCM_TAG_LEN, ivbuf);
	err = crypto_wait_req(encrypt ? crypto_aead_encrypt(req)
				      : crypto_aead_decrypt(req), &wait);
	aead_request_free(req);
	return err;
}

static int k_gcm(struct crypto_aead *tfm, const u8 nonce[12], const u8 *aad,
		 u32 aad_len, const u8 *in, u32 len, u8 *out, u8 *tag,
		 bool encrypt)
{
	struct k_buf b;
	int err;

	if ((aad_len && !aad) || (len && (!in || !out)) || !nonce || !tag ||
	    aad_len > PAGE_SIZE || len > INT_MAX - PAGE_SIZE - SFS_GCM_TAG_LEN)
		return -EINVAL;
	err = k_buf_alloc(&b, aad_len + len + SFS_GCM_TAG_LEN);
	if (err)
		return err;
	if (aad_len)
		memcpy(b.p, aad, aad_len);
	if (len)
		memcpy(b.p + aad_len, in, len);
	if (!encrypt)
		memcpy(b.p + aad_len + len, tag, SFS_GCM_TAG_LEN);
	err = k_gcm_sg(tfm, nonce, b.sg, aad_len, len, encrypt);
	if (!err && len)
		memcpy(out, b.p + aad_len, len);
	if (!err && encrypt)
		memcpy(tag, b.p + aad_len + len, SFS_GCM_TAG_LEN);
	k_buf_free(&b);
	return err;
}

static int k_gcm_keyed(const u8 key[32], const u8 nonce[12], const u8 *aad,
		       u32 aad_len, const u8 *in, u32 len, u8 *out, u8 *tag,
		       bool encrypt)
{
	int err;

	if (!key || !sfs_gcm_tfm)
		return -EINVAL;
	mutex_lock(&sfs_gcm_lock);
	err = crypto_aead_setkey(sfs_gcm_tfm, key, 32);
	if (!err)
		err = k_gcm(sfs_gcm_tfm, nonce, aad, aad_len, in, len, out, tag,
			    encrypt);
	mutex_unlock(&sfs_gcm_lock);
	return err;
}

static int sfs_k_gcm_open(const u8 key[32], const u8 nonce[12], const u8 *aad,
			  u32 aad_len, const u8 *in, u32 ct_len,
			  const u8 tag[16], u8 *out)
{
	/* Only an encryption writes the tag. */
	return k_gcm_keyed(key, nonce, aad, aad_len, in, ct_len, out, (u8 *)tag,
			   false);
}

static int sfs_k_gcm_seal(const u8 key[32], const u8 nonce[12], const u8 *aad,
			  u32 aad_len, const u8 *in, u32 in_len, u8 *out,
			  u8 tag[16])
{
	return k_gcm_keyed(key, nonce, aad, aad_len, in, in_len, out, tag, true);
}

const struct sfs_crypto_backend sfs_kcrypto_backend = {
	.hmac_sha256   = sfs_k_hmac_sha256,
	.hmac_sha256_2 = sfs_k_hmac_sha256_2,
	.sha256        = sfs_k_sha256,
	.sha512        = sfs_k_sha512,
	.xts_decrypt   = sfs_k_xts_decrypt,
	.gcm_open      = sfs_k_gcm_open,
	.xts_encrypt   = sfs_k_xts_encrypt,
	.gcm_seal      = sfs_k_gcm_seal,
};

/* ── Transforms of a mount ──────────────────────────────────────────────── */

struct sfs_kcrypto_ctx {
	struct crypto_skcipher *xts;	/* only if the container uses XTS */
	struct crypto_aead *gcm;	/* always: a re-encryption that stopped
					 * leaves fragments of either kind */
	struct crypto_shash *mac;	/* hmac(sha256) with k_int */
};

static int kctx_gcm(struct sfs_kcrypto_ctx *kc, struct sfs_crypto *c)
{
	struct crypto_aead *tfm = crypto_alloc_aead("gcm(aes)", 0, 0);
	int err;

	if (IS_ERR(tfm))
		return PTR_ERR(tfm);
	kc->gcm = tfm;
	err = crypto_aead_setauthsize(tfm, SFS_GCM_TAG_LEN);
	return err ? err : crypto_aead_setkey(tfm, c->gcm_ckey, 32);
}

static int kctx_xts(struct sfs_kcrypto_ctx *kc, struct sfs_crypto *c)
{
	struct crypto_skcipher *tfm = crypto_alloc_skcipher("xts(aes)", 0, 0);
	u8 key[64];
	int err;

	if (IS_ERR(tfm))
		return PTR_ERR(tfm);
	kc->xts = tfm;
	err = sfs_hkdf_sha256(c->be, (const u8 *)SFS_XTS_KEY_SALT,
			      sizeof(SFS_XTS_KEY_SALT) - 1, c->root_key, 32,
			      (const u8 *)SFS_XTS_KEY_INFO,
			      sizeof(SFS_XTS_KEY_INFO) - 1, key, sizeof(key));
	if (!err)
		err = crypto_skcipher_setkey(tfm, key, sizeof(key));
	memzero_explicit(key, sizeof(key));
	return err;
}

static int kctx_mac(struct sfs_kcrypto_ctx *kc, struct sfs_crypto *c)
{
	struct crypto_shash *tfm = crypto_alloc_shash("hmac(sha256)", 0, 0);

	if (IS_ERR(tfm))
		return PTR_ERR(tfm);
	kc->mac = tfm;
	return crypto_shash_setkey(tfm, c->k_int, sizeof(c->k_int));
}

/* After sfs_crypto_init() and sfs_keyring_load(): sets c->kctx. */
int sfs_kcrypto_setup(struct sfs_crypto *c)
{
	struct sfs_kcrypto_ctx *kc;
	int err;

	if (!c->gcm_ckey_ready || !c->k_int_ready)
		return -EINVAL;
	kc = kzalloc(sizeof(*kc), GFP_KERNEL);
	if (!kc)
		return -ENOMEM;
	c->kctx = kc;
	err = kctx_gcm(kc, c);
	if (!err && c->content_cipher == SFS_CIPHER_XTS)
		err = kctx_xts(kc, c);
	if (!err)
		err = kctx_mac(kc, c);
	if (err) {
		pr_err("sfs: the ciphers of the mount: %d\n", err);
		sfs_kcrypto_teardown(c);
	}
	return err;
}

void sfs_kcrypto_teardown(struct sfs_crypto *c)
{
	struct sfs_kcrypto_ctx *kc = c ? c->kctx : NULL;

	if (!kc)
		return;
	/* All three take NULL. */
	crypto_free_skcipher(kc->xts);
	crypto_free_aead(kc->gcm);
	crypto_free_shash(kc->mac);
	kfree(kc);
	c->kctx = NULL;
}

bool sfs_kcrypto_xts_active(struct sfs_crypto *c)
{
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return kc && kc->xts;
}

bool sfs_kcrypto_gcm_active(struct sfs_crypto *c)
{
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return kc && kc->gcm;
}

bool sfs_kcrypto_mac_active(struct sfs_crypto *c)
{
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return kc && kc->mac;
}

int sfs_kcrypto_xts_decrypt(struct sfs_crypto *c, const u8 iv[16],
			    const u8 *in, u8 *out, u32 len)
{
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return k_xts(kc->xts, iv, in, out, len, false);
}

int sfs_kcrypto_xts_encrypt(struct sfs_crypto *c, const u8 iv[16],
			    const u8 *in, u8 *out, u32 len)
{
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return k_xts(kc->xts, iv, in, out, len, true);
}

/* In place in the pages of the page cache (sfs_data.c): no copy at all. */
int sfs_kcrypto_xts_decrypt_sg(struct sfs_crypto *c, const u8 iv[16],
			       struct scatterlist *sg, u32 len)
{
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return k_xts_sg(kc->xts, iv, sg, len, false);
}

int sfs_kcrypto_gcm_open_mount_sg(struct sfs_crypto *c, const u8 nonce[12],
				  struct scatterlist *sg, u32 aad_len,
				  u32 ct_len)
{
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return k_gcm_sg(kc->gcm, nonce, sg, aad_len, ct_len, false);
}

int sfs_kcrypto_gcm_open_mount(struct sfs_crypto *c, const u8 nonce[12],
			       const u8 *aad, u32 aad_len, const u8 *in,
			       u32 ct_len, const u8 tag[16], u8 *out)
{
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return k_gcm(kc->gcm, nonce, aad, aad_len, in, ct_len, out, (u8 *)tag,
		     false);
}

int sfs_kcrypto_gcm_seal_mount(struct sfs_crypto *c, const u8 nonce[12],
			       const u8 *aad, u32 aad_len, const u8 *in,
			       u32 in_len, u8 *out, u8 tag[16])
{
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return k_gcm(kc->gcm, nonce, aad, aad_len, in, in_len, out, tag, true);
}

int sfs_kcrypto_mac(struct sfs_crypto *c, const u8 *p1, u32 l1, const u8 *p2,
		    u32 l2, u8 out[32])
{
	const struct k_seg seg[2] = { { p1, l1 }, { p2, l2 } };
	struct sfs_kcrypto_ctx *kc = c->kctx;

	return k_digest(kc->mac, seg, 2, out);
}

/* ── Module ─────────────────────────────────────────────────────────────── */

static struct crypto_shash *k_shash(const char *name, int *err)
{
	struct crypto_shash *tfm = *err ? NULL : crypto_alloc_shash(name, 0, 0);

	if (IS_ERR(tfm)) {
		*err = PTR_ERR(tfm);
		pr_err("sfs: the kernel has no %s: %d\n", name, *err);
		return NULL;
	}
	return tfm;
}

int sfs_kcrypto_init(void)
{
	int err = 0;

	sfs_hmac_tfm = k_shash("hmac(sha256)", &err);
	sfs_sha256_tfm = k_shash("sha256", &err);
	sfs_sha512_tfm = k_shash("sha512", &err);
	if (err)
		goto fail;
	sfs_xts_tfm = crypto_alloc_skcipher("xts(aes)", 0, 0);
	if (IS_ERR(sfs_xts_tfm)) {
		err = PTR_ERR(sfs_xts_tfm);
		sfs_xts_tfm = NULL;
		pr_err("sfs: the kernel has no xts(aes): %d\n", err);
		goto fail;
	}
	sfs_gcm_tfm = crypto_alloc_aead("gcm(aes)", 0, 0);
	if (IS_ERR(sfs_gcm_tfm)) {
		err = PTR_ERR(sfs_gcm_tfm);
		sfs_gcm_tfm = NULL;
		pr_err("sfs: the kernel has no gcm(aes): %d\n", err);
		goto fail;
	}
	err = crypto_aead_setauthsize(sfs_gcm_tfm, SFS_GCM_TAG_LEN);
	if (!err)
		return 0;
fail:
	sfs_kcrypto_exit();
	return err;
}

void sfs_kcrypto_exit(void)
{
	crypto_free_aead(sfs_gcm_tfm);
	crypto_free_skcipher(sfs_xts_tfm);
	crypto_free_shash(sfs_hmac_tfm);
	crypto_free_shash(sfs_sha256_tfm);
	crypto_free_shash(sfs_sha512_tfm);
	sfs_gcm_tfm = NULL;
	sfs_xts_tfm = NULL;
	sfs_hmac_tfm = NULL;
	sfs_sha256_tfm = NULL;
	sfs_sha512_tfm = NULL;
}

/* ── Self-test at mount ─────────────────────────────────────────────────── */

/*
 * AES-256-XTS of 100 bytes with the key and a tweak of a container Rust wrote:
 * a length that needs ciphertext stealing, which some hardware drivers get
 * wrong. The module then refuses the mount and does not return other bytes.
 */
int sfs_kcrypto_selftest(void)
{
	static const u8 xts_key[64] = {
		0x6b, 0x17, 0xef, 0xef, 0x81, 0x2f, 0xc0, 0x67,
		0xb3, 0xe2, 0xb8, 0x96, 0x93, 0xdb, 0xef, 0x34,
		0x37, 0xab, 0xfe, 0x8d, 0x27, 0xfa, 0x7e, 0xe8,
		0xaf, 0x13, 0x2b, 0x19, 0x30, 0x6f, 0xbe, 0xe1,
		0xea, 0x45, 0x18, 0xe1, 0xf5, 0x13, 0x06, 0x82,
		0x32, 0x4f, 0x90, 0xf0, 0x4e, 0x01, 0x68, 0xa5,
		0x39, 0x27, 0xd2, 0xf1, 0x2b, 0x61, 0x3a, 0xc7,
		0xd2, 0x7d, 0xae, 0xb9, 0x0a, 0xcc, 0x2d, 0x47,
	};
	static const u8 xts_tweak[16] = {
		0x60, 0xd8, 0xa3, 0x77, 0x76, 0x03, 0x33, 0xc9,
		0x77, 0x92, 0xb3, 0x94, 0x49, 0x82, 0x3e, 0xe7,
	};
	static const u8 ct[100] = {
		0x34, 0x55, 0xaf, 0xc9, 0x62, 0x38, 0xff, 0xba,
		0x00, 0x76, 0x49, 0xed, 0x8f, 0x50, 0x8e, 0x04,
		0x93, 0x5a, 0xb4, 0x67, 0x45, 0x5f, 0x24, 0x0b,
		0x53, 0x87, 0xb2, 0x43, 0x15, 0x3e, 0x6c, 0x81,
		0x21, 0xab, 0xa0, 0x38, 0x22, 0x5a, 0xbf, 0x30,
		0xf1, 0x15, 0x1a, 0x74, 0xfb, 0x62, 0xcc, 0xe9,
		0xd5, 0x40, 0xe9, 0x02, 0xec, 0xb2, 0x42, 0xa3,
		0x67, 0x7d, 0x3c, 0x79, 0x71, 0xef, 0x0c, 0xb2,
		0x12, 0x94, 0x52, 0x87, 0x0a, 0x20, 0xd3, 0x37,
		0x8c, 0xb6, 0x9a, 0x9a, 0xdd, 0x7d, 0xcc, 0xa2,
		0x6b, 0xd7, 0x1a, 0x04, 0xc5, 0x28, 0xc4, 0x3c,
		0x7b, 0xc2, 0xbf, 0x0f, 0xbf, 0x85, 0xfd, 0x83,
		0x39, 0x7a, 0xe7, 0x54,
	};
	u8 pt[100];
	int err, i;

	err = sfs_k_xts_decrypt(xts_key, xts_tweak, ct, pt, sizeof(ct));
	if (err) {
		pr_err("sfs: xts(aes) self-test: %d\n", err);
		return err;
	}
	for (i = 0; i < (int)sizeof(pt); i++) {
		if (pt[i] != (u8)i) {
			pr_err("sfs: xts(aes) of this kernel gives other bytes (at %d: 0x%02x, not 0x%02x); the mount is refused\n",
			       i, pt[i], (u8)i);
			return -EOPNOTSUPP;
		}
	}
	return 0;
}
