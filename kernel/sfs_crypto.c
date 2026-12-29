/* SPDX-License-Identifier: GPL-2.0 */
/*
 * sfs_crypto.c — suite layer: HKDF-SHA256, key derivations, content-fragment
 * decrypt (XTS / GCM / NONE) and metadata GCM-open. All AES/HMAC primitives go
 * through struct sfs_crypto_backend (kernel crypto API in the module, OpenSSL
 * in the userspace harness) — this file never calls a cipher directly.
 *
 * Byte-exact against crates/sfs-core/src/crypto, held to it by the vectors of
 * sfs-mkgolden. docs/kernel-driver/04-crypto.md gives an overview.
 *
 * Pure C89 outside crypto; only memcpy plus the shared sfs_format.h helpers.
 */
#include "sfs_crypto.h"

#ifdef __KERNEL__
#include <linux/string.h>
#include <linux/errno.h>
#else
#include <string.h>
#include <errno.h>
/* Linux errno; the harness also builds on macOS. */
#ifndef ENOKEY
#define ENOKEY 126
#endif
#endif

/*
 * Upper bound on the `info` argument we are willing to concatenate on the
 * stack inside HKDF. All call sites in this driver use info <= 52 bytes
 * ("sfs-gcm-nonce-v1"(16) ‖ ctx36(36)); 256 is comfortable headroom while
 * keeping the scratch buffer bounded (no VLA, kernel-safe).
 */
#define SFS_HKDF_INFO_MAX 256

/* ── §3.1 RFC-5869 HKDF-SHA256 (extract-then-expand) ───────────────────────
 *
 * PRK  = HMAC-SHA256(key = salt, msg = ikm)                     [Extract]
 * T(0) = <empty>
 * T(i) = HMAC-SHA256(key = PRK, msg = T(i-1) ‖ info ‖ byte(i))  [Expand]
 * out  = (T(1) ‖ T(2) ‖ …)[0 .. out_len]
 *
 * (Rust hkdf 0.12.4 Hkdf::new(Some(salt),ikm).expand(info,out).)
 */
int sfs_hkdf_sha256(const struct sfs_crypto_backend *be,
		    const u8 *salt, u32 salt_len,
		    const u8 *ikm, u32 ikm_len,
		    const u8 *info, u32 info_len,
		    u8 *out, u32 out_len)
{
	u8 prk[32];
	u8 t[32];
	/* message = T(i-1)[32] ‖ info ‖ counter(1) */
	u8 msg[32 + SFS_HKDF_INFO_MAX + 1];
	u32 done = 0;
	unsigned int block = 0;   /* becomes the RFC counter i (1-based) */
	int ret;

	if (!be || !be->hmac_sha256)
		return -EINVAL;
	if (info_len && !info)
		return -EINVAL;
	if (info_len > SFS_HKDF_INFO_MAX)
		return -EINVAL;
	if (out_len == 0)
		return 0;
	if (!out)
		return -EINVAL;
	/* RFC-5869 caps L at 255*HashLen (counter must fit one byte). */
	if (out_len > 255u * 32u)
		return -EINVAL;

	/* Extract: PRK = HMAC(salt, ikm). salt is always present here (never a
	 * NULL/zero salt). */
	ret = be->hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
	if (ret)
		return ret;

	/* Expand. */
	while (done < out_len) {
		u32 off = 0;
		u32 take;

		if (block > 0) {           /* prepend T(i-1) for i >= 2 */
			memcpy(msg, t, 32);
			off = 32;
		}
		if (info_len) {
			memcpy(msg + off, info, info_len);
			off += info_len;
		}
		block++;
		msg[off++] = (u8)block;    /* 1-based counter, <= 255 (checked) */

		ret = be->hmac_sha256(prk, 32, msg, off, t);
		if (ret)
			return ret;

		take = out_len - done;
		if (take > 32)
			take = 32;
		memcpy(out + done, t, take);
		done += take;
	}
	return 0;
}

/* ── §3.2 sfs_crypto_init: stash inputs, derive meta key K_m ─────────────── */
int sfs_crypto_init(struct sfs_crypto *c,
		    const struct sfs_crypto_backend *be,
		    const u8 root_key[32], u16 meta_cipher, u16 content_cipher,
		    u64 key_epoch)
{
	int ret;

	if (!c || !be || !be->hmac_sha256 || !root_key)
		return -EINVAL;

	memset(c, 0, sizeof(*c));
	c->be = be;
	memcpy(c->root_key, root_key, 32);
	c->meta_cipher = meta_cipher;
	c->content_cipher = content_cipher;
	c->key_epoch = key_epoch;   /* bound into every content ctx36 (#4) */
	c->meta_key_ready = 0;

	/*
	 * K_m = HKDF(ikm=root_key, salt="sfs-meta-key-salt-v1",
	 *            info="sfs-meta-key-v1", L=32) .
	 * Derived unconditionally: harmless for NONE/XTS containers (metadata is
	 * plaintext there) and required for GCM containers. Golden meta_key §10.
	 */
	ret = sfs_hkdf_sha256(be,
			      (const u8 *)SFS_META_KEY_SALT,
			      (u32)(sizeof(SFS_META_KEY_SALT) - 1),
			      c->root_key, 32,
			      (const u8 *)SFS_META_KEY_INFO,
			      (u32)(sizeof(SFS_META_KEY_INFO) - 1),
			      c->meta_key, SFS_META_KEY_LEN);
	if (ret) {
		/* Do not leave a half-usable context around. */
		memset(c->meta_key, 0, sizeof(c->meta_key));
		return ret;
	}
	c->meta_key_ready = 1;

	/*
	 * K_content_gcm (v12, D4c) = HKDF(ikm=root_key,
	 *     salt="sfs-gcm-content-key-salt-v1", info="sfs-gcm-content-key-v1",
	 *     L=32) — aead.rs derive_content_key. ONE GCM content key per
	 * container; also the IKM of the per-fragment nonce derivation. Derived
	 * unconditionally like K_m (recipher can leave stray GCM fragments in a
	 * non-GCM container).
	 */
	ret = sfs_hkdf_sha256(be,
			      (const u8 *)SFS_GCM_CONTENT_KEY_SALT,
			      (u32)(sizeof(SFS_GCM_CONTENT_KEY_SALT) - 1),
			      c->root_key, 32,
			      (const u8 *)SFS_GCM_CONTENT_KEY_INFO,
			      (u32)(sizeof(SFS_GCM_CONTENT_KEY_INFO) - 1),
			      c->gcm_ckey, sizeof(c->gcm_ckey));
	if (ret) {
		memset(c->meta_key, 0, sizeof(c->meta_key));
		c->meta_key_ready = 0;
		memset(c->gcm_ckey, 0, sizeof(c->gcm_ckey));
		return ret;
	}
	c->gcm_ckey_ready = 1;
	return 0;
}

/* ── §3.3 BlockCtx wire form (#4 ctx36):
 *   uuid(16) ‖ frag(u32 LE) ‖ version(u64 LE) ‖ key_epoch(u64 LE) = 36 B ──── */
void sfs_blockctx_bytes(const struct sfs_blockctx *ctx, u8 out[SFS_BLOCKCTX_LEN])
{
	u32 frag = ctx->frag;
	u64 ver = ctx->version;
	u64 ep = ctx->key_epoch;
	int i;

	memcpy(out, ctx->uuid, SFS_UUID_LEN);           /* 0..16 raw */
	out[16] = (u8)(frag);                            /* 16..20 LE */
	out[17] = (u8)(frag >> 8);
	out[18] = (u8)(frag >> 16);
	out[19] = (u8)(frag >> 24);
	for (i = 0; i < 8; i++)                          /* 20..28 LE */
		out[20 + i] = (u8)(ver >> (8 * i));
	for (i = 0; i < 8; i++)                          /* 28..36 LE */
		out[28 + i] = (u8)(ep >> (8 * i));
}

/* ── v10 header MAC (#3): HMAC-SHA256(K_hdr, body), K_hdr = HKDF(root,…) ──── */
int sfs_header_mac(const struct sfs_crypto_backend *be, const u8 root_key[32],
		   const u8 *body, u32 body_len, u8 out[SFS_HEADER_MAC_LEN])
{
	u8 k_hdr[32];
	int ret;

	if (!be || !be->hmac_sha256 || !root_key || !body || !out)
		return -EINVAL;

	ret = sfs_hkdf_sha256(be,
			      (const u8 *)SFS_HDR_MAC_KEY_SALT,
			      (u32)(sizeof(SFS_HDR_MAC_KEY_SALT) - 1),
			      root_key, 32,
			      (const u8 *)SFS_HDR_MAC_KEY_INFO,
			      (u32)(sizeof(SFS_HDR_MAC_KEY_INFO) - 1),
			      k_hdr, sizeof(k_hdr));
	if (ret)
		return ret;

	ret = be->hmac_sha256(k_hdr, sizeof(k_hdr), body, body_len, out);
	memset(k_hdr, 0, sizeof(k_hdr));
	return ret;
}

/*
 * Helper: HKDF with info = <literal prefix> ‖ ctx36. Used for the per-fragment
 * XTS tweak (ikm = root_key, NOT xts_key — see §5.2 warning) and the GCM nonce
 * (ikm = K_content_gcm since v12/D4c).
 */
static int hkdf_prefix_ctx(const struct sfs_crypto_backend *be,
			   const u8 *salt, u32 salt_len,
			   const u8 ikm[32],
			   const char *info_prefix, u32 info_prefix_len,
			   const u8 ctx36[SFS_BLOCKCTX_LEN],
			   u8 *out, u32 out_len)
{
	u8 info[64];   /* max here: 16 ("sfs-gcm-nonce-v1") + 36 = 52 */

	if (info_prefix_len + SFS_BLOCKCTX_LEN > sizeof(info))
		return -EINVAL;
	memcpy(info, info_prefix, info_prefix_len);
	memcpy(info + info_prefix_len, ctx36, SFS_BLOCKCTX_LEN);
	return sfs_hkdf_sha256(be, salt, salt_len, ikm, 32,
			       info, info_prefix_len + SFS_BLOCKCTX_LEN,
			       out, out_len);
}

int sfs_gcm_derived_nonce(struct sfs_crypto *c,
			  const u8 ctx36[SFS_BLOCKCTX_LEN],
			  u8 nonce[SFS_GCM_NONCE_LEN])
{
	return hkdf_prefix_ctx(c->be,
			       (const u8 *)SFS_GCM_NONCE_SALT,
			       (u32)(sizeof(SFS_GCM_NONCE_SALT) - 1),
			       c->gcm_ckey,
			       SFS_GCM_NONCE_INFO,
			       (u32)(sizeof(SFS_GCM_NONCE_INFO) - 1),
			       ctx36, nonce, SFS_GCM_NONCE_LEN);
}

int sfs_xts_tweak(struct sfs_crypto *c, const u8 ctx36[SFS_BLOCKCTX_LEN],
		  u8 tweak[16])
{
	return hkdf_prefix_ctx(c->be,
			       (const u8 *)SFS_XTS_TWEAK_SALT,
			       (u32)(sizeof(SFS_XTS_TWEAK_SALT) - 1),
			       c->root_key,
			       SFS_XTS_TWEAK_INFO,
			       (u32)(sizeof(SFS_XTS_TWEAK_INFO) - 1),
			       ctx36, tweak, 16);
}

static int content_gcm_open(struct sfs_crypto *c, const u8 *nonce,
			    const u8 *aad, u32 aad_len, const u8 *in, u32 ct_len,
			    const u8 *tag, u8 *out)
{
	if (!c->be->gcm_open || !c->gcm_ckey_ready)
		return -EINVAL;
#ifdef __KERNEL__
	/* Per-mount gcm(aes) tfm keyed ONCE at mount: no setkey, no lock. */
	if (sfs_kcrypto_gcm_active(c))
		return sfs_kcrypto_gcm_open_mount(c, nonce, aad, aad_len, in,
						  ct_len, tag, out);
#endif
	return c->be->gcm_open(c->gcm_ckey, nonce, aad, aad_len, in, ct_len,
			       tag, out);
}

/* XTS of one fragment. The 64-byte key does not depend on the fragment, the
 * tweak does. */
static int content_xts(struct sfs_crypto *c, const u8 ctx36[SFS_BLOCKCTX_LEN],
		       const u8 *in, u8 *out, u32 len, int encrypt)
{
	u8 xts_key[64];
	u8 tweak[16];
	int ret;

	if (encrypt ? !c->be->xts_encrypt : !c->be->xts_decrypt)
		return -EINVAL;
	if (len < 16)				/* XTS minimum sector */
		return -EINVAL;
	ret = sfs_xts_tweak(c, ctx36, tweak);
	if (ret)
		return ret;
#ifdef __KERNEL__
	/* Per-mount tfm with the key set once: no setkey, no lock. */
	if (sfs_kcrypto_xts_active(c))
		return encrypt ? sfs_kcrypto_xts_encrypt(c, tweak, in, out, len)
			       : sfs_kcrypto_xts_decrypt(c, tweak, in, out, len);
#endif
	ret = sfs_hkdf_sha256(c->be,
			      (const u8 *)SFS_XTS_KEY_SALT,
			      (u32)(sizeof(SFS_XTS_KEY_SALT) - 1),
			      c->root_key, 32,
			      (const u8 *)SFS_XTS_KEY_INFO,
			      (u32)(sizeof(SFS_XTS_KEY_INFO) - 1),
			      xts_key, sizeof(xts_key));
	if (!ret)
		ret = encrypt ? c->be->xts_encrypt(xts_key, tweak, in, out, len)
			      : c->be->xts_decrypt(xts_key, tweak, in, out, len);
	memset(xts_key, 0, sizeof(xts_key));
	return ret;
}

/* ── Content fragments ───────────────────────────────────────────────────── */
int sfs_decrypt_fragment(struct sfs_crypto *c, u16 suite,
			 const struct sfs_blockctx *ctx,
			 const u8 *in, u32 in_len, const u8 *tag,
			 u8 *out, u32 *out_len)
{
	u8 ctx36[SFS_BLOCKCTX_LEN];
	u8 nonce[SFS_GCM_NONCE_LEN];
	int ret;

	if (!c || !c->be || !ctx || !in || !out || !out_len)
		return -EINVAL;
	sfs_blockctx_bytes(ctx, ctx36);

	switch (suite) {
	case SFS_CIPHER_NONE:
		memcpy(out, in, in_len);
		*out_len = in_len;
		return 0;

	case SFS_CIPHER_GCM:		/* block = ct ‖ tag16 */
		if (in_len < SFS_GCM_TAG_LEN)
			return -EBADMSG;
		in_len -= SFS_GCM_TAG_LEN;
		tag = in + in_len;
		ret = sfs_gcm_derived_nonce(c, ctx36, nonce);
		if (!ret)
			ret = content_gcm_open(c, nonce, NULL, 0, in, in_len,
					       tag, out);
		break;

	case SFS_CIPHER_GCM_RT:		/* block = ct, record = tag16 */
		if (!tag)
			return -EINVAL;
		ret = sfs_gcm_derived_nonce(c, ctx36, nonce);
		if (!ret)
			ret = content_gcm_open(c, nonce, NULL, 0, in, in_len,
					       tag, out);
		break;

	case SFS_CIPHER_GCM_NT:		/* block = ct, record = nonce12 ‖ tag16 */
		if (!tag)
			return -EINVAL;
		ret = content_gcm_open(c, tag, ctx36, sizeof(ctx36), in, in_len,
				       tag + SFS_GCM_NONCE_LEN, out);
		break;

	case SFS_CIPHER_XTS:
		ret = content_xts(c, ctx36, in, out, in_len, 0);
		break;

	default:
		return -EINVAL;
	}
	if (ret)
		return ret;
	*out_len = in_len;
	return 0;
}

int sfs_open_frag(struct sfs_crypto *c, const u8 uuid[16], u32 frag,
		  const struct sfs_frag *f, const u8 *in, u8 *out, u32 *out_len)
{
	struct sfs_blockctx ctx;

	memcpy(ctx.uuid, uuid, SFS_UUID_LEN);
	ctx.frag = frag;
	ctx.version = f->version;
	ctx.key_epoch = c->key_epoch;
	return sfs_decrypt_fragment(c, f->suite, &ctx, in, f->len,
				    f->tag_len ? f->tag : NULL, out, out_len);
}

int sfs_seal_fragment(struct sfs_crypto *c, u16 suite,
		      const struct sfs_blockctx *ctx,
		      const u8 *in, u32 in_len, u8 *out, u8 *tag)
{
	u8 ctx36[SFS_BLOCKCTX_LEN];
	int ret;

	if (!c || !c->be || !ctx || !in || !out)
		return -EINVAL;
	sfs_blockctx_bytes(ctx, ctx36);

	switch (suite) {
	case SFS_CIPHER_NONE:
		memcpy(out, in, in_len);
		return 0;

	case SFS_CIPHER_GCM_NT:
		if (!tag || !c->be->gcm_seal || !c->gcm_ckey_ready)
			return -EINVAL;
		ret = sfs_rand_bytes(tag, SFS_GCM_NONCE_LEN);
		if (ret)
			return ret;
#ifdef __KERNEL__
		if (sfs_kcrypto_gcm_active(c))
			return sfs_kcrypto_gcm_seal_mount(c, tag, ctx36,
					sizeof(ctx36), in, in_len, out,
					tag + SFS_GCM_NONCE_LEN);
#endif
		return c->be->gcm_seal(c->gcm_ckey, tag, ctx36, sizeof(ctx36),
				       in, in_len, out,
				       tag + SFS_GCM_NONCE_LEN);

	case SFS_CIPHER_XTS:
		return content_xts(c, ctx36, in, out, in_len, 1);

	default:
		return -EINVAL;		/* suites 1 and 3 are never written */
	}
}

int sfs_seal_frag(struct sfs_crypto *c, u16 suite, const u8 uuid[16], u32 frag,
		  u64 version, const u8 *in, u32 in_len, u8 *out,
		  struct sfs_frag *f)
{
	struct sfs_blockctx ctx;
	int tag_len = sfs_record_tag_len(suite);
	int ret;

	if (tag_len < 0)
		return tag_len;
	memcpy(ctx.uuid, uuid, SFS_UUID_LEN);
	ctx.frag = frag;
	ctx.version = version;
	ctx.key_epoch = c->key_epoch;
	/* MAC first: `out` may be `in`. */
	ret = sfs_frag_mac(c, uuid, SFS_STREAM_CONTENT, frag, version, in,
			   in_len, f->mac);
	if (ret)
		return ret;
	ret = sfs_seal_fragment(c, suite, &ctx, in, in_len, out, f->tag);
	if (ret)
		return ret;
	f->version = version;
	f->len = in_len;
	f->suite = suite;
	f->tag_len = (u8)tag_len;
	return 0;
}

/* Length of `p` without its trailing zeros. */
static u32 trimmed_len(const u8 *p, u32 len)
{
	static const u8 zeros[64];

	while (len >= sizeof(zeros) &&
	       memcmp(p + len - sizeof(zeros), zeros, sizeof(zeros)) == 0)
		len -= sizeof(zeros);
	while (len && p[len - 1] == 0)
		len--;
	return len;
}

int sfs_frag_mac(struct sfs_crypto *c, const u8 uuid[16], u8 stream, u32 frag,
		 u64 version, const u8 *bytes, u32 len,
		 u8 out[SFS_FRAG_MAC_LEN])
{
	static const char domain[] = "sfs-frag-mac-v1";
	u8 head[15 + 16 + 1 + 4 + 8 + 4];
	int i;

	if (version == 0) {
		memset(out, 0, SFS_FRAG_MAC_LEN);
		return 0;
	}
	if (!c->k_int_ready)
		return -ENOKEY;
	len = trimmed_len(bytes, len);
	memcpy(head, domain, 15);
	memcpy(head + 15, uuid, 16);
	head[31] = stream;
	for (i = 0; i < 4; i++)
		head[32 + i] = (u8)(frag >> (8 * i));
	for (i = 0; i < 8; i++)
		head[36 + i] = (u8)(version >> (8 * i));
	for (i = 0; i < 4; i++)
		head[44 + i] = (u8)(len >> (8 * i));
#ifdef __KERNEL__
	if (sfs_kcrypto_mac_active(c))
		return sfs_kcrypto_mac(c, head, sizeof(head), bytes, len, out);
#endif
	if (!c->be->hmac_sha256_2)
		return -EINVAL;
	return c->be->hmac_sha256_2(c->k_int, sizeof(c->k_int), head,
				    sizeof(head), bytes, len, out);
}

/* ── §7 metadata GCM-seal (records / trie nodes / meta-streams) ──────────── */
int sfs_meta_seal(struct sfs_crypto *c, const u8 nonce[12],
		  const u8 *aad, u32 aad_len,
		  const u8 *in, u32 in_len, u8 *out, u32 *out_len)
{
	int ret;

	if (!c || !c->be || !c->be->gcm_seal || !nonce || !out || !out_len)
		return -EINVAL;
	if (in_len && !in)
		return -EINVAL;
	if (!c->meta_key_ready)
		return -EINVAL;
	if (aad_len && !aad)
		return -EINVAL;

	/* Key = K_m directly; caller supplies the nonce it will store and the
	 * domain-separated AAD (§7.4). Output = ct ‖ tag16. */
	ret = c->be->gcm_seal(c->meta_key, nonce, aad, aad_len, in, in_len, out,
			      out + in_len);
	if (ret)
		return ret;
	*out_len = in_len + SFS_GCM_TAG_LEN;
	return 0;
}

/* ── §7 metadata GCM-open (records / trie nodes / meta-streams) ──────────── */
int sfs_meta_open(struct sfs_crypto *c, const u8 nonce[12],
		  const u8 *aad, u32 aad_len,
		  const u8 *in, u32 in_len, u8 *out, u32 *out_len)
{
	int ret;

	if (!c || !c->be || !c->be->gcm_open || !nonce || !in || !out || !out_len)
		return -EINVAL;
	if (!c->meta_key_ready)
		return -EINVAL;
	if (aad_len && !aad)
		return -EINVAL;
	if (in_len < SFS_GCM_TAG_LEN)        /* no room for the tag */
		return -EBADMSG;

	/* Key = K_m directly, caller supplies the STORED nonce and the domain-
	 * separated AAD (§7.4). Tag mismatch → -EBADMSG (§9). */
	in_len -= SFS_GCM_TAG_LEN;
	ret = c->be->gcm_open(c->meta_key, nonce, aad, aad_len, in, in_len,
			      in + in_len, out);
	if (ret)
		return ret;
	*out_len = in_len;
	return 0;
}
