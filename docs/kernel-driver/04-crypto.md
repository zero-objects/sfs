# Kernel driver 4: cryptography (format v14)

Authority: `crates/sfs-core/src/crypto/`. In C: `kernel/sfs_crypto.c` (derivations
and formats, the same code in the module and in the tools), `sfs_kcrypto.c` (the
crypto API of the kernel) and `tools/sfs_backend_openssl.c` (OpenSSL).

## 1. Suites

| Id | Name | In the block | In the record | Driver |
|---|---|---|---|---|
| 0 | none | plaintext | – | reads and writes |
| 1 | AES-256-GCM, derived nonce | ciphertext ‖ tag16 | – | reads |
| 2 | AES-256-XTS | ciphertext | – | reads and writes |
| 3 | AES-256-GCM, derived nonce | ciphertext | tag16 | reads |
| 4 | AES-256-GCM, random nonce | ciphertext | nonce12 ‖ tag16 | reads and writes |

The header names the suite of new content; 1 and 3 there mean that 4 is written.
Every fragment names its own. Metadata is always AES-256-GCM.

## 2. Keys

All derivations are HKDF-SHA256 (RFC 5869). The strings are in `sfs_crypto.h`.

| Key | From | Salt / info |
|---|---|---|
| metadata K_m, 32 | root key | `sfs-meta-key-salt-v1` / `sfs-meta-key-v1` |
| header MAC, 32 | root key | `sfs-header-mac-salt-v1` / `sfs-header-mac-v1` |
| key ring, 32 | root key | `sfs-key-ring-salt-v1` / `sfs-key-ring-v1` |
| XTS, 64 | root key | `sfs-xts-key-salt-v1` / `sfs-xts-key-v1` |
| GCM content, 32 | root key | `sfs-gcm-content-key-salt-v1` / `sfs-gcm-content-key-v1` |
| integrity K_int, 32 | the key ring holds it | – |

There is one content key per suite and container. The driver sets it once at the
mount, so any number of fragments is opened and sealed at the same time without a
lock. K_int does not change when the container gets a new root key.

The container id is the first 16 bytes of
`HMAC-SHA256(K_int, "sfs-container-id-v1")`. What is signed names it.

## 3. Block context

`uuid16 ‖ fragment u32 ‖ version u64 ‖ key_epoch u64`, 36 bytes. It binds a stored
block to its place: a block that is moved, exchanged or from another time does not
open (GCM), decrypts to noise (XTS), and fails its MAC in both.

## 4. No encryption

The block holds the plaintext. The fragment MAC still tells whether it was changed.

## 5. XTS

One fragment is one XTS sector with ciphertext stealing (IEEE 1619), what the kernel
offers as `xts(aes)`. The tweak is
`HKDF(root key, "sfs-xts-tweak-salt-v1", "sfs-xts-tweak-v1" ‖ block context)[..16]`.
Less than 16 bytes are padded with zeros.

## 6. GCM

*Suite 4*: a random nonce for every seal, the block context as associated data. A
version number may repeat after a crash; the pair of key and nonce does not.

*Suites 1 and 3*: the nonce is
`HKDF(GCM content key, "sfs-gcm-nonce-salt-v1", "sfs-gcm-nonce-v1" ‖ block context)[..12]`,
without associated data. They are never written (`EINVAL`).

## 7. Fragment MAC

```
HMAC-SHA256(K_int, "sfs-frag-mac-v1" ‖ uuid ‖ stream u8 ‖ fragment u32 ‖
                   version u64 ‖ length u32 ‖ bytes)
```

over the plaintext without its trailing zeros, for every fragment in every suite.
It is in the record and part of what is signed. A hole has 32 zero bytes. Without
K_int nothing can be written.

## 8. Metadata

| What | Associated data |
|---|---|
| record | `address u64 ‖ 0x01` |
| catalog node | `address u64 ‖ kind u8` |
| metadata stream | `0x02 ‖ uuid ‖ address u64 ‖ version u64` |
| key ring | `"sfs-key-ring-v1" ‖ key_epoch u64` |
| free list | `"sfsl\0f2\0" ‖ header body` |

The nonces are random and stored with the ciphertext.

## 9. Signatures

In a signed container every record has an Ed25519 signature (RFC 8032, checked as
strictly as the engine does it). It covers the uuid, both streams with sizes,
version vectors, versions and MACs, the names, the key epoch and the container id,
but no addresses, so moving a block needs no signature. `sfs_sign.h` has the bytes.

- *Reading*: every record is checked, against the key of the writer or against the
  Writer-Set (current and removed members). A record without a valid signature is
  `EUCLEAN`.
- *Writing* needs `sign_key=` or `sign_keyid=` with the key of the writer or of a
  current member. Without it the mount is read-only and says so.

## 10. Test vectors

`sfs-mkgolden <directory>` writes `crypto-vectors.txt` (content suites, fragment
MACs, header MAC, metadata) and `ed25519-vectors.txt` from the Rust code.
`sfs_verify` and `sfs_edtest` compare the C code with them. No values are printed
here, because a copy would get old.
