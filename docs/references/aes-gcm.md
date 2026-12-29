# aes-gcm — Reference

**URL:** https://docs.rs/aes-gcm/latest/aes_gcm/  
**Version fetched:** 0.11.1  
**License:** Apache-2.0 OR MIT

## Facts relied upon

### Types
- `Aes256Gcm` — cipher struct for AES-256-GCM (256-bit key, 96-bit nonce)
- `Key<Aes256Gcm>`, `Nonce`, `Tag` — `hybrid_array::Array` of 32, 12 and 16 bytes;
  `&[u8; N]` converts with `.into()`

### Trait: `KeyInit` (re-exported from `aead`)
```rust
Aes256Gcm::new(key: &Key<Aes256Gcm>) -> Aes256Gcm
```

### Trait: `Aead`
```rust
fn encrypt(&self, nonce: &Nonce, plaintext: impl AsRef<[u8]>) -> Result<Vec<u8>>
fn decrypt(&self, nonce: &Nonce, ciphertext: impl AsRef<[u8]>) -> Result<Vec<u8>>
```
- The nonce is exactly 12 bytes / 96 bits.
- `AeadInOut::{encrypt,decrypt}_inout_detached` work in place and keep the tag apart.
- `encrypt` appends the 16-byte authentication tag to the ciphertext.
- `decrypt` verifies the tag and returns an error on failure — it does NOT return a different plaintext.

### Nonce size
- `Aes256Gcm::NONCE_SIZE` = 12 bytes (96 bits). This is the `AeadCore::NonceSize` associated type.

### Hardware acceleration
- Uses AES-NI on x86/x86_64 and the ARMv8 Crypto Extensions on aarch64, detected at runtime
  (`aes` 0.9, `polyval` 0.7). 0.10 with `aes` 0.8 did so on aarch64 only when built with
  `--cfg aes_armv8 --cfg polyval_armv8`.
- Constant-time implementation; NCC Group security audit completed.

### Security invariant (GCM nonce uniqueness)
- A (key, nonce) pair MUST NOT be reused. Suite 4 (format v14) takes a random nonce per
  seal; see the module docs of `crypto/aead.rs` for the older suites.

## Import pattern
```rust
use aes_gcm::aead::{Aead, AeadInOut, KeyInit};
use aes_gcm::Aes256Gcm;
```
