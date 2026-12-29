# xts-mode — Reference

**URL:** https://docs.rs/xts-mode/0.6.0/xts_mode/
**Version fetched:** 0.6.0
**License:** MIT
**Compatible aes crate:** `^0.9`  
**Use in sfs:** dev-dependency; `crypto/xts.rs` has its own batched XTS, and a
test compares the two byte for byte.

## Facts relied upon

### Types
- `Xts128<T>` — XTS block mode struct; `T` must be a cipher with 128-bit (16-byte) block size.
- For AES-256-XTS: `Xts128<Aes256>` — uses two AES-256 instances (total 64-byte key = 512 bits).
- Note: `Xts128` does not implement `BlockMode` due to XTS differences.

### Constructor
```rust
Xts128::new(cipher_1: T, cipher_2: T) -> Self
```
The 64-byte XTS key is split into two 32-byte halves; each half initialises one `Aes256`.

### Sector encryption/decryption
```rust
fn encrypt_sector(&self, sector: &mut [u8], tweak: Array<u8, U16>)
fn decrypt_sector(&self, sector: &mut [u8], tweak: Array<u8, U16>)
```
- `buffer` is modified in-place.
- `tweak` converts from `[u8; 16]` with `.into()`.
- `encrypt_sector` / `decrypt_sector` have an internal `assert!(buffer.len() >= 16)`
  that panics in release if the buffer is shorter than one AES block (16 bytes).
  `XtsAes256::seal` returns `Err` for such a buffer.

### Area encryption/decryption
```rust
fn encrypt_area(&mut self, buffer: &mut [u8], sector_size: usize, first_sector_index: u128, tweak_fn: F)
fn decrypt_area(&mut self, buffer: &mut [u8], sector_size: usize, first_sector_index: u128, tweak_fn: F)
```
Not used by sfs; provided for multi-sector I/O.

### Helper function
```rust
fn get_tweak_default(sector_index: u128) -> Array<u8, U16>
```
Encodes `sector_index` as little-endian into a 16-byte array. In sfs a custom
tweak derived from `BlockCtx` via HKDF is used instead.

### Key setup for AES-256-XTS
```rust
use aes::{cipher::KeyInit, Aes256};
use xts_mode::Xts128;

// 64 bytes: first 32 = data key, second 32 = tweak key
let (key1, key2) = xts_key.split_at(32);
let xts = Xts128::new(Aes256::new_from_slice(key1)?, Aes256::new_from_slice(key2)?);
```

### Security note (XTS)
- XTS is NOT authenticated — it provides confidentiality only, not integrity.
- The tweak must be unique per sector (block) to prevent XEX attacks.
- In sfs, the tweak is derived deterministically from `BlockCtx` (uuid+frag+version),
  which is unique per `(uuid, frag, version)` triple (immutability invariant D-7/D-15).
- XTS requires a 64-byte key (two 32-byte AES-256 keys). sfs accepts a 32-byte caller
  key and expands it to 64 bytes via HKDF-SHA256 internally.
- Minimum plaintext/ciphertext size is 16 bytes. `XtsAes256::seal` returns
  `Err(Error::Crypto(_))` for shorter inputs — no panic in release builds.

### Version note
0.5.1 needs `aes` 0.8 and takes the tweak as `[u8; 16]`; the output is the same.
