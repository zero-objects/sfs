//! Key ring: the root keys of earlier key epochs
//! and the integrity key.
//!
//! A re-key ([`crate::Engine::rotate_root_key`], [`crate::Engine::adopt_rekey`])
//! re-seals the local container under the new root key, but a sync store and
//! other replicas can still hold records and blocks sealed under an older key.
//! Before the ring a replica that held only the new key failed every sync round
//! on such an item.  The ring keeps the keys this replica knew, so an
//! import opens an older item and re-seals it under the current key.
//!
//! # Blob layout (version 3, v14)
//!
//! Lengths are those of [`KeyRing::seal`]; integers are little-endian.  The
//! ring is not signed but sealed: "Signed" means authenticated by the GCM tag
//! (the plaintext fields) or by the AAD.
//!
//! | Field | Length | Signed |
//! |---|---|---|
//! | nonce | 12 | no (input of the AEAD) |
//! | ciphertext of the plaintext below | 10 + 40 n + 32 | yes (under the tag) |
//! | GCM tag | 16 | no (it is the authenticator) |
//! | AAD, not stored: `"sfs-key-ring-v1"` (15) and `key_epoch` (u64) | 15 + 8 | yes |
//!
//! Plaintext:
//!
//! | Field | Length | Signed |
//! |---|---|---|
//! | magic `"SFKR"` | 4 | yes |
//! | version (3) | 1 | yes |
//! | refresh_pending (0 or 1) | 1 | yes |
//! | n (number of entries; at most 65536) | 4 | yes |
//! | n x (key_epoch u64, root_key) | n x 40 | yes |
//! | integrity_key | 32 | yes |
//!
//! `ring_key = HKDF-SHA256(ikm = root_key, salt = "sfs-key-ring-salt-v1",
//! info = "sfs-key-ring-v1")`.
//!
//! The integrity key the fragment MACs are made with
//! ([`crate::crypto::integrity`]) is part of every ring of version 3.  It is
//! fixed once, when the container is created (or lifted to v14), from the
//! root key of key epoch 0, and a re-key carries it on.  [`KeyRing`] has no
//! value without it.  Versions 1 and 2 (before v14, the integrity key absent
//! or optional) are read by [`crate::alt::key::open_ring`] alone.
//!
//! `root_key` and `key_epoch` are the container's current ones: the ring is
//! sealed anew with every re-key, and a ring sealed under another key or epoch
//! fails authentication.  The blob is sealed with GCM regardless of the
//! container's content suite.
//!
//! `refresh_pending` marks that this replica re-keyed and the next sync round
//! still has to re-seal what the sync store holds under older keys.
//!
//! # Security
//!
//! The ring adds no exposure beyond the revocation model: a revoked member
//! knew the older keys, and every entry is a key this replica held itself.

use zeroize::Zeroize;

use crate::crypto::AeadAes256Gcm;
use crate::{Error, Result};

pub(crate) const MAGIC: &[u8; 4] = b"SFKR";
/// The version of the ring written since v14.
pub(crate) const VERSION: u8 = 3;
const AAD_TAG: &[u8] = b"sfs-key-ring-v1";
/// Upper bound on entries a blob may announce (one per re-key).
pub(crate) const MAX_ENTRIES: usize = 1 << 16;

/// The remedy for a container that holds no root key of key epoch 0 (it was
/// re-keyed before the key ring existed): its integrity key cannot be
/// derived, so it is not lifted to v14 and stays readable only.
pub const NEED_NEW_CONTAINER: &str =
    "the container was re-keyed before the key ring existed; copy its content to a new container (`sfs salvage`)";

/// The root keys of earlier key epochs and the integrity key (version 3),
/// see the module docs.
///
/// There is no ring without an integrity key, so no `Default` (the tests
/// below do not compile with one).
#[derive(Clone, PartialEq, Eq)]
pub struct KeyRing {
    /// `true` until a sync round re-sealed the store's older items.
    pub refresh_pending: bool,
    /// `(key_epoch, root_key)`, ascending by epoch, each epoch at most once.
    pub(crate) keys: Vec<(u64, [u8; 32])>,
    /// The integrity key, see the module docs.
    pub(crate) integrity: [u8; 32],
    /// [`crate::crypto::integrity::container_id`] of `integrity`.
    container: crate::crypto::integrity::ContainerId,
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeyRing")
            .field("refresh_pending", &self.refresh_pending)
            .field("epochs", &self.epochs())
            .finish()
    }
}

impl Drop for KeyRing {
    fn drop(&mut self) {
        for (_, k) in &mut self.keys {
            k.zeroize();
        }
        self.integrity.zeroize();
    }
}

pub(crate) fn ring_key(root_key: &[u8; 32]) -> [u8; 32] {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hk = Hkdf::<Sha256>::new(Some(b"sfs-key-ring-salt-v1"), root_key);
    let mut out = [0u8; 32];
    hk.expand(b"sfs-key-ring-v1", &mut out)
        .expect("HKDF expand: 32 bytes is always a valid output length");
    out
}

pub(crate) fn aad(key_epoch: u64) -> Vec<u8> {
    let mut a = Vec::with_capacity(AAD_TAG.len() + 8);
    a.extend_from_slice(AAD_TAG);
    a.extend_from_slice(&key_epoch.to_le_bytes());
    a
}

/// Opens the envelope every ring version shares and returns the plaintext.
pub(crate) fn open_envelope(
    blob: &[u8],
    root_key: &[u8; 32],
    key_epoch: u64,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    if blob.len() < 12 + 16 {
        return Err(Error::Integrity("key ring: blob too short".into()));
    }
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&blob[..12]);
    let mut rk = ring_key(root_key);
    let opened = AeadAes256Gcm::open_with_nonce(&rk, &nonce, &aad(key_epoch), &blob[12..]);
    rk.zeroize();
    Ok(zeroize::Zeroizing::new(opened?))
}

/// The version byte of an opened plaintext ([`open_envelope`]).
pub(crate) fn plain_version(plain: &[u8]) -> Result<u8> {
    if plain.len() < 10 || &plain[..4] != MAGIC {
        return Err(Error::Integrity("key ring: wrong magic".into()));
    }
    Ok(plain[4])
}

/// Decodes the plaintext of a ring of version 3.
fn decode(plain: &[u8]) -> Result<KeyRing> {
    let bad = |what: &str| Error::Integrity(format!("key ring: {what}"));
    if plain_version(plain)? != VERSION {
        return Err(bad("not of version 3 (a ring before v14 is read by alt::key::open_ring)"));
    }
    let refresh_pending = match plain[5] {
        0 => false,
        1 => true,
        _ => return Err(bad("bad refresh flag")),
    };
    let n = u32::from_le_bytes(plain[6..10].try_into().expect("4 bytes")) as usize;
    if n > MAX_ENTRIES {
        return Err(bad("bad length"));
    }
    let keys_end = 10 + n * 40;
    if plain.len() != keys_end + 32 {
        return Err(bad("bad length"));
    }
    let mut integrity = [0u8; 32];
    integrity.copy_from_slice(&plain[keys_end..]);
    let mut ring = KeyRing::new(integrity);
    ring.refresh_pending = refresh_pending;
    ring.keys.reserve_exact(n);
    for i in 0..n {
        let at = 10 + i * 40;
        let e = u64::from_le_bytes(plain[at..at + 8].try_into().expect("8 bytes"));
        if ring.keys.last().is_some_and(|(last, _)| *last >= e) {
            return Err(bad("epochs not ascending"));
        }
        let mut k = [0u8; 32];
        k.copy_from_slice(&plain[at + 8..at + 40]);
        ring.keys.push((e, k));
    }
    Ok(ring)
}

impl KeyRing {
    /// A ring without earlier keys, holding `integrity`.
    pub fn new(integrity: [u8; 32]) -> KeyRing {
        let container = crate::crypto::integrity::container_id(&integrity);
        KeyRing { refresh_pending: false, keys: Vec::new(), integrity, container }
    }

    /// The integrity key, see the module docs.
    pub fn integrity(&self) -> &[u8; 32] {
        &self.integrity
    }

    /// The epochs the ring holds a key for, ascending.
    pub fn epochs(&self) -> Vec<u64> {
        self.keys.iter().map(|(e, _)| *e).collect()
    }

    /// The root key of `key_epoch`, if the ring holds it.
    pub fn key(&self, key_epoch: u64) -> Option<&[u8; 32]> {
        self.keys.iter().find(|(e, _)| *e == key_epoch).map(|(_, k)| k)
    }

    /// Adds the key of `key_epoch` (a re-key leaves the old key here).  An
    /// epoch already present keeps its key.
    pub fn insert(&mut self, key_epoch: u64, root_key: [u8; 32]) {
        if self.key(key_epoch).is_some() {
            return;
        }
        let at = self.keys.partition_point(|(e, _)| *e < key_epoch);
        self.keys.insert(at, (key_epoch, root_key));
    }

    /// Seals the ring (version 3) under the container's current `root_key`
    /// and `key_epoch`.
    pub fn seal(&self, root_key: &[u8; 32], key_epoch: u64) -> Vec<u8> {
        let mut plain = Vec::with_capacity(10 + self.keys.len() * 40 + 32);
        plain.extend_from_slice(MAGIC);
        plain.push(VERSION);
        plain.push(self.refresh_pending as u8);
        plain.extend_from_slice(&(self.keys.len() as u32).to_le_bytes());
        for (e, k) in &self.keys {
            plain.extend_from_slice(&e.to_le_bytes());
            plain.extend_from_slice(k);
        }
        plain.extend_from_slice(&self.integrity);
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).expect("OS entropy unavailable");
        let mut rk = ring_key(root_key);
        let ct = AeadAes256Gcm::seal_with_nonce(&rk, &nonce, &aad(key_epoch), &plain);
        rk.zeroize();
        plain.zeroize();
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    /// Opens a blob [`Self::seal`] produced under `root_key` and `key_epoch`.
    /// Only version 3; an older ring is an error here.
    pub fn open(blob: &[u8], root_key: &[u8; 32], key_epoch: u64) -> Result<KeyRing> {
        decode(&open_envelope(blob, root_key, key_epoch)?)
    }
}

/// A key ring as a container holds it: version 3, or, in a container before
/// v14, a ring of version 1 or 2 or none at all.
#[derive(Clone, Debug)]
pub(crate) enum Ring {
    /// Version 3, with the integrity key.
    V3(KeyRing),
    /// Before v14 ([`crate::alt::key::AltRing`]; empty without a ring).
    Alt(crate::alt::key::AltRing),
}

impl Ring {
    /// Opens a ring blob of any version.  Versions 1 and 2 are decoded by
    /// [`crate::alt::key`].
    pub(crate) fn open(blob: &[u8], root_key: &[u8; 32], key_epoch: u64) -> Result<Ring> {
        let plain = open_envelope(blob, root_key, key_epoch)?;
        if plain_version(&plain)? == VERSION {
            Ok(Ring::V3(decode(&plain)?))
        } else {
            Ok(Ring::Alt(crate::alt::key::decode_ring(&plain)?))
        }
    }

    /// The id of the container ([`crate::crypto::integrity::container_id`]).
    /// [`crate::crypto::integrity::NO_CONTAINER`] before v14: no record there
    /// is signed for one.
    pub(crate) fn container_id(&self) -> &crate::crypto::integrity::ContainerId {
        match self {
            Ring::V3(r) => &r.container,
            Ring::Alt(_) => &crate::crypto::integrity::NO_CONTAINER,
        }
    }

    /// The root key of `key_epoch`, if the ring holds it.
    pub(crate) fn key(&self, key_epoch: u64) -> Option<&[u8; 32]> {
        match self {
            Ring::V3(r) => r.key(key_epoch),
            Ring::Alt(r) => r.key(key_epoch),
        }
    }

    /// The epochs the ring holds a key for, ascending.
    pub(crate) fn epochs(&self) -> Vec<u64> {
        match self {
            Ring::V3(r) => r.epochs(),
            Ring::Alt(r) => r.epochs(),
        }
    }

    /// `true` until a sync round re-sealed the store's older items.
    pub(crate) fn refresh_pending(&self) -> bool {
        match self {
            Ring::V3(r) => r.refresh_pending,
            Ring::Alt(r) => r.refresh_pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Does not compile when [`KeyRing`] implements `Default`: `NoDefault<_>`
    /// then has two implementations for it and `_` cannot be inferred.
    /// Unlike a `compile_fail` example it does not pass on another error.
    #[allow(dead_code)]
    const NO_DEFAULT: fn() = {
        trait NoDefault<A> {
            fn check() {}
        }
        impl<T> NoDefault<()> for T {}
        struct HasDefault;
        impl<T: Default> NoDefault<HasDefault> for T {}
        <KeyRing as NoDefault<_>>::check
    };

    #[test]
    fn roundtrip_and_binding() {
        let mut r = KeyRing::new([0x5a; 32]);
        r.insert(3, [3; 32]);
        r.insert(1, [1; 32]);
        r.insert(3, [9; 32]);
        r.refresh_pending = true;
        assert_eq!(r.epochs(), vec![1, 3]);
        assert_eq!(r.key(3), Some(&[3; 32]));
        let blob = r.seal(&[7; 32], 4);
        let back = KeyRing::open(&blob, &[7; 32], 4).unwrap();
        assert_eq!(back, r);
        assert_eq!(back.integrity, [0x5a; 32]);
        assert!(KeyRing::open(&blob, &[8; 32], 4).is_err(), "other root key");
        assert!(KeyRing::open(&blob, &[7; 32], 5).is_err(), "other key epoch");
        let mut t = blob.clone();
        let last = t.len() - 1;
        t[last] ^= 1;
        assert!(KeyRing::open(&t, &[7; 32], 4).is_err(), "tampered");
    }

    #[test]
    fn ring_without_earlier_keys() {
        let r = KeyRing::new([0x11; 32]);
        let back = KeyRing::open(&r.seal(&[1; 32], 0), &[1; 32], 0).unwrap();
        assert!(back.epochs().is_empty());
        assert!(!back.refresh_pending);
        assert_eq!(back.integrity, [0x11; 32]);
    }

    /// Seals `plain` the way [`KeyRing::seal`] seals its plaintext.
    fn seal_plain(plain: &[u8], root_key: &[u8; 32], key_epoch: u64) -> Vec<u8> {
        let nonce = [0x42u8; 12];
        let ct = AeadAes256Gcm::seal_with_nonce(&ring_key(root_key), &nonce, &aad(key_epoch), plain);
        let mut out = nonce.to_vec();
        out.extend_from_slice(&ct);
        out
    }

    /// Version 3 has no ring without an integrity key.  The type enforces it
    /// (`integrity` is a key, not an option; there is no `Default`, see
    /// `NO_DEFAULT`), and a version-3 blob without
    /// the key does not open.  A ring of version 2 without one is read only
    /// by the reader of the form before v14.
    #[test]
    fn ring_v3_requires_integrity() {
        let r = KeyRing::new([0x5a; 32]);
        let k: [u8; 32] = r.integrity;
        assert_eq!(k, [0x5a; 32]);
        let blob = r.seal(&[7; 32], 0);
        let plain = open_envelope(&blob, &[7; 32], 0).unwrap();
        assert_eq!(plain_version(&plain).unwrap(), VERSION);
        assert_eq!(&plain[plain.len() - 32..], &[0x5a; 32], "the key ends the plaintext");

        // Version 3 without the integrity key.
        let mut bare = Vec::new();
        bare.extend_from_slice(MAGIC);
        bare.extend_from_slice(&[VERSION, 0]);
        bare.extend_from_slice(&1u32.to_le_bytes());
        bare.extend_from_slice(&0u64.to_le_bytes());
        bare.extend_from_slice(&[1; 32]);
        let blob = seal_plain(&bare, &[7; 32], 1);
        assert!(KeyRing::open(&blob, &[7; 32], 1).is_err(), "version 3 without the integrity key");
        assert!(Ring::open(&blob, &[7; 32], 1).is_err());

        // Version 2 with `has_integrity = 0`: not a ring of version 3.
        let mut v2 = bare.clone();
        v2[4] = 2;
        v2.push(0);
        let blob = seal_plain(&v2, &[7; 32], 1);
        assert!(KeyRing::open(&blob, &[7; 32], 1).is_err(), "version 2 is not read here");
        let old = crate::alt::key::open_ring(&blob, &[7; 32], 1).unwrap();
        assert_eq!((old.epochs(), old.integrity), (vec![0], None));
        assert!(matches!(Ring::open(&blob, &[7; 32], 1).unwrap(), Ring::Alt(_)));
    }
}
