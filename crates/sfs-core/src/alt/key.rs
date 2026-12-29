//! Key grants and key rings of the form before v14.
//!
//! A v1 grant seals `root_key ‖ key_epoch` to the grantee's X25519 key
//! (magic `sfsu-grant`, 110 bytes); it carries no integrity key and no owner
//! signature.  Since v14 only grant v3 is written, and
//! [`crate::crypto::key_grant::open_key_grant_full`] refuses v1.  [`open_grant_v1`] opens it for a container that is not lifted
//! to v14 ([`crate::Engine::open_with_grant`]).  The key ring of the same
//! form (versions 1 and 2, the integrity key absent or optional) is read by
//! [`open_ring`] / `decode_ring`.

use zeroize::Zeroize;

use crate::crypto::identity::Identity;
use crate::crypto::integrity::derive_integrity_key;
use crate::crypto::p2p::ct_eq_32;
use crate::crypto::key_grant::{derive_kek, E_PUB_LEN, MAGIC_LEN, NONCE_LEN};
use crate::crypto::key_ring;
use crate::crypto::AeadAes256Gcm;
use x25519_dalek::PublicKey as X25519PublicKey;
use crate::{Error, Result};

/// Magic of a v1 grant.
pub const MAGIC: &[u8; 10] = b"sfsu-grant";
const E_PUB_START: usize = MAGIC_LEN;
const E_PUB_END: usize = E_PUB_START + E_PUB_LEN;
const NONCE_START: usize = E_PUB_END;
const NONCE_END: usize = NONCE_START + NONCE_LEN;
const CT_TAG_START: usize = NONCE_END;
/// Sealed plaintext of a v1 grant: root_key(32) + key_epoch(8 LE).
const PLAINTEXT_LEN: usize = 40;
/// Length of a v1 grant: magic(10) + e_pub(32) + nonce(12) + ct‖tag(56).
pub const BLOB_LEN: usize = MAGIC_LEN + E_PUB_LEN + NONCE_LEN + PLAINTEXT_LEN + 16;

/// `true` for a blob in the form of a v1 grant (length and magic; the
/// content is not checked).
pub fn is_grant_v1(blob: &[u8]) -> bool {
    blob.len() == BLOB_LEN && &blob[..MAGIC_LEN] == MAGIC.as_slice()
}

/// Opens a v1 key-grant blob (110 bytes, magic `sfsu-grant`) sealed for
/// `grantee`, recovering the original `root_key` and `key_epoch`.  The engine
/// takes it only for a container that is not lifted to v14.
///
/// # Errors
///
/// Returns [`Error::Integrity`] if the blob is not exactly 110 bytes long,
/// the leading magic is not `b"sfsu-grant"`, or GCM authentication fails
/// (wrong recipient, tampered ciphertext, or wrong tag).
///
/// Never panics on any input, however malformed or adversarial.
pub fn open_grant_v1(blob: &[u8], grantee: &Identity) -> Result<([u8; 32], u64)> {
    // 1. Length check — catch both truncated and oversized blobs.
    if blob.len() != BLOB_LEN {
        return Err(Error::Integrity(format!(
            "key-grant blob has wrong length: expected {BLOB_LEN}, got {}",
            blob.len()
        )));
    }

    // 2. Magic check.
    if &blob[..MAGIC_LEN] != MAGIC.as_slice() {
        return Err(Error::Integrity(
            "key-grant blob has invalid magic bytes".into(),
        ));
    }

    // 3. Parse fields — all slices are within the verified BLOB_LEN bound, so
    //    try_into() is guaranteed to succeed (the expect() is unreachable in practice).
    let e_pub_bytes: [u8; E_PUB_LEN] = blob[E_PUB_START..E_PUB_END]
        .try_into()
        .expect("slice is exactly E_PUB_LEN bytes; guaranteed by BLOB_LEN check above");
    let nonce: [u8; NONCE_LEN] = blob[NONCE_START..NONCE_END]
        .try_into()
        .expect("slice is exactly NONCE_LEN bytes; guaranteed by BLOB_LEN check above");
    let ct_tag = &blob[CT_TAG_START..];

    // 4. ECDH: shared = grantee_secret × e_pub.  `e_pub` is attacker-controlled
    //    (it rides in the blob), so reject a small-order / non-contributory point:
    //    such a point forces an all-zero (attacker-known) shared secret.  This is
    //    defense-in-depth — the construction is an anonymous sealed-box (a forger
    //    can already deliver a junk key with a normal ephemeral, which the content
    //    AEAD then rejects), but rejecting non-contributory DH closes the
    //    crafted-known-KEK path explicitly and fails closed.
    let e_pub = X25519PublicKey::from(e_pub_bytes);
    let shared = grantee.x25519_secret().diffie_hellman(&e_pub);
    if !shared.was_contributory() {
        return Err(Error::Integrity(
            "key-grant: non-contributory ECDH (small-order ephemeral point)".into(),
        ));
    }

    // 5. Derive KEK using the grantee's own x25519 pubkey (matches what seal used for info).
    let grantee_pub = grantee.x25519_pubkey();
    let kek = zeroize::Zeroizing::new(derive_kek(shared.as_bytes(), &grantee_pub, &e_pub_bytes));

    // 6. AES-256-GCM open — returns Err(Integrity) on any authentication failure.
    //    Wrap in Zeroizing so the decrypted root_key is scrubbed from the heap on
    //    drop (memory hygiene parity with the seal path's Zeroizing plaintext).
    let plaintext = zeroize::Zeroizing::new(AeadAes256Gcm::open_with_nonce(&kek, &nonce, b"", ct_tag)?);

    // 7. Validate plaintext length (must be exactly PLAINTEXT_LEN = 40 bytes).
    //    The length check on the blob + CT_TAG_LEN = PLAINTEXT_LEN + 16 guarantees
    //    this, but verify defensively to avoid any partial parse.
    if plaintext.len() != PLAINTEXT_LEN {
        return Err(Error::Integrity(format!(
            "key-grant: decrypted payload has wrong length: expected {PLAINTEXT_LEN}, got {}",
            plaintext.len()
        )));
    }

    // 8. Split the 40-byte plaintext: root_key[0..32] || key_epoch[32..40] (LE u64).
    let mut root_key = [0u8; 32];
    root_key.copy_from_slice(&plaintext[..32]);

    let key_epoch = u64::from_le_bytes(
        plaintext[32..40]
            .try_into()
            .expect("slice is exactly 8 bytes; guaranteed by PLAINTEXT_LEN check above"),
    );

    Ok((root_key, key_epoch))
}

/// The key epoch of a v1 grant for `grantee`, read with [`open_grant_v1`];
/// the root key is zeroized.  For the sync, which tells a grant v1 for the
/// re-key it pulls from a stale one (`sfs_sync`, format consolidation v14).
///
/// # Errors
///
/// As [`open_grant_v1`].
pub fn grant_v1_key_epoch(blob: &[u8], grantee: &Identity) -> Result<u64> {
    let (mut root_key, key_epoch) = open_grant_v1(blob, grantee)?;
    root_key.zeroize();
    Ok(key_epoch)
}

// ── Key ring, versions 1 and 2 ─────────────────────────────────────────────────

/// A key ring of version 1 or 2: the root keys of earlier key epochs and,
/// in version 2, the integrity key when the replica held one.  Also the
/// empty ring of a container before v14 that has none.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct AltRing {
    /// `true` until a sync round re-sealed the store's older items.
    pub refresh_pending: bool,
    /// `(key_epoch, root_key)`, ascending by epoch, each epoch at most once.
    pub(crate) keys: Vec<(u64, [u8; 32])>,
    /// The integrity key (version 2 only, and there optional).
    pub integrity: Option<[u8; 32]>,
}

impl std::fmt::Debug for AltRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AltRing")
            .field("refresh_pending", &self.refresh_pending)
            .field("epochs", &self.epochs())
            .field("has_integrity", &self.integrity.is_some())
            .finish()
    }
}

impl Drop for AltRing {
    fn drop(&mut self) {
        for (_, k) in &mut self.keys {
            k.zeroize();
        }
        if let Some(k) = self.integrity.as_mut() {
            k.zeroize();
        }
    }
}

impl AltRing {
    /// The epochs the ring holds a key for, ascending.
    pub fn epochs(&self) -> Vec<u64> {
        self.keys.iter().map(|(e, _)| *e).collect()
    }

    /// The root key of `key_epoch`, if the ring holds it.
    pub fn key(&self, key_epoch: u64) -> Option<&[u8; 32]> {
        self.keys.iter().find(|(e, _)| *e == key_epoch).map(|(_, k)| k)
    }

    /// The integrity key this ring gives a container before v14: derived
    /// from the root key of key epoch 0 ([`derive_integrity_key`]) when it is
    /// known, from the ring or as `current_k0` (the current root key, at key
    /// epoch 0).  The ring's own field (version 2) counts alone only when the
    /// key of epoch 0 is not known.  `Ok(None)`: the ring gives none.
    ///
    /// # Errors
    ///
    /// [`Error::Integrity`] when the field and the key derived from the root
    /// key of epoch 0 differ: the integrity key comes from that root key.
    pub(crate) fn integrity_key(&self, current_k0: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>> {
        let Some(k0) = self.key(0).or(current_k0) else {
            return Ok(self.integrity);
        };
        let derived = derive_integrity_key(k0);
        match &self.integrity {
            Some(field) if !ct_eq_32(field, &derived) => Err(Error::Integrity(
                "key ring v2: its integrity key differs from the one derived from the root key of key epoch 0"
                    .into(),
            )),
            _ => Ok(Some(derived)),
        }
    }
}

/// Opens a key-ring blob of version 1 or 2 sealed under `root_key` and
/// `key_epoch`.  The integrity key is taken from the blob when it has one
/// (version 2).  A ring of version 3 is [`crate::crypto::key_ring::KeyRing`].
pub fn open_ring(blob: &[u8], root_key: &[u8; 32], key_epoch: u64) -> Result<AltRing> {
    decode_ring(&key_ring::open_envelope(blob, root_key, key_epoch)?)
}

/// Decodes the opened plaintext of a ring of version 1 or 2.
pub(crate) fn decode_ring(plain: &[u8]) -> Result<AltRing> {
    let bad = |what: &str| Error::Integrity(format!("key ring: {what}"));
    let version = key_ring::plain_version(plain)?;
    if version != 1 && version != 2 {
        return Err(bad("unknown version"));
    }
    let refresh_pending = match plain[5] {
        0 => false,
        1 => true,
        _ => return Err(bad("bad refresh flag")),
    };
    let n = u32::from_le_bytes(plain[6..10].try_into().expect("4 bytes")) as usize;
    if n > key_ring::MAX_ENTRIES {
        return Err(bad("bad length"));
    }
    let keys_end = 10 + n * 40;
    let integrity = match version {
        1 if plain.len() == keys_end => None,
        2 if plain.len() == keys_end + 1 && plain[keys_end] == 0 => None,
        2 if plain.len() == keys_end + 33 && plain[keys_end] == 1 => {
            let mut k = [0u8; 32];
            k.copy_from_slice(&plain[keys_end + 1..]);
            Some(k)
        }
        _ => return Err(bad("bad length")),
    };
    let mut ring = AltRing { refresh_pending, keys: Vec::with_capacity(n), integrity };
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ring(keys: Vec<(u64, [u8; 32])>, integrity: Option<[u8; 32]>) -> AltRing {
        AltRing { refresh_pending: false, keys, integrity }
    }

    /// A sealed ring of version `version`: `keys`, then `tail` (version 2:
    /// the flag and the integrity key).
    fn blob(version: u8, refresh: u8, keys: &[(u64, [u8; 32])], tail: &[u8]) -> Vec<u8> {
        let mut plain = key_ring::MAGIC.to_vec();
        plain.extend_from_slice(&[version, refresh]);
        plain.extend_from_slice(&(keys.len() as u32).to_le_bytes());
        for (e, k) in keys {
            plain.extend_from_slice(&e.to_le_bytes());
            plain.extend_from_slice(k);
        }
        plain.extend_from_slice(tail);
        let nonce = [0x42u8; 12];
        let mut out = nonce.to_vec();
        out.extend_from_slice(&AeadAes256Gcm::seal_with_nonce(&key_ring::ring_key(&ROOT), &nonce, &key_ring::aad(3), &plain));
        out
    }

    const ROOT: [u8; 32] = [0x77; 32];

    /// `open_ring` reads versions 1 and 2, bound to root key and key epoch,
    /// and refuses every other form.
    #[test]
    fn open_ring_reads_versions_1_and_2() {
        let keys = [(0, [0x10; 32]), (2, [0x12; 32])];
        let with_key = [&[1u8][..], &[0x5a; 32]].concat();
        for (version, refresh, tail, integrity) in [
            (1, 0, &[][..], None),
            (1, 1, &[][..], None),
            (2, 0, &[0u8][..], None),
            (2, 1, &with_key[..], Some([0x5a; 32])),
        ] {
            let b = blob(version, refresh, &keys, tail);
            let r = open_ring(&b, &ROOT, 3).unwrap_or_else(|e| panic!("version {version}: {e}"));
            assert_eq!(r, AltRing { refresh_pending: refresh == 1, keys: keys.to_vec(), integrity });
            assert_eq!((r.epochs(), r.key(2), r.key(1)), (vec![0, 2], Some(&[0x12; 32]), None));
            assert!(open_ring(&b, &[0x78; 32], 3).is_err(), "version {version}: another root key");
            assert!(open_ring(&b, &ROOT, 4).is_err(), "version {version}: another key epoch");
            assert!(open_ring(&b[..b.len() - 1], &ROOT, 3).is_err(), "version {version}: truncated");
        }
        assert!(open_ring(&blob(1, 0, &[], &[]), &ROOT, 3).unwrap().epochs().is_empty());
        for (what, b) in [
            ("version 3", blob(3, 0, &keys, &[0x5a; 32])),
            ("version 0", blob(0, 0, &keys, &[])),
            ("refresh flag 2", blob(1, 2, &keys, &[])),
            ("version 1 with a key", blob(1, 0, &keys, &with_key)),
            ("version 2 without the flag", blob(2, 0, &keys, &[])),
            ("version 2, flag 2", blob(2, 0, &keys, &[2])),
            ("version 2, the key cut", blob(2, 0, &keys, &with_key[..20])),
            ("epochs not ascending", blob(1, 0, &[(2, [1; 32]), (2, [2; 32])], &[])),
        ] {
            assert!(matches!(open_ring(&b, &ROOT, 3), Err(Error::Integrity(_))), "{what}");
        }
        assert!(open_ring(&[], &ROOT, 3).is_err());
    }

    /// The key of epoch 0 decides; a ring v2 field that differs from the key
    /// derived from it is `Err(Integrity)`; the field alone counts only
    /// without the key of epoch 0 (fix round 1 of task 8).
    #[test]
    fn ring_v2_integrity_differs_from_k0() {
        let k0 = [0x30u8; 32];
        let derived = derive_integrity_key(&k0);
        let other = [0x31u8; 32];
        for current_k0 in [None, Some(&k0)] {
            let keys = if current_k0.is_some() { Vec::new() } else { vec![(0, k0)] };
            match ring(keys.clone(), Some(other)).integrity_key(current_k0) {
                Err(Error::Integrity(m)) => assert!(m.contains("differs"), "{m}"),
                r => panic!("current_k0 {}: {r:?}", current_k0.is_some()),
            }
            assert_eq!(ring(keys.clone(), Some(derived)).integrity_key(current_k0).unwrap(), Some(derived));
            assert_eq!(ring(keys, None).integrity_key(current_k0).unwrap(), Some(derived));
        }
        assert_eq!(ring(vec![(1, k0)], Some(other)).integrity_key(None).unwrap(), Some(other));
        assert_eq!(AltRing::default().integrity_key(None).unwrap(), None);
    }
}
