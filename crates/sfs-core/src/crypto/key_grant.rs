#![forbid(unsafe_code)]

//! Key-grant: asymmetric sealed-box for distributing a container `root_key`, its
//! `key_epoch` and its integrity key to a grantee, signed by the owner.
//!
//! A key-grant blob seals `root_key || integrity_key` to a grantee's X25519
//! public key using ephemeral ECDH, HKDF-SHA256 key encapsulation, and AES-256-GCM
//! authenticated encryption, and carries the Ed25519 signature of the container's owner.
//! Since v14 this (grant v3) is the only grant written and opened; a
//! grant v1 (no integrity key) is refused with the remedy [`NEED_GRANT_V3`] and read only
//! by [`crate::alt::key::open_grant_v1`], for a container not lifted to v14.
//!
//! # Blob layout (grant v3, 222 bytes, fixed)
//!
//! ```text
//! Offset  Length  Field
//! ──────  ──────  ─────────────────────────────────────
//!      0      10  Magic: b"sfsu-grnt3"
//!     10      16  Container id
//!     26       8  Key epoch (LE) of the root key
//!     34      32  Ephemeral X25519 public key (e_pub)
//!     66      12  AES-256-GCM nonce (random, from OS RNG)
//!     78      80  Ciphertext || 16-byte GCM auth tag, AAD = blob[0..34]
//!                 (seals root_key(32) || integrity_key(32) = 64 bytes plaintext)
//!    158      64  Ed25519 signature of the owner
//! ```
//!
//! # Owner signature
//!
//! ```text
//! signed = b"sfsu-grant-sig-v1" || grantee_x25519_pub (32) || blob[0..158]
//! ```
//!
//! The grantee's X25519 public key is signed with the blob, so a grant cannot be
//! re-addressed to another grantee.  The signer is the owner of the container: in mode
//! WriterSet the `owner_pubkey` of the Writer-Set the grantee holds (`is_successor` admits
//! no change of owner), in mode Signed the container's signing key (`writer_pubkey`, the
//! key records are verified with).  In mode Unsigned there is no owner key: grants are
//! neither issued nor accepted there ([`NEED_OWNER_KEY`]).
//!
//! A removed member knows the root key and the integrity key it was granted, so it can
//! seal a grant for a remaining member; without the owner's key it cannot sign one.  The
//! grantee checks the signature before ECDH and GCM, and a party without the grantee's
//! X25519 secret (a store, the relay's reading client) checks it without any key
//! ([`verify_key_grant`]).
//!
//! # Container and key epoch
//!
//! An owner signs the grants of all its containers with one key.  The grant names the
//! container it is for ([`crate::crypto::integrity::container_id`] of the integrity key it
//! carries) and the key epoch in the clear, both signed.  So a party without keys tells a
//! grant of another container, and one of an earlier key epoch that is played back, from
//! the current one by the Writer-Set it holds, which names both as well.
//!
//! # KEK derivation
//!
//! ```text
//! shared = ECDH(e_secret, grantee_x25519_pub)
//! kek    = HKDF-SHA256(ikm = shared, salt = None).expand(
//!              info = b"sfs-key-grant-v1" || grantee_x25519_pub || e_pub,
//!              len  = 32,
//!          )
//! ```
//!
//! The grantee's public key appears in the HKDF info, binding the KEK to the intended recipient
//! (G2 invariant: any other identity's `x25519_secret` will produce a different `shared` and
//! therefore a different `kek`, causing GCM auth to fail unconditionally).
//!
//! # Epoch tagging
//!
//! `key_epoch` lets a grantee distinguish a fresh grant from a stale one after a re-key
//! (invariant P4).  It is no secret: the Writer-Set names it too.
//!
//! # Integrity key
//!
//! The integrity key of the fragment MACs ([`crate::crypto::integrity`]) is derived from the
//! root key of key epoch 0; a grantee that joins after a re-key cannot derive it, so the
//! grant carries it.

use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::crypto::aead::AeadAes256Gcm;
use crate::crypto::integrity::{container_id, ContainerId, CONTAINER_ID_LEN, NO_CONTAINER};
use crate::crypto::identity::Identity;
use crate::crypto::sign::SigningKeyHandle;
use crate::{Error, Result};

// ── Blob layout constants ────────────────────────────────────────────────────

/// Magic prefix of a grant v3.
const MAGIC_V3: &[u8; 10] = b"sfsu-grnt3";

pub(crate) const MAGIC_LEN: usize = 10;
pub(crate) const E_PUB_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 12;
/// Sealed plaintext length: root_key(32) + integrity_key(32) = 64 bytes.
const PLAINTEXT_LEN: usize = 64;
/// Length of the sealed part: plaintext(64) + GCM tag(16) = 80 bytes.
const CT_TAG_LEN: usize = PLAINTEXT_LEN + 16;
/// Length of the owner's Ed25519 signature.
pub const SIG_LEN: usize = 64;

// Derived field offsets (no magic numbers in parsing).
const CONTAINER_END: usize = MAGIC_LEN + CONTAINER_ID_LEN;         // 26
const KEY_EPOCH_END: usize = CONTAINER_END + 8;                    // 34
const E_PUB_START: usize = KEY_EPOCH_END;                          // 34
const E_PUB_END: usize = E_PUB_START + E_PUB_LEN;                  // 66
const NONCE_START: usize = E_PUB_END;                              // 66
const NONCE_END: usize = NONCE_START + NONCE_LEN;                  // 78
const CT_TAG_START: usize = NONCE_END;                             // 78
/// Start of the owner's signature; the signed head of the blob is `blob[..SIG_START]`.
pub const SIG_START: usize = CT_TAG_START + CT_TAG_LEN;            // 158
/// Length of a v3 grant blob: magic(10) + container(16) + key_epoch(8) + e_pub(32) + nonce(12) +
/// ct_tag(80) + signature(64) = 222.
pub const BLOB_LEN_V3: usize = SIG_START + SIG_LEN;

/// Domain tag of the owner's signature over a grant v3.
const SIG_DOMAIN: &[u8] = b"sfsu-grant-sig-v1";

/// The remedy for a replica without an integrity key (it joined after a
/// re-key with a grant v1) and for a grant v1 offered where only v3 counts.
pub const NEED_GRANT_V3: &str = "the owner has to issue a new grant (v3)";

/// Why a container in mode Unsigned neither issues nor accepts a key grant:
/// it has no owner key to sign or check one with.
pub const NEED_OWNER_KEY: &str = "key grants need an owner key (Signed or WriterSet mode)";

/// The error for a grant v1 where only v3 is accepted.
pub(crate) fn grant_v1_refused() -> Error {
    Error::Integrity(format!("key grant v1 carries no integrity key: {NEED_GRANT_V3}"))
}

/// The error for a grant issued or opened in a container in mode Unsigned.
pub(crate) fn grant_needs_owner_key() -> Error {
    Error::Integrity(format!("the container is in mode Unsigned: {NEED_OWNER_KEY}"))
}

// ── Internal helpers ─────────────────────────────────────────────────────────

/// HKDF info label for the key-grant KEK.
const GRANT_INFO_LABEL: &[u8] = b"sfs-key-grant-v1";

/// Derive the 32-byte key-encryption key (KEK) from the DH shared secret.
///
/// `kek = HKDF-SHA256(ikm = shared, salt = None).expand(
///     info = b"sfs-key-grant-v1" || grantee_pub || e_pub, 32)`
///
/// Both the grantee public key and ephemeral public key are bound into the HKDF info,
/// ensuring the KEK is unique per `(grantee, ephemeral)` pair and not transferable.
pub(crate) fn derive_kek(shared: &[u8; 32], grantee_pub: &[u8; 32], e_pub: &[u8; 32]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, shared);

    let mut info = Vec::with_capacity(GRANT_INFO_LABEL.len() + 64);
    info.extend_from_slice(GRANT_INFO_LABEL);
    info.extend_from_slice(grantee_pub);
    info.extend_from_slice(e_pub);

    let mut kek = [0u8; 32];
    hk.expand(&info, &mut kek)
        .expect("HKDF expand: 32 bytes is always a valid output length for HKDF-SHA256");
    kek
}

/// The bytes the owner signs: `b"sfsu-grant-sig-v1" || grantee_x25519_pub || head`,
/// `head` being `blob[..SIG_START]`.
fn signed_bytes(grantee_x25519_pub: &[u8; 32], head: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIG_DOMAIN.len() + 32 + head.len());
    msg.extend_from_slice(SIG_DOMAIN);
    msg.extend_from_slice(grantee_x25519_pub);
    msg.extend_from_slice(head);
    msg
}

// ── Public API ────────────────────────────────────────────────────────────────

/// Seals `root_key`, `key_epoch` and the container's `integrity_key` to the
/// grantee identified by `grantee_x25519_pub` and signs the grant with
/// `owner`, the signing key of the container's owner (grant v3, 222 bytes).
///
/// `owner` is the key type containers sign with: the handle of
/// [`crate::crypto::sign::keypair_from_seed`], the key an engine holds
/// ([`crate::Engine::grant_read`] passes its own).  The blob reveals nothing
/// about the keys to a party that does not hold the grantee's X25519 secret
/// key; container id and `key_epoch` stand in it in the clear.  The grantee
/// accepts it only when `owner`'s public key is its container's owner key
/// ([`open_key_grant_full`]).
///
/// # Panics
///
/// Panics only if the OS random source is unavailable, which indicates a
/// broken OS/platform and would prevent any secure operation anyway.
pub fn seal_key_grant_v3(
    root_key: &[u8; 32],
    key_epoch: u64,
    integrity_key: &[u8; 32],
    grantee_x25519_pub: &[u8; 32],
    owner: &SigningKeyHandle,
) -> Vec<u8> {
    // Ephemeral X25519 keypair from the OS RNG; ECDH with the grantee's key.
    let mut e_scalar = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(e_scalar.as_mut()).expect("OS entropy unavailable");
    let e_secret = StaticSecret::from(*e_scalar);
    let e_pub = X25519PublicKey::from(&e_secret).to_bytes();
    let grantee_pub = X25519PublicKey::from(*grantee_x25519_pub);
    let shared = e_secret.diffie_hellman(&grantee_pub);
    // KEK binds both the grantee pub and the ephemeral pub (HKDF info).
    let kek = zeroize::Zeroizing::new(derive_kek(shared.as_bytes(), grantee_x25519_pub, &e_pub));
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).expect("OS entropy unavailable");
    let mut plaintext = zeroize::Zeroizing::new([0u8; PLAINTEXT_LEN]);
    plaintext[..32].copy_from_slice(root_key);
    plaintext[32..].copy_from_slice(integrity_key);
    let mut blob = Vec::with_capacity(BLOB_LEN_V3);
    blob.extend_from_slice(MAGIC_V3);
    blob.extend_from_slice(&container_id(integrity_key));
    blob.extend_from_slice(&key_epoch.to_le_bytes());
    let ct_tag = AeadAes256Gcm::seal_with_nonce(&kek, &nonce, &blob, plaintext.as_ref());
    blob.extend_from_slice(&e_pub);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct_tag);
    debug_assert_eq!(blob.len(), SIG_START);
    let sig = crate::crypto::sign::sign(owner, &signed_bytes(grantee_x25519_pub, &blob));
    blob.extend_from_slice(&sig);
    debug_assert_eq!(blob.len(), BLOB_LEN_V3);
    blob
}

/// What a grant v3 names in the clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantHead {
    /// The container the grant is for.
    pub container: ContainerId,
    /// The key epoch of the root key in it.
    pub key_epoch: u64,
}

/// Checks the form of a grant v3 and its owner signature, without opening it:
/// length, magic, then the Ed25519 signature of `owner_pubkey` over
/// `b"sfsu-grant-sig-v1" || grantee_x25519_pub || blob[..158]`.  Returns the
/// container and the key epoch it names; whether they are the expected ones
/// is for the caller.
///
/// Needs no key: a store or the relay's reading client checks a grant with
/// the Writer-Set it holds (owner key, container, key epoch).
/// [`open_key_grant_full`] runs this first.
///
/// # Errors
///
/// [`Error::Integrity`] if:
/// - the blob is a grant v1 (the message names the remedy [`NEED_GRANT_V3`]),
/// - the blob is not exactly [`BLOB_LEN_V3`] bytes long or its magic is not `b"sfsu-grnt3"`
///   (a grant v2 of the interim form among them), or
/// - the signature does not verify under `owner_pubkey` for `grantee_x25519_pub`
///   ("grant not signed by the owner"): signed by another key, re-addressed to
///   another grantee, or changed after signing.
///
/// Never panics on any input, however malformed or adversarial.
pub fn verify_key_grant(blob: &[u8], grantee_x25519_pub: &[u8; 32], owner_pubkey: &[u8; 32]) -> Result<GrantHead> {
    if crate::alt::key::is_grant_v1(blob) {
        return Err(grant_v1_refused());
    }
    if blob.len() != BLOB_LEN_V3 {
        return Err(Error::Integrity(format!(
            "key-grant blob has wrong length: expected {BLOB_LEN_V3}, got {}",
            blob.len()
        )));
    }
    if &blob[..MAGIC_LEN] != MAGIC_V3.as_slice() {
        return Err(Error::Integrity("key-grant blob has invalid magic bytes".into()));
    }
    let sig: [u8; SIG_LEN] = blob[SIG_START..].try_into().expect("bounded");
    if !crate::crypto::sign::verify(owner_pubkey, &signed_bytes(grantee_x25519_pub, &blob[..SIG_START]), &sig) {
        return Err(Error::Integrity("key-grant: grant not signed by the owner".into()));
    }
    let mut container = NO_CONTAINER;
    container.copy_from_slice(&blob[MAGIC_LEN..CONTAINER_END]);
    let key_epoch = u64::from_le_bytes(blob[CONTAINER_END..KEY_EPOCH_END].try_into().expect("8 bytes"));
    Ok(GrantHead { container, key_epoch })
}

/// What a grant v3 holds: the root key, its key epoch and the integrity key.
pub struct OpenedGrant {
    /// The container's root key at `key_epoch`.
    pub root_key: [u8; 32],
    /// The key epoch.
    pub key_epoch: u64,
    /// The container's integrity key.
    pub integrity_key: [u8; 32],
}

impl Drop for OpenedGrant {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.root_key.zeroize();
        self.integrity_key.zeroize();
    }
}

/// Opens a grant v3 sealed for `grantee` and signed by `owner_pubkey`.
///
/// Order: length and magic, then the owner signature ([`verify_key_grant`]),
/// only then ECDH and GCM.
///
/// `owner_pubkey` is the owner key of the grantee's container: in mode
/// WriterSet the `owner_pubkey` of the Writer-Set it holds, in mode Signed
/// the container's signing key (`writer_pubkey`).
///
/// # Errors
///
/// Returns [`Error::Integrity`] if:
/// - [`verify_key_grant`] refuses the blob (a grant v1 with the remedy
///   [`NEED_GRANT_V3`], wrong length or magic, "grant not signed by the owner"),
/// - the ephemeral point is of small order,
/// - the integrity key in it is not that of the container it names, or
/// - GCM authentication fails (wrong recipient, tampered ciphertext, or wrong tag).
///
/// Never panics on any input, however malformed or adversarial.
pub fn open_key_grant_full(blob: &[u8], grantee: &Identity, owner_pubkey: &[u8; 32]) -> Result<OpenedGrant> {
    let grantee_pub = grantee.x25519_pubkey();
    let GrantHead { container, key_epoch } = verify_key_grant(blob, &grantee_pub, owner_pubkey)?;
    let e_pub_bytes: [u8; E_PUB_LEN] = blob[E_PUB_START..E_PUB_END].try_into().expect("bounded");
    let nonce: [u8; NONCE_LEN] = blob[NONCE_START..NONCE_END].try_into().expect("bounded");
    // `e_pub` rides in the blob: reject a small-order point, which forces an
    // all-zero (attacker-known) shared secret.
    let e_pub = X25519PublicKey::from(e_pub_bytes);
    let shared = grantee.x25519_secret().diffie_hellman(&e_pub);
    if !shared.was_contributory() {
        return Err(Error::Integrity("key-grant: non-contributory ECDH (small-order ephemeral point)".into()));
    }
    let kek = zeroize::Zeroizing::new(derive_kek(shared.as_bytes(), &grantee_pub, &e_pub_bytes));
    let plaintext = zeroize::Zeroizing::new(AeadAes256Gcm::open_with_nonce(
        &kek,
        &nonce,
        &blob[..KEY_EPOCH_END],
        &blob[CT_TAG_START..SIG_START],
    )?);
    if plaintext.len() != PLAINTEXT_LEN {
        return Err(Error::Integrity("key-grant v3: decrypted payload has wrong length".into()));
    }
    let mut root_key = [0u8; 32];
    root_key.copy_from_slice(&plaintext[..32]);
    let mut integrity_key = [0u8; 32];
    integrity_key.copy_from_slice(&plaintext[32..]);
    let grant = OpenedGrant { root_key, key_epoch, integrity_key };
    if container_id(&grant.integrity_key) != container {
        return Err(Error::Integrity("key-grant: the integrity key is not that of the container it names".into()));
    }
    Ok(grant)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::identity::Identity;

    /// Fixed Ed25519 seed of the owner (O) that signs the grants.
    const SEED_O: [u8; 32] = [0x01u8; 32];
    /// Fixed seed for the grantee identity (B) used across most tests.
    const SEED_B: [u8; 32] = [0x02u8; 32];
    /// Fixed seed for a different (wrong-recipient) identity (C).
    const SEED_C: [u8; 32] = [0x03u8; 32];
    /// An integrity key for the grants of these tests.
    const K_INT: [u8; 32] = [0x55u8; 32];

    fn owner() -> SigningKeyHandle {
        crate::crypto::sign::keypair_from_seed(&SEED_O).1
    }

    fn owner_pub() -> [u8; 32] {
        crate::crypto::sign::keypair_from_seed(&SEED_O).0
    }

    fn seal(root_key: &[u8; 32], key_epoch: u64, grantee: &Identity) -> Vec<u8> {
        seal_key_grant_v3(root_key, key_epoch, &K_INT, &grantee.x25519_pubkey(), &owner())
    }

    /// A grant v1 as it was written before v14 (the seal of that form), for
    /// the tests of its refusal and of its reader in `alt`.
    fn seal_v1(root_key: &[u8; 32], key_epoch: u64, grantee_x25519_pub: &[u8; 32]) -> Vec<u8> {
        let mut e_scalar = [0u8; 32];
        getrandom::fill(&mut e_scalar).unwrap();
        let e_secret = StaticSecret::from(e_scalar);
        let e_pub = X25519PublicKey::from(&e_secret).to_bytes();
        let shared = e_secret.diffie_hellman(&X25519PublicKey::from(*grantee_x25519_pub));
        let kek = derive_kek(shared.as_bytes(), grantee_x25519_pub, &e_pub);
        let nonce = [0x24u8; 12];
        let mut plaintext = root_key.to_vec();
        plaintext.extend_from_slice(&key_epoch.to_le_bytes());
        let mut blob = crate::alt::key::MAGIC.to_vec();
        blob.extend_from_slice(&e_pub);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&AeadAes256Gcm::seal_with_nonce(&kek, &nonce, b"", &plaintext));
        blob
    }

    // ── Happy path ────────────────────────────────────────────────────────────

    #[test]
    fn round_trip_recovers_keys_and_epoch() {
        let b = Identity::from_seed(&SEED_B);
        let blob = seal_key_grant_v3(&[0x42; 32], 5, &[0x55; 32], &b.x25519_pubkey(), &owner());
        assert_eq!(blob.len(), BLOB_LEN_V3);
        assert_eq!(BLOB_LEN_V3, 222, "10 + 16 + 8 + 32 + 12 + 80 + 64");
        assert_eq!(&blob[..10], b"sfsu-grnt3");
        let g = open_key_grant_full(&blob, &b, &owner_pub()).unwrap();
        assert_eq!((g.root_key, g.key_epoch, g.integrity_key), ([0x42; 32], 5, [0x55; 32]));
        let head = verify_key_grant(&blob, &b.x25519_pubkey(), &owner_pub()).expect("the signature checks without a key");
        assert_eq!(head, GrantHead { container: container_id(&[0x55; 32]), key_epoch: 5 });
    }

    #[test]
    fn epoch_distinguishable_epoch2_vs_epoch3() {
        let b = Identity::from_seed(&SEED_B);
        let e2 = open_key_grant_full(&seal(&[0x99; 32], 2, &b), &b, &owner_pub()).unwrap().key_epoch;
        let e3 = open_key_grant_full(&seal(&[0x99; 32], 3, &b), &b, &owner_pub()).unwrap().key_epoch;
        assert_eq!((e2, e3), (2, 3));
    }

    // ── Owner signature ───────────────────────────────────────────────────────

    /// A grant signed by another key than the owner's is refused before
    /// ECDH and GCM, with "grant not signed by the owner".
    #[test]
    fn signed_by_non_owner_refused() {
        let b = Identity::from_seed(&SEED_B);
        let blob = seal(&[0x42; 32], 5, &b);
        let other = Identity::from_seed(&SEED_C).signing_pubkey();
        match open_key_grant_full(&blob, &b, &other) {
            Err(Error::Integrity(m)) => assert!(m.contains("grant not signed by the owner"), "{m}"),
            Err(e) => panic!("wrong error: {e:?}"),
            Ok(_) => panic!("a grant of another signer opened"),
        }
        assert!(verify_key_grant(&blob, &b.x25519_pubkey(), &other).is_err());
    }

    // ── Grant v1 ──────────────────────────────────────────────────────────────

    /// A grant v1 is refused with the remedy; its reader in `alt` still
    /// opens it (for a container not lifted to v14).
    #[test]
    fn v1_refused_with_remedy() {
        let b = Identity::from_seed(&SEED_B);
        let v1 = seal_v1(&[0x42; 32], 5, &b.x25519_pubkey());
        assert!(crate::alt::key::is_grant_v1(&v1));
        match open_key_grant_full(&v1, &b, &owner_pub()) {
            Err(Error::Integrity(m)) => assert!(m.contains(NEED_GRANT_V3), "{m}"),
            Err(e) => panic!("wrong error: {e:?}"),
            Ok(_) => panic!("a grant v1 opened"),
        }
        assert_eq!(crate::alt::key::open_grant_v1(&v1, &b).unwrap(), ([0x42; 32], 5));
        assert!(crate::alt::key::open_grant_v1(&v1, &Identity::from_seed(&SEED_C)).is_err());
        let v3 = seal(&[0x42; 32], 5, &b);
        assert!(!crate::alt::key::is_grant_v1(&v3));
        assert!(crate::alt::key::open_grant_v1(&v3, &b).is_err(), "the reader of v1 takes no v3");
    }

    // ── Wrong recipient ───────────────────────────────────────────────────────

    #[test]
    fn open_with_wrong_recipient_fails() {
        let b = Identity::from_seed(&SEED_B);
        let c = Identity::from_seed(&SEED_C);
        let blob = seal(&[0x55; 32], 1, &b);
        assert!(
            open_key_grant_full(&blob, &c, &owner_pub()).is_err(),
            "opening a B-addressed grant with C's identity must fail"
        );
    }

    // ── Tamper / corruption ───────────────────────────────────────────────────

    /// Flip each byte: magic, e_pub, nonce, ciphertext, tag or signature →
    /// `Err`, never a panic.
    #[test]
    fn tamper_any_byte_returns_err_no_panic() {
        let b = Identity::from_seed(&SEED_B);
        let blob = seal(&[0x77; 32], 42, &b);
        for i in 0..blob.len() {
            let mut tampered = blob.clone();
            tampered[i] ^= 0xff;
            assert!(open_key_grant_full(&tampered, &b, &owner_pub()).is_err(), "flipping byte {i} must return Err");
        }
    }

    // ── Truncation / oversize ─────────────────────────────────────────────────

    #[test]
    fn truncated_blob_returns_err_no_panic() {
        let b = Identity::from_seed(&SEED_B);
        let blob = seal(&[0x01; 32], 0, &b);
        for len in 0..blob.len() {
            assert!(
                open_key_grant_full(&blob[..len], &b, &owner_pub()).is_err(),
                "truncated blob (len={len}) must return Err"
            );
        }
    }

    #[test]
    fn oversized_blob_returns_err() {
        let b = Identity::from_seed(&SEED_B);
        let mut blob = seal(&[0x01; 32], 0, &b);
        blob.push(0x00);
        assert!(open_key_grant_full(&blob, &b, &owner_pub()).is_err(), "oversized blob must return Err");
    }

    // ── Key secrecy / metadata privacy ────────────────────────────────────────

    #[test]
    fn blob_does_not_contain_keys_verbatim() {
        let b = Identity::from_seed(&SEED_B);
        let blob = seal_key_grant_v3(&[0xab; 32], 0, &[0xcd; 32], &b.x25519_pubkey(), &owner());
        assert!(!blob.windows(32).any(|w| w == [0xab; 32]), "root_key must not appear verbatim");
        assert!(!blob.windows(32).any(|w| w == [0xcd; 32]), "integrity_key must not appear verbatim");
    }

    /// A grant that names another container than the integrity key in it
    /// comes from: the owner's signature is right, the grantee refuses it.
    #[test]
    fn container_and_integrity_key_belong_together() {
        let b = Identity::from_seed(&SEED_B);
        let mut blob = seal(&[0x11; 32], 0, &b);
        blob[MAGIC_LEN] ^= 1;
        let sig = crate::crypto::sign::sign(&owner(), &signed_bytes(&b.x25519_pubkey(), &blob[..SIG_START]));
        blob[SIG_START..].copy_from_slice(&sig);
        verify_key_grant(&blob, &b.x25519_pubkey(), &owner_pub()).expect("the owner signed it");
        assert!(open_key_grant_full(&blob, &b, &owner_pub()).is_err());
    }

    // ── Seal produces distinct blobs (random ephemerals) ─────────────────────

    #[test]
    fn two_seals_of_same_key_produce_different_blobs() {
        let b = Identity::from_seed(&SEED_B);
        assert_ne!(seal(&[0x33; 32], 1, &b), seal(&[0x33; 32], 1, &b), "fresh ephemeral + nonce per seal");
    }
}
