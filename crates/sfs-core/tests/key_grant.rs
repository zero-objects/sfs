//! Integration tests: Engine::grant_read + Engine::open_with_grant.
//!
//! Covers:
//! - WriterSet container grant round-trip — the owner A writes, B reads
//!   via grant blob.
//! - Wrong recipient → Err (C cannot open B's grant blob).
//! - Read ≠ write — grant-opened engine on a Signed container can read but
//!   cannot write (no signing key → G4 invariant enforced by write path).
//! - v14: only grant v3 is written; a grant v1 opens only a container
//!   before v14; its grantee on a container without integrity key reads and
//!   cannot write.
//! - Grant v3: the layout, the owner signature (another
//!   signer, a re-addressed grant, a grant v2, truncations are refused), no
//!   grant in mode Unsigned, and only the owner issues one.

use std::path::PathBuf;

use sfs_core::crypto::integrity::derive_integrity_key;
use sfs_core::crypto::key_grant::{
    open_key_grant_full, seal_key_grant_v3, verify_key_grant, BLOB_LEN_V3, NEED_OWNER_KEY, SIG_START,
};
use sfs_core::crypto::{keypair_from_seed, AeadAes256Gcm, Identity};
use sfs_core::version::store::Engine;
use sfs_core::Error;
use tempfile::tempdir;

/// Fixed seeds for identities A, B, C.
const SEED_A: [u8; 32] = [0x0Au8; 32];
const SEED_B: [u8; 32] = [0x0Bu8; 32];
const SEED_C: [u8; 32] = [0x0Cu8; 32];
/// Ed25519 signing seed of the owner of the WriterSet containers.
const OWNER: [u8; 32] = [0x0Du8; 32];

/// The owner key the grants of [`OWNER`]'s containers are signed with.
fn owner_pub() -> [u8; 32] {
    keypair_from_seed(&OWNER).0
}

// ── basic grant round-trip (WriterSet container) ─────────────────────────────

/// A (the owner) creates a WriterSet container, writes /x, grants read to B.
/// B opens via the grant blob and reads /x → must equal A's written content.
#[test]
fn grant_roundtrip_writerset() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("grant_writerset.sfs");

    // A fixed per-container root key (not the Phase-1 constant).
    let root_key: [u8; 32] = [0xAAu8; 32];

    // A: create container, write content, produce grant blob for B.
    let grant_blob = {
        let _ = SEED_A; // A's identity is the owner key `OWNER` here
        let mut a = Engine::create_writerset_with_key(&path, root_key, OWNER).unwrap();
        a.create_unit("/x").unwrap();
        a.write("/x", 0, b"shared content").unwrap();

        let b_identity = Identity::from_seed(&SEED_B);
        a.grant_read(&b_identity.x25519_pubkey()).unwrap()
    };

    // B: open via grant → read /x → must equal A's written content.
    let b_engine = Engine::open_with_grant(&path, &grant_blob, &SEED_B).unwrap();
    let got = b_engine.read("/x").unwrap();
    assert_eq!(got, b"shared content", "grant-opened read must return A's written content");
}

// ── wrong recipient ──────────────────────────────────────────────────────────

/// A grants read to B; C (a different identity) tries to open with B's blob → Err.
///
/// The grant blob is sealed to B's x25519 public key; C's x25519 secret produces
/// a different DH shared secret → different KEK → GCM authentication fails → Err.
#[test]
fn open_with_grant_wrong_recipient_fails() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("grant_wrong_recipient.sfs");
    let root_key: [u8; 32] = [0xBBu8; 32];

    // A: create container + grant blob addressed to B.
    let grant_blob_for_b = {
        let mut a = Engine::create_writerset_with_key(&path, root_key, OWNER).unwrap();
        a.create_unit("/x").unwrap();
        a.write("/x", 0, b"secret").unwrap();

        let b_identity = Identity::from_seed(&SEED_B);
        a.grant_read(&b_identity.x25519_pubkey()).unwrap()
    };

    // C tries to open using B's grant blob → GCM auth failure → Err.
    let result = Engine::open_with_grant(&path, &grant_blob_for_b, &SEED_C);
    assert!(
        result.is_err(),
        "opening a B-addressed grant with C's seed must fail (wrong recipient / GCM auth)"
    );
}

// ── read ≠ write (Signed container) ──────────────────────────────────────────

/// A creates a SIGNED container, writes /x, grants read to B.
/// B opens via grant (read-only — no signing key):
///   - B can READ /x correctly.
///   - B cannot CREATE a new unit (write rejected: Signed mode, no signing key).
#[test]
fn grant_opened_engine_is_read_only_on_signed_container() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("grant_signed.sfs");
    let root_key: [u8; 32] = [0xCCu8; 32];

    // A's signing seed (separate from the x25519 grant mechanism).
    let a_signing_seed: [u8; 32] = [0xA1u8; 32];

    // A: create a SIGNED container, write /x, grant read to B.
    let grant_blob = {
        let mut a =
            Engine::create_signed_with_key(&path, root_key, a_signing_seed).unwrap();
        a.create_unit("/x").unwrap();
        a.write("/x", 0, b"signed content").unwrap();

        let b_identity = Identity::from_seed(&SEED_B);
        a.grant_read(&b_identity.x25519_pubkey()).unwrap()
    };

    // B: open via grant on a SIGNED container.
    let mut b_engine = Engine::open_with_grant(&path, &grant_blob, &SEED_B).unwrap();

    // B CAN read /x.
    let got = b_engine.read("/x").unwrap();
    assert_eq!(
        got, b"signed content",
        "grant reader must be able to read existing content on a Signed container"
    );

    // B CANNOT create a new unit (G4: no signing key → Signed mode write rejected).
    let write_result = b_engine.create_unit("/y");
    assert!(
        write_result.is_err(),
        "grant-opened engine on a Signed container must not create units (read-only, no signing key)"
    );
}

// ── v14: grant v3 only ───────────────────────────────────────────────────────

/// A grant v1 as written before v14 (magic `sfsu-grant`, 110 bytes):
/// `magic | e_pub | nonce | GCM(kek, nonce, aad = "", root_key ‖ key_epoch LE)`
/// with `kek = HKDF-SHA256(shared, info = "sfs-key-grant-v1" ‖ grantee_pub ‖ e_pub)`.
fn grant_v1(root_key: &[u8; 32], key_epoch: u64, grantee_pub: &[u8; 32]) -> Vec<u8> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    use x25519_dalek::{PublicKey, StaticSecret};
    let e_secret = StaticSecret::from([0x5e; 32]);
    let e_pub = PublicKey::from(&e_secret).to_bytes();
    let shared = e_secret.diffie_hellman(&PublicKey::from(*grantee_pub));
    let mut info = b"sfs-key-grant-v1".to_vec();
    info.extend_from_slice(grantee_pub);
    info.extend_from_slice(&e_pub);
    let mut kek = [0u8; 32];
    Hkdf::<Sha256>::new(None, shared.as_bytes()).expand(&info, &mut kek).unwrap();
    let nonce = [0x24u8; 12];
    let mut plain = root_key.to_vec();
    plain.extend_from_slice(&key_epoch.to_le_bytes());
    let mut blob = b"sfsu-grant".to_vec();
    blob.extend_from_slice(&e_pub);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&AeadAes256Gcm::seal_with_nonce(&kek, &nonce, b"", &plain));
    assert_eq!(blob.len(), 110);
    blob
}

/// `open_with_grant` (and `open_with_grant_and_signing`) of a container in
/// format v14 with a grant v1 → `Err(Integrity(m))`, `m` names the remedy
/// "new grant (v3)".  A grant v3 of the same container opens it.
///
/// The container is a fresh one: `Engine::create_writerset_with_key` writes
/// format v14 (`FORMAT_VERSION = 14`).
#[test]
fn v1_grant_refused_in_v14() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("v14.sfs");
    let root_key = [0x14u8; 32];
    {
        let mut a = Engine::create_writerset_with_key(&path, root_key, OWNER).unwrap();
        a.create_unit("/x").unwrap();
        a.write("/x", 0, b"v14 content").unwrap();
    }
    let b_pub = Identity::from_seed(&SEED_B).x25519_pubkey();
    let v1 = grant_v1(&root_key, 0, &b_pub);
    for (what, opened) in [
        ("open_with_grant", Engine::open_with_grant(&path, &v1, &SEED_B)),
        ("open_with_grant_and_signing", Engine::open_with_grant_and_signing(&path, &v1, &SEED_B)),
    ] {
        match opened {
            Err(Error::Integrity(m)) => assert!(m.contains("new grant (v3)"), "{what}: {m}"),
            Err(e) => panic!("{what}: wrong error {e:?}"),
            Ok(_) => panic!("{what}: a grant v1 opened a container in format v14"),
        }
    }

    let v3 = Engine::open_writerset_with_key(&path, root_key, OWNER).unwrap().grant_read(&b_pub).unwrap();
    assert_eq!(v3.len(), BLOB_LEN_V3);
    let b = Engine::open_with_grant(&path, &v3, &SEED_B).unwrap();
    assert_eq!(b.read("/x").unwrap(), b"v14 content");
}

/// A grant v1, built the way it was written before v14 ([`grant_v1`]),
/// still opens a container before v14 (`v13.sfs`, commit 6451507: root key
/// `[0x13; 32]`, key epoch 0, no key ring) for reading.
#[test]
fn v1_grant_opens_container_before_v14() {
    const ROOT_V13: [u8; 32] = [0x13; 32];
    let dir = tempdir().unwrap();
    let path = dir.path().join("v13.sfs");
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v13.sfs");
    std::fs::copy(&fixture, &path).unwrap();
    let b_pub = Identity::from_seed(&SEED_B).x25519_pubkey();
    let v1 = grant_v1(&ROOT_V13, 0, &b_pub);

    let b = Engine::open_with_grant(&path, &v1, &SEED_B).unwrap();
    assert_eq!(b.read("/x").unwrap(), b"v13-x");
    assert!(!b.is_format_v14(), "opening does not lift");
}

/// The grantee of a grant v1 from rc.2 on a container that holds no
/// integrity key.
///
/// `rotated_small_rc2.sfs` (rc.2, unsigned, re-keyed `[0xC0; 32]` →
/// `[0xC1; 32]`, key epoch 1, no key ring: the root key of epoch 0 is not in
/// it) and `rotated_small_rc2.grant_v1` (rc.2 `grant_read` of the owner with
/// `[0xC1; 32]` for identity seed `[0x5A; 32]`), both from `gen_rc2`.  The
/// grant v1 opens the container (alt path, before v14) and `/s` reads as
/// written (`bytes(4, 16 KiB)` of `gen_rc2`).  No source gives the integrity
/// key, so `write` and the lift (`upgrade`) are `Err(Integrity)` with the
/// remedy "copy its content to a new container", and the file keeps its
/// bytes after each.  Works on a copy.
#[test]
fn v1_grantee_on_rotated_rc2_is_read_only() {
    const SEED_GRANTEE: [u8; 32] = [0x5A; 32];
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let grant = std::fs::read(fixtures.join("rotated_small_rc2.grant_v1")).unwrap();
    assert!(sfs_core::alt::key::is_grant_v1(&grant), "the fixture is a grant v1");
    let dir = tempdir().unwrap();
    let path = dir.path().join("rotated_small_rc2.sfs");
    std::fs::copy(fixtures.join("rotated_small_rc2.sfs"), &path).unwrap();
    let before = std::fs::read(&path).unwrap();

    let mut b = Engine::open_with_grant(&path, &grant, &SEED_GRANTEE).unwrap();
    let written: Vec<u8> =
        (0..16 * 1024usize).map(|i| 4 ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect();
    assert_eq!(b.read("/s").unwrap(), written, "/s as gen_rc2 wrote it");
    match b.write("/s", 0, b"x") {
        Err(Error::Integrity(m)) => assert!(m.contains("to a new container"), "{m}"),
        Err(e) => panic!("wrong error {e:?}"),
        Ok(()) => panic!("a write without integrity key succeeded"),
    }
    assert!(std::fs::read(&path).unwrap() == before, "the failed write changed the container");
    match b.upgrade() {
        Err(Error::Integrity(m)) => assert!(m.contains("to a new container"), "{m}"),
        Err(e) => panic!("wrong error {e:?}"),
        Ok(()) => panic!("a container without integrity key was lifted"),
    }
    assert!(!b.is_format_v14(), "not lifted");
    assert!(std::fs::read(&path).unwrap() == before, "the failed lift changed the container");
    drop(b);
    assert!(std::fs::read(&path).unwrap() == before, "the container changed");
}

// ── v14 The integrity key of a grant is compared ─────────────────────────

/// The integrity key a grant v3 carries is compared, in constant time, with
/// the one the replica has (`Engine::provide_integrity_key`, format
/// consolidation v14).  The same key is taken without change; another one
/// is `Err(Integrity)` and changes nothing.  Before, a replica with a key
/// dropped the grant's unchecked.
#[test]
fn provided_integrity_key_is_compared() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("provide_integrity.sfs");
    let root_key = [0x3Cu8; 32];
    let mut e = Engine::create_writerset_with_key(&path, root_key, OWNER).unwrap();
    e.provide_integrity_key(derive_integrity_key(&root_key))
        .expect("the container's own integrity key");
    match e.provide_integrity_key([0x77u8; 32]) {
        Err(Error::Integrity(m)) => assert!(m.contains("integrity key"), "{m}"),
        other => panic!("another integrity key: {other:?}"),
    }
    // The replica keeps its own key: a grant it issues carries it.
    let b = Identity::from_seed(&SEED_B);
    let grant = e.grant_read(&b.x25519_pubkey()).unwrap();
    let opened = open_key_grant_full(&grant, &b, &owner_pub()).unwrap();
    assert_eq!(opened.integrity_key, derive_integrity_key(&root_key));
}


// ── Grant v3: owner signature ─────────────────────────

/// A grant v2 as the interim form wrote it (magic `sfsu-grnt2`, 142
/// bytes, no signature): `magic | e_pub | nonce | GCM(kek, nonce, aad =
/// magic, root_key ‖ key_epoch LE ‖ integrity_key)`.
fn grant_v2(root_key: &[u8; 32], key_epoch: u64, integrity_key: &[u8; 32], grantee_pub: &[u8; 32]) -> Vec<u8> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    use x25519_dalek::{PublicKey, StaticSecret};
    let e_secret = StaticSecret::from([0x5f; 32]);
    let e_pub = PublicKey::from(&e_secret).to_bytes();
    let shared = e_secret.diffie_hellman(&PublicKey::from(*grantee_pub));
    let mut info = b"sfs-key-grant-v1".to_vec();
    info.extend_from_slice(grantee_pub);
    info.extend_from_slice(&e_pub);
    let mut kek = [0u8; 32];
    Hkdf::<Sha256>::new(None, shared.as_bytes()).expand(&info, &mut kek).unwrap();
    let nonce = [0x25u8; 12];
    let mut plain = root_key.to_vec();
    plain.extend_from_slice(&key_epoch.to_le_bytes());
    plain.extend_from_slice(integrity_key);
    let mut blob = b"sfsu-grnt2".to_vec();
    blob.extend_from_slice(&e_pub);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&AeadAes256Gcm::seal_with_nonce(&kek, &nonce, b"sfsu-grnt2", &plain));
    assert_eq!(blob.len(), 142);
    blob
}

/// The bytes the owner signs: `b"sfsu-grant-sig-v1" ‖ grantee ‖ blob[0..158]`.
fn signed_part(grantee_pub: &[u8; 32], blob: &[u8]) -> Vec<u8> {
    let mut msg = b"sfsu-grant-sig-v1".to_vec();
    msg.extend_from_slice(grantee_pub);
    msg.extend_from_slice(&blob[..158]);
    msg
}

/// A WriterSet container of [`OWNER`] with `/x`; returns its path.
fn owner_container(dir: &tempfile::TempDir, name: &str, root_key: [u8; 32]) -> PathBuf {
    let path = dir.path().join(name);
    let mut a = Engine::create_writerset_with_key(&path, root_key, OWNER).unwrap();
    a.create_unit("/x").unwrap();
    a.write("/x", 0, b"owner content").unwrap();
    path
}

/// Grant v3 layout: 222 bytes, fixed offsets.  Magic `sfsu-grnt3` at 0, the
/// container at 10, the key epoch at 26, the ephemeral key at 34, the nonce at
/// 66, ciphertext and tag at 78 (80 bytes), the owner's Ed25519 signature at
/// 158 (64 bytes) over `b"sfsu-grant-sig-v1" ‖ grantee ‖ blob[0..158]`.  The
/// keys do not appear verbatim.
#[test]
fn grant_v3_layout() {
    let dir = tempdir().unwrap();
    let root_key = [0x31u8; 32];
    let path = owner_container(&dir, "layout.sfs", root_key);
    let owner = Engine::open_writerset_with_key(&path, root_key, OWNER).unwrap();
    let b = Identity::from_seed(&SEED_B);
    let blob = owner.grant_read(&b.x25519_pubkey()).unwrap();

    assert_eq!((BLOB_LEN_V3, SIG_START), (222, 158));
    assert_eq!(blob.len(), 222);
    assert_eq!(&blob[0..10], b"sfsu-grnt3");
    let other = owner.grant_read(&b.x25519_pubkey()).unwrap();
    assert_eq!(blob[10..26], owner.container_id().unwrap().unwrap());
    assert_eq!(blob[26..34], 0u64.to_le_bytes());
    assert_ne!(blob[34..66], other[34..66], "a fresh ephemeral key at 34..66");
    assert_ne!(blob[66..78], other[66..78], "a fresh nonce at 66..78");
    let sig: [u8; 64] = blob[158..222].try_into().unwrap();
    assert!(sfs_core::crypto::verify(&owner_pub(), &signed_part(&b.x25519_pubkey(), &blob), &sig));
    assert!(!sfs_core::crypto::verify(&owner_pub(), &signed_part(&[0u8; 32], &blob), &sig), "the grantee is signed");
    assert!(!blob.windows(32).any(|w| w == root_key), "the root key is sealed");
    assert!(!blob.windows(32).any(|w| w == derive_integrity_key(&root_key)), "the integrity key is sealed");

    // The sealed part opens with AAD = blob[0..34] (the grantee opens it).
    let g = open_key_grant_full(&blob, &b, &owner_pub()).unwrap();
    assert_eq!((g.root_key, g.key_epoch, g.integrity_key), (root_key, 0, derive_integrity_key(&root_key)));
}

/// A grant signed by another key than the owner's: a member seals the
/// container's own root key and integrity key to B and signs with its own
/// key.  B refuses it before ECDH and GCM, `Err(Integrity)` with "grant
/// not signed by the owner", through `open_key_grant_full`, `verify_key_grant`
/// and `open_with_grant`.  The owner's grant opens.
#[test]
fn grant_signed_by_non_owner_is_rejected() {
    let dir = tempdir().unwrap();
    let root_key = [0x32u8; 32];
    let path = owner_container(&dir, "non_owner.sfs", root_key);
    let b = Identity::from_seed(&SEED_B);
    let member = keypair_from_seed(&SEED_A).1;
    let forged =
        seal_key_grant_v3(&root_key, 0, &derive_integrity_key(&root_key), &b.x25519_pubkey(), &member);
    assert_eq!(forged.len(), BLOB_LEN_V3);
    let not_owner = |r: Result<(), Error>, what: &str| match r {
        Err(Error::Integrity(m)) => assert!(m.contains("grant not signed by the owner"), "{what}: {m}"),
        Err(e) => panic!("{what}: wrong error {e:?}"),
        Ok(()) => panic!("{what}: a grant of another signer was taken"),
    };
    not_owner(open_key_grant_full(&forged, &b, &owner_pub()).map(|_| ()), "open_key_grant_full");
    not_owner(verify_key_grant(&forged, &b.x25519_pubkey(), &owner_pub()).map(|_| ()), "verify_key_grant");
    not_owner(Engine::open_with_grant(&path, &forged, &SEED_B).map(|_| ()), "open_with_grant");
    not_owner(
        Engine::open_with_grant_and_signing(&path, &forged, &SEED_B).map(|_| ()),
        "open_with_grant_and_signing",
    );

    let good = Engine::open_writerset_with_key(&path, root_key, OWNER).unwrap().grant_read(&b.x25519_pubkey()).unwrap();
    let reader = Engine::open_with_grant(&path, &good, &SEED_B).unwrap();
    assert_eq!(reader.read("/x").unwrap(), b"owner content");
}

/// A grant re-addressed: B's grant, signature unchanged, offered to C (or
/// stored under C's key).  The signature covers B's key: `Err` for C, also
/// for a party that checks without a key (`verify_key_grant`).
#[test]
fn grant_readdressed_is_rejected() {
    let dir = tempdir().unwrap();
    let root_key = [0x33u8; 32];
    let path = owner_container(&dir, "readdressed.sfs", root_key);
    let (b, c) = (Identity::from_seed(&SEED_B), Identity::from_seed(&SEED_C));
    let for_b = Engine::open_writerset_with_key(&path, root_key, OWNER).unwrap().grant_read(&b.x25519_pubkey()).unwrap();
    verify_key_grant(&for_b, &b.x25519_pubkey(), &owner_pub()).expect("B's grant for B");

    match verify_key_grant(&for_b, &c.x25519_pubkey(), &owner_pub()) {
        Err(Error::Integrity(m)) => assert!(m.contains("grant not signed by the owner"), "{m}"),
        other => panic!("B's grant offered for C: {other:?}"),
    }
    assert!(open_key_grant_full(&for_b, &c, &owner_pub()).is_err());
    assert!(Engine::open_with_grant(&path, &for_b, &SEED_C).is_err());
}

/// A grant v2 (interim form, 142 bytes, no signature) is refused
/// everywhere: open, check, `open_with_grant`.  It is no grant v1 either.
#[test]
fn grant_v2_blob_is_rejected() {
    let dir = tempdir().unwrap();
    let root_key = [0x34u8; 32];
    let path = owner_container(&dir, "v2.sfs", root_key);
    let b = Identity::from_seed(&SEED_B);
    let v2 = grant_v2(&root_key, 0, &derive_integrity_key(&root_key), &b.x25519_pubkey());
    assert!(!sfs_core::alt::key::is_grant_v1(&v2));
    assert!(open_key_grant_full(&v2, &b, &owner_pub()).is_err());
    assert!(verify_key_grant(&v2, &b.x25519_pubkey(), &owner_pub()).is_err());
    match Engine::open_with_grant(&path, &v2, &SEED_B) {
        Err(Error::Integrity(_)) => {}
        Err(e) => panic!("wrong error {e:?}"),
        Ok(_) => panic!("a grant v2 opened the container"),
    }
}

/// Truncations of a valid grant v3: every prefix (0..222 bytes), the grant
/// with bytes appended, and prefixes with the tail of another grant are
/// `Err`, never a panic, for the grantee and for the check without a key.
#[test]
fn grant_truncations_are_rejected() {
    let dir = tempdir().unwrap();
    let root_key = [0x35u8; 32];
    let path = owner_container(&dir, "truncated.sfs", root_key);
    let b = Identity::from_seed(&SEED_B);
    let owner = Engine::open_writerset_with_key(&path, root_key, OWNER).unwrap();
    let blob = owner.grant_read(&b.x25519_pubkey()).unwrap();
    let other = owner.grant_read(&b.x25519_pubkey()).unwrap();
    drop(owner);
    for len in 0..blob.len() {
        assert!(open_key_grant_full(&blob[..len], &b, &owner_pub()).is_err(), "prefix of {len} bytes");
        assert!(verify_key_grant(&blob[..len], &b.x25519_pubkey(), &owner_pub()).is_err(), "prefix of {len} bytes");
        // The prefix filled up to 222 bytes with the other grant's tail.
        let mut spliced = blob[..len].to_vec();
        spliced.extend_from_slice(&other[len..]);
        // While both begin alike (magic, version) this is the other grant, and
        // when they end alike it is this one: the last byte of a signature has
        // few values.
        if spliced != other && spliced != blob {
            assert!(open_key_grant_full(&spliced, &b, &owner_pub()).is_err(), "splice at {len}");
        }
    }
    for extra in [1usize, 2, 64, 222] {
        let mut longer = blob.clone();
        longer.extend(std::iter::repeat_n(0xA5u8, extra));
        assert!(open_key_grant_full(&longer, &b, &owner_pub()).is_err(), "{extra} bytes appended");
    }
    for len in [0usize, 10, 26, 34, 78, 157, 158, 221] {
        assert!(Engine::open_with_grant(&path, &blob[..len], &SEED_B).is_err(), "open_with_grant, prefix of {len}");
    }
    assert_eq!(open_key_grant_full(&blob, &b, &owner_pub()).unwrap().root_key, root_key);
}

/// Mode Unsigned has no owner key: `grant_read` and `revoke` give
/// `Err` with "key grants need an owner key (Signed or WriterSet mode)", and
/// `revoke` changes nothing; a grant v3 does not open the container
/// (`open_with_grant`, `open_with_grant_and_signing`), whoever signed it, and
/// the file keeps its bytes.
#[test]
fn grant_refused_unsigned() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("unsigned.sfs");
    let root_key = [0x36u8; 32];
    let b = Identity::from_seed(&SEED_B);
    let needs_owner_key = |r: Result<(), Error>, what: &str| match r {
        Err(Error::Integrity(m)) => assert!(m.contains(NEED_OWNER_KEY), "{what}: {m}"),
        Err(e) => panic!("{what}: wrong error {e:?}"),
        Ok(()) => panic!("{what}: a grant in mode Unsigned"),
    };
    {
        let mut e = Engine::create_with_key(&path, root_key).unwrap();
        e.create_unit("/x").unwrap();
        e.write("/x", 0, b"unsigned content").unwrap();
        needs_owner_key(e.grant_read(&b.x25519_pubkey()).map(|_| ()), "grant_read");
        needs_owner_key(e.revoke(&[0x37; 32], &[b.x25519_pubkey()], &[]).map(|_| ()), "revoke");
        assert_eq!(e.key_epoch(), 0, "the refused revoke did not re-key");
        assert_eq!(e.read("/x").unwrap(), b"unsigned content");
    }
    let before = std::fs::read(&path).unwrap();
    for signer in [keypair_from_seed(&SEED_A).1, keypair_from_seed(&OWNER).1] {
        let grant =
            seal_key_grant_v3(&root_key, 0, &derive_integrity_key(&root_key), &b.x25519_pubkey(), &signer);
        needs_owner_key(Engine::open_with_grant(&path, &grant, &SEED_B).map(|_| ()), "open_with_grant");
        needs_owner_key(
            Engine::open_with_grant_and_signing(&path, &grant, &SEED_B).map(|_| ()),
            "open_with_grant_and_signing",
        );
    }
    assert!(std::fs::read(&path).unwrap() == before, "the refused opens changed the container");
    assert_eq!(Engine::open_with_key(&path, root_key).unwrap().read("/x").unwrap(), b"unsigned content");
}

/// Only the owner issues a grant: a reader without signing key (WriterSet
/// and Signed) and a member that is not the owner get `Err` from
/// `grant_read`; the member's `revoke` is refused before any change.  The
/// owner's `grant_read` succeeds.
#[test]
fn grant_issue_needs_owner_key() {
    let dir = tempdir().unwrap();
    let root_key = [0x38u8; 32];
    let path = dir.path().join("owner.sfs");
    let (b, c) = (Identity::from_seed(&SEED_B), Identity::from_seed(&SEED_C));
    let only_owner = |r: Result<(), Error>, what: &str| match r {
        Err(Error::Integrity(m)) => assert!(m.contains("only the owner issues grants"), "{what}: {m}"),
        Err(e) => panic!("{what}: wrong error {e:?}"),
        Ok(()) => panic!("{what}: a non-owner issued a grant"),
    };
    let (grant_b, grant_c) = {
        let mut o = Engine::create_writerset_with_key(&path, root_key, OWNER).unwrap();
        o.add_writer(b.signing_pubkey()).unwrap();
        o.create_unit("/x").unwrap();
        o.write("/x", 0, b"owner content").unwrap();
        (o.grant_read(&b.x25519_pubkey()).unwrap(), o.grant_read(&c.x25519_pubkey()).unwrap())
    };
    let (pb, pc) = (dir.path().join("b.sfs"), dir.path().join("c.sfs"));
    std::fs::copy(&path, &pb).unwrap();
    std::fs::copy(&path, &pc).unwrap();

    // C: a reader without signing key.
    let reader = Engine::open_with_grant(&pc, &grant_c, &SEED_C).unwrap();
    only_owner(reader.grant_read(&b.x25519_pubkey()).map(|_| ()), "reader");
    drop(reader);

    // B: a member with its signing key, not the owner.
    let mut member = Engine::open_with_grant_and_signing(&pb, &grant_b, &SEED_B).unwrap();
    member.write("/x", 0, b"member content").expect("a member writes");
    only_owner(member.grant_read(&c.x25519_pubkey()).map(|_| ()), "member");
    only_owner(member.revoke(&[0x39; 32], &[c.x25519_pubkey()], &[]).map(|_| ()), "member revoke");
    assert_eq!(member.key_epoch(), 0, "the refused revoke did not re-key");
    drop(member);

    // Signed: a reader of a Signed container.
    let ps = dir.path().join("signed.sfs");
    let grant_signed = {
        let mut s = Engine::create_signed_with_key(&ps, root_key, OWNER).unwrap();
        s.create_unit("/x").unwrap();
        s.grant_read(&b.x25519_pubkey()).unwrap()
    };
    let signed_reader = Engine::open_with_grant(&ps, &grant_signed, &SEED_B).unwrap();
    assert_eq!(signed_reader.grant_signer_pubkey().unwrap(), owner_pub(), "mode Signed: the signing key");
    only_owner(signed_reader.grant_read(&c.x25519_pubkey()).map(|_| ()), "Signed reader");

    // The owner issues.
    let o = Engine::open_writerset_with_key(&path, root_key, OWNER).unwrap();
    let g = o.grant_read(&c.x25519_pubkey()).unwrap();
    verify_key_grant(&g, &c.x25519_pubkey(), &owner_pub()).expect("the owner's grant");
}
