//! Key ring after a re-key.
//!
//! A re-key re-seals the local container under the new root key; other
//! replicas and a sync store can still hold records and blocks under the
//! old one.  The engine keeps the old keys in a sealed key ring (header field
//! `key_ring`), the transport envelopes name their key epoch, and an import
//! of an older item re-seals it under the current key.

use sfs_core::crypto::integrity::derive_integrity_key;
use sfs_core::crypto::key_ring::KeyRing;
use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_NONE, CIPHER_XTS_AES256};
use sfs_core::version::store::{projection_key_epoch, Engine, RecordReseal};
use sfs_core::Error;
use tempfile::TempDir;

const K1: [u8; 32] = [0x61; 32];
const K2: [u8; 32] = [0x62; 32];
const K3: [u8; 32] = [0x63; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

/// The key ring the header of `e` names, opened from the container image
/// `image` under `root_key` at key epoch 0.
fn ring_of(e: &Engine, image: &[u8], root_key: &[u8; 32]) -> KeyRing {
    let f = e.header().key_ring;
    let addr = u64::from_le_bytes(f[..8].try_into().unwrap()) as usize;
    let len = u64::from_le_bytes(f[8..].try_into().unwrap()) as usize;
    assert!(addr != 0 && len != 0, "the header names a key ring");
    KeyRing::open(&image[addr..addr + len], root_key, 0).unwrap()
}

/// Every creation lays down a key ring of version 3 that holds the
/// integrity key derived from the root key (key epoch 0), in every mode,
/// unsigned included.
#[test]
fn every_creation_writes_ring_v3() {
    let dir = TempDir::new().unwrap();
    let file = |name: &str| dir.path().join(name);
    let check = |e: Engine, path: Option<&std::path::Path>, what: &str| {
        let image = match path {
            Some(p) => std::fs::read(p).unwrap(),
            None => e.snapshot().unwrap(),
        };
        let ring = ring_of(&e, &image, &K1);
        assert_eq!(*ring.integrity(), derive_integrity_key(&K1), "{what}");
        assert!(ring.epochs().is_empty(), "{what}");
        assert!(!ring.refresh_pending, "{what}");
    };
    let p = file("u.sfs");
    check(Engine::create_with_key(&p, K1).unwrap(), Some(&p), "unsigned");
    let p = file("x.sfs");
    check(Engine::create_with_cipher_and_key(&p, CIPHER_XTS_AES256, K1).unwrap(), Some(&p), "unsigned, XTS");
    let p = file("s.sfs");
    check(Engine::create_signed_with_key(&p, K1, [0x51; 32]).unwrap(), Some(&p), "signed");
    let p = file("w.sfs");
    check(Engine::create_writerset_with_key(&p, K1, [0x52; 32]).unwrap(), Some(&p), "writer set");
    check(Engine::create_in_memory_with_key(K1).unwrap(), None, "in memory");
    check(Engine::create_in_memory_with_cipher_and_key(CIPHER_NONE, K1).unwrap(), None, "in memory, NONE");
}

#[test]
fn ring_survives_reopen_defrag_and_the_refresh_mark() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("r.sfs");
    let mut e = Engine::create_with_key(&path, K1).unwrap();
    assert!(e.key_ring_epochs().is_empty());
    assert!(!e.key_refresh_pending());
    e.create_unit("/a").unwrap();
    e.write("/a", 0, &bytes(1, 200_000)).unwrap();
    e.rotate_root_key(&K2).unwrap();
    e.rotate_root_key(&K3).unwrap();
    assert_eq!(e.key_epoch(), 2);
    assert_eq!(e.key_ring_epochs(), vec![0, 1]);
    assert!(e.key_refresh_pending());
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
    // Free space below the ring blob, then defrag: the blob must stay.
    e.create_unit("/b").unwrap();
    e.write("/b", 0, &bytes(2, 300_000)).unwrap();
    e.truncate("/b", 0).unwrap();
    e.defrag().unwrap();
    e.create_unit("/c").unwrap();
    e.write("/c", 0, &bytes(3, 300_000)).unwrap();
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
    drop(e);

    let mut e = Engine::open_with_key(&path, K3).unwrap();
    assert_eq!(e.key_ring_epochs(), vec![0, 1]);
    assert!(e.key_refresh_pending());
    assert_eq!(e.read("/a").unwrap(), bytes(1, 200_000));
    assert_eq!(e.read("/c").unwrap(), bytes(3, 300_000));
    e.finish_key_refresh().unwrap();
    assert!(!e.key_refresh_pending());
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
    drop(e);

    let e = Engine::open_with_key(&path, K3).unwrap();
    assert_eq!(e.key_ring_epochs(), vec![0, 1]);
    assert!(!e.key_refresh_pending());
    assert!(Engine::open_with_key(&path, K2).is_err(), "the old key no longer opens the container");
}

#[test]
fn crashed_rotation_keeps_the_old_ring() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("c.sfs");
    let mut e = Engine::create_with_key(&path, K1).unwrap();
    e.create_unit("/a").unwrap();
    e.write("/a", 0, &bytes(1, 50_000)).unwrap();
    e.rotate_root_key_simulate_crash_before_commit(&K2).unwrap();
    assert!(e.key_ring_epochs().is_empty());
    assert!(!e.key_refresh_pending());
    drop(e);
    let mut e = Engine::open_with_key(&path, K1).unwrap();
    assert_eq!(e.key_epoch(), 0);
    assert!(e.key_ring_epochs().is_empty());
    e.rotate_root_key(&K2).unwrap();
    assert_eq!(e.key_ring_epochs(), vec![0]);
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

/// Exports `/y` (record and blocks) from `src` and imports it into `dst` at
/// the key epoch of `src`.
fn transfer(src: &Engine, dst: &mut Engine, path: &str) {
    let blob = src.export_record(path.as_bytes()).unwrap();
    assert_eq!(projection_key_epoch(&blob), Some(src.key_epoch()));
    let uuid = dst.import_record(&blob).unwrap();
    let st = src.unit_sync_state(uuid).unwrap().unwrap();
    let n = st.frag_versions.len();
    for (f, &v) in st.frag_versions.iter().enumerate() {
        if v == 0 {
            continue;
        }
        let (ct, suite) = src.export_block(uuid, f as u32, v).unwrap();
        let len = if f == n - 1 { st.last_frag_length } else { 1u32 << st.fragsize_exp };
        dst.import_block_at_epoch(uuid, f as u32, v, &ct, len, suite, src.key_epoch()).unwrap();
    }
}

fn import_from_an_earlier_epoch(suite: CipherSuiteId) {
    let dir = TempDir::new().unwrap();
    let (p1, p2) = (dir.path().join("1.sfs"), dir.path().join("2.sfs"));
    let mut old = Engine::create_with_cipher_and_key(&p1, suite, K1).unwrap();
    old.set_local_alias(1);
    old.create_unit("/x").unwrap();
    old.write("/x", 0, &bytes(4, 90_000)).unwrap();
    drop(old);
    std::fs::copy(&p1, &p2).unwrap();
    let mut old = Engine::open_with_key(&p1, K1).unwrap();
    old.set_local_alias(1);
    let y = bytes(5, 700_000);
    old.create_unit("/y").unwrap();
    old.write("/y", 0, &y).unwrap();

    let mut new = Engine::open_with_key(&p2, K1).unwrap();
    new.set_local_alias(2);
    new.rotate_root_key(&K2).unwrap();
    transfer(&old, &mut new, "/y");
    assert_eq!(new.read("/y").unwrap(), y, "suite {suite}");
    assert_eq!(new.layout_conflicts().unwrap(), Vec::<String>::new());
    drop(new);
    let new = Engine::open_with_key(&p2, K2).unwrap();
    assert_eq!(new.read("/y").unwrap(), y, "suite {suite}, reopened");

    // The other way: a replica at the earlier epoch holds no key for the
    // later one.
    let blob = new.export_record(b"/x").unwrap();
    match old.import_record(&blob) {
        Err(Error::KeyUnavailable { key_epoch: 1, current: 0 }) => {}
        other => panic!("suite {suite}: {other:?}"),
    }
    let uuid = new.uuid_for_path("/x").unwrap();
    let v = new.unit_sync_state(uuid).unwrap().unwrap().frag_versions[0];
    let (ct, s) = new.export_block(uuid, 0, v).unwrap();
    match old.reseal_block_from_epoch(uuid, 0, v, s, 1, &ct) {
        Err(Error::KeyUnavailable { key_epoch: 1, current: 0 }) => {}
        other => panic!("suite {suite}: {:?}", other.map(|(s, c)| (s, c.len()))),
    }
}

#[test]
fn import_from_an_earlier_epoch_gcm() {
    import_from_an_earlier_epoch(CIPHER_AES256_GCM);
}

#[test]
fn import_from_an_earlier_epoch_xts() {
    import_from_an_earlier_epoch(CIPHER_XTS_AES256);
}

#[test]
fn import_from_an_earlier_epoch_none() {
    import_from_an_earlier_epoch(CIPHER_NONE);
}

/// A stored projection of an earlier epoch is re-sealed under the current
/// one with the same plaintext; one of the current epoch is left as it is.
#[test]
fn reseal_record_from_an_earlier_epoch() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("s.sfs");
    let mut e = Engine::create_with_key(&path, K1).unwrap();
    e.create_unit("/x").unwrap();
    e.write("/x", 0, &bytes(6, 150_000)).unwrap();
    let old_blob = e.export_record(b"/x").unwrap();
    let old_plain = e.debug_unwrap_projection(&old_blob).unwrap();
    let st = e.unit_sync_state(e.uuid_for_path("/x").unwrap()).unwrap().unwrap();
    let (vv, n_frags) = (st.vv, st.frag_versions.iter().filter(|&&v| v != 0).count());
    e.rotate_root_key(&K2).unwrap();
    match e.reseal_record_from_epoch(&old_blob).unwrap() {
        RecordReseal::Resealed { vv: got_vv, blob, frags } => {
            assert_eq!(got_vv, vv);
            assert_eq!(projection_key_epoch(&blob), Some(1));
            assert_eq!(e.debug_unwrap_projection(&blob).unwrap(), old_plain);
            assert_eq!(frags.len(), n_frags, "the record's fragments");
        }
        other => panic!("{other:?}"),
    }
    let cur = e.export_record(b"/x").unwrap();
    assert!(matches!(e.reseal_record_from_epoch(&cur).unwrap(), RecordReseal::Current { .. }));
    // A ring whose epoch-0 key is another one cannot open it.
    let mut other = Engine::create_with_key(&dir.path().join("o.sfs"), K3).unwrap();
    other.rotate_root_key(&K2).unwrap();
    match other.reseal_record_from_epoch(&old_blob) {
        Err(_) => {}
        Ok(r) => panic!("a ring with another key opened the projection: {r:?}"),
    }
}

/// The envelope before rc.3 (`uuid | nonce | ct`, AAD `uuid ||
/// "rec-proj-v1"`, no epoch) with the plaintext before v14 is still read, as
/// the current epoch.
#[test]
fn projection_without_epoch_is_read() {
    use sfs_core::crypto::{derive_meta_key, AeadAes256Gcm};
    let dir = TempDir::new().unwrap();
    let mut e = Engine::create_with_key(&dir.path().join("l.sfs"), K1).unwrap();
    e.create_unit("/l").unwrap();
    e.write("/l", 0, &bytes(7, 20_000)).unwrap();
    let uuid = e.uuid_for_path("/l").unwrap();
    let st = e.unit_sync_state(uuid).unwrap().unwrap();
    // The plaintext before v14 of an Unsigned container (`sfs_core::alt::projection`):
    // key, content section, `MSx1` without metadata.
    let mut plain = Vec::new();
    plain.extend_from_slice(&2u32.to_le_bytes());
    plain.extend_from_slice(b"/l");
    plain.push(st.fragsize_exp);
    plain.extend_from_slice(&st.last_frag_length.to_le_bytes());
    plain.extend_from_slice(&(st.frag_versions.len() as u32).to_le_bytes());
    for v in &st.frag_versions {
        plain.extend_from_slice(&v.to_le_bytes());
    }
    let vv = st.vv.to_bytes();
    plain.extend_from_slice(&(vv.len() as u32).to_le_bytes());
    plain.extend_from_slice(&vv);
    plain.extend_from_slice(b"MSx1");
    plain.extend_from_slice(&[1, 0]);
    let nonce = [0x17u8; 12];
    let mut aad = uuid.to_vec();
    aad.extend_from_slice(b"rec-proj-v1");
    let mut legacy = uuid.to_vec();
    legacy.extend_from_slice(&nonce);
    legacy.extend_from_slice(&AeadAes256Gcm::seal_with_nonce(&derive_meta_key(&K1), &nonce, &aad, &plain));
    assert_eq!(projection_key_epoch(&legacy), None);
    let mut f = Engine::create_with_key(&dir.path().join("m.sfs"), K1).unwrap();
    let got = f.import_record(&legacy).unwrap();
    assert_eq!(got, uuid);
    let fs = f.unit_sync_state(uuid).unwrap().unwrap();
    assert_eq!((fs.vv, fs.frag_versions), (st.vv, st.frag_versions));
    assert!(matches!(e.reseal_record_from_epoch(&legacy).unwrap(), RecordReseal::Current { .. }));
}
