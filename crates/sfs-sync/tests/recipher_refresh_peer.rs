//! The re-cipher refresh of a sync round (step 6) against an engine peer.
//!
//! When the caps negotiation re-ciphers a replica, the round re-sends every
//! re-sealed block with `overwrite_block`.  Before the fix:
//! - the set held units the round never exchanges (commit units since rc.3):
//!   the peer did not know them and the sync failed ("uuid not registered");
//! - a version the peer no longer names (it holds a newer one) went into the
//!   peer's head: its content fell back to the old version.
//!
//! A block the peer holds at that version takes the new sealing when the
//! plaintext is the same.

use sfs_core::crypto::bench::RankedCap;
use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_NONE, CIPHER_XTS_AES256};
use sfs_core::version::store::Engine;
use sfs_sync::{EngineTransport, SyncEngine, SyncError, Transport};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";

/// Both suites, `first` ranked fastest: the negotiation picks it.
fn caps(first: CipherSuiteId) -> Vec<RankedCap> {
    let second = if first == CIPHER_XTS_AES256 { CIPHER_AES256_GCM } else { CIPHER_XTS_AES256 };
    vec![RankedCap { suite: first, rank: 1 }, RankedCap { suite: second, rank: 2 }]
}

fn engine(dir: &TempDir, name: &str, alias: u64, first: CipherSuiteId) -> Engine {
    let mut e = Engine::create(&dir.path().join(name)).unwrap();
    e.set_local_alias(alias as _);
    e.set_ranked_caps_override(caps(first));
    e
}

fn sync(e: &mut Engine, m: &mut Engine) {
    let mut t = EngineTransport::new(m, ACCOUNT).unwrap();
    SyncEngine::sync(e, &mut t, ACCOUNT).expect("sync");
}

#[test]
fn a_commit_does_not_stop_the_refresh() {
    let dir = TempDir::new().unwrap();
    let mut a = engine(&dir, "a.sfs", 1, CIPHER_XTS_AES256);
    let mut m = engine(&dir, "m.sfs", 3, CIPHER_XTS_AES256);
    a.create_unit("/s/f").unwrap();
    a.write("/s/f", 0, &[1u8; 20_000]).unwrap();
    a.commit_scope(&["/s/"], "c1", "").unwrap().expect("c1");
    // A is under GCM, the agreed suite is XTS: the round re-ciphers A.
    assert_ne!(a.header().content_cipher, CIPHER_XTS_AES256, "precondition");
    sync(&mut a, &mut m);
    assert_eq!(a.header().content_cipher, CIPHER_XTS_AES256);
    assert_eq!(m.read("/s/f").unwrap(), vec![1u8; 20_000]);
}

/// A and B change the same fragment concurrently; the peer holds both as a
/// conflict.  A's refresh of its version must not touch the peer's other head.
#[test]
fn a_refresh_keeps_the_peers_conflict() {
    for b_first in [false, true] {
        let dir = TempDir::new().unwrap();
        let mut a = engine(&dir, "a.sfs", 1, CIPHER_AES256_GCM);
        let mut b = engine(&dir, "b.sfs", 2, CIPHER_AES256_GCM);
        let mut m = engine(&dir, "m.sfs", 3, CIPHER_AES256_GCM);
        a.create_unit("/s/f").unwrap();
        a.write("/s/f", 0, &[1u8; 20_000]).unwrap();
        sync(&mut a, &mut m);
        sync(&mut b, &mut m);
        a.write("/s/f", 0, &[3u8; 20_000]).unwrap();
        b.write("/s/f", 0, &[2u8; 20_000]).unwrap();
        if b_first {
            sync(&mut b, &mut m);
        } else {
            // A's version reaches the peer first, without a re-cipher.
            sync(&mut a, &mut m);
            sync(&mut b, &mut m);
        }
        // The agreed suite changes to XTS: A re-ciphers in its next round and
        // refreshes its version of the fragment.
        for e in [&mut a, &mut b, &mut m] {
            e.set_ranked_caps_override(caps(CIPHER_XTS_AES256));
        }
        sync(&mut a, &mut m);
        let heads = |e: &Engine| -> Vec<Vec<u8>> {
            let n = e.unit_strains(b"/s/f").unwrap().len();
            let mut v: Vec<Vec<u8>> = (0..n).map(|i| e.read_strain("/s/f", i).unwrap()).collect();
            v.sort();
            v
        };
        let want = vec![vec![2u8; 20_000], vec![3u8; 20_000]];
        assert_eq!(heads(&m), want, "b_first {b_first}: the peer's heads");
        assert_eq!(heads(&a), want, "b_first {b_first}: A's heads");
    }
}

/// The suites of the blocks `e` holds for the unit at `path`, by fragment.
fn suites(e: &Engine, path: &str) -> Vec<CipherSuiteId> {
    let uuid = e.uuid_for_path(path).unwrap();
    let st = e.unit_sync_state(uuid).unwrap().unwrap();
    st.frag_versions
        .iter()
        .enumerate()
        .map(|(f, &v)| e.export_block(uuid, f as u32, v).unwrap().1)
        .collect()
}

/// The peer takes the new sealing of blocks it already holds.
/// Before, it kept its copies under the suite the replicas had left.
#[test]
fn the_peer_takes_the_agreed_suite() {
    let dir = TempDir::new().unwrap();
    let mut a = engine(&dir, "a.sfs", 1, CIPHER_AES256_GCM);
    let mut m = engine(&dir, "m.sfs", 3, CIPHER_AES256_GCM);
    let data: Vec<u8> = (0..200_000u32).map(|i| ((i * 7) >> 3) as u8).collect();
    a.create_unit("/s/f").unwrap();
    a.write("/s/f", 0, &data).unwrap();
    sync(&mut a, &mut m);
    let before = suites(&m, "/s/f");
    assert!(before.len() > 1 && before.iter().all(|&s| s != CIPHER_XTS_AES256), "{before:?}");
    let vv = m.unit_vv(m.uuid_for_path("/s/f").unwrap()).unwrap();

    for e in [&mut a, &mut m] {
        e.set_ranked_caps_override(caps(CIPHER_XTS_AES256));
    }
    sync(&mut a, &mut m);
    assert!(suites(&m, "/s/f").iter().all(|&s| s == CIPHER_XTS_AES256), "{:?}", suites(&m, "/s/f"));
    assert_eq!(m.read("/s/f").unwrap(), data);
    assert_eq!(m.unit_vv(m.uuid_for_path("/s/f").unwrap()).unwrap(), vv, "no logical change");
    drop(m);
    let m = Engine::open(&dir.path().join("m.sfs")).unwrap();
    assert_eq!(m.read("/s/f").unwrap(), data, "after a reopen");
}

/// Only the sealing may change: another plaintext at the same version, a
/// block that does not open and a block in the clear leave the peer's copy.
#[test]
fn an_overwrite_with_another_content_is_refused() {
    let dir = TempDir::new().unwrap();
    let mut a = engine(&dir, "a.sfs", 1, CIPHER_AES256_GCM);
    let mut m = engine(&dir, "m.sfs", 3, CIPHER_AES256_GCM);
    a.create_unit("/s/f").unwrap();
    a.write("/s/f", 0, &[1u8; 3_000]).unwrap();
    sync(&mut a, &mut m);
    let uuid = m.uuid_for_path("/s/f").unwrap();
    let version = m.unit_sync_state(uuid).unwrap().unwrap().frag_versions[0];
    let held = m.export_block(uuid, 0, version).unwrap();
    // `Engine::create` uses one fixed key: what `a` seals opens in `m`.
    let sealed = |plain: &[u8], suite: CipherSuiteId| {
        let mut x = Engine::create_with_cipher(&dir.path().join(format!("x{suite}-{}", plain[0])), suite).unwrap();
        x.set_local_alias(1);
        x.register_unit_uuid("/s/f", uuid).unwrap();
        x.write("/s/f", 0, plain).unwrap();
        let (ct, s) = x.export_block(uuid, 0, version).unwrap();
        let mut framed = s.to_le_bytes().to_vec();
        framed.extend_from_slice(&ct);
        framed
    };
    let mut t = EngineTransport::new(&mut m, ACCOUNT).unwrap();
    let forged = sealed(&[2u8; 3_000], CIPHER_XTS_AES256);
    assert!(matches!(
        t.overwrite_block(ACCOUNT, uuid, 0, version, forged),
        Err(SyncError::BlockRejected { frag: 0, .. })
    ));
    let mut unknown = 0x7001u16.to_le_bytes().to_vec();
    unknown.extend_from_slice(&[0u8; 3_016]);
    assert!(matches!(
        t.overwrite_block(ACCOUNT, uuid, 0, version, unknown),
        Err(SyncError::BlockUnreadable { frag: 0, .. })
    ));
    assert!(matches!(t.overwrite_block(ACCOUNT, uuid, 0, version, vec![0]), Err(SyncError::BlockUnreadable { .. })));
    let mut clear = CIPHER_NONE.to_le_bytes().to_vec();
    clear.extend_from_slice(&[1u8; 3_000]);
    t.overwrite_block(ACCOUNT, uuid, 0, version, clear).unwrap();
    assert_eq!(m.export_block(uuid, 0, version).unwrap(), held, "the peer's copy is unchanged");

    // The same plaintext under XTS is taken.
    let resealed = sealed(&[1u8; 3_000], CIPHER_XTS_AES256);
    EngineTransport::new(&mut m, ACCOUNT).unwrap().overwrite_block(ACCOUNT, uuid, 0, version, resealed).unwrap();
    assert_eq!(m.export_block(uuid, 0, version).unwrap().1, CIPHER_XTS_AES256);
    assert_eq!(m.read("/s/f").unwrap(), vec![1u8; 3_000]);
}
