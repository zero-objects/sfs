//! A crashed write leaves no history copy behind.
//!
//! A write over a pinned fragment copies the old version to the eviction
//! tail before it replaces it.  When the header commit does not land, the
//! version stays live and the copy is a duplicate.  Before the fix the open
//! after the crash registered the copy as tail history.  After a root-key
//! rotation (or a re-cipher) the live block was resealed, the copy was not,
//! and a later lookup of that version in the tail read the copy: with XTS
//! content `read_at_commit` returned wrong bytes instead of an error.

use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::unit::Uuid;
use sfs_core::version::store::Engine;
use tempfile::tempdir;

const K1: [u8; 32] = [0x51; 32];
const K2: [u8; 32] = [0x52; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(13) ^ (i >> 9) as u8).collect()
}

/// Creates `/s/f` (two fragments), commits it, and crashes a write over it.
/// Returns the commit and the committed content.
fn crashed_write(file: &std::path::Path, suite: CipherSuiteId) -> (Uuid, Vec<u8>) {
    let mut eng = Engine::create_with_cipher_and_key(file, suite, K1).unwrap();
    let want = bytes(1, 300_000);
    eng.create_unit("/s/f").unwrap();
    eng.write("/s/f", 0, &want).unwrap();
    let c1 = eng.commit(&["/s/f"], "c1", "").unwrap();
    eng.write_simulate_crash_before_commit("/s/f", 100, &bytes(2, 280_000)).unwrap();
    drop(eng);
    (c1, want)
}

#[test]
fn rotation_after_a_crashed_write_does_not_read_a_stale_copy() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("r.sfs");
    let (c1, want) = crashed_write(&file, CIPHER_XTS_AES256);

    let mut eng = Engine::open_with_key(&file, K1).unwrap();
    assert_eq!(eng.read("/s/f").unwrap(), want);
    assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), want);
    eng.rotate_root_key(&K2).unwrap();
    // Replace the committed version: the rotation carried the pins,
    // the version goes to the tail under the new key.
    eng.truncate("/s/f", 120_000).unwrap();
    eng.write("/s/f", 0, &bytes(3, 4_000)).unwrap();

    let check = |eng: &Engine, when: &str| match eng.read_at_commit(c1, "/s/f") {
        Ok(got) => assert!(got == want, "{when}: read_at_commit returned {} wrong bytes", got.len()),
        Err(e) => panic!("{when}: read_at_commit: {e:?}"),
    };
    check(&eng, "in the session");
    assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new());
    drop(eng);
    let eng = Engine::open_with_key(&file, K2).unwrap();
    check(&eng, "after reopen");
}

#[test]
fn recipher_after_a_crashed_write_keeps_history_readable() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("c.sfs");
    let (c1, want) = crashed_write(&file, CIPHER_AES256_GCM);

    let mut eng = Engine::open_with_key(&file, K1).unwrap();
    eng.recipher(CIPHER_XTS_AES256).unwrap();
    eng.write("/s/f", 0, &bytes(4, 290_000)).unwrap();
    assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), want, "in the session");
    assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new());
    drop(eng);
    let eng = Engine::open_with_key(&file, K1).unwrap();
    assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), want, "after reopen");
}

/// The crashed session's tail copies are free space after the open, and the
/// next tail allocations reuse it instead of growing the file.
#[test]
fn crashed_tail_copies_are_not_kept() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("k.sfs");
    let (c1, want) = crashed_write(&file, CIPHER_AES256_GCM);
    let eng = Engine::open_with_key(&file, K1).unwrap();
    let uuid = eng.uuid_for_path("/s/f").unwrap();
    let tail = sfs_core::retention::scan_eviction_tail(eng.backend(), eng.alloc_tail_low(), eng.container_len(), sfs_core::version::store::alt_suites(eng.header().cipher)).unwrap();
    assert!(
        tail.iter().all(|b| b.uuid != uuid),
        "copies of the crashed write are registered as tail history: {:?}",
        tail.iter().filter(|b| b.uuid == uuid).map(|b| (b.frag, b.old_version)).collect::<Vec<_>>()
    );
    assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), want);
}
