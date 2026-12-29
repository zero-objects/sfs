//! A root-key rotation carries the pinned history.
//!
//! Before, the rotation severed the record chain and cleared the pins (D-12):
//! a read at a commit made before the rotation failed with NotFound once the
//! unit was overwritten, and a pinned tail block under the old key stayed in
//! the scan.  Now the pinned tail blocks are re-sealed, the pins stay, the
//! records of pinned states are rewritten under the new key, and unpinned
//! history is dropped.

use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::unit::Uuid;
use sfs_core::version::store::Engine;
use tempfile::tempdir;

const K1: [u8; 32] = [0x61; 32];
const K2: [u8; 32] = [0x62; 32];
const K3: [u8; 32] = [0x63; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(13) ^ (i >> 9) as u8).collect()
}

/// Commit, path, content and meta a read at that commit must return.
type Expected = (Uuid, &'static str, Vec<u8>, Option<Vec<u8>>);

struct Want {
    commits: Vec<Expected>,
}

impl Want {
    fn check(&self, e: &Engine, when: &str) {
        for (i, (c, p, want, meta)) in self.commits.iter().enumerate() {
            match e.read_at_commit(*c, p) {
                Ok(got) => assert!(got == *want, "{when}: commit {i} {p}: {} bytes, want {}", got.len(), want.len()),
                Err(err) => panic!("{when}: commit {i} {p}: {err:?}"),
            }
            assert_eq!(e.read_meta_at_commit(*c, p).unwrap(), *meta, "{when}: commit {i} {p} meta");
        }
        for p in ["/s/a", "/s/b"] {
            for v in e.history(p).unwrap() {
                e.checkout(p, v).unwrap_or_else(|err| panic!("{when}: history of {p} names version {v:#x}, checkout: {err:?}"));
            }
        }
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{when}: layout");
    }
}

fn scenario(suite: CipherSuiteId) {
    let dir = tempdir().unwrap();
    let file = dir.path().join("r.sfs");
    let mut e = Engine::create_with_cipher_and_key(&file, suite, K1).unwrap();
    let mut w = Want { commits: Vec::new() };
    e.create_unit("/s/a").unwrap();
    e.create_unit("/s/b").unwrap();
    e.write("/s/a", 0, &bytes(1, 300_000)).unwrap();
    e.write("/s/b", 0, &bytes(2, 9_000)).unwrap();
    e.write_meta("/s/a", b"meta one").unwrap();
    let c = e.commit(&["/s/a", "/s/b"], "c1", "").unwrap();
    w.commits.push((c, "/s/a", bytes(1, 300_000), Some(b"meta one".to_vec())));
    w.commits.push((c, "/s/b", bytes(2, 9_000), None));
    // Overwritten after the commit: the pinned versions go to the tail.
    e.write("/s/a", 1_000, &bytes(3, 280_000)).unwrap();
    e.write_meta("/s/a", b"meta two").unwrap();
    let a2 = e.read("/s/a").unwrap();
    // Unpinned history: dropped by the rotation.
    e.write("/s/b", 0, &bytes(4, 9_000)).unwrap();
    e.write("/s/b", 0, &bytes(5, 12_000)).unwrap();
    let c = e.commit(&["/s/a", "/s/b"], "c2", "").unwrap();
    w.commits.push((c, "/s/a", a2.clone(), Some(b"meta two".to_vec())));
    w.commits.push((c, "/s/b", bytes(5, 12_000), None));
    w.check(&e, "before the rotation");

    e.rotate_root_key(&K2).unwrap();
    w.check(&e, "after the rotation");
    e.write("/s/a", 0, &bytes(6, 310_000)).unwrap();
    e.truncate("/s/b", 3_000).unwrap();
    w.check(&e, "after overwrites");
    drop(e);
    let mut e = Engine::open_with_key(&file, K2).unwrap();
    w.check(&e, "after reopen");
    let other = if suite == CIPHER_XTS_AES256 { CIPHER_AES256_GCM } else { CIPHER_XTS_AES256 };
    e.recipher(other).unwrap();
    e.evict(i64::MAX / 4).unwrap();
    e.defrag().unwrap();
    w.check(&e, "after recipher, evict and defrag");
    let c = e.commit(&["/s/a", "/s/b"], "c3", "").unwrap();
    w.commits.push((c, "/s/a", e.read("/s/a").unwrap(), Some(b"meta two".to_vec())));
    w.commits.push((c, "/s/b", e.read("/s/b").unwrap(), None));
    e.write("/s/a", 50_000, &bytes(7, 4_000)).unwrap();

    // A rotation that fails at any write leaves the history readable.
    let (mut failed, mut n) = (0, 0u64);
    loop {
        e.fail_write_after(Some(n));
        let r = e.rotate_root_key(&K3);
        e.fail_write_after(None);
        if r.is_ok() {
            break;
        }
        failed += 1;
        w.check(&e, &format!("after a rotation failing at write +{n}"));
        // Every early write, then ever wider steps up to the number of
        // writes a rotation needs (it depends on the suite).
        n += 1 + n / 16;
        assert!(n < 10_000, "the rotation does not succeed");
    }
    assert!(failed > 0);
    w.check(&e, "after the second rotation");
    drop(e);
    let e = Engine::open_with_key(&file, K3).unwrap();
    w.check(&e, "after the second reopen");
}

#[test]
fn pinned_history_survives_a_rotation_gcm() {
    scenario(CIPHER_AES256_GCM);
}

#[test]
fn pinned_history_survives_a_rotation_xts() {
    scenario(CIPHER_XTS_AES256);
}

/// A rotation that fails at any of its writes or flushes, those of the header
/// commit included, leaves the container and the engine on the old key.
/// Before, a failed header commit left the engine on the new key with the
/// pinned history released, and the next write committed that state; after a
/// failed flush of the header the container opened under the new key only.
fn failing_everywhere(suite: CipherSuiteId, what: &str, fault: fn(&mut Engine, Option<u64>)) {
    let (k_old, k_new) = (K1, K2);
    let mut e = Engine::create_in_memory_with_key(k_old).unwrap();
    e.recipher(suite).unwrap();
    let mut w = Want { commits: Vec::new() };
    for (p, tag) in [("/s/a", 1u8), ("/s/b", 2)] {
        e.create_unit(p).unwrap();
        e.write(p, 0, &bytes(tag, 9_000)).unwrap();
        e.write_meta(p, &[tag; 40]).unwrap();
    }
    let c = e.commit(&["/s/a", "/s/b"], "c1", "").unwrap();
    for (p, tag) in [("/s/a", 1u8), ("/s/b", 2)] {
        w.commits.push((c, p, bytes(tag, 9_000), Some(vec![tag; 40])));
        e.write(p, 0, &bytes(tag + 2, 9_000)).unwrap();
    }
    e.create_unit("/n").unwrap();
    let mut n = 0u64;
    loop {
        fault(&mut e, Some(n));
        let r = e.rotate_root_key(&k_new);
        fault(&mut e, None);
        if r.is_ok() {
            break;
        }
        let when = format!("after a rotation failing at {what} +{n}");
        assert_eq!(e.key_epoch(), 0, "{when}");
        w.check(&e, &when);
        // The next commit is one under the old key.
        e.write("/n", 0, &n.to_le_bytes()).unwrap();
        let again = Engine::open_in_memory_with_key(e.snapshot().unwrap(), k_old).unwrap_or_else(|err| panic!("{when}, reopen: {err:?}"));
        w.check(&again, &format!("{when}, reopened"));
        assert_eq!(again.read("/n").unwrap(), n.to_le_bytes(), "{when}");
        assert_eq!(again.read("/s/a").unwrap(), bytes(3, 9_000), "{when}");
        n += 1;
        assert!(n < 10_000, "the rotation does not succeed");
    }
    assert!(n > 1, "only {n} failed");
    assert_eq!(e.key_epoch(), 1);
    w.check(&e, "after the rotation");
    let again = Engine::open_in_memory_with_key(e.snapshot().unwrap(), k_new).unwrap();
    w.check(&again, "after the rotation, reopened");
}

#[test]
fn a_rotation_failing_at_any_write_changes_nothing() {
    for suite in [CIPHER_AES256_GCM, CIPHER_XTS_AES256] {
        failing_everywhere(suite, "write", Engine::fail_write_after);
    }
}

#[test]
fn a_rotation_failing_at_any_flush_changes_nothing() {
    for suite in [CIPHER_AES256_GCM, CIPHER_XTS_AES256] {
        failing_everywhere(suite, "flush", Engine::fail_flush_after);
    }
}

/// Unpinned history goes: its versions are no longer named.
#[test]
fn unpinned_history_is_dropped() {
    let mut e = Engine::create_in_memory_with_key(K1).unwrap();
    e.create_unit("/f").unwrap();
    e.write("/f", 0, &bytes(1, 20_000)).unwrap();
    e.write("/f", 0, &bytes(2, 20_000)).unwrap();
    assert_eq!(e.history("/f").unwrap().len(), 2);
    e.rotate_root_key(&K2).unwrap();
    assert_eq!(e.history("/f").unwrap().len(), 1);
    let tail = sfs_core::retention::scan_eviction_tail(e.backend(), e.alloc_tail_low(), e.container_len(), sfs_core::version::store::alt_suites(e.header().cipher)).unwrap();
    assert!(tail.is_empty(), "{} tail blocks left", tail.len());
}

#[test]
fn rotation_inside_a_batch_is_refused() {
    let mut e = Engine::create_in_memory_with_key(K1).unwrap();
    e.create_unit("/f").unwrap();
    e.write("/f", 0, b"one").unwrap();
    e.begin_batch();
    e.write("/f", 0, b"two").unwrap();
    assert!(e.rotate_root_key(&K2).is_err());
    e.commit_batch().unwrap();
    assert_eq!(e.read("/f").unwrap(), b"two");
    let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), K1).unwrap();
    assert_eq!(r.read("/f").unwrap(), b"two");
}
