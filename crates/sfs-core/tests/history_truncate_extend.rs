//! The version history outlives `truncate` and `extend`: every version `history()` names can be checked out.
//!
//! `write` copies every replaced fragment to the eviction tail; `truncate`
//! and `extend` copied only fragments a commit pins, so `checkout` of an
//! older version failed ("superseded fragment … not found in tail").

use std::collections::BTreeMap;

use sfs_core::crypto::CIPHER_XTS_AES256;
use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x47; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn check(e: &Engine, want: &BTreeMap<u64, Vec<u8>>, when: &str) {
    let hist = e.history("/f").unwrap();
    assert!(!hist.is_empty(), "{when}: empty history");
    for v in hist {
        let Some(w) = want.get(&v) else {
            panic!("{when}: history names version {v:#x}, which no step produced");
        };
        match e.checkout("/f", v) {
            Ok(got) => assert!(got == *w, "{when}: version {v:#x}: {} bytes, want {}", got.len(), w.len()),
            Err(err) => panic!("{when}: checkout of version {v:#x}: {err:?}"),
        }
    }
}

#[test]
fn every_version_survives_truncate_and_extend() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("h.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    e.create_unit("/f").unwrap();
    let mut want: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    let note = |e: &Engine, want: &mut BTreeMap<u64, Vec<u8>>| {
        let v = e.unit_versions("/f").unwrap().0;
        if v != 0 {
            want.insert(v, e.read("/f").unwrap());
        }
    };
    e.write("/f", 0, &bytes(1, 300_000)).unwrap();
    note(&e, &mut want);
    e.write("/f", 1_000, &bytes(2, 5_000)).unwrap();
    note(&e, &mut want);
    e.truncate("/f", 130_000).unwrap();
    note(&e, &mut want);
    e.extend("/f", 290_000).unwrap();
    note(&e, &mut want);
    e.write("/f", 200_000, &bytes(3, 10_000)).unwrap();
    note(&e, &mut want);
    e.truncate("/f", 70_001).unwrap();
    note(&e, &mut want);
    e.extend("/f", 70_500).unwrap();
    note(&e, &mut want);
    e.truncate("/f", 0).unwrap();
    e.write("/f", 0, &bytes(4, 20_000)).unwrap();
    note(&e, &mut want);
    e.truncate("/f", 5_000).unwrap();
    note(&e, &mut want);
    assert!(want.len() >= 9, "{} versions", want.len());

    check(&e, &want, "in the session");
    e.defrag().unwrap();
    check(&e, &want, "after defrag");
    drop(e);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    check(&e, &want, "after reopen");
    e.recipher(CIPHER_XTS_AES256).unwrap();
    check(&e, &want, "after recipher");
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

/// Inside a batch the committed version is copied once, as `write` does.
#[test]
fn truncate_in_a_batch_keeps_the_committed_version() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit("/f").unwrap();
    let first = bytes(5, 200_000);
    e.write("/f", 0, &first).unwrap();
    let v1 = e.unit_versions("/f").unwrap().0;
    e.begin_batch();
    e.truncate("/f", 100_000).unwrap();
    e.extend("/f", 150_000).unwrap();
    e.truncate("/f", 10_000).unwrap();
    e.commit_batch().unwrap();
    assert_eq!(e.checkout("/f", v1).unwrap(), first);
    let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    assert_eq!(r.checkout("/f", v1).unwrap(), first);
    assert_eq!(r.layout_conflicts().unwrap(), Vec::<String>::new());
}
