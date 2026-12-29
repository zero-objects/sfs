//! Metadata changes reach the other replica and converge.
//!
//! The sync compares the Content stream's VV of a unit with content, and
//! `write_meta` did not change it: a metadata-only change (chmod, xattr) of a
//! file never reached another replica.  Concurrent metadata changes made
//! each replica take the other's bytes, so the two swapped.  A directory with
//! metadata failed every sync round (`unit_strains`), and in Signed mode the
//! import of a file with metadata failed (the carried signature covers the
//! Meta stream the import left out).  Every test runs unsigned and signed.

use sfs_core::version::store::{Engine, ROOT_DIR_KEY};
use sfs_sync::{LocalTransport, SyncEngine};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";

fn pair(dir: &TempDir, signed: bool) -> (Engine, Engine, LocalTransport) {
    let open = |name: &str| {
        let path = dir.path().join(name);
        if signed {
            Engine::create_signed_with_key(&path, [3u8; 32], [9u8; 32]).unwrap()
        } else {
            Engine::create(&path).unwrap()
        }
    };
    let mut a = open("a.sfs");
    a.set_local_alias(1);
    let mut b = open("b.sfs");
    b.set_local_alias(2);
    (a, b, LocalTransport::new())
}

fn rounds(a: &mut Engine, b: &mut Engine, t: &mut LocalTransport) {
    for _ in 0..2 {
        assert_eq!(SyncEngine::sync(a, t, ACCOUNT).unwrap().skipped, vec![]);
        assert_eq!(SyncEngine::sync(b, t, ACCOUNT).unwrap().skipped, vec![]);
    }
}

/// `/f` with content and `/d` without, on both replicas.
fn shared(dir: &TempDir, signed: bool) -> (Engine, Engine, LocalTransport) {
    let (mut a, mut b, mut t) = pair(dir, signed);
    a.create_unit("/f").unwrap();
    a.write("/f", 0, b"content").unwrap();
    a.write_meta("/f", b"m0").unwrap();
    a.mkdir_with_meta("/d", b"d0").unwrap();
    rounds(&mut a, &mut b, &mut t);
    assert_eq!(b.read_meta("/f").unwrap().as_deref(), Some(&b"m0"[..]));
    assert_eq!(b.read_meta("/d").unwrap().as_deref(), Some(&b"d0"[..]));
    (a, b, t)
}

#[test]
fn metadata_change_of_a_file_reaches_the_other_replica() {
  for signed in [false, true] {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = shared(&dir, signed);
    a.write_meta("/f", b"m1 from A").unwrap();
    rounds(&mut a, &mut b, &mut t);
    assert_eq!(b.read_meta("/f").unwrap().as_deref(), Some(&b"m1 from A"[..]));
    b.write_meta("/f", b"m2 from B").unwrap();
    rounds(&mut b, &mut a, &mut t);
    assert_eq!(a.read_meta("/f").unwrap().as_deref(), Some(&b"m2 from B"[..]));
    for e in [&a, &b] {
        assert_eq!(e.read("/f").unwrap(), b"content");
        assert!(!e.has_conflict(b"/f").unwrap());
    }
    // A content change keeps the metadata.
    a.write("/f", 0, b"CONTENT").unwrap();
    rounds(&mut a, &mut b, &mut t);
    for e in [&a, &b] {
        assert_eq!(e.read("/f").unwrap(), b"CONTENT", "signed {signed}");
        assert_eq!(e.read_meta("/f").unwrap().as_deref(), Some(&b"m2 from B"[..]), "signed {signed}");
    }
  }
}

#[test]
fn concurrent_metadata_changes_converge() {
    for (signed, path) in [(false, "/f"), (false, "/d"), (true, "/f"), (true, "/d")] {
        let dir = TempDir::new().unwrap();
        let (mut a, mut b, mut t) = shared(&dir, signed);
        a.write_meta(path, b"from A").unwrap();
        b.write_meta(path, b"from B").unwrap();
        b.write_meta(path, b"from B, again").unwrap();
        rounds(&mut a, &mut b, &mut t);
        let (ma, mb) = (a.read_meta(path).unwrap(), b.read_meta(path).unwrap());
        assert_eq!(ma, mb, "{path}: the replicas disagree");
        assert!(ma.as_deref() == Some(&b"from A"[..]) || ma.as_deref() == Some(&b"from B, again"[..]), "{path}: {ma:?}");
        // Converged: a later change from either side wins everywhere.
        a.write_meta(path, b"later from A").unwrap();
        rounds(&mut a, &mut b, &mut t);
        assert_eq!(b.read_meta(path).unwrap().as_deref(), Some(&b"later from A"[..]), "{path}");
    }
}

/// A metadata change on one replica and a content change on the other: both
/// arrive, no conflict.
#[test]
fn metadata_and_content_change_concurrently() {
  for signed in [false, true] {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = shared(&dir, signed);
    a.write_meta("/f", b"meta from A").unwrap();
    b.write("/f", 0, b"CONTENT").unwrap();
    rounds(&mut a, &mut b, &mut t);
    for (n, e) in [("A", &a), ("B", &b)] {
        assert_eq!(e.read("/f").unwrap(), b"CONTENT", "{n} signed {signed}");
        assert_eq!(e.read_meta("/f").unwrap().as_deref(), Some(&b"meta from A"[..]), "{n} signed {signed}");
        assert!(!e.has_conflict(b"/f").unwrap(), "{n} signed {signed}");
    }
  }
}

/// Conflicting content changes split the unit into strains; the strain
/// record of the other replica carries its author's metadata (Signed mode:
/// under the carried signature).
#[test]
fn conflicting_content_with_metadata_splits() {
  for signed in [false, true] {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = shared(&dir, signed);
    a.write("/f", 0, b"from A!").unwrap();
    b.write("/f", 0, b"from B!").unwrap();
    rounds(&mut a, &mut b, &mut t);
    for (n, e) in [("A", &a), ("B", &b)] {
        assert!(e.has_conflict(b"/f").unwrap(), "{n} signed {signed}");
        let mut strains: Vec<Vec<u8>> = (0..2).map(|i| e.read_strain("/f", i).unwrap()).collect();
        strains.sort();
        assert_eq!(strains, vec![b"from A!".to_vec(), b"from B!".to_vec()], "{n} signed {signed}");
        assert_eq!(e.read_meta("/f").unwrap().as_deref(), Some(&b"m0"[..]), "{n} signed {signed}");
    }
  }
}

/// The unit of the root directory is the same on every replica, also when each
/// created it before the first sync: its metadata reaches the others, and a
/// change on both sides is one conflict, not two units.
#[test]
fn the_root_directory_is_one_unit() {
    for signed in [false, true] {
        let dir = TempDir::new().unwrap();
        let (mut a, mut b, mut t) = pair(&dir, signed);
        assert!(a.ensure_root_dir().unwrap());
        assert!(b.ensure_root_dir().unwrap());
        let root = a.uuid_for_path(ROOT_DIR_KEY).unwrap();
        assert_eq!(b.uuid_for_path(ROOT_DIR_KEY).unwrap(), root);
        a.write_meta(ROOT_DIR_KEY, b"mode of A").unwrap();
        rounds(&mut a, &mut b, &mut t);
        assert_eq!(b.read_meta(ROOT_DIR_KEY).unwrap().as_deref(), Some(&b"mode of A"[..]), "signed: {signed}");
        // A new file on B does not touch what A set, nor the other way round.
        b.create_unit("/from b").unwrap();
        rounds(&mut b, &mut a, &mut t);
        for e in [&a, &b] {
            assert_eq!(e.uuid_for_path(ROOT_DIR_KEY).unwrap(), root);
            assert_eq!(e.read_meta(ROOT_DIR_KEY).unwrap().as_deref(), Some(&b"mode of A"[..]));
            assert!(e.uuid_for_path("/from b").is_ok());
            assert!(e.name_conflicts().unwrap().is_empty());
            assert!(!e.has_conflict(ROOT_DIR_KEY.as_bytes()).unwrap());
        }
        a.write_meta(ROOT_DIR_KEY, b"A again").unwrap();
        b.write_meta(ROOT_DIR_KEY, b"B at the same time").unwrap();
        rounds(&mut a, &mut b, &mut t);
        let (of_a, of_b) = (a.read_meta(ROOT_DIR_KEY).unwrap(), b.read_meta(ROOT_DIR_KEY).unwrap());
        assert_eq!(of_a, of_b, "signed: {signed}");
        assert!([&b"A again"[..], b"B at the same time"].contains(&of_a.as_deref().unwrap()));
        assert!(a.name_conflicts().unwrap().is_empty());
    }
}
