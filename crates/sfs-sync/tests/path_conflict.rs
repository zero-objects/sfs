//! A path that names two units does not stop the sync,
//! and since the name binding `rename` and `remove` are replicated.
//!
//! Before the binding, rename and remove stayed on the replica (D-13): a path
//! renamed or removed and created again named one unit on one replica and
//! another unit on the other, and the import refused the record.
//! Now the name is in the record with its own
//! version vector: the rename and the removal arrive, and the new unit takes
//! the freed name, whatever order the records of a round arrive in.  Two
//! different units that ask for one name are a conflict for the app;
//! the own unit keeps the name.

use sfs_core::version::store::{Engine, NameConflictKind};
use sfs_sync::{EngineTransport, LocalTransport, SkipReason, Skipped, SyncEngine, SyncReport};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";

fn pair(dir: &TempDir) -> (Engine, Engine, LocalTransport) {
    let mut a = Engine::create(&dir.path().join("a.sfs")).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create(&dir.path().join("b.sfs")).unwrap();
    b.set_local_alias(2);
    (a, b, LocalTransport::new())
}

fn sync(e: &mut Engine, t: &mut LocalTransport) -> SyncReport {
    SyncEngine::sync(e, t, ACCOUNT).expect("sync")
}

fn put(e: &mut Engine, path: &str, data: &[u8]) {
    if e.uuid_for_path(path).is_err() {
        e.create_unit(path).unwrap();
    }
    e.write(path, 0, data).unwrap();
}

/// `/x` on both replicas, one unit.
fn shared(dir: &TempDir) -> (Engine, Engine, LocalTransport) {
    let (mut a, mut b, mut t) = pair(dir);
    put(&mut a, "/x", b"old x");
    assert_eq!(sync(&mut a, &mut t).skipped, vec![]);
    assert_eq!(sync(&mut b, &mut t).skipped, vec![]);
    assert_eq!(sync(&mut a, &mut t).skipped, vec![]);
    assert_eq!(b.read("/x").unwrap(), b"old x");
    (a, b, t)
}

#[test]
fn rename_and_recreate_reach_the_other_replica() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = shared(&dir);
    let old = a.uuid_for_path("/x").unwrap();
    a.rename("/x", "/y").unwrap();
    put(&mut a, "/x", b"new x");
    let new = a.uuid_for_path("/x").unwrap();
    put(&mut a, "/z", b"z");

    assert_eq!(sync(&mut a, &mut t).skipped, vec![]);
    let r = sync(&mut b, &mut t);
    assert_eq!(r.skipped, vec![]);
    assert_eq!(b.name_conflicts().unwrap(), vec![]);
    assert_eq!(b.uuid_for_path("/y").unwrap(), old);
    assert_eq!(b.uuid_for_path("/x").unwrap(), new);
    assert_eq!(b.read("/y").unwrap(), b"old x");
    assert_eq!(b.read("/x").unwrap(), b"new x");
    assert_eq!(b.read("/z").unwrap(), b"z");

    // Changes keep flowing both ways.
    put(&mut b, "/y", b"old x, changed on B");
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert_eq!(a.read("/y").unwrap(), b"old x, changed on B");
    assert_eq!(a.read("/x").unwrap(), b"new x");
}

#[test]
fn removal_reaches_the_other_replica_and_stays() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = shared(&dir);
    a.remove("/x").unwrap();
    for round in 0..3 {
        assert_eq!(sync(&mut a, &mut t).skipped, vec![], "A round {round}");
        assert!(a.read("/x").is_err(), "A round {round}: /x is back");
    }
    sync(&mut b, &mut t);
    assert!(b.read("/x").is_err(), "the removal did not reach B");
    sync(&mut a, &mut t);
    assert!(a.read("/x").is_err());
}

#[test]
fn remove_and_recreate_reaches_the_other_replica() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = shared(&dir);
    a.remove("/x").unwrap();
    put(&mut a, "/x", b"new x");
    let new = a.uuid_for_path("/x").unwrap();
    for round in 0..3 {
        assert_eq!(sync(&mut a, &mut t).skipped, vec![], "A round {round}");
        let r = sync(&mut b, &mut t);
        assert_eq!(r.skipped, vec![], "B round {round}");
    }
    assert_eq!(a.read("/x").unwrap(), b"new x");
    assert_eq!(b.read("/x").unwrap(), b"new x");
    assert_eq!(b.uuid_for_path("/x").unwrap(), new);
}

/// Two units created under one name on two replicas: each replica keeps its
/// own unit under the name, the other one is listed as a conflict.
#[test]
fn two_units_one_name_is_a_conflict_for_the_app() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/n", b"n from A");
    put(&mut b, "/n", b"n from B");
    let (ua, ub) = (a.uuid_for_path("/n").unwrap(), b.uuid_for_path("/n").unwrap());
    sync(&mut a, &mut t);
    let r = sync(&mut b, &mut t);
    assert_eq!(r.skipped, vec![Skipped {
        uuid: ua,
        frag: None,
        version: None,
        reason: SkipReason::PathBound { path: "/n".into() },
        refused_by_peer: false,
    }]);
    let r = sync(&mut a, &mut t);
    assert_eq!(r.skipped, vec![Skipped {
        uuid: ub,
        frag: None,
        version: None,
        reason: SkipReason::PathBound { path: "/n".into() },
        refused_by_peer: false,
    }]);
    assert_eq!(a.read("/n").unwrap(), b"n from A");
    assert_eq!(b.read("/n").unwrap(), b"n from B");
    let ca = a.name_conflicts().unwrap();
    assert_eq!(ca.len(), 1);
    assert_eq!((ca[0].uuid, ca[0].kind, ca[0].bound_to), (ub, NameConflictKind::NameTaken, Some(ua)));
    // A later round does not list it twice.
    sync(&mut a, &mut t);
    assert_eq!(a.name_conflicts().unwrap().len(), 1);
}

/// A peer that is an engine (`EngineTransport`) takes the rename and the new
/// unit under the old name in any order.
#[test]
fn engine_peer_takes_rename_and_recreate() {
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create(&dir.path().join("a.sfs")).unwrap();
    a.set_local_alias(1);
    let mut m = Engine::create(&dir.path().join("m.sfs")).unwrap();
    m.set_local_alias(2);
    put(&mut a, "/x", b"old x");
    {
        let mut t = EngineTransport::new(&mut m, ACCOUNT).unwrap();
        assert_eq!(SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap().skipped, vec![]);
    }
    assert_eq!(m.read("/x").unwrap(), b"old x");

    a.rename("/x", "/y").unwrap();
    put(&mut a, "/x", b"new x");
    put(&mut a, "/z", b"z");
    for round in 0..2 {
        let mut t = EngineTransport::new(&mut m, ACCOUNT).unwrap();
        let r = SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();
        assert_eq!(r.skipped, vec![], "round {round}");
    }
    assert_eq!(m.read("/z").unwrap(), b"z");
    assert_eq!(m.read("/y").unwrap(), b"old x");
    assert_eq!(m.read("/x").unwrap(), b"new x");
    assert_eq!(m.name_conflicts().unwrap(), vec![]);
}

/// An import of a change to a unit with a local hard link keeps both names:
/// the link is a newer change of the name list than the incoming one.
#[test]
fn local_hard_link_survives_an_import() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = shared(&dir);
    b.link("/x", "/a").unwrap();
    put(&mut a, "/x", b"new content");
    sync(&mut a, &mut t);
    assert_eq!(sync(&mut b, &mut t).skipped, vec![]);
    assert_eq!(b.read("/x").unwrap(), b"new content");
    assert_eq!(b.read("/a").unwrap(), b"new content", "the hard link is gone");
    // And the link reaches A.
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert_eq!(a.read("/a").unwrap(), b"new content");
}
