//! A failed `transaction` leaves nothing behind.
//!
//! Before the fix the error path only skipped the header commit: the staged
//! catalogs stayed in memory, reads saw the aborted changes, and the next
//! write's header commit published them.  `sfs-nosql` runs every put in a
//! transaction, so an error between the record write and its index update
//! left the record without its index entries once anything else was written.

use sfs_core::version::store::Engine;
use sfs_core::Error;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x3d; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(7)).collect()
}

fn abort() -> sfs_core::Result<()> {
    Err(Error::Integrity("abort".into()))
}

/// Runs the scenario on a fresh container, plain or in WAL mode.
fn scenario(wal: bool) {
    let what = if wal { "wal" } else { "plain" };
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    if wal {
        eng.enable_wal().unwrap();
    }
    let keep = bytes(1, 40_000);
    eng.create_unit("/s/keep").unwrap();
    eng.write("/s/keep", 0, &keep).unwrap();
    eng.create_unit("/s/old").unwrap();
    eng.write("/s/old", 0, b"old").unwrap();
    let c1 = eng.commit_scope(&["/s/"], "c1", "").unwrap().unwrap();

    let r = eng.transaction(|e| {
        // Same footprint: the in-place path (D-17) over a pinned block.
        e.write("/s/keep", 0, &bytes(2, 40_000))?;
        e.create_unit("/s/new")?;
        e.write("/s/new", 0, b"new")?;
        e.rename("/s/old", "/s/moved")?;
        e.truncate("/s/keep", 1_000)?;
        abort()
    });
    assert!(r.is_err(), "{what}");

    let check = |eng: &Engine, when: &str| {
        assert_eq!(eng.read("/s/keep").unwrap(), keep, "{what} {when}: /s/keep");
        assert_eq!(eng.read("/s/old").unwrap(), b"old", "{what} {when}: /s/old");
        assert!(eng.read("/s/new").is_err(), "{what} {when}: /s/new must not exist");
        assert!(eng.read("/s/moved").is_err(), "{what} {when}: /s/moved must not exist");
        assert_eq!(eng.read_at_commit(c1, "/s/keep").unwrap(), keep, "{what} {when}: c1");
        assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new(), "{what} {when}: layout");
    };
    check(&eng, "in the session");

    // The next write publishes only itself.
    eng.create_unit("/s/later").unwrap();
    eng.write("/s/later", 0, b"later").unwrap();
    check(&eng, "after a later write");
    let c2 = eng.commit_scope(&["/s/"], "c2", "").unwrap().unwrap();
    let entries: Vec<String> = eng.commit_entries(c2).unwrap().into_iter().filter_map(|e| e.path).collect();
    assert!(!entries.iter().any(|p| p == "/s/new" || p == "/s/moved"), "{what}: c2 entries {entries:?}");
    drop(eng);

    let mut eng = Engine::open_with_key(&file, KEY).unwrap();
    check(&eng, "after reopen");
    assert_eq!(eng.read("/s/later").unwrap(), b"later");
    // The engine keeps working after a rollback.
    eng.write("/s/keep", 0, &bytes(3, 40_000)).unwrap();
    assert_eq!(eng.read_at_commit(c1, "/s/keep").unwrap(), keep);
    assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new());
}

#[test]
fn failed_transaction_leaves_the_committed_state() {
    scenario(false);
}

#[test]
fn failed_transaction_leaves_the_committed_state_in_wal_mode() {
    scenario(true);
}

/// A failed `commit` inside a transaction is rolled back with it.
#[test]
fn failed_transaction_with_a_commit_inside() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("c.sfs");
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    eng.create_unit("/s/f").unwrap();
    eng.write("/s/f", 0, b"one").unwrap();
    let head_before = eng.commit_head().unwrap();
    let r = eng.transaction(|e| {
        e.write("/s/f", 0, b"two")?;
        e.commit(&["/s/f"], "inside", "")?;
        abort()
    });
    assert!(r.is_err());
    assert_eq!(eng.commit_head().unwrap(), head_before);
    assert_eq!(eng.read("/s/f").unwrap(), b"one");
    eng.write("/s/f", 0, b"three").unwrap();
    drop(eng);
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.commit_head().unwrap(), head_before);
    assert_eq!(eng.read("/s/f").unwrap(), b"three");
}
