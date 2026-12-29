//! A failed inner transaction takes back exactly what it staged.
//!
//! An inner `transaction` (also one inside an open write batch) only left
//! its error to the caller.  When the enclosing scope did not pass the error
//! on, its commit published the partial changes of the failed one.

use sfs_core::version::store::Engine;
use sfs_core::{Error, Result};

const KEY: [u8; 32] = [0x3e; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(7) ^ (i >> 9) as u8).collect()
}

fn abort() -> Result<()> {
    Err(Error::Integrity("abort".into()))
}

fn reopen(e: &Engine) -> Engine {
    Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap()
}

/// `/keep` (pinned by a commit), `/old`; returns the commit.
fn base() -> (Engine, [u8; 16]) {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit("/keep").unwrap();
    e.write("/keep", 0, &bytes(1, 40_000)).unwrap();
    e.create_unit("/old").unwrap();
    e.write("/old", 0, b"old").unwrap();
    let c = e.commit(&["/keep"], "c", "").unwrap();
    (e, c)
}

/// In-place and moved overwrites, a new unit, a rename, a truncate, then the
/// failure.
fn failing(e: &mut Engine) -> Result<()> {
    e.transaction(|e| {
        e.write("/keep", 0, &bytes(2, 40_000))?;
        e.write("/keep", 100, &bytes(3, 70_000))?;
        e.create_unit("/new")?;
        e.write("/new", 0, b"new")?;
        e.rename("/old", "/moved")?;
        e.truncate("/keep", 1_000)?;
        abort()
    })
}

fn check(e: &Engine, c: [u8; 16], keep: &[u8], what: &str) {
    assert!(e.read("/keep").unwrap() == keep, "{what}: /keep");
    assert_eq!(e.read("/old").unwrap(), b"old", "{what}: /old");
    assert!(e.read("/new").is_err(), "{what}: /new must not exist");
    assert!(e.read("/moved").is_err(), "{what}: /moved must not exist");
    assert!(e.read_at_commit(c, "/keep").unwrap() == bytes(1, 40_000), "{what}: /keep at the commit");
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}: layout");
}

#[test]
fn a_swallowed_inner_failure_leaves_only_the_outer_changes() {
    let (mut e, c) = base();
    let mut keep = bytes(1, 40_000);
    e.transaction(|e| {
        e.write("/keep", 500, &[9u8; 100])?;
        assert!(failing(e).is_err());
        e.create_unit("/outer")?;
        e.write("/outer", 0, b"outer")
    })
    .unwrap();
    keep[500..600].fill(9);
    for (e, what) in [(&reopen(&e), "reopened"), (&e, "in the session")] {
        check(e, c, &keep, what);
        assert_eq!(e.read("/outer").unwrap(), b"outer", "{what}: /outer");
    }
}

/// The mount keeps a batch open for many operations; a failed transaction
/// inside it must not take the others with it, nor stay in it.
#[test]
fn a_failed_transaction_in_a_batch_keeps_the_batch() {
    let (mut e, c) = base();
    let mut keep = bytes(1, 40_000);
    e.begin_batch();
    e.write("/keep", 0, &[7u8; 50]).unwrap();
    keep[..50].fill(7);
    for round in 0..3 {
        assert!(failing(&mut e).is_err());
        check(&e, c, &keep, &format!("round {round}, before the batch commit"));
        e.write("/keep", 20_000 + round * 10, &[round as u8; 10]).unwrap();
        keep[20_000 + round as usize * 10..][..10].fill(round as u8);
    }
    assert!(e.batch_active());
    e.commit_batch().unwrap();
    check(&e, c, &keep, "in the session");
    let mut r = reopen(&e);
    check(&r, c, &keep, "reopened");
    r.write("/keep", 0, &bytes(5, 40_000)).unwrap();
    check(&r, c, &bytes(5, 40_000), "after a later write");
}

/// An inner transaction that succeeded belongs to the one around it: its
/// changes go when that one fails, and stay when it does not.
#[test]
fn savepoints_nest() {
    let (mut e, c) = base();
    e.transaction(|e| {
        let r = e.transaction(|e| {
            e.transaction(|e| {
                e.write("/keep", 0, &bytes(4, 40_000))?;
                e.create_unit("/new")
            })?;
            assert_eq!(e.read("/keep")?, bytes(4, 40_000));
            assert!(failing(e).is_err());
            assert_eq!(e.read("/keep")?, bytes(4, 40_000), "only the innermost one failed");
            abort()
        });
        assert!(r.is_err());
        assert_eq!(e.read("/keep")?, bytes(1, 40_000));
        e.transaction(|e| e.create_unit("/kept")).map(|_| ())
    })
    .unwrap();
    for (e, what) in [(&reopen(&e), "reopened"), (&e, "in the session")] {
        check(e, c, &bytes(1, 40_000), what);
        assert_eq!(e.read("/kept").unwrap(), b"", "{what}: /kept");
    }
}

/// A single operation that fails inside an inner transaction, its error not
/// passed on, takes back only itself.
#[test]
fn a_failed_operation_in_an_inner_transaction_takes_back_itself() {
    let (mut e, c) = base();
    e.transaction(|e| {
        e.transaction(|e| {
            e.write("/keep", 0, &bytes(6, 40_000))?;
            assert!(e.create_unit("/old").is_err(), "exists");
            assert!(e.write("/none", 0, b"x").is_err(), "does not exist");
            e.write("/keep", 10, &[1u8; 10])
        })
    })
    .unwrap();
    let mut keep = bytes(6, 40_000);
    keep[10..20].fill(1);
    for (e, what) in [(&reopen(&e), "reopened"), (&e, "in the session")] {
        check(e, c, &keep, what);
    }
}
