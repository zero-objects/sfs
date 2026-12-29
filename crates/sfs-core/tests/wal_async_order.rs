//! Asynchronous writes (WAL mode) keep their order, their place under later
//! synchronous changes, and their durability inside write batches.

use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x6b; 32];

fn wal_engine() -> Engine {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.enable_wal().unwrap();
    e
}

fn reopen(e: &Engine) -> Engine {
    Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap()
}

/// The overlay was keyed by offset: a second write at the same offset
/// replaced the first one whole, and an older write at a higher offset lay
/// over a newer overlapping one.
#[test]
fn overlapping_async_writes_apply_in_write_order() {
    let mut e = wal_engine();
    e.create_unit("/a").unwrap();
    e.write("/a", 0, &[1u8; 200]).unwrap();
    e.write_async("/a", 0, &[2u8; 100]).unwrap();
    e.write_async("/a", 0, &[3u8; 10]).unwrap();
    e.write_async("/a", 120, &[4u8; 50]).unwrap();
    e.write_async("/a", 110, &[5u8; 20]).unwrap();
    let mut want = vec![1u8; 200];
    want[..100].fill(2);
    want[..10].fill(3);
    want[120..170].fill(4);
    want[110..130].fill(5);
    assert_eq!(e.read("/a").unwrap(), want, "in the session");
    assert_eq!(e.read_at("/a", 100, 40).unwrap(), want[100..140], "range read");
    assert_eq!(reopen(&e).read("/a").unwrap(), want, "replayed");
    e.checkpoint().unwrap();
    assert_eq!(e.read("/a").unwrap(), want, "after the checkpoint");
    assert_eq!(reopen(&e).read("/a").unwrap(), want, "checkpointed");
}

/// A synchronous write or truncate under pending asynchronous data was
/// covered by the overlay in reads and overwritten by the next checkpoint.
#[test]
fn synchronous_changes_apply_over_pending_async_writes() {
    let mut e = wal_engine();
    e.create_unit("/a").unwrap();
    e.write("/a", 0, &[1u8; 100]).unwrap();
    e.write_async("/a", 50, &[2u8; 100]).unwrap();
    e.write("/a", 60, &[3u8; 10]).unwrap();
    e.write_async("/a", 140, &[4u8; 20]).unwrap();
    e.truncate("/a", 120).unwrap();
    let mut want = vec![1u8; 120];
    want[50..].fill(2);
    want[60..70].fill(3);
    assert_eq!(e.read("/a").unwrap(), want, "in the session");
    assert_eq!(reopen(&e).read("/a").unwrap(), want, "reopened");
    e.checkpoint().unwrap();
    assert_eq!(reopen(&e).read("/a").unwrap(), want, "checkpointed");
}

/// Runs async writes around a commit inside a write batch; `room` frees
/// space first, so nothing grows the file and moves the WAL; without it a
/// large write inside the batch does.
fn batch_scenario(room: bool) {
    let what = if room { "no move" } else { "WAL moved" };
    let mut e = wal_engine();
    for p in ["/a", "/b"] {
        e.create_unit(p).unwrap();
        e.write(p, 0, &[1u8; 100]).unwrap();
    }
    if room {
        e.create_unit("/room").unwrap();
        e.write("/room", 0, &vec![7u8; 1 << 20]).unwrap();
        e.remove("/room").unwrap();
    }
    let len = e.container_len();
    e.begin_batch();
    e.write_async("/a", 0, &vec![2u8; 3000]).unwrap();
    if !room {
        // Whether the commit alone grows the file depends on the uuids.
        e.create_unit("/big").unwrap();
        e.write("/big", 0, &vec![5u8; 3 << 20]).unwrap();
    }
    // `commit` checkpoints: the async write goes into the batch.
    e.commit(&["/b"], "c", "").unwrap();
    assert_eq!(e.container_len() != len, !room, "{what}: precondition");
    e.write_async("/b", 0, &[3u8; 30]).unwrap();
    // Crash before the batch commit.
    let r = reopen(&e);
    assert_eq!(r.read("/a").unwrap()[..3000], [2u8; 3000][..], "{what}: /a after the crash");
    assert_eq!(r.read("/b").unwrap()[..30], [3u8; 30], "{what}: /b after the crash");

    e.commit_batch().unwrap();
    let mut r = reopen(&e);
    assert_eq!(r.read("/b").unwrap()[..30], [3u8; 30], "{what}: /b after the batch");
    // The replayed cursor lies after the record still to replay.
    r.write_async("/a", 10, &[4u8; 5]).unwrap();
    let r2 = reopen(&r);
    assert_eq!(r2.read("/b").unwrap()[..30], [3u8; 30], "{what}: /b after a second session");
    assert_eq!(r2.read("/a").unwrap()[10..15], [4u8; 5], "{what}: /a after a second session");
    assert_eq!(r2.read("/a").unwrap()[0], 2, "{what}: /a keeps the first write");
}

#[test]
fn async_writes_around_a_commit_in_a_batch_survive_a_crash() {
    batch_scenario(true);
}

#[test]
fn async_writes_after_a_wal_move_in_a_batch_survive_a_crash() {
    batch_scenario(false);
}

/// The same on a file: the move copies the WAL, the committed region stays.
#[test]
fn async_write_after_a_wal_move_in_a_batch_survives_on_a_file() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("w.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    e.enable_wal().unwrap();
    e.create_unit("/a").unwrap();
    e.write("/a", 0, &[1u8; 100]).unwrap();
    e.begin_batch();
    e.create_unit("/big").unwrap();
    e.write("/big", 0, &vec![5u8; 3 << 20]).unwrap();
    e.write_async("/a", 0, &[6u8; 40]).unwrap();
    drop(e);
    let e = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(e.read("/a").unwrap()[..40], [6u8; 40]);
    assert!(e.read("/big").is_err(), "the batch was not committed");
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

/// A `commit` inside a batch checkpoints first.  When the commit then
/// failed, the return to the savepoint dropped the checkpoint's writes but
/// the overlay stayed cleared: the asynchronous write was gone in the
/// session, and the batch commit published `wal_applied_seq` past it, so it
/// was gone after a reopen as well.
#[test]
fn failed_commit_in_a_batch_keeps_pending_async_writes() {
    let mut cases = 0;
    for n in 0..40u64 {
        let what = format!("failing write +{n}");
        let mut e = wal_engine();
        for p in ["/a", "/b"] {
            e.create_unit(p).unwrap();
            e.write(p, 0, &[1u8; 5000]).unwrap();
        }
        e.begin_batch();
        e.write_async("/a", 100, &[2u8; 3000]).unwrap();
        e.fail_write_after(Some(n));
        let failed = e.commit(&["/a", "/b"], "c", "").is_err();
        e.fail_write_after(None);
        if !failed {
            continue;
        }
        cases += 1;
        let mut want = vec![1u8; 5000];
        want[100..3100].fill(2);
        assert_eq!(e.read("/a").unwrap(), want, "{what}: in the session");
        e.commit_batch().unwrap();
        assert_eq!(e.read("/a").unwrap(), want, "{what}: after the batch");
        assert_eq!(reopen(&e).read("/a").unwrap(), want, "{what}: reopened");
    }
    assert!(cases > 0, "no commit failed");
}

/// `enable_wal` inside a batch succeeded, but the header naming the WAL
/// region was written only by `commit_batch`: every `write_async` until then
/// was lost in a crash.  A failed `enable_wal` left WAL mode on without a
/// committed region.
#[test]
fn enable_wal_needs_a_committed_region() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.begin_batch();
    assert!(e.enable_wal().is_err(), "inside a batch");
    e.commit_batch().unwrap();
    let r: sfs_core::Result<()> = e.transaction(|e| e.enable_wal());
    assert!(r.is_err(), "inside a transaction");
    assert!(!e.wal_mode_active());

    let mut failed = 0;
    for n in 0..8u64 {
        let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
        e.create_unit("/a").unwrap();
        e.write("/a", 0, &[1u8; 100]).unwrap();
        e.fail_write_after(Some(n));
        let ok = e.enable_wal().is_ok();
        e.fail_write_after(None);
        assert_eq!(e.wal_mode_active(), ok, "failing write +{n}");
        if !ok {
            failed += 1;
            assert!(e.write_async("/a", 0, &[2u8; 10]).is_err());
            continue;
        }
        e.write_async("/a", 0, &[2u8; 10]).unwrap();
        assert_eq!(reopen(&e).read("/a").unwrap()[0], 2, "failing write +{n}: after a crash");
    }
    assert!(failed > 0, "no enable_wal failed");
}

/// A batch extends `/a`, an asynchronous write goes past the old end, and
/// the batch commit fails (or the process crashes before it).  The
/// asynchronous write outlives the dropped batch and lies past the committed
/// end: reads showed it after a zero gap, but the checkpoint applied it with
/// `write`, which refuses a gap, so every later checkpoint (and every
/// `commit`) failed (enospc_model, Inject seed 33).
#[test]
fn async_write_past_the_end_of_a_dropped_batch_applies() {
    let mut want = vec![1u8; 5000];
    want.resize(20_000, 0);
    want[20_000 - 3000..].fill(3);
    let mut cases = 0;
    for n in 0..40u64 {
        let what = format!("failing write +{n}");
        let mut e = wal_engine();
        e.create_unit("/a").unwrap();
        e.write("/a", 0, &[1u8; 5000]).unwrap();
        e.begin_batch();
        e.write("/a", 5000, &[2u8; 30_000]).unwrap();
        e.write_async("/a", 17_000, &[3u8; 3000]).unwrap();
        e.fail_write_after(Some(n));
        let failed = e.commit_batch().is_err();
        e.fail_write_after(None);
        if !failed {
            continue;
        }
        cases += 1;
        assert_eq!(e.read("/a").unwrap(), want, "{what}: in the session");
        e.checkpoint().unwrap_or_else(|err| panic!("{what}: checkpoint: {err:?}"));
        e.commit(&["/a"], "c", "").unwrap();
        assert_eq!(e.read("/a").unwrap(), want, "{what}: after the checkpoint");
        assert_eq!(reopen(&e).read("/a").unwrap(), want, "{what}: reopened");
    }
    assert!(cases > 0, "no batch commit failed");

    // A crash before the batch commit: the replay brings the write back.
    let mut e = wal_engine();
    e.create_unit("/a").unwrap();
    e.write("/a", 0, &[1u8; 5000]).unwrap();
    e.begin_batch();
    e.write("/a", 5000, &[2u8; 30_000]).unwrap();
    e.write_async("/a", 17_000, &[3u8; 3000]).unwrap();
    let mut r = reopen(&e);
    assert_eq!(r.read("/a").unwrap(), want, "after the crash");
    r.checkpoint().unwrap();
    assert_eq!(r.read("/a").unwrap(), want, "after the crash and a checkpoint");
    assert_eq!(reopen(&r).read("/a").unwrap(), want, "reopened again");
}

/// The record was written and only its `flush` failed: the write reported the
/// error, and the next rollback or open replayed the record all the same.
#[test]
fn a_failed_async_write_does_not_take_effect_later() {
    type Fault = fn(&mut Engine, Option<u64>);
    let faults: [(&str, Fault); 2] =
        [("write", Engine::fail_write_after), ("flush", Engine::fail_flush_after)];
    // Also with the WAL moved inside a batch, where a record has two places.
    for (what, fault) in faults {
        for moved in [false, true] {
            for n in 0.. {
                let mut e = wal_engine();
                e.create_unit("/a").unwrap();
                e.write("/a", 0, &[1u8; 100]).unwrap();
                e.write_async("/a", 0, &[2u8; 10]).unwrap();
                if moved {
                    e.begin_batch();
                    e.create_unit("/big").unwrap();
                    e.write("/big", 0, &vec![7u8; 3 << 20]).unwrap();
                }
                fault(&mut e, Some(n));
                if e.write_async("/a", 5, &[3u8; 50]).is_ok() {
                    assert!(n > 0, "{what}: nothing failed");
                    break;
                }
                let mut want = vec![1u8; 100];
                want[..10].fill(2);
                let when = format!("{what} +{n}, moved {moved}");
                assert_eq!(e.read("/a").unwrap(), want, "{when}: in the session");
                assert_eq!(reopen(&e).read("/a").unwrap(), want, "{when}: reopened");
                if moved {
                    e.commit_batch().unwrap();
                    assert_eq!(reopen(&e).read("/a").unwrap(), want, "{when}: batch committed");
                }
                // The next record takes the place of the failed one.
                e.write_async("/a", 90, &[4u8; 10]).unwrap();
                want[90..].fill(4);
                // A failed operation returns to the committed state and replays.
                e.fail_write_after(Some(0));
                e.write("/a", 0, &[5u8; 100]).unwrap_err();
                assert_eq!(e.read("/a").unwrap(), want, "{when}: after a rollback");
                assert_eq!(reopen(&e).read("/a").unwrap(), want, "{when}: replayed");
            }
        }
    }
}
