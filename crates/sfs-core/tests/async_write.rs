//! Crash tests for the WAL async write path.

use std::path::Path;
use sfs_core::version::store::Engine;
use tempfile::tempdir;

/// Reopen a container after a simulated crash.
fn reopen(path: &Path) -> Engine {
    Engine::open(path).expect("reopen after simulated crash")
}

/// (a) write_async + fsync, crash before checkpoint → reopen → replay → write present.
#[test]
fn crash_before_checkpoint_write_survives() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test_a.sfs");

    {
        let mut eng = Engine::create(&path).unwrap();
        eng.create_unit("/foo").unwrap();
        eng.enable_wal().unwrap();
        eng.write_async("/foo", 0, b"hello WAL").unwrap();
        // Simulate crash: drop without calling checkpoint().
    }

    let eng2 = reopen(&path);
    let data = eng2.read_at("/foo", 0, 100).unwrap();
    assert_eq!(
        &data,
        b"hello WAL",
        "crash-before-checkpoint: write must survive via WAL replay"
    );
}

/// (b) crash DURING apply (writes flushed, but header commit suppressed)
#[test]
fn crash_during_apply_before_publish_consistent() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test_b.sfs");

    let original = b"original data";
    let new_data = b"new data via WAL";

    {
        let mut eng = Engine::create(&path).unwrap();
        eng.create_unit("/bar").unwrap();
        eng.write("/bar", 0, original).unwrap();

        eng.enable_wal().unwrap();
        eng.write_async("/bar", 0, new_data).unwrap();

        eng.checkpoint_simulate_crash_before_publish().unwrap();
        // Drop — simulated crash.
    }

    let eng2 = reopen(&path);
    let data = eng2.read_at("/bar", 0, 100).unwrap();
    assert_eq!(
        &data[..new_data.len()],
        new_data,
        "crash-during-apply: WAL replay must show the latest write"
    );
}

/// (c) torn trailing WAL record → discarded cleanly, earlier records intact.
#[test]
fn torn_trailing_wal_record_discarded() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test_c.sfs");

    let wal_region_offset;

    {
        let mut eng = Engine::create(&path).unwrap();
        eng.create_unit("/torn").unwrap();
        eng.enable_wal().unwrap();

        // Write first record — valid.
        eng.write_async("/torn", 0, b"first record").unwrap();
        wal_region_offset = eng.header().wal_region_offset;
        // Drop without checkpoint — WAL has one valid record.
    }

    // Simulate a torn second record within the WAL region.
    let image = std::fs::read(&path).unwrap();
    let (_, first_record_size) =
        sfs_core::wal::decode_wal_record(&image, wal_region_offset as usize).unwrap().expect("the first record");
    let torn_offset = wal_region_offset + first_record_size as u64;

    {
        use sfs_core::container::backend::Backend;
        let mut b = Backend::open(&path).unwrap();
        // Write WAL magic + garbage bytes (simulates a torn write).
        let mut partial = [0u8; 20];
        partial[..8].copy_from_slice(&sfs_core::wal::WAL_MAGIC);
        partial[8..].fill(0xFF); // garbage
        b.write_at(torn_offset, &partial).unwrap();
    }

    // Reopen: finds first valid record (replayed), then hits torn record (CRC fail → stops).
    let eng2 = Engine::open(&path).unwrap();
    let data = eng2.read_at("/torn", 0, 100).unwrap();
    assert_eq!(&data, b"first record", "first record survives torn trailing record");
}

/// (d) normal checkpoint flow: write_async, checkpoint, data is in committed Head.
#[test]
fn checkpoint_commits_to_head() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test_d.sfs");

    {
        let mut eng = Engine::create(&path).unwrap();
        eng.create_unit("/check").unwrap();
        eng.enable_wal().unwrap();

        eng.write_async("/check", 0, b"checkpointed data").unwrap();

        // Verify overlay is visible before checkpoint.
        let data = eng.read_at("/check", 0, 100).unwrap();
        assert_eq!(&data, b"checkpointed data", "overlay must be visible before checkpoint");

        eng.checkpoint().unwrap();

        // Verify data is still visible after checkpoint.
        let data = eng.read_at("/check", 0, 100).unwrap();
        assert_eq!(&data, b"checkpointed data", "data must be visible after checkpoint");
    }

    let eng2 = reopen(&path);
    let data = eng2.read_at("/check", 0, 100).unwrap();
    assert_eq!(&data, b"checkpointed data", "checkpointed data must survive reopen");
}

/// (e) multiple write_async calls to the same path, then checkpoint → all present.
#[test]
fn multiple_wal_writes_then_checkpoint() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("test_e.sfs");

    {
        let mut eng = Engine::create(&path).unwrap();
        eng.create_unit("/multi").unwrap();
        eng.enable_wal().unwrap();

        eng.write_async("/multi", 0, b"hello").unwrap();
        eng.write_async("/multi", 5, b" world").unwrap();

        eng.checkpoint().unwrap();
    }

    let eng2 = reopen(&path);
    let data = eng2.read_at("/multi", 0, 100).unwrap();
    assert_eq!(&data, b"hello world", "both WAL writes must survive checkpoint + reopen");
}

// ─────────────────────────────────────────────────────────────────────────────
// Bug-fix regression tests (C1, C2, C3)
// ─────────────────────────────────────────────────────────────────────────────

/// C1: WAL allocator-reservation — eviction tail and grow must never touch
///     the WAL region.
///
/// Sequence:
///   1. Write small data (triggers first file grow → tail_low established).
///   2. Enable WAL (grows file by 8 MiB; allocator must cap tail_low at WAL start).
///   3. Write several WAL records.
///   4. Write another regular unit (exercises the forward-alloc path; must NOT
///      push live_hwm into the WAL region).
///   5. Evict old versions (eviction tail scan must NOT include WAL bytes).
///   6. Checkpoint + reopen: all WAL/async data must be intact and unmodified.
#[test]
fn c1_wal_allocator_reservation_no_overlap() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("c1_wal_alloc.sfs");

    {
        let mut eng = Engine::create(&path).unwrap();

        // Step 1: Create and write a small regular unit (triggers initial grow).
        eng.create_unit("/c1data").unwrap();
        eng.write("/c1data", 0, b"initial regular write").unwrap();

        // Step 2: Enable WAL — must set the allocator's WAL reservation at the
        //         current EOF so future grows/evictions stay below it.
        eng.enable_wal().unwrap();

        // Step 3: Write several WAL records.
        eng.write_async("/c1data", 0, b"wal write one").unwrap();
        eng.write_async("/c1data", 13, b" wal write two").unwrap();

        // Step 4: Write another regular unit (exercises forward-alloc grow path;
        //         must not push live_hwm into the WAL region).
        eng.create_unit("/c1extra").unwrap();
        eng.write("/c1extra", 0, b"extra regular data").unwrap();

        // Step 5: Trigger eviction (eviction tail scan must skip WAL region).
        // Call evict() — even if it finds no blocks to drop it must not error
        // or corrupt WAL bytes.
        let report = eng.evict(0).unwrap();
        // Eviction should not report scanning WAL bytes as eviction blocks.
        // With correct bounds the scanned count should be ≤ number of actual
        // eviction-tail blocks (0 in a fresh session with no parent chain).
        let _ = report; // just assert no panic / no Integrity error above

        // Step 6: Checkpoint.
        eng.checkpoint().unwrap();

        // Verify WAL data is present and correct after checkpoint.
        let data = eng.read_at("/c1data", 0, 100).unwrap();
        assert_eq!(&data, b"wal write one wal write two",
            "C1: WAL data must be intact after checkpoint");
    }

    // Reopen and verify data integrity — WAL region must not have been corrupted.
    let eng2 = reopen(&path);
    let data = eng2.read_at("/c1data", 0, 100).unwrap();
    assert_eq!(&data, b"wal write one wal write two",
        "C1: WAL data must survive reopen without corruption");
    let extra = eng2.read_at("/c1extra", 0, 100).unwrap();
    assert_eq!(&extra, b"extra regular data",
        "C1: regular data written after WAL enable must survive reopen");
}

/// C2: checkpoint-before-commit — `commit()` must flush pending WAL overlay
///     writes first so they appear in the commit's pin bitmaps.
///
/// Before the fix, calling `commit()` while WAL writes were pending would
/// snapshot the pre-WAL fragment versions, dropping the WAL data from the
/// commit record.  After the fix `commit()` calls `checkpoint()` first.
#[test]
fn c2_commit_sees_pending_wal_writes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("c2_commit_wal.sfs");

    {
        let mut eng = Engine::create(&path).unwrap();
        eng.create_unit("/c2unit").unwrap();
        // Initial regular write so the unit has content.
        eng.write("/c2unit", 0, b"original").unwrap();

        eng.enable_wal().unwrap();

        // WAL write — NOT yet checkpointed.
        eng.write_async("/c2unit", 0, b"wal updated").unwrap();

        // commit() must internally checkpoint first so the WAL data is included.
        let _commit_id = eng.commit(&["/c2unit"], "test commit", "").unwrap();

        // After commit the committed head must reflect the WAL write.
        let data = eng.read_at("/c2unit", 0, 100).unwrap();
        assert_eq!(&data, b"wal updated",
            "C2: commit() must see WAL overlay writes");
    }

    let eng2 = reopen(&path);
    let data = eng2.read_at("/c2unit", 0, 100).unwrap();
    assert_eq!(&data, b"wal updated",
        "C2: WAL data included by commit() must survive reopen");
}

/// C3: pending_wal_applied_seq guard — `checkpoint_simulate_crash_before_publish`
///     must NOT leak `pending_wal_applied_seq` to the next real publish.
///
/// Before the fix: `checkpoint_inner` sets `pending_wal_applied_seq = Some(seq)`
/// then calls `publish()` which, with `suppress_commit = true`, returns early
/// WITHOUT consuming (`.take()`ing) the value.  The stale `Some(seq)` then
/// poisons the next real `publish()`.
///
/// After the fix the simulated-crash helper clears `pending_wal_applied_seq`
/// before returning, so the next real checkpoint/publish starts clean.
#[test]
fn c3_simulate_crash_does_not_leak_pending_seq() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("c3_pending_seq.sfs");

    {
        let mut eng = Engine::create(&path).unwrap();
        eng.create_unit("/c3unit").unwrap();
        eng.write("/c3unit", 0, b"baseline").unwrap();

        eng.enable_wal().unwrap();

        // WAL write #1 — simulated crash before publish.
        eng.write_async("/c3unit", 0, b"first wal write").unwrap();
        eng.checkpoint_simulate_crash_before_publish().unwrap();

        // WAL write #2 — real checkpoint.  The leaked pending_wal_applied_seq
        // would have caused this publish to stamp the wrong seq in the header,
        // causing replay to skip records on reopen.
        eng.write_async("/c3unit", 0, b"second wal write").unwrap();
        eng.checkpoint().unwrap();

        let data = eng.read_at("/c3unit", 0, 100).unwrap();
        assert_eq!(&data, b"second wal write",
            "C3: second WAL write must be visible after real checkpoint");
    }

    // Reopen: replay must reconstruct from WAL records.  If pending_seq leaked,
    // wal_applied_seq in the header would be wrong and replay would be skipped.
    let eng2 = reopen(&path);
    let data = eng2.read_at("/c3unit", 0, 100).unwrap();
    assert_eq!(&data, b"second wal write",
        "C3: second WAL write must survive reopen — no stale pending_seq leak");
}

/// Pages all over a large unit, some of them twice, others across a fragment
/// border or past the end: the checkpoint stores each fragment once, and what
/// reads showed before it is what is there after it.
#[test]
fn a_checkpoint_stores_each_fragment_once() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("joined.sfs");
    let mut eng = Engine::create(&path).unwrap();
    let len = 24 << 20;
    let mut content: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(7) ^ (i >> 12) as u8).collect();
    eng.create_unit("/db").unwrap();
    eng.write("/db", 0, &content).unwrap();
    let frag = 1usize << eng.content_fragsize_exp("/db").unwrap();
    assert!(frag >= 256 << 10, "{frag}");
    eng.enable_wal().unwrap();
    let history = eng.history("/db").unwrap().len();
    let mut put = |eng: &mut Engine, writes: &[(usize, Vec<u8>)]| {
        let extents: Vec<(u64, &[u8])> = writes.iter().map(|(at, data)| (*at as u64, data.as_slice())).collect();
        eng.write_async_extents("/db", &extents).unwrap();
        for (at, data) in writes {
            content.resize(content.len().max(at + data.len()), 0);
            content[*at..at + data.len()].copy_from_slice(data);
        }
    };
    for i in 0..200usize {
        let page = i * 7919 % (len / 4096);
        put(&mut eng, &[(page * 4096, vec![i as u8; 4096]), (page * 4096 + 100, vec![!(i as u8); 50])]);
    }
    put(&mut eng, &[(3 * frag - 10, vec![0xAA; 20]), (len + 5000, vec![0xBB; 3000]), (len, vec![0xCC; 10])]);
    assert_eq!(eng.pending_async_units(), [eng.uuid_for_path("/db").unwrap()]);
    assert_eq!(eng.unit_summary("/db").unwrap().size, content.len() as u64);
    assert!(eng.read("/db").unwrap() == content);
    // As a crash leaves it.
    let crashed = dir.path().join("crashed.sfs");
    std::fs::copy(&path, &crashed).unwrap();

    eng.checkpoint().unwrap();
    assert!(eng.pending_async_units().is_empty());
    assert!(eng.read("/db").unwrap() == content);
    let states = eng.history("/db").unwrap().len() - history;
    assert!(states <= len / frag + 2, "{states} states for {} fragments", len / frag);
    drop(eng);
    for file in [&path, &crashed] {
        assert!(reopen(file).read("/db").unwrap() == content);
    }

    // None of several writes takes effect when one cannot.
    let mut eng = reopen(&crashed);
    assert!(eng.write_async_extents("/db", &[(0, b"x"), (5, b"")]).is_err());
    assert!(eng.write_async_extents("/db", &[(0, b"x"), (u64::MAX, b"y")]).is_err());
    assert!(eng.write_async_extents("/db", &[]).is_err());
    assert!(eng.read("/db").unwrap() == content);
}

/// Without its log a container is as before it had one; `gc` cuts one that
/// has a log, and gives the session that asked for it a new one.
#[test]
fn the_log_ends_and_its_region_goes() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("ends.sfs");
    let mut eng = Engine::create(&path).unwrap();
    for i in 0..20u8 {
        eng.create_unit(&format!("/{i}")).unwrap();
        eng.write(&format!("/{i}"), 0, &vec![i; 100_000]).unwrap();
        // Something for the eviction tail, below the region.
        eng.write(&format!("/{i}"), 10, b"changed").unwrap();
    }
    let states: Vec<usize> = (0..20).map(|i| eng.history(&format!("/{i}")).unwrap().len()).collect();
    let len = eng.container_len();
    eng.enable_wal().unwrap();
    eng.write_async("/3", 50, b"asynchronous").unwrap();
    assert!(eng.container_len() >= len + (8 << 20));
    eng.begin_batch();
    assert!(eng.disable_wal().is_err(), "not inside a batch");
    eng.commit_batch().unwrap();
    eng.disable_wal().unwrap();
    eng.disable_wal().unwrap();
    assert!(!eng.wal_mode_active());
    assert!(eng.write_async("/3", 0, b"x").is_err());
    assert!(eng.container_len() < len + (1 << 20), "{} after {len}", eng.container_len());
    let check = |eng: &Engine| {
        for i in 0..20u8 {
            let mut want = vec![i; 100_000];
            want[10..17].copy_from_slice(b"changed");
            if i == 3 {
                want[50..62].copy_from_slice(b"asynchronous");
            }
            let path = format!("/{i}");
            assert_eq!(eng.read(&path).unwrap(), want, "{path}");
            let old = eng.history(&path).unwrap();
            assert_eq!(old.len(), states[i as usize] + usize::from(i == 3), "{path}");
            assert_eq!(eng.checkout(&path, *old.last().unwrap()).unwrap(), vec![i; 100_000], "{path}: the first state");
        }
    };
    check(&eng);
    drop(eng);
    let mut eng = reopen(&path);
    check(&eng);

    // Once more, with a gc: after `enable_wal` the session goes on with a log,
    // one that found it does not.
    eng.enable_wal().unwrap();
    eng.write_async("/3", 50, b"asynchronous").unwrap();
    let crashed = dir.path().join("crashed.sfs");
    std::fs::copy(&path, &crashed).unwrap();
    eng.gc(1_000, &Default::default()).unwrap();
    assert!(eng.wal_mode_active());
    eng.write_async("/4", 0, b"again").unwrap();
    assert_eq!(&eng.read("/4").unwrap()[..5], b"again");
    let mut found = reopen(&crashed);
    assert!(found.wal_mode_active());
    let before = found.container_len();
    found.gc(1_000, &Default::default()).unwrap();
    assert!(!found.wal_mode_active());
    assert!(found.container_len() + (8 << 20) <= before);
    assert_eq!(&found.read("/3").unwrap()[50..62], b"asynchronous");
}

/// Several records go with one sync, and a crash can tear the first of them and
/// leave the others.  Those were never acknowledged: a new record in the place
/// of the first does not bring them back.
#[test]
fn records_behind_a_torn_one_stay_gone() {
    for first in [0u64, 2] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("torn.sfs");
        let page = |b: u8| vec![b; 4096];
        let start;
        {
            let mut eng = Engine::create(&path).unwrap();
            eng.create_unit("/f").unwrap();
            eng.write("/f", 0, &vec![0; 10 * 4096]).unwrap();
            start = eng.container_len();
            eng.enable_wal().unwrap();
            for i in 0..first {
                eng.write_async("/f", (8 + i) * 4096, &page(1)).unwrap();
            }
            let pages: Vec<(u64, Vec<u8>)> = (0..4u64).map(|i| (i * 4096, page(2))).collect();
            let extents: Vec<(u64, &[u8])> = pages.iter().map(|(at, data)| (*at, data.as_slice())).collect();
            eng.write_async_extents("/f", &extents).unwrap();
        }
        // Each record of a page takes the same space.
        let mut bytes = std::fs::read(&path).unwrap();
        let magic = bytes[start as usize..][..8].to_vec();
        let at: Vec<usize> = (start as usize..bytes.len() - 8).filter(|&i| bytes[i..i + 8] == magic).collect();
        assert_eq!(at.len() as u64, first + 4);
        bytes[at[first as usize] + 100] ^= 1;
        std::fs::write(&path, &bytes).unwrap();
        {
            let mut eng = reopen(&path);
            assert_eq!(eng.read("/f").unwrap()[..4 * 4096], vec![0; 4 * 4096]);
            eng.write_async("/f", 5 * 4096, &page(3)).unwrap();
        }
        let mut eng = reopen(&path);
        for _ in 0..2 {
            let got = eng.read("/f").unwrap();
            assert_eq!(got[..5 * 4096], vec![0; 5 * 4096], "{first}");
            assert_eq!(got[5 * 4096..6 * 4096], page(3));
            assert_eq!(got[8 * 4096..], [page(u8::from(first > 0)), page(u8::from(first > 1))].concat());
            eng.checkpoint().unwrap();
        }
    }
}

/// Two crashes in a row, each in the first `write_async` of its session: both
/// sessions give their records the same numbers.
#[test]
fn records_of_two_torn_sessions_stay_gone() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("torn.sfs");
    let page = |b: u8| vec![b; 4096];
    let start;
    {
        let mut eng = Engine::create(&path).unwrap();
        eng.create_unit("/f").unwrap();
        eng.write("/f", 0, &vec![0; 10 * 4096]).unwrap();
        start = eng.container_len() as usize;
        eng.enable_wal().unwrap();
    }
    for round in 1..4u8 {
        let mut eng = reopen(&path);
        assert_eq!(eng.read("/f").unwrap(), vec![0; 10 * 4096], "round {round}");
        // Fewer records each time: behind them are those of the last round.
        let pages: Vec<(u64, Vec<u8>)> = (0..u64::from(5 - round)).map(|i| (i * 4096, page(round))).collect();
        let extents: Vec<(u64, &[u8])> = pages.iter().map(|(at, data)| (*at, data.as_slice())).collect();
        eng.write_async_extents("/f", &extents).unwrap();
        drop(eng);
        if round < 3 {
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[start + 100] ^= 1;
            std::fs::write(&path, &bytes).unwrap();
        }
    }
    let mut eng = reopen(&path);
    for _ in 0..2 {
        assert_eq!(eng.read("/f").unwrap(), [page(3), page(3), vec![0; 8 * 4096]].concat());
        eng.checkpoint().unwrap();
    }
}

/// On a device the region comes from the end of the eviction tail, and goes back
/// to it; what lay there moves.
#[test]
fn the_log_on_a_device() {
    use sfs_core::crypto::CIPHER_AES256_GCM;
    const KEY: [u8; 32] = [7; 32];
    let len = 64usize << 20;
    let mut eng = Engine::create_fixed_in_memory_with_cipher_and_key(len as u64, CIPHER_AES256_GCM, KEY).unwrap();
    let version = |v: u8| -> Vec<u8> { (0..3 << 20).map(|i: u32| v ^ (i >> 7) as u8).collect() };
    let mut commits = Vec::new();
    for v in 0..5 {
        if v == 0 {
            eng.create_unit("/f").unwrap();
        }
        eng.write("/f", 0, &version(v)).unwrap();
        commits.push(eng.commit(&["/f"], "v", "").unwrap());
    }
    let whole = |eng: &Engine, last: &[u8]| {
        assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new());
        assert!(eng.read("/f").unwrap() == last);
        for (v, c) in commits.iter().enumerate() {
            assert!(eng.read_at_commit(*c, "/f").unwrap() == version(v as u8), "version {v}");
        }
    };
    let room = eng.room(sfs_core::version::store::NODE);
    eng.enable_wal().unwrap();
    whole(&eng, &version(4));
    let mut last = version(4);
    last[70_000..74_096].fill(9);
    eng.write_async("/f", 70_000, &[9; 4096]).unwrap();
    whole(&eng, &last);
    // What a crash leaves.
    whole(&Engine::open_in_memory_with_key(eng.snapshot().unwrap(), KEY).unwrap(), &last);
    eng.write("/f", 0, &version(7)).unwrap();
    eng.write_async("/f", 0, &[8; 100]).unwrap();
    let mut last = version(7);
    last[..100].fill(8);
    whole(&eng, &last);
    eng.disable_wal().unwrap();
    whole(&eng, &last);
    assert_eq!(eng.container_len(), len as u64);
    assert!(eng.room(sfs_core::version::store::NODE) + (8 << 20) > room - (8 << 20));
    let eng = Engine::open_in_memory_with_key(eng.snapshot().unwrap(), KEY).unwrap();
    whole(&eng, &last);
    // No room for it: nothing changes.
    let mut eng = Engine::create_fixed_in_memory_with_cipher_and_key(12 << 20, CIPHER_AES256_GCM, KEY).unwrap();
    eng.create_unit("/f").unwrap();
    eng.write("/f", 0, &version(1)).unwrap();
    eng.write("/f", 0, &version(2)).unwrap();
    assert!(matches!(eng.enable_wal(), Err(sfs_core::Error::Io(e)) if e.kind() == std::io::ErrorKind::StorageFull));
    assert!(eng.read("/f").unwrap() == version(2) && !eng.wal_mode_active());
    eng.write("/f", 0, &[1]).unwrap();
}

/// The region of the log takes its space when the mode starts, also after it
/// moved: a disk that fills up later does not make a `write_async` fail.
#[cfg(unix)]
#[test]
fn the_region_of_the_log_is_no_hole() {
    use std::os::unix::fs::MetadataExt;
    let dir = tempdir().unwrap();
    let path = dir.path().join("reserved.sfs");
    let allocated = || std::fs::metadata(&path).unwrap().blocks() * 512;
    // ZFS stores no zeros, and its `fallocate` takes no space.
    std::fs::write(&path, vec![0; 1 << 20]).unwrap();
    std::fs::File::open(&path).unwrap().sync_all().unwrap();
    if allocated() < 1 << 20 {
        return println!("this file system reserves nothing");
    }
    std::fs::remove_file(&path).unwrap();
    let mut eng = Engine::create(&path).unwrap();
    eng.create_unit("/f").unwrap();
    eng.write("/f", 0, b"x").unwrap();
    let before = allocated();
    eng.enable_wal().unwrap();
    assert!(allocated() >= before + (8 << 20), "{before} {}", allocated());
    eng.write("/f", 0, &vec![1; 20 << 20]).unwrap();
    assert!(allocated() >= before + (28 << 20), "{before} {}", allocated());
    eng.disable_wal().unwrap();
    eng.gc(0, &Default::default()).unwrap();
    assert!(allocated() < before + (24 << 20), "{before} {}", allocated());
}

/// A `gc` that fails leaves the session its log, whatever it had done by then.
#[test]
fn a_session_keeps_its_log_when_gc_fails() {
    for failing in 0..60 {
        let dir = tempdir().unwrap();
        let mut eng = Engine::create(&dir.path().join("c.sfs")).unwrap();
        eng.create_unit("/f").unwrap();
        eng.write("/f", 0, &[1; 9000]).unwrap();
        eng.write("/f", 0, &[2; 9000]).unwrap();
        eng.enable_wal().unwrap();
        eng.write_async("/f", 10, b"before").unwrap();
        eng.fail_write_after(Some(failing));
        let done = eng.gc(1_000, &Default::default());
        eng.fail_write_after(None);
        eng.write_async("/f", 100, b"after").unwrap();
        let mut want = vec![2; 9000];
        want[10..16].copy_from_slice(b"before");
        want[100..105].copy_from_slice(b"after");
        assert_eq!(eng.read("/f").unwrap(), want, "write {failing}");
        drop(eng);
        assert_eq!(reopen(&dir.path().join("c.sfs")).read("/f").unwrap(), want, "write {failing}, reopened");
        if done.is_ok() {
            assert!(failing > 5, "{failing}");
            return;
        }
    }
    panic!("gc never got through");
}
