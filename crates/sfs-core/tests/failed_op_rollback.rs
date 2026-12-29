//! A failed operation leaves no partial state behind.
//!
//! A write that ran out of space on a fixed-size container after it had
//! overwritten a live slot in place (D-17) returned the error and left the
//! slot overwritten: the unit failed GCM authentication in the session, and
//! the next publish — `evict`, as the ENOSPC message advises — made the undo
//! image committed history, so the unit stayed unreadable after a reopen.

use sfs_core::crypto::CIPHER_AES256_GCM;
use sfs_core::version::store::Engine;

const KEY: [u8; 32] = [0x2e; 32];
const LEN: u64 = 1 << 20;

fn data(tag: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| tag ^ (i as u8).wrapping_mul(7) ^ (i >> 10) as u8).collect()
}

/// Grows `/a` until a write fails, then frees space with `evict`, writes
/// `/b` and reopens.  `batch` runs the writes inside a write batch.
/// Returns the number of failed writes seen.
fn run(filler: usize, step: usize, batch: bool) -> usize {
    let what = format!("filler {filler} step {step} batch {batch}");
    let mut e = Engine::create_fixed_in_memory_with_cipher_and_key(LEN, CIPHER_AES256_GCM, KEY).unwrap();
    for p in ["/a", "/b", "/f"] {
        e.create_unit(p).unwrap();
    }
    let _ = e.write("/f", 0, &data(3, 1 + filler * 4096));
    let mut a_ok = data(1, 8_000);
    e.write("/a", 0, &a_ok).unwrap();
    let mut b_ok = data(9, 100);
    e.write("/b", 0, &b_ok).unwrap();
    e.commit(&["/a"], "c", "").unwrap();
    let (a_committed, b_committed) = (a_ok.clone(), b_ok.clone());
    if batch {
        e.begin_batch();
    }
    let mut failed = 0;
    for round in 0..80usize {
        let cand = data(round as u8 + 2, 8_000 + round * step);
        match e.write("/a", 0, &cand) {
            Ok(()) => a_ok = cand,
            Err(_) => {
                failed += 1;
                assert_eq!(e.read("/a").ok().as_deref(), Some(&a_ok[..]), "{what}: /a in the session");
                if batch && e.commit_batch().is_err() {
                    // The publish itself ran out of space: the window is
                    // dropped as a whole, the committed state stays.
                    a_ok = a_committed.clone();
                    b_ok = b_committed.clone();
                }
                // As the ENOSPC message advises.
                e.evict(i64::MAX / 4).unwrap();
                let nb = data(round as u8 ^ 0x55, 100);
                if e.write("/b", 0, &nb).is_ok() {
                    b_ok = nb;
                }
                assert_eq!(e.read("/a").ok().as_deref(), Some(&a_ok[..]), "{what}: /a after evict");
                assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}: layout");
                let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
                assert_eq!(r.read("/a").ok().as_deref(), Some(&a_ok[..]), "{what}: /a after reopen");
                assert_eq!(r.read("/b").unwrap(), b_ok, "{what}: /b after reopen");
                break;
            }
        }
    }
    failed
}

#[test]
fn failed_write_on_a_full_container_keeps_the_committed_unit() {
    let mut failed = 0;
    for filler in (0..120).step_by(7) {
        for step in [4096usize, 12288, 20480] {
            failed += run(filler, step, false);
        }
    }
    assert!(failed > 20, "the scenario must run out of space ({failed} failures)");
}

#[test]
fn failed_write_inside_a_batch_keeps_the_staged_unit() {
    let mut failed = 0;
    for filler in (0..120).step_by(7) {
        for step in [4096usize, 12288, 20480] {
            failed += run(filler, step, true);
        }
    }
    assert!(failed > 20, "the scenario must run out of space ({failed} failures)");
}

/// A failed in-place write inside a batch releases its undo image; the next
/// in-place write of a larger fragment puts its undo image below the freed
/// range.  Before the fix the released image's first block was zeroed: after
/// a crash the open saw a zero block right under the committed `tail_low`,
/// scanned from the watermark only (and a later rule kept only a gap-free
/// chain from it), missed the second undo image, and `/y` stayed overwritten.
#[test]
fn crash_after_a_failed_write_in_a_batch_restores_later_overwrites() {
    let mut cases = 0;
    for (xlen, n) in [3_000usize, 3_900, 20_000].into_iter().flat_map(|l| (0..8u64).map(move |n| (l, n))) {
        let what = format!("/x {xlen} bytes, failing write +{n}");
        // Fixed size: the tail does not move, the copies stay below the
        // committed watermark.
        let mut e = Engine::create_fixed_in_memory_with_cipher_and_key(LEN, CIPHER_AES256_GCM, KEY).unwrap();
        let x = data(1, xlen);
        let y = data(2, 60_000);
        for (p, d) in [("/x", &x), ("/y", &y)] {
            e.create_unit(p).unwrap();
            e.write(p, 0, d).unwrap();
        }
        e.commit(&["/x", "/y"], "c", "").unwrap();
        e.begin_batch();
        e.fail_write_after(Some(n));
        let failed = e.write("/x", 0, &data(3, xlen)).is_err();
        e.fail_write_after(None);
        if !failed {
            continue;
        }
        cases += 1;
        assert_eq!(e.read("/x").unwrap(), x, "{what}: /x in the session");
        // Same footprint: in place, undo image first.
        e.write("/y", 0, &data(4, 60_000)).unwrap();
        // Crash before the batch commit.
        let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
        assert_eq!(r.read("/x").ok().as_deref(), Some(&x[..]), "{what}: /x after the crash");
        assert_eq!(r.read("/y").ok().as_deref(), Some(&y[..]), "{what}: /y after the crash");
        assert_eq!(r.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}: layout");
    }
    assert!(cases > 0, "no write failed");
    eprintln!("{cases} failed writes");
}

/// A write that grows the file moves the eviction tail (and in WAL mode the
/// WAL) up.  When an injected failure hit the copy of the moved block, the
/// WAL branch had already marked the committed block as protected while the
/// live tail stayed inside it (layout conflict), and the non-WAL branch could
/// fail after the copy with the bookkeeping not moved.  The move is all or
/// nothing now.
#[test]
fn failed_tail_move_keeps_the_layout() {
    let mut failed = 0;
    let mut moved = 0;
    for wal in [false, true] {
        for batch in [false, true] {
            for n in 0..24u64 {
                let what = format!("wal {wal} batch {batch} failing write +{n}");
                let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
                if wal {
                    e.enable_wal().unwrap();
                }
                let a = data(1, 40_000);
                e.create_unit("/a").unwrap();
                e.write("/a", 0, &a).unwrap();
                e.commit(&["/a"], "c", "").unwrap();
                // A pinned overwrite puts a block into the tail.
                let a2 = data(2, 40_000);
                e.write("/a", 0, &a2).unwrap();
                // Fill up to just below the next growth, so the write below
                // moves the tail early.
                e.create_unit("/fill").unwrap();
                let mut off = 0u64;
                while e.alloc_tail_low() - e.alloc_live_hwm() > 600_000 {
                    e.write("/fill", off, &data(5, 262_144)).unwrap();
                    off += 262_144;
                }
                if batch {
                    e.begin_batch();
                }
                e.create_unit("/big").unwrap();
                let len = e.container_len();
                e.fail_write_after(Some(n));
                let ok = e.write("/big", 0, &data(3, 1 << 20)).is_ok();
                moved += (e.container_len() > len) as usize;
                e.fail_write_after(None);
                failed += !ok as usize;
                assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}: layout");
                assert_eq!(e.read("/a").unwrap(), a2, "{what}: /a");
                if batch {
                    e.commit_batch().unwrap();
                }
                e.write("/a", 0, &data(4, 40_000)).unwrap();
                assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}: layout after a write");
                let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
                assert_eq!(r.read("/a").unwrap(), data(4, 40_000), "{what}: /a reopened");
                assert_eq!(r.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}: layout reopened");
            }
        }
    }
    assert!(failed > 0 && moved > 0, "no write failed ({failed}) or moved the tail ({moved})");
}
