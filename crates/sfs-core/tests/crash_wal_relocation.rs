//! A crash after a WAL-mode move of the top block.
//!
//! In WAL mode the eviction tail sits below the WAL region at the end of the
//! file.  When an in-place overwrite (D-17) needs tail space for its undo image
//! and the forward region is in the way, `grow_for` moves the whole top block
//! (tail ⊕ WAL) up.  Before the fix the vacated range was runway at once: the
//! undo image landed inside the committed WAL region or above it, the live slot
//! was overwritten, and a crash before the header commit reopened at the
//! committed header, whose tail scan stops at the committed WAL start.  The
//! undo image was not applied and the committed fragment failed GCM
//! authentication.  Found by tests/scenario_model.rs (crash level, seed 8).
//!
//! Each round: a crashed in-place overwrite of every fragment, reopen, the
//! committed bytes must read back; then a committed overwrite.  The test
//! requires that at least one crashed write moved the top block (the file grew
//! in the crash window) and that the file does not keep growing: open dropped
//! the moved bytes above the committed WAL end, and a later open registered the
//! stale tail copies a move leaves below the new tail, so every move copied the
//! whole file (40 rounds reached 100 GB).

use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x4d; 32];

fn fill(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(31) ^ (i >> 9) as u8).collect()
}

#[test]
fn crash_after_a_wal_mode_move_keeps_the_committed_bytes() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("w.sfs");
    let mut committed = fill(1, 600_000);
    {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        eng.enable_wal().unwrap();
        eng.create_unit("/f").unwrap();
        eng.write("/f", 0, &committed).unwrap();
    }
    let mut moved_in_crash = 0;
    for round in 0..40u32 {
        let off = (round as usize * 7_919) % 590_000;
        let len_before = std::fs::metadata(&file).unwrap().len();
        {
            let mut eng = Engine::open_with_key(&file, KEY).unwrap();
            // All three fragments in place: about 600 KiB of undo images, so
            // the write moves the top block once the slack is below that.
            eng.write_simulate_crash_before_commit("/f", 0, &fill(0xc0 ^ round as u8, 600_000)).unwrap();
        }
        let len_crash = std::fs::metadata(&file).unwrap().len();
        // The container must not grow with each crash (it doubled before).
        assert!(len_crash < 256 << 20, "round {round}: file grew to {len_crash} bytes");
        if len_crash > len_before {
            moved_in_crash += 1;
        }
        let mut eng = Engine::open_with_key(&file, KEY).unwrap();
        let got = eng.read("/f").unwrap_or_else(|e| panic!("round {round}: read after the crash: {e:?}"));
        assert!(got == committed, "round {round}: committed bytes changed by a crashed write");
        // A committed overwrite moves the tail on.
        let data = fill(round as u8, 5_000);
        eng.write("/f", off as u64 + 3, &data).unwrap();
        committed[off + 3..off + 3 + data.len()].copy_from_slice(&data);
        assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new(), "round {round}");
    }
    assert!(moved_in_crash > 0, "no crashed write moved the top block: the test does not cover the case");
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert!(eng.read("/f").unwrap() == committed);
}
