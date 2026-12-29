//! A crashed in-place overwrite whose undo image lies just below a tail the
//! same write moved up is undone on open.
//!
//! Without a WAL, `grow_for` moves the eviction tail up when the file grows.
//! A tail block placed afterwards lies just below the moved tail and reaches
//! over the committed `tail_low`.  The open kept only blocks below the
//! watermark that end exactly at it, dropped that undo image, and the slot
//! of the in-place overwrite stayed overwritten: the committed version failed
//! GCM authentication.

use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x74; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(11) ^ (i >> 12) as u8).collect()
}

#[test]
fn crashed_overwrite_after_a_tail_move_is_undone() {
    let mut moved = 0;
    for filler in 0..24usize {
        let dir = tempdir().unwrap();
        let file = dir.path().join("m.sfs");
        let mut e = Engine::create_with_key(&file, KEY).unwrap();
        e.create_unit("/f").unwrap();
        e.write("/f", 0, &bytes(9, 1 + filler * 16_384)).unwrap();
        let want = bytes(1, 262_144);
        e.create_unit("/a").unwrap();
        e.write("/a", 0, &want).unwrap();
        let c = e.commit(&["/a", "/f"], "c", "").unwrap();
        let len_before = e.container_len();
        // Same footprint: in place over the committed slot, undo image first.
        let r = e.write_simulate_crash_before_commit("/a", 0, &bytes(2, 262_144));
        assert!(r.is_ok() || r.is_err());
        let grew = e.container_len() > len_before;
        drop(e);
        moved += grew as usize;

        let e = Engine::open_with_key(&file, KEY).unwrap();
        assert_eq!(e.read("/a").unwrap(), want, "filler {filler} (file grew: {grew}): /a after the crash");
        assert_eq!(e.read_at_commit(c, "/a").unwrap(), want, "filler {filler}: commit");
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "filler {filler}: layout");
    }
    assert!(moved > 0, "no crashed write grew the file");
}
