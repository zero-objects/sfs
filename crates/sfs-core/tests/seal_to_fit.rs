//! Tests for `Engine::seal_to_fit()`, which cuts a container to what it holds
//! (used by `sfs-pack`).

use sfs_core::container::alloc::round_up_to_block;
use sfs_core::container::backend::BASE_BLOCK;
use sfs_core::version::store::Engine;
use tempfile::tempdir;

/// A container just written to has slack (`grow_for` grows exponentially):
/// `container_len() > round_up(live_hwm)`.  After `seal_to_fit()` the two are
/// equal, the content reads as before, and the container opens again.
#[test]
fn seal_to_fit_shrinks_and_content_survives_remount() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("packed.sfs");

    let payload_a: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    let payload_b: Vec<u8> = (0..3000u32).map(|i| (i.wrapping_mul(7) % 253) as u8).collect();

    let hwm_block = {
        let mut eng = Engine::create(&path).unwrap();
        eng.create_unit("/a/data.bin").unwrap();
        eng.write("/a/data.bin", 0, &payload_a).unwrap();
        eng.create_unit("/b.bin").unwrap();
        eng.write("/b.bin", 0, &payload_b).unwrap();

        // The container needs slack for the test.  Whether the two units leave
        // some depends on how full the last `grow_for` step is (format v13
        // adds the change-set trie); add small units until it grows again.
        for i in 0..16 {
            if eng.container_len() > round_up_to_block(eng.alloc_live_hwm()) {
                break;
            }
            let pad = format!("/pad{i}");
            eng.create_unit(&pad).unwrap();
            eng.write(&pad, 0, &[0x5a; 512]).unwrap();
        }
        let live_hwm = eng.alloc_live_hwm();
        let want = round_up_to_block(live_hwm);
        let before = eng.container_len();
        assert!(
            before > want,
            "the test needs slack: before={before} want={want}"
        );
        // Nothing is in the eviction tail yet.
        assert_eq!(eng.alloc_tail_low(), before, "the tail is empty");

        let sealed = eng.seal_to_fit().unwrap();
        assert_eq!(sealed, want, "seal_to_fit returns round_up(live_hwm)");
        assert_eq!(
            eng.container_len(),
            want,
            "after seal_to_fit"
        );
        assert_eq!(want % BASE_BLOCK as u64, 0, "block-aligned");
        want
    };

    // Opened again: same content.
    {
        let eng = Engine::open(&path).unwrap();
        assert_eq!(
            eng.container_len(),
            hwm_block,
            "the size after a reopen"
        );
        let got_a = eng.read_at("/a/data.bin", 0, payload_a.len()).unwrap();
        assert_eq!(got_a, payload_a, "/a/data.bin after a reopen");
        let got_b = eng.read_at("/b.bin", 0, payload_b.len()).unwrap();
        assert_eq!(got_b, payload_b, "/b.bin after a reopen");
    }

    // And once more: the tail begins at the end of the file.
    {
        let eng = Engine::open(&path).unwrap();
        assert_eq!(eng.container_len(), hwm_block);
        assert_eq!(
            eng.alloc_tail_low(),
            hwm_block,
            "tail_low is committed with the new size"
        );
    }
}

/// `seal_to_fit()` refuses when a block of the eviction tail is in use above
/// the live content.
#[test]
fn seal_to_fit_refuses_when_tail_occupied() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("hist.sfs");

    let mut eng = Engine::create(&path).unwrap();
    eng.create_unit("/f").unwrap();
    // Overwriting in place puts the replaced blocks into the tail.
    eng.write("/f", 0, &vec![1u8; 4096]).unwrap();
    for i in 0..8 {
        eng.write("/f", 0, &vec![(i as u8) + 2; 4096]).unwrap();
    }

    if eng.alloc_tail_low() < eng.container_len() {
        let err = eng.seal_to_fit();
        assert!(err.is_err(), "seal_to_fit with a tail in use");
    }
}
