//! Recovery after both header slots were lost keeps the current versions.
//!
//! In-place overwrites (D-17) leave undo images in the tail; an open applies
//! the images whose `target_commit_seq` lies above the header's
//! `commit_seq`.  The recovery header started at `commit_seq` 0, so the
//! open after `scan_recover` applied every committed image: the live slot
//! went back to an old version and the unit failed GCM authentication.

use sfs_core::recovery::scan_recover;
use sfs_core::version::store::Engine;
use std::io::{Seek, SeekFrom, Write};
use tempfile::tempdir;

const KEY: [u8; 32] = [0x6b; 32];

fn content(tag: u8) -> Vec<u8> {
    (0..16_384usize).map(|i| tag ^ (i as u8).wrapping_mul(3)).collect()
}

fn lose_both_header_slots(file: &std::path::Path) {
    let mut fh = std::fs::OpenOptions::new().write(true).open(file).unwrap();
    fh.seek(SeekFrom::Start(0)).unwrap();
    fh.write_all(&[0u8; 8192]).unwrap();
    fh.sync_all().unwrap();
}

#[test]
fn recovery_after_lost_headers_keeps_in_place_overwrites() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("h.sfs");
    {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        eng.create_unit("/f").unwrap();
        eng.write("/f", 0, &content(1)).unwrap();
    }
    // One in-place overwrite per session (same footprint, whole blocks).
    for tag in 2..6u8 {
        let mut eng = Engine::open_with_key(&file, KEY).unwrap();
        eng.write("/f", 0, &content(tag)).unwrap();
    }
    {
        let eng = Engine::open_with_key(&file, KEY).unwrap();
        let tail = sfs_core::retention::scan_eviction_tail(eng.backend(), eng.alloc_tail_low(), eng.container_len(), sfs_core::version::store::alt_suites(eng.header().cipher)).unwrap();
        assert!(tail.iter().any(|b| b.inplace_addr != 0), "the scenario needs in-place undo images");
    }

    lose_both_header_slots(&file);
    let report = scan_recover(&file, KEY).unwrap();
    assert!(report.header_recovered_from_backup);

    for round in 0..2 {
        let eng = Engine::open_with_key(&file, KEY).unwrap();
        assert_eq!(eng.list("").unwrap(), ["/f"], "round {round}");
        assert_eq!(eng.read("/f").unwrap(), content(5), "round {round}: the current version");
        assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new(), "round {round}");
    }
}

/// An in-place overwrite whose header commit did not land is still undone
/// when the headers are lost afterwards.
#[test]
fn recovery_after_lost_headers_undoes_an_uncommitted_overwrite() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("u.sfs");
    {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        eng.create_unit("/f").unwrap();
        eng.write("/f", 0, &content(1)).unwrap();
    }
    {
        let mut eng = Engine::open_with_key(&file, KEY).unwrap();
        eng.write("/f", 0, &content(2)).unwrap();
    }
    {
        let mut eng = Engine::open_with_key(&file, KEY).unwrap();
        eng.write_simulate_crash_before_commit("/f", 0, &content(3)).unwrap();
    }
    lose_both_header_slots(&file);
    scan_recover(&file, KEY).unwrap();
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.list("").unwrap(), ["/f"]);
    let got = eng.read("/f").unwrap();
    assert!(got == content(2) || got == content(3), "neither the committed nor the crashed version");
}
