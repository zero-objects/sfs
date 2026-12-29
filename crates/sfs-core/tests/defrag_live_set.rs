//! Defrag keeps the change-set trie live and does not lend a block twice.
//!
//! Defrag hands the gaps between live blocks to the freelist.  It counted the
//! key and id catalogs, unit records and fragments, but not the nodes of the
//! change set (format v13, `changes_root`).  Those nodes went to the freelist
//! while the header still named them; a commit then released them a second
//! time (`ChangeSet::reset`), the same block was lent twice, and a catalog
//! node was overwritten by file content: every lookup failed with "both
//! primary and backup GCM authentication failed".  Found by
//! tests/scenario_model.rs (seed 39 of 300 × 80 steps), introduced with
//! format v13.

use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x2c; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(13)).collect()
}

fn put(eng: &mut Engine, path: &str, data: &[u8]) {
    if eng.uuid_for_path(path).is_err() {
        eng.create_unit(path).unwrap();
    }
    eng.write(path, 0, data).unwrap();
}

fn check(eng: &Engine, live: &[(&str, Vec<u8>)], when: &str) {
    for (path, want) in live {
        let got = eng.read(path).unwrap_or_else(|e| panic!("{when}: read {path}: {e:?}"));
        assert!(got == *want, "{when}: {path}: {} bytes, want {}", got.len(), want.len());
    }
}

/// The reduced scenario: two units, defrag, a commit, one large write.
#[test]
fn defrag_then_commit_then_write_keeps_the_catalogs() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("d.sfs");
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    put(&mut eng, "/s/a", &bytes(1, 62));
    put(&mut eng, "/t/b", &bytes(2, 45));
    eng.defrag().unwrap();
    eng.commit(&["/t/b"], "c", "").unwrap();
    put(&mut eng, "/t/big", &bytes(3, 262_142));
    let live = [("/s/a", bytes(1, 62)), ("/t/b", bytes(2, 45)), ("/t/big", bytes(3, 262_142))];
    check(&eng, &live, "after the write");
    assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new());
    drop(eng);
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    check(&eng, &live, "after reopen");
}

/// The change set itself survives defrag and later allocations: the next
/// `commit_scope` records exactly the units changed since the last commit.
#[test]
fn change_set_survives_defrag_and_reuse() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("c.sfs");
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    for i in 0..12 {
        put(&mut eng, &format!("/p/f{i:02}"), &bytes(i, 3_000 + i as usize * 500));
    }
    let c1 = eng.commit_scope(&["/p/"], "c1", "").unwrap().expect("c1");
    // Changes after c1 go into the change set; defrag must keep its nodes.
    for i in 0..4 {
        put(&mut eng, &format!("/p/f{i:02}"), &bytes(0x40 | i, 7_000));
    }
    eng.defrag().unwrap();
    // Allocations that reuse the gaps defrag found.
    for i in 0..6 {
        put(&mut eng, &format!("/q/g{i}"), &bytes(0x60 | i, 40_000));
    }
    let c2 = eng.commit_scope(&["/p/"], "c2", "").unwrap().expect("c2");
    let pinned_here = eng.commit_entries(c2).unwrap().iter().filter(|e| e.pinned_by == Some(c2)).count();
    assert_eq!(pinned_here, 4, "c2 pins the four changed units");
    for i in 0..12u8 {
        let path = format!("/p/f{i:02}");
        let at_c1 = bytes(i, 3_000 + i as usize * 500);
        let at_c2 = if i < 4 { bytes(0x40 | i, 7_000) } else { at_c1.clone() };
        assert_eq!(eng.read_at_commit(c1, &path).unwrap(), at_c1, "{path} at c1");
        assert_eq!(eng.read_at_commit(c2, &path).unwrap(), at_c2, "{path} at c2");
    }
    drop(eng);
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    for i in 0..6u8 {
        assert_eq!(eng.read(&format!("/q/g{i}")).unwrap(), bytes(0x60 | i, 40_000));
    }
}

/// Defrag replaces the forward freelists by the gaps it computes.  It used to
/// add the gaps to the LiveMid list, so a block already free in the
/// CatalogHead list (a superseded catalog or change-set node, released in a
/// batch's reclaim scope) was in both lists and lent twice.
#[test]
fn defrag_does_not_put_a_block_into_two_freelists() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("f.sfs");
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    eng.commit_scope(&["/p/"], "c0", "").unwrap();
    let mut live: Vec<(String, Vec<u8>)> = Vec::new();
    for round in 0..3u8 {
        // A batch: catalog and change-set nodes superseded within it go back
        // to the CatalogHead freelist.
        eng.begin_batch();
        for i in 0..20u8 {
            let path = format!("/p/r{round}/f{i:02}");
            let data = bytes(round * 32 + i, 900 + i as usize * 37);
            put(&mut eng, &path, &data);
            live.push((path, data));
        }
        eng.commit_batch().unwrap();
        assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new(), "round {round}: before defrag");
        eng.defrag().unwrap();
        assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new(), "round {round}: after defrag");
        // Allocations from both freelists after defrag.
        for (i, (path, data)) in live.iter_mut().enumerate().step_by(3) {
            *data = bytes(0xa0 ^ i as u8 ^ round, data.len() + 5_000);
            eng.write(path, 0, data).unwrap();
        }
        eng.commit_scope(&["/p/"], &format!("c{}", round + 1), "").unwrap();
        assert_eq!(eng.layout_conflicts().unwrap(), Vec::<String>::new(), "round {round}: after writes");
        let refs: Vec<(&str, Vec<u8>)> = live.iter().map(|(p, d)| (p.as_str(), d.clone())).collect();
        check(&eng, &refs, &format!("round {round}"));
    }
}
