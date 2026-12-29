//! Commit units without a path, HEAD in the header and the change set without
//! a base key.
//!
//! Covered here:
//!   (a) a commit with one changed unit writes two id-catalog paths, two
//!       records and its entry list, nothing that grows with the other units
//!       (K3);
//!   (b) commit units have no path: nothing under `.sfs/`, HEAD is the header
//!       field, commits load through their commitish after reopen;
//!   (c) after a root-key rotation HEAD and every commit still load, and the
//!       next commit names HEAD as its parent;
//!   (d) after a scan recovery with both catalogs destroyed the commit units
//!       reachable from HEAD are not linked under `.sfs/lost+found/` and stay
//!       readable;
//!   (e) defrag keeps path-less commit units (they are accounted through the
//!       id catalog, #78) and the commits still read after reopen.

use sfs_core::container::backend::{Backend, BASE_BLOCK};
use sfs_core::container::header::ContainerHeader;
use sfs_core::recovery::scan_recover;
use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x33; 32];
const SCOPE: &[&str] = &["/p/"];

fn put(eng: &mut Engine, path: &str, data: &[u8]) {
    if eng.uuid_for_path(path).is_err() {
        eng.create_unit(path).expect("create_unit");
    }
    eng.write(path, 0, data).expect("write");
}

fn hex(u: &[u8; 16]) -> String {
    u.iter().map(|b| format!("{b:02x}")).collect()
}

// ── (a) K3: growth of a commit with one change ──────────────────────────────

#[test]
fn commit_with_one_change_writes_two_catalog_paths_two_records_and_the_list() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("k3.sfs");
    let n = 200;
    {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        eng.debug_seed_uuids(3);
        eng.begin_batch();
        for i in 0..n {
            put(&mut eng, &format!("/p/assets/pack/model_{i:04}.glb"), format!("unit {i}").as_bytes());
        }
        eng.commit_batch().unwrap();
        eng.commit_scope(SCOPE, "c1", "").unwrap().expect("c1");
    }
    let mut eng = Engine::open_with_key(&file, KEY).unwrap();
    eng.debug_seed_uuids(4);
    put(&mut eng, "/p/assets/pack/model_0100.glb", b"changed");
    let unit = eng.uuid_for_path("/p/assets/pack/model_0100.glb").unwrap();
    let unit_depth = eng.debug_id_catalog_depth(&unit).unwrap() as u64;
    let (pairs, hwm) = (eng.debug_catalog_node_pairs(), eng.alloc_live_hwm());

    let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().expect("c2");

    let pairs = eng.debug_catalog_node_pairs() - pairs;
    let growth = eng.alloc_live_hwm() - hwm;
    let commit_depth = eng.debug_id_catalog_depth(&c2).unwrap() as u64;
    let list = eng.load_commit(c2).unwrap().encode().len() as u64;
    eprintln!(
        "commit with 1 change over {n} units: {pairs} node pairs (depth {unit_depth} + {commit_depth}), \
         growth {growth} B, entry list {list} B"
    );
    // Two id-catalog entries: the pinned unit's new record address and the new
    // commit unit.  A new entry that splits a leaf writes that leaf again.
    let paths = unit_depth + commit_depth;
    assert!(
        pairs == paths || pairs == paths + 1,
        "{pairs} node pairs for two entries at depth {unit_depth} and {commit_depth}"
    );
    // Nothing else grows with the number of units: two records and the list.
    let block = BASE_BLOCK as u64;
    let bound = pairs * 2 * block + 2 * block + (list / block + 2) * block;
    assert!(growth <= bound, "commit grew {growth} B, node pairs, records and list are {bound} B");
}

// ── (b) no path, HEAD in the header ─────────────────────────────────────────

#[test]
fn commit_units_have_no_path_and_load_after_reopen() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("b.sfs");
    let (c1, c2) = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        assert_eq!(eng.commit_head().unwrap(), None);
        put(&mut eng, "/p/a", b"a1");
        let c1 = eng.commit_scope(SCOPE, "c1", "").unwrap().expect("c1");
        assert_eq!(eng.header().commit_head, c1);
        put(&mut eng, "/p/a", b"a2");
        let c2 = eng.commit(&["/p/a"], "c2", "explicit").unwrap();
        assert_eq!(eng.header().commit_head, c2);
        (c1, c2)
    };
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert!(eng.list(".sfs/").unwrap().is_empty(), "commit units and HEAD have no path");
    assert_eq!(eng.commit_head().unwrap(), Some(c2));
    assert_eq!(eng.load_commit(c2).unwrap().parents, vec![c1]);
    assert!(eng.load_commit(c1).unwrap().parents.is_empty());
    assert_eq!(eng.read_at_commit(c1, "/p/a").unwrap(), b"a1");
    assert_eq!(eng.read_at_commit(c2, "/p/a").unwrap(), b"a2");
    let listed: Vec<String> = sfs_core::inspect::commits(&eng).unwrap().items.into_iter().map(|c| c.commitish).collect();
    let mut want = vec![hex(&c1), hex(&c2)];
    want.sort();
    assert_eq!(listed, want);
    // A commitish that names a user unit is not a commit.
    let unit = eng.uuid_for_path("/p/a").unwrap();
    assert!(eng.load_commit(unit).is_err());
}

// ── (c) rotation ─────────────────────────────────────────────────────────────

#[test]
fn commits_survive_root_key_rotation() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("c.sfs");
    let new_key = [0x44u8; 32];
    let c1 = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        put(&mut eng, "/p/a", b"a1");
        put(&mut eng, "/p/b", b"b1");
        let c1 = eng.commit_scope(SCOPE, "c1", "").unwrap().expect("c1");
        eng.rotate_root_key(&new_key).unwrap();
        assert_eq!(eng.commit_head().unwrap(), Some(c1));
        assert_eq!(eng.read_at_commit(c1, "/p/a").unwrap(), b"a1");
        c1
    };
    let mut eng = Engine::open_with_key(&file, new_key).unwrap();
    assert_eq!(eng.commit_head().unwrap(), Some(c1));
    assert_eq!(eng.load_commit(c1).unwrap().title, "c1");
    assert!(!eng.change_set_tracked(), "rotation leaves the change set unknown");
    put(&mut eng, "/p/a", b"a2");
    let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().expect("c2");
    assert_eq!(eng.load_commit(c2).unwrap().parents, vec![c1]);
    assert_eq!(eng.read_at_commit(c2, "/p/a").unwrap(), b"a2");
    assert_eq!(eng.read_at_commit(c2, "/p/b").unwrap(), b"b1");
    // The pinned history survives the rotation.
    assert_eq!(eng.read_at_commit(c1, "/p/a").unwrap(), b"a1");
    assert_eq!(eng.read_at_commit(c1, "/p/b").unwrap(), b"b1");
    assert!(eng.change_set_tracked());
}

// ── (d) scan recovery ────────────────────────────────────────────────────────

fn zero(path: &std::path::Path, offset: u64, len: usize) {
    let mut b = Backend::open(path).expect("open for corruption");
    b.write_at(offset, &vec![0u8; len]).expect("write zeros");
    b.flush().expect("flush");
}

#[test]
fn recovery_keeps_commit_units_out_of_lost_and_found() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("d.sfs");
    let (c1, c2) = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        put(&mut eng, "/p/a", b"a1");
        put(&mut eng, "/p/b", b"b1");
        let c1 = eng.commit_scope(SCOPE, "c1", "").unwrap().expect("c1");
        put(&mut eng, "/p/a", b"a2");
        let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().expect("c2");
        (c1, c2)
    };
    // Destroy both copies of both catalog roots.
    let (key_root, id_root) = {
        let b = Backend::open(&file).unwrap();
        let h = ContainerHeader::load(&b, Some(&KEY)).unwrap();
        (h.roots.key_root, h.roots.id_root)
    };
    for root in [key_root, id_root] {
        zero(&file, root, BASE_BLOCK as usize);
        zero(&file, root + BASE_BLOCK as u64, BASE_BLOCK as usize);
    }

    let report = scan_recover(&file, KEY).expect("scan_recover");
    assert!(report.catalog_rebuilt);
    assert_eq!(report.commit_pass_error, None);
    assert_eq!(report.commits_unreadable, 0);
    assert_eq!(report.commit_units_kept, 2, "{report:?}");

    let eng = Engine::open_with_key(&file, KEY).unwrap();
    let lost: Vec<String> = eng.list(".sfs/lost+found/").unwrap();
    for c in [c1, c2] {
        assert!(!lost.contains(&format!(".sfs/lost+found/{}", hex(&c))), "commit {} linked: {lost:?}", hex(&c));
    }
    assert_eq!(eng.commit_head().unwrap(), Some(c2));
    assert_eq!(eng.load_commit(c2).unwrap().parents, vec![c1]);
    assert_eq!(eng.read_at_commit(c2, "/p/a").unwrap(), b"a2");
    assert_eq!(eng.read_at_commit(c2, "/p/b").unwrap(), b"b1");
    assert_eq!(eng.read_at_commit(c1, "/p/b").unwrap(), b"b1");
    // Overwritten after c1: read from the eviction tail, which recovery keeps
    // above the rebuilt catalogs.
    assert_eq!(eng.read_at_commit(c1, "/p/a").unwrap(), b"a1");
    assert!(!eng.change_set_tracked(), "recovery leaves the change set unknown");
}

// ── (e) defrag ───────────────────────────────────────────────────────────────

#[test]
fn defrag_keeps_commit_units() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("e.sfs");
    let (c1, c2) = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        for i in 0..8 {
            put(&mut eng, &format!("/p/f{i}"), &vec![i as u8; 20_000]);
        }
        let c1 = eng.commit_scope(SCOPE, "c1", "").unwrap().expect("c1");
        for i in 0..8 {
            put(&mut eng, &format!("/p/f{i}"), &vec![0x80 | i as u8; 20_000]);
        }
        eng.remove("/p/f7").unwrap();
        let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().expect("c2");
        eng.defrag().unwrap();
        (c1, c2)
    };
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.commit_head().unwrap(), Some(c2));
    assert_eq!(eng.load_commit(c2).unwrap().parents, vec![c1]);
    for i in 0..8u8 {
        let path = format!("/p/f{i}");
        assert_eq!(eng.read_at_commit(c1, &path).unwrap(), vec![i; 20_000], "{path} at c1");
        if i < 7 {
            assert_eq!(eng.read_at_commit(c2, &path).unwrap(), vec![0x80 | i; 20_000], "{path} at c2");
        }
    }
}
