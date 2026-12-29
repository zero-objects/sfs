//! Scan recovery keeps the eviction tail (and the WAL region) usable.
//!
//! `scan_recover` writes the rebuilt catalogs past the end of the file.  Before
//! the fix the eviction tail stayed below them: open placed `tail_low` above
//! the new catalogs, the tail scan no longer reached the evicted blocks, and
//! every version a commit pinned and a later write overwrote was unreadable
//! ("superseded fragment … not found in tail").
//!
//! Each scenario keeps an oracle (the bytes of every path at every commit,
//! read before the damage) and checks it after recovery, after reopen, after
//! writes that grow the forward region (the tail moves up again) and after
//! defrag.  The tests at the end check the head scan recovery picks when a
//! commit or re-cipher replaced a head by a sibling record.

use std::collections::BTreeMap;

use sfs_core::container::backend::{Backend, BASE_BLOCK};
use sfs_core::container::header::ContainerHeader;
use sfs_core::recovery::scan_recover;
use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x5e; 32];

type Oracle = BTreeMap<[u8; 16], BTreeMap<String, Vec<u8>>>;

fn put(eng: &mut Engine, path: &str, data: &[u8]) {
    if eng.uuid_for_path(path).is_err() {
        eng.create_unit(path).expect("create_unit");
    }
    eng.write(path, 0, data).expect("write");
}

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(31)).collect()
}

/// Commit `paths` with an explicit commit and record their current bytes.
fn commit(eng: &mut Engine, oracle: &mut Oracle, paths: &[&str], title: &str) -> [u8; 16] {
    let c = eng.commit(paths, title, "").expect("commit");
    let snap = paths.iter().map(|p| (p.to_string(), eng.read(p).expect("read"))).collect();
    oracle.insert(c, snap);
    c
}

fn check(eng: &Engine, oracle: &Oracle, when: &str) {
    for (c, snap) in oracle {
        for (path, want) in snap {
            let got = eng
                .read_at_commit(*c, path)
                .unwrap_or_else(|e| panic!("{when}: {path} at commit {c:02x?}: {e:?}"));
            assert!(got == *want, "{when}: {path} at commit {c:02x?}: {} bytes, want {}", got.len(), want.len());
        }
    }
}

/// Three commits over three units; `/p/a` spans several fragments and is
/// overwritten in parts after each commit, `/p/b` is overwritten whole.
fn build(file: &std::path::Path) -> Oracle {
    let mut oracle = Oracle::new();
    let mut eng = Engine::create_with_key(file, KEY).unwrap();
    put(&mut eng, "/p/a", &bytes(1, 40_000));
    put(&mut eng, "/p/b", &bytes(2, 3_000));
    put(&mut eng, "/p/c", &bytes(3, 5_000));
    commit(&mut eng, &mut oracle, &["/p/a", "/p/b", "/p/c"], "c1");
    eng.write("/p/a", 0, &bytes(4, 10_000)).unwrap();
    eng.write("/p/b", 0, &bytes(5, 3_000)).unwrap();
    commit(&mut eng, &mut oracle, &["/p/a", "/p/b", "/p/c"], "c2");
    eng.write("/p/a", 20_000, &bytes(6, 15_000)).unwrap();
    eng.write("/p/b", 0, &bytes(7, 3_000)).unwrap();
    commit(&mut eng, &mut oracle, &["/p/a", "/p/b"], "c3");
    eng.write("/p/a", 0, &bytes(8, 40_000)).unwrap();
    eng.write("/p/c", 0, &bytes(9, 5_000)).unwrap();
    check(&eng, &oracle, "before damage");
    oracle
}

#[derive(Clone, Copy, Debug)]
enum Damage {
    Key,
    Id,
    Both,
}

fn damage(file: &std::path::Path, d: Damage) {
    let h = {
        let b = Backend::open(file).unwrap();
        ContainerHeader::load(&b, Some(&KEY)).unwrap()
    };
    let roots = match d {
        Damage::Key => vec![h.roots.key_root],
        Damage::Id => vec![h.roots.id_root],
        Damage::Both => vec![h.roots.key_root, h.roots.id_root],
    };
    let mut b = Backend::open(file).unwrap();
    for r in roots {
        b.write_at(r, &vec![0u8; 2 * BASE_BLOCK as usize]).unwrap();
    }
    b.flush().unwrap();
}

/// After recovery: reads at every commit, reopen, growth and defrag.
fn check_after_recovery(file: &std::path::Path, oracle: &Oracle, what: &str) {
    {
        let eng = Engine::open_with_key(file, KEY).expect("open after recover");
        check(&eng, oracle, &format!("{what}: after recover"));
    }
    let mut eng = Engine::open_with_key(file, KEY).unwrap();
    check(&eng, oracle, &format!("{what}: reopen"));
    // Grow the forward region well past the runway: the tail moves up again.
    eng.create_unit("/grow").unwrap();
    eng.write("/grow", 0, &bytes(10, 3 << 20)).unwrap();
    check(&eng, oracle, &format!("{what}: after growth"));
    eng.defrag().unwrap();
    check(&eng, oracle, &format!("{what}: after defrag"));
    drop(eng);
    let eng = Engine::open_with_key(file, KEY).unwrap();
    check(&eng, oracle, &format!("{what}: final reopen"));
    assert_eq!(eng.read("/grow").unwrap(), bytes(10, 3 << 20));
}

#[test]
fn pinned_versions_survive_recovery() {
    for d in [Damage::Key, Damage::Id, Damage::Both] {
        let dir = tempdir().unwrap();
        let file = dir.path().join("r.sfs");
        let oracle = build(&file);
        damage(&file, d);
        let report = scan_recover(&file, KEY).expect("scan_recover");
        assert!(report.catalog_rebuilt, "{d:?}: {report:?}");
        assert!(report.evicted_blocks_found > 0, "{d:?}: the scenario evicts: {report:?}");
        check_after_recovery(&file, &oracle, &format!("{d:?}"));
    }
}

/// Recovery twice in a row: the second run must not lose what the first kept.
#[test]
fn pinned_versions_survive_two_recoveries() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("r2.sfs");
    let oracle = build(&file);
    damage(&file, Damage::Both);
    scan_recover(&file, KEY).expect("first scan_recover");
    damage(&file, Damage::Both);
    scan_recover(&file, KEY).expect("second scan_recover");
    check_after_recovery(&file, &oracle, "twice");
}

/// WAL mode: the WAL region sits above the eviction tail at the end of the
/// file.  Recovery must keep both above the rebuilt catalogs; afterwards
/// async writes and a checkpoint still work.
#[test]
fn recovery_with_wal_region() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("w.sfs");
    let oracle = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        eng.enable_wal().unwrap();
        drop(eng);
        let oracle = build_on_existing(&file);
        let mut eng = Engine::open_with_key(&file, KEY).unwrap();
        assert!(eng.wal_mode_active());
        eng.write_async("/p/c", 0, b"async before").unwrap();
        eng.checkpoint().unwrap();
        oracle
    };
    damage(&file, Damage::Both);
    let report = scan_recover(&file, KEY).expect("scan_recover");
    assert!(report.catalog_rebuilt, "{report:?}");
    {
        let b = Backend::open(&file).unwrap();
        let h = ContainerHeader::load(&b, Some(&KEY)).unwrap();
        assert_ne!(h.wal_region_offset, 0, "WAL region kept");
        assert!(h.roots.key_root < h.wal_region_offset && h.roots.id_root < h.wal_region_offset);
        assert!(h.tail_low <= h.wal_region_offset);
    }
    check_after_recovery(&file, &oracle, "wal");
    // Write asynchronously to a new unit.
    let mut eng = Engine::open_with_key(&file, KEY).unwrap();
    assert!(eng.wal_mode_active());
    eng.create_unit("/w").unwrap();
    eng.write_async("/w", 0, b"async after").unwrap();
    eng.checkpoint().unwrap();
    drop(eng);
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.read("/w").unwrap(), b"async after");
    check(&eng, &oracle, "wal: after async write");
}

/// [`build`] on a container that already exists (WAL enabled).
fn build_on_existing(file: &std::path::Path) -> Oracle {
    let mut oracle = Oracle::new();
    let mut eng = Engine::open_with_key(file, KEY).unwrap();
    put(&mut eng, "/p/a", &bytes(1, 40_000));
    put(&mut eng, "/p/b", &bytes(2, 3_000));
    put(&mut eng, "/p/c", &bytes(3, 5_000));
    commit(&mut eng, &mut oracle, &["/p/a", "/p/b", "/p/c"], "c1");
    eng.write("/p/a", 0, &bytes(4, 10_000)).unwrap();
    eng.write("/p/b", 0, &bytes(5, 3_000)).unwrap();
    commit(&mut eng, &mut oracle, &["/p/a", "/p/b"], "c2");
    eng.write("/p/a", 0, &bytes(8, 40_000)).unwrap();
    check(&eng, &oracle, "wal: before damage");
    oracle
}

/// WAL mode without commits: no commit-unit pass runs after the rebuild, so
/// the header `scan_recover` publishes is the one the next open sees.  The
/// rebuilt catalogs must lie below the WAL region: `grow_for` in WAL mode
/// shifts `[tail_low, EOF)` up and hands the vacated bytes to the forward
/// region.
#[test]
fn recovery_with_wal_region_without_commits() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("wn.sfs");
    let paths: Vec<String> = (0..20).map(|i| format!("/q/f{i:02}")).collect();
    {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        eng.enable_wal().unwrap();
        for (i, p) in paths.iter().enumerate() {
            put(&mut eng, p, &bytes(i as u8, 6_000 + i * 100));
        }
    }
    damage(&file, Damage::Id);
    let report = scan_recover(&file, KEY).expect("scan_recover");
    assert!(report.catalog_rebuilt, "{report:?}");
    {
        let b = Backend::open(&file).unwrap();
        let h = ContainerHeader::load(&b, Some(&KEY)).unwrap();
        assert_ne!(h.wal_region_offset, 0, "WAL region kept");
        assert!(
            h.roots.key_root < h.wal_region_offset && h.roots.id_root < h.wal_region_offset,
            "catalogs below the WAL: key {} id {} wal {}",
            h.roots.key_root,
            h.roots.id_root,
            h.wal_region_offset
        );
    }
    let mut eng = Engine::open_with_key(&file, KEY).unwrap();
    for (i, p) in paths.iter().enumerate() {
        assert_eq!(eng.read(p).unwrap(), bytes(i as u8, 6_000 + i * 100), "{p} after recover");
    }
    eng.create_unit("/grow").unwrap();
    eng.write("/grow", 0, &bytes(0x77, 3 << 20)).unwrap();
    drop(eng);
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    for (i, p) in paths.iter().enumerate() {
        assert_eq!(eng.read(p).unwrap(), bytes(i as u8, 6_000 + i * 100), "{p} after growth");
    }
    assert_eq!(eng.read("/grow").unwrap(), bytes(0x77, 3 << 20));
}

// ── Head selection ─────────────────────────────────────────────────
//
// A commit pin and re-cipher replace a unit's head by a sibling record (same
// parent).  Scan recovery took the replaced head for a candidate and chose
// among the candidates by block address; because the allocator reuses freed
// blocks, a record written after the commit lay below the replaced head, so
// recovery made the pre-commit record the head (its fragment blocks were
// overwritten since: the live read failed or returned the committed bytes).

/// Rebuild the id catalog from the scan and check every live path.
fn recover_id_and_check(file: &std::path::Path, key: [u8; 32], live: &[(&str, Vec<u8>)], what: &str) {
    let h = {
        let b = Backend::open(file).unwrap();
        ContainerHeader::load(&b, Some(&key)).unwrap()
    };
    {
        let mut b = Backend::open(file).unwrap();
        b.write_at(h.roots.id_root, &vec![0u8; 2 * BASE_BLOCK as usize]).unwrap();
        b.flush().unwrap();
    }
    let report = scan_recover(file, key).expect("scan_recover");
    assert!(report.catalog_rebuilt, "{what}: {report:?}");
    let eng = Engine::open_with_key(file, key).unwrap();
    for (path, want) in live {
        let got = eng.read(path).unwrap_or_else(|e| panic!("{what}: read {path}: {e:?}"));
        assert!(got == *want, "{what}: {path}: {} bytes, want {}", got.len(), want.len());
    }
}

#[test]
fn recovery_picks_the_head_written_after_a_commit() {
    // 0: commit only; 1: one write after it; 2: two writes; 3: extend + write.
    for case in 0..4 {
        let dir = tempdir().unwrap();
        let file = dir.path().join("h.sfs");
        let want = {
            let mut eng = Engine::create_with_key(&file, KEY).unwrap();
            put(&mut eng, "/s/f", &bytes(1, 18_618));
            eng.write("/s/f", 16_646, &bytes(2, 17_774)).unwrap();
            eng.commit(&["/s/f"], "c", "").unwrap();
            match case {
                1 => eng.write("/s/f", 30_000, &bytes(3, 9_757)).unwrap(),
                2 => {
                    eng.write("/s/f", 30_000, &bytes(3, 9_757)).unwrap();
                    eng.write("/s/f", 0, &bytes(4, 5_000)).unwrap();
                }
                3 => {
                    eng.extend("/s/f", 35_821).unwrap();
                    eng.write("/s/f", 35_821, &bytes(5, 3_936)).unwrap();
                }
                _ => {}
            }
            eng.read("/s/f").unwrap()
        };
        recover_id_and_check(&file, KEY, &[("/s/f", want)], &format!("case {case}"));
    }
}

#[test]
fn recovery_picks_the_head_written_by_recipher() {
    use sfs_core::crypto::{CIPHER_AES256_GCM, CIPHER_XTS_AES256};
    let dir = tempdir().unwrap();
    let file = dir.path().join("rc.sfs");
    let live = {
        let mut eng = Engine::create_with_cipher_and_key(&file, CIPHER_AES256_GCM, KEY).unwrap();
        put(&mut eng, "/s/a", &bytes(6, 40_000));
        put(&mut eng, "/s/b", &bytes(7, 3_000));
        eng.commit(&["/s/a"], "c", "").unwrap();
        eng.write("/s/a", 0, &bytes(8, 20_000)).unwrap();
        eng.recipher(CIPHER_XTS_AES256).unwrap();
        vec![("/s/a", eng.read("/s/a").unwrap()), ("/s/b", eng.read("/s/b").unwrap())]
    };
    recover_id_and_check(&file, KEY, &live, "recipher");
}
