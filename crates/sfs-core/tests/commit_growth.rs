//! `Engine::commit` growth and staging.
//!
//! A commit rewrites the head record of every unit it pins and points the id
//! catalog at it.  It must not rewrite the key catalog's path → uuid mapping:
//! that copied one CoW node pair (8 KiB) per path byte per unit on every commit,
//! so the growth per commit scaled with the path length.  Steps 2–3b
//! run as one transaction with the allocator reclaim scope (V2).
//!
//! Covered here:
//!   (a) commit and reopen leave reads, reads at a commit and path resolution
//!       unchanged;
//!   (b) a commit writes the same number of catalog node pairs for short and
//!       for long paths;
//!   (c) a crash before the header commit of a commit reads back the state
//!       before it;
//!   (d) a commit inside an open write batch is published with `commit_batch`,
//!       not before;
//!   (e) a commit that fails while staging leaves no open batch behind.

use std::path::Path;

use sfs_core::container::backend::BASE_BLOCK;
use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x11; 32];

fn put(eng: &mut Engine, path: &str, data: &[u8]) {
    if eng.read(path).is_err() {
        eng.create_unit(path).expect("create_unit");
    }
    eng.write(path, 0, data).expect("write");
}

fn content(i: usize, gen: u32) -> Vec<u8> {
    format!("unit-{i}-gen-{gen}").into_bytes()
}

fn commit_all(eng: &mut Engine, paths: &[String], title: &str) -> [u8; 16] {
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    eng.commit(&refs, title, "").expect("commit")
}

// ── (a) Reads, reads at a commit and path resolution ────────────────────────────

#[test]
fn commit_keeps_paths_and_reads_after_reopen() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("a.sfs");
    let paths: Vec<String> = (0..40).map(|i| format!("/assets/pack/model_{i:03}.glb")).collect();

    let (c1, c2, uuids) = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        for (i, p) in paths.iter().enumerate() {
            put(&mut eng, p, &content(i, 1));
        }
        let uuids: Vec<[u8; 16]> = paths.iter().map(|p| eng.uuid_for_path(p).unwrap()).collect();
        let c1 = commit_all(&mut eng, &paths, "c1");
        // The mapping is the same right after the commit (same engine).
        for (p, u) in paths.iter().zip(&uuids) {
            assert_eq!(&eng.uuid_for_path(p).unwrap(), u, "{p}: uuid changed by commit");
        }
        put(&mut eng, &paths[3], &content(3, 2));
        let c2 = commit_all(&mut eng, &paths, "c2");
        (c1, c2, uuids)
    };

    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.commit_head().unwrap(), Some(c2));
    for (i, (p, u)) in paths.iter().zip(&uuids).enumerate() {
        assert_eq!(&eng.uuid_for_path(p).unwrap(), u, "{p}: uuid after reopen");
        let gen = if i == 3 { 2 } else { 1 };
        assert_eq!(eng.read(p).unwrap(), content(i, gen), "{p}: head content");
        assert_eq!(eng.read_at_commit(c1, p).unwrap(), content(i, 1), "{p}: content at c1");
        assert_eq!(eng.read_at_commit(c2, p).unwrap(), content(i, gen), "{p}: content at c2");
    }
    let entries = eng.commit_entries(c2).unwrap();
    assert_eq!(entries.len(), paths.len());
}

#[test]
fn commit_with_a_path_listed_twice() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("dup.sfs");
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    put(&mut eng, "/a", b"one");
    put(&mut eng, "/b", b"two");
    let c = eng.commit(&["/a", "/b", "/a"], "dup", "").unwrap();
    drop(eng);

    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.read_at_commit(c, "/a").unwrap(), b"one");
    assert_eq!(eng.read_at_commit(c, "/b").unwrap(), b"two");
    assert_eq!(eng.commit_entries(c).unwrap().len(), 3);
}

// ── (b) Growth per commit does not depend on the path length ────────────────────

/// What the SECOND commit over `n` unchanged units wrote, whose paths are
/// `prefix` + a 4-digit index.  The UUIDs are the same for every `prefix`, so
/// the id catalogs have the same shape (the directory is made here: that of
/// one created for a path depends on the path).
struct CommitCost {
    /// Catalog node pairs (id and key catalog).
    pairs: u64,
    /// Growth of the live high-water mark in bytes.
    growth: u64,
    /// Length of the commit object in bytes.
    list: u64,
}

fn second_commit_cost(file: &Path, prefix: &str, n: usize) -> CommitCost {
    let mut eng = Engine::create_with_key(file, KEY).unwrap();
    eng.debug_seed_uuids(18);
    eng.mkdir(prefix.trim_end_matches('/')).unwrap();
    let paths: Vec<String> = (0..n).map(|i| format!("{prefix}{i:04}")).collect();
    for (i, p) in paths.iter().enumerate() {
        put(&mut eng, p, &content(i, 1));
    }
    commit_all(&mut eng, &paths, "c1");
    let (pairs, hwm) = (eng.debug_catalog_node_pairs(), eng.alloc_live_hwm());
    let c2 = commit_all(&mut eng, &paths, "c2");
    CommitCost {
        pairs: eng.debug_catalog_node_pairs() - pairs,
        growth: eng.alloc_live_hwm() - hwm,
        list: eng.load_commit(c2).unwrap().encode().len() as u64,
    }
}

#[test]
fn commit_growth_does_not_scale_with_path_length() {
    let dir = tempdir().unwrap();
    let n = 64;
    let short = second_commit_cost(&dir.path().join("short.sfs"), "/s/", n);
    let long_prefix = format!("/{}/", "x".repeat(100));
    let long = second_commit_cost(&dir.path().join("long.sfs"), &long_prefix, n);
    for (name, c) in [("short", &short), ("long", &long)] {
        eprintln!(
            "one commit over {n} units, {name} paths: {} node pairs, growth {} B, commit object {} B",
            c.pairs, c.growth, c.list
        );
    }
    // Rewriting the path → uuid mapping wrote one node pair per path byte and
    // unit.  The id catalog does not know the paths.
    assert!(short.pairs > 0);
    assert_eq!(short.pairs, long.pairs, "node pairs per commit depend on the path length");
    // Besides node pairs (two blocks): one record per unit, the commit unit's
    // record and the commit object, which lists the paths.
    let block = BASE_BLOCK as u64;
    for c in [&short, &long] {
        let bound = c.pairs * 2 * block + (n as u64 + 1) * block + (c.list / block + 2) * block;
        assert!(c.growth <= bound, "commit grew {} B, node pairs, records and list are {bound} B", c.growth);
    }
}

// ── (c) Crash before the header commit ──────────────────────────────────────────

#[test]
fn crash_before_commit_header_reads_back_previous_state() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("crash.sfs");
    let paths: Vec<String> = (0..50).map(|i| format!("/deep/shared/prefix/unit_{i:03}")).collect();

    let c1 = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        for (i, p) in paths.iter().enumerate() {
            put(&mut eng, p, &content(i, 1));
        }
        commit_all(&mut eng, &paths, "c1")
    };

    // A second commit whose header flip never happens.  The seam opens the
    // reclaim scope; the commit stages pins, its commit unit and HEAD inside it.
    let c2 = {
        let mut eng = Engine::open_with_key(&file, KEY).unwrap();
        let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
        eng.transaction_simulate_crash_before_commit(|e| e.commit(&refs, "c2", ""))
            .expect("staged commit")
    };
    assert_ne!(c1, c2);

    let mut eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.commit_head().unwrap(), Some(c1), "HEAD must still name c1");
    assert!(eng.load_commit(c2).is_err(), "the crashed commit must not exist");
    for (i, p) in paths.iter().enumerate() {
        assert_eq!(eng.read(p).unwrap(), content(i, 1));
        assert_eq!(eng.read_at_commit(c1, p).unwrap(), content(i, 1));
    }
    // The container is still usable: a new commit works and reads back.
    put(&mut eng, &paths[0], &content(0, 2));
    let c3 = commit_all(&mut eng, &paths, "c3");
    drop(eng);
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.commit_head().unwrap(), Some(c3));
    assert_eq!(eng.read_at_commit(c3, &paths[0]).unwrap(), content(0, 2));
    assert_eq!(eng.read_at_commit(c1, &paths[0]).unwrap(), content(0, 1));
}

// ── K4: a commit that fails while staging leaves no open batch ──────────────────

#[test]
fn failed_commit_restores_batch_state() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("ro.sfs");
    let paths: Vec<String> = (0..8).map(|i| format!("/ro/u{i}")).collect();
    let c1 = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        for (i, p) in paths.iter().enumerate() {
            put(&mut eng, p, &content(i, 1));
        }
        commit_all(&mut eng, &paths, "c1")
    };

    // Read-only: step 1 (reads) succeeds, step 2's first record write is
    // refused by the backend.
    let mut eng = Engine::open_read_only(&file, KEY).unwrap();
    assert!(!eng.batch_active());
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    assert!(eng.commit(&refs, "c2", "").is_err(), "commit on a read-only engine must fail");
    assert!(!eng.batch_active(), "a failed commit must not leave suppress_commit set");
    drop(eng);

    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.commit_head().unwrap(), Some(c1));
}

// ── (d) Commit inside an open write batch ───────────────────────────────────────

#[test]
fn commit_inside_batch_is_published_by_commit_batch() {
    let dir = tempdir().unwrap();
    let paths: Vec<String> = (0..20).map(|i| format!("/batch/u{i:02}")).collect();

    // Batch dropped without `commit_batch`: nothing of it is published.
    let lost = dir.path().join("lost.sfs");
    {
        let mut eng = Engine::create_with_key(&lost, KEY).unwrap();
        for (i, p) in paths.iter().enumerate() {
            put(&mut eng, p, &content(i, 1));
        }
        eng.begin_batch();
        let _c = commit_all(&mut eng, &paths, "in-batch");
        assert!(eng.batch_active(), "commit must not close the open batch");
    }
    {
        let eng = Engine::open_with_key(&lost, KEY).unwrap();
        assert_eq!(eng.commit_head().unwrap(), None, "unpublished batch must leave no commit");
    }

    // Same, closed with `commit_batch`: the commit is there after reopen.
    let kept = dir.path().join("kept.sfs");
    let c = {
        let mut eng = Engine::create_with_key(&kept, KEY).unwrap();
        for (i, p) in paths.iter().enumerate() {
            put(&mut eng, p, &content(i, 1));
        }
        eng.begin_batch();
        let c = commit_all(&mut eng, &paths, "in-batch");
        eng.commit_batch().unwrap();
        assert!(!eng.batch_active());
        c
    };
    let eng = Engine::open_with_key(&kept, KEY).unwrap();
    assert_eq!(eng.commit_head().unwrap(), Some(c));
    for (i, p) in paths.iter().enumerate() {
        assert_eq!(eng.read_at_commit(c, p).unwrap(), content(i, 1));
    }
}
