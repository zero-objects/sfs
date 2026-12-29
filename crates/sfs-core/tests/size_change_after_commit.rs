//! `truncate` and `extend` after a commit.
//!
//! A commit names a unit's content by its version (`max(unit_map)`).  Before
//! the fix a size change either kept the version (truncate on a fragment
//! boundary, extend), so a read at the commit returned the new length and
//! `commit_scope` saw no change, or re-sealed the last fragment without moving
//! the pinned block to the tail (truncate inside a fragment), so the committed
//! version was unreadable.
//!
//! Each case: write, commit, change the size, then the committed bytes must
//! read back unchanged (also after reopen and defrag), the version must have
//! changed, and the next `commit_scope` must record the new bytes.

use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x6b; 32];
const SCOPE: &[&str] = &["/s/"];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ 0x5a).collect()
}

#[derive(Clone, Copy, Debug)]
enum Op {
    Truncate(u64),
    Extend(u64),
}

fn apply(eng: &mut Engine, path: &str, op: Op) {
    match op {
        Op::Truncate(n) => eng.truncate(path, n).unwrap(),
        Op::Extend(n) => eng.extend(path, n).unwrap(),
    }
}

fn expected(before: &[u8], op: Op) -> Vec<u8> {
    let mut v = before.to_vec();
    match op {
        Op::Truncate(n) => v.truncate(n as usize),
        Op::Extend(n) => v.resize(n as usize, 0),
    }
    v
}

/// One case with an explicit commit (`explicit`) or `commit_scope`.
fn run(size: usize, op: Op, explicit: bool) {
    let what = format!("{size} B, {op:?}, explicit {explicit}");
    let dir = tempdir().unwrap();
    let file = dir.path().join("s.sfs");
    let before = bytes(size as u8, size);
    let after = expected(&before, op);
    let (c1, c2) = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        eng.create_unit("/s/f").unwrap();
        if size > 0 {
            eng.write("/s/f", 0, &before).unwrap();
        }
        let c1 = if explicit {
            eng.commit(&["/s/f"], "c1", "").unwrap()
        } else {
            eng.commit_scope(SCOPE, "c1", "").unwrap().expect("c1")
        };
        let v1 = eng.unit_versions("/s/f").unwrap().0;
        apply(&mut eng, "/s/f", op);
        let v2 = eng.unit_versions("/s/f").unwrap().0;
        assert_ne!(v1, v2, "{what}: the content version must change with the size");
        assert_eq!(eng.read("/s/f").unwrap(), after, "{what}: live read");
        assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), before, "{what}: c1 after the change");
        let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap();
        let c2 = c2.unwrap_or_else(|| panic!("{what}: commit_scope saw no change"));
        assert_eq!(eng.read_at_commit(c2, "/s/f").unwrap(), after, "{what}: c2");
        // Overwrite once more, so c2's version is superseded as well.
        if !after.is_empty() {
            eng.write("/s/f", 0, &bytes(0xee, after.len().min(5000))).unwrap();
        }
        (c1, c2)
    };
    let mut eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), before, "{what}: c1 after reopen");
    assert_eq!(eng.read_at_commit(c2, "/s/f").unwrap(), after, "{what}: c2 after reopen");
    eng.defrag().unwrap();
    assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), before, "{what}: c1 after defrag");
    assert_eq!(eng.read_at_commit(c2, "/s/f").unwrap(), after, "{what}: c2 after defrag");
}

#[test]
fn truncate_after_commit_keeps_the_committed_version() {
    // 34420 B: three 16 KiB fragments, the last one partial.
    for op in [Op::Truncate(30_000), Op::Truncate(16_384), Op::Truncate(20_000), Op::Truncate(1), Op::Truncate(0)] {
        for explicit in [true, false] {
            run(34_420, op, explicit);
        }
    }
    // One fragment (exp 12) and a large stream (exp 18).
    run(3_000, Op::Truncate(1_000), false);
    run(600_000, Op::Truncate(262_144), false);
    run(600_000, Op::Truncate(300_001), true);
}

#[test]
fn extend_after_commit_keeps_the_committed_version() {
    for op in [Op::Extend(35_821), Op::Extend(49_152), Op::Extend(70_000), Op::Extend(1 << 20)] {
        for explicit in [true, false] {
            run(34_420, op, explicit);
        }
    }
    run(16_384, Op::Extend(20_000), false);
    run(100, Op::Extend(4_096), true);
}

/// A unit committed empty (content version 0) and then extended: before the
/// fix every fragment was a hole of version 0, so the version stayed 0 and
/// `commit_scope` never recorded the new size.
#[test]
fn extend_of_an_empty_unit_after_commit_is_a_change() {
    run(0, Op::Extend(1_000), false);
    run(0, Op::Extend(300_000), true);
}

/// Truncate to a smaller size and extend again: the cut bytes must not come
/// back, and both commits read their own bytes.
#[test]
fn truncate_then_extend_reads_zeros_and_both_commits() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("te.sfs");
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    eng.create_unit("/s/f").unwrap();
    let full = bytes(3, 34_420);
    eng.write("/s/f", 0, &full).unwrap();
    let c1 = eng.commit_scope(SCOPE, "c1", "").unwrap().unwrap();
    eng.truncate("/s/f", 16_384).unwrap();
    let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().unwrap();
    eng.extend("/s/f", 34_420).unwrap();
    let c3 = eng.commit_scope(SCOPE, "c3", "").unwrap().unwrap();
    let mut grown = full[..16_384].to_vec();
    grown.resize(34_420, 0);
    assert_eq!(eng.read("/s/f").unwrap(), grown);
    assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), full);
    assert_eq!(eng.read_at_commit(c2, "/s/f").unwrap(), &full[..16_384]);
    assert_eq!(eng.read_at_commit(c3, "/s/f").unwrap(), grown);
}

/// Truncate drops fragments a commit pins, a later extend puts holes
/// (version 0) at their indexes.  The lookup "newest entry at or below the
/// commit's version" found the hole and the read at the commit returned zeros
/// for those fragments instead of the pinned bytes (found by
/// scenario_model_extended, seed 10).
#[test]
fn extend_over_dropped_pinned_fragments_keeps_the_commit() {
    for (size, cut, grow) in [(15_834usize, 9_824u64, 23_652u64), (34_420, 16_384, 70_000), (600_000, 262_144, 900_000)] {
        let what = format!("{size} -> {cut} -> {grow}");
        let dir = tempdir().unwrap();
        let file = dir.path().join("h.sfs");
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        eng.create_unit("/s/f").unwrap();
        let full = bytes(9, size);
        eng.write("/s/f", 0, &full).unwrap();
        let c1 = eng.commit(&["/s/f"], "c1", "").unwrap();
        eng.truncate("/s/f", cut).unwrap();
        let c2 = eng.commit(&["/s/f"], "c2", "").unwrap();
        eng.extend("/s/f", grow).unwrap();
        let mut grown = full[..cut as usize].to_vec();
        grown.resize(grow as usize, 0);
        assert_eq!(eng.read("/s/f").unwrap(), grown, "{what}: live");
        assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), full, "{what}: c1");
        assert_eq!(eng.read_at_commit(c2, "/s/f").unwrap(), &full[..cut as usize], "{what}: c2");
        drop(eng);
        let mut eng = Engine::open_with_key(&file, KEY).unwrap();
        eng.defrag().unwrap();
        assert_eq!(eng.read_at_commit(c1, "/s/f").unwrap(), full, "{what}: c1 after defrag");
    }
}
