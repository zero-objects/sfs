//! Commits whose record holds only what differs from the list of their parent:
//! what a long history costs, and what goes on with it.

use sfs_core::version::store::{Engine, GcOptions};
use sfs_core::{inspect, Error};
use std::path::Path;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x2a; 32];
const NOW: i64 = 1_800_000_000;

fn name(i: usize) -> String {
    format!("/project/src/module{:02}/file{i:04}.txt", i / 40)
}

/// A container with `n` small units and a commit over them.
fn filled(file: &Path, n: usize) -> (Engine, [u8; 16]) {
    let mut e = Engine::create_with_key(file, KEY).unwrap();
    e.transaction(|e| {
        for i in 0..n {
            e.create_unit(&name(i))?;
            e.write(&name(i), 0, format!("unit {i}").as_bytes())?;
        }
        Ok(())
    })
    .unwrap();
    let c = e.commit_scope(&["/"], "first", "").unwrap().unwrap();
    (e, c)
}

fn set(e: &mut Engine, path: &str, data: &str) {
    e.truncate(path, 0).unwrap();
    e.write(path, 0, data.as_bytes()).unwrap();
}

#[test]
fn a_long_history_takes_what_changed() {
    let dir = tempdir().unwrap();
    let n = 1500;
    let (mut e, first) = filled(&dir.path().join("a.sfs"), n);
    let list = e.load_commit(first).unwrap().encode().len() as u64;
    // The directories are units too.
    let listed = e.commit_entries(first).unwrap().len();
    assert!(listed > n);
    e.gc(NOW, &GcOptions::default()).unwrap();
    let before = e.container_len();
    let mut commits = vec![first];
    let count = 200;
    for i in 1..=count {
        set(&mut e, &name(i * 7 % n), &format!("change {i}"));
        commits.push(e.commit_scope(&["/"], &format!("c{i}"), "").unwrap().unwrap());
    }
    e.gc(NOW, &GcOptions::default()).unwrap();
    let per_commit = (e.container_len() - before) / count as u64;
    eprintln!("{per_commit} bytes per commit with one change, a list of {n} units has {list}");
    // With a list in every commit it was more than `list`.
    assert!(per_commit < list / 5, "{per_commit} bytes per commit, a list has {list}");
    let depths: Vec<u8> = commits.iter().map(|&c| e.debug_commit_depth(c).unwrap()).collect();
    assert_eq!(depths[..3], [0, 1, 2]);
    assert!(depths[1..].contains(&0), "a full list comes again: {depths:?}");
    drop(e);

    let e = Engine::open_with_key(&dir.path().join("a.sfs"), KEY).unwrap();
    for i in [1, 2, 50, 111, count] {
        let entries = e.commit_entries(commits[i]).unwrap();
        assert_eq!(entries.len(), listed);
        assert!(entries.windows(2).all(|w| w[0].path < w[1].path), "in the order of the paths");
        assert_eq!(e.read_at_commit(commits[i], &name(i * 7 % n)).unwrap(), format!("change {i}").as_bytes());
        // Changed in the next one, and not at all.
        let later = (i + 1) * 7 % n;
        assert_eq!(e.read_at_commit(commits[i], &name(later)).unwrap(), format!("unit {later}").as_bytes());
        assert_eq!(e.read_at_commit(commits[i], &name(1)).unwrap(), b"unit 1");
        assert!(matches!(e.read_at_commit(commits[i], "/none"), Err(Error::NotFound(_))));
    }
    let l = inspect::commits(&e).unwrap();
    assert_eq!((l.items.len(), l.unreadable.len()), (count + 1, 0));
}

/// Renamed and removed units, a unit whose path is taken by another one, and
/// `gc`, which keeps what only an earlier record of the chain names.
#[test]
fn every_commit_keeps_its_own_list() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("b.sfs");
    let (mut e, c0) = filled(&file, 200);
    e.write_meta(&name(3), b"meta one").unwrap();
    let c1 = e.commit_scope(&["/"], "meta", "").unwrap().unwrap();
    e.write_meta(&name(3), b"meta two").unwrap();
    e.rename(&name(5), "/project/moved").unwrap();
    e.remove(&name(6)).unwrap();
    let c2 = e.commit_scope(&["/"], "names", "").unwrap().unwrap();
    e.create_unit(&name(6)).unwrap();
    e.write(&name(6), 0, b"another unit").unwrap();
    e.remove("/project/moved").unwrap();
    e.write_meta(&name(3), b"meta three").unwrap();
    let c3 = e.commit_scope(&["/"], "again", "").unwrap().unwrap();
    assert!(e.debug_commit_depth(c1).unwrap() > 0 && e.debug_commit_depth(c2).unwrap() > 0);

    // `/project`, `/project/src` and five modules.
    let dirs = 7;
    let check = |e: &Engine| {
        for (c, n) in [(c0, 200), (c1, 200), (c2, 199), (c3, 199)] {
            assert_eq!(e.commit_entries(c).unwrap().len(), n + dirs);
        }
        for (c, meta) in [(c1, "meta one"), (c2, "meta two"), (c3, "meta three")] {
            assert_eq!(e.read_meta_at_commit(c, &name(3)).unwrap().unwrap(), meta.as_bytes());
        }
        assert_eq!(e.read_at_commit(c1, &name(5)).unwrap(), b"unit 5");
        assert_eq!(e.read_at_commit(c2, "/project/moved").unwrap(), b"unit 5");
        assert_eq!(e.read_at_commit(c1, &name(6)).unwrap(), b"unit 6");
        assert_eq!(e.read_at_commit(c3, &name(6)).unwrap(), b"another unit");
        for (c, path) in [(c1, "/project/moved".into()), (c2, name(5)), (c2, name(6)), (c3, "/project/moved".into())] {
            assert!(matches!(e.read_at_commit(c, &path), Err(Error::NotFound(_))), "{path}");
        }
    };
    check(&e);
    let all = GcOptions { keep_removed: Some(0), forget_removed: Some(0), ..GcOptions::default() };
    let report = e.gc(NOW, &all).unwrap();
    assert_eq!(report.units_forgotten, 0, "the commits name them");
    check(&e);
    drop(e);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    check(&e);
    // A new key for everything, and another scope.
    e.rotate_root_key(&[0x31; 32]).unwrap();
    check(&e);
    let c4 = e.commit_scope(&["/project/src/module00"], "part", "").unwrap().unwrap();
    assert_eq!(e.debug_commit_depth(c4).unwrap(), 0, "not relative to a list of another scope");
    assert_eq!(e.commit_entries(c4).unwrap().len(), 39 + 1);
    let c5 = e.commit_scope(&["/"], "all", "").unwrap().unwrap();
    assert_eq!((e.debug_commit_depth(c5).unwrap(), e.commit_entries(c5).unwrap().len()), (0, 199 + dirs));
    check(&e);
}
