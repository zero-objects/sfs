//! Commit format `c2` (1.0.0-rc.3): reads at a commit resolve paths through the
//! commit's own entries, so they survive `rename` and `remove`; meta-stream bytes
//! are readable as of a commit.

use std::path::PathBuf;

use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x11; 32];

fn put(eng: &mut Engine, path: &str, data: &[u8]) {
    if eng.read(path).is_err() {
        eng.create_unit(path).expect("create_unit");
    }
    eng.write(path, 0, data).expect("write");
}

#[test]
fn read_at_commit_after_rename() {
    let dir = tempdir().unwrap();
    let mut eng = Engine::create_with_key(&dir.path().join("c.sfs"), KEY).unwrap();
    put(&mut eng, "/a", b"v1");
    let c1 = eng.commit(&["/a"], "c1", "").unwrap();
    eng.rename("/a", "/b").unwrap();
    eng.write("/b", 0, b"v2").unwrap();

    assert_eq!(eng.read_at_commit(c1, "/a").unwrap(), b"v1");
    assert_eq!(eng.read("/b").unwrap(), b"v2");
    assert!(matches!(eng.read_at_commit(c1, "/b"), Err(sfs_core::Error::NotFound(_))));
}

#[test]
fn read_at_commit_after_remove() {
    let dir = tempdir().unwrap();
    let mut eng = Engine::create_with_key(&dir.path().join("c.sfs"), KEY).unwrap();
    put(&mut eng, "/a", b"v1");
    let c1 = eng.commit(&["/a"], "c1", "").unwrap();
    eng.remove("/a").unwrap();

    assert_eq!(eng.read_at_commit(c1, "/a").unwrap(), b"v1");
    assert!(eng.read("/a").is_err());
}

#[test]
fn meta_at_commit() {
    let dir = tempdir().unwrap();
    let mut eng = Engine::create_with_key(&dir.path().join("c.sfs"), KEY).unwrap();
    eng.create_unit_with_meta("/a", b"m1").unwrap();
    eng.write("/a", 0, b"content").unwrap();
    let c1 = eng.commit(&["/a"], "c1", "").unwrap();
    eng.write_meta("/a", b"m2").unwrap();
    let c2 = eng.commit(&["/a"], "c2", "").unwrap();
    eng.write_meta("/a", b"m3").unwrap();

    assert_eq!(eng.read_meta_at_commit(c1, "/a").unwrap().as_deref(), Some(&b"m1"[..]));
    assert_eq!(eng.read_meta_at_commit(c2, "/a").unwrap().as_deref(), Some(&b"m2"[..]));
    assert_eq!(eng.read_meta("/a").unwrap().as_deref(), Some(&b"m3"[..]));
}

#[test]
fn meta_at_commit_survives_defrag_and_reopen() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("c.sfs");
    let (c1, c2) = {
        let mut eng = Engine::create_with_key(&path, KEY).unwrap();
        eng.create_unit_with_meta("/a", b"m1").unwrap();
        eng.write("/a", 0, b"one").unwrap();
        let c1 = eng.commit(&["/a"], "c1", "").unwrap();
        eng.write_meta("/a", b"m2").unwrap();
        eng.write("/a", 0, b"two").unwrap();
        let c2 = eng.commit(&["/a"], "c2", "").unwrap();
        eng.write_meta("/a", b"m3").unwrap();
        eng.checkpoint().unwrap();
        eng.defrag().unwrap();
        (c1, c2)
    };
    let eng = Engine::open_with_key(&path, KEY).unwrap();
    assert_eq!(eng.read_meta_at_commit(c1, "/a").unwrap().as_deref(), Some(&b"m1"[..]));
    assert_eq!(eng.read_meta_at_commit(c2, "/a").unwrap().as_deref(), Some(&b"m2"[..]));
    assert_eq!(eng.read_meta("/a").unwrap().as_deref(), Some(&b"m3"[..]));
    assert_eq!(eng.read_at_commit(c1, "/a").unwrap(), b"one");
    assert_eq!(eng.read_at_commit(c2, "/a").unwrap(), b"two");
}

#[test]
fn commit_entries_lists_paths() {
    let dir = tempdir().unwrap();
    let mut eng = Engine::create_with_key(&dir.path().join("c.sfs"), KEY).unwrap();
    put(&mut eng, "/x", b"x");
    put(&mut eng, "/y", b"y");
    let c = eng.commit(&["/x", "/y"], "c", "").unwrap();

    let commit = eng.load_commit(c).unwrap();
    assert_eq!(commit.paths, vec!["/x".to_string(), "/y".to_string()]);
    let entries = eng.commit_entries(c).unwrap();
    assert_eq!(entries[0].path.as_deref(), Some("/x"));
    assert_eq!(entries.len(), 2);
}

/// Fixture written by 1.0.0-rc.2 (`tests/fixtures/gen_c1`): `/a` = "v1" with
/// meta "m1", one `c1` commit; commitish in `c1_commit.id` (32 hex digits).
#[test]
fn c1_commit_still_reads() {
    let fixtures = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let dir = tempdir().unwrap();
    let path = dir.path().join("c1.sfs");
    std::fs::copy(fixtures.join("c1_commit.sfs"), &path).unwrap();
    let hex = std::fs::read_to_string(fixtures.join("c1_commit.id")).unwrap();
    let hex = hex.trim();
    let mut c = [0u8; 16];
    for (i, b) in c.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }

    let eng = Engine::open_with_key(&path, KEY).unwrap();
    assert_eq!(eng.read_at_commit(c, "/a").unwrap(), b"v1");
    assert_eq!(eng.commit_entries(c).unwrap()[0].path, None);
    assert_eq!(eng.read_meta_at_commit(c, "/a").unwrap().as_deref(), Some(&b"m1"[..]));
}

#[test]
fn unit_versions_match_commit_entries() {
    let dir = tempdir().unwrap();
    let mut eng = Engine::create_with_key(&dir.path().join("c.sfs"), KEY).unwrap();
    assert_eq!(eng.commit_head().unwrap(), None);
    eng.create_unit_with_meta("/a", b"m").unwrap();
    eng.write("/a", 0, b"x").unwrap();
    let before = eng.unit_versions("/a").unwrap();
    let c = eng.commit(&["/a"], "c", "").unwrap();
    let e = &eng.commit_entries(c).unwrap()[0];
    assert_eq!((e.content_ver, e.meta_ver), before);
    assert_eq!(eng.unit_versions("/a").unwrap(), before, "commit does not change versions");
    assert_eq!(eng.commit_head().unwrap(), Some(c));
    eng.write_meta("/a", b"m2").unwrap();
    let after = eng.unit_versions("/a").unwrap();
    assert_eq!(after.0, before.0);
    assert_ne!(after.1, before.1);
}

/// Review W6: reading through a resolved entry does not decode the commit record
/// again (one read per unit stays O(1) in the number of committed units).
#[test]
fn read_entry_skips_commit_record() {
    let dir = tempdir().unwrap();
    let mut eng = Engine::create_with_key(&dir.path().join("c.sfs"), KEY).unwrap();
    let paths: Vec<String> = (0..300).map(|i| format!("/u/{i}")).collect();
    for p in &paths {
        put(&mut eng, p, p.as_bytes());
    }
    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
    let c = eng.commit(&refs, "c", "").unwrap();
    let entries = eng.commit_entries(c).unwrap();
    let e = entries.iter().find(|e| e.path.as_deref() == Some("/u/7")).unwrap();

    eng.reset_backend_read_ops();
    assert_eq!(eng.read_at_commit(c, "/u/7").unwrap(), b"/u/7");
    let by_path = eng.backend_read_ops();
    eng.reset_backend_read_ops();
    assert_eq!(eng.read_entry(c, e).unwrap(), b"/u/7");
    let by_entry = eng.backend_read_ops();
    assert!(by_entry < by_path, "Eintrag {by_entry} Lesezugriffe, Pfad {by_path}");
    assert_eq!(eng.read_meta_entry(e).unwrap(), None);
}
