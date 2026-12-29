//! Keyspace-API (D-13): create / mkdir / list / rename / remove.
//!
//! Test levels:
//!   Unit:   inline in catalog/trie.rs (var-length keys, prefix-key, scan).
//!   Wireup: here — list/rename/remove over the real Engine; CoW atomicity.
//!   E2E:    here — create/write/rename/read-through-new-path, drop+reopen.
//!   The mount surface is tested in `sfs-mount`.

use sfs_core::version::store::Engine;
use tempfile::TempDir;

fn new_engine(dir: &TempDir, name: &str) -> Engine {
    Engine::create(&dir.path().join(name)).expect("engine create")
}

// ── Wireup: list returns sorted descendants of a prefix ─────────────────────────

#[test]
fn wireup_list_prefix_sorted_recursive() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "list.sfs");

    eng.create_unit("/foo/b").expect("foo/b");
    eng.mkdir("/foo/a").expect("foo/a");
    eng.create_unit("/foo/a/deep").expect("foo/a/deep");
    eng.create_unit("/bar").expect("bar");

    // list("/foo/") is recursive and sorted.
    let under_foo = eng.list("/foo/").expect("list /foo/");
    assert_eq!(
        under_foo,
        vec![
            "/foo/a".to_string(),
            "/foo/a/deep".to_string(),
            "/foo/b".to_string(),
        ],
        "list must be sorted + recursive, descendants only"
    );

    // list("/") sees everything, the directory created for the paths too.
    let all = eng.list("/").expect("list /");
    assert_eq!(
        all,
        vec![
            "/bar".to_string(),
            "/foo".to_string(),
            "/foo/a".to_string(),
            "/foo/a/deep".to_string(),
            "/foo/b".to_string(),
        ]
    );
}

// ── Wireup: mkdir creates a meta-only unit (no content) ─────────────────────────

#[test]
fn wireup_mkdir_is_meta_only_unit() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "mkdir.sfs");

    let uuid = eng.mkdir("/dir").expect("mkdir");
    assert_eq!(eng.uuid_for_path("/dir").expect("resolve"), uuid);

    // A directory has no content stream → read_at returns empty (not an error).
    let got = eng.read_at("/dir", 0, 4096).expect("read_at dir");
    assert!(got.is_empty(), "meta-only unit has no content");

    // It appears in listings.
    assert_eq!(eng.list("/").expect("list"), vec!["/dir".to_string()]);
}

// ── Wireup: duplicate create / mkdir is rejected ────────────────────────────────

#[test]
fn wireup_duplicate_path_rejected() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "dup.sfs");
    eng.create_unit("/x").expect("create x");
    assert!(eng.create_unit("/x").is_err(), "duplicate create must error");
    assert!(eng.mkdir("/x").is_err(), "mkdir over existing must error");
}

// ── Wireup: rename moves the path-key, uuid unchanged ───────────────────────────

#[test]
fn wireup_rename_preserves_uuid() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "rename.sfs");

    let uuid = eng.create_unit("/old").expect("create");
    eng.rename("/old", "/new").expect("rename");

    assert_eq!(
        eng.uuid_for_path("/new").expect("resolve new"),
        uuid,
        "uuid must follow the rename"
    );
    assert!(eng.uuid_for_path("/old").is_err(), "/old must be gone");

    // Rename errors: missing source, existing target.
    assert!(eng.rename("/missing", "/whatever").is_err());
    eng.create_unit("/a").expect("a");
    eng.create_unit("/b").expect("b");
    assert!(eng.rename("/a", "/b").is_err(), "target exists → error");
}

// ── Wireup: remove unlinks the path (lookup → NotFound) ─────────────────────────

#[test]
fn wireup_remove_unlinks_path() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "remove.sfs");

    eng.create_unit("/gone").expect("create");
    eng.remove("/gone").expect("remove");
    assert!(eng.uuid_for_path("/gone").is_err(), "path must be unfindable");
    assert!(eng.remove("/gone").is_err(), "removing twice → NotFound");
}

// ── Wireup: CoW atomicity — old header root resolves OLD path until commit ───────

#[test]
fn wireup_rename_is_cow_atomic() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "cow.sfs");

    let uuid = eng.create_unit("/old").expect("create");
    let key_root_before = eng.header().roots.key_root;

    eng.rename("/old", "/new").expect("rename");
    let key_root_after = eng.header().roots.key_root;

    // The rename produced a NEW key_root (copy-on-write) — the publish point
    // moved. Until that commit the old root still named "/old"; we prove the old
    // root is intact + distinct by reconstructing a KeyCatalog over it.
    assert_ne!(
        key_root_before, key_root_after,
        "rename must publish a new key_root (CoW)"
    );

    use sfs_core::catalog::KeyCatalog;
    // PHASE1_KEY is 0x42 × 32; use the same constant so we can reconstruct the
    // in-memory KeyCatalog from the old snapshot root without going through Engine.
    const PHASE1_KEY: [u8; 32] = [0x42u8; 32];
    let cipher = eng.header().cipher;
    let old_kc = KeyCatalog::open(key_root_before, cipher, &PHASE1_KEY);
    assert_eq!(
        old_kc.get_path(eng.backend(), b"/old").expect("old root /old"),
        Some(uuid),
        "the OLD header root still resolves /old (atomic publish)"
    );
    assert_eq!(
        old_kc.get_path(eng.backend(), b"/new").expect("old root /new"),
        None,
        "the OLD root never saw /new"
    );
}

// ── E2E: create / write / rename / read-through-new-path, drop + reopen ──────────

#[test]
fn e2e_rename_follows_history_and_survives_reopen() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("e2e.sfs");
    let content = b"the quick brown fox jumps over the lazy dog".to_vec();

    {
        let mut eng = Engine::create(&path).expect("create");
        eng.mkdir("/a").expect("/a");
        eng.create_unit("/a/b").expect("/a/b");
        eng.create_unit("/c").expect("/c");
        eng.write("/a/b", 0, &content).expect("write /a/b");

        // list correctness.
        assert_eq!(
            eng.list("/").expect("list /"),
            vec!["/a".to_string(), "/a/b".to_string(), "/c".to_string()]
        );
        assert_eq!(
            eng.list("/a/").expect("list /a/"),
            vec!["/a/b".to_string()]
        );

        // rename /a/b -> /a/z: content follows the uuid.
        eng.rename("/a/b", "/a/z").expect("rename");
        let read_back = eng.read_at("/a/z", 0, content.len()).expect("read /a/z");
        assert_eq!(read_back, content, "content must follow the rename (uuid)");
        assert!(eng.read_at("/a/b", 0, 8).is_err(), "/a/b must be NotFound");
    }

    // Drop + reopen: listing + content intact.
    {
        let eng = Engine::open(&path).expect("reopen");
        assert_eq!(
            eng.list("/").expect("list /"),
            vec!["/a".to_string(), "/a/z".to_string(), "/c".to_string()],
            "rename + listing must survive reopen"
        );
        let read_back = eng.read_at("/a/z", 0, content.len()).expect("read after reopen");
        assert_eq!(read_back, content, "content intact after reopen");
    }
}

// ── E2E: two distinct paths resolve to distinct uuids/content (no cross-talk) ────

#[test]
fn e2e_distinct_paths_no_crosstalk() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "distinct.sfs");

    let u1 = eng.create_unit("/one").expect("/one");
    let u2 = eng.create_unit("/two").expect("/two");
    assert_ne!(u1, u2);

    eng.write("/one", 0, b"AAAA").expect("write one");
    eng.write("/two", 0, b"BBBBBB").expect("write two");

    assert_eq!(eng.uuid_for_path("/one").expect("u1"), u1);
    assert_eq!(eng.uuid_for_path("/two").expect("u2"), u2);
    assert_eq!(eng.read_at("/one", 0, 64).expect("r1"), b"AAAA");
    assert_eq!(eng.read_at("/two", 0, 64).expect("r2"), b"BBBBBB");
}

// ═══════════════════════════════════════════════════════════════════════════════
// One-level list_dir tests (D2-4)
// ═══════════════════════════════════════════════════════════════════════════════

use sfs_core::version::store::DirEntry;

/// Helper: build a DirEntry for a plain file (is_dir=false, uuid=Some).
fn file_entry(name: &str, uuid: sfs_core::catalog::trie::Uuid) -> DirEntry {
    DirEntry { name: name.to_string(), is_dir: false, uuid: Some(uuid) }
}

/// Helper: build a DirEntry for a directory with a known uuid (e.g. mkdir'd).
fn dir_entry_with_uuid(name: &str, uuid: sfs_core::catalog::trie::Uuid) -> DirEntry {
    DirEntry { name: name.to_string(), is_dir: true, uuid: Some(uuid) }
}

// ── Wireup: list_dir returns immediate children only ──────────────────────────

#[test]
fn wireup_list_dir_immediate_children() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "listdir.sfs");

    // Create a file directly under /a
    let uuid_b = eng.create_unit("/a/b").expect("/a/b");
    // Create a deeper path: /a and /a/c become directories
    eng.create_unit("/a/c/d").expect("/a/c/d");
    // Create a meta-only dir /a/empty
    let uuid_empty = eng.mkdir("/a/empty").expect("/a/empty");
    // Create a top-level file /e
    let uuid_e = eng.create_unit("/e").expect("/e");
    let uuid_a = eng.uuid_for_path("/a").expect("/a");
    let uuid_c = eng.uuid_for_path("/a/c").expect("/a/c");
    assert!(eng.create_unit("/a").is_err(), "no file under the name of a directory");

    // list_dir("/a/") → immediate children of /a
    let result = eng.list_dir("/a/").expect("list_dir /a/");
    // Expected: b (file), c (created dir), empty (meta-only dir), sorted
    assert_eq!(
        result,
        vec![
            file_entry("b", uuid_b),
            dir_entry_with_uuid("c", uuid_c),
            dir_entry_with_uuid("empty", uuid_empty),
        ],
        "list_dir(/a/) must return immediate children: b(file), c(dir), empty(dir)"
    );

    // list_dir("/") → immediate children of root
    let result_root = eng.list_dir("/").expect("list_dir /");
    assert_eq!(
        result_root,
        vec![
            dir_entry_with_uuid("a", uuid_a),
            file_entry("e", uuid_e),
        ],
        "list_dir(/) must return a(dir, has deeper children) and e(file)"
    );
}

// ── Wireup: list_dir on non-existent prefix returns empty ─────────────────────

#[test]
fn wireup_list_dir_nonexistent_prefix_empty() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "listdir_empty.sfs");

    eng.create_unit("/x/y").expect("x/y");

    let result = eng.list_dir("/nope/").expect("list_dir nonexistent");
    assert!(result.is_empty(), "non-existent prefix must return empty vec");
}

// ── Wireup: list_dir deduplicates segments from multiple descendants ──────────

#[test]
fn wireup_list_dir_dedup_segments() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "listdir_dedup.sfs");

    let uuid_1 = eng.create_unit("/x/1").expect("x/1");
    let uuid_2 = eng.create_unit("/x/2").expect("x/2");
    let uuid_3 = eng.create_unit("/x/3").expect("x/3");

    let result = eng.list_dir("/x/").expect("list_dir /x/");
    // Must have exactly 1, 2, 3 — no duplicates, no /x itself
    let names: Vec<_> = result.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec!["1", "2", "3"], "exactly one entry per name");
    assert!(result.iter().all(|e| !e.is_dir), "all are files (no deeper children)");
    assert_eq!(result[0].uuid, Some(uuid_1), "entry '1' uuid must match");
    assert_eq!(result[1].uuid, Some(uuid_2), "entry '2' uuid must match");
    assert_eq!(result[2].uuid, Some(uuid_3), "entry '3' uuid must match");
}

// ── Wireup: mkdir (meta-only) unit appears as dir in list_dir ────────────────

#[test]
fn wireup_list_dir_mkdir_appears_as_dir() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "listdir_mkdir.sfs");

    let uuid_dir = eng.mkdir("/mydir").expect("mkdir /mydir");

    let result = eng.list_dir("/").expect("list_dir /");
    assert_eq!(
        result,
        vec![dir_entry_with_uuid("mydir", uuid_dir)],
        "meta-only (mkdir) unit must appear as is_dir=true in list_dir"
    );
}

// ── Wireup: a name is a file or a directory ───────────────────────────────────

/// Nothing is created below a file.
#[test]
fn wireup_nothing_is_created_below_a_file() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "listdir_mixed.sfs");

    let uuid_a = eng.create_unit("/a").expect("/a");
    assert!(eng.create_unit("/a/b").is_err());
    assert!(eng.mkdir("/a/b/c").is_err());

    assert_eq!(eng.list_dir("/").expect("list_dir /"), vec![file_entry("a", uuid_a)]);
    assert_eq!(eng.list("/").expect("list /"), vec!["/a".to_string()]);
}

// ── Wireup: list_dir returns correct is_dir for mixed dir/file siblings ──────

#[test]
fn wireup_list_dir_mixed_siblings() {
    // /a/b/d exists → /a/b is a directory, created for the path.
    // /a/c is a plain file leaf registered directly.
    // list_dir("/a/") must return both: b(is_dir=true) and c(is_dir=false).
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "listdir_mixed_siblings.sfs");

    eng.create_unit("/a/b/d").expect("/a/b/d");
    let uuid_c = eng.create_unit("/a/c").expect("/a/c");
    let uuid_b = eng.uuid_for_path("/a/b").expect("/a/b");

    let result = eng.list_dir("/a/").expect("list_dir /a/");
    assert_eq!(
        result,
        vec![
            dir_entry_with_uuid("b", uuid_b),
            file_entry("c", uuid_c),
        ],
        "b is a directory, c a plain file"
    );
}

// ── rename_prefix (directory move, D-13 O(n)) ────────────────────────────────

#[test]
fn rename_prefix_moves_subtree_atomically() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "prefix_rename.sfs");

    eng.mkdir("/a").expect("a");
    eng.create_unit("/a/x").expect("a/x");
    eng.create_unit("/a/deep/y").expect("a/deep/y");
    eng.create_unit("/ab").expect("ab (prefix trap)");
    eng.write("/a/x", 0, b"content-x").expect("write");

    let moved = eng.rename_prefix("/a", "/z").expect("rename_prefix");
    assert_eq!(moved, 4, "exactly /a, /a/x, /a/deep, /a/deep/y move");

    // New namespace resolves; content follows the uuid.
    assert_eq!(eng.read("/z/x").expect("read moved"), b"content-x");
    assert!(eng.uuid_for_path("/z").is_ok());
    assert!(eng.uuid_for_path("/z/deep/y").is_ok());
    // Old namespace is gone.
    assert!(eng.read("/a/x").is_err());
    assert!(eng.uuid_for_path("/a").is_err());
    // Byte-prefix trap: /ab is NOT a descendant of /a and must survive.
    assert!(eng.uuid_for_path("/ab").is_ok(), "/ab must not be captured by /a");
}

#[test]
fn rename_prefix_survives_reopen() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("prefix_reopen.sfs");
    {
        let mut eng = Engine::create(&path).expect("create");
        eng.create_unit("/dir/f").expect("f");
        eng.write("/dir/f", 0, b"data").expect("write");
        eng.rename_prefix("/dir", "/moved").expect("rename_prefix");
    }
    let eng = Engine::open(&path).expect("reopen");
    assert_eq!(eng.read("/moved/f").expect("read"), b"data");
    assert!(eng.read("/dir/f").is_err());
}

#[test]
fn rename_prefix_validations_fail_closed() {
    let dir = TempDir::new().expect("tempdir");
    let mut eng = new_engine(&dir, "prefix_valid.sfs");
    eng.create_unit("/a/x").expect("a/x");
    eng.create_unit("/taken").expect("taken");

    // Self-capture.
    assert!(eng.rename_prefix("/a", "/a").is_err(), "new == old");
    assert!(eng.rename_prefix("/a", "/a/b").is_err(), "new inside old");
    // Missing source.
    assert!(eng.rename_prefix("/absent", "/b").is_err());
    // Occupied target (exact).
    assert!(eng.rename_prefix("/a", "/taken").is_err());
    // Occupied target (descendant).
    eng.create_unit("/t2/child").expect("t2/child");
    assert!(eng.rename_prefix("/a", "/t2").is_err());
    // Nothing was mutated by the failed attempts.
    assert!(eng.uuid_for_path("/a/x").is_ok());
}

/// A directory sfs created for a path keeps its unit when it is renamed.  A
/// new entry under the old path gets another directory: before, it took the
/// renamed one for a removed one, and that got the old name again.
#[test]
fn a_new_entry_under_the_old_path_of_a_renamed_directory() {
    let dir = TempDir::new().expect("tempdir");
    let path = dir.path().join("renamed_dir.sfs");
    let mut eng = Engine::create(&path).expect("create");
    eng.create_unit("/t/one").expect("/t/one");
    let first = eng.uuid_for_path("/t").expect("/t");

    let mut dirs = vec![first];
    for (to, file) in [("/v", "/t/two"), ("/w", "/t/three")] {
        eng.rename_prefix("/t", to).expect("rename_prefix");
        eng.create_unit(file).expect("create under the old path");
        let t = eng.uuid_for_path("/t").expect("/t");
        assert!(!dirs.contains(&t), "another directory");
        dirs.push(t);
    }

    let check = |eng: &Engine, when: &str| {
        for (p, u) in ["/v", "/w", "/t"].iter().zip(&dirs) {
            assert_eq!(eng.uuid_for_path(p).unwrap(), *u, "{when}: {p}");
            let names = eng.binding_of(*u).unwrap().unwrap().names;
            assert_eq!(names.len(), 1, "{when}: {p}");
            assert_eq!(names[0].name, p.as_bytes()[1..], "{when}: the record of {p} has its name");
        }
        assert_eq!(eng.list("/").unwrap(), ["/t", "/t/three", "/v", "/v/one", "/w", "/w/two"], "{when}");
    };
    check(&eng, "in the session");
    drop(eng);
    let mut eng = Engine::open(&path).expect("reopen");
    check(&eng, "reopened");

    // A removed one comes back as the same unit.
    eng.remove("/t/three").unwrap();
    eng.remove("/t").unwrap();
    eng.create_unit("/t/four").unwrap();
    assert_eq!(eng.uuid_for_path("/t").unwrap(), dirs[2]);
}

/// `list_files` is `list` without the directories: made with an entry, made
/// empty, left empty, and with a name that sorts between one and its entries.
/// An entry of a commit is told by its uuid, also after a rename.
#[test]
fn list_files_leaves_out_directories() {
    let dir = TempDir::new().unwrap();
    let mut e = new_engine(&dir, "files.sfs");
    for f in ["/a", "/d/x", "/d/sub/y", "/d b", "/gone/z", ".sfs/peers/7"] {
        e.create_unit(f).unwrap();
    }
    e.write("/d/x", 0, b"x").unwrap();
    e.mkdir("/empty").unwrap();
    e.remove("/gone/z").unwrap();
    assert_eq!(e.list("/").unwrap(), ["/a", "/d", "/d b", "/d/sub", "/d/sub/y", "/d/x", "/empty", "/gone"]);
    assert_eq!(e.list_files("/").unwrap(), ["/a", "/d b", "/d/sub/y", "/d/x"]);
    assert_eq!(e.list_files("/d/").unwrap(), ["/d/sub/y", "/d/x"]);
    assert_eq!(e.list_files("/empty").unwrap(), Vec::<String>::new());
    let commit = e.commit_scope(&["/"], "one", "").unwrap().unwrap();
    e.rename("/d/x", "/moved").unwrap();
    let mut files: Vec<String> = Vec::new();
    for entry in e.commit_entries(commit).unwrap() {
        if !e.is_dir_unit(&entry.uuid).unwrap() {
            files.push(entry.path.unwrap());
        }
    }
    files.sort();
    assert_eq!(files, ["/a", "/d b", "/d/sub/y", "/d/x"]);
    assert!(e.is_dir_unit(&[9; 16]).is_err());
}
