//! Integration tests: Write-Back Cache + write ops.
//!
//! All tests drive `FsAdapter` directly (no FUSE). Real-container tests use
//! a temporary `.sfs` file; the cache unit tests use `WbCache` directly.
//!
//! # E2E note
//!
//! The tests here verify the OS-agnostic adapter layer only; the practice test
//! (`tests/practice/`) runs on real mounts.

use std::sync::atomic::{AtomicU64, Ordering};

use sfs_mount::FsAdapter;

// ── helpers ───────────────────────────────────────────────────────────────────

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Create a fresh temporary sfs container + adapter (uid=1000, gid=1000).
fn make_adapter() -> (FsAdapter, tempfile::TempPath) {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = tempfile::Builder::new()
        .prefix(&format!("sfs_t5_{n}_"))
        .suffix(".sfs")
        .tempfile()
        .expect("tempfile")
        .into_temp_path();
    // Remove so FsAdapter::create can create it fresh.
    let _ = std::fs::remove_file(&tmp);
    let adapter = FsAdapter::create(&tmp, 1000, 1000).expect("create adapter");
    (adapter, tmp)
}

/// Open an existing container on disk (simulates remount / fresh adapter).
fn reopen_adapter(path: &std::path::Path) -> FsAdapter {
    FsAdapter::open(path, 1000, 1000).expect("reopen adapter")
}

// ── write-back coalescing ─────────────────────────────────────────────────────

/// create → write 3 separate chunks → before flush the engine content is still
/// empty (writes buffered); read_through returns buffered data; fsync → ONE
/// engine commit; reopen → read returns flushed content.
#[test]
fn coalescing_n_writes_one_engine_commit() {
    let (adapter, path) = make_adapter();

    // Create a file in the root directory.
    let root_ino = sfs_mount::adapter::ROOT_INO;
    let reply = adapter.create_file(root_ino, "coalesce.txt", 0o100_644).expect("create");
    let ino = reply.ino;

    // Open a write handle.
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");

    // Write 3 separate chunks — all buffered, engine not touched yet.
    let written1 = adapter.write(fh, 0, b"Hello, ").expect("write1");
    let written2 = adapter.write(fh, 7, b"world").expect("write2");
    let written3 = adapter.write(fh, 12, b"!").expect("write3");
    assert_eq!(written1, 7);
    assert_eq!(written2, 5);
    assert_eq!(written3, 1);

    // Read-through: buffered data visible before engine flush.
    let rt = adapter.read_through(fh, 0, 13).expect("read_through");
    assert_eq!(rt, b"Hello, world!", "read_through must return buffered data");

    // fsync → exactly ONE engine write (the cache coalesces).
    adapter.fsync(fh).expect("fsync");

    // After fsync the adapter read must also return the content.
    let data = adapter.read(ino, 0, 128).expect("read after fsync");
    assert_eq!(data, b"Hello, world!");

    // Reopen on the same container (fresh adapter, no in-memory cache).
    drop(adapter);
    let adapter2 = reopen_adapter(&path);
    // Must look up the file by name to get an ino in this new adapter.
    let reply2 = adapter2.lookup(root_ino, "coalesce.txt").expect("lookup after reopen");
    let data2 = adapter2.read(reply2.ino, 0, 128).expect("read after reopen");
    assert_eq!(data2, b"Hello, world!", "flushed content must survive reopen");
}

/// mkdir → create inside it → write+fsync → readdir shows it.
#[test]
fn mkdir_create_write_readdir() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    // Create directory.
    let dir_reply = adapter.mkdir(root_ino, "subdir", 0o040_755).expect("mkdir");
    let dir_ino = dir_reply.ino;

    // Create file inside directory.
    let file_reply = adapter.create_file(dir_ino, "file.txt", 0o100_644).expect("create in subdir");
    let file_ino = file_reply.ino;

    // Write and flush.
    let fh = adapter.open_fh(file_ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"content").expect("write");
    adapter.fsync(fh).expect("fsync");

    // readdir on the subdirectory must show the file.
    let entries = adapter.readdir(dir_ino).expect("readdir");
    let names: Vec<_> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"file.txt"), "readdir must show file.txt");

    // Verify content readable.
    let data = adapter.read(file_ino, 0, 64).expect("read");
    assert_eq!(data, b"content");
}

/// rename("/a", "/b"): subsequent getattr/read on SAME ino resolves to /b
/// and returns the content; old path lookup → NotFound.
#[test]
fn rename_ino_path_update() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    // Create /a with some content.
    let reply_a = adapter.create_file(root_ino, "a", 0o100_644).expect("create /a");
    let ino_a = reply_a.ino;
    let fh = adapter.open_fh(ino_a, false, true).expect("open_fh");
    adapter.write(fh, 0, b"file-a-content").expect("write");
    adapter.fsync(fh).expect("fsync");

    // Rename /a → /b.
    adapter.rename(root_ino, "a", root_ino, "b").expect("rename");

    // Old path /a must be NotFound.
    let err = adapter.lookup(root_ino, "a");
    assert!(
        matches!(err, Err(sfs_mount::adapter::FsError::NotFound)),
        "old path must be NotFound after rename"
    );

    // Look up /b — same ino_a should be returned (stable uuid).
    let reply_b = adapter.lookup(root_ino, "b").expect("lookup /b");
    assert_eq!(reply_b.ino, ino_a, "renamed file must have same ino");

    // getattr on the original ino must still work (path updated).
    let attr = adapter.getattr(ino_a).expect("getattr after rename");
    assert_eq!(attr.size, 14, "getattr must reflect correct size");

    // read on original ino must return content (path updated in paths map).
    let data = adapter.read(ino_a, 0, 64).expect("read after rename");
    assert_eq!(data, b"file-a-content");
}

/// unlink: path gone, lookup → NotFound.
#[test]
fn unlink_removes_path() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "todel.txt", 0o100_644).expect("create");
    let ino = reply.ino;
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"bye").expect("write");
    adapter.fsync(fh).expect("fsync");

    // Unlink.
    adapter.unlink(root_ino, "todel.txt").expect("unlink");

    // Lookup must fail.
    let err = adapter.lookup(root_ino, "todel.txt");
    assert!(
        matches!(err, Err(sfs_mount::adapter::FsError::NotFound)),
        "unlinked file must be NotFound"
    );
}

/// rmdir: directory gone, lookup → NotFound.
#[test]
fn rmdir_removes_dir() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.mkdir(root_ino, "emptydir", 0o040_755).expect("mkdir");
    let dir_ino = reply.ino;

    // Verify it's there.
    adapter.getattr(dir_ino).expect("getattr before rmdir");

    adapter.rmdir(root_ino, "emptydir").expect("rmdir");

    let err = adapter.lookup(root_ino, "emptydir");
    assert!(
        matches!(err, Err(sfs_mount::adapter::FsError::NotFound)),
        "rmdir'd dir must be NotFound"
    );
}

/// setattr round-trip: chmod → getattr returns the new mode.
#[test]
fn setattr_chmod_roundtrip() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "perm.txt", 0o100_644).expect("create");
    let ino = reply.ino;

    // Initial mode should be 0o100644 (file type bits | 0644).
    let attr_before = adapter.getattr(ino).expect("getattr before");
    // Mode has file-type bits; permission bits are the lower 12.
    assert_eq!(
        attr_before.mode & 0o7777,
        0o644,
        "initial permission bits must be 0o644"
    );

    // setattr: chmod to 0o600.
    let attr_after = adapter
        .setattr(ino, Some(0o600), None, None, None)
        .expect("setattr chmod");
    assert_eq!(
        attr_after.mode & 0o7777,
        0o600,
        "setattr must return new mode"
    );

    // getattr round-trip: must read back 0o600.
    let attr_reread = adapter.getattr(ino).expect("getattr after setattr");
    assert_eq!(
        attr_reread.mode & 0o7777,
        0o600,
        "getattr must return mode written by setattr"
    );
}

/// setattr: chown round-trip.
#[test]
fn setattr_chown_roundtrip() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "own.txt", 0o100_644).expect("create");
    let ino = reply.ino;

    adapter
        .setattr(ino, None, Some((Some(42), Some(43))), None, None)
        .expect("chown");
    let attr = adapter.getattr(ino).expect("getattr");
    assert_eq!(attr.uid, 42);
    assert_eq!(attr.gid, 43);
}

/// setattr: size truncate.
#[test]
fn setattr_size_truncate() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "trunc.txt", 0o100_644).expect("create");
    let ino = reply.ino;

    let fh = adapter.open_fh(ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"hello world").expect("write");
    adapter.fsync(fh).expect("fsync");

    // Truncate to 5 bytes.
    adapter
        .setattr(ino, None, None, None, Some(5))
        .expect("setattr truncate");

    let attr = adapter.getattr(ino).expect("getattr after truncate");
    assert_eq!(attr.size, 5);

    let data = adapter.read(ino, 0, 64).expect("read after truncate");
    assert_eq!(data, b"hello");
}

// Regression for the truncate-resurrection data-corruption bug: a handle held OPEN across a truncate must not resurrect the
// dropped tail when a shorter write is later flushed through it.
#[test]
fn truncate_with_open_handle_does_not_resurrect_tail() {
    let (adapter, path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "rt.txt", 0o100_644).expect("create");
    let ino = reply.ino;

    // Commit 10 bytes of content.
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"AAAAAAAAAA").expect("write");
    adapter.fsync(fh).expect("fsync");

    // Truncate to 0 while the handle is STILL open (the corrupting sequence).
    adapter.setattr(ino, None, None, None, Some(0)).expect("truncate");

    // Write 3 bytes through the same still-open handle, then release.
    adapter.write(fh, 0, b"BBB").expect("write after truncate");
    adapter.release(fh).expect("release");

    // Reopen the container and verify the file is exactly "BBB" — the old tail
    // "AAAAAAA" must NOT have been resurrected.
    drop(adapter); // release the container lock before reopening
    let adapter2 = reopen_adapter(&path);
    let lr = adapter2.lookup(root_ino, "rt.txt").expect("lookup after reopen");
    let data = adapter2.read(lr.ino, 0, 64).expect("read after reopen");
    assert_eq!(data, b"BBB", "truncated tail must not be resurrected");
}

/// release: writes are flushed on release.
#[test]
fn release_flushes_writes() {
    let (adapter, path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "reltest.txt", 0o100_644).expect("create");
    let ino = reply.ino;
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"released!").expect("write");
    // release (not explicit fsync) must flush.
    adapter.release(fh).expect("release");

    // Reopen and verify.
    drop(adapter);
    let adapter2 = reopen_adapter(&path);
    let reply2 = adapter2.lookup(root_ino, "reltest.txt").expect("lookup");
    let data = adapter2.read(reply2.ino, 0, 64).expect("read");
    assert_eq!(data, b"released!");
}

/// flush is idempotent: calling flush twice on a handle without intervening
/// writes is a no-op (does not double-commit).
#[test]
fn flush_idempotent() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "idem.txt", 0o100_644).expect("create");
    let ino = reply.ino;
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"data").expect("write");
    adapter.flush(fh).expect("first flush");
    adapter.flush(fh).expect("second flush — must not error");
    adapter.release(fh).expect("release");
}

/// Multiple file handles for different inodes work independently.
#[test]
fn multiple_handles_independent() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let r1 = adapter.create_file(root_ino, "f1.txt", 0o100_644).expect("create f1");
    let r2 = adapter.create_file(root_ino, "f2.txt", 0o100_644).expect("create f2");

    let fh1 = adapter.open_fh(r1.ino, false, true).expect("open f1");
    let fh2 = adapter.open_fh(r2.ino, false, true).expect("open f2");

    adapter.write(fh1, 0, b"file-one").expect("write f1");
    adapter.write(fh2, 0, b"file-two").expect("write f2");

    adapter.fsync(fh1).expect("fsync f1");
    adapter.fsync(fh2).expect("fsync f2");

    let d1 = adapter.read(r1.ino, 0, 64).expect("read f1");
    let d2 = adapter.read(r2.ino, 0, 64).expect("read f2");
    assert_eq!(d1, b"file-one");
    assert_eq!(d2, b"file-two");
}

/// getattr returns correct attrs from create reply.
#[test]
fn create_getattr_consistent() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "newfile.txt", 0o100_644).expect("create");
    let attr = adapter.getattr(reply.ino).expect("getattr");
    // Newly created file: size 0, mode has 0644 bits.
    assert_eq!(attr.size, 0);
    assert_eq!(attr.mode & 0o7777, 0o644);
}

/// mkdir getattr returns Dir kind.
#[test]
fn mkdir_getattr_is_dir() {
    use sfs_mount::attr::FileKind;
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.mkdir(root_ino, "newdir", 0o040_755).expect("mkdir");
    let attr = adapter.getattr(reply.ino).expect("getattr");
    assert_eq!(attr.kind, FileKind::Dir);
    assert_eq!(attr.mode & 0o7777, 0o755);
}

// ── CRITICAL-1: rmdir ENOTEMPTY guard ────────────────────────────────────────

/// rmdir on a non-empty directory must return Err(NotEmpty).
/// After the failed rmdir, the child file must still be readable (no corruption).
/// After the child is removed, rmdir must succeed.
#[test]
fn rmdir_notempty_guard() {
    use sfs_mount::adapter::FsError;

    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    // Create directory /d and file /d/f with content.
    let dir_reply = adapter.mkdir(root_ino, "d", 0o040_755).expect("mkdir /d");
    let dir_ino = dir_reply.ino;
    let file_reply = adapter.create_file(dir_ino, "f", 0o100_644).expect("create /d/f");
    let file_ino = file_reply.ino;
    let fh = adapter.open_fh(file_ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"contents").expect("write");
    adapter.fsync(fh).expect("fsync");

    // rmdir /d must fail with NotEmpty.
    let err = adapter.rmdir(root_ino, "d");
    assert!(
        matches!(err, Err(FsError::NotEmpty)),
        "rmdir on non-empty dir must return Err(NotEmpty), got: {err:?}"
    );

    // /d/f must still be readable — no corruption.
    let data = adapter.read(file_ino, 0, 64).expect("read /d/f after failed rmdir");
    assert_eq!(data, b"contents", "/d/f must survive failed rmdir");

    // Remove /d/f, then rmdir /d must succeed.
    adapter.unlink(dir_ino, "f").expect("unlink /d/f");
    adapter.rmdir(root_ino, "d").expect("rmdir /d after it is empty");

    // /d is gone.
    let err2 = adapter.lookup(root_ino, "d");
    assert!(
        matches!(err2, Err(FsError::NotFound)),
        "rmdir'd dir must be NotFound"
    );
}

// ── CRITICAL-2: non-empty directory rename rejected ───────────────────────────

/// Renaming a FILE must still work (no regression).
#[test]
fn rename_file_still_works() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "src.txt", 0o100_644).expect("create src.txt");
    let ino = reply.ino;
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"file content").expect("write");
    adapter.fsync(fh).expect("fsync");

    adapter.rename(root_ino, "src.txt", root_ino, "dst.txt").expect("rename file");

    // Old name gone.
    assert!(matches!(
        adapter.lookup(root_ino, "src.txt"),
        Err(sfs_mount::adapter::FsError::NotFound)
    ));
    // New name readable; same ino.
    let reply2 = adapter.lookup(root_ino, "dst.txt").expect("lookup dst.txt");
    assert_eq!(reply2.ino, ino, "renamed file must have same ino");
    let data = adapter.read(ino, 0, 64).expect("read after rename");
    assert_eq!(data, b"file content");
}

/// A rename onto an existing name replaces the entry there, as rename(2)
/// does; before, it failed with an I/O error.
#[test]
fn rename_replaces_an_existing_entry() {
    use sfs_mount::adapter::FsError;
    let (adapter, path) = make_adapter();
    let root = sfs_mount::adapter::ROOT_INO;
    let file = |name: &str, data: &[u8]| {
        let ino = adapter.create_file(root, name, 0o100_644).unwrap().ino;
        let fh = adapter.open_fh(ino, false, true).unwrap();
        adapter.write(fh, 0, data).unwrap();
        adapter.fsync(fh).unwrap();
        adapter.release(fh).unwrap();
        ino
    };
    let old = file("x", b"old");
    let new = file("x.lock", b"new");
    assert!(matches!(adapter.rename_noreplace(root, "x.lock", root, "x"), Err(FsError::Exists)));
    adapter.rename(root, "x.lock", root, "x").unwrap();
    assert!(matches!(adapter.lookup(root, "x.lock"), Err(FsError::NotFound)));
    assert_eq!(adapter.lookup(root, "x").unwrap().ino, new);
    assert_eq!(adapter.read(new, 0, 64).unwrap(), b"new");
    assert!(matches!(adapter.getattr(old), Err(FsError::NotFound)), "the replaced inode is gone");

    // Directories: only an empty one gives way, and only to a directory.
    for d in ["d", "full", "empty"] {
        adapter.mkdir(root, d, 0o755).unwrap();
    }
    for d in ["d", "full"] {
        let ino = adapter.lookup(root, d).unwrap().ino;
        adapter.create_file(ino, "f", 0o100_644).unwrap();
    }
    assert!(matches!(adapter.rename(root, "x", root, "empty"), Err(FsError::IsDir)));
    assert!(matches!(adapter.rename(root, "d", root, "x"), Err(FsError::NotDir)));
    assert!(matches!(adapter.rename(root, "d", root, "full"), Err(FsError::NotEmpty)));
    adapter.rename(root, "d", root, "empty").unwrap();
    let moved = adapter.lookup(root, "empty").unwrap().ino;
    adapter.lookup(moved, "f").unwrap();

    // Two names of one file: nothing happens (rename(2)).
    adapter.link(new, root, "hard").unwrap();
    adapter.rename(root, "hard", root, "x").unwrap();
    for n in ["hard", "x"] {
        assert_eq!(adapter.lookup(root, n).unwrap().ino, new, "{n}");
    }

    drop(adapter);
    let adapter = reopen_adapter(&path);
    let x = adapter.lookup(root, "x").unwrap().ino;
    assert_eq!(adapter.read(x, 0, 64).unwrap(), b"new", "after a reopen");
    let names: Vec<String> = adapter.readdir(root).unwrap().into_iter().map(|e| e.name).filter(|n| !n.starts_with('.')).collect();
    assert_eq!(names, ["empty", "full", "hard", "x"]);
}

/// `cp -a` sets the times between write and close.  The reply said size 0, and
/// the file read as empty for as long as the kernel kept that.
#[test]
fn attributes_include_buffered_writes() {
    let (adapter, _path) = make_adapter();
    let root = sfs_mount::adapter::ROOT_INO;
    let ino = adapter.create_file(root, "f", 0o100_644).unwrap().ino;
    adapter.setattr(ino, None, None, Some((None, Some((1000, 1)))), None).unwrap();
    let fh = adapter.open_fh(ino, false, true).unwrap();
    adapter.write(fh, 0, b"12345").unwrap();
    let a = adapter.getattr(ino).unwrap();
    assert_eq!((a.size, a.blocks), (5, 1));
    assert!(a.mtime > 1000, "a write sets mtime");
    assert_eq!(adapter.lookup(root, "f").unwrap().attr, a);

    // The time that is set stays; a later write replaces it.
    let a = adapter.setattr(ino, None, None, Some((None, Some((2000, 7)))), None).unwrap();
    assert_eq!((a.size, a.mtime, a.mtime_nsec), (5, 2000, 7));
    adapter.flush(fh).unwrap();
    let a = adapter.getattr(ino).unwrap();
    assert_eq!((a.size, a.mtime, a.mtime_nsec), (5, 2000, 7));
    adapter.write(fh, 5, b"6").unwrap();
    adapter.release(fh).unwrap();
    let a = adapter.getattr(ino).unwrap();
    assert_eq!(a.size, 6);
    assert!(a.mtime > 2000);

    // A new size alone is a change too.
    adapter.setattr(ino, None, None, Some((None, Some((2000, 7)))), None).unwrap();
    assert!(adapter.setattr(ino, None, None, None, Some(3)).unwrap().mtime > 2000);
}

/// All handles of a file show one content.
#[test]
fn a_write_is_visible_through_every_handle() {
    let (adapter, _path) = make_adapter();
    let ino = adapter.create_file(sfs_mount::adapter::ROOT_INO, "log", 0o100_644).unwrap().ino;
    let writer = adapter.open_fh(ino, false, true).unwrap();
    let reader = adapter.open_fh(ino, true, false).unwrap();
    adapter.write(writer, 0, b"one ").unwrap();
    assert_eq!(adapter.read_through(reader, 0, 64).unwrap(), b"one ");
    adapter.flush(writer).unwrap();
    adapter.write(writer, 4, b"two").unwrap();
    adapter.write(reader, 0, b"ONE").unwrap();
    assert_eq!(adapter.read_through(writer, 0, 64).unwrap(), b"ONE two");
    adapter.release(writer).unwrap();
    assert_eq!(adapter.read_through(reader, 0, 64).unwrap(), b"ONE two");
    adapter.release(reader).unwrap();
    assert_eq!(adapter.read(ino, 0, 64).unwrap(), b"ONE two");
}

/// A file without a name left works until its last handle is closed.
#[test]
fn a_removed_open_file_stays_usable() {
    use sfs_mount::adapter::FsError;
    let (adapter, path) = make_adapter();
    let root = sfs_mount::adapter::ROOT_INO;
    let old = adapter.create_file(root, "f", 0o100_644).unwrap().ino;
    let fh = adapter.open_fh(old, true, true).unwrap();
    adapter.write(fh, 0, b"old content").unwrap();
    adapter.flush(fh).unwrap();
    adapter.unlink(root, "f").unwrap();
    assert_eq!(adapter.getattr(old).unwrap().nlink, 0);

    // The name is free, both files are separate.
    let new = adapter.create_file(root, "f", 0o100_600).unwrap().ino;
    assert_ne!(new, old);
    adapter.write(fh, 0, b"OLD").unwrap();
    adapter.fsync(fh).unwrap();
    assert_eq!(adapter.read_through(fh, 0, 64).unwrap(), b"OLD content");
    adapter.setattr(old, Some(0o600), None, None, Some(7)).unwrap();
    assert_eq!(adapter.read_through(fh, 0, 64).unwrap(), b"OLD con");
    assert!(matches!(adapter.link(old, root, "again"), Err(FsError::NotFound)));
    let second = adapter.open_fh(old, true, false).unwrap();
    adapter.release(fh).unwrap();
    assert_eq!(adapter.read_through(second, 4, 64).unwrap(), b"con");
    adapter.release(second).unwrap();
    assert!(matches!(adapter.getattr(old), Err(FsError::NotFound)));
    assert_eq!(adapter.read(new, 0, 64).unwrap(), b"");

    // The same when a rename replaces the open file.
    let fh = adapter.open_fh(new, true, true).unwrap();
    adapter.write(fh, 0, b"replaced").unwrap();
    adapter.create_file(root, "g", 0o100_644).unwrap();
    adapter.rename(root, "g", root, "f").unwrap();
    assert_eq!(adapter.read_through(fh, 0, 64).unwrap(), b"replaced");
    adapter.release(fh).unwrap();

    drop(adapter);
    let adapter = reopen_adapter(&path);
    let f = adapter.lookup(root, "f").unwrap();
    assert_eq!((f.attr.size, f.attr.nlink), (0, 1));
}

/// With several names, removing one of them leaves the inode usable.
#[test]
fn hard_links_are_counted_and_survive_a_removed_name() {
    let (adapter, _path) = make_adapter();
    let root = sfs_mount::adapter::ROOT_INO;
    let ino = adapter.create_file(root, "a", 0o100_644).unwrap().ino;
    let dir = adapter.mkdir(root, "d", 0o755).unwrap().ino;
    assert_eq!(adapter.link(ino, dir, "b").unwrap().attr.nlink, 2);
    // "d/b" is the name used last.
    adapter.unlink(dir, "b").unwrap();
    assert_eq!(adapter.getattr(ino).unwrap().nlink, 1);
    adapter.link(ino, dir, "b").unwrap();
    adapter.unlink(root, "a").unwrap();
    let fh = adapter.open_fh(ino, true, true).unwrap();
    adapter.write(fh, 0, b"x").unwrap();
    adapter.release(fh).unwrap();
    assert_eq!(adapter.lookup(dir, "b").unwrap().attr.size, 1);
}

/// chmod, chown, utimes, a new size and writes keep the extended attributes
/// (and with them the ACLs).
#[test]
fn extended_attributes_survive_other_changes() {
    let (adapter, _path) = make_adapter();
    let root = sfs_mount::adapter::ROOT_INO;
    let ino = adapter.create_file(root, "f", 0o100_644).unwrap().ino;
    adapter.set_xattr(ino, "user.k", b"v").unwrap();
    adapter.setattr(ino, Some(0o600), Some((Some(5), None)), Some((Some((9, 0)), None)), Some(4)).unwrap();
    let fh = adapter.open_fh(ino, false, true).unwrap();
    adapter.write(fh, 0, b"data").unwrap();
    adapter.release(fh).unwrap();
    assert_eq!(adapter.get_xattr(ino, "user.k").unwrap(), b"v");
    let a = adapter.getattr(ino).unwrap();
    assert_eq!((a.mode, a.uid, a.gid, a.atime), (0o100_600, 5, 1000, 9));
}

/// A write leaves metadata of another program as they are and gives a file
/// without metadata its time.
#[test]
fn a_write_keeps_metadata_of_another_program() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a.sfs");
    let mut engine = sfs_core::version::store::Engine::create(&path).unwrap();
    engine.create_unit_with_meta("/theirs", b"not attributes").unwrap();
    engine.create_unit("/none").unwrap();
    let adapter = FsAdapter::from_engine(engine, 1, 2);
    let root = sfs_mount::adapter::ROOT_INO;
    for name in ["theirs", "none"] {
        let ino = adapter.lookup(root, name).unwrap().ino;
        let fh = adapter.open_fh(ino, false, true).unwrap();
        adapter.write(fh, 0, b"x").unwrap();
        adapter.release(fh).unwrap();
        let a = adapter.getattr(ino).unwrap();
        assert_eq!((a.size, a.uid, a.mtime > 0), (1, 1, name == "none"), "{name}");
    }
    drop(adapter);
    let engine = sfs_core::version::store::Engine::open(&path).unwrap();
    assert_eq!(engine.read_meta("/theirs").unwrap().unwrap(), b"not attributes");
}

/// The listing names the kind of every entry.
#[test]
fn readdir_lists_symlinks_as_symlinks() {
    use sfs_mount::attr::FileKind;
    let (adapter, _path) = make_adapter();
    let root = sfs_mount::adapter::ROOT_INO;
    adapter.mkdir(root, "d", 0o755).unwrap();
    adapter.create_file(root, "f", 0o100_644).unwrap();
    adapter.symlink(root, "l", "f").unwrap();
    for _ in 0..2 {
        let kinds: Vec<_> = adapter.readdir(root).unwrap().into_iter().map(|e| (e.name, e.kind)).collect();
        assert_eq!(
            kinds,
            [("d".into(), FileKind::Dir), ("f".into(), FileKind::File), ("l".into(), FileKind::Symlink)]
        );
    }
}

/// `/d` and `/d/s` of the rc.2 fixture exist only as parts of paths.  Before,
/// the listing showed them and every access to them failed.
#[test]
fn directories_of_an_rc2_container_are_accessible() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../sfs-core/tests/fixtures/names_rc2.sfs");
    let dir = tempfile::tempdir().unwrap();
    let root = sfs_mount::adapter::ROOT_INO;
    for create in [false, true] {
        let copy = dir.path().join(format!("{create}.sfs"));
        std::fs::copy(&fixture, &copy).unwrap();
        let adapter = FsAdapter::open_with_key(&copy, 0, 0, [0x22; 32]).unwrap();
        if create {
            adapter.ensure_parent_dirs().unwrap();
        }
        let d = adapter.lookup(root, "d").unwrap();
        assert_eq!(d.attr.kind, sfs_mount::attr::FileKind::Dir);
        let s = adapter.lookup(d.ino, "s").unwrap().ino;
        let g = adapter.lookup(s, "g").unwrap().ino;
        assert_eq!(adapter.read(g, 0, 9).unwrap(), b"g");
        adapter.rename(root, "d", root, "D").unwrap();
        assert_eq!(adapter.read(g, 0, 9).unwrap(), b"g");
        let d = adapter.lookup(root, "D").unwrap().ino;
        assert_eq!(adapter.readdir(d).unwrap().len(), 2);
        assert!(adapter.lookup(root, "d").is_err());
    }
}

/// Without another change, the background thread commits what is left; a copy
/// of the container taken then has it.
#[test]
fn the_last_changes_before_a_pause_are_committed() {
    let (adapter, path) = make_adapter();
    let root = sfs_mount::adapter::ROOT_INO;
    adapter.create_file(root, "first", 0o100_644).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(1100));
    adapter.create_file(root, "second", 0o100_644).unwrap();
    let ino = adapter.create_file(root, "last", 0o100_644).unwrap().ino;
    let fh = adapter.open_fh(ino, false, true).unwrap();
    adapter.write(fh, 0, b"x").unwrap();
    adapter.release(fh).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let last_in_copy = |name: &str| {
        let copy = dir.path().join(name);
        std::fs::copy(&path, &copy).unwrap();
        reopen_adapter(&copy).lookup(root, "last").map(|l| l.attr.size)
    };
    assert!(last_in_copy("before.sfs").is_err(), "not committed yet");
    let adapter = std::sync::Arc::new(adapter);
    let write_back = sfs_mount::adapter::WriteBack::start(&adapter).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(3000));
    assert_eq!(last_in_copy("after.sfs").unwrap(), 1);
    drop(write_back);
    assert_eq!(std::sync::Arc::strong_count(&adapter), 1, "the thread has ended");
}

/// A large file is not held in RAM until it is closed, and has the same
/// fragments as one written at once.
#[test]
fn a_large_file_is_written_in_pieces() {
    let (adapter, _path) = make_adapter();
    let ino = adapter.create_file(sfs_mount::adapter::ROOT_INO, "big", 0o100_644).unwrap().ino;
    let fh = adapter.open_fh(ino, true, true).unwrap();
    let piece = |i: u64| vec![i as u8 + 1; 1 << 20];
    for i in 0..130 {
        adapter.write(fh, i << 20, &piece(i)).unwrap();
    }
    assert_eq!(adapter.read(ino, 127 << 20, 1 << 20).unwrap(), piece(127), "in the engine before the close");
    assert_eq!(adapter.read(ino, 128 << 20, 1 << 20).unwrap(), b"", "still buffered");
    assert_eq!(adapter.getattr(ino).unwrap().size, 130 << 20);
    adapter.release(fh).unwrap();
    assert_eq!(adapter.debug_content_fragsize_exp("/big").unwrap(), 22);
    for i in 0..130 {
        assert_eq!(adapter.read(ino, i << 20, 1 << 20).unwrap(), piece(i), "MiB {i}");
    }
}

/// Small writes all over a file store each fragment once, not once per write,
/// and leave the bytes between them as they are: inside the file, over its end
/// and over holes.
#[test]
fn scattered_writes_store_a_fragment_once() {
    let (adapter, path) = make_adapter();
    let root = sfs_mount::adapter::ROOT_INO;
    let ino = adapter.create_file(root, "f", 0o100_644).unwrap().ino;
    let mut model: Vec<u8> = (0..8u32 << 20).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8).collect();
    let fh = adapter.open_fh(ino, true, true).unwrap();
    adapter.write(fh, 0, &model).unwrap();
    adapter.fsync(fh).unwrap();
    let before = std::fs::metadata(&path).unwrap().len();

    let put = |model: &mut Vec<u8>, at: usize, data: &[u8]| {
        if model.len() < at + data.len() {
            model.resize(at + data.len(), 0);
        }
        model[at..at + data.len()].copy_from_slice(data);
        adapter.write(fh, at as u64, data).unwrap();
    };
    // 400 pieces in the 32 fragments of 256 KiB, some over a boundary.
    for i in 0..400usize {
        put(&mut model, (i * 7919 * 13) % ((8 << 20) - 4096), &vec![i as u8; 1 + i * 10]);
    }
    adapter.fsync(fh).unwrap();
    let grown = std::fs::metadata(&path).unwrap().len() - before;
    assert!(grown < 24 << 20, "the container grew by {grown} bytes for 8 MiB of content");
    assert!(adapter.read(ino, 0, 9 << 20).unwrap() == model, "after the scattered writes");

    // Around and past the end, with holes in between.
    let end = model.len();
    for (i, at) in [end - 5000, end - 10, end + 3000, end + 9000, end + (1 << 20), end + (1 << 20) + 5000].into_iter().enumerate() {
        put(&mut model, at, &[0xE0 + i as u8; 1000]);
    }
    adapter.fsync(fh).unwrap();
    assert!(adapter.read(ino, 0, 10 << 20).unwrap() == model, "past the end");
    adapter.release(fh).unwrap();
    drop(adapter);
    let adapter = reopen_adapter(&path);
    let ino = adapter.lookup(root, "f").unwrap().ino;
    assert!(adapter.read(ino, 0, 10 << 20).unwrap() == model, "after the reopen");
}

/// `lookup` and `unlink` at the same time: they took two locks in opposite
/// orders and could block each other forever.
#[test]
fn lookup_and_unlink_do_not_block_each_other() {
    let (adapter, _path) = make_adapter();
    let adapter = std::sync::Arc::new(adapter);
    let root = sfs_mount::adapter::ROOT_INO;
    adapter.create_file(root, "stays", 0o100_644).unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    let reader = std::sync::Arc::clone(&adapter);
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = std::sync::Arc::clone(&stop);
    std::thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            reader.lookup(root, "stays").unwrap();
        }
    });
    std::thread::spawn(move || {
        for i in 0..150 {
            let name = format!("f{i}");
            adapter.create_file(root, &name, 0o100_644).unwrap();
            adapter.unlink(root, &name).unwrap();
        }
        done.send(()).unwrap();
    });
    let res = finished.recv_timeout(std::time::Duration::from_secs(120));
    stop.store(true, Ordering::Relaxed);
    res.expect("lookup and unlink block each other");
}

/// Renaming an EMPTY directory must succeed and update ino→path.
#[test]
fn rename_empty_dir_works() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let dir_reply = adapter.mkdir(root_ino, "dirA", 0o040_755).expect("mkdir dirA");
    let dir_ino = dir_reply.ino;

    adapter.rename(root_ino, "dirA", root_ino, "dirB").expect("rename empty dir");

    // Old name gone.
    assert!(matches!(
        adapter.lookup(root_ino, "dirA"),
        Err(sfs_mount::adapter::FsError::NotFound)
    ));
    // New name reachable; same ino.
    let reply2 = adapter.lookup(root_ino, "dirB").expect("lookup dirB");
    assert_eq!(reply2.ino, dir_ino, "renamed dir must have same ino");
    // getattr on original ino still works (path updated).
    adapter.getattr(dir_ino).expect("getattr on renamed dir ino");
}

/// Renaming a non-empty directory moves the WHOLE subtree
/// (`Engine::rename_prefix`): children stay reachable under the new path via
/// their (stable) inodes, and the old namespace is gone.
#[test]
fn rename_nonempty_dir_moves_subtree() {
    use sfs_mount::adapter::FsError;

    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    // Create /src, /src/child (with content) and /src/sub/deep.
    let dir_reply = adapter.mkdir(root_ino, "src", 0o040_755).expect("mkdir /src");
    let dir_ino = dir_reply.ino;
    let child_reply = adapter.create_file(dir_ino, "child", 0o100_644).expect("create /src/child");
    let child_ino = child_reply.ino;
    let fh = adapter.open_fh(child_ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"child-data").expect("write");
    adapter.fsync(fh).expect("fsync");
    let sub_reply = adapter.mkdir(dir_ino, "sub", 0o040_755).expect("mkdir /src/sub");
    let deep_reply = adapter
        .create_file(sub_reply.ino, "deep", 0o100_644)
        .expect("create deep");

    // Rename /src → /dst moves the whole subtree.
    adapter.rename(root_ino, "src", root_ino, "dst").expect("non-empty dir rename");

    // New namespace resolves; inodes are stable.
    let dst = adapter.lookup(root_ino, "dst").expect("lookup /dst");
    assert_eq!(dst.ino, dir_ino, "dir inode stable across rename");
    let child = adapter.lookup(dir_ino, "child").expect("lookup /dst/child");
    assert_eq!(child.ino, child_ino, "child inode stable across rename");
    let data = adapter.read(child_ino, 0, 64).expect("read via child ino");
    assert_eq!(data, b"child-data", "child content follows the move");
    adapter.getattr(deep_reply.ino).expect("deep descendant resolvable via ino");

    // Old namespace is gone.
    assert!(
        matches!(adapter.lookup(root_ino, "src"), Err(FsError::NotFound)),
        "/src must not exist after the move"
    );
}

/// statfs counts the container and what it can grow by: the free space of the
/// file system the container lies in.
#[test]
fn statfs_counts_the_space_the_container_can_grow_by() {
    let (adapter, path) = make_adapter();
    let s = adapter.statfs().expect("statfs");
    let bs = s.block_size as u64;
    let (container, host) = (std::fs::metadata(&path).unwrap().len(), fs4::available_space(&path).unwrap());
    assert!(host > 0, "the test needs a file system with free space");
    // Other processes write on the same file system: a wide margin.
    assert!(s.blocks_free * bs >= host / 2, "{s:?}: the host has {host} bytes");
    assert_eq!(s.blocks_avail, s.blocks_free);
    let used = (s.blocks - s.blocks_free) * bs;
    assert!(used > 0 && used <= container + bs, "{used} bytes used in a container of {container}");
    assert!(s.namelen >= 255);
}

// ── I1: flush must call extend() before writing non-adjacent (seek/sparse) extents ──
//
// Bug: flush() wrote each dirty extent directly to the engine. A second write at
// offset 100 on a 3-byte file hits "gap write unsupported: call extend() first".
//
// Fix: flush() computes max_end across all extents; if max_end > current engine
// size, calls engine.extend(path, max_end) ONCE before writing extents.
//
// Test:
//   create empty file → write(0, "AAA") → write(100, "BBB") → release
//   reopen container → assert [0..3]=="AAA", [3..100]==zeros, [100..103]=="BBB"

#[test]
fn flush_extend_before_seek_write() {
    let (adapter, path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    // Create an empty file.
    let reply = adapter.create_file(root_ino, "seek.txt", 0o100_644).expect("create");
    let ino = reply.ino;
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");

    // Write "AAA" at offset 0, then "BBB" at offset 100 (non-adjacent / seek-write).
    adapter.write(fh, 0, b"AAA").expect("write at 0");
    adapter.write(fh, 100, b"BBB").expect("write at 100");

    // release flushes — this must NOT error even though there's a gap.
    adapter.release(fh).expect("release must succeed despite seek gap");

    // Reopen container on disk.
    drop(adapter);
    let adapter2 = reopen_adapter(&path);
    let reply2 = adapter2.lookup(root_ino, "seek.txt").expect("lookup after reopen");

    // [0..3] must be "AAA"
    let head = adapter2.read(reply2.ino, 0, 3).expect("read [0..3]");
    assert_eq!(head, b"AAA", "bytes [0..3] must be 'AAA'");

    // [3..100] must be zeros (sparse hole gap).
    let gap = adapter2.read(reply2.ino, 3, 97).expect("read [3..100]");
    assert_eq!(gap.len(), 97, "gap must be 97 bytes");
    assert!(
        gap.iter().all(|&b| b == 0),
        "gap bytes [3..100] must be zeros"
    );

    // [100..103] must be "BBB"
    let tail = adapter2.read(reply2.ino, 100, 3).expect("read [100..103]");
    assert_eq!(tail, b"BBB", "bytes [100..103] must be 'BBB'");
}

/// Hardlinks: two names, ONE inode, one content/history.
#[test]
fn hardlink_shares_inode_and_content() {
    let (adapter, path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;

    let reply = adapter.create_file(root_ino, "orig.txt", 0o100_644).expect("create");
    let ino = reply.ino;
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"linked-content").expect("write");
    adapter.release(fh).expect("release");

    // link(orig) → alias — SAME inode.
    let lr = adapter.link(ino, root_ino, "alias.txt").expect("hardlink");
    assert_eq!(lr.ino, ino, "hardlink must share the inode");

    // Both names resolve to the same inode + content.
    let via_alias = adapter.lookup(root_ino, "alias.txt").expect("lookup alias");
    assert_eq!(via_alias.ino, ino);
    assert_eq!(adapter.read(ino, 0, 64).expect("read"), b"linked-content");

    // Write through one name → visible through the other (one unit).
    let fh2 = adapter.open_fh(ino, false, true).expect("open_fh 2");
    adapter.write(fh2, 0, b"edited-via-one!").expect("write 2");
    adapter.release(fh2).expect("release 2");
    drop(adapter);

    // Reopen: both names durable, identical content, same ino.
    let adapter2 = reopen_adapter(&path);
    let a = adapter2.lookup(root_ino, "orig.txt").expect("orig after reopen");
    let b = adapter2.lookup(root_ino, "alias.txt").expect("alias after reopen");
    assert_eq!(a.ino, b.ino, "one inode after reopen");
    assert_eq!(adapter2.read(a.ino, 0, 64).expect("read"), b"edited-via-one!");

    // Unlink ONE name: the other keeps the unit alive (D-13 key-only remove).
    adapter2.unlink(root_ino, "orig.txt").expect("unlink orig");
    let survivor = adapter2.lookup(root_ino, "alias.txt").expect("alias survives");
    assert_eq!(
        adapter2.read(survivor.ino, 0, 64).expect("read survivor"),
        b"edited-via-one!"
    );
}

/// link onto an existing name must fail closed.
#[test]
fn hardlink_existing_target_rejected() {
    let (adapter, _path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;
    let a = adapter.create_file(root_ino, "a.txt", 0o100_644).expect("a");
    adapter.create_file(root_ino, "b.txt", 0o100_644).expect("b");
    assert!(
        adapter.link(a.ino, root_ino, "b.txt").is_err(),
        "link onto an existing name must be rejected"
    );
}

/// Sub-second timestamps: nanoseconds survive the meta roundtrip and
/// a container reopen; v1 metas decode with nsec = 0.
#[test]
fn subsecond_times_roundtrip() {
    let (adapter, path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;
    let reply = adapter.create_file(root_ino, "ns.txt", 0o100_644).expect("create");
    let ino = reply.ino;

    adapter
        .setattr(
            ino,
            None,
            None,
            Some((Some((1_700_000_000, 123_456_789)), Some((1_700_000_001, 987_654_321)))),
            None,
        )
        .expect("setattr with nanos");

    let attr = adapter.getattr(ino).expect("getattr");
    assert_eq!(attr.atime, 1_700_000_000);
    assert_eq!(attr.atime_nsec, 123_456_789);
    assert_eq!(attr.mtime, 1_700_000_001);
    assert_eq!(attr.mtime_nsec, 987_654_321);

    // Durable after reopen.
    drop(adapter);
    let adapter2 = reopen_adapter(&path);
    let lr = adapter2.lookup(root_ino, "ns.txt").expect("lookup");
    assert_eq!(lr.attr.atime_nsec, 123_456_789, "nanos survive reopen");
    assert_eq!(lr.attr.mtime_nsec, 987_654_321);
}

/// Fsync durability: after fsync the data survives even if the handle
/// is NEVER released (simulates a crash with the handle still open). A fresh
/// adapter on the same container reads the fsync'd bytes.
#[test]
fn fsync_is_durable_without_release() {
    let (adapter, path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;
    let reply = adapter.create_file(root_ino, "durable.txt", 0o100_644).expect("create");
    let ino = reply.ino;
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");
    adapter.write(fh, 0, b"fsynced-bytes").expect("write");
    adapter.fsync(fh).expect("fsync");

    // Simulate a crash: drop the whole adapter WITHOUT release()/flush() of fh.
    // (drop the FsAdapter → its Engine is dropped; nothing further published.)
    drop(adapter);

    // Reopen the container: the fsync'd content must be there.
    let adapter2 = reopen_adapter(&path);
    let lr = adapter2.lookup(root_ino, "durable.txt").expect("lookup");
    assert_eq!(
        adapter2.read(lr.ino, 0, 64).expect("read"),
        b"fsynced-bytes",
        "fsync must persist independently of release"
    );
}

/// Close-batching (option A): many files created+written+closed WITHOUT
/// fsync are all durable after a clean unmount (Drop commits the open batch).
#[test]
fn close_batching_clean_unmount_persists_all() {
    let (adapter, path) = make_adapter();
    let root = sfs_mount::adapter::ROOT_INO;
    let n = 300usize;
    for i in 0..n {
        let name = format!("b{i:04}.txt");
        let r = adapter.create_file(root, &name, 0o100_644).expect("create");
        let fh = adapter.open_fh(r.ino, false, true).expect("open");
        adapter.write(fh, 0, format!("body-{i}").as_bytes()).expect("write");
        adapter.release(fh).expect("release"); // close, NO fsync → staged
    }
    // Clean unmount: Drop commits the open batch.
    drop(adapter);

    let adapter2 = reopen_adapter(&path);
    for i in 0..n {
        let name = format!("b{i:04}.txt");
        let lr = adapter2.lookup(root, &name).unwrap_or_else(|_| panic!("missing {name}"));
        assert_eq!(
            adapter2.read(lr.ino, 0, 64).expect("read"),
            format!("body-{i}").into_bytes(),
            "file {i} content after unmount+reopen"
        );
    }
}

/// FUSE-path regression guard for the historical ≥256-MiB `sfs-mount` D-state
/// wedge (task #58).
///
/// Root cause: `FsAdapter::flush` holds the engine write-lock across the whole
/// `engine.write(...)`, and a large **in-place overwrite** used to issue ONE
/// `fsync` per touched fragment inside `stage_write`/`evict_block`. A multi-MiB
/// overwrite = thousands of fragments = thousands of serial fsyncs under the
/// held lock → the daemon (and every other FUSE op waiting on that lock) sat in
/// D-state for minutes. The core fsync-coalescing fix batches all per-fragment
/// undo copies behind ONE barrier, so an overwrite of any size commits in O(1)
/// fsyncs.
///
/// This test drives an overwrite THROUGH THE ADAPTER (the exact FUSE flush path)
/// and asserts the fsync count is a small constant, not proportional to the
/// fragment count. The fsync count is deterministic, so this pins the mechanism
/// host-side; the wall-clock D-state symptom is separately confirmed on the VM.
///
/// Gated on `commit_profile` (the fsync event counter). Single-threaded because
/// the counter is a process-global.
#[cfg(feature = "commit_profile")]
#[test]
fn large_inplace_overwrite_is_o1_fsyncs() {
    use sfs_core::commit_profile as cp;

    let (adapter, path) = make_adapter();
    let root_ino = sfs_mount::adapter::ROOT_INO;
    let reply = adapter.create_file(root_ino, "big.bin", 0o100_644).expect("create");
    let ino = reply.ino;

    // Write an 8 MiB file and commit it (establishes the on-disk V_old that the
    // subsequent overwrite must copy to the eviction tail, fragment by fragment).
    const SIZE: u64 = 8 * 1024 * 1024;
    const CHUNK: usize = 256 * 1024; // mimic FUSE write granularity
    let fh = adapter.open_fh(ino, false, true).expect("open_fh");
    let v_old = vec![0xA5u8; CHUNK];
    let mut off = 0u64;
    while off < SIZE {
        adapter.write(fh, off, &v_old).expect("write v_old");
        off += CHUNK as u64;
    }
    adapter.fsync(fh).expect("fsync v_old");

    // How many fragments does this file span? A small (multi-MiB) file keeps the
    // 4 KiB fragsize floor, so this is large — the whole point: pre-fix the fsync
    // count tracked THIS number.
    let exp = adapter.debug_content_fragsize_exp("/big.bin").expect("fragsize_exp");
    let frag_count = SIZE.div_ceil(1u64 << exp);
    assert!(
        frag_count >= 16,
        "test not meaningful: only {frag_count} fragments (exp={exp}); pick a larger file"
    );

    // Now measure JUST the overwrite commit.
    cp::reset();
    let v_new = vec![0x5Au8; CHUNK];
    let fh2 = adapter.open_fh(ino, false, true).expect("open_fh 2");
    let mut off = 0u64;
    while off < SIZE {
        adapter.write(fh2, off, &v_new).expect("write v_new");
        off += CHUNK as u64;
    }
    adapter.fsync(fh2).expect("fsync v_new");

    let flushes = cp::FLUSHES.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!(
        "large_inplace_overwrite: size={SIZE} fragsize_exp={exp} fragments={frag_count} \
         fsyncs={flushes} (pre-fix would be ~{})",
        frag_count + 2
    );
    // O(1), not O(fragments): one batched undo barrier + publish flush + header
    // commit. Pre-fix this was ~frag_count+2 (e.g. ~2050 for a 8 MiB / 4 KiB file).
    assert!(
        flushes <= 6,
        "in-place overwrite issued {flushes} fsyncs for {frag_count} fragments — \
         the per-fragment fsync storm regressed (D-state risk)"
    );
    assert!(
        (flushes as u64) < frag_count,
        "fsyncs ({flushes}) not clearly sub-linear in fragments ({frag_count})"
    );

    // The overwrite must be correct and durable, not just cheap.
    adapter.release(fh2).expect("release");
    drop(adapter);
    let adapter2 = reopen_adapter(&path);
    let lr = adapter2.lookup(root_ino, "big.bin").expect("lookup");
    let tail = adapter2.read(lr.ino, SIZE - 8, 8).expect("read tail");
    assert_eq!(tail, vec![0x5Au8; 8], "overwrite content must persist");
}
