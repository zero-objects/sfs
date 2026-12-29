//! A mount drops the old versions the retention strategy keeps no longer.

use sfs_core::crypto::CIPHER_AES256_GCM;
use sfs_core::retention::scan_eviction_tail;
use sfs_core::version::store::{alt_suites, Engine};
use sfs_mount::adapter::ROOT_INO;
use sfs_mount::attr::{attr_from_unit, encode_meta};
use sfs_mount::FsAdapter;
use std::path::Path;
use tempfile::TempDir;

const KEY: [u8; 32] = [0x42; 32];
const LEN: usize = 24 << 20;

fn content(round: u8) -> Vec<u8> {
    (0..LEN).map(|i| round ^ (i as u8).wrapping_mul(31) ^ (i >> 9) as u8).collect()
}

fn mount(file: &Path) -> FsAdapter {
    let a = FsAdapter::open_with_key(file, 1000, 1000, KEY).unwrap();
    a.ensure_parent_dirs().unwrap();
    a
}

fn overwrite(a: &FsAdapter, round: u8) {
    // Of the versions written in one second only the last stays.
    std::thread::sleep(std::time::Duration::from_millis(1000));
    let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
    let fh = a.open_fh(ino, true, true).unwrap();
    for (i, piece) in content(round).chunks(1 << 20).enumerate() {
        a.write(fh, (i << 20) as u64, piece).unwrap();
    }
    a.fsync(fh).unwrap();
    a.release(fh).unwrap();
}

fn check(a: &FsAdapter, round: u8) {
    let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
    assert!(a.read(ino, 0, LEN as u32 + 1).unwrap() == content(round));
}

/// Whole old contents of the file in the container.
fn held(dir: &TempDir, file: &Path) -> u64 {
    let copy = dir.path().join("copy.sfs");
    std::fs::copy(file, &copy).unwrap();
    let s = sfs_core::inspect::space_stats(&Engine::open_with_key(&copy, KEY).unwrap());
    (s.evicted_bytes - s.reusable_tail_bytes) / LEN as u64
}

#[test]
fn a_mount_uses_the_space_of_old_versions_again() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("c.sfs");
    let mut e = Engine::create_with_cipher_and_key(&file, CIPHER_AES256_GCM, KEY).unwrap();
    e.create_unit("/db").unwrap();
    e.write("/db", 0, &content(0)).unwrap();
    drop(e);
    let len = || std::fs::metadata(&file).unwrap().len();
    let a = mount(&file);
    for round in 1..=4 {
        overwrite(&a, round);
    }
    let full = len();
    assert_eq!(held(&dir, &file), 4);
    // The last hour stays whole.
    a.debug_thin_out(0).unwrap();
    assert_eq!(held(&dir, &file), 4);
    // Nothing came since: the one more look.  Of each hour the versions are
    // from, at most two, one stays.
    a.debug_thin_out(3).unwrap();
    assert!((1..=2).contains(&held(&dir, &file)));
    for round in 5..=6 {
        overwrite(&a, round);
    }
    assert_eq!(len(), full);
    check(&a, 6);
    drop(a);
    check(&mount(&file), 6);
}

/// Before, the first write after a mount gave the old content its own time, and
/// with several in a day nothing was left from the days before.
#[test]
fn content_from_before_the_mount_keeps_its_age() {
    const DAY: i64 = 86_400;
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("c.sfs");
    let now = std::time::UNIX_EPOCH.elapsed().unwrap().as_secs() as i64;
    let mut e = Engine::create_with_cipher_and_key(&file, CIPHER_AES256_GCM, KEY).unwrap();
    e.create_unit("/db").unwrap();
    e.write("/db", 0, &content(0)).unwrap();
    let mut attr = attr_from_unit(None, 0, 1000, 1000);
    (attr.mtime, attr.ctime) = (1, now - 2 * DAY);
    e.write_meta("/db", &encode_meta(&attr, None)).unwrap();
    drop(e);
    let a = mount(&file);
    // Another change comes first.
    let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
    a.setattr(ino, Some(0o600), None, None, None).unwrap();
    for round in 1..=3 {
        overwrite(&a, round);
    }
    a.debug_thin_out(5).unwrap();
    drop(a);
    let e = Engine::open_with_key(&file, KEY).unwrap();
    let (low, end) = sfs_core::inspect::space_stats(&e).tail_region;
    let mut old = scan_eviction_tail(e.backend(), low, end, alt_suites(CIPHER_AES256_GCM)).unwrap();
    old.retain(|b| b.timestamp < now - DAY);
    assert_eq!(old.len(), LEN >> 18);
    assert!(old.iter().all(|b| b.timestamp == now - 2 * DAY));
}

#[test]
fn a_mount_that_changes_nothing_writes_nothing() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("c.sfs");
    let mut e = Engine::create_with_cipher_and_key(&file, CIPHER_AES256_GCM, KEY).unwrap();
    e.create_unit("/db").unwrap();
    for round in 0..5 {
        e.write("/db", 0, &content(round)).unwrap();
    }
    drop(e);
    // The first mount notes that every directory has its own entry.
    drop(mount(&file));
    let before = std::fs::read(&file).unwrap();
    let a = mount(&file);
    check(&a, 4);
    a.debug_thin_out(24).unwrap();
    drop(a);
    assert!(std::fs::read(&file).unwrap() == before);
}
