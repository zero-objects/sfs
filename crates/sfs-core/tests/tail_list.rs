//! The list a session leaves describes the eviction tail as well: the next open
//! does not read the old versions, and a crash of the next session is taken back
//! as before.

use std::path::Path;

use sfs_core::container::backend::{Backend, BASE_BLOCK};
use sfs_core::container::header::ContainerHeader;
use sfs_core::crypto::CIPHER_NONE;
use sfs_core::retention::EvictionStrategy;
use sfs_core::version::store::{Engine, GcOptions};
use tempfile::tempdir;

const KEY: [u8; 32] = [0x42; 32];
const BLOCK: u64 = BASE_BLOCK as u64;
const FILE: usize = 600_000;
const T: i64 = 1_800_000_000;

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(31) ^ (i >> 9) as u8).collect()
}

/// Two files with 12 versions each, a second apart; the older ones of the first file
/// are dropped, so the tail has gaps.
fn container(file: &Path) {
    let mut e = Engine::create_with_key(file, KEY).unwrap();
    for path in ["/a", "/b"] {
        e.create_unit(path).unwrap();
    }
    for i in 0..12u8 {
        e.write_with_timestamp("/a", 0, &bytes(i, FILE), T + i64::from(i)).unwrap();
        e.write_with_timestamp("/b", 0, &bytes(0x80 + i, FILE), T + 7_000 + i64::from(i)).unwrap();
    }
    let report = e.evict_with_strategy(T + 7_020, EvictionStrategy::Horizon { keep: 3_600 }).unwrap();
    assert!(report.dropped > 0 && report.kept > 0, "{report:?}");
}

fn frontier(file: &Path) -> u64 {
    ContainerHeader::load(&Backend::open(file).unwrap(), Some(&KEY)).unwrap().frontier
}

/// The first block of the list; and erased.
fn list(file: &Path, erase: bool) -> Vec<u8> {
    let at = frontier(file);
    let mut b = Backend::open(file).unwrap();
    let mut block = vec![0u8; BLOCK as usize];
    b.read_at(at, &mut block).unwrap();
    if erase {
        b.write_at(at, &vec![0u8; BLOCK as usize]).unwrap();
    }
    block
}

/// Old versions, their free gaps, and where the tail begins.
fn tail(e: &Engine) -> (u64, u64, u64) {
    let s = sfs_core::inspect::space_stats(e);
    (s.evicted_bytes, s.reusable_tail_bytes, s.tail_region.0)
}

fn versions(e: &Engine) -> Vec<Vec<u8>> {
    let mut all = Vec::new();
    for path in ["/a", "/b"] {
        for (version, _) in e.history_with_commits(path).unwrap() {
            all.extend(e.checkout(path, version));
        }
    }
    all
}

/// The same tail with the list and without; with it nothing of the tail is read.
#[test]
fn an_open_after_a_clean_end_does_not_read_the_tail() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    container(&file);
    assert!(list(&file, false).starts_with(b"sfsl\0f2\0"));
    let with = Engine::open_with_key(&file, KEY).unwrap();
    let (reads, listed, old) = (with.backend_read_ops(), tail(&with), versions(&with));
    drop(with);
    let read_only = Engine::open_read_only(&file, KEY).unwrap();
    assert_eq!((tail(&read_only), versions(&read_only) == old), (listed, true));
    drop(read_only);

    list(&file, true);
    let without = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!((tail(&without), versions(&without) == old), (listed, true));
    assert!(listed.1 > 0, "gaps in the tail");
    assert!(old.len() > 12, "{} versions", old.len());
    assert!(without.backend_read_ops() > reads, "{reads} reads with the list");
}

/// A session that begins with a list and crashes after it has overwritten a file in
/// place: the undo images lie in the gaps of the tail the list names, and nothing
/// was written over the list itself yet.
#[test]
fn a_crash_after_an_open_with_a_list_is_taken_back() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    container(&file);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    let before = (e.read("/a").unwrap(), e.read("/b").unwrap());
    let copy = dir.path().join("crashed.sfs");
    e.write_simulate_crash_after_n_inplace("/a", 0, &bytes(0x40, FILE), 1).unwrap_err();
    std::fs::copy(&file, &copy).unwrap();
    std::mem::forget(e);
    assert!(!list(&copy, false).starts_with(b"sfsl"), "the list is still there");
    let e = Engine::open_with_key(&copy, KEY).unwrap();
    assert!(e.read("/a").unwrap() == before.0 && e.read("/b").unwrap() == before.1, "the committed state");
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

/// Only reading leaves the list and every other byte alone.
#[test]
fn reading_does_not_erase_the_list() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    container(&file);
    let image = std::fs::read(&file).unwrap();
    for _ in 0..2 {
        let e = Engine::open_with_key(&file, KEY).unwrap();
        e.read("/a").unwrap();
        drop(e);
        assert!(std::fs::read(&file).unwrap() == image);
    }
}

/// What was taken over from a list can be released: by the strategy, and by a new key.
#[test]
fn blocks_from_a_list_are_released() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    container(&file);
    let evicted = dir.path().join("e.sfs");
    std::fs::copy(&file, &evicted).unwrap();
    let mut e = Engine::open_with_key(&evicted, KEY).unwrap();
    let (held, free, _) = tail(&e);
    let report = e.evict_with_strategy(T + 7_005, EvictionStrategy::Horizon { keep: 0 }).unwrap();
    assert!(report.dropped > 0 && report.kept > 0, "{report:?}");
    let (held_after, free_after, _) = tail(&e);
    assert_eq!((held_after, free_after), (held, free + report.bytes_reclaimed));
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
    drop(e);
    let e = Engine::open_with_key(&evicted, KEY).unwrap();
    assert_eq!(tail(&e).0 - tail(&e).1, held - free_after, "in use after the next open");
    drop(e);

    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    e.rotate_root_key(&[9; 32]).unwrap();
    let (held, free, _) = tail(&e);
    assert_eq!(held, free, "the versions under the old key");
}

/// A tail that moves up because the file grows, before anybody knows its blocks.
#[test]
fn a_tail_from_a_list_moves() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    container(&file);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    let old = versions(&e);
    let low = tail(&e).2;
    let room = low - e.alloc_live_hwm();
    e.create_unit("/c").unwrap();
    e.write("/c", 0, &bytes(1, room as usize + 100_000)).unwrap();
    assert!(tail(&e).2 > low, "the tail did not move");
    assert!(versions(&e) == old);
    let (held, free, _) = tail(&e);
    let report = e.evict_with_strategy(T + 90_000, EvictionStrategy::Horizon { keep: 1 }).unwrap();
    assert_eq!((report.kept, held - free), (0, report.bytes_reclaimed));
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

/// After `gc` the file is as short as it gets, and the list still has its place.
#[test]
fn gc_leaves_room_for_the_list() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    container(&file);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    e.gc(T + 7_020, &GcOptions { strategy: Some(EvictionStrategy::KeepAll), ..GcOptions::default() }).unwrap();
    let after = tail(&e);
    drop(e);
    assert!(list(&file, false).starts_with(b"sfsl"));
    assert_eq!(tail(&Engine::open_with_key(&file, KEY).unwrap()), after);
}

/// Content that looks like an old version is content: a container without encryption
/// that holds a container.
#[test]
fn what_an_old_version_contains_is_not_scanned() {
    const MAGIC: &[u8] = b"sfse\0b4\0";
    let aligned = |file: &Path| std::fs::read(file).unwrap().chunks(BLOCK as usize).filter(|b| b.starts_with(MAGIC)).count();
    let dir = tempdir().unwrap();
    let inner = dir.path().join("inner.sfs");
    let mut e = Engine::create_with_key(&inner, KEY).unwrap();
    e.create_unit("/s").unwrap();
    for i in 0..10u8 {
        e.write("/s", 0, &bytes(i, 5_000)).unwrap();
    }
    drop(e);
    assert!(aligned(&inner) >= 9);

    let file = dir.path().join("outer.sfs");
    let mut e = Engine::create_with_cipher_and_key(&file, CIPHER_NONE, KEY).unwrap();
    e.create_unit("/image").unwrap();
    // Its blocks begin at a block boundary behind the 70 bytes of the outer head.
    let shifted = [vec![1u8; BLOCK as usize - 70], std::fs::read(&inner).unwrap()].concat();
    e.write("/image", 0, &shifted).unwrap();
    e.write("/image", 0, &vec![2u8; shifted.len()]).unwrap();
    let (held, free, low) = tail(&e);
    drop(e);
    list(&file, true);
    let heads = aligned(&file);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(tail(&e), (held, free, low));
    assert_eq!(aligned(&file), heads, "content was erased");
    let report = e.evict_with_strategy(T, EvictionStrategy::KeepAll).unwrap();
    assert!(aligned(&file) > report.scanned, "the test has nothing to find: {report:?}");
    assert_eq!(report.scanned, shifted.len().div_ceil(256 << 10), "{report:?}");
}

/// Where the content of the old version of `/f` that is all `byte` lies.
fn old_content(file: &Path, byte: u8) -> u64 {
    let raw = std::fs::read(file).unwrap();
    let is_it = |at: usize| raw[at..].starts_with(b"sfse") && raw[at + 1000..at + 1100].iter().all(|&b| b == byte);
    let at = (0..raw.len()).step_by(BLOCK as usize).find(|&at| is_it(at));
    at.expect("no such old version") as u64 + 1000
}

/// History goes by the headers.  An old version whose content is damaged is listed,
/// and an error to read; the others read.
#[test]
fn a_damaged_old_version_is_an_error() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    let mut e = Engine::create_with_cipher_and_key(&file, CIPHER_NONE, KEY).unwrap();
    e.create_unit("/f").unwrap();
    for c in b"123" {
        e.write("/f", 0, &[*c; 5000]).unwrap();
    }
    damaged(e, &file, KEY);
}

/// The same of a container of rc.2 (`fixtures/gen_old`): its records have no MACs, and
/// nothing but the checksum of the old version tells.  A re-key makes no new one.
#[test]
fn a_damaged_old_version_without_a_mac_is_an_error() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    let old = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/old_rc2.sfs");
    std::fs::copy(old, &file).unwrap();
    let mut e = Engine::open_with_key(&file, [0x22; 32]).unwrap();
    let first = *e.history("/f").unwrap().last().unwrap();
    assert_eq!(e.checkout("/f", first).unwrap(), [b'1'; 5000]);
    e.write_meta("/f", b"lifts the container").unwrap();
    damaged(e, &file, [0x22; 32]);

    let mut e = Engine::open_with_key(&file, [0x22; 32]).unwrap();
    e.rotate_root_key(&[0x23; 32]).unwrap();
    drop(e);
    let e = Engine::open_with_key(&file, [0x23; 32]).unwrap();
    assert_eq!(e.read("/f").unwrap(), [b'3'; 5000]);
    assert!(e.checkout("/f", first).is_err());
}

fn damaged(mut e: Engine, file: &Path, key: [u8; 32]) {
    let listed = e.history("/f").unwrap();
    let contents = |e: &Engine| listed.iter().map(|&v| e.checkout("/f", v).ok().map(|c| c[0])).collect::<Vec<_>>();
    let before = contents(&e);
    assert!(before.contains(&Some(b'1')) && before.contains(&Some(b'2')), "{before:?}");
    e.debug_write_raw(old_content(file, b'1'), b"xyz").unwrap();
    let after: Vec<_> = before.iter().map(|c| c.filter(|&c| c != b'1')).collect();
    for round in 0..2 {
        assert_eq!(e.history("/f").unwrap(), listed, "round {round}");
        assert_eq!(contents(&e), after, "round {round}");
        drop(e);
        e = Engine::open_with_key(file, key).unwrap();
    }
}

/// [`Engine::close`] writes the list, and the engine may go on: the next change
/// erases it, or a crash would take its undo images for free space.
#[test]
fn a_crash_after_close_is_taken_back() {
    let dir = tempdir().unwrap();
    let (file, copy) = (dir.path().join("t.sfs"), dir.path().join("c.sfs"));
    container(&file);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    e.write("/b", 0, &bytes(0x21, FILE)).unwrap();
    e.close();
    std::fs::copy(&file, &copy).unwrap();
    assert!(list(&copy, false).starts_with(b"sfsl"), "no list");
    let before = (e.read("/a").unwrap(), e.read("/b").unwrap());
    e.write_simulate_crash_after_n_inplace("/a", 0, &bytes(0x40, FILE), 1).unwrap_err();
    std::fs::copy(&file, &copy).unwrap();
    std::mem::forget(e);
    let e = Engine::open_with_key(&copy, KEY).unwrap();
    assert!(e.read("/a").unwrap() == before.0 && e.read("/b").unwrap() == before.1, "the committed state");
}

/// A session none of whose changes worked erased the list and leaves one again.
#[test]
fn a_failed_change_does_not_cost_the_list() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    container(&file);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    let (reads, there, old) = (e.backend_read_ops(), tail(&e), versions(&e));
    e.fail_write_after(Some(4));
    e.write("/a", 0, &bytes(0x40, FILE)).unwrap_err();
    e.fail_write_after(None);
    drop(e);
    assert!(list(&file, false).starts_with(b"sfsl"), "no list");
    let e = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!((e.backend_read_ops(), tail(&e), versions(&e) == old), (reads, there, true));
}

/// A change fails, and so does taking it back: nothing is written any more, no list
/// either, and the next open finds the committed state with every old version.
#[test]
fn nothing_is_written_after_a_failed_rollback() {
    let dir = tempdir().unwrap();
    let (file, copy) = (dir.path().join("t.sfs"), dir.path().join("c.sfs"));
    container(&file);
    let mut gave_up = 0;
    for write in 0..8 {
        for flush in 0..4 {
            std::fs::copy(&file, &copy).unwrap();
            let mut e = Engine::open_with_key(&copy, KEY).unwrap();
            e.write("/b", 0, &bytes(0x21, FILE)).unwrap();
            let old = versions(&e);
            e.fail_write_after(Some(write));
            e.fail_flush_after(Some(flush));
            let failed = e.write("/a", 0, &bytes(0x40, FILE));
            e.fail_write_after(None);
            e.fail_flush_after(None);
            let Err(failed) = failed else { continue };
            let next = e.write("/b", 0, &bytes(0x41, FILE));
            if failed.to_string().contains("failed as well") {
                gave_up += 1;
                assert!(next.unwrap_err().to_string().contains("open the container again"));
            } else {
                next.unwrap();
                continue;
            }
            drop(e);
            let e = Engine::open_with_key(&copy, KEY).unwrap();
            assert!(versions(&e) == old, "write {write}, flush {flush}");
            assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
        }
    }
    assert!(gave_up > 0);
}

/// A list does not keep the open from cutting off what a session that crashed left
/// behind the WAL region.
#[test]
fn a_file_longer_than_its_wal_is_cut() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("t.sfs");
    container(&file);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    e.enable_wal().unwrap();
    e.write("/a", 0, &bytes(0x40, FILE)).unwrap();
    let old = versions(&e);
    drop(e);
    assert!(list(&file, false).starts_with(b"sfsl"), "no list");
    let len = std::fs::metadata(&file).unwrap().len();
    std::fs::OpenOptions::new().write(true).open(&file).unwrap().set_len(len + 300 * BLOCK).unwrap();
    let e = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!((std::fs::metadata(&file).unwrap().len(), versions(&e) == old), (len, true));
}
