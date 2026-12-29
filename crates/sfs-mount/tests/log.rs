//! `fsync` of a little data in a large file goes to the write-ahead log of the
//! container and from there to the file.

use sfs_core::crypto::CIPHER_AES256_GCM;
use sfs_core::version::store::Engine;
use sfs_mount::adapter::{FsError, ROOT_INO};
use sfs_mount::FsAdapter;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

const KEY: [u8; 32] = [0x42; 32];
const MIB: usize = 1 << 20;

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(31) ^ (i >> 9) as u8).collect()
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64
}

fn set_mtime(a: &FsAdapter, ino: u64, secs: i64) {
    a.setattr(ino, None, None, Some((None, Some((secs, 0)))), None).unwrap();
}

/// A new container with the file `/db` of `len` bytes, whose times lie long ago.
fn with_db(dir: &TempDir, len: usize) -> (PathBuf, FsAdapter, u64, Vec<u8>) {
    let file = dir.path().join("c.sfs");
    let mut e = Engine::create_with_cipher_and_key(&file, CIPHER_AES256_GCM, KEY).unwrap();
    let content = bytes(1, len);
    e.create_unit("/db").unwrap();
    e.write("/db", 0, &content).unwrap();
    let a = FsAdapter::from_engine(e, 1000, 1000);
    a.ensure_parent_dirs().unwrap();
    let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
    set_mtime(&a, ino, 1_000);
    (file, a, ino, content)
}

fn mount(file: &Path) -> FsAdapter {
    let a = FsAdapter::open_with_key(file, 1000, 1000, KEY).unwrap();
    a.ensure_parent_dirs().unwrap();
    a
}

/// The container as a crash at this moment leaves it, mounted.
fn after_a_crash(dir: &TempDir, file: &Path) -> FsAdapter {
    let copy = dir.path().join("crashed.sfs");
    std::fs::copy(file, &copy).unwrap();
    mount(&copy)
}

fn write(a: &FsAdapter, fh: u64, content: &mut Vec<u8>, at: usize, data: &[u8]) {
    a.write(fh, at as u64, data).unwrap();
    content.resize(content.len().max(at + data.len()), 0);
    content[at..at + data.len()].copy_from_slice(data);
}

fn check(a: &FsAdapter, name: &str, want: &[u8]) {
    let found = a.lookup(ROOT_INO, name).unwrap();
    assert_eq!(found.attr.size, want.len() as u64, "{name}: size");
    let got = a.read(found.ino, 0, want.len() as u32 + 1).unwrap();
    assert!(got == want, "{name}: {} of {} bytes, first difference {:?}", got.len(), want.len(), got.iter().zip(want).position(|(a, b)| a != b));
}

fn len(file: &Path) -> u64 {
    std::fs::metadata(file).unwrap().len()
}

#[test]
fn what_was_synced_is_there_after_a_crash() {
    let dir = TempDir::new().unwrap();
    let (file, a, ino, mut content) = with_db(&dir, 24 * MIB);
    let before = len(&file);
    let fh = a.open_fh(ino, true, true).unwrap();
    let mut rng = 7usize;
    for i in 0..300 {
        rng = rng.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        let page = (rng >> 33) % (24 * MIB / 4096);
        write(&a, fh, &mut content, page * 4096, &bytes(i as u8, 4096));
        if i % 7 == 0 {
            // Several places, not on a page, one over the other.
            write(&a, fh, &mut content, page * 2048 + 100, &bytes(i as u8 ^ 9, 5000));
        }
        a.fsync(fh).unwrap();
        if i % 100 == 0 {
            check(&after_a_crash(&dir, &file), "db", &content);
        }
    }
    // Each of them stores a fragment of 256 KiB without the log, and the old
    // one stays beside it.
    let grown = len(&file) - before;
    assert!(grown < 40 * MIB as u64, "{} MiB more", grown >> 20);
    // Not synced: it may be gone.
    a.write(fh, 5, b"not synced").unwrap();
    let crashed = after_a_crash(&dir, &file);
    check(&crashed, "db", &content);
    // The file was changed, as far as anybody can tell now.
    assert!(crashed.lookup(ROOT_INO, "db").unwrap().attr.mtime >= now() - 60);
    drop(crashed);
    // The next open needs no log, and the region of it is gone.
    let e = Engine::open_with_key(&dir.path().join("crashed.sfs"), KEY).unwrap();
    assert!(!e.wal_mode_active());
    assert_eq!(e.read("/db").unwrap(), content);
}

/// Where the fragments of `/db` lie in the container.
fn places(file: &Path) -> Vec<u64> {
    let e = Engine::open_with_key(file, KEY).unwrap();
    let record = e.read_record_at(e.head_record_addr("/db").unwrap()).unwrap();
    record.streams[0].as_ref().unwrap().frags.iter().map(|f| f.loc.addr).collect()
}

fn damage(file: &Path, fragment: usize) {
    let at = places(file)[fragment] as usize + 1000;
    let mut raw = std::fs::read(file).unwrap();
    raw[at..at + 8].fill(0xa5);
    std::fs::write(file, raw).unwrap();
}

/// A crash with writes in the log, and then damage beside one of them: nothing is
/// given up, and the error says how to get at the rest.
#[test]
fn damage_beside_what_is_in_the_log() {
    const FRAGMENT: usize = 256 << 10;
    let dir = TempDir::new().unwrap();
    let (file, a, ino, mut content) = with_db(&dir, 12 * FRAGMENT);
    let fh = a.open_fh(ino, true, true).unwrap();
    for f in [5, 7] {
        write(&a, fh, &mut content, f * FRAGMENT + 5, &bytes(2, 4096));
    }
    a.fsync(fh).unwrap();
    let crashed = dir.path().join("crashed.sfs");
    std::fs::copy(&file, &crashed).unwrap();
    damage(&crashed, 5);
    for _ in 0..2 {
        let a = FsAdapter::open_with_key(&crashed, 1000, 1000, KEY).unwrap();
        let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
        assert!(a.read(ino, 6 * FRAGMENT as u64, 2 * FRAGMENT as u32).unwrap() == content[6 * FRAGMENT..8 * FRAGMENT]);
        assert!(a.read(ino, 5 * FRAGMENT as u64, 100).is_err());
        let e = a.ensure_parent_dirs().unwrap_err().to_string();
        assert!(e.contains("read-only") && e.contains("sfs salvage"), "{e}");
    }
}

/// What is written to a fragment that does not open is an error, and nothing else.
#[test]
fn a_damaged_fragment_stops_nothing_else() {
    const FRAGMENT: usize = 256 << 10;
    let dir = TempDir::new().unwrap();
    let (file, a, _, mut content) = with_db(&dir, 12 * FRAGMENT);
    drop(a);
    damage(&file, 5);
    let check_others = |a: &FsAdapter, content: &[u8]| {
        let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
        for (f, want) in content.chunks(FRAGMENT).enumerate().filter(|(f, _)| *f != 5) {
            assert!(a.read(ino, (f * FRAGMENT) as u64, FRAGMENT as u32).unwrap() == want, "fragment {f}");
        }
        assert!(a.read(ino, 5 * FRAGMENT as u64, 100).is_err());
    };

    let a = mount(&file);
    let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
    let fh = a.open_fh(ino, true, true).unwrap();
    write(&a, fh, &mut content, 2 * FRAGMENT + 5, &bytes(2, 4096));
    a.fsync(fh).unwrap();
    // One write over three fragments, and another place.
    write(&a, fh, &mut content, 4 * FRAGMENT + 1000, &bytes(3, 2 * FRAGMENT));
    write(&a, fh, &mut content, 5 * FRAGMENT + 7, b"over it");
    a.fsync(fh).unwrap();
    check(&a, "db", &content);
    drop(a);
    // That was all of it, so it is good again.  Now a part of it.
    damage(&file, 5);
    let a = mount(&file);
    let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
    let fh = a.open_fh(ino, true, true).unwrap();
    a.write(fh, 5 * FRAGMENT as u64 + 7, b"lost").unwrap();
    assert!(a.fsync(fh).is_err());
    write(&a, fh, &mut content, 7 * FRAGMENT, &bytes(4, 5000));
    assert!(a.fsync(fh).is_err(), "it is still not stored");
    check_others(&after_a_crash(&dir, &file), &content);
    assert!(a.release(fh).is_err());
    // Past 64 MiB the fragments would be larger ones, which need all of them.
    let fh = a.open_fh(ino, true, true).unwrap();
    write(&a, fh, &mut content, 12 * FRAGMENT - 10, &bytes(5, 70 * MIB));
    a.fsync(fh).unwrap();
    check_others(&after_a_crash(&dir, &file), &content);
    drop(a);
    let a = mount(&file);
    check_others(&a, &content);
    let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
    let fh = a.open_fh(ino, true, true).unwrap();
    write(&a, fh, &mut content, 5 * FRAGMENT, &bytes(6, FRAGMENT));
    a.fsync(fh).unwrap();
    check(&a, "db", &content);
}

#[test]
fn everybody_sees_what_is_in_the_log() {
    let dir = TempDir::new().unwrap();
    let (file, a, ino, mut content) = with_db(&dir, 20 * MIB);
    let fh = a.open_fh(ino, true, true).unwrap();
    write(&a, fh, &mut content, 5 * MIB + 3, b"a few bytes");
    a.fsync(fh).unwrap();
    let e = |file: &Path| Engine::open_with_key(file, KEY).unwrap();
    let copy = dir.path().join("copy.sfs");
    std::fs::copy(&file, &copy).unwrap();
    assert_eq!(e(&copy).pending_async_units().len(), 1, "it went to the log");
    check(&a, "db", &content);
    let attr = a.getattr(ino).unwrap();
    assert!(attr.mtime >= now() - 60 && attr.ctime >= now() - 60, "{attr:?}");

    // Appended: the size counts at once, for another handle too.
    let end = content.len();
    write(&a, fh, &mut content, end, &bytes(3, 7000));
    a.fsync(fh).unwrap();
    assert_eq!(a.getattr(ino).unwrap().size, content.len() as u64);
    let other = a.open_fh(ino, true, false).unwrap();
    assert_eq!(a.read_through(other, end as u64, 8000).unwrap(), bytes(3, 7000));
    // Past the end, with a gap, and the times somebody sets after it stay.
    let end = content.len();
    write(&a, fh, &mut content, end + 10_000, b"behind a gap");
    a.fsync(fh).unwrap();
    set_mtime(&a, ino, 2_000);
    assert_eq!(a.getattr(ino).unwrap().mtime, 2_000);
    check(&a, "db", &content);
    check(&after_a_crash(&dir, &file), "db", &content);

    // Cut to a length inside the log, and written the ordinary way over it.
    a.setattr(ino, None, None, None, Some(end as u64 + 10_004)).unwrap();
    content.truncate(end + 10_004);
    check(&a, "db", &content);
    write(&a, fh, &mut content, 5 * MIB, b"over it");
    a.release(other).unwrap();
    a.release(fh).unwrap();
    check(&a, "db", &content);
    // The log still has what was there before; what is committed after it wins.
    let second = a.create_file(ROOT_INO, "second", 0o100_644).unwrap().ino;
    let fs = a.open_fh(second, true, true).unwrap();
    a.write(fs, 0, b"commits everything").unwrap();
    a.fsync(fs).unwrap();
    a.release(fs).unwrap();
    check(&after_a_crash(&dir, &file), "db", &content);
    set_mtime(&a, ino, 3_000);
    drop(a);
    let a = mount(&file);
    check(&a, "db", &content);
    assert_eq!(a.lookup(ROOT_INO, "db").unwrap().attr.mtime, 3_000);
}

#[test]
fn the_log_goes_to_the_files_in_time() {
    let dir = TempDir::new().unwrap();
    // Fragments of 4 MiB.
    let (file, a, ino, mut content) = with_db(&dir, 64 * MIB);
    let fh = a.open_fh(ino, true, true).unwrap();
    write(&a, fh, &mut content, 7 * MIB, b"soon in the file");
    a.fsync(fh).unwrap();
    let mtime = a.getattr(ino).unwrap().mtime;
    a.write_back();
    let pending = |file: &Path| {
        let copy = dir.path().join("copy.sfs");
        std::fs::copy(file, &copy).unwrap();
        Engine::open_with_key(&copy, KEY).unwrap().pending_async_units().len()
    };
    assert_eq!(pending(&file), 1, "not at once");
    a.debug_age_log(Duration::from_secs(30));
    a.write_back();
    assert_eq!(pending(&file), 0);
    check(&a, "db", &content);
    assert_eq!(a.getattr(ino).unwrap().mtime, mtime);

    // The log is full before that: more than 8 MiB in pieces.
    for i in 0..40u8 {
        write(&a, fh, &mut content, i as usize * 400_000 + 13, &bytes(i, 250_000));
        a.fsync(fh).unwrap();
    }
    check(&a, "db", &content);
    // Also the time is there after a crash, whenever the log went to the files.
    let crashed = after_a_crash(&dir, &file);
    check(&crashed, "db", &content);
    assert!(crashed.lookup(ROOT_INO, "db").unwrap().attr.mtime >= mtime);
    drop(crashed);
    // Many places in one fsync: more than the log takes at once.
    for i in 0..6000usize {
        write(&a, fh, &mut content, i * 9000 + 1, &[i as u8]);
    }
    a.fsync(fh).unwrap();
    check(&after_a_crash(&dir, &file), "db", &content);
    let used = len(&file);
    drop(a);
    assert!(len(&file) + 8 * MIB as u64 <= used, "the region of the log is given back");
    check(&mount(&file), "db", &content);
}

/// Renamed, linked and removed while its writes are in the log; an open file
/// without a name stays readable.
#[test]
fn names_change_while_writes_are_in_the_log() {
    let dir = TempDir::new().unwrap();
    let (file, a, ino, mut content) = with_db(&dir, 20 * MIB);
    let gone = a.create_file(ROOT_INO, "gone", 0o100_644).unwrap().ino;
    let fg = a.open_fh(gone, true, true).unwrap();
    let mut other = Vec::new();
    write(&a, fg, &mut other, 0, &bytes(8, 20 * MIB));
    a.fsync(fg).unwrap();
    write(&a, fg, &mut other, 3 * MIB, b"in the log");
    a.fsync(fg).unwrap();
    let fh = a.open_fh(ino, true, true).unwrap();
    write(&a, fh, &mut content, MIB, b"in the log as well");
    a.fsync(fh).unwrap();
    a.rename(ROOT_INO, "db", ROOT_INO, "moved").unwrap();
    a.link(ino, ROOT_INO, "second").unwrap();
    a.unlink(ROOT_INO, "gone").unwrap();
    assert!(a.read_through(fg, 0, other.len() as u32).unwrap() == other);
    a.debug_age_log(Duration::from_secs(30));
    a.write_back();
    assert!(a.read_through(fg, 0, other.len() as u32).unwrap() == other, "after the log went to the files");
    check(&a, "moved", &content);
    let crashed = after_a_crash(&dir, &file);
    check(&crashed, "moved", &content);
    check(&crashed, "second", &content);
    a.release(fg).unwrap();
    a.release(fh).unwrap();
    drop(a);
    let a = mount(&file);
    check(&a, "second", &content);
    assert!(a.lookup(ROOT_INO, "gone").is_err());
}

/// The log is not for these: small files, much data, a container that cannot
/// have one.
#[test]
fn what_costs_little_is_stored_at_once() {
    let dir = TempDir::new().unwrap();
    let (file, a, ino, mut content) = with_db(&dir, 20 * MIB);
    let fh = a.open_fh(ino, true, true).unwrap();
    write(&a, fh, &mut content, 0, &bytes(4, 2 * MIB));
    a.fsync(fh).unwrap();
    let small = a.create_file(ROOT_INO, "small", 0o100_644).unwrap().ino;
    let fs = a.open_fh(small, true, true).unwrap();
    for i in 0..5 {
        a.write(fs, i * 100, &bytes(i as u8, 100)).unwrap();
        a.fsync(fs).unwrap();
    }
    let copy = dir.path().join("copy.sfs");
    std::fs::copy(&file, &copy).unwrap();
    assert!(!Engine::open_with_key(&copy, KEY).unwrap().wal_mode_active());

    let e = Engine::create_fixed_in_memory_with_cipher_and_key(100 * MIB as u64, CIPHER_AES256_GCM, KEY).unwrap();
    let a = FsAdapter::from_engine(e, 1000, 1000);
    let ino = a.create_file(ROOT_INO, "db", 0o100_644).unwrap().ino;
    let fh = a.open_fh(ino, true, true).unwrap();
    let mut content = Vec::new();
    write(&a, fh, &mut content, 0, &bytes(5, 20 * MIB));
    a.fsync(fh).unwrap();
    write(&a, fh, &mut content, MIB, b"a few bytes");
    a.fsync(fh).unwrap();
    check(&a, "db", &content);
}

/// The file system the container lies in is full while writes are in the log:
/// they stay there, over a remount, and go to the files once there is room.
///
/// `SFS_SMALL_FS=<directory in a file system of 150 to 300 MiB>`
#[test]
#[ignore = "needs a small file system"]
fn the_log_waits_for_room() {
    let small = PathBuf::from(std::env::var_os("SFS_SMALL_FS").expect("SFS_SMALL_FS"));
    let dir = TempDir::new_in(&small).unwrap();
    let (file, a, ino, mut content) = with_db(&dir, 64 * MIB);
    let fh = a.open_fh(ino, true, true).unwrap();
    write(&a, fh, &mut content, MIB, b"in the log");
    a.fsync(fh).unwrap();
    let ballast = dir.path().join("ballast");
    let mut full = std::fs::File::create(&ballast).unwrap();
    for piece in [MIB, 4096] {
        while std::io::Write::write_all(&mut full, &vec![7; piece]).and_then(|()| full.sync_data()).is_ok() {
            // Never fill the disk of somebody.
            assert!(len(&ballast) < 512 * MIB as u64, "{} is not a small file system", small.display());
        }
    }
    let mut refused = 0;
    for i in 0..200usize {
        let (at, data) = (i * 300_000 + 7, bytes(i as u8, 5000));
        a.write(fh, at as u64, &data).unwrap();
        match a.fsync(fh) {
            Ok(()) => {
                content[at..at + data.len()].copy_from_slice(&data);
            }
            Err(FsError::NoSpace) => {
                refused += 1;
                // It is still in the cache, as after a failed fsync elsewhere.
                content[at..at + data.len()].copy_from_slice(&data);
            }
            Err(e) => panic!("{i}: {e:?}"),
        }
        assert!(a.read_through(fh, 0, content.len() as u32).unwrap() == content, "{i}");
    }
    println!("{refused} of 200 refused");
    let _ = a.release(fh);
    drop(a);
    // Full as before, or nearly.
    let a = mount(&file);
    let there = a.read(a.lookup(ROOT_INO, "db").unwrap().ino, 0, content.len() as u32).unwrap();
    assert_eq!(&there[MIB..MIB + 10], b"in the log");
    drop(full);
    std::fs::remove_file(&ballast).unwrap();
    let ino = a.lookup(ROOT_INO, "db").unwrap().ino;
    let fh = a.open_fh(ino, true, true).unwrap();
    a.write(fh, 0, b"room again").unwrap();
    a.fsync(fh).unwrap();
    drop(a);
    let e = Engine::open_with_key(&file, KEY).unwrap();
    assert!(!e.wal_mode_active());
    let mut there = there;
    there[..10].copy_from_slice(b"room again");
    assert!(e.read("/db").unwrap() == there);
}

/// `cargo test --release -p zero-sfs-mount --test log -- --ignored --nocapture`
#[test]
#[ignore = "a measurement"]
fn synced_pages_per_second() {
    let dir = TempDir::new().unwrap();
    let (file, a, ino, _) = with_db(&dir, 256 * MIB);
    let fh = a.open_fh(ino, true, true).unwrap();
    let start = std::time::Instant::now();
    let (mut n, mut worst) = (0usize, Duration::ZERO);
    while start.elapsed() < Duration::from_secs(20) {
        let t = std::time::Instant::now();
        a.write(fh, ((n * 7919) % 65536 * 4096) as u64, &bytes(n as u8, 4096)).unwrap();
        a.fsync(fh).unwrap();
        worst = worst.max(t.elapsed());
        n += 1;
        if n % 50 == 0 {
            a.write_back();
        }
    }
    let t = start.elapsed();
    let u = std::time::Instant::now();
    drop(a);
    println!("{:.0} pages of 4 KiB written and synced per second, the longest took {worst:?}, unmount {:?}, container {} MiB", n as f64 / t.as_secs_f64(), u.elapsed(), len(&file) >> 20);
}
