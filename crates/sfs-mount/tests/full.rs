//! A mount of a container that is full and cannot grow: the error is `NoSpace`,
//! nothing that was accepted is lost, and who removes or empties a file gets
//! room.

use sfs_core::crypto::CIPHER_AES256_GCM;
use sfs_core::version::store::Engine;
use sfs_mount::adapter::{FsError, ROOT_INO};
use sfs_mount::FsAdapter;

const KEY: [u8; 32] = [0x42; 32];
const MIB: usize = 1 << 20;

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(31) ^ (i >> 9) as u8).collect()
}

fn device(mib: usize) -> FsAdapter {
    let e = Engine::create_fixed_in_memory_with_cipher_and_key((mib * MIB) as u64, CIPHER_AES256_GCM, KEY).unwrap();
    FsAdapter::from_engine(e, 1000, 1000)
}

fn ino(a: &FsAdapter, name: &str) -> u64 {
    a.lookup(ROOT_INO, name).unwrap().ino
}

/// Writes a new file as a program does that looks at every error.
fn put(a: &FsAdapter, name: &str, content: &[u8]) -> Result<(), FsError> {
    let ino = match a.lookup(ROOT_INO, name) {
        Ok(found) => found.ino,
        Err(_) => a.create_file(ROOT_INO, name, 0o100_644)?.ino,
    };
    let fh = a.open_fh(ino, true, true)?;
    let written = content.chunks(MIB).enumerate().try_for_each(|(i, part)| a.write(fh, (i * MIB) as u64, part).map(|_| ()));
    let synced = written.and_then(|()| a.fsync(fh));
    let closed = a.release(fh);
    synced.and(closed)
}

/// Files `0`, `1`, … of `size` bytes until there is no room; their number.
fn fill(a: &FsAdapter, size: usize) -> usize {
    for i in 0.. {
        match put(a, &i.to_string(), &bytes(i as u8, size)) {
            Ok(()) => {}
            Err(FsError::NoSpace) => return i,
            Err(e) => panic!("file {i}: {e:?}"),
        }
    }
    unreachable!()
}

fn whole(a: &FsAdapter, name: &str, want: &[u8]) {
    let got = a.read(ino(a, name), 0, want.len() as u32 + 1).unwrap();
    assert!(got == want, "{name}: {} of {} bytes", got.len(), want.len());
}

fn free(a: &FsAdapter) -> usize {
    let s = a.statfs().unwrap();
    (s.blocks_avail * u64::from(s.block_size)) as usize
}

#[test]
fn a_removed_file_makes_room() {
    let a = device(64);
    let n = fill(&a, 5 * MIB);
    assert!(n > 7, "{n} files");
    // What the last one got stays short or empty; the others are whole.
    let _ = a.unlink(ROOT_INO, &n.to_string());
    for round in 0..3 {
        a.unlink(ROOT_INO, &round.to_string()).unwrap();
        put(&a, &format!("new{round}"), &bytes(0x70 + round, 4 * MIB)).unwrap();
    }
    (3..n).for_each(|i| whole(&a, &i.to_string(), &bytes(i as u8, 5 * MIB)));
    (0..3).for_each(|i| whole(&a, &format!("new{i}"), &bytes(0x70 + i, 4 * MIB)));
}

/// `df` shows the room a removal made once the background commit ran.
#[test]
fn statfs_counts_removed_files_as_free() {
    let a = device(64);
    fill(&a, 5 * MIB);
    let before = free(&a);
    a.unlink(ROOT_INO, "0").unwrap();
    a.unlink(ROOT_INO, "1").unwrap();
    a.write_back();
    assert!(free(&a) > before + 9 * MIB, "{} after {before}", free(&a));
}

#[test]
fn an_open_file_stays_readable_after_its_removal() {
    let a = device(64);
    fill(&a, 5 * MIB);
    let fh = a.open_fh(ino(&a, "0"), true, false).unwrap();
    a.unlink(ROOT_INO, "0").unwrap();
    assert!(matches!(put(&a, "new", &bytes(9, 4 * MIB)), Err(FsError::NoSpace)));
    assert!(a.read_through(fh, 0, 5 * MIB as u32).unwrap() == bytes(0, 5 * MIB));
    a.release(fh).unwrap();
    put(&a, "new", &bytes(9, 4 * MIB)).unwrap();
}

/// `: > file`: its old content does not have to fit a second time.
#[test]
fn an_emptied_file_makes_room() {
    let a = device(64);
    fill(&a, 20 * MIB);
    a.setattr(ino(&a, "0"), None, None, None, Some(0)).unwrap();
    put(&a, "new", &bytes(9, 15 * MIB)).unwrap();
    a.setattr(ino(&a, "1"), None, None, None, Some(MIB as u64 + 1)).unwrap();
    whole(&a, "0", &[]);
    whole(&a, "1", &bytes(1, 20 * MIB)[..=MIB]);
    whole(&a, "new", &bytes(9, 15 * MIB));
}

/// A file that is written over and over: old versions make room on their own.
#[test]
fn old_versions_make_room() {
    let a = device(64);
    for i in 0..40 {
        put(&a, "f", &bytes(i, 10 * MIB)).unwrap_or_else(|e| panic!("round {i}: {e:?}"));
    }
    whole(&a, "f", &bytes(39, 10 * MIB));
}

/// Only gaps are free, and a commit names what is overwritten.
#[test]
fn a_committed_file_is_overwritten_where_only_gaps_are_free() {
    let mut e = Engine::create_fixed_in_memory_with_cipher_and_key(64 * MIB as u64, CIPHER_AES256_GCM, KEY).unwrap();
    for name in ["/pinned", "/free"] {
        e.create_unit(name).unwrap();
        e.write(name, 0, &bytes(1, 6 * MIB)).unwrap();
    }
    e.commit(&["/pinned"], "c", "").unwrap();
    let a = FsAdapter::from_engine(e, 1000, 1000);
    let n = fill(&a, 5 * MIB);
    (0..n / 2).for_each(|i| a.unlink(ROOT_INO, &i.to_string()).unwrap());
    for name in ["free", "pinned", "free", "pinned"] {
        put(&a, name, &bytes(2, 6 * MIB)).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        whole(&a, name, &bytes(2, 6 * MIB));
    }
    (n / 2..n).for_each(|i| whole(&a, &i.to_string(), &bytes(i as u8, 5 * MIB)));
}

/// Many small files, until names and records take the last block: each one that
/// was accepted is there, and every one can be removed.
#[test]
fn small_files_until_it_is_full() {
    let a = device(16);
    let n = fill(&a, 3_000);
    assert!(n > 400, "{n} files");
    (0..n).for_each(|i| whole(&a, &i.to_string(), &bytes(i as u8, 3_000)));
    (0..n).for_each(|i| a.unlink(ROOT_INO, &i.to_string()).unwrap_or_else(|e| panic!("{i} of {n}: {e:?}")));
    a.write_back();
    put(&a, "new", &bytes(9, MIB)).unwrap();
}

/// The same without an fsync per file: a commit of many changes does not fail.
#[test]
fn a_commit_of_many_changes_fits() {
    let a = device(16);
    let mut n = 0;
    let err = loop {
        let name = format!("d{n}");
        if let Err(e) = a.mkdir(ROOT_INO, &name, 0o40_755).and_then(|d| a.create_file(d.ino, "f", 0o100_644)) {
            break e;
        }
        n += 1;
    };
    assert!(matches!(err, FsError::NoSpace), "after {n}: {err:?}");
    assert!(n > 200, "{n} directories");
    // An fsync names the error of a commit in the background.
    a.write_back();
    let first = a.lookup(ino(&a, "d0"), "f").unwrap().ino;
    let fh = a.open_fh(first, true, false).unwrap();
    a.fsync(fh).unwrap();
    a.release(fh).unwrap();
    (0..n).for_each(|i| assert!(a.lookup(ino(&a, &format!("d{i}")), "f").is_ok(), "{i} of {n}"));
}
