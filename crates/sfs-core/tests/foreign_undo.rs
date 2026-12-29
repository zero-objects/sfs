//! After a crash an open puts back what the last session overwrote in place.  It
//! finds the undo images by a scan of what no commit names, and without encryption
//! a file lies there as it is: one that holds a container, or was made to look
//! like one, must not be written over other files.

use std::path::Path;

use sfs_core::container::backend::Backend;
use sfs_core::container::header::ContainerHeader;
use sfs_core::crypto::{CipherSuiteId, CIPHER_NONE};
use sfs_core::version::store::{Engine, EvictedBlock};
use tempfile::tempdir;

const KEY: [u8; 32] = [0x42; 32];
const BLOCK: usize = 4096;

fn frontier_and_tail(file: &Path) -> (u64, u64) {
    let h = ContainerHeader::load(&Backend::open(file).unwrap(), Some(&KEY)).unwrap();
    (h.frontier, h.tail_low)
}

/// Where the first fragment of `path` lies, its unit, and its version.
fn slot(e: &Engine, path: &str) -> (u64, [u8; 16], u64) {
    let uuid = e.uuid_for_path(path).unwrap();
    let rec = e.read_record_at(e.head_record_addr(path).unwrap()).unwrap();
    let frag = rec.streams[0].as_ref().unwrap().frags[0].clone();
    (frag.loc.addr, uuid, frag.version)
}

fn image(uuid: [u8; 16], old_version: u64, inplace_addr: u64, suite: CipherSuiteId) -> Vec<u8> {
    let bytes = vec![b'X'; BLOCK];
    let length = bytes.len() as u32;
    let (commits, tag) = (Vec::new(), Vec::new());
    EvictedBlock { uuid, frag: 0, length, old_version, commits, bytes, timestamp: 1, inplace_addr, target_commit_seq: 1 << 40, suite, tag }
        .encode()
        .unwrap()
}

/// `/a`, `/b` with an old version, and a file that is being written with `content`
/// when the machine stops, together with an overwrite of `/b`.
fn crash_while_writing(file: &Path, crashed: &Path, content: &[u8]) {
    let mut e = Engine::open_with_key(file, KEY).unwrap();
    e.begin_batch();
    e.create_unit("/image").unwrap();
    e.write("/image", 0, content).unwrap();
    e.write("/b", 0, &[b'D'; 2 * BLOCK]).unwrap();
    std::fs::copy(file, crashed).unwrap();
}

fn outer(file: &Path) -> Engine {
    let mut e = Engine::create_with_cipher_and_key(file, CIPHER_NONE, KEY).unwrap();
    for (path, byte) in [("/a", b'A'), ("/b", b'B')] {
        e.create_unit(path).unwrap();
        e.write(path, 0, &[byte; 2 * BLOCK]).unwrap();
    }
    e.write("/b", 0, &[b'C'; 2 * BLOCK]).unwrap();
    e
}

fn check(crashed: &Path) {
    let e = Engine::open_with_key(crashed, KEY).unwrap();
    assert!(e.read("/a").unwrap() == [b'A'; 2 * BLOCK], "another file was overwritten");
    assert!(e.read("/b").unwrap() == [b'C'; 2 * BLOCK], "the overwrite was not taken back");
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

#[test]
fn an_undo_image_in_a_file_is_content() {
    let dir = tempdir().unwrap();
    let (file, crashed) = (dir.path().join("t.sfs"), dir.path().join("c.sfs"));
    let e = outer(&file);
    let (addr, uuid, version) = slot(&e, "/a");
    drop(e);
    let mut content = vec![0u8; 10 * BLOCK];
    // Of a unit there is none of, of a version the unit does not have, and of a form
    // before v14.
    let mut b2 = image([8; 16], version, addr, CIPHER_NONE);
    b2.truncate(b2.len() - 4);
    b2.drain(68..70);
    b2[..8].copy_from_slice(b"sfse\0b2\0");
    let crc = crc32fast::hash(&b2);
    b2.extend(crc.to_le_bytes());
    let images = [image([7; 16], version, addr, CIPHER_NONE), image(uuid, version + 1, addr, CIPHER_NONE), b2];
    for (i, image) in images.iter().enumerate() {
        content[(1 + 3 * i) * BLOCK..][..image.len()].copy_from_slice(image);
    }
    crash_while_writing(&file, &crashed, &content);
    let raw = std::fs::read(&crashed).unwrap();
    assert_eq!(raw.chunks(BLOCK).filter(|b| b.starts_with(b"sfse")).count(), 3 + 4, "images in the crashed container");
    check(&crashed);
}

/// The same without anybody's intent: a container with the same key, which has
/// seen more commits, is copied into this one.
#[test]
fn a_container_in_a_container_keeps_its_undo_images() {
    let dir = tempdir().unwrap();
    let (file, crashed, inner) = (dir.path().join("t.sfs"), dir.path().join("c.sfs"), dir.path().join("inner.sfs"));
    drop(outer(&file));
    let mut e = Engine::create_with_cipher_and_key(&inner, CIPHER_NONE, KEY).unwrap();
    for path in ["/x", "/y"] {
        e.create_unit(path).unwrap();
        for i in 0..20u8 {
            e.write(path, 0, &[i; 2 * BLOCK]).unwrap();
        }
    }
    drop(e);
    crash_while_writing(&file, &crashed, &std::fs::read(&inner).unwrap());
    check(&crashed);
}

/// The next open after such a crash looks at the tail alone.
#[test]
fn a_crash_is_cleaned_up_once() {
    let dir = tempdir().unwrap();
    let (file, crashed) = (dir.path().join("t.sfs"), dir.path().join("c.sfs"));
    drop(outer(&file));
    crash_while_writing(&file, &crashed, &vec![3u8; 3 << 20]);
    let reads = || {
        let e = Engine::open_with_key(&crashed, KEY).unwrap();
        let reads = e.backend_read_ops();
        // Only read: the list it leaves describes the tail as this open found it.
        assert!(e.read("/b").unwrap() == [b'C'; 2 * BLOCK]);
        reads
    };
    let (first, second) = (reads(), reads());
    let (frontier, tail_low) = frontier_and_tail(&crashed);
    let mut below = [1u8; BLOCK];
    Backend::open(&crashed).unwrap().read_at(tail_low - BLOCK as u64, &mut below).unwrap();
    assert!(below == [0u8; BLOCK] && frontier < tail_low);
    assert!(second < first, "{first} reads, then {second}");
}

/// A head record that does not read cannot say whether an image is its own; one for
/// a place where no block of a file lies is not.
#[test]
fn an_undo_image_stays_in_the_forward_region() {
    let dir = tempdir().unwrap();
    let (file, crashed) = (dir.path().join("t.sfs"), dir.path().join("c.sfs"));
    let e = outer(&file);
    let (addr, uuid, version) = slot(&e, "/a");
    let head = e.head_record_addr("/a").unwrap() as usize;
    drop(e);
    let mut content = vec![0u8; 20 * BLOCK];
    // A header slot, no whole block, past the frontier, past the end.
    for (i, to) in [BLOCK as u64, addr + 512, 1 << 30, u64::MAX - 4095].into_iter().enumerate() {
        let image = image(uuid, version, to, CIPHER_NONE);
        content[(1 + 3 * i) * BLOCK..][..image.len()].copy_from_slice(&image);
    }
    crash_while_writing(&file, &crashed, &content);
    let mut raw = std::fs::read(&crashed).unwrap();
    raw[head + 100..head + 140].fill(0x5A);
    std::fs::write(&crashed, raw).unwrap();
    let e = Engine::open_with_key(&crashed, KEY).unwrap();
    assert!(e.read("/a").is_err(), "the head record is damaged");
    assert!(e.read("/b").unwrap() == [b'C'; 2 * BLOCK], "the overwrite was not taken back");
}
