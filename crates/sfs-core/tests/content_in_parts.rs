//! Contents longer than the memory, and what `fsck` finds in a unit: every
//! check reads one fragment at a time.  Before, `fsck` read each file whole
//! and ended out of memory at a sparse one of 2 TiB.

use sfs_core::crypto::{CIPHER_AES256_GCM, CIPHER_NONE, CIPHER_XTS_AES256};
use sfs_core::fsck::{check, repair, RepairOptions};
use sfs_core::unit::StreamKind;
use sfs_core::version::store::{Engine, Resolution, MAX_UNIT_SIZE};
use sfs_core::Error;

const KEY: [u8; 32] = [0x35; 32];
const SUITES: [u16; 3] = [CIPHER_NONE, CIPHER_AES256_GCM, CIPHER_XTS_AES256];

fn bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn engine(alias: u16) -> Engine {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.set_local_alias(alias);
    e
}

/// Imports the record of `/f` from `from`, without its blocks.
fn pull_record(from: &Engine, to: &mut Engine) -> [u8; 16] {
    to.import_record(&from.export_record(b"/f").unwrap()).unwrap()
}

/// Imports the blocks the heads of `/f` in `to` lack.
fn pull_blocks(from: &Engine, to: &mut Engine, uuid: [u8; 16]) {
    for s in to.unit_strains_of(uuid).unwrap().unwrap() {
        for (f, &version) in s.frag_versions.iter().enumerate() {
            if version == 0 || s.present[f] {
                continue;
            }
            let Ok((ct, suite)) = from.export_block(uuid, f as u32, version) else { continue };
            let len = if f + 1 == s.frag_versions.len() { s.last_frag_length } else { 1 << s.fragsize_exp };
            to.import_block(uuid, f as u32, version, &ct, len, suite).unwrap();
        }
    }
}

fn is_integrity<T: std::fmt::Debug>(r: sfs_core::Result<T>, part: &str) {
    match r {
        Err(Error::Integrity(m)) => assert!(m.contains(part), "{m}"),
        other => panic!("{other:?}"),
    }
}

/// The largest file there is, all holes but its ends: `fsck` checks and
/// repairs the container, and the file reads in parts.
#[test]
fn the_longest_file_checks_and_repairs() {
    for suite in SUITES {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("c.sfs");
        let mut e = Engine::create_with_cipher_and_key(&path, suite, KEY).unwrap();
        e.create_unit("/f").unwrap();
        e.write("/f", 0, b"front").unwrap();
        e.extend("/f", MAX_UNIT_SIZE).unwrap();
        e.write("/f", MAX_UNIT_SIZE - 4, b"back").unwrap();
        assert_eq!(e.content_len("/f").unwrap(), MAX_UNIT_SIZE);
        let r = check(&e);
        assert!(r.ok, "suite {suite}: {r:?}");
        drop(e);
        let r = repair(&path, KEY, RepairOptions::default()).unwrap();
        assert!(r.after.ok, "suite {suite}: {:?}", r.after);
        let e = Engine::open_with_key(&path, KEY).unwrap();
        assert_eq!(e.read_at("/f", 0, 7).unwrap(), b"front\0\0");
        assert_eq!(e.read_at("/f", MAX_UNIT_SIZE - 5, 9).unwrap(), b"\0back");
    }
}

/// A changed byte in a content block is found under every suite, by the MAC of
/// the record where the suite has no tag; so is one in the metadata and one in
/// a diverged version.
#[test]
fn fsck_finds_damage_under_every_suite() {
    for suite in SUITES {
        let fresh = || {
            let mut e = Engine::create_in_memory_with_cipher_and_key(suite, KEY).unwrap();
            e.create_unit_with_meta("/f", b"metadata").unwrap();
            e.write("/f", 0, &bytes(1, 50_000)).unwrap();
            // Longer than its block since the last write, and padded under XTS.
            e.create_unit("/short").unwrap();
            e.write("/short", 0, b"abc").unwrap();
            e.extend("/short", 100).unwrap();
            assert!(check(&e).ok, "suite {suite}: {:?}", check(&e));
            e
        };
        for (kind, frag) in [(StreamKind::Content, 0), (StreamKind::Content, 2), (StreamKind::Meta, 0)] {
            let mut e = fresh();
            let head = e.read_record_at(e.head_record_addr("/f").unwrap()).unwrap();
            let loc = head.streams[kind as usize].as_ref().unwrap().frags[frag].loc;
            e.debug_write_raw(loc.addr + 1, &[0xa5, 0x5a]).unwrap();
            let r = check(&e);
            assert_eq!(r.crc_failures.len(), 1, "suite {suite}, {kind:?} {frag}: {r:?}");
            assert!(!r.ok && r.crc_failures[0].contains("/f"), "{r:?}");
        }
    }
}

/// A block that has not arrived is an error for every reader; before, `read`
/// and `read_at` gave zeros for it.
#[test]
fn a_block_that_has_not_arrived_is_no_zeros() {
    let mut a = engine(1);
    a.create_unit("/f").unwrap();
    a.write("/f", 0, &bytes(2, 60_000)).unwrap();
    a.extend("/f", 200_000).unwrap();
    let mut b = engine(2);
    let uuid = pull_record(&a, &mut b);
    is_integrity(b.read("/f"), "has not arrived");
    is_integrity(b.read_at("/f", 10, 20), "has not arrived");
    is_integrity(b.read_raw_key(b"/f"), "has not arrived");
    let r = check(&b);
    assert!(!r.ok && r.crc_failures[0].contains("has not arrived"), "{r:?}");
    pull_blocks(&a, &mut b, uuid);
    assert!(b.read("/f").unwrap() == a.read("/f").unwrap());
    assert!(check(&b).ok);

    // The same for a diverged version.
    a.write("/f", 0, b"of a").unwrap();
    b.write("/f", 0, b"of b").unwrap();
    pull_record(&a, &mut b);
    let i = 1;
    is_integrity(b.read_strain("/f", i), "has not arrived");
    is_integrity(b.resolve_conflict(b"/f", Resolution::ChooseStrain(i)), "has not arrived");
    let r = check(&b);
    assert!(!r.ok && r.crc_failures[0].contains("diverged version 2"), "{r:?}");
    pull_blocks(&a, &mut b, uuid);
    assert!(check(&b).ok, "{:?}", check(&b));
    assert!(b.read_strain("/f", i).unwrap() == a.read("/f").unwrap());
}

/// Choosing a long sparse version keeps its holes, takes its fragment size,
/// and what a commit names still reads; before, it was built in memory and
/// written out in full.
#[test]
fn a_chosen_version_keeps_its_holes() {
    let mut a = engine(1);
    a.create_unit("/f").unwrap();
    a.write("/f", 0, b"base").unwrap();
    let mut b = engine(2);
    let uuid = pull_record(&a, &mut b);
    pull_blocks(&a, &mut b, uuid);
    let size = 200u64 << 30;
    a.write("/f", 0, b"of a").unwrap();
    let commit = a.commit(&["/f"], "mine", "").unwrap();
    b.write("/f", 0, b"of b").unwrap();
    b.extend("/f", size).unwrap();
    b.write("/f", size / 2, b"middle").unwrap();
    pull_record(&b, &mut a);
    pull_blocks(&b, &mut a, uuid);
    let strains = a.unit_strains(b"/f").unwrap();
    assert_eq!(strains.len(), 2);
    let i = strains.iter().position(|s| s.frag_versions.len() > 1).unwrap();
    a.resolve_conflict(b"/f", Resolution::ChooseStrain(i)).unwrap();
    assert!(!a.has_conflict(b"/f").unwrap());
    let head = &a.unit_strains(b"/f").unwrap()[0];
    let sealed = head.frag_versions.iter().filter(|v| **v != 0).count();
    assert_eq!((head.frag_versions.len() as u64, sealed), (size >> 22, 2));
    assert_eq!(a.content_len("/f").unwrap(), size);
    assert_eq!(a.read_at("/f", 0, 6).unwrap(), b"of b\0\0");
    assert_eq!(a.read_at("/f", size / 2 - 1, 8).unwrap(), b"\0middle\0");
    assert_eq!(a.read_at_commit(commit, "/f").unwrap(), b"of a");
    assert_eq!(a.layout_conflicts().unwrap(), Vec::<String>::new());
    assert!(check(&a).ok);

    // The other replica takes the resolution.
    pull_record(&a, &mut b);
    pull_blocks(&a, &mut b, uuid);
    assert!(!b.has_conflict(b"/f").unwrap());
    assert_eq!(b.content_len("/f").unwrap(), size);
    assert_eq!(b.read_at("/f", size / 2 - 1, 8).unwrap(), b"\0middle\0");
    assert!(check(&b).ok, "{:?}", check(&b));
}

/// Sizes around the fragment bounds, chosen from either side: the content is
/// that of the version chosen.
#[test]
fn a_chosen_version_of_any_size_reads_the_same() {
    for (mine, theirs) in [(0usize, 70_000usize), (70_000, 0), (4_096, 300_000), (300_000, 4_097), (5, 16_385), (16_384, 3)] {
        for choose_long in [false, true] {
            let mut a = engine(1);
            a.create_unit("/f").unwrap();
            a.write("/f", 0, b"base").unwrap();
            let mut b = engine(2);
            let uuid = pull_record(&a, &mut b);
            pull_blocks(&a, &mut b, uuid);
            for (e, seed, len) in [(&mut a, 3, mine), (&mut b, 4, theirs)] {
                e.truncate("/f", 0).unwrap();
                if len > 0 {
                    e.write("/f", 0, &bytes(seed, len)).unwrap();
                }
            }
            pull_record(&b, &mut a);
            pull_blocks(&b, &mut a, uuid);
            let n = a.unit_strains(b"/f").unwrap().len();
            if mine == 0 || theirs == 0 {
                // No conflict: a content the other side has not seen wins
                // over none, in the fragment size it has there.
                assert_eq!(n, 1, "{mine} and {theirs}");
                let want = if mine == 0 { bytes(4, theirs) } else { bytes(3, mine) };
                assert!(a.read("/f").unwrap() == want, "{mine} and {theirs}");
                assert!(check(&a).ok, "{:?}", check(&a));
                pull_record(&a, &mut b);
                pull_blocks(&a, &mut b, uuid);
                assert!(b.read("/f").unwrap() == want, "{mine} and {theirs}");
                assert!(check(&b).ok, "{:?}", check(&b));
                continue;
            }
            assert_eq!(n, 2, "{mine} and {theirs}");
            let sides: Vec<Vec<u8>> = (0..n).map(|i| a.read_strain("/f", i).unwrap()).collect();
            let i = usize::from((sides[1].len() > sides[0].len()) == choose_long);
            a.resolve_conflict(b"/f", Resolution::ChooseStrain(i)).unwrap();
            assert!(a.read("/f").unwrap() == sides[i], "{mine} and {theirs}, {i}");
            assert!(check(&a).ok);
            assert_eq!(a.layout_conflicts().unwrap(), Vec::<String>::new());
        }
    }
}

/// An old version in pieces is the one `checkout` gives, and an error of the
/// receiver ends it.
#[test]
fn an_old_version_comes_in_pieces() {
    let mut e = engine(1);
    e.create_unit("/f").unwrap();
    e.write("/f", 0, &bytes(5, 40_000)).unwrap();
    e.extend("/f", 6 << 20).unwrap();
    e.write("/f", 5 << 20, &bytes(6, 9_000)).unwrap();
    e.commit(&["/f"], "one", "").unwrap();
    let version = e.history("/f").unwrap()[0];
    let want = e.read("/f").unwrap();
    e.write("/f", 100, &bytes(7, 30_000)).unwrap();
    assert!(e.checkout("/f", version).unwrap() == want);
    let (mut got, mut longest) = (Vec::new(), 0);
    e.checkout_to("/f", version, &mut |piece| {
        longest = longest.max(piece.len());
        got.extend_from_slice(piece);
        Ok(())
    })
    .unwrap();
    assert!(got == want && longest < want.len(), "{} bytes, pieces of {longest}", got.len());
    match e.checkout_to("/f", version, &mut |_| Err(Error::Io(std::io::Error::other("full")))) {
        Err(Error::Io(e)) => assert_eq!(e.to_string(), "full"),
        other => panic!("{other:?}"),
    }
}

/// A write that waits in the WAL past the end of the file: the length has it,
/// and a read in the gap before it gives zeros, not the end of the file.
#[test]
fn a_gap_before_a_waiting_write_reads_as_zeros() {
    let mut e = engine(1);
    e.create_unit("/f").unwrap();
    e.write("/f", 0, b"front").unwrap();
    e.enable_wal().unwrap();
    e.write_async("/f", 1_000, b"back").unwrap();
    let mut want = b"front".to_vec();
    want.resize(1_000, 0);
    want.extend_from_slice(b"back");
    assert_eq!(e.content_len("/f").unwrap(), 1_004);
    assert_eq!(e.read("/f").unwrap(), want);
    for (at, len) in [(0, 5), (3, 10), (5, 1), (100, 50), (990, 100), (1_002, usize::MAX), (1_004, 9), (5_000, 9)] {
        let from = at.min(want.len());
        let to = from + len.min(want.len() - from);
        assert_eq!(e.read_at("/f", at as u64, len).unwrap(), want[from..to], "{len} at {at}");
    }
    e.checkpoint().unwrap();
    assert_eq!(e.read("/f").unwrap(), want);
}

/// Holes on one side, another fragment size on the other: both replicas end
/// with the same content and fragment size, whichever takes the other first.
#[test]
fn concurrent_growth_to_another_fragment_size() {
    // (size here, size there, first bytes there)
    for (mine, theirs, written) in [(9_000u64, 300_000u64, 0usize), (9_000, 300_000, 5), (300_000, 9_000, 5), (70_000, 70_000, 0), (0, 300_000, 0)] {
        for a_first in [true, false] {
            let mut a = engine(1);
            a.create_unit("/f").unwrap();
            let mut b = engine(2);
            let uuid = pull_record(&a, &mut b);
            a.extend("/f", mine).unwrap();
            // The same size in another fragment size: grown, then cut.
            b.extend("/f", theirs.max(300_000)).unwrap();
            b.truncate("/f", theirs).unwrap();
            if written > 0 {
                b.write("/f", 0, &bytes(8, written)).unwrap();
            }
            let what = format!("{mine}, {theirs}, {written}, {a_first}");
            for i in 0..4 {
                let (from, to) = if (i % 2 == 0) == a_first { (&a, &mut b) } else { (&b, &mut a) };
                pull_record(from, to);
                pull_blocks(from, to, uuid);
            }
            let state = |e: &Engine| {
                let mut strains: Vec<(u8, Vec<u8>)> = (0..e.unit_strains(b"/f").unwrap().len())
                    .map(|i| (e.unit_strains(b"/f").unwrap()[i].fragsize_exp, e.read_strain("/f", i).unwrap()))
                    .collect();
                strains.sort();
                strains
            };
            assert!(state(&a) == state(&b), "{what}");
            assert!(check(&a).ok && check(&b).ok, "{what}: {:?} {:?}", check(&a), check(&b));
            if written > 0 {
                assert!(state(&a).iter().any(|(_, c)| c.starts_with(&bytes(8, written))), "{what}");
            }
        }
    }
}

/// `history` names what `checkout` reads: a growth into another fragment size
/// keeps the versions a commit holds.  Before, the others were named, and
/// `checkout` of them failed as if the container were damaged.
#[test]
fn history_names_the_versions_that_are_kept() {
    let mut e = engine(1);
    e.create_unit("/f").unwrap();
    let mut held = Vec::new();
    for i in 0..4u8 {
        e.write("/f", 0, &bytes(i, 3_000)).unwrap();
        if i % 2 == 1 {
            e.commit(&["/f"], "held", "").unwrap();
            held.push((e.history("/f").unwrap()[0], bytes(i, 3_000)));
        }
    }
    let gone = e.history("/f").unwrap()[1];
    assert_eq!(e.checkout("/f", gone).unwrap(), bytes(2, 3_000));
    assert_eq!(e.history("/f").unwrap().len(), 4);
    // One of the uncommitted versions is still the head's when the file grows.
    e.write("/f", 0, &bytes(9, 3_000)).unwrap();
    let head = e.history("/f").unwrap()[0];
    e.extend("/f", 300_000).unwrap();
    let left = e.history("/f").unwrap();
    assert!(!left.contains(&head), "{left:?}");
    match e.checkout("/f", head) {
        Err(Error::NotFound(m)) => assert!(m.contains("no commit holds"), "{m}"),
        other => panic!("{other:?}"),
    }
    for version in &left {
        e.checkout("/f", *version).unwrap();
    }
    for (version, content) in &held {
        assert!(left.contains(version), "{left:?}");
        assert!(e.checkout("/f", *version).unwrap() == *content);
    }
    e.evict(i64::MAX / 4).unwrap();
    for version in e.history("/f").unwrap() {
        e.checkout("/f", version).unwrap();
    }
    for (version, content) in &held {
        assert!(e.checkout("/f", *version).unwrap() == *content);
    }
}

/// A unit written by its raw key gets larger fragments as it grows, as one
/// written by its path, and its old versions stay.
#[test]
fn a_raw_key_unit_outgrows_its_fragments() {
    for suite in SUITES {
        let dir = tempfile::tempdir().unwrap();
        let mut e = Engine::create_with_cipher_and_key(&dir.path().join("c.sfs"), suite, KEY).unwrap();
        let (key, len) = (b"\x01raw\xff".as_slice(), 3 << 20);
        let content = bytes(3, len);
        e.create_unit_raw_key(key).unwrap();
        e.create_unit("/p").unwrap();
        for at in (0..len).step_by(100_000) {
            let part = &content[at..len.min(at + 100_000)];
            e.write_raw_key(key, at as u64, part).unwrap();
            e.write("/p", at as u64, part).unwrap();
        }
        assert!(e.read_raw_key(key).unwrap() == content);
        let (raw, path) = (e.unit_summary_raw_key(key).unwrap(), e.unit_summary("/p").unwrap());
        assert_eq!((raw.size, raw.fragment_count), (len as u64, path.fragment_count));
        assert_eq!(raw.fragment_count, 12);
        assert!(e.write_raw_key(key, len as u64 + 1, b"behind a gap").is_err());
        assert!(e.write_raw_key(key, 0, b"").is_err());
        assert!(e.write_raw_key(b"no such key", 0, b"x").is_err());
        assert!(e.read_raw_key(key).unwrap() == content);
    }
}
