//! A replaced fragment's block is free again after the header commit,
//! and a header commit outside `publish` names where the WAL
//! region is.

use sfs_core::crypto::keypair_from_seed;
use sfs_core::unit::StreamKind;
use sfs_core::version::store::Engine;

const KEY: [u8; 32] = [0x2f; 32];
const OWNER: [u8; 32] = [0x41; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(13) ^ (i >> 10) as u8).collect()
}

/// Each round replaces the last fragment twice (at least 128 KiB each).
/// Before, every replaced block stayed allocated until the next open.
#[test]
fn truncate_and_extend_release_the_replaced_block() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit("/f").unwrap();
    let mut want = bytes(1, 5 << 20);
    e.write("/f", 0, &want).unwrap();
    let rec = e.read_record_at(e.head_record_addr("/f").unwrap()).unwrap();
    let frag = 1u64 << rec.streams[StreamKind::Content as usize].as_ref().unwrap().fragsize_exp;
    assert!(frag >= 128 << 10, "the scenario needs large fragments: {frag}");
    // The last fragment stays more than half full.
    want.truncate(want.len() - (want.len() as u64 % frag) as usize);
    let len = want.len() as u64;
    e.truncate("/f", len).unwrap();

    const ROUNDS: u64 = 40;
    let before = e.alloc_live_hwm();
    for i in 0..ROUNDS {
        e.truncate("/f", len - 1 - i).unwrap();
        want.truncate((len - 1 - i) as usize);
        e.extend("/f", len).unwrap();
        want.resize(len as usize, 0);
    }
    let grown = e.alloc_live_hwm() - before;
    assert!(grown < ROUNDS * frag, "{grown} bytes for {ROUNDS} rounds with fragments of {frag} bytes");
    assert!(e.read("/f").unwrap() == want);
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
    let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    assert!(r.read("/f").unwrap() == want, "reopened");
}

/// A `write` that moves the last fragment to a larger slot, one block per
/// round, releases the old slot.  No round finds a released slot that is
/// large enough, so the next unit is what goes there.
#[test]
fn a_moved_fragment_releases_its_old_slot() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit("/f").unwrap();
    let mut want = bytes(2, (5 << 20) + 4096);
    e.write("/f", 0, &want).unwrap();
    for i in 0..25u8 {
        let add = bytes(i, 4096);
        e.write("/f", want.len() as u64, &add).unwrap();
        want.extend_from_slice(&add);
    }
    // The released slots have 1 to 25 blocks: room for 72 fragments of 16 KiB.
    let other = bytes(3, 240 << 10);
    e.create_unit("/g").unwrap();
    let before = e.alloc_live_hwm();
    e.write("/g", 0, &other).unwrap();
    let grown = e.alloc_live_hwm() - before;
    assert!(grown < other.len() as u64 / 2, "{grown} bytes for {} in released slots", other.len());
    let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    for (e, what) in [(&e, "in the session"), (&r, "reopened")] {
        assert!(e.read("/f").unwrap() == want, "{what}: /f");
        assert!(e.read("/g").unwrap() == other, "{what}: /g");
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}");
    }
}

/// Released blocks are used again, and every version stays readable.
#[test]
fn history_outlives_the_released_blocks() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit("/f").unwrap();
    e.write("/f", 0, &bytes(3, 300_000)).unwrap();
    let c = e.commit(&["/f"], "c", "").unwrap();
    let mut versions = vec![(e.unit_versions("/f").unwrap().0, e.read("/f").unwrap())];
    for i in 0..12u64 {
        e.begin_batch();
        e.truncate("/f", 290_000 - i * 5_000).unwrap();
        e.create_unit(&format!("/n{i}")).unwrap();
        e.write(&format!("/n{i}"), 0, &bytes(i as u8, 60_000)).unwrap();
        e.commit_batch().unwrap();
        versions.push((e.unit_versions("/f").unwrap().0, e.read("/f").unwrap()));
        e.extend("/f", 295_000 + i).unwrap();
        versions.push((e.unit_versions("/f").unwrap().0, e.read("/f").unwrap()));
    }
    let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    for (e, what) in [(&e, "in the session"), (&r, "reopened")] {
        for (v, want) in &versions {
            assert!(e.checkout("/f", *v).unwrap() == *want, "{what}: version {v:#x}");
        }
        assert!(e.read_at_commit(c, "/f").unwrap() == bytes(3, 300_000), "{what}: the commit");
        for i in 0..12u64 {
            assert!(e.read(&format!("/n{i}")).unwrap() == bytes(i as u8, 60_000), "{what}: /n{i}");
        }
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}");
    }
}

/// `write_raw_key` keeps the replaced version for the commit that pins it.
/// Before, the new head kept the commit's pin bit, and the version was not in
/// the tail.
#[test]
fn write_raw_key_keeps_the_pinned_version() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit("/k").unwrap();
    let old = bytes(4, 50_000);
    e.write_raw_key(b"/k", 0, &old).unwrap();
    let v = e.unit_versions("/k").unwrap().0;
    let c = e.commit(&["/k"], "c", "").unwrap();
    e.write_raw_key(b"/k", 10, &[0xee; 45_000]).unwrap();
    let mut new = old.clone();
    new[10..45_010].fill(0xee);
    let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    for (e, what) in [(&e, "in the session"), (&r, "reopened")] {
        assert!(e.read("/k").unwrap() == new, "{what}: the head");
        assert!(e.read_at_commit(c, "/k").unwrap() == old, "{what}: the commit");
        assert!(e.checkout("/k", v).unwrap() == old, "{what}: the version");
    }
}

/// A Writer-Set change places its blob; in WAL mode that can move the WAL region.
/// Its header named the old place: the next open cut the file behind the old
/// region, and an acknowledged `write_async` was not replayed.
#[test]
fn a_writer_set_change_that_moves_the_wal_is_reopened() {
    let mut moved = 0;
    for size in [20_000, 100_000, 300_000] {
        let dir = tempfile::tempdir().unwrap();
        let (file, copy) = (dir.path().join("w.sfs"), dir.path().join("copy.sfs"));
        let mut e = Engine::create_writerset_with_key(&file, KEY, OWNER).unwrap();
        e.create_unit("/f").unwrap();
        let mut want = bytes(5, size);
        e.write("/f", 0, &want).unwrap();
        // Without gaps and without room at the end the blob needs new space.
        e.gc(0, &Default::default()).unwrap();
        e.enable_wal().unwrap();
        for i in 0..4u8 {
            let len = e.container_len();
            if i == 0 {
                // A blob larger than any rest the file can end with.
                let mut set = e.current_writer_set().unwrap().clone();
                set.epoch += 1;
                set.writers.extend((0..4000u32).map(|n| {
                    let mut key = [0x77; 32];
                    key[..4].copy_from_slice(&n.to_le_bytes());
                    key
                }));
                assert!(e.adopt_writer_set(set.seal(&keypair_from_seed(&OWNER).1)).unwrap());
            } else {
                e.add_writer(keypair_from_seed(&[0x80 + i; 32]).0).unwrap();
            }
            moved += usize::from(e.container_len() > len);
            let at = usize::from(i) * 100;
            e.write_async("/f", at as u64, &[i; 100]).unwrap();
            want[at..at + 100].fill(i);
            std::fs::copy(&file, &copy).unwrap();
            let what = format!("{size} bytes, change {i}");
            let r = Engine::open_writerset_with_key(&copy, KEY, OWNER).unwrap_or_else(|e| panic!("{what}: open: {e:?}"));
            assert!(r.read("/f").unwrap() == want, "{what}: /f");
            assert_eq!(r.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}");
        }
    }
    assert!(moved > 0, "no writer-set change moved the WAL region: the test does not cover the case");
}

/// A Writer-Set change commits the header itself.  Inside a batch that would
/// end the batch's protection of the slots it has overwritten in place.
#[test]
fn a_writer_set_change_is_refused_in_a_batch() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("b.sfs");
    let mut e = Engine::create_writerset_with_key(&file, KEY, OWNER).unwrap();
    e.create_unit("/f").unwrap();
    e.write("/f", 0, &bytes(6, 20_000)).unwrap();
    let new = keypair_from_seed(&[0x90; 32]).0;
    e.begin_batch();
    e.write("/f", 0, &bytes(7, 20_000)).unwrap();
    assert!(e.add_writer(new).is_err(), "inside a batch");
    e.commit_batch().unwrap();
    assert!(e.transaction(|e| e.add_writer(new)).is_err(), "inside a transaction");
    e.add_writer(new).unwrap();
    assert_eq!(e.read("/f").unwrap(), bytes(7, 20_000));
}
