//! `Engine::make_room`: a full container that cannot grow takes new data again,
//! in the order nothing named, removed files, old versions, and loses nothing
//! somebody can still ask for by name.

use std::collections::HashSet;

use sfs_core::crypto::{CIPHER_AES256_GCM, CIPHER_NONE};
use sfs_core::retention::EvictionStrategy;
use sfs_core::version::store::{removed_key, Engine, GcOptions, RoomOptions, NODE};
use sfs_core::Error;

const KEY: [u8; 32] = [0x42; 32];
const MIB: usize = 1 << 20;

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(31) ^ (i >> 9) as u8).collect()
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn device(mib: usize) -> Engine {
    Engine::create_fixed_in_memory_with_cipher_and_key((mib * MIB) as u64, CIPHER_AES256_GCM, KEY).unwrap()
}

fn no_conflicts(e: &Engine) {
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

fn full(e: &Error) -> bool {
    matches!(e, Error::Io(e) if e.kind() == std::io::ErrorKind::StorageFull)
}

fn put(e: &mut Engine, path: &str, content: &[u8]) -> Result<(), Error> {
    if e.uuid_for_path(path).is_err() {
        e.create_unit(path)?;
    }
    e.write(path, 0, content)
}

/// Writes `/0`, `/1`, … of `size` bytes until the container is full, but for a
/// megabyte: each change needs some room.
fn fill(e: &mut Engine, size: usize) -> usize {
    for i in 0.. {
        if room(e) < (size + MIB) as u64 {
            return i;
        }
        if let Err(err) = put(e, &format!("/{i}"), &bytes(i as u8, size)) {
            assert!(full(&err), "{err:?}");
            if e.uuid_for_path(&format!("/{i}")).is_ok() {
                e.remove(&format!("/{i}")).unwrap();
            }
            return i;
        }
    }
    unreachable!()
}

fn room(e: &Engine) -> u64 {
    e.room(NODE)
}

fn with_old() -> RoomOptions {
    RoomOptions { old_versions: true, ..RoomOptions::default() }
}

/// Before, the space of a removed file came back after 30 days with `sfs gc`,
/// however full the container was.
#[test]
fn a_removed_file_makes_room_for_a_new_one() {
    let mut e = device(64);
    let n = fill(&mut e, 4 * MIB);
    assert!(n > 10, "{n} files");
    e.remove("/3").unwrap();
    assert!(full(&put(&mut e, "/new", &bytes(0x77, 8 * MIB)).unwrap_err()));
    e.make_room(now(), 0, &RoomOptions::default()).unwrap();
    let before = room(&e);
    let r = e.make_room(now(), 3 * MIB as u64, &RoomOptions::default()).unwrap();
    assert_eq!((r.units_released, r.versions_dropped), (1, 0), "{r:?}");
    assert!(r.gained >= 3 * MIB as u64, "{r:?}");
    assert_eq!(room(&e), before + r.gained);
    put(&mut e, "/new", &bytes(0x77, 3 * MIB)).unwrap();
    no_conflicts(&e);
    let e = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    assert!(e.read("/new").unwrap() == bytes(0x77, 3 * MIB));
    for i in (0..n).filter(|&i| i != 3) {
        assert!(e.read(&format!("/{i}")).unwrap() == bytes(i as u8, 4 * MIB), "/{i}");
    }
    no_conflicts(&e);
}

/// The file removed first goes first, and one that is open stays.
#[test]
fn the_oldest_removal_goes_first() {
    let mut e = device(64);
    for i in 0..4u8 {
        put(&mut e, &format!("/{i}"), &bytes(i, 2 * MIB)).unwrap();
    }
    let uuid: Vec<_> = (0..4).map(|i| e.uuid_for_path(&format!("/{i}")).unwrap()).collect();
    for i in [2, 0, 3, 1] {
        e.remove(&format!("/{i}")).unwrap();
    }
    let content = |e: &Engine, i: usize| e.read(&removed_key(&uuid[i])).map(|c| c.len());
    let options = RoomOptions { in_use: HashSet::from([uuid[2]]), ..with_old() };
    let r = e.make_room(now(), MIB as u64, &options).unwrap();
    assert_eq!(r.units_released, 1, "{r:?}");
    let left: Vec<bool> = (0..4).map(|i| content(&e, i).is_ok_and(|n| n == 2 * MIB)).collect();
    assert_eq!(left, [false, true, true, true]);
    // All that is not in use, however much is asked for.
    let r = e.make_room(now(), 1 << 40, &options).unwrap();
    assert_eq!(r.units_released, 2, "{r:?}");
    assert_eq!(content(&e, 2).unwrap(), 2 * MIB);
    no_conflicts(&e);
}

/// Old versions go last, the oldest first, and what a commit names stays.  The
/// room is for new data: before, a gap in the tail took only other old versions.
#[test]
fn old_versions_make_room_and_commits_keep_theirs() {
    let mut e = device(64);
    put(&mut e, "/pinned", &bytes(1, 4 * MIB)).unwrap();
    let c = e.commit(&["/pinned"], "c", "").unwrap();
    put(&mut e, "/pinned", &bytes(2, 4 * MIB)).unwrap();
    put(&mut e, "/f", &bytes(3, 4 * MIB)).unwrap();
    let mut versions = 0;
    for i in 0u8.. {
        if let Err(err) = e.write_with_timestamp("/f", 0, &bytes(0x10 + i, 4 * MIB), now() - 1_000 + i64::from(i)) {
            assert!(full(&err), "{err:?}");
            break;
        }
        versions += 1;
    }
    assert!(versions > 5, "{versions}");
    let last = e.read("/f").unwrap();
    let of_removed = e.make_room(now(), 10 * MIB as u64, &RoomOptions::default()).unwrap();
    assert_eq!((of_removed.versions_dropped, of_removed.units_released), (0, 0));
    let old = e.history("/f").unwrap();
    let r = e.make_room(now(), 10 * MIB as u64, &with_old()).unwrap();
    assert!(r.gained >= 10 * MIB as u64 && r.versions_dropped > 0, "{r:?}");
    assert!(e.history("/f").unwrap().len() <= old.len());
    put(&mut e, "/new", &bytes(9, 8 * MIB)).unwrap();
    // Everything: what is left is what the commit names.
    e.make_room(now(), 1 << 40, &with_old()).unwrap();
    no_conflicts(&e);
    let mut e = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    assert!(e.read_at_commit(c, "/pinned").unwrap() == bytes(1, 4 * MIB));
    assert!(e.read("/pinned").unwrap() == bytes(2, 4 * MIB));
    assert!(e.read("/f").unwrap() == last);
    assert!(e.read("/new").unwrap() == bytes(9, 8 * MIB));
    assert_eq!(e.make_room(now(), 1 << 40, &with_old()).unwrap().versions_dropped, 0);
    no_conflicts(&e);
}

/// Two kept versions move up, the large one to a gap below the old place of the
/// small one: that place is free and must not read as a version any more.
#[test]
fn the_old_place_of_a_moved_version_is_free() {
    let mut e = device(16);
    let (small, large) = (3_000, 6 << 14); // Whole fragments.
    put(&mut e, "/s", &bytes(1, small)).unwrap();
    put(&mut e, "/l", &bytes(2, large)).unwrap();
    let c = e.commit(&["/s", "/l"], "c", "").unwrap();
    put(&mut e, "/s-old", &bytes(3, small)).unwrap();
    put(&mut e, "/l-old", &bytes(4, large)).unwrap();
    // The tail grows down: a small gap, the small version, a large gap, the
    // large version.
    for (i, (path, len)) in [("/s-old", small), ("/s", small), ("/l-old", large), ("/l", large)].into_iter().enumerate() {
        put(&mut e, path, &bytes(0x10 + i as u8, len)).unwrap();
    }
    let r = e.make_room(now() + 10, 1 << 40, &with_old()).unwrap();
    assert!(r.versions_dropped > 0, "{r:?}");
    no_conflicts(&e);
    let mut e = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    no_conflicts(&e);
    assert!(e.read_at_commit(c, "/s").unwrap() == bytes(1, small));
    assert!(e.read_at_commit(c, "/l").unwrap() == bytes(2, large));
    assert_eq!(e.make_room(now() + 10, 1 << 40, &with_old()).unwrap().versions_dropped, 0);
}

/// Under KeepAll nothing goes.
#[test]
fn keep_all_keeps_all() {
    let mut e = device(32);
    put(&mut e, "/f", &bytes(1, 4 * MIB)).unwrap();
    put(&mut e, "/f", &bytes(2, 4 * MIB)).unwrap();
    put(&mut e, "/g", &bytes(3, 4 * MIB)).unwrap();
    e.remove("/g").unwrap();
    let options = RoomOptions { strategy: Some(EvictionStrategy::KeepAll), ..with_old() };
    let r = e.make_room(now() + 1_000_000_000, 1 << 40, &options).unwrap();
    assert_eq!((r.units_released, r.versions_dropped), (0, 0), "{r:?}");
}

/// `gc` runs in a container without a free block, and gives the room of old
/// versions to new data also where the container cannot get shorter.
#[test]
fn gc_works_in_a_full_container() {
    let mut e = device(64);
    put(&mut e, "/f", &bytes(1, 16 * MIB)).unwrap();
    put(&mut e, "/f", &bytes(2, 16 * MIB)).unwrap();
    let n = fill(&mut e, 400_000);
    while put(&mut e, "/small", &[1; 5_000]).is_ok() && e.rename("/small", &format!("/s{}", room(&e))).is_ok() {}
    for i in 0..n {
        e.remove(&format!("/{i}")).unwrap_or_else(|err| assert!(full(&err), "{err:?}"));
    }
    let before = room(&e);
    let horizon = GcOptions { keep_removed: Some(0), strategy: Some(EvictionStrategy::Horizon { keep: 0 }), ..GcOptions::default() };
    e.gc(now() + 10, &horizon).unwrap();
    assert!(room(&e) >= before + 14 * MIB as u64, "{} after {before}", room(&e));
    put(&mut e, "/new", &bytes(7, 12 * MIB)).unwrap();
    no_conflicts(&e);
    assert!(e.read("/f").unwrap() == bytes(2, 16 * MIB));
}

/// What a full container has no room for is cut off without a copy; a commit
/// keeps its version.
#[test]
fn a_file_is_cut_where_there_is_no_room_for_its_old_version() {
    let mut e = device(32);
    put(&mut e, "/f", &bytes(1, 16 * MIB)).unwrap();
    put(&mut e, "/g", &bytes(2, 10 * MIB)).unwrap();
    assert!(full(&e.truncate("/f", 0).unwrap_err()));
    assert!(e.read("/f").unwrap() == bytes(1, 16 * MIB), "a cut that failed changed nothing");
    let before = room(&e);
    e.without_old_versions(|e| e.truncate("/f", 5_000)).unwrap();
    assert!(e.read("/f").unwrap() == bytes(1, 16 * MIB)[..5_000]);
    assert!(room(&e) > before + 15 * MIB as u64);
    // The room lies in gaps now: new content goes there, an old version does not.
    assert!(full(&e.write("/g", 0, &bytes(3, 10 * MIB)).unwrap_err()));
    e.without_old_versions(|e| e.write("/g", 0, &bytes(3, 10 * MIB))).unwrap();
    // A commit keeps its version, once the end of the data makes room for it.
    let c = e.commit(&["/g"], "c", "").unwrap();
    e.gc(now(), &strategy(EvictionStrategy::Horizon { keep: 0 })).unwrap();
    put(&mut e, "/top", &bytes(4, 4 * MIB)).unwrap();
    let want = e.read("/g").unwrap();
    if e.without_old_versions(|e| e.truncate("/g", 0)).is_err() {
        e.make_room(now(), 0, &RoomOptions { in_one_piece: 11 * MIB as u64, ..RoomOptions::default() }).unwrap();
        e.without_old_versions(|e| e.truncate("/g", 0)).unwrap();
    }
    assert!(e.read("/g").unwrap().is_empty());
    assert!(want == bytes(3, 10 * MIB) && e.read_at_commit(c, "/g").unwrap() == want);
    assert!(e.read("/top").unwrap() == bytes(4, 4 * MIB));
    no_conflicts(&e);
}

fn strategy(s: EvictionStrategy) -> GcOptions {
    GcOptions { strategy: Some(s), ..GcOptions::default() }
}

/// Only gaps are free, and the next change replaces what a commit names: the
/// end of the data moves into the gaps.
#[test]
fn content_moves_into_the_gaps_for_a_pinned_version() {
    let mut e = device(64);
    put(&mut e, "/pinned", &bytes(1, 6 * MIB)).unwrap();
    let c = e.commit(&["/pinned"], "c", "").unwrap();
    let n = fill(&mut e, 5 * MIB);
    (0..n / 2).for_each(|i| e.remove(&format!("/{i}")).unwrap());
    let r = e.make_room(now(), 20 * MIB as u64, &with_old()).unwrap();
    assert!(r.gained >= 20 * MIB as u64, "{r:?}");
    let new = bytes(2, 6 * MIB);
    assert!(full(&e.without_old_versions(|e| e.write("/pinned", 0, &new)).unwrap_err()));
    e.make_room(now(), 0, &RoomOptions { in_one_piece: 7 * MIB as u64, ..RoomOptions::default() }).unwrap();
    no_conflicts(&e);
    e.write("/pinned", 0, &new).unwrap();
    let e = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    assert!(e.read("/pinned").unwrap() == new);
    assert!(e.read_at_commit(c, "/pinned").unwrap() == bytes(1, 6 * MIB));
    (n / 2..n).for_each(|i| assert!(e.read(&format!("/{i}")).unwrap() == bytes(i as u8, 5 * MIB), "/{i}"));
    no_conflicts(&e);
}

/// A failed write or a crash at any point leaves every file and every commit.
fn fail_writes(part: usize) {
    let mut e = Engine::create_fixed_in_memory_with_cipher_and_key(12 * MIB as u64, CIPHER_NONE, KEY).unwrap();
    put(&mut e, "/pinned", &bytes(1, 300_000)).unwrap();
    let c = e.commit(&["/pinned"], "c", "").unwrap();
    for i in 0..6u8 {
        put(&mut e, "/pinned", &bytes(i, 300_000)).unwrap();
        put(&mut e, "/f", &bytes(0x20 + i, 200_000)).unwrap();
    }
    let n = fill(&mut e, 150_000);
    (0..n).step_by(2).for_each(|i| e.remove(&format!("/{i}")).unwrap());
    let all = |e: &Engine| {
        let mut all: Vec<_> = e.list("/").unwrap().into_iter().map(|p| (e.read(&p).unwrap(), p)).collect();
        all.push((e.read_at_commit(c, "/pinned").unwrap(), "commit".into()));
        all
    };
    let (image, want) = (e.snapshot().unwrap(), all(&e));
    let open = |image: Vec<u8>| Engine::open_in_memory_with_key(image, KEY).unwrap();
    for at in (part as u64..60).step_by(PARTS).chain((60 + 7 * part as u64..).step_by(7 * PARTS)) {
        let mut e = open(image.clone());
        e.fail_write_after(Some(at));
        let done = e.make_room(now(), 1 << 40, &with_old()).is_ok();
        e.fail_write_after(None);
        let crashed = open(e.snapshot().unwrap());
        assert!(all(&crashed) == want, "crash at write {at}");
        no_conflicts(&crashed);
        assert!(all(&e) == want, "failed write {at}");
        no_conflicts(&e);
        e.make_room(now(), 1 << 40, &with_old()).unwrap_or_else(|err| panic!("the run after a failure at write {at}: {err:?}"));
        assert!(all(&e) == want, "run after a failure at write {at}");
        no_conflicts(&e);
        if done {
            assert!(at > 40, "the run wrote {at} times");
            return;
        }
    }
}

const PARTS: usize = 4;

#[test]
fn a_failure_at_any_write_loses_nothing_0() {
    fail_writes(0);
}

#[test]
fn a_failure_at_any_write_loses_nothing_1() {
    fail_writes(1);
}

#[test]
fn a_failure_at_any_write_loses_nothing_2() {
    fail_writes(2);
}

#[test]
fn a_failure_at_any_write_loses_nothing_3() {
    fail_writes(3);
}
