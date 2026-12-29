//! The name binding over the sync.
//!
//! The names of a unit are `(parent uuid, name)` pairs in its record with
//! their own version vector.  Concurrent changes are decided per replica: the
//! change that arrives later wins there, the replicas may differ afterwards
//! and the sync reports it.  What the sync cannot decide goes to the local
//! conflict list for the app.

use sfs_core::version::store::{BindingEvent, Engine, NameConflictKind, NameResolution};
use sfs_sync::{EngineTransport, LocalTransport, SyncEngine, SyncReport};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";

fn pair(dir: &TempDir) -> (Engine, Engine, LocalTransport) {
    let mut a = Engine::create(&dir.path().join("a.sfs")).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create(&dir.path().join("b.sfs")).unwrap();
    b.set_local_alias(2);
    (a, b, LocalTransport::new())
}

fn sync(e: &mut Engine, t: &mut LocalTransport) -> SyncReport {
    SyncEngine::sync(e, t, ACCOUNT).expect("sync")
}

fn put(e: &mut Engine, path: &str, data: &[u8]) {
    if e.uuid_for_path(path).is_err() {
        e.create_unit(path).unwrap();
    }
    e.write(path, 0, data).unwrap();
}

/// Both replicas hold the same units after A created them.
fn spread(a: &mut Engine, b: &mut Engine, t: &mut LocalTransport) {
    sync(a, t);
    sync(b, t);
    sync(a, t);
}

fn has_event(r: &SyncReport, f: impl Fn(&BindingEvent) -> bool) -> bool {
    r.name_events.iter().any(f)
}

#[test]
fn missing_parent_directories_are_created() {
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create(&dir.path().join("a.sfs")).unwrap();
    a.create_unit("/a/b/c").unwrap();
    let paths = a.list("/").unwrap();
    assert!(paths.contains(&"/a".to_string()), "{paths:?}");
    assert!(paths.contains(&"/a/b".to_string()), "{paths:?}");
    // The created directories carry no metadata.
    assert_eq!(a.read_meta("/a").unwrap().unwrap_or_default(), Vec::<u8>::new());
    // A parent path that names a file is refused.
    assert!(a.create_unit("/a/b/c/d").is_err());
}

/// A file that is removed while a program has it open is still written (the
/// mount does that under its tombstone key): the removal syncs all the same.
#[test]
fn a_write_to_a_removed_unit_does_not_bring_it_back() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/x", b"0");
    spread(&mut a, &mut b, &mut t);
    let key = sfs_core::version::store::removed_key(&a.uuid_for_path("/x").unwrap());
    a.remove("/x").unwrap();
    a.write(&key, 0, b"open").unwrap();
    a.write_meta(&key, b"m").unwrap();
    for round in 0..2 {
        for r in [sync(&mut a, &mut t), sync(&mut b, &mut t)] {
            assert_eq!((r.skipped, r.name_events), (vec![], vec![]), "round {round}");
        }
        for e in [&a, &b] {
            assert_eq!(e.list("/").unwrap(), Vec::<String>::new(), "round {round}");
        }
        a.write(&key, 0, b"more").unwrap();
    }
    assert_eq!(a.read(&key).unwrap(), b"more");
}

/// A file is replaced by a rename onto its name (a program that saves
/// through a temporary file): the peer gets the new file under the name and
/// no conflict, twice in a row and with a peer engine as the transport.
#[test]
fn a_file_replaced_by_a_rename_syncs_without_a_conflict() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/d/x", b"0");
    spread(&mut a, &mut b, &mut t);
    for round in 1..=3u8 {
        put(&mut a, "/d/x.lock", &[b'0' + round]);
        a.transaction(|e| {
            e.remove("/d/x")?;
            e.rename("/d/x.lock", "/d/x")
        })
        .unwrap();
        let reports = if round < 3 {
            vec![sync(&mut a, &mut t), sync(&mut b, &mut t)]
        } else {
            vec![SyncEngine::sync(&mut a, &mut EngineTransport::new(&mut b, ACCOUNT).unwrap(), ACCOUNT).unwrap()]
        };
        for r in reports {
            assert_eq!(r.skipped, vec![], "round {round}");
        }
        assert_eq!(b.read("/d/x").unwrap(), [b'0' + round], "round {round}");
        assert_eq!(b.name_conflicts().unwrap(), vec![], "round {round}");
        assert_eq!(b.list("/").unwrap(), ["/d", "/d/x"], "round {round}");
    }
}

#[test]
fn directory_rename_syncs_as_one_change() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    a.mkdir("/d").unwrap();
    put(&mut a, "/d/f", b"f");
    put(&mut a, "/d/s/g", b"g");
    spread(&mut a, &mut b, &mut t);
    let f = b.uuid_for_path("/d/f").unwrap();

    a.rename_prefix("/d", "/e").unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    assert_eq!(b.read("/e/f").unwrap(), b"f");
    assert_eq!(b.read("/e/s/g").unwrap(), b"g");
    assert!(b.read("/d/f").is_err());
    assert_eq!(b.uuid_for_path("/e/f").unwrap(), f);
    // The entries kept their records: only the directory's name changed.
    assert_eq!(b.binding_of(f).unwrap().unwrap().names[0].parent, b.uuid_for_path("/e").unwrap());
}

/// A removes /x while B changes it.  The change reaches A later and
/// brings /x back there; the removal reaches B later and removes it there.
#[test]
fn concurrent_remove_and_change_diverge_and_are_reported() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/x", b"x");
    spread(&mut a, &mut b, &mut t);
    let x = a.uuid_for_path("/x").unwrap();

    a.remove("/x").unwrap();
    put(&mut b, "/x", b"x changed on B");
    sync(&mut a, &mut t);
    let rb = sync(&mut b, &mut t);
    let ra = sync(&mut a, &mut t);

    assert!(b.read("/x").is_err(), "the later removal wins on B");
    assert!(has_event(&rb, |e| *e == BindingEvent::RemovedDespiteChange { uuid: x }), "{:?}", rb.name_events);
    assert_eq!(a.read("/x").unwrap(), b"x changed on B", "the later change wins on A");
    assert!(has_event(&ra, |e| *e == BindingEvent::Revived { uuid: x }), "{:?}", ra.name_events);
}

/// Concurrent renames of one unit, the later arrival wins per replica.
#[test]
fn concurrent_renames_are_reported() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/x", b"x");
    spread(&mut a, &mut b, &mut t);
    let x = a.uuid_for_path("/x").unwrap();

    a.rename("/x", "/a").unwrap();
    b.rename("/x", "/b").unwrap();
    sync(&mut a, &mut t);
    let rb = sync(&mut b, &mut t);
    let ra = sync(&mut a, &mut t);

    assert!(has_event(&rb, |e| *e == BindingEvent::NamesDiverged { uuid: x }), "{:?}", rb.name_events);
    assert!(has_event(&ra, |e| *e == BindingEvent::NamesDiverged { uuid: x }), "{:?}", ra.name_events);
    for e in [&a, &b] {
        let named: Vec<bool> = ["/a", "/b", "/x"].iter().map(|p| e.uuid_for_path(p).is_ok()).collect();
        assert_eq!(named.iter().filter(|&&n| n).count(), 1, "{named:?}");
        assert!(e.uuid_for_path("/x").is_err());
    }
}

/// The app takes the other replica's unit; the own one is removed and
/// the removal reaches the other replica, whose conflict entry then goes.
#[test]
fn take_theirs_resolves_on_both_replicas() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/n", b"n from A");
    put(&mut b, "/n", b"n from B");
    let ua = a.uuid_for_path("/n").unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert_eq!(b.name_conflicts().unwrap().len(), 1);

    b.resolve_name_conflict(ua, NameResolution::TakeTheirs).unwrap();
    assert_eq!(b.uuid_for_path("/n").unwrap(), ua);
    assert_eq!(b.name_conflicts().unwrap(), vec![]);
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert_eq!(a.uuid_for_path("/n").unwrap(), ua);
    assert_eq!(a.name_conflicts().unwrap(), vec![], "the other unit was removed");
}

/// A new name for the other replica's unit reaches that replica.
#[test]
fn rename_theirs_reaches_the_other_replica() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/n", b"n from A");
    put(&mut b, "/n", b"n from B");
    let (ua, ub) = (a.uuid_for_path("/n").unwrap(), b.uuid_for_path("/n").unwrap());
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);

    b.resolve_name_conflict(ua, NameResolution::RenameTheirs("/n-from-a".into())).unwrap();
    assert_eq!(b.uuid_for_path("/n").unwrap(), ub);
    assert_eq!(b.uuid_for_path("/n-from-a").unwrap(), ua);
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert_eq!(a.uuid_for_path("/n-from-a").unwrap(), ua);
    assert_eq!(a.uuid_for_path("/n").unwrap(), ub, "B's unit takes the freed name on A");
    assert_eq!(a.name_conflicts().unwrap(), vec![]);
}

/// The conflict list survives a reopen; `KeepMine` closes the entry without
/// removing the other unit.
#[test]
fn conflict_list_survives_reopen() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/n", b"A");
    put(&mut b, "/n", b"B");
    let ua = a.uuid_for_path("/n").unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    drop(b);
    let mut b = Engine::open(&dir.path().join("b.sfs")).unwrap();
    b.set_local_alias(2);
    let list = b.name_conflicts().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].uuid, ua);
    b.resolve_name_conflict(ua, NameResolution::KeepMine).unwrap();
    assert_eq!(b.name_conflicts().unwrap(), vec![]);
    assert_eq!(b.read("/n").unwrap(), b"B");
    assert!(b.binding_of(ua).unwrap().is_some(), "the other unit is kept");
}

/// Two directories with one name and the same metadata are one; their
/// entries meet under the name.  With different metadata they conflict.
#[test]
fn same_directories_merge_different_ones_conflict() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    a.mkdir("/d").unwrap();
    put(&mut a, "/d/from-a", b"a");
    b.mkdir("/d").unwrap();
    put(&mut b, "/d/from-b", b"b");
    a.mkdir_with_meta("/m", b"mode=0700").unwrap();
    b.mkdir_with_meta("/m", b"mode=0755").unwrap();
    sync(&mut a, &mut t);
    let rb = sync(&mut b, &mut t);
    assert_eq!(b.read("/d/from-a").unwrap(), b"a");
    assert_eq!(b.read("/d/from-b").unwrap(), b"b");
    let kinds: Vec<(String, NameConflictKind)> = b.name_conflicts().unwrap().into_iter().map(|c| (c.path, c.kind)).collect();
    assert_eq!(kinds, vec![("/m".to_string(), NameConflictKind::NameTaken)], "{:?}", rb.name_events);
}

/// A moves /p into /q, B moves /q into /p.  The move that would close
/// the cycle is not applied and is listed.
#[test]
fn move_cycle_is_a_conflict() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    a.mkdir("/p").unwrap();
    a.mkdir("/q").unwrap();
    put(&mut a, "/p/f", b"f");
    spread(&mut a, &mut b, &mut t);

    a.rename_prefix("/p", "/q/p").unwrap();
    b.rename_prefix("/q", "/p/q").unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    let kinds: Vec<NameConflictKind> = b.name_conflicts().unwrap().into_iter().map(|c| c.kind).collect();
    assert!(kinds.contains(&NameConflictKind::Cycle), "{kinds:?}");
    assert_eq!(b.read("/p/f").unwrap(), b"f", "B keeps its tree");
}

/// A removes the empty directory /d while B creates /d/new.  B keeps /d
/// and lists the removal; A lists the new entry whose parent is removed.
#[test]
fn removing_a_directory_with_a_new_entry_is_a_conflict() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    a.mkdir("/d").unwrap();
    spread(&mut a, &mut b, &mut t);

    a.remove("/d").unwrap();
    put(&mut b, "/d/new", b"new");
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert_eq!(b.read("/d/new").unwrap(), b"new");
    let kb: Vec<NameConflictKind> = b.name_conflicts().unwrap().into_iter().map(|c| c.kind).collect();
    assert_eq!(kb, vec![NameConflictKind::RemoveNonEmptyDir]);
    let ka: Vec<NameConflictKind> = a.name_conflicts().unwrap().into_iter().map(|c| c.kind).collect();
    assert_eq!(ka, vec![NameConflictKind::ParentRemoved]);

    // B removes both after all: nothing is open any more, on either side.
    b.remove("/d/new").unwrap();
    b.remove("/d").unwrap();
    assert_eq!(b.name_conflicts().unwrap(), []);
    spread(&mut b, &mut a, &mut t);
    assert_eq!((state(&a), state(&b)), (vec![], vec![]));
}

/// The change is in the store before the replica that removed the unit syncs:
/// it brings the unit back there, and the replica's own removal, read back in
/// the same round, does not take it away again.
#[test]
fn a_revived_unit_stays() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/x", b"x");
    spread(&mut a, &mut b, &mut t);
    let x = a.uuid_for_path("/x").unwrap();
    a.remove("/x").unwrap();
    put(&mut b, "/x", b"x changed on B");
    sync(&mut b, &mut t);
    let r = sync(&mut a, &mut t);
    assert_eq!(r.name_events, vec![BindingEvent::Revived { uuid: x }]);
    assert_eq!(a.read("/x").unwrap(), b"x changed on B");
    assert_eq!(sync(&mut a, &mut t).name_events, vec![]);
    assert_eq!(a.read("/x").unwrap(), b"x changed on B");
}

/// A removed directory that a concurrent change brings back takes its new
/// entry with it, whatever order the two arrive in.
#[test]
fn an_entry_of_a_revived_directory_gets_its_path() {
    for run in 0..12 {
        let dir = TempDir::new().unwrap();
        let (mut a, mut b, mut t) = pair(&dir);
        a.mkdir("/d").unwrap();
        spread(&mut a, &mut b, &mut t);

        a.remove("/d").unwrap();
        put(&mut b, "/d/new", b"new");
        b.write_meta("/d", b"changed").unwrap();
        sync(&mut b, &mut t);
        let r = sync(&mut a, &mut t);
        assert!(has_event(&r, |e| matches!(e, BindingEvent::Revived { .. })), "run {run}: {:?}", r.name_events);
        assert_eq!(a.name_conflicts().unwrap(), vec![], "run {run}");
        assert_eq!(a.read("/d/new").unwrap(), b"new", "run {run}");
    }
}

/// Several levels of directories arrive complete; the sync sends the units by
/// uuid, so the order differs from run to run.
#[test]
fn a_deep_tree_arrives_complete() {
    for run in 0..12 {
        let dir = TempDir::new().unwrap();
        let (mut a, mut b, mut t) = pair(&dir);
        for p in ["/a", "/a/b", "/a/b/c", "/a/b/c/d", "/e"] {
            a.mkdir(p).unwrap();
            put(&mut a, &format!("{p}/f"), p.as_bytes());
        }
        a.link("/a/b/c/d/f", "/e/l").unwrap();
        sync(&mut a, &mut t);
        let r = sync(&mut b, &mut t);
        assert_eq!((r.skipped, r.name_events), (vec![], vec![]), "run {run}");
        assert_eq!(b.list("/").unwrap(), a.list("/").unwrap(), "run {run}");
        assert_eq!(b.read("/e/l").unwrap(), b"/a/b/c/d", "run {run}");
    }
}

/// A removed directory and its entries reach the other replica without a
/// conflict, whatever order the tombstones arrive in.
#[test]
fn removing_a_tree_reaches_the_other_replica() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/d/s/f", b"f");
    put(&mut a, "/d/g", b"g");
    spread(&mut a, &mut b, &mut t);
    a.remove("/d/s/f").unwrap();
    a.remove("/d/s").unwrap();
    a.remove("/d/g").unwrap();
    a.remove("/d").unwrap();
    sync(&mut a, &mut t);
    let r = sync(&mut b, &mut t);
    assert_eq!(b.name_conflicts().unwrap(), vec![], "{:?}", r.name_events);
    let left: Vec<String> = b.list("/").unwrap();
    assert!(left.iter().all(|p| !p.starts_with("/d")), "{left:?}");
}

/// A directory with entries is not removed locally.
#[test]
fn remove_of_a_directory_with_entries_fails() {
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create(&dir.path().join("a.sfs")).unwrap();
    put(&mut a, "/d/f", b"f");
    assert!(a.remove("/d").is_err());
    assert_eq!(a.read("/d/f").unwrap(), b"f");
}

/// Container written by 1.0.0-rc.2 (`sfs-core/tests/fixtures/gen_names`):
/// records without names, `/d` and `/d/s` only implied by the paths, `/e`
/// a directory with meta "me".  Two replicas from the same container: the
/// first sync creates the implied directories on both, equal records, no
/// conflict; a rename of a directory afterwards reaches the other replica.
#[test]
fn rc2_container_gets_names_with_the_first_sync() {
    use sfs_core::unit::ROOT_PARENT;
    use sfs_core::version::store::implicit_dir_uuid;
    let key = [0x22u8; 32];
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sfs-core/tests/fixtures/names_rc2.sfs");
    let dir = TempDir::new().unwrap();
    let (pa, pb) = (dir.path().join("a.sfs"), dir.path().join("b.sfs"));
    std::fs::copy(&fixture, &pa).unwrap();
    std::fs::copy(&fixture, &pb).unwrap();
    let mut a = Engine::open_with_key(&pa, key).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::open_with_key(&pb, key).unwrap();
    b.set_local_alias(2);

    // Before the first sync: names derived from the catalog.
    let top = a.uuid_for_path("/top").unwrap();
    let derived = a.binding_of(top).unwrap().expect("derived binding");
    assert_eq!(derived.names.len(), 1);
    assert_eq!((derived.names[0].parent, derived.names[0].name.as_slice()), (ROOT_PARENT, &b"top"[..]));
    assert!(a.uuid_for_path("/d").is_err(), "rc.2 had no unit for /d");

    let mut t = LocalTransport::new();
    let r1 = sync(&mut a, &mut t);
    let r2 = sync(&mut b, &mut t);
    let r3 = sync(&mut a, &mut t);
    for (n, r) in [r1, r2, r3].iter().enumerate() {
        assert_eq!(r.skipped, vec![], "round {n}");
        assert_eq!(r.name_events, vec![], "round {n}");
    }
    for e in [&a, &b] {
        assert_eq!(e.uuid_for_path("/d").unwrap(), implicit_dir_uuid(b"/d"));
        assert_eq!(e.uuid_for_path("/d/s").unwrap(), implicit_dir_uuid(b"/d/s"));
        assert_eq!(e.name_conflicts().unwrap(), vec![]);
        let f = e.uuid_for_path("/d/f").unwrap();
        assert_eq!(e.binding_of(f).unwrap().unwrap().names[0].parent, implicit_dir_uuid(b"/d"));
    }

    // A directory rename and a removal after the upgrade reach B.
    a.rename_prefix("/d", "/D").unwrap();
    a.remove("/top").unwrap();
    sync(&mut a, &mut t);
    let r = sync(&mut b, &mut t);
    assert_eq!(b.name_conflicts().unwrap(), vec![], "{:?}", r.name_events);
    assert_eq!(b.read("/D/f").unwrap(), b"f");
    assert_eq!(b.read("/D/s/g").unwrap(), b"g");
    assert!(b.read("/d/f").is_err());
    assert!(b.read("/top").is_err());
    assert_eq!(b.read("/e/h").unwrap(), b"h");
    assert_eq!(b.read_meta("/e").unwrap().as_deref(), Some(&b"me"[..]));
}

/// A file B renamed under rc.2 (the catalog key alone) and A renames in v14:
/// B takes A's name and reports that its own one went.  A new name beside the
/// old one takes nothing away and is not reported.
#[test]
fn a_replaced_name_from_before_v14_is_reported() {
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sfs-core/tests/fixtures/names_rc2.sfs");
    let dir = TempDir::new().unwrap();
    let open = |name: &str, alias: u16| {
        let path = dir.path().join(name);
        std::fs::copy(&fixture, &path).unwrap();
        let mut e = Engine::open_with_key(&path, [0x22u8; 32]).unwrap();
        e.set_local_alias(alias);
        e
    };
    let (mut a, mut b) = (open("a.sfs", 1), open("b.sfs", 2));
    let top = a.uuid_for_path("/top").unwrap();
    let h = a.uuid_for_path("/e/h").unwrap();
    b.debug_add_catalog_key("/top", "/of b").unwrap();
    b.debug_remove_catalog_key("/top").unwrap();
    a.rename("/top", "/of a").unwrap();
    a.link("/e/h", "/e/second").unwrap();

    let mut t = LocalTransport::new();
    sync(&mut a, &mut t);
    let r = sync(&mut b, &mut t);
    assert_eq!(r.name_events, vec![BindingEvent::NamesDiverged { uuid: top }]);
    assert_eq!(b.uuid_for_path("/of a").unwrap(), top);
    assert!(b.uuid_for_path("/of b").is_err());
    assert_eq!(b.uuid_for_path("/e/second").unwrap(), h);
    assert_eq!(b.uuid_for_path("/e/h").unwrap(), h);
    // Once: the next rounds bring nothing new.
    for e in [&mut a, &mut b] {
        assert_eq!(sync(e, &mut t).name_events, vec![]);
    }
}

/// A hard link made on one replica reaches the other; removing one of the
/// names there keeps the unit under the other.
#[test]
fn hard_links_sync_as_names() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/x", b"x");
    spread(&mut a, &mut b, &mut t);
    a.link("/x", "/l").unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    let x = b.uuid_for_path("/x").unwrap();
    assert_eq!(b.uuid_for_path("/l").unwrap(), x);
    assert_eq!(b.binding_of(x).unwrap().unwrap().names.len(), 2);

    b.remove("/x").unwrap();
    assert_eq!(b.read("/l").unwrap(), b"x");
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert!(a.read("/x").is_err());
    assert_eq!(a.read("/l").unwrap(), b"x");
    assert_eq!(a.name_conflicts().unwrap(), vec![]);
}

/// A unit whose name another unit holds here gets its blocks in the
/// round of its record, over a store and as an engine peer.  Before, its
/// fragments stayed holes until the round after the name was resolved, and an
/// engine peer dropped the pushed blocks in every round.
#[test]
fn a_unit_without_a_name_has_its_blocks() {
    let dir = TempDir::new().unwrap();
    let from_a: Vec<u8> = (0..200_000u32).map(|i| (i ^ (i >> 7)) as u8).collect();
    for as_peer in [false, true] {
        let sub = dir.path().join(format!("{as_peer}"));
        std::fs::create_dir(&sub).unwrap();
        let mut a = Engine::create(&sub.join("a.sfs")).unwrap();
        a.set_local_alias(1);
        let mut b = Engine::create(&sub.join("b.sfs")).unwrap();
        b.set_local_alias(2);
        put(&mut a, "/n", &from_a);
        put(&mut b, "/n", b"n from B");
        let ua = a.uuid_for_path("/n").unwrap();
        if as_peer {
            for round in 0..2 {
                let r = SyncEngine::sync(&mut a, &mut EngineTransport::new(&mut b, ACCOUNT).unwrap(), ACCOUNT).unwrap();
                assert!(r.skipped.iter().all(|s| !s.refused_by_peer), "round {round}: {:?}", r.skipped);
            }
        } else {
            let mut t = LocalTransport::new();
            sync(&mut a, &mut t);
            sync(&mut b, &mut t);
        }
        assert_eq!(b.name_conflicts().unwrap().len(), 1, "as_peer {as_peer}");
        let unnamed = b.unnamed_sync_states().unwrap();
        assert_eq!(unnamed.iter().map(|u| u.uuid).collect::<Vec<_>>(), vec![ua], "as_peer {as_peer}");
        assert!(unnamed[0].present.iter().all(|&p| p), "as_peer {as_peer}: {:?}", unnamed[0].present);

        // No further sync: the unit reads as soon as it has its name.
        b.resolve_name_conflict(ua, NameResolution::RenameTheirs("/n-from-a".into())).unwrap();
        assert_eq!(b.read("/n-from-a").unwrap(), from_a, "as_peer {as_peer}");
        assert_eq!(b.read("/n").unwrap(), b"n from B");
        assert!(b.unnamed_sync_states().unwrap().is_empty());
    }
}

/// `/d` and `/d/s`, made on both replicas with the same metadata, an entry of
/// each replica in both, and synced.
fn merged_directories(a: &mut Engine, b: &mut Engine, t: &mut LocalTransport) {
    for (e, name) in [(&mut *a, "a"), (&mut *b, "b")] {
        e.mkdir_with_meta("/d", b"mode=0755").unwrap();
        e.mkdir("/d/s").unwrap();
        put(e, &format!("/d/{name}"), name.as_bytes());
        put(e, &format!("/d/s/{name}"), name.as_bytes());
    }
    spread(a, b, t);
    assert_eq!(state(a), state(b));
}

/// The paths with content and metadata, no conflict open.
fn state(e: &Engine) -> Vec<(String, Vec<u8>, Option<Vec<u8>>)> {
    assert_eq!(e.name_conflicts().unwrap(), [], "no conflict");
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
    let of = |p: String| {
        let content = if e.unit_summary(&p).unwrap().is_dir { Vec::new() } else { e.read(&p).unwrap() };
        let meta = e.read_meta(&p).unwrap().filter(|m| !m.is_empty());
        (p, content, meta)
    };
    e.list("/").unwrap().into_iter().map(of).collect()
}

fn paths(e: &Engine) -> Vec<String> {
    e.list("/").unwrap()
}

/// Two replicas made a directory each, and it is one: a rename moves both,
/// also what the other replica puts there meanwhile.  Before, the replica
/// that renamed had all entries under the new name; on the other one its own
/// stayed under the old name, without a word.
#[test]
fn a_merged_directory_is_renamed_as_one() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    merged_directories(&mut a, &mut b, &mut t);
    a.rename_prefix("/d", "/e").unwrap();
    put(&mut b, "/d/new", b"new");
    put(&mut b, "/d/s/new", b"new");
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(sync(&mut a, &mut t).name_events);
        events.extend(sync(&mut b, &mut t).name_events);
    }
    let want = ["/e", "/e/a", "/e/b", "/e/new", "/e/s", "/e/s/a", "/e/s/b", "/e/s/new"];
    assert_eq!(paths(&a), want);
    assert_eq!(state(&a), state(&b));
    assert!(events.is_empty(), "{events:?}");

    // One level down, and after a reopen.
    drop(b);
    let mut b = Engine::open(&dir.path().join("b.sfs")).unwrap();
    b.set_local_alias(2);
    b.rename_prefix("/e/s", "/top").unwrap();
    spread(&mut b, &mut a, &mut t);
    let want = ["/e", "/e/a", "/e/b", "/e/new", "/top", "/top/a", "/top/b", "/top/new"];
    assert_eq!(paths(&a), want);
    assert_eq!(state(&a), state(&b));
}

/// Metadata set on one replica are those of both directories: before, they
/// differed on the other replica, and the directory was a conflict there.
#[test]
fn a_merged_directory_has_one_set_of_metadata() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    merged_directories(&mut a, &mut b, &mut t);
    for (n, mode) in [b"mode=0700", b"mode=0711"].into_iter().enumerate() {
        a.write_meta("/d", mode).unwrap();
        a.write_meta("/d/s", mode).unwrap();
        let mut events = sync(&mut a, &mut t).name_events;
        events.extend(sync(&mut b, &mut t).name_events);
        assert!(events.is_empty(), "{n}: {events:?}");
        assert_eq!(b.read_meta("/d").unwrap().unwrap(), mode, "{n}");
        assert_eq!(state(&a), state(&b), "{n}");
        std::mem::swap(&mut a, &mut b);
    }
}

/// A removal takes both: before, the other replica kept its own.  The units
/// arrive in the order of their uuids, so it differs from run to run: a
/// removal that waited for the entries of its directory left the conflict of
/// that directory open.
#[test]
fn a_merged_directory_is_removed_as_one() {
    for run in 0..24 {
        let mut a = Engine::create_in_memory_with_key([5; 32]).unwrap();
        let mut b = Engine::create_in_memory_with_key([5; 32]).unwrap();
        a.set_local_alias(1);
        b.set_local_alias(2);
        let mut t = LocalTransport::new();
        merged_directories(&mut a, &mut b, &mut t);
        for p in ["/d/s/a", "/d/s/b", "/d/s", "/d/a", "/d/b", "/d"] {
            a.remove(p).unwrap();
        }
        spread(&mut a, &mut b, &mut t);
        assert_eq!(paths(&a), Vec::<String>::new(), "run {run}");
        assert_eq!(state(&a), state(&b), "run {run}");
        // The path is free.
        put(&mut b, "/d/again", b"again");
        spread(&mut b, &mut a, &mut t);
        assert_eq!(paths(&a), ["/d", "/d/again"], "run {run}");
        assert_eq!(state(&a), state(&b), "run {run}");
    }
}

/// A third replica knows one of the two directories when it renames or
/// removes it: that one goes with its entries, the other one stays with its
/// own, on every replica.
#[test]
fn a_replica_that_knows_one_of_them_changes_that_one() {
    for remove in [false, true] {
        let dir = TempDir::new().unwrap();
        let (mut a, mut b, mut t) = pair(&dir);
        let mut c = Engine::create(&dir.path().join("c.sfs")).unwrap();
        c.set_local_alias(3);
        a.mkdir("/d").unwrap();
        put(&mut a, "/d/a", b"a");
        sync(&mut a, &mut t);
        sync(&mut c, &mut t);
        b.mkdir("/d").unwrap();
        b.mkdir("/d/sub").unwrap();
        put(&mut b, "/d/sub/b", b"b");
        spread(&mut b, &mut a, &mut t);
        assert_eq!(paths(&a), ["/d", "/d/a", "/d/sub", "/d/sub/b"]);
        assert_eq!(state(&a), state(&b));

        let want: &[&str] = if remove {
            c.remove("/d/a").unwrap();
            c.remove("/d").unwrap();
            &["/d", "/d/sub", "/d/sub/b"]
        } else {
            c.rename_prefix("/d", "/e").unwrap();
            &["/d", "/d/sub", "/d/sub/b", "/e", "/e/a"]
        };
        for _ in 0..2 {
            for e in [&mut c, &mut a, &mut b] {
                sync(e, &mut t);
            }
        }
        for (e, name) in [(&a, "a"), (&b, "b"), (&c, "c")] {
            assert_eq!(paths(e), want, "{name}, remove {remove}");
            assert_eq!(state(e), state(&a), "{name}, remove {remove}");
        }
    }
}

/// Three replicas make the same directories on their own.  From then on one
/// replica at a time changes something: all have the same tree after each
/// sync, and no conflict comes up.
#[test]
fn merged_trees_stay_the_same_everywhere() {
    for seed in 0..12u64 {
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut below = |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        let mut t = LocalTransport::new();
        let mut es: Vec<Engine> = (1..=3u16)
            .map(|alias| {
                let mut e = Engine::create_in_memory_with_key([5; 32]).unwrap();
                e.set_local_alias(alias);
                for d in ["/x", "/x/y", "/x/y/z", "/w"] {
                    e.mkdir(d).unwrap();
                    put(&mut e, &format!("{d}/from{alias}"), d.as_bytes());
                }
                e
            })
            .collect();
        let settle = |es: &mut Vec<Engine>, t: &mut LocalTransport| {
            for _ in 0..2 {
                es.iter_mut().for_each(|e| {
                    sync(e, t);
                });
            }
        };
        settle(&mut es, &mut t);
        for step in 0..25 {
            let i = below(3);
            let e = &mut es[i];
            let all = paths(e);
            let (dirs, files): (Vec<String>, Vec<String>) =
                all.iter().cloned().partition(|p| e.unit_summary(p).unwrap().is_dir);
            let dir = dirs[below(dirs.len())].clone();
            let what = match below(6) {
                0 | 1 => {
                    let into = &dirs[below(dirs.len())];
                    let to = format!("{}/r{step}", if below(3) == 0 { "" } else { into });
                    if !to.starts_with(&format!("{dir}/")) {
                        e.rename(&dir, &to).unwrap();
                    }
                    format!("rename {dir} {to}")
                }
                2 => {
                    e.write_meta(&dir, format!("meta {step}").as_bytes()).unwrap();
                    format!("meta {dir}")
                }
                3 => {
                    put(e, &format!("{dir}/n{step}"), b"new");
                    format!("put {dir}/n{step}")
                }
                4 if files.len() > 3 => {
                    let f = &files[below(files.len())];
                    e.remove(f).unwrap();
                    format!("remove {f}")
                }
                _ => {
                    let empty = |d: &&String| !all.iter().any(|p| p.starts_with(&format!("{d}/")));
                    if let Some(d) = dirs.iter().find(empty).filter(|_| dirs.len() > 2) {
                        e.remove(d).unwrap();
                    }
                    "rmdir".into()
                }
            };
            settle(&mut es, &mut t);
            let want = state(&es[i]);
            for (n, e) in es.iter().enumerate() {
                assert_eq!(state(e), want, "seed {seed}, step {step}: {what} on {i}, replica {n}");
            }
        }
    }
}

/// `/x` was made for a path and removed on A; B makes it for a path of its
/// own and has not heard of the removal.  B keeps its entry and lists the
/// removal, A has the entry without a place; bringing `/x` back places it.
#[test]
fn a_directory_made_again_without_knowing_of_its_removal() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    put(&mut a, "/x/f", b"f");
    a.remove("/x/f").unwrap();
    a.remove("/x").unwrap();
    put(&mut b, "/x/g", b"g");
    spread(&mut a, &mut b, &mut t);
    assert_eq!(b.read("/x/g").unwrap(), b"g");
    let kinds = |e: &Engine| e.name_conflicts().unwrap().into_iter().map(|c| c.kind).collect::<Vec<_>>();
    assert_eq!(kinds(&b), [NameConflictKind::RemoveNonEmptyDir]);
    assert_eq!(kinds(&a), [NameConflictKind::ParentRemoved]);
    put(&mut a, "/x/h", b"h");
    spread(&mut a, &mut b, &mut t);
    assert_eq!(paths(&a), ["/x", "/x/g", "/x/h"]);
    assert_eq!(paths(&b), paths(&a));
    assert_eq!(a.read("/x/g").unwrap(), b"g");
    assert_eq!(kinds(&a), []);
}

/// Two replicas made the same directory.  An entry in it names either of the two
/// units as its parent; when it goes, the directory the path names gets the time.
#[test]
fn a_directory_of_two_units_has_the_time_of_its_last_change() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    for (e, name) in [(&mut a, "a"), (&mut b, "b")] {
        e.mkdir("/d").unwrap();
        for n in 1..=3 {
            put(e, &format!("/d/{name}{n}"), b"x");
        }
        e.mkdir(&format!("/d/{name}s")).unwrap();
        put(e, &format!("/d/{name}s/x"), b"x");
    }
    spread(&mut a, &mut b, &mut t);
    sync(&mut b, &mut t);
    let time = |e: &Engine| {
        let head = e.read_record_at(e.head_record_addr("/d").unwrap()).unwrap();
        e.entries_changed("/d", &head)
    };
    for (e, replica) in [(&mut a, "a"), (&mut b, "b")] {
        assert_eq!(e.list("/").unwrap().iter().filter(|p| *p == "/d").count(), 1);
        for name in ["a", "b"] {
            let path = |n: &str| format!("/d/{name}{n}");
            type Change<'a> = (&'a str, &'a dyn Fn(&mut Engine));
            let changes: [Change<'_>; 4] = [
                ("remove", &|e| e.remove(&path("1")).unwrap()),
                ("rename", &|e| e.rename(&path("2"), &path("2new")).unwrap()),
                ("rename out of it", &|e| e.rename(&path("3"), &format!("/{name}3")).unwrap()),
                ("rename a directory", &|e| e.rename(&path("s"), &format!("/{name}s")).unwrap()),
            ];
            for (what, change) in changes {
                let before = time(e);
                std::thread::sleep(std::time::Duration::from_millis(2));
                change(e);
                assert!(time(e) > before, "replica {replica}, file of {name}: {what}");
            }
        }
    }
}
