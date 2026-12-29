//! `Engine::gc` and the free-extent list: a container gives back what nothing
//! needs, and everything that can be read before can be read after.

use std::path::Path;

use sfs_core::container::backend::{Backend, BASE_BLOCK};
use sfs_core::container::header::ContainerHeader;
use sfs_core::retention::EvictionStrategy;
use sfs_core::version::store::{Engine, GcOptions};
use tempfile::tempdir;

const KEY: [u8; 32] = [0x42; 32];
const BLOCK: u64 = BASE_BLOCK as u64;
const DAY: i64 = 86_400;

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(31) ^ (i >> 9) as u8).collect()
}

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64
}

fn len(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().len()
}

fn no_conflicts(e: &Engine) {
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

fn keep_removed(seconds: i64) -> GcOptions {
    GcOptions { keep_removed: Some(seconds), ..GcOptions::default() }
}

fn strategy(s: EvictionStrategy) -> GcOptions {
    GcOptions { strategy: Some(s), ..GcOptions::default() }
}

/// Everything a reader can ask for: the content and metadata of every file, its
/// readable states, and what each commit covers.
fn readable(e: &Engine, commits: &[[u8; 16]]) -> Vec<(String, Option<Vec<u8>>)> {
    let mut out = Vec::new();
    for path in e.list("/").unwrap() {
        if e.unit_summary(&path).unwrap().is_dir {
            continue;
        }
        out.push((path.clone(), Some(e.read(&path).unwrap())));
        out.push((format!("{path} meta"), e.read_meta(&path).unwrap()));
        for (version, commits) in e.history_with_commits(&path).unwrap() {
            if let Ok(old) = e.checkout(&path, version) {
                out.push((format!("{path}@{version} {commits:?}"), Some(old)));
            }
        }
    }
    for c in commits {
        for entry in e.commit_entries(*c).unwrap() {
            let path = entry.path.clone().unwrap();
            out.push((format!("{path} in {c:?}"), Some(e.read_at_commit(*c, &path).unwrap())));
            out.push((format!("{path} meta in {c:?}"), e.read_meta_at_commit(*c, &path).unwrap()));
        }
    }
    out
}

fn same(got: &[(String, Option<Vec<u8>>)], want: &[(String, Option<Vec<u8>>)]) {
    let names = |all: &[(String, Option<Vec<u8>>)]| all.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>();
    assert_eq!(names(got), names(want));
    for ((name, got), (_, want)) in got.iter().zip(want) {
        assert!(got == want, "{name}");
    }
}

/// Files with commits, changes of content and metadata, renames, links and a
/// removed file.
fn busy(e: &mut Engine) -> Vec<[u8; 16]> {
    let mut commits = Vec::new();
    for i in 0..12u8 {
        let path = format!("/d/f{i}");
        e.create_unit_with_meta(&path, &[i; 40]).unwrap();
        e.write(&path, 0, &bytes(i, 700 + 9_000 * usize::from(i))).unwrap();
    }
    for round in 0..4u8 {
        for i in 0..12u8 {
            let path = format!("/d/f{i}");
            e.write_meta(&path, &[i, round, 1]).unwrap();
            if i % 3 == round % 3 {
                e.write(&path, 100, &bytes(0x40 + round, 3_000)).unwrap();
                e.write_meta(&path, &[i, round, 2]).unwrap();
            }
        }
        if round < 3 {
            commits.push(e.commit(&["/d/f0", "/d/f1", "/d/f2", "/d/f7"], "c", "").unwrap());
        }
        e.rename("/d/f5", "/d/x").unwrap();
        e.rename("/d/x", "/d/f5").unwrap();
    }
    e.link("/d/f3", "/d/link").unwrap();
    e.truncate("/d/f7", 5_000).unwrap();
    e.remove("/d/f8").unwrap();
    commits
}

/// Under KeepAll nothing readable changes; the file is shorter, the freed
/// space is known, a second run finds nothing.
#[test]
fn what_can_be_read_stays() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("g.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    let commits = busy(&mut e);
    let before = readable(&e, &commits);
    assert!(before.iter().filter(|(k, _)| k.contains('@')).count() > 20, "old states to keep");
    let keep_all = strategy(EvictionStrategy::KeepAll);
    let report = e.gc(now(), &keep_all).unwrap();
    assert!(report.records_dropped > 30, "{report:?}");
    assert_eq!((report.evicted.dropped, report.units_released), (0, 0), "{report:?}");
    assert!(report.len_after < report.len_before, "{report:?}");
    assert_eq!(report.len_after, len(&file));
    same(&readable(&e, &commits), &before);
    no_conflicts(&e);

    let again = e.gc(now(), &keep_all).unwrap();
    assert_eq!(again.records_dropped, 0, "{again:?}");
    assert!(again.len_after <= report.len_after + 8 * BLOCK, "{again:?}");
    drop(e);
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    same(&readable(&e, &commits), &before);
    no_conflicts(&e);
    // The container goes on as any other.
    for i in 0..12u8 {
        if i != 8 {
            e.write(&format!("/d/f{i}"), 0, &bytes(0x70 + i, 20_000)).unwrap();
        }
    }
    commits.iter().for_each(|c| {
        e.read_at_commit(*c, "/d/f7").unwrap();
    });
    no_conflicts(&e);
}

/// Old versions go by the strategy, those a commit pins stay.
#[test]
fn versions_of_commits_stay_without_limit() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    let commits = busy(&mut e);
    let at_commits = |e: &Engine| readable(e, &commits).into_iter().filter(|(k, _)| k.contains(" in ")).collect::<Vec<_>>();
    let live = |e: &Engine| readable(e, &[]).into_iter().filter(|(k, _)| !k.contains('@')).collect::<Vec<_>>();
    let before = (at_commits(&e), live(&e));
    let report = e.gc(now() + 400 * DAY, &strategy(EvictionStrategy::Horizon { keep: DAY })).unwrap();
    assert!(report.evicted.dropped > 0 && report.evicted.pinned_kept > 0, "{report:?}");
    assert!((at_commits(&e), live(&e)) == before);
    assert_eq!(e.history("/d/f4").unwrap().len(), 1, "no version of /d/f4 is left but the current one");
    no_conflicts(&e);
}

/// A removed file keeps its content for the time given, then only what a
/// commit pins.
#[test]
fn removed_files_are_released_after_a_while() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("r.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    e.create_unit("/kept").unwrap();
    e.write("/kept", 0, &bytes(1, 3_000)).unwrap();
    e.create_unit("/pinned").unwrap();
    e.write("/pinned", 0, &bytes(2, 300_000)).unwrap();
    let c = e.commit(&["/pinned"], "c", "").unwrap();
    e.create_unit("/big").unwrap();
    e.write("/big", 0, &bytes(3, 4 << 20)).unwrap();
    e.remove("/pinned").unwrap();
    e.remove("/big").unwrap();

    let r = e.gc(now() + 29 * DAY, &GcOptions::default()).unwrap();
    assert_eq!(r.units_released, 0, "{r:?}");
    assert!(len(&file) > 4 << 20);
    let r = e.gc(now() + 31 * DAY, &GcOptions::default()).unwrap();
    assert_eq!(r.units_released, 1, "/pinned has nothing a commit does not pin: {r:?}");
    assert!(len(&file) < 1 << 20, "{} bytes", len(&file));
    assert_eq!(e.read_at_commit(c, "/pinned").unwrap(), bytes(2, 300_000));
    assert_eq!(e.read("/kept").unwrap(), bytes(1, 3_000));
    no_conflicts(&e);
    assert_eq!(e.gc(now() + 31 * DAY, &GcOptions::default()).unwrap().units_released, 0);

    // At once.
    e.create_unit("/late").unwrap();
    e.write("/late", 0, &bytes(4, 1 << 20)).unwrap();
    e.remove("/late").unwrap();
    assert_eq!(e.gc(now(), &keep_removed(0)).unwrap().units_released, 1);
    assert!(len(&file) < 1 << 20, "{} bytes", len(&file));
    drop(e);
    let e = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(e.read_at_commit(c, "/pinned").unwrap(), bytes(2, 300_000));
    no_conflicts(&e);
}

/// `gc` on `image` with a failed write at 0, 1, … `dense` and every `step`th
/// after it: everything stays readable, in the engine, after a crash at that
/// write, and after the next run.  `part` of `PARTS` takes its share of the
/// writes; the parts run next to each other.
fn fail_writes(image: &[u8], commits: &[[u8; 16]], options: &GcOptions, dense: u64, step: u64, part: u64) {
    // What the run may drop: old states without a commit.
    let must = |e: &Engine| {
        let all = readable(e, commits);
        all.into_iter().filter(|(k, _)| !k.contains('@')).collect::<Vec<_>>()
    };
    let open = |image: Vec<u8>| Engine::open_in_memory_with_key(image, KEY).unwrap();
    let want = must(&open(image.to_vec()));
    let far = now() + 4_000 * DAY;
    let writes = (0..dense).chain((dense..).step_by(step as usize)).skip(part as usize).step_by(PARTS as usize);
    for n in writes {
        let mut e = open(image.to_vec());
        e.fail_write_after(Some(n));
        let done = e.gc(far, options).is_ok();
        e.fail_write_after(None);
        let crashed = open(e.snapshot().unwrap());
        assert!(must(&crashed) == want, "crash at write {n}");
        no_conflicts(&crashed);
        assert!(must(&e) == want, "failed write {n}");
        no_conflicts(&e);
        e.gc(far, options).unwrap_or_else(|err| panic!("the run after a failure at write {n}: {err:?}"));
        assert!(must(&e) == want, "run after a failure at write {n}");
        no_conflicts(&e);
        if done {
            assert!(n > 100, "the run wrote {n} times");
            return;
        }
    }
}

const PARTS: u64 = 4;

macro_rules! parts {
    ($($name:ident $part:literal),*) => { $(
        #[test]
        fn $name() {
            run($part);
        }
    )* };
}

mod a_failure_at_any_write_loses_nothing {
    use super::*;

    fn run(part: u64) {
        let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
        let commits = busy(&mut e);
        fail_writes(&e.snapshot().unwrap(), &commits, &keep_removed(0), 60, 7, part);
    }
    parts!(part_0 0, part_1 1, part_2 2, part_3 3);
}

mod a_failure_while_the_gaps_are_joined_loses_nothing {
    use super::*;

    fn run(part: u64) {
        let (e, commits) = small_gaps(30, 2 << 20);
        fail_writes(&e.snapshot().unwrap(), &commits, &all_removed(), 0, 17, part);
    }
    parts!(part_0 0, part_1 1, part_2 2, part_3 3);
}

/// Small files with every second one removed, behind them a file with large
/// fragments, and a committed old version in the eviction tail.
fn small_gaps(files: usize, large: usize) -> (Engine, Vec<[u8; 16]>) {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit("/changed").unwrap();
    e.write("/changed", 0, &bytes(1, large / 4)).unwrap();
    let c = e.commit(&["/changed"], "c", "").unwrap();
    for i in 0..files {
        e.create_unit(&format!("/{i}")).unwrap();
        e.write(&format!("/{i}"), 0, &bytes(i as u8, 60_000)).unwrap();
    }
    e.create_unit("/large").unwrap();
    e.write("/large", 0, &bytes(2, large)).unwrap();
    e.write("/changed", 0, &bytes(3, large / 4)).unwrap();
    for i in (0..files).step_by(2) {
        e.remove(&format!("/{i}")).unwrap();
    }
    (e, vec![c])
}

fn all_removed() -> GcOptions {
    GcOptions { keep_removed: Some(0), forget_removed: Some(0), strategy: None }
}

/// No fragment of the large file fits into a gap a small one left.  Before, the
/// run stopped there: 60 MB of 290 stayed free inside.
#[test]
fn small_gaps_do_not_stop_the_run() {
    let (mut e, commits) = small_gaps(80, 8 << 20);
    let without_old = |e: &Engine| readable(e, &commits).into_iter().filter(|(k, _)| !k.contains('@')).collect::<Vec<_>>();
    let want = without_old(&e);
    let r = e.gc(now(), &all_removed()).unwrap();
    println!("{r:?}");
    assert_eq!(r.units_forgotten, 40);
    assert!(r.reusable_bytes * 16 < r.len_after, "{r:?}");
    // 8 + 2 + 2 MiB, 40 files in 64 KiB each, 1 MB of records and nodes:
    // 16.1 MB without a gap.
    assert!(r.len_after < 17 << 20, "{r:?}");
    same(&without_old(&e), &want);
    no_conflicts(&e);
    let again = e.gc(now(), &all_removed()).unwrap();
    assert!(again.len_after <= r.len_after, "{r:?}, then {again:?}");
    let e = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    same(&without_old(&e), &want);
    no_conflicts(&e);
}

/// A removed file leaves its mark until it is to be forgotten; one a commit
/// names is not.
#[test]
fn removed_files_can_be_forgotten() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    for path in ["/old", "/pinned", "/stays"] {
        e.create_unit(path).unwrap();
        e.write(path, 0, &bytes(1, 5_000)).unwrap();
    }
    let c = e.commit(&["/pinned"], "c", "").unwrap();
    let old = e.uuid_for_path("/old").unwrap();
    let pinned = e.uuid_for_path("/pinned").unwrap();
    e.remove("/old").unwrap();
    e.remove("/pinned").unwrap();
    let forget = |days| GcOptions { forget_removed: Some(days * DAY), ..GcOptions::default() };
    assert_eq!(e.gc(now() + 60 * DAY, &GcOptions::default()).unwrap().units_forgotten, 0);
    assert_eq!(e.gc(now() + 60 * DAY, &forget(90)).unwrap().units_forgotten, 0);
    assert!(e.unit_vv(old).unwrap().is_some());
    let r = e.gc(now() + 100 * DAY, &forget(90)).unwrap();
    assert_eq!(r.units_forgotten, 1, "{r:?}");
    assert_eq!(e.unit_vv(old).unwrap(), None);
    assert!(e.sync_manifest().unwrap().iter().all(|u| u.uuid != old));
    assert!(e.unit_vv(pinned).unwrap().is_some());
    assert_eq!(e.read_at_commit(c, "/pinned").unwrap(), bytes(1, 5_000));
    assert_eq!(e.read("/stays").unwrap(), bytes(1, 5_000));
    no_conflicts(&e);
    let e = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    assert_eq!(e.unit_vv(old).unwrap(), None);
}

/// The same change over many sessions: before, each open forgot what was
/// free, and the container grew by everything ever written.
#[test]
fn a_container_does_not_grow_over_sessions() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("s.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    for i in 0..8u8 {
        e.create_unit_with_meta(&format!("/f{i}"), b"meta").unwrap();
        e.write(&format!("/f{i}"), 0, &bytes(i, 40_000)).unwrap();
    }
    drop(e);
    let mut lens = Vec::new();
    for round in 0..60u8 {
        let mut e = Engine::open_with_key(&file, KEY).unwrap();
        for i in 0..8u8 {
            e.write_meta(&format!("/f{i}"), &[round; 50]).unwrap();
        }
        e.write(&format!("/f{}", round % 8), 0, &bytes(round, 40_000)).unwrap();
        e.create_unit("/tmp").unwrap();
        e.write("/tmp", 0, &bytes(round, 100_000)).unwrap();
        e.remove("/tmp").unwrap();
        if round % 10 == 9 {
            let mut options = strategy(EvictionStrategy::Horizon { keep: 0 });
            options.forget_removed = Some(0);
            let r = e.gc(now(), &options).unwrap();
            println!("round {round}: {r:?}, {:?}", sfs_core::inspect::space_stats(&e));
        }
        no_conflicts(&e);
        drop(e);
        lens.push(len(&file));
    }
    // Right after each run, and at the top between two of them (how much the
    // sessions in between leave depends on the gaps they find).
    let after: Vec<u64> = lens.iter().skip(9).step_by(10).copied().collect();
    assert!(after.iter().all(|l| *l <= after[0] + 16 * BLOCK), "{after:?}");
    let (early, late) = (lens[..20].iter().max().unwrap(), lens[40..].iter().max().unwrap());
    assert!(late * 4 <= early * 5, "{lens:?}");
    let e = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(e.read("/f3").unwrap(), bytes(59, 40_000));
}

/// Changes of metadata in sessions of their own reuse the blocks of the last
/// one, without a run of `gc`.
#[test]
fn free_blocks_are_known_after_an_open() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("l.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    e.create_unit_with_meta("/a/path/of/some/length", b"meta").unwrap();
    drop(e);
    let mut marks = Vec::new();
    for i in 0..40u8 {
        let mut e = Engine::open_with_key(&file, KEY).unwrap();
        e.write_meta("/a/path/of/some/length", &[i; 60]).unwrap();
        no_conflicts(&e);
        marks.push(e.alloc_live_hwm());
    }
    assert!(marks[39] <= marks[5] + 2 * BLOCK, "{marks:?}");
}

/// The list belongs to one state of the container: after another commit, or
/// damaged, it is ignored.
#[test]
fn a_stale_or_damaged_list_is_ignored() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("x.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    for i in 0..20u8 {
        e.create_unit_with_meta(&format!("/f{i}"), &[i; 90]).unwrap();
        e.write_meta(&format!("/f{i}"), &[i + 1; 90]).unwrap();
    }
    drop(e);
    let free = |e: &Engine| sfs_core::inspect::space_stats(e).reusable_bytes;
    let frontier = {
        let b = Backend::open(&file).unwrap();
        ContainerHeader::load(&b, Some(&KEY)).unwrap().frontier
    };
    let with_list = Engine::open_with_key(&file, KEY).unwrap();
    let known = free(&with_list);
    drop(with_list);
    let list = {
        let mut b = Backend::open(&file).unwrap();
        let mut list = vec![0u8; BLOCK as usize];
        b.read_at(frontier, &mut list).unwrap();
        assert!(list.starts_with(b"sfsl"), "a list at the frontier");
        let mut damaged = list.clone();
        damaged[40] ^= 1;
        b.write_at(frontier, &damaged).unwrap();
        list
    };
    let e = Engine::open_with_key(&file, KEY).unwrap();
    let unknown = free(&e);
    assert!(unknown < known, "damaged: {unknown} free, {known} with the list");
    drop(e);

    // A session that commits and crashes: the old list lies at the old
    // frontier, or at the new one when nothing was allocated above it.
    Backend::open(&file).unwrap().write_at(frontier, &list).unwrap();
    let mut e = Engine::open_with_key(&file, KEY).unwrap();
    e.write_meta("/f3", b"new").unwrap();
    std::mem::forget(e);
    let copy = dir.path().join("copy.sfs");
    std::fs::copy(&file, &copy).unwrap();
    let mut e = Engine::open_with_key(&copy, KEY).unwrap();
    assert!(free(&e) < known);
    for i in 0..20u8 {
        e.write_meta(&format!("/f{i}"), &[i + 2; 400]).unwrap();
    }
    no_conflicts(&e);
}

/// A container whose catalogs are lost is rebuilt from the records: the
/// shortened history must not make an older record the head.
#[test]
fn recovery_after_gc_finds_the_heads() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("rec.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    busy(&mut e);
    e.gc(now() + 4_000 * DAY, &GcOptions::default()).unwrap();
    for i in 0..3u8 {
        e.write(&format!("/d/f{i}"), 0, &bytes(0x90 + i, 6_000)).unwrap();
    }
    let paths = e.list("/").unwrap();
    let want: Vec<(String, Vec<u8>)> = (0..12u8)
        .filter(|&i| i != 8)
        .map(|i| format!("/d/f{i}"))
        .map(|p| (p.clone(), e.read(&p).unwrap()))
        .collect();
    let roots = e.header().roots.clone();
    drop(e);
    {
        let mut b = Backend::open(&file).unwrap();
        for root in [roots.key_root, roots.id_root] {
            b.write_at(root, &vec![0u8; 2 * BASE_BLOCK as usize]).unwrap();
        }
        b.flush().unwrap();
    }
    sfs_core::recovery::scan_recover(&file, KEY).unwrap();
    let e = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(e.list("/").unwrap(), paths);
    for (path, content) in want {
        assert_eq!(e.read(&path).unwrap(), content, "{path}");
    }
}

/// Not inside a batch, not on a read-only engine.
#[test]
fn gc_is_refused_where_it_cannot_commit() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("ro.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    e.create_unit("/f").unwrap();
    e.begin_batch();
    assert!(e.gc(now(), &GcOptions::default()).is_err());
    e.write("/f", 0, b"in the batch").unwrap();
    e.commit_batch().unwrap();
    drop(e);
    let image = std::fs::read(&file).unwrap();
    let mut e = Engine::open_read_only(&file, KEY).unwrap();
    assert!(e.gc(now(), &GcOptions::default()).is_err());
    drop(e);
    assert_eq!(std::fs::read(&file).unwrap(), image);
}

/// A container with an open conflict: both versions stay.
#[test]
fn both_sides_of_a_conflict_stay() {
    let mut a = Engine::create_in_memory_with_key(KEY).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create_in_memory_with_key(KEY).unwrap();
    b.set_local_alias(2);
    let blocks = |from: &Engine, to: &mut Engine, path: &str| {
        let uuid = from.uuid_for_path(path).unwrap();
        let state = from.unit_sync_state(uuid).unwrap().unwrap();
        for (f, &v) in state.frag_versions.iter().enumerate() {
            let (ct, suite) = from.export_block(uuid, f as u32, v).unwrap();
            let last = f + 1 == state.frag_versions.len();
            let len = if last { state.last_frag_length } else { 1 << state.fragsize_exp };
            to.import_block(uuid, f as u32, v, &ct, len, suite).unwrap();
        }
    };
    a.create_unit("/f").unwrap();
    a.write("/f", 0, &bytes(1, 9_000)).unwrap();
    b.import_record(&a.export_record(b"/f").unwrap()).unwrap();
    blocks(&a, &mut b, "/f");
    a.write("/f", 0, &bytes(2, 9_000)).unwrap();
    b.write("/f", 0, &bytes(3, 9_000)).unwrap();
    a.import_record(&b.export_record(b"/f").unwrap()).unwrap();
    blocks(&b, &mut a, "/f");
    let strains = |e: &Engine| {
        let n = e.unit_strains(b"/f").unwrap().len();
        (0..n).map(|i| e.read_strain("/f", i).unwrap()).collect::<Vec<_>>()
    };
    let before = strains(&a);
    assert_eq!(before.len(), 2);
    let report = a.gc(now() + 4_000 * DAY, &GcOptions::default()).unwrap();
    assert_eq!(report.units_in_conflict, 1);
    assert_eq!(strains(&a), before);
    no_conflicts(&a);
}
