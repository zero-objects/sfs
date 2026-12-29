//! `Engine::commit_scope`, the change set and the recorded frontier
//! (format v13, commit format c3).
//!
//! Covered here:
//!   (a) a commit after reopen with one changed unit pins only that unit, the
//!       others name the commit that pinned their version (`pinned_by`), and
//!       every unit reads back at every commit;
//!   (b) no change → `None`, nothing written;
//!   (c) the fast path reads in proportion to the changes, not to the units,
//!       and after a content change not in proportion to the path length
//!       (an unchanged binding is not looked up again);
//!   (d) eviction keeps a version whose pin comes from an earlier commit;
//!   (e) after a root-key rotation the change set is unknown and the next
//!       commit pins every unit again;
//!   (f) differential test over random operations (write, meta, create,
//!       rename in and out of the scope, remove, reopen, crash before publish,
//!       rotation, explicit commit): every commit's entries equal an oracle
//!       computed through `list` + `unit_versions`, every committed version
//!       reads back, and the recorded frontier is never below the walked one.

use std::collections::BTreeMap;
use std::path::Path;

use sfs_core::retention::EvictionStrategy;
use sfs_core::version::store::Engine;
use tempfile::tempdir;

const KEY: [u8; 32] = [0x21; 32];
const SCOPE: &[&str] = &["/p/"];

fn put(eng: &mut Engine, path: &str, data: &[u8]) {
    if eng.uuid_for_path(path).is_err() {
        eng.create_unit(path).expect("create_unit");
    }
    eng.write(path, 0, data).expect("write");
}

fn body(tag: &str, gen: u32, len: usize) -> Vec<u8> {
    let seed = format!("{tag}#{gen}|");
    seed.as_bytes().iter().copied().cycle().take(len.max(seed.len())).collect()
}

/// `(path, uuid, content_ver, meta_ver)` of every unit under the scope, from
/// the catalogs directly (the way an application computed it before `commit_scope`).
fn oracle(eng: &Engine) -> Vec<(String, [u8; 16], u64, u64)> {
    let mut out = Vec::new();
    for prefix in SCOPE {
        for path in eng.list(prefix).unwrap() {
            let uuid = eng.uuid_for_path(&path).unwrap();
            let (cv, mv) = eng.unit_versions(&path).unwrap();
            out.push((path, uuid, cv, mv));
        }
    }
    out.sort();
    out
}

fn entries_of(eng: &Engine, c: [u8; 16]) -> Vec<(String, [u8; 16], u64, u64)> {
    let mut out: Vec<_> = eng
        .commit_entries(c)
        .unwrap()
        .into_iter()
        .map(|e| (e.path.expect("c3 has paths"), e.uuid, e.content_ver, e.meta_ver))
        .collect();
    out.sort();
    out
}

fn pinned_by(eng: &Engine, c: [u8; 16], path: &str) -> Option<[u8; 16]> {
    eng.commit_entries(c)
        .unwrap()
        .into_iter()
        .find(|e| e.path.as_deref() == Some(path))
        .expect("path in commit")
        .pinned_by
}

/// Opens where the recorded frontier is below the frontier the old open walk
/// computes (which over-estimates packed records and fragments by up to one
/// block) but at or above the end of the last live byte.
static OPEN_WALK_ABOVE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn check_frontier(eng: &Engine) {
    let (recorded, live_end, open_walk) = eng.verify_recorded_frontier().unwrap();
    if recorded != 0 {
        assert!(recorded >= live_end, "recorded frontier {recorded} below live end {live_end}");
        if recorded < open_walk {
            OPEN_WALK_ABOVE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            eprintln!("recorded frontier {recorded} < open walk {open_walk}, live end {live_end}");
        }
    }
}

// ── (a) one changed unit after reopen ───────────────────────────────────────

#[test]
fn commit_after_reopen_pins_only_the_changed_unit() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("a.sfs");
    let paths: Vec<String> = (0..30).map(|i| format!("/p/shared/prefix/unit_{i:03}.glb")).collect();

    let c1 = {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        for (i, p) in paths.iter().enumerate() {
            put(&mut eng, p, &body(p, 1, 6000 + i));
        }
        put(&mut eng, "/q/outside", b"not in scope");
        let c1 = eng.commit_scope(SCOPE, "c1", "").unwrap().expect("first commit");
        // The files and the directories below /p, not /p, not /q.
        let mut want = paths.clone();
        want.extend(["/p/shared".to_string(), "/p/shared/prefix".to_string()]);
        want.sort();
        let got: Vec<String> = entries_of(&eng, c1).into_iter().map(|e| e.0).collect();
        assert_eq!(got, want, "only units under the scope");
        c1
    };

    let c2 = {
        let mut eng = Engine::open_with_key(&file, KEY).unwrap();
        assert!(eng.change_set_tracked());
        check_frontier(&eng);
        put(&mut eng, &paths[7], &body(&paths[7], 2, 7000));
        let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().expect("one unit changed");
        assert_eq!(entries_of(&eng, c2), oracle(&eng));
        assert_eq!(pinned_by(&eng, c2, &paths[7]), Some(c2));
        for (i, p) in paths.iter().enumerate() {
            if i != 7 {
                assert_eq!(pinned_by(&eng, c2, p), Some(c1), "{p}: unchanged, pinned by c1");
            }
        }
        assert_eq!(eng.load_commit(c2).unwrap().parents, vec![c1]);
        c2
    };

    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.header().format_version, 14);
    assert_ne!(eng.header().frontier, 0);
    check_frontier(&eng);
    for (i, p) in paths.iter().enumerate() {
        assert_eq!(eng.read_at_commit(c1, p).unwrap(), body(p, 1, 6000 + i), "{p} at c1");
        let at_c2 = if i == 7 { body(p, 2, 7000) } else { body(p, 1, 6000 + i) };
        assert_eq!(eng.read_at_commit(c2, p).unwrap(), at_c2, "{p} at c2");
    }
}

// ── (b) no change ────────────────────────────────────────────────────────────

#[test]
fn commit_without_change_returns_none_and_writes_nothing() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("b.sfs");
    {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        for i in 0..10 {
            put(&mut eng, &format!("/p/u{i}"), &body("u", i, 100));
        }
        eng.commit_scope(SCOPE, "c1", "").unwrap().expect("first commit");
        // A change outside the scope is not a change of the scope.
        put(&mut eng, "/q/x", b"outside");
        assert_eq!(eng.commit_scope(SCOPE, "c2", "").unwrap(), None);
    }
    let mut eng = Engine::open_with_key(&file, KEY).unwrap();
    let seq = eng.header().commit_seq;
    let len = std::fs::metadata(&file).unwrap().len();
    let head = eng.commit_head().unwrap();
    assert_eq!(eng.commit_scope(SCOPE, "c3", "").unwrap(), None);
    assert_eq!(eng.header().commit_seq, seq, "no header written");
    assert_eq!(std::fs::metadata(&file).unwrap().len(), len);
    assert_eq!(eng.commit_head().unwrap(), head);
    // No units under the scope and no parent: nothing to commit either.
    let empty = dir.path().join("empty.sfs");
    let mut e2 = Engine::create_with_key(&empty, KEY).unwrap();
    put(&mut e2, "/q/only", b"x");
    assert_eq!(e2.commit_scope(SCOPE, "c", "").unwrap(), None);
}

// ── (c) the fast path does not read every unit ───────────────────────────────

#[test]
fn fast_path_reads_do_not_scale_with_units() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("c.sfs");
    let n = 400;
    {
        let mut eng = Engine::create_with_key(&file, KEY).unwrap();
        eng.begin_batch();
        for i in 0..n {
            put(&mut eng, &format!("/p/assets/very/long/shared/path/prefix/item_{i:05}.bin"), &body("c", i, 64));
        }
        eng.commit_batch().unwrap();
        eng.commit_scope(SCOPE, "c1", "").unwrap().expect("c1");
    }
    let mut eng = Engine::open_with_key(&file, KEY).unwrap();
    put(&mut eng, "/p/assets/very/long/shared/path/prefix/item_00042.bin", b"changed");
    eng.reset_backend_read_ops();
    let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().expect("c2");
    let reads = eng.backend_read_ops();
    eprintln!("commit_scope over {n} units, 1 changed, after reopen: {reads} reads");
    // The slow path reads every head record (≥ n) plus both catalogs.
    assert!(reads < n as u64 / 2, "fast path read {reads} blocks for {n} units");
    assert_eq!(entries_of(&eng, c2), oracle(&eng));
}

/// Reads of the first `commit_scope` after reopen when one of `n` units, whose
/// paths are `prefix` + a 4-digit index, changed its content.
fn reads_after_one_content_change(file: &Path, prefix: &str, n: usize) -> u64 {
    {
        let mut eng = Engine::create_with_key(file, KEY).unwrap();
        eng.begin_batch();
        for i in 0..n {
            put(&mut eng, &format!("{prefix}{i:04}"), &body("l", i as u32, 64));
        }
        eng.commit_batch().unwrap();
        eng.commit_scope(SCOPE, "c1", "").unwrap().expect("c1");
    }
    let mut eng = Engine::open_with_key(file, KEY).unwrap();
    put(&mut eng, &format!("{prefix}{:04}", n / 2), b"changed");
    eng.reset_backend_read_ops();
    let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().expect("c2");
    let reads = eng.backend_read_ops();
    assert_eq!(entries_of(&eng, c2), oracle(&eng));
    reads
}

#[test]
fn fast_path_reads_do_not_depend_on_path_length() {
    let dir = tempdir().unwrap();
    let n = 64;
    let short_prefix = "/p/short/path/u_"; // 20-byte paths
    let long_prefix = format!("/p/{}/u_", "x".repeat(191)); // 201-byte paths
    let short = reads_after_one_content_change(&dir.path().join("short.sfs"), short_prefix, n);
    let long = reads_after_one_content_change(&dir.path().join("long.sfs"), &long_prefix, n);
    eprintln!("commit_scope after one content change: 20-byte paths {short} reads, 201-byte paths {long} reads");
    // A key-catalog lookup of the changed path read one node per shared path
    // byte (about 180 more reads for the long paths).  What remains is the
    // parent's entry list, which holds the paths (a few blocks for 64 units),
    // and the depth of the id catalog, which depends on the random uuids of
    // each container: since rc.3 a commit reads about 26–34 nodes (measured
    // over 10 runs: 26–31 short, 29–34 long), so a relative bound no longer
    // separates that spread from a path lookup.  The absolute bound stays far
    // below the 180 reads one path lookup costs.
    assert!(
        long <= short + 24,
        "commit reads depend on the path length: 20-byte paths {short}, 201-byte paths {long}"
    );
}

// ── (d) eviction keeps a version pinned by an earlier commit ────────────────

#[test]
fn eviction_keeps_version_pinned_by_earlier_commit() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("d.sfs");
    let (a, b) = ("/p/a.bin", "/p/b.bin");
    let ts = 1_000;
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    eng.create_unit(a).unwrap();
    eng.create_unit(b).unwrap();
    eng.write_with_timestamp(a, 0, &body("a", 1, 9000), ts).unwrap();
    eng.write_with_timestamp(b, 0, &body("b", 1, 9000), ts).unwrap();
    let c1 = eng.commit_scope(SCOPE, "c1", "").unwrap().unwrap();
    eng.write_with_timestamp(a, 0, &body("a", 2, 9000), ts).unwrap();
    let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().unwrap();
    assert_eq!(pinned_by(&eng, c2, b), Some(c1), "b unchanged since c1");
    // b changes after c2: its c1/c2 version moves to the tail, protected only
    // by c1's pin.
    eng.write_with_timestamp(b, 0, &body("b", 3, 9000), ts).unwrap();
    eng.write_with_timestamp(b, 0, &body("b", 4, 9000), ts).unwrap();
    eng.evict_with_strategy(10_000_000, EvictionStrategy::Horizon { keep: 1 }).unwrap();
    assert_eq!(eng.read_at_commit(c2, b).unwrap(), body("b", 1, 9000));
    assert_eq!(eng.read_at_commit(c1, b).unwrap(), body("b", 1, 9000));
    assert_eq!(eng.read_at_commit(c1, a).unwrap(), body("a", 1, 9000));
    assert_eq!(eng.read_at_commit(c2, a).unwrap(), body("a", 2, 9000));
    drop(eng);
    let eng = Engine::open_with_key(&file, KEY).unwrap();
    assert_eq!(eng.read_at_commit(c2, b).unwrap(), body("b", 1, 9000));
    assert_eq!(eng.read(b).unwrap(), body("b", 4, 9000));
}

// ── (e) rotation ─────────────────────────────────────────────────────────────

#[test]
fn rotation_makes_the_change_set_unknown_and_keeps_the_pins() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("e.sfs");
    let new_key = [0x99u8; 32];
    let ts = 1_000;
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    for i in 0..5 {
        let p = format!("/p/r{i}");
        eng.create_unit(&p).unwrap();
        eng.write_with_timestamp(&p, 0, &body(&p, 1, 5000), ts).unwrap();
    }
    let c1 = eng.commit_scope(SCOPE, "c1", "").unwrap().unwrap();
    eng.rotate_root_key(&new_key).unwrap();
    assert!(!eng.change_set_tracked());
    drop(eng);

    let mut eng = Engine::open_with_key(&file, new_key).unwrap();
    assert!(!eng.change_set_tracked());
    check_frontier(&eng);
    // Nothing changed and the rotation kept the pins (before,
    // D-12 dropped them and this commit re-pinned every unit).
    assert_eq!(eng.commit_scope(SCOPE, "c2", "").unwrap(), None);
    for i in 0..5 {
        assert_eq!(pinned_by(&eng, c1, &format!("/p/r{i}")), Some(c1));
    }
    eng.write_with_timestamp("/p/r0", 0, &body("x", 9, 5000), ts).unwrap();
    eng.write_with_timestamp("/p/r0", 0, &body("x", 10, 5000), ts).unwrap();
    eng.evict_with_strategy(10_000_000, EvictionStrategy::Horizon { keep: 1 }).unwrap();
    assert_eq!(eng.read_at_commit(c1, "/p/r0").unwrap(), body("/p/r0", 1, 5000));
    // The next commit with a change tracks the change set again.
    let c2 = eng.commit_scope(SCOPE, "c2", "").unwrap().expect("c2");
    assert!(eng.change_set_tracked());
    assert_eq!(pinned_by(&eng, c2, "/p/r0"), Some(c2));
    assert_eq!(eng.read_at_commit(c2, "/p/r0").unwrap(), body("x", 10, 5000));
    assert_eq!(eng.read_at_commit(c1, "/p/r0").unwrap(), body("/p/r0", 1, 5000));
}

// ── (f) differential test ────────────────────────────────────────────────────

/// xorshift64*, deterministic per seed.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// Path → content of every unit under the scope at one commit.
type Snap = BTreeMap<String, Vec<u8>>;

struct Run {
    key: [u8; 32],
    /// commitish → (path → content at that commit)
    commits: Vec<([u8; 16], Snap)>,
    /// Commits read back before a rotation dropped them.
    checked: usize,
}

fn reopen(file: &Path, run: &Run) -> Engine {
    let eng = Engine::open_with_key(file, run.key).unwrap();
    check_frontier(&eng);
    eng
}

fn check_all_commits(eng: &Engine, run: &Run) {
    for (c, snap) in &run.commits {
        for (path, content) in snap {
            assert_eq!(&eng.read_at_commit(*c, path).unwrap(), content, "{path} at {c:02x?}");
        }
    }
}

fn random_path(rng: &mut Rng) -> String {
    let dir = ["/p/a/", "/p/a/deep/shared/prefix/", "/p/b/", "/q/"][rng.below(4) as usize];
    format!("{dir}f{:02}", rng.below(24))
}

/// `bulk` units that rarely change make the lists long enough for records that
/// hold only what differs from the parent.
fn differential(seed: u64, steps: usize, bulk: usize) {
    let dir = tempdir().unwrap();
    let file = dir.path().join("f.sfs");
    let mut rng = Rng(seed | 1);
    let mut run = Run { key: KEY, commits: Vec::new(), checked: 0 };
    let mut eng = Engine::create_with_key(&file, KEY).unwrap();
    let mut gen = 0u32;
    // Scope commits with a tracked change set and a scope parent (fast path
    // candidates) vs. the rest (catalog scan).
    let (mut fast, mut slow) = (0u32, 0u32);
    let mut relative = 0u32;
    eng.transaction(|e| {
        for i in 0..bulk {
            put(e, &format!("/p/bulk/file{i:04}"), &body("bulk", i as u32, 10));
        }
        Ok(())
    })
    .unwrap();

    for step in 0..steps {
        gen += 1;
        match rng.below(100) {
            0..=29 => {
                let p = random_path(&mut rng);
                let len = 1 + rng.below(9000) as usize;
                put(&mut eng, &p, &body(&p, gen, len));
            }
            30..=37 => {
                let p = random_path(&mut rng);
                if eng.uuid_for_path(&p).is_ok() {
                    eng.write_meta(&p, format!("meta {gen}").as_bytes()).unwrap();
                }
            }
            38..=45 => {
                let (from, to) = (random_path(&mut rng), random_path(&mut rng));
                if eng.uuid_for_path(&from).is_ok() && eng.uuid_for_path(&to).is_err() {
                    eng.rename(&from, &to).unwrap();
                }
            }
            46..=51 => {
                let p = random_path(&mut rng);
                if eng.uuid_for_path(&p).is_ok() {
                    eng.remove(&p).unwrap();
                }
            }
            52..=57 => {
                drop(eng);
                eng = reopen(&file, &run);
            }
            58..=60 => {
                // A write whose header flip never happens.
                let p = random_path(&mut rng);
                if eng.uuid_for_path(&p).is_ok() {
                    let data = body("lost", gen, 300);
                    let _ = eng.transaction_simulate_crash_before_commit(|e| e.write(&p, 0, &data));
                    drop(eng);
                    eng = reopen(&file, &run);
                }
            }
            61 => {
                check_all_commits(&eng, &run);
                run.checked += run.commits.len();
                run.key = [(seed as u8) ^ (step as u8) ^ 0x5A; 32];
                eng.rotate_root_key(&run.key).unwrap();
                // The re-key carries the pinned history:
                // every earlier commit stays readable.
            }
            62..=63 => {
                let paths = eng.list("/p/").unwrap();
                if !paths.is_empty() {
                    let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
                    let c = eng.commit(&refs, "explicit", "").unwrap();
                    let snap = paths.iter().map(|p| (p.clone(), eng.read(p).unwrap())).collect();
                    run.commits.push((c, snap));
                }
            }
            _ => {
                let parent = eng.commit_head().unwrap();
                let scoped_parent = parent.is_some_and(|p| eng.load_commit(p).unwrap().scope.is_some());
                if eng.change_set_tracked() && scoped_parent {
                    fast += 1;
                } else {
                    slow += 1;
                }
                let expect = oracle(&eng);
                match eng.commit_scope(SCOPE, &format!("s{step}"), "").unwrap() {
                    Some(c) => {
                        assert_eq!(entries_of(&eng, c), expect, "seed {seed} step {step}: entries");
                        assert!(eng.change_set_tracked());
                        relative += u32::from(eng.debug_commit_depth(c).unwrap() > 0);
                        let snap = expect.iter().map(|(p, ..)| (p.clone(), eng.read(p).unwrap())).collect();
                        run.commits.push((c, snap));
                    }
                    None => match parent {
                        Some(parent) => {
                            assert_eq!(entries_of(&eng, parent), expect, "seed {seed} step {step}: None");
                        }
                        None => assert!(expect.is_empty(), "seed {seed} step {step}: None without parent"),
                    },
                }
            }
        }
    }
    check_all_commits(&eng, &run);
    drop(eng);
    let eng = reopen(&file, &run);
    check_all_commits(&eng, &run);
    eprintln!("seed {seed}: {fast} scope commits on the fast path, {slow} with a scan, {} commits read back", run.checked + run.commits.len());
    assert!(fast > 0, "seed {seed}: fast path never taken");
    assert_eq!(relative > 0, bulk > 0, "seed {seed}: {relative} commits with a relative list");
}

#[test]
fn differential_fast_path_matches_catalog_scan() {
    for seed in [1u64, 7, 42, 1234, 99_991] {
        differential(seed, 220, 0);
    }
}

#[test]
fn differential_with_relative_lists() {
    for seed in [3u64, 77, 4321] {
        differential(seed, 160, 250);
    }
}

// ── (g) v12 container written by 1.0.0-rc.2 ─────────────────────────────────

/// `tests/fixtures/c1_commit.sfs` (written by rc.2, format v12, one `c1`
/// commit over `/a` = "v1", meta "m1", key `[0x11; 32]`): read-only open keeps
/// v12; the first changing operation lifts it to v14 with a recorded
/// frontier; the `c1` pin is inherited by the first scope commit.
/// the old commit stays at `.sfs/commits/<hex>` and HEAD in
/// `.sfs/COMMIT_HEAD` names it; only the lift reads that unit (v14), so
/// before it `commit_head` names none; the lift moves HEAD into the header
/// and drops the old HEAD path, and the first new commit takes c1 as parent;
/// `inspect::commits` lists both kinds.
#[test]
fn v12_fixture_is_read_and_upgraded_by_the_first_write() {
    let key = [0x11u8; 32];
    let fixtures = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let dir = tempdir().unwrap();
    let file = dir.path().join("v12.sfs");
    std::fs::copy(fixtures.join("c1_commit.sfs"), &file).unwrap();
    let hex = std::fs::read_to_string(fixtures.join("c1_commit.id")).unwrap();
    let mut c1 = [0u8; 16];
    for (i, b) in c1.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex.trim()[2 * i..2 * i + 2], 16).unwrap();
    }

    {
        let ro = Engine::open_read_only(&file, key).unwrap();
        assert_eq!(ro.header().format_version, 12);
        assert_eq!(ro.header().frontier, 0);
        assert!(!ro.change_set_tracked());
        assert_eq!(ro.read_at_commit(c1, "/a").unwrap(), b"v1");
    }
    let before = std::fs::read(&file).unwrap();
    {
        let eng = Engine::open_with_key(&file, key).unwrap();
        assert_eq!(eng.header().format_version, 12, "open alone does not upgrade");
    }
    assert_eq!(std::fs::read(&file).unwrap(), before, "open without a write changes no byte");

    let c2 = {
        let mut eng = Engine::open_with_key(&file, key).unwrap();
        assert_eq!(eng.commit_head().unwrap(), None, "HEAD in .sfs/COMMIT_HEAD is read by the lift only");
        assert_eq!(eng.list(".sfs/COMMIT_HEAD").unwrap(), vec![".sfs/COMMIT_HEAD".to_string()]);
        assert_eq!(eng.header().commit_head, [0u8; 16]);
        let c2 = eng.commit_scope(&["/"], "after upgrade", "").unwrap().expect("parent has no scope");
        assert_eq!(pinned_by(&eng, c2, "/a"), Some(c1), "c1 pinned every entry itself");
        assert_eq!(eng.header().format_version, 14);
        assert!(eng.change_set_tracked());
        assert_eq!(eng.header().commit_head, c2);
        assert_eq!(eng.load_commit(c2).unwrap().parents, vec![c1]);
        assert!(eng.uuid_for_path(".sfs/COMMIT_HEAD").is_err(), "old HEAD path dropped");
        let c1_hex: String = c1.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(eng.list(".sfs/").unwrap(), vec![format!(".sfs/commits/{c1_hex}")]);
        c2
    };
    let mut eng = Engine::open_with_key(&file, key).unwrap();
    assert_eq!(eng.header().format_version, 14);
    assert_ne!(eng.header().frontier, 0);
    check_frontier(&eng);
    assert_eq!(eng.read_at_commit(c1, "/a").unwrap(), b"v1");
    assert_eq!(eng.read_at_commit(c2, "/a").unwrap(), b"v1");
    assert_eq!(eng.read_meta_at_commit(c2, "/a").unwrap().as_deref(), Some(&b"m1"[..]));
    eng.write("/a", 0, b"v2").unwrap();
    let c3 = eng.commit_scope(&["/"], "c3", "").unwrap().unwrap();
    assert_eq!(eng.read_at_commit(c3, "/a").unwrap(), b"v2");
    assert_eq!(eng.read_at_commit(c1, "/a").unwrap(), b"v1");
    assert_eq!(eng.load_commit(c3).unwrap().parents, vec![c2]);
    let titles: Vec<String> = sfs_core::inspect::commits(&eng).unwrap().items.into_iter().map(|c| c.title).collect();
    assert_eq!(titles.len(), 3, "c1 (old path) and c2, c3 (no path): {titles:?}");
    assert!(titles.iter().any(|t| t == "c1 fixture"));
}
