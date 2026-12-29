//! Model test: a failed operation changes nothing.
//!
//! Random operations — creates, writes, size changes, meta writes, renames,
//! prefix renames, links, removes, commits, scoped commits, eviction,
//! defrag, gc, root-key rotation, re-cipher, write batches and transactions, and
//! in WAL mode (every second seed of the growable mode) asynchronous writes
//! and checkpoints, also inside batches (they outlive a failed batch
//! commit) — run
//! in two modes: on a fixed-size in-memory container that fills up quickly
//! (operations fail with `StorageFull`), and on a growable one where one
//! positioned write of a random operation fails with an injected I/O error
//! (`Engine::fail_write_after`).  An operation either succeeds and the model
//! applies it, or it fails with one of these errors and the model stays as
//! it was.  After every step every path, the path list and every
//! commit are compared with the model and the layout oracle must report
//! nothing; outside a batch a reopen of the container's bytes must show the
//! same state.  A failed `commit_batch` drops the whole window.
//!
//! `SFS_ENOSPC_SEEDS` (default 8, one test each, up to 2 minutes in a debug build; 24
//! before a release) and `SFS_ENOSPC_STEPS` (default 120) scale the run; `SFS_ENOSPC_SEED` runs one seed.

use std::collections::{BTreeMap, BTreeSet};

use sfs_core::crypto::{CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::version::store::{Engine, GcOptions};

const KEY: [u8; 32] = [0x47; 32];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn size(&mut self) -> usize {
        match self.below(5) {
            0 => self.below(64) as usize + 1,
            1 => 4096 - 2 + self.below(5) as usize,
            2 => self.below(16_384) as usize + 1,
            3 => self.below(90_000) as usize + 1,
            _ => 262_144 - 8 + self.below(17) as usize,
        }
    }
}

fn fill(tag: u64, len: usize) -> Vec<u8> {
    let mut r = Rng(tag | 1);
    (0..len).map(|_| r.next() as u8).collect()
}

/// Bytes per path at one commit.
type Snapshot = BTreeMap<String, Vec<u8>>;

#[derive(Clone, Default)]
struct Model {
    live: BTreeMap<String, Vec<u8>>,
    /// Directories: created with the first entry, they stay when
    /// the last one goes.
    dirs: BTreeSet<String>,
    /// Unit id per path (links share one).
    unit: BTreeMap<String, u32>,
    commits: Vec<([u8; 16], Snapshot)>,
    /// Meta-stream bytes per unit id (units without meta are absent).
    meta: BTreeMap<u32, Vec<u8>>,
    /// Per commit (parallel to `commits`): the meta of every path it covers.
    commit_meta: Vec<BTreeMap<String, Option<Vec<u8>>>>,
}

impl Model {
    /// `path` got a name: its directory exists.
    fn named(&mut self, path: &str) {
        let (dir, _) = path.rsplit_once('/').expect("an absolute path");
        self.dirs.insert(dir.to_string());
    }

    fn meta_of(&self, path: &str) -> Option<Vec<u8>> {
        self.meta.get(&self.unit[path]).cloned()
    }

    /// Record a commit of `paths` (content and meta as they are now).
    fn commit(&mut self, c: [u8; 16], paths: &[String]) {
        let snap = paths.iter().map(|p| (p.clone(), self.live[p].clone())).collect();
        let meta = paths.iter().map(|p| (p.clone(), self.meta_of(p))).collect();
        self.commits.push((c, snap));
        self.commit_meta.push(meta);
    }

    fn set(&mut self, path: &str, data: Vec<u8>) {
        let u = self.unit[path];
        let paths: Vec<String> = self.unit.iter().filter(|(_, v)| **v == u).map(|(p, _)| p.clone()).collect();
        for p in paths {
            self.live.insert(p, data.clone());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    /// Fixed-size container that fills up.
    Full,
    /// Growable container, one injected write failure in some operations.
    Inject,
}

struct Run {
    mode: Mode,
    seed: u64,
    eng: Engine,
    model: Model,
    /// The model when the open batch began.
    batch_base: Option<Model>,
    log: Vec<String>,
    next: u32,
    /// Operations that failed with `StorageFull` or the injected error.
    failed: usize,
    /// Current root key (rotation changes it).
    key: [u8; 32],
    /// Content suite is XTS (after a re-cipher).
    xts: bool,
    /// WAL mode is on.
    wal: bool,
    /// Asynchronous writes of the open batch (unit id, offset, data): they
    /// are durable on their own and outlive a failed `commit_batch`.
    batch_async: Vec<(u32, usize, Vec<u8>)>,
}

/// `StorageFull`, or the failure `fail_write_after` or `fail_flush_after` injects.
fn expected_failure(e: &sfs_core::Error) -> bool {
    match e {
        sfs_core::Error::Io(io) => {
            io.kind() == std::io::ErrorKind::StorageFull
                || ["injected write failure", "injected flush failure"].contains(&io.to_string().as_str())
        }
        _ => false,
    }
}

impl Run {
    fn fail(&self, msg: String) -> ! {
        panic!("{:?} seed {} step {}: {msg}\nops:\n  {}", self.mode, self.seed, self.log.len(), self.log.join("\n  "));
    }

    /// `Ok` → apply; an expected failure → no effect; any other error fails.
    fn ok<T>(&mut self, what: &str, r: sfs_core::Result<T>) -> Option<T> {
        match r {
            Ok(v) => Some(v),
            Err(e) if expected_failure(&e) => {
                self.failed += 1;
                if let Some(l) = self.log.last_mut() {
                    l.push_str(if self.mode == Mode::Full { " → ENOSPC" } else { " → EIO" });
                }
                None
            }
            Err(e) => self.fail(format!("{what}: {e:?}")),
        }
    }

    fn pick(&self, rng: &mut Rng) -> Option<String> {
        let n = self.model.live.len() as u64;
        (n > 0).then(|| self.model.live.keys().nth(rng.below(n) as usize).unwrap().clone())
    }

    fn step(&mut self, rng: &mut Rng) {
        if self.mode == Mode::Inject && rng.below(3) == 0 {
            if rng.below(4) == 0 {
                let n = rng.below(3);
                self.log.push(format!("(fail flush +{n})"));
                self.eng.fail_flush_after(Some(n));
            } else {
                let n = rng.below(30);
                self.log.push(format!("(fail write +{n})"));
                self.eng.fail_write_after(Some(n));
            }
        }
        self.op(rng);
        self.eng.fail_write_after(None);
        self.eng.fail_flush_after(None);
    }

    fn op(&mut self, rng: &mut Rng) {
        let in_batch = self.batch_base.is_some();
        match rng.below(if self.wal { 120 } else { 112 }) {
            0..=19 => {
                self.next += 1;
                let p = format!("/d/f{:03}", self.next);
                let data = fill(rng.next(), rng.size());
                self.log.push(format!("create {p} {}", data.len()));
                if { let r = self.eng.create_unit(&p); self.ok("create", r) }.is_none() {
                    return;
                }
                self.model.unit.insert(p.clone(), self.next);
                self.model.live.insert(p.clone(), Vec::new());
                self.model.named(&p);
                if { let r = self.eng.write(&p, 0, &data); self.ok("write", r) }.is_some() {
                    self.model.set(&p, data);
                }
            }
            20..=44 => {
                let Some(p) = self.pick(rng) else { return };
                let cur = self.model.live[&p].clone();
                let off = rng.below(cur.len() as u64 + 1) as usize;
                let data = fill(rng.next(), rng.size());
                self.log.push(format!("write {p} @{off} {}", data.len()));
                if { let r = self.eng.write(&p, off as u64, &data); self.ok("write", r) }.is_some() {
                    let mut new = cur;
                    if new.len() < off + data.len() {
                        new.resize(off + data.len(), 0);
                    }
                    new[off..off + data.len()].copy_from_slice(&data);
                    self.model.set(&p, new);
                }
            }
            45..=51 => {
                let Some(p) = self.pick(rng) else { return };
                let cur = self.model.live[&p].clone();
                if cur.is_empty() {
                    return;
                }
                let n = rng.below(cur.len() as u64) as usize;
                self.log.push(format!("truncate {p} {n}"));
                if { let r = self.eng.truncate(&p, n as u64); self.ok("truncate", r) }.is_some() {
                    self.model.set(&p, cur[..n].to_vec());
                }
            }
            52..=56 => {
                let Some(p) = self.pick(rng) else { return };
                let mut cur = self.model.live[&p].clone();
                let n = cur.len() + 1 + rng.below(300_000) as usize;
                self.log.push(format!("extend {p} {n}"));
                if { let r = self.eng.extend(&p, n as u64); self.ok("extend", r) }.is_some() {
                    cur.resize(n, 0);
                    self.model.set(&p, cur);
                }
            }
            57..=61 => {
                let Some(p) = self.pick(rng) else { return };
                self.next += 1;
                let to = format!("/d/r{:03}", self.next);
                self.log.push(format!("rename {p} {to}"));
                if { let r = self.eng.rename(&p, &to); self.ok("rename", r) }.is_some() {
                    let d = self.model.live.remove(&p).unwrap();
                    let u = self.model.unit.remove(&p).unwrap();
                    self.model.live.insert(to.clone(), d);
                    self.model.named(&to);
                    self.model.unit.insert(to, u);
                }
            }
            62..=64 => {
                let Some(p) = self.pick(rng) else { return };
                self.next += 1;
                let to = format!("/d/l{:03}", self.next);
                self.log.push(format!("link {p} {to}"));
                if { let r = self.eng.link(&p, &to); self.ok("link", r) }.is_some() {
                    let d = self.model.live[&p].clone();
                    let u = self.model.unit[&p];
                    self.model.live.insert(to.clone(), d);
                    self.model.named(&to);
                    self.model.unit.insert(to, u);
                }
            }
            65..=70 => {
                let Some(p) = self.pick(rng) else { return };
                self.log.push(format!("remove {p}"));
                if { let r = self.eng.remove(&p); self.ok("remove", r) }.is_some() {
                    self.model.live.remove(&p);
                    self.model.unit.remove(&p);
                }
            }
            71..=78 => {
                let paths: Vec<String> = self.model.live.keys().filter(|_| rng.below(2) == 0).cloned().collect();
                if paths.is_empty() {
                    return;
                }
                self.log.push(format!("commit {paths:?}"));
                let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
                let r = self.eng.commit(&refs, "c", "");
                if let Some(c) = self.ok("commit", r) {
                    self.model.commit(c, &paths);
                }
            }
            79..=81 if !in_batch => {
                self.log.push("evict".into());
                { let r = self.eng.evict(i64::MAX / 4); self.ok("evict", r) };
            }
            82 if !in_batch && rng.below(2) == 0 => {
                self.log.push("gc".into());
                let options = GcOptions { keep_removed: (rng.below(2) == 0).then_some(0), forget_removed: (rng.below(2) == 0).then_some(0), strategy: None };
                { let r = self.eng.gc(4_000_000_000, &options); self.ok("gc", r) };
            }
            82 if !in_batch => {
                self.log.push("defrag".into());
                { let r = self.eng.defrag(); self.ok("defrag", r) };
            }
            83 if !in_batch => {
                let mut key = [0u8; 32];
                key[..8].copy_from_slice(&rng.next().to_le_bytes());
                self.log.push("rotate_root_key".into());
                let r = self.eng.rotate_root_key(&key);
                if self.ok("rotate_root_key", r).is_some() {
                    self.key = key;
                }
            }
            84 if !in_batch => {
                let suite = if self.xts { CIPHER_AES256_GCM } else { CIPHER_XTS_AES256 };
                self.log.push(format!("recipher {}", if self.xts { "gcm" } else { "xts" }));
                let r = self.eng.recipher(suite);
                if self.ok("recipher", r).is_some() {
                    self.xts = !self.xts;
                }
            }
            85..=89 if !in_batch => {
                self.log.push("begin_batch".into());
                self.eng.begin_batch();
                self.batch_base = Some(self.model.clone());
                self.batch_async.clear();
            }
            85..=92 if in_batch => {
                self.log.push("commit_batch".into());
                let base = self.batch_base.take().unwrap();
                if { let r = self.eng.commit_batch(); self.ok("commit_batch", r) }.is_none() {
                    self.model = base;
                    // The WAL replay after the rollback brings them back, on
                    // the paths the unit has in the committed state.
                    for (u, off, data) in std::mem::take(&mut self.batch_async) {
                        let Some(p) = self.model.unit.iter().find(|(_, v)| **v == u).map(|(p, _)| p.clone()) else {
                            continue;
                        };
                        let mut cur = self.model.live[&p].clone();
                        if cur.len() < off + data.len() {
                            cur.resize(off + data.len(), 0);
                        }
                        cur[off..off + data.len()].copy_from_slice(&data);
                        self.model.set(&p, cur);
                    }
                }
                self.batch_async.clear();
            }
            93..=99 if !in_batch => {
                // Two writes in one transaction: both or neither.
                let (Some(a), Some(b)) = (self.pick(rng), self.pick(rng)) else { return };
                let da = fill(rng.next(), rng.size());
                let db = fill(rng.next(), rng.size());
                self.log.push(format!("transaction [write {a} @0 {}, write {b} @0 {}]", da.len(), db.len()));
                let r = self.eng.transaction(|e| {
                    e.write(&a, 0, &da)?;
                    e.write(&b, 0, &db)
                });
                if self.ok("transaction", r).is_some() {
                    for (p, d) in [(&a, &da), (&b, &db)] {
                        let mut cur = self.model.live[p].clone();
                        if cur.len() < d.len() {
                            cur.resize(d.len(), 0);
                        }
                        cur[..d.len()].copy_from_slice(d);
                        self.model.set(p, cur);
                    }
                }
            }
            100..=103 => {
                let Some(p) = self.pick(rng) else { return };
                let data = fill(rng.next(), match rng.below(3) {
                    0 => rng.below(64) as usize + 1,
                    1 => rng.below(5000) as usize + 1,
                    _ => rng.size(),
                });
                self.log.push(format!("write_meta {p} {}", data.len()));
                let r = self.eng.write_meta(&p, &data);
                if self.ok("write_meta", r).is_some() {
                    let u = self.model.unit[&p];
                    self.model.meta.insert(u, data);
                }
            }
            104..=105 => {
                if !self.model.live.keys().any(|p| p.starts_with("/d/")) {
                    return;
                }
                self.next += 1;
                let to = format!("/e{:03}", self.next);
                self.log.push(format!("rename_prefix /d {to}"));
                let r = self.eng.rename_prefix("/d", &to);
                if self.ok("rename_prefix", r).is_some() {
                    self.model.dirs.remove("/d");
                    self.model.dirs.insert(to.clone());
                    let moved: Vec<String> = self.model.live.keys().filter(|p| p.starts_with("/d/")).cloned().collect();
                    for p in moved {
                        let np = format!("{to}{}", &p[2..]);
                        let d = self.model.live.remove(&p).unwrap();
                        let u = self.model.unit.remove(&p).unwrap();
                        self.model.live.insert(np.clone(), d);
                        self.model.unit.insert(np, u);
                    }
                }
            }
            112..=117 if self.wal => {
                let Some(p) = self.pick(rng) else { return };
                let cur = self.model.live[&p].clone();
                let off = rng.below(cur.len() as u64 + 1) as usize;
                let data = fill(rng.next(), rng.below(9000) as usize + 1);
                self.log.push(format!("write_async {p} @{off} {}", data.len()));
                let r = self.eng.write_async(&p, off as u64, &data);
                if self.ok("write_async", r).is_some() {
                    let mut new = cur;
                    if new.len() < off + data.len() {
                        new.resize(off + data.len(), 0);
                    }
                    new[off..off + data.len()].copy_from_slice(&data);
                    self.model.set(&p, new);
                    if in_batch {
                        self.batch_async.push((self.model.unit[&p], off, data));
                    }
                }
            }
            118..=119 if self.wal => {
                self.log.push("checkpoint".into());
                let r = self.eng.checkpoint();
                self.ok("checkpoint", r);
            }
            106..=111 => {
                self.log.push("commit_scope /d/".into());
                let r = self.eng.commit_scope(&["/d/"], "s", "");
                if let Some(Some(c)) = self.ok("commit_scope", r) {
                    let paths: Vec<String> = self.model.live.keys().filter(|p| p.starts_with("/d/")).cloned().collect();
                    self.model.commit(c, &paths);
                }
            }
            _ => {}
        }
    }

    fn check(&self, eng: &Engine, when: &str) {
        let mut errs = Vec::new();
        let keys: Vec<String> = eng.list("").unwrap().into_iter().filter(|k| !k.starts_with(".sfs/")).collect();
        let mut want: Vec<String> = self.model.live.keys().chain(&self.model.dirs).cloned().collect();
        want.sort();
        if keys != want {
            errs.push(format!("paths: {keys:?}, want {want:?}"));
        }
        for (p, want) in &self.model.live {
            match eng.read(p) {
                Ok(got) if got == *want => {}
                Ok(got) => {
                    let first = got.iter().zip(want.iter()).position(|(a, b)| a != b);
                    let differ = got.iter().zip(want.iter()).filter(|(a, b)| a != b).count();
                    errs.push(format!("read {p}: {} bytes, want {}; first difference at {first:?}, {differ} bytes differ", got.len(), want.len()))
                }
                Err(e) => errs.push(format!("read {p}: {e:?}")),
            }
        }
        for p in self.model.live.keys() {
            let want = self.model.meta_of(p);
            match eng.read_meta(p) {
                Ok(got) if got == want => {}
                Ok(got) => errs.push(format!("read_meta {p}: {:?} bytes, want {:?}", got.map(|g| g.len()), want.map(|w| w.len()))),
                Err(e) => errs.push(format!("read_meta {p}: {e:?}")),
            }
        }
        for (i, snap) in self.model.commit_meta.iter().enumerate() {
            let c = self.model.commits[i].0;
            for (p, want) in snap {
                match eng.read_meta_at_commit(c, p) {
                    Ok(got) if got == *want => {}
                    Ok(got) => errs.push(format!("commit #{i} meta {p}: {:?} bytes, want {:?}", got.map(|g| g.len()), want.as_ref().map(|w| w.len()))),
                    Err(e) => errs.push(format!("commit #{i} meta {p}: {e:?}")),
                }
            }
        }
        for (i, (c, snap)) in self.model.commits.iter().enumerate() {
            for (p, want) in snap {
                match eng.read_at_commit(*c, p) {
                    Ok(got) if got == *want => {}
                    Ok(got) => errs.push(format!("commit #{i} {p}: {} bytes, want {}", got.len(), want.len())),
                    Err(e) => errs.push(format!("commit #{i} {p}: {e:?}")),
                }
            }
        }
        match eng.layout_conflicts() {
            Ok(c) => errs.extend(c.into_iter().map(|c| format!("layout: {c}"))),
            Err(e) => errs.push(format!("layout check: {e:?}")),
        }
        if !errs.is_empty() {
            errs.truncate(10);
            self.fail(format!("{when}:\n{}", errs.join("\n")));
        }
    }
}

fn run_seed(mode: Mode, seed: u64, steps: usize) -> usize {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (eng, first) = match mode {
        Mode::Full => {
            let len = (1 << 20) + rng.below(8) * (256 << 10);
            (Engine::create_fixed_in_memory_with_cipher_and_key(len, CIPHER_AES256_GCM, KEY).unwrap(), format!("fixed {len}"))
        }
        Mode::Inject => (Engine::create_in_memory_with_cipher_and_key(CIPHER_AES256_GCM, KEY).unwrap(), "growable".to_string()),
    };
    // The WAL region (8 MiB) does not fit the fixed containers.
    let wal = mode == Mode::Inject && seed % 2 == 1;
    let mut eng = eng;
    // The UUIDs decide where every block lies: a seed repeats its run.
    eng.debug_seed_uuids(seed);
    if wal {
        eng.enable_wal().unwrap();
    }
    let first = if wal { format!("{first}, wal") } else { first };
    let mut run = Run { mode, seed, eng, model: Model::default(), batch_base: None, log: vec![first], next: 0, failed: 0, key: KEY, xts: false, wal, batch_async: Vec::new() };
    for i in 0..steps {
        run.step(&mut rng);
        run.check(&run.eng, "in the session");
        if run.batch_base.is_none() && i % 8 == 7 {
            let bytes = run.eng.snapshot().unwrap();
            let reopened = Engine::open_in_memory_with_key(bytes, run.key)
                .unwrap_or_else(|e| run.fail(format!("reopen: {e:?}")));
            run.check(&reopened, "after reopen");
        }
    }
    run.failed
}

/// The seeds `part`, `part + PARTS`, …: the parts run next to each other.
const PARTS: u64 = 8;

fn run_part(mode: Mode, part: u64) {
    let seeds: u64 = std::env::var("SFS_ENOSPC_SEEDS").ok().and_then(|v| v.parse().ok()).unwrap_or(PARTS);
    let steps: usize = std::env::var("SFS_ENOSPC_STEPS").ok().and_then(|v| v.parse().ok()).unwrap_or(120);
    let only: Option<u64> = std::env::var("SFS_ENOSPC_SEED").ok().and_then(|v| v.parse().ok());
    let runs: Vec<u64> = match only {
        Some(o) => (o..o + 1).filter(|s| s % PARTS == part).collect(),
        None => (part..seeds).step_by(PARTS as usize).collect(),
    };
    let failed: usize = runs.iter().map(|&seed| run_seed(mode, seed, steps)).sum();
    eprintln!("{mode:?}: seeds {runs:?} x {steps} steps: {failed} operations failed");
    if only.is_none() {
        assert!(failed >= runs.len(), "{mode:?}: operations must fail ({failed} failures)");
    }
}

macro_rules! parts {
    ($($name:ident $part:literal),*) => { $(
        #[test]
        fn $name() {
            run_part(MODE, $part);
        }
    )* };
}

mod failed_operations_on_a_full_container_change_nothing {
    use super::*;
    const MODE: Mode = Mode::Full;
    parts!(part_0 0, part_1 1, part_2 2, part_3 3, part_4 4, part_5 5, part_6 6, part_7 7);
}

mod operations_failing_on_a_write_error_change_nothing {
    use super::*;
    const MODE: Mode = Mode::Inject;
    parts!(part_0 0, part_1 1, part_2 2, part_3 3, part_4 4, part_5 5, part_6 6, part_7 7);
}
