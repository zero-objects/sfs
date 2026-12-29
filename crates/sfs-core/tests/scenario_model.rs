//! Model-based scenarios over the paths rc.3 changed:
//! writes, truncates, removes, renames, explicit and scope commits, reopen,
//! root-key rotation, defrag, gc and scan recovery, in random order.
//!
//! The model keeps the current bytes of every path and, per commit, the bytes
//! of every path the commit covers.  After each step every current path and
//! every (commit, path) pair is compared with the engine, the engine's path
//! list must equal the model's (also after a recovery with a damaged key
//! catalog, which takes the names from the records), and
//! `Engine::layout_conflicts` must report nothing.  A failure names the seed, the step and the
//! operations up to it.
//!
//! `SFS_SCENARIO_SEEDS` (default 24) and `SFS_SCENARIO_STEPS` (default 40)
//! scale the run; `SFS_SCENARIO_SEED` runs one seed, `SFS_SCENARIO_UUIDS`
//! (default 0) gives it other UUIDs and with them another layout.  The base level creates
//! four of five containers padded, with XTS content, with unencrypted content
//! or signed (`SignMode::Signed`).  `SFS_SCENARIO_KEEP=<dir>` copies the container into `<dir>`
//! before every step; `SFS_SCENARIO_TRACE`
//! prints the file length and allocator watermarks after every step.  A
//! container that grows past 64 MiB plus 48 MiB per recovery, reopen and
//! crash fails the seed.
//!
//! `scenario_model_extended` adds write batches (with a commit inside some),
//! the WAL write path (`write_async`, then `checkpoint` or a reopen that
//! replays the WAL), re-cipher between GCM and XTS content and the meta
//! stream (`write_meta`, checked live and at every commit).  Every second
//! seed runs in WAL mode.  `SFS_SCENARIO_EXT_SEEDS` (default 24) scales it.
//!
//! `scenario_model_crash` adds the crash seams (write before the header
//! commit, mid in-place apply, after the tail copy, transaction, re-key,
//! re-cipher, defrag, checkpoint before publish): after each the engine is
//! dropped and reopened, and the state before the operation must read back
//! (for the checkpoint: the WAL replays the write).  It also adds
//! `transaction`, hard links (`link`), `rename_prefix` and `evict` of every
//! unpinned tail block.  `SFS_SCENARIO_CRASH_SEEDS` (default 24) scales it.

use std::collections::BTreeMap;
use std::path::Path;

use sfs_core::container::backend::{Backend, BASE_BLOCK};
use sfs_core::container::header::ContainerHeader;
use sfs_core::crypto::{CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::recovery::scan_recover;
use sfs_core::retention::EvictionStrategy;
use sfs_core::version::store::{Engine, GcOptions};
use tempfile::tempdir;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*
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
        // Sizes around the fragment boundaries (4 KiB, 16 KiB, 256 KiB).
        match self.below(6) {
            0 => self.below(64) as usize,
            1 => 4096 - 2 + self.below(5) as usize,
            2 => self.below(16_384) as usize + 1,
            3 => 16_384 - 2 + self.below(5) as usize,
            4 => self.below(70_000) as usize + 1,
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

#[derive(Default)]
struct Model {
    /// Current bytes per path.
    live: BTreeMap<String, Vec<u8>>,
    /// Uuid per current path.
    uuid: BTreeMap<String, [u8; 16]>,
    /// Per commit: the bytes of every path it covers, under the path it had.
    commits: Vec<([u8; 16], Snapshot)>,
    /// Meta-stream bytes per current path (paths without meta are absent).
    meta: BTreeMap<String, Vec<u8>>,
    /// Per commit (parallel to `commits`): the meta of every path it covers.
    commit_meta: Vec<BTreeMap<String, Option<Vec<u8>>>>,
}

struct Run {
    file: std::path::PathBuf,
    key: [u8; 32],
    eng: Option<Engine>,
    model: Model,
    log: Vec<String>,
    seed: u64,
    next_name: u32,
    /// Also run the operations of `scenario_model_extended`.
    ext: bool,
    /// Also run the operations of `scenario_model_crash`.
    crash: bool,
    /// A crash seam ran: records that were never published may lie on disk.
    /// Without the id catalog the scan cannot tell them from published heads,
    /// so `recover` then damages only the key catalog.
    crashed: bool,
    /// Content suite after the last re-cipher (XTS when true).
    xts: bool,
    /// Signing seed of a signed container (`SignMode::Signed`).
    signer: Option<[u8; 32]>,
}

impl Run {
    /// Open the container with the current key (and the signing key of a
    /// signed container).
    fn open(&self) -> sfs_core::Result<Engine> {
        let mut eng = match self.signer {
            Some(seed) => Engine::open_signed_with_key(&self.file, self.key, seed),
            None => Engine::open_with_key(&self.file, self.key),
        }?;
        eng.debug_seed_uuids(uuid_seed(self.seed, self.log.len()));
        Ok(eng)
    }

    fn eng(&mut self) -> &mut Engine {
        self.eng.as_mut().expect("engine open")
    }

    fn fail(&self, msg: String) -> ! {
        let ext = if self.crash { " (crash)" } else if self.ext { " (extended)" } else { "" };
        panic!("seed {}{ext}, uuids {}, step {}: {msg}\nops:\n  {}", self.seed, env("SFS_SCENARIO_UUIDS", 0), self.log.len(), self.log.join("\n  "));
    }

    fn pick(&self, rng: &mut Rng) -> Option<String> {
        let n = self.model.live.len() as u64;
        if n == 0 {
            return None;
        }
        self.model.live.keys().nth(rng.below(n) as usize).cloned()
    }

    fn new_path(&mut self, rng: &mut Rng) -> String {
        self.next_name += 1;
        let dir = if rng.below(3) == 0 { "/t/" } else { "/s/" };
        format!("{dir}f{:03}", self.next_name)
    }

    /// Copy the bytes and meta of `path` to every other path of its unit
    /// (hard links share one content and one meta stream).
    fn propagate(&mut self, path: &str) {
        let u = self.model.uuid[path];
        let data = self.model.live[path].clone();
        let meta = self.model.meta.get(path).cloned();
        let others: Vec<String> =
            self.model.uuid.iter().filter(|(p, v)| **v == u && p.as_str() != path).map(|(p, _)| p.clone()).collect();
        for p in others {
            self.model.live.insert(p.clone(), data.clone());
            match &meta {
                Some(m) => self.model.meta.insert(p, m.clone()),
                None => self.model.meta.remove(&p),
            };
        }
    }

    /// Simulated crash: drop the engine and reopen the file.
    fn crash_reopen(&mut self, what: &str) {
        self.log.push(format!("crash reopen ({what})"));
        self.eng = None;
        self.eng = Some(match self.open() {
            Ok(e) => e,
            Err(e) => self.fail(format!("reopen after crash in {what}: {e:?}")),
        });
    }

    fn random_key(rng: &mut Rng) -> [u8; 32] {
        let mut k = [0u8; 32];
        for b in k.iter_mut() {
            *b = rng.next() as u8;
        }
        k
    }

    fn step(&mut self, rng: &mut Rng) {
        let op = rng.below(if self.crash { 145 } else if self.ext { 120 } else { 100 });
        self.apply(op, rng);
    }

    fn apply(&mut self, op: u64, rng: &mut Rng) {
        match op {
            0..=19 => {
                let path = self.new_path(rng);
                let len = rng.size();
                let data = fill(rng.next(), len);
                self.log.push(format!("create {path} {len}"));
                let u = match self.eng().create_unit(&path) {
                    Ok(u) => u,
                    Err(e) => self.fail(format!("create {path}: {e:?}")),
                };
                if len > 0 {
                    if let Err(e) = self.eng().write(&path, 0, &data) {
                        self.fail(format!("write {path}: {e:?}"));
                    }
                }
                self.model.uuid.insert(path.clone(), u);
                self.model.live.insert(path, data);
            }
            20..=39 => {
                let Some(path) = self.pick(rng) else { return };
                let cur = self.model.live[&path].len();
                let off = rng.below(cur as u64 + 5_000) as usize;
                let len = rng.size().max(1);
                let data = fill(rng.next(), len);
                if off > cur {
                    // A write must start within the content: extend first
                    // (sparse zeros), as the mount adapter does.
                    self.log.push(format!("extend {path} {off}"));
                    if let Err(e) = self.eng().extend(&path, off as u64) {
                        self.fail(format!("extend {path}: {e:?}"));
                    }
                }
                self.log.push(format!("write {path} @{off} {len}"));
                if let Err(e) = self.eng().write(&path, off as u64, &data) {
                    self.fail(format!("write {path}: {e:?}"));
                }
                let m = self.model.live.get_mut(&path).unwrap();
                if m.len() < off + len {
                    m.resize(off + len, 0);
                }
                m[off..off + len].copy_from_slice(&data);
                self.propagate(&path);
            }
            40..=44 => {
                let Some(path) = self.pick(rng) else { return };
                let cur = self.model.live[&path].len() as u64;
                let new_size = rng.below(cur + 20_000);
                // Like the mount's setattr(size): `truncate` shrinks (it is a
                // no-op for a larger size), `extend` grows with zeros.
                let (name, r) = if new_size < cur {
                    ("truncate", self.eng().truncate(&path, new_size))
                } else {
                    ("extend", self.eng().extend(&path, new_size))
                };
                self.log.push(format!("{name} {path} {new_size}"));
                if let Err(e) = r {
                    self.fail(format!("{name} {path}: {e:?}"));
                }
                self.model.live.get_mut(&path).unwrap().resize(new_size as usize, 0);
                self.propagate(&path);
            }
            45..=49 => {
                let Some(path) = self.pick(rng) else { return };
                self.log.push(format!("remove {path}"));
                if let Err(e) = self.eng().remove(&path) {
                    self.fail(format!("remove {path}: {e:?}"));
                }
                self.model.live.remove(&path).unwrap();
                self.model.uuid.remove(&path).unwrap();
                self.model.meta.remove(&path);
            }
            50..=54 => {
                let Some(path) = self.pick(rng) else { return };
                let to = self.new_path(rng);
                self.log.push(format!("rename {path} {to}"));
                if let Err(e) = self.eng().rename(&path, &to) {
                    self.fail(format!("rename {path}: {e:?}"));
                }
                let d = self.model.live.remove(&path).unwrap();
                let u = self.model.uuid.remove(&path).unwrap();
                self.model.live.insert(to.clone(), d);
                if let Some(m) = self.model.meta.remove(&path) {
                    self.model.meta.insert(to.clone(), m);
                }
                self.model.uuid.insert(to, u);
            }
            55..=64 => {
                let paths: Vec<String> =
                    self.model.live.keys().filter(|_| rng.below(2) == 0).cloned().collect();
                if paths.is_empty() {
                    return;
                }
                self.log.push(format!("commit {paths:?}"));
                let refs: Vec<&str> = paths.iter().map(String::as_str).collect();
                let c = match self.eng().commit(&refs, "c", "") {
                    Ok(c) => c,
                    Err(e) => self.fail(format!("commit: {e:?}")),
                };
                let snap = paths.iter().map(|p| (p.clone(), self.model.live[p].clone())).collect();
                self.model.commits.push((c, snap));
                let meta = paths.iter().map(|p| (p.clone(), self.model.meta.get(p).cloned())).collect();
                self.model.commit_meta.push(meta);
            }
            65..=74 => {
                self.log.push("commit_scope /s/".into());
                let r = match self.eng().commit_scope(&["/s/"], "s", "") {
                    Ok(r) => r,
                    Err(e) => self.fail(format!("commit_scope: {e:?}")),
                };
                if let Some(c) = r {
                    let snap = self
                        .model
                        .live
                        .iter()
                        .filter(|(p, _)| p.starts_with("/s/"))
                        .map(|(p, d)| (p.clone(), d.clone()))
                        .collect();
                    self.model.commits.push((c, snap));
                    let meta = self
                        .model
                        .live
                        .keys()
                        .filter(|p| p.starts_with("/s/"))
                        .map(|p| (p.clone(), self.model.meta.get(p).cloned()))
                        .collect();
                    self.model.commit_meta.push(meta);
                }
            }
            75..=81 => {
                self.log.push("reopen".into());
                self.eng = None;
                self.eng = Some(match self.open() {
                    Ok(e) => e,
                    Err(e) => self.fail(format!("reopen: {e:?}")),
                });
            }
            82..=85 => {
                let k = Self::random_key(rng);
                self.log.push("rotate_root_key".into());
                if let Err(e) = self.eng().rotate_root_key(&k) {
                    self.fail(format!("rotate: {e:?}"));
                }
                self.key = k;
            }
            100..=104 => {
                // A write batch: a few creates, writes and size changes, some
                // with a commit inside (published with the batch).
                self.log.push("begin_batch".into());
                self.eng().begin_batch();
                for _ in 0..2 + rng.below(3) {
                    let sub = rng.below(45);
                    self.apply(sub, rng);
                }
                if rng.below(3) == 0 {
                    let sub = 55 + rng.below(20);
                    self.apply(sub, rng);
                }
                self.log.push("commit_batch".into());
                if let Err(e) = self.eng().commit_batch() {
                    self.fail(format!("commit_batch: {e:?}"));
                }
            }
            105..=109 => {
                if !self.eng.as_ref().unwrap().wal_mode_active() {
                    return;
                }
                let Some(path) = self.pick(rng) else { return };
                let cur = self.model.live[&path].len();
                if cur == 0 {
                    return;
                }
                // Within the current content: the WAL overlay does not grow a unit.
                let off = rng.below(cur as u64) as usize;
                let len = (rng.size().max(1)).min(cur - off);
                let data = fill(rng.next(), len);
                self.log.push(format!("write_async {path} @{off} {len}"));
                if let Err(e) = self.eng().write_async(&path, off as u64, &data) {
                    self.fail(format!("write_async {path}: {e:?}"));
                }
                self.model.live.get_mut(&path).unwrap()[off..off + len].copy_from_slice(&data);
                self.propagate(&path);
                if rng.below(2) == 0 {
                    // Crash before the checkpoint: open replays the WAL.
                    self.log.push("reopen (WAL replay)".into());
                    self.eng = None;
                    self.eng = Some(match self.open() {
                        Ok(e) => e,
                        Err(e) => self.fail(format!("reopen with WAL: {e:?}")),
                    });
                }
                self.log.push("checkpoint".into());
                if let Err(e) = self.eng().checkpoint() {
                    self.fail(format!("checkpoint: {e:?}"));
                }
            }
            110..=114 => {
                self.xts = !self.xts;
                let suite = if self.xts { CIPHER_XTS_AES256 } else { CIPHER_AES256_GCM };
                self.log.push(format!("recipher {}", if self.xts { "xts" } else { "gcm" }));
                if let Err(e) = self.eng().recipher(suite) {
                    self.fail(format!("recipher: {e:?}"));
                }
            }
            115..=119 => {
                let Some(path) = self.pick(rng) else { return };
                let len = 1 + rng.below(300) as usize;
                let data = fill(rng.next(), len);
                self.log.push(format!("write_meta {path} {len}"));
                if let Err(e) = self.eng().write_meta(&path, &data) {
                    self.fail(format!("write_meta {path}: {e:?}"));
                }
                self.model.meta.insert(path.clone(), data);
                self.propagate(&path);
            }
            120..=139 => self.apply_crash(op, rng),
            140..=144 => self.apply_more(op, rng),
            86 | 88 => {
                self.log.push("gc".into());
                let strategy = (rng.below(2) == 0).then_some(EvictionStrategy::Horizon { keep: 0 });
                let keep_removed = (rng.below(2) == 0).then_some(0);
                let options = GcOptions { keep_removed, forget_removed: None, strategy };
                if let Err(e) = self.eng().gc(4_000_000_000, &options) {
                    self.fail(format!("gc: {e:?}"));
                }
            }
            87 | 89..=90 => {
                self.log.push("defrag".into());
                if let Err(e) = self.eng().defrag() {
                    self.fail(format!("defrag: {e:?}"));
                }
            }
            _ => {
                let which = if self.crashed { 1 } else { rng.below(3) };
                self.log.push(format!("recover (damage {})", ["id", "key", "both"][which as usize]));
                self.eng = None;
                let h = {
                    let b = Backend::open(&self.file).unwrap();
                    ContainerHeader::load(&b, Some(&self.key)).unwrap()
                };
                let roots = match which {
                    0 => vec![h.roots.id_root],
                    1 => vec![h.roots.key_root],
                    _ => vec![h.roots.key_root, h.roots.id_root],
                };
                {
                    let mut b = Backend::open(&self.file).unwrap();
                    for r in roots {
                        b.write_at(r, &vec![0u8; 2 * BASE_BLOCK as usize]).unwrap();
                    }
                    b.flush().unwrap();
                }
                match scan_recover(&self.file, self.key) {
                    Ok(rep) => {
                        if rep.commit_pass_error.is_some() || rep.commits_unreadable > 0 {
                            self.fail(format!("recover report: {rep:?}"));
                        }
                    }
                    Err(e) => self.fail(format!("scan_recover: {e:?}")),
                }
                self.eng = Some(match self.open() {
                    Ok(e) => e,
                    Err(e) => self.fail(format!("open after recover: {e:?}")),
                });
            }
        }
    }

    /// A write that starts within the current content of a random path.
    fn random_write(&mut self, rng: &mut Rng) -> Option<(String, usize, Vec<u8>)> {
        let path = self.pick(rng)?;
        let cur = self.model.live[&path].len();
        let off = rng.below(cur as u64 + 1) as usize;
        let len = rng.size().max(1);
        Some((path, off, fill(rng.next(), len)))
    }

    fn model_write(&mut self, path: &str, off: usize, data: &[u8]) {
        let m = self.model.live.get_mut(path).unwrap();
        if m.len() < off + data.len() {
            m.resize(off + data.len(), 0);
        }
        m[off..off + data.len()].copy_from_slice(data);
        self.propagate(path);
    }

    /// Crash seams: the state before the operation must read back after the
    /// reopen (the model is not changed), except for the checkpoint, whose
    /// write the WAL replays.
    fn apply_crash(&mut self, op: u64, rng: &mut Rng) {
        self.crashed = true;
        match op {
            120..=123 => {
                let Some((path, off, data)) = self.random_write(rng) else { return };
                self.log.push(format!("write (crash before commit) {path} @{off} {}", data.len()));
                if let Err(e) = self.eng().write_simulate_crash_before_commit(&path, off as u64, &data) {
                    self.fail(format!("write_simulate_crash_before_commit {path}: {e:?}"));
                }
                self.crash_reopen("write");
            }
            124..=125 => {
                // Overwrite inside a pinned version: the D-17 in-place path.
                let Some((path, off, data)) = self.random_write(rng) else { return };
                let k = rng.below(3) as usize;
                self.log.push(format!("write (crash after {k} in-place) {path} @{off} {}", data.len()));
                let r = self.eng().write_simulate_crash_after_n_inplace(&path, off as u64, &data, k);
                if let Err(e) = &r {
                    if !format!("{e:?}").contains("simulated crash") {
                        self.fail(format!("write_simulate_crash_after_n_inplace {path}: {e:?}"));
                    }
                }
                self.crash_reopen("in-place apply");
                if r.is_ok() {
                    // No in-place step was reached: the write completed.
                    self.model_write(&path, off, &data);
                }
            }
            126..=127 => {
                let Some((path, off, data)) = self.random_write(rng) else { return };
                self.log.push(format!("write (crash after tail copy) {path} @{off} {}", data.len()));
                let r = self.eng().write_simulate_crash_after_tail_copy(&path, off as u64, &data);
                if let Err(e) = &r {
                    if !format!("{e:?}").contains("simulated crash") {
                        self.fail(format!("write_simulate_crash_after_tail_copy {path}: {e:?}"));
                    }
                }
                self.crash_reopen("tail copy");
                if r.is_ok() {
                    self.model_write(&path, off, &data);
                }
            }
            128..=130 => {
                let w = self.random_write(rng);
                let new = self.new_path(rng);
                let nd = fill(rng.next(), rng.size());
                let crash = op != 130;
                self.log.push(format!(
                    "transaction{} [write {:?}, create {new} {}]",
                    if crash { " (crash before commit)" } else { "" },
                    w.as_ref().map(|(p, o, d)| format!("{p} @{o} {}", d.len())),
                    nd.len()
                ));
                let (w2, new2, nd2) = (w.clone(), new.clone(), nd.clone());
                let body = move |e: &mut Engine| -> sfs_core::Result<[u8; 16]> {
                    if let Some((p, o, d)) = &w2 {
                        e.write(p, *o as u64, d)?;
                    }
                    let u = e.create_unit(&new2)?;
                    if !nd2.is_empty() {
                        e.write(&new2, 0, &nd2)?;
                    }
                    Ok(u)
                };
                let r = if crash {
                    self.eng().transaction_simulate_crash_before_commit(body)
                } else {
                    self.eng().transaction(body)
                };
                let u = match r {
                    Ok(u) => u,
                    Err(e) => self.fail(format!("transaction: {e:?}")),
                };
                if crash {
                    self.crash_reopen("transaction");
                } else {
                    if let Some((p, o, d)) = &w {
                        self.model_write(p, *o, d);
                    }
                    self.model.uuid.insert(new.clone(), u);
                    self.model.live.insert(new, nd);
                }
            }
            131..=132 => {
                let k = Self::random_key(rng);
                self.log.push("rotate_root_key (crash before commit)".into());
                if let Err(e) = self.eng().rotate_root_key_simulate_crash_before_commit(&k) {
                    if !format!("{e:?}").contains("simulated crash") {
                        self.fail(format!("rotate crash: {e:?}"));
                    }
                }
                self.crash_reopen("re-key");
            }
            133..=134 => {
                let suite = if self.xts { CIPHER_AES256_GCM } else { CIPHER_XTS_AES256 };
                self.log.push("recipher (crash before commit)".into());
                if let Err(e) = self.eng().recipher_simulate_crash_before_commit(suite) {
                    if !format!("{e:?}").contains("simulated crash") {
                        self.fail(format!("recipher crash: {e:?}"));
                    }
                }
                self.crash_reopen("re-cipher");
            }
            135..=136 => {
                self.log.push("defrag (crash before commit)".into());
                if let Err(e) = self.eng().defrag_simulate_crash_before_commit() {
                    self.fail(format!("defrag crash: {e:?}"));
                }
                self.crash_reopen("defrag");
            }
            _ => {
                if !self.eng.as_ref().unwrap().wal_mode_active() {
                    return;
                }
                let Some(path) = self.pick(rng) else { return };
                let cur = self.model.live[&path].len();
                if cur == 0 {
                    return;
                }
                let off = rng.below(cur as u64) as usize;
                let len = (rng.size().max(1)).min(cur - off);
                let data = fill(rng.next(), len);
                self.log.push(format!("write_async {path} @{off} {len}, checkpoint (crash before publish)"));
                if let Err(e) = self.eng().write_async(&path, off as u64, &data) {
                    self.fail(format!("write_async {path}: {e:?}"));
                }
                if let Err(e) = self.eng().checkpoint_simulate_crash_before_publish() {
                    self.fail(format!("checkpoint crash: {e:?}"));
                }
                self.crash_reopen("checkpoint");
                self.model_write(&path, off, &data);
                self.log.push("checkpoint".into());
                if let Err(e) = self.eng().checkpoint() {
                    self.fail(format!("checkpoint: {e:?}"));
                }
            }
        }
    }

    /// Hard links, `rename_prefix` and `evict`.
    fn apply_more(&mut self, op: u64, rng: &mut Rng) {
        match op {
            140..=141 => {
                let Some(path) = self.pick(rng) else { return };
                let to = self.new_path(rng);
                self.log.push(format!("link {path} {to}"));
                if let Err(e) = self.eng().link(&path, &to) {
                    self.fail(format!("link {path} {to}: {e:?}"));
                }
                let u = self.model.uuid[&path];
                let d = self.model.live[&path].clone();
                self.model.uuid.insert(to.clone(), u);
                self.model.live.insert(to.clone(), d);
                if let Some(m) = self.model.meta.get(&path).cloned() {
                    self.model.meta.insert(to, m);
                }
            }
            142..=143 => {
                if !self.model.live.keys().any(|p| p.starts_with("/t/")) {
                    return;
                }
                self.next_name += 1;
                let to = format!("/v{:03}", self.next_name);
                self.log.push(format!("rename_prefix /t {to}"));
                match self.eng().rename_prefix("/t", &to) {
                    Ok(_) => {}
                    Err(e) => self.fail(format!("rename_prefix /t {to}: {e:?}")),
                }
                let moved: Vec<String> = self.model.live.keys().filter(|p| p.starts_with("/t/")).cloned().collect();
                for p in moved {
                    let np = format!("{to}{}", &p[2..]);
                    let d = self.model.live.remove(&p).unwrap();
                    let u = self.model.uuid.remove(&p).unwrap();
                    self.model.live.insert(np.clone(), d);
                    self.model.uuid.insert(np.clone(), u);
                    if let Some(m) = self.model.meta.remove(&p) {
                        self.model.meta.insert(np, m);
                    }
                }
            }
            _ => {
                // Drop every unpinned eviction-tail block; commits keep theirs.
                self.log.push("evict (horizon 0)".into());
                if let Err(e) = self.eng().evict_with_strategy(4_000_000_000, EvictionStrategy::Horizon { keep: 0 }) {
                    self.fail(format!("evict: {e:?}"));
                }
            }
        }
    }

    fn check(&mut self) {
        let eng = self.eng.as_ref().unwrap();
        let mut errs = Vec::new();
        // The engine's files are exactly the model's (internal `.sfs/` keys
        // aside): no removed or never-published unit comes back.  Besides
        // them it has the directories created for their paths.
        match eng.list("") {
            Ok(keys) => {
                let is_dir = |k: &str| match eng.unit_summary(k) {
                    Ok(s) => s.is_dir,
                    Err(e) => self.fail(format!("summary of {k}: {e:?}")),
                };
                for p in self.model.live.keys().filter(|p| p.starts_with('/')) {
                    let (dir, _) = p.rsplit_once('/').unwrap();
                    if !keys.iter().any(|k| k == dir) || !is_dir(dir) {
                        errs.push(format!("{p}: no directory {dir}"));
                    }
                }
                let keys: Vec<&String> = keys
                    .iter()
                    .filter(|k| !k.starts_with(".sfs/") || k.starts_with(".sfs/lost+found/"))
                    .filter(|k| self.model.live.contains_key(*k) || !is_dir(k))
                    .collect();
                let want: Vec<&String> = self.model.live.keys().collect();
                if keys != want {
                    let extra: Vec<_> = keys.iter().filter(|k| !self.model.live.contains_key(**k)).collect();
                    let missing: Vec<_> = want.iter().filter(|k| !keys.contains(k)).collect();
                    errs.push(format!("paths: extra {extra:?}, missing {missing:?}"));
                }
            }
            Err(e) => errs.push(format!("list: {e:?}")),
        }
        for (p, want) in &self.model.live {
            match eng.read(p) {
                Ok(got) if got == *want => {}
                Ok(got) => errs.push(format!("read {p}: {} bytes, want {}", got.len(), want.len())),
                Err(e) => errs.push(format!("read {p}: {e:?}")),
            }
        }
        for p in self.model.live.keys() {
            let want = self.model.meta.get(p);
            match eng.read_meta(p) {
                Ok(got) if got.as_ref() == want => {}
                Ok(got) => errs.push(format!("read_meta {p}: {:?} bytes, want {:?}", got.map(|g| g.len()), want.map(|w| w.len()))),
                Err(e) => errs.push(format!("read_meta {p}: {e:?}")),
            }
        }
        for (i, snap) in self.model.commit_meta.iter().enumerate() {
            let c = self.model.commits[i].0;
            for (p, want) in snap {
                match eng.read_meta_at_commit(c, p) {
                    Ok(got) if got == *want => {}
                    Ok(got) => errs.push(format!(
                        "commit #{i} meta {p}: {:?} bytes, want {:?}",
                        got.map(|g| g.len()),
                        want.as_ref().map(|w| w.len())
                    )),
                    Err(e) => errs.push(format!("commit #{i} meta {p}: {e:?}")),
                }
            }
        }
        for (i, (c, snap)) in self.model.commits.iter().enumerate() {
            for (p, want) in snap {
                match eng.read_at_commit(*c, p) {
                    Ok(got) if got == *want => {}
                    Ok(got) => errs.push(format!(
                        "commit #{i} {p}: {} bytes, want {} (first diff at {:?})",
                        got.len(),
                        want.len(),
                        got.iter().zip(want.iter()).position(|(a, b)| a != b)
                    )),
                    Err(e) => errs.push(format!("commit #{i} {p}: {e:?}")),
                }
            }
        }
        // Layout oracle: no two live structures share bytes, none lies in a
        // freelist (catches a block lent twice before its content is read).
        match eng.layout_conflicts() {
            Ok(c) => errs.extend(c.into_iter().map(|c| format!("layout: {c}"))),
            Err(e) => errs.push(format!("layout check: {e:?}")),
        }
        if !errs.is_empty() {
            errs.truncate(12);
            self.fail(errs.join("\n"));
        }
    }
}

/// The UUIDs an engine opened at `step` of the run gives.  They decide the
/// shape of the catalogs and with it where every block lies, so a seed only
/// repeats its run with the same UUIDs.
fn uuid_seed(seed: u64, step: usize) -> u64 {
    seed.wrapping_mul(1_000_003).wrapping_add(env("SFS_SCENARIO_UUIDS", 0)).wrapping_mul(1 << 16).wrapping_add(step as u64)
}

/// Runs `seed` and returns the layout after each step: file length, start of
/// the tail, end of the forward region.
fn run_seed(seed: u64, steps: usize, dir: &Path, level: u8) -> Vec<[u64; 3]> {
    let ext = level >= 1;
    let file = dir.join(format!("s{seed}-{level}.sfs"));
    let key = [0x21u8; 32];
    // The base level also varies the container: padded blocks (D-11), XTS
    // content and unencrypted content (`CIPHER_NONE`).
    let flavour = if level == 0 { seed % 5 } else { 0 };
    let signer = (flavour == 4).then(|| {
        let mut s = [0u8; 32];
        s[..8].copy_from_slice(&seed.to_le_bytes());
        s[31] = 0x5a;
        s
    });
    let mut eng = match flavour {
        1 => Engine::create_padded_with_key(&file, key),
        2 => Engine::create_with_cipher_and_key(&file, CIPHER_XTS_AES256, key),
        3 => Engine::create_with_cipher_and_key(&file, sfs_core::crypto::CIPHER_NONE, key),
        4 => Engine::create_signed_with_key(&file, key, signer.unwrap()),
        _ => Engine::create_with_key(&file, key),
    }
    .unwrap();
    eng.debug_seed_uuids(uuid_seed(seed, 0));
    let mut log = vec!["create".to_string()];
    match flavour {
        1 => log.push("create_padded".to_string()),
        2 => log.push("content cipher xts".to_string()),
        3 => log.push("content cipher none".to_string()),
        4 => log.push("create_signed".to_string()),
        _ => {}
    }
    if ext && seed.is_multiple_of(2) {
        eng.enable_wal().unwrap();
        log.push("enable_wal".to_string());
    }
    let mut run =
        Run { file, key, eng: Some(eng), model: Model::default(), log, seed, next_name: 0, ext, crash: level >= 2, crashed: false, xts: flavour == 2, signer };
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut layout = Vec::with_capacity(steps);
    let keep = std::env::var_os("SFS_SCENARIO_KEEP").map(std::path::PathBuf::from);
    for i in 0..steps {
        if let Some(k) = &keep {
            // Debugging aid: the container before each step.
            std::fs::copy(&run.file, k.join(format!("s{seed}-{level}-step{i:03}.sfs"))).unwrap();
            std::fs::write(k.join(format!("s{seed}-{level}-step{i:03}.key")), run.key).unwrap();
        }
        run.step(&mut rng);
        run.check();
        // The model writes at most a few MiB of live data.  A recovery adds
        // its catalogs (about 10 MiB), the moved top
        // block (tail and 8 MiB WAL) and leaves the old one behind; a reopen
        // forgets the in-session freelists.  Growth beyond that is unbounded
        // (a WAL-mode move once copied the whole file on every move and
        // reached 100 GB, a recovery once copied most of the file).
        let len = std::fs::metadata(&run.file).map(|m| m.len()).unwrap_or(0);
        let resets = run.log.iter().filter(|l| l.starts_with("recover") || l.starts_with("reopen") || l.starts_with("crash")).count() as u64;
        let limit = (64 << 20) + resets * (48 << 20);
        if std::env::var_os("SFS_SCENARIO_TRACE").is_some() {
            let e = run.eng.as_ref().unwrap();
            eprintln!("step {i} {}: len {len:#x} tail_low {:#x} live_hwm {:#x} hdr frontier {:#x} wal {:#x}", run.log.last().unwrap(), e.alloc_tail_low(), e.alloc_live_hwm(), e.header().frontier, e.header().wal_region_offset);
        }
        let e = run.eng.as_ref().unwrap();
        layout.push([len, e.alloc_tail_low(), e.alloc_live_hwm()]);
        if len > limit {
            run.fail(format!("container grew to {len} bytes (limit {limit} after {resets} recoveries, reopens and crashes)"));
        }
    }
    run.log.push("final reopen".into());
    run.eng = None;
    run.eng = Some(run.open().unwrap_or_else(|e| run.fail(format!("final reopen: {e:?}"))));
    run.check();
    // Keep the disk use of long runs bounded.
    run.eng = None;
    let _ = std::fs::remove_file(&run.file);
    layout
}

/// A failing seed can be run again: the same seed gives the same layout after
/// every step.
#[test]
fn a_seed_repeats_its_run() {
    let dir = tempdir().unwrap();
    for (level, seed) in [(0, 5), (1, 6), (2, 7)] {
        let runs = [0; 2].map(|_| run_seed(seed, 30, dir.path(), level));
        assert_eq!(runs[0], runs[1], "level {level}, seed {seed}");
    }
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// The seeds `part`, `part + PARTS`, …: the parts run next to each other.
const PARTS: u64 = 4;

fn run_part(level: u8, part: u64) {
    let dir = tempdir().unwrap();
    let steps = env("SFS_SCENARIO_STEPS", 40) as usize;
    if let Ok(s) = std::env::var("SFS_SCENARIO_SEED") {
        let seed: u64 = s.parse().unwrap();
        if seed % PARTS == part {
            run_seed(seed, steps, dir.path(), level);
        }
        return;
    }
    let seeds = match level {
        0 => env("SFS_SCENARIO_SEEDS", 24),
        1 => env("SFS_SCENARIO_EXT_SEEDS", 24),
        _ => env("SFS_SCENARIO_CRASH_SEEDS", 24),
    };
    for seed in (1..=seeds).filter(|s| s % PARTS == part) {
        run_seed(seed, steps, dir.path(), level);
    }
}

macro_rules! parts {
    ($($name:ident $level:literal),*) => { $(
        mod $name {
            use super::*;
            #[test]
            fn part_0() {
                run_part($level, 0);
            }
            #[test]
            fn part_1() {
                run_part($level, 1);
            }
            #[test]
            fn part_2() {
                run_part($level, 2);
            }
            #[test]
            fn part_3() {
                run_part($level, 3);
            }
        }
    )* };
}

parts!(scenario_model 0, scenario_model_extended 1, scenario_model_crash 2);
