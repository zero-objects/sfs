//! Conflicts between two replicas: strains readable and equal on both sides,
//! commits kept across sync and resolution.
//!
//! Before the fixes (all present in rc.2):
//! - a strain split left the strain's unchanged fragments as holes and
//!   `import_block` handed their blocks to the primary, so every strain of a
//!   multi-fragment unit read "fragment … is a hole (not yet synced)";
//! - a newer state of the same side was added as another strain instead of
//!   replacing the older one;
//! - the merge rule for a missing fragment (dot 0) and for the length depended
//!   on which side was local, so a truncate on one replica and an extend on
//!   the other merged to different bytes without a conflict;
//! - `read_strain` failed on sparse holes and dropped the zeros of a short
//!   interior fragment;
//! - a sync fast-forward, an auto-merge and `resolve_conflict` built the new
//!   head without the local pins: a read at a local commit failed with
//!   "superseded fragment … not found in tail".
//! - an auto-merge record had no dot of its own, so the transport never
//!   pushed it, and a later conflict was decided against different states on
//!   the two replicas (seeds 33 and 38 of the random model).

use sfs_core::crypto::{CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::version::store::{Engine, Resolution};
use sfs_sync::{EngineTransport, LocalTransport, SyncEngine, SyncError, SyncReport};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";

fn sync(e: &mut Engine, t: &mut LocalTransport) {
    SyncEngine::sync(e, t, ACCOUNT).expect("sync");
}

fn pair(dir: &TempDir) -> (Engine, Engine, LocalTransport) {
    let mut a = Engine::create(&dir.path().join("a.sfs")).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create(&dir.path().join("b.sfs")).unwrap();
    b.set_local_alias(2);
    (a, b, LocalTransport::new())
}

/// Both replicas share `/f` with `base`.
fn shared(dir: &TempDir, base: &[u8]) -> (Engine, Engine, LocalTransport) {
    let (mut a, mut b, mut t) = pair(dir);
    a.create_unit("/f").unwrap();
    a.write("/f", 0, base).unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    (a, b, t)
}

fn converge(a: &mut Engine, b: &mut Engine, t: &mut LocalTransport) {
    for _ in 0..2 {
        sync(a, t);
        sync(b, t);
    }
}

/// The strain contents as a sorted list (strain 0 = primary), and the
/// conflict flag.  Every strain must read.
fn strains(e: &Engine, path: &str, who: &str) -> (bool, Vec<Vec<u8>>) {
    let n = e.unit_strains(path.as_bytes()).unwrap().len().max(1);
    let mut v: Vec<Vec<u8>> = (0..n)
        .map(|i| e.read_strain(path, i).unwrap_or_else(|err| panic!("{who}: strain {i} of {path}: {err:?}")))
        .collect();
    v.sort();
    (e.has_conflict(path.as_bytes()).unwrap(), v)
}

fn assert_same(a: &Engine, b: &Engine, path: &str, what: &str) -> (bool, Vec<Vec<u8>>) {
    let sa = strains(a, path, "A");
    let sb = strains(b, path, "B");
    let lens = |s: &(bool, Vec<Vec<u8>>)| s.1.iter().map(Vec::len).collect::<Vec<_>>();
    assert!(sa == sb, "{what}: A conflict {} {:?} / B conflict {} {:?}", sa.0, lens(&sa), sb.0, lens(&sb));
    assert_eq!(a.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}: layout A");
    assert_eq!(b.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}: layout B");
    sa
}

fn with(base: &[u8], at: usize, data: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    if v.len() < at + data.len() {
        v.resize(at + data.len(), 0);
    }
    v[at..at + data.len()].copy_from_slice(data);
    v
}

/// One concurrent write on each side, in the same fragment of a five-fragment
/// unit, and further writes while the conflict stands.
#[test]
fn strains_of_a_multi_fragment_unit_read_and_converge() {
    let dir = TempDir::new().unwrap();
    let base = vec![1u8; 20_000];
    let (mut a, mut b, mut t) = shared(&dir, &base);
    a.write("/f", 0, &[0xa1; 10]).unwrap();
    b.write("/f", 0, &[0xb1; 10]).unwrap();
    converge(&mut a, &mut b, &mut t);
    let (conflict, s) = assert_same(&a, &b, "/f", "one write each");
    assert!(conflict);
    let mut want = vec![with(&base, 0, &[0xa1; 10]), with(&base, 0, &[0xb1; 10])];
    want.sort();
    assert_eq!(s, want);

    // A newer state of A replaces A's strain on B.
    a.write("/f", 100, &[0xa2; 10]).unwrap();
    converge(&mut a, &mut b, &mut t);
    let (_, s) = assert_same(&a, &b, "/f", "A writes again");
    assert_eq!(s.len(), 2, "A's older state must not stay a strain");

    // And B writes in another fragment while the conflict stands.
    b.write("/f", 5_000, &[0xb2; 10]).unwrap();
    converge(&mut a, &mut b, &mut t);
    let (_, s) = assert_same(&a, &b, "/f", "B writes again");
    assert_eq!(s.len(), 2);

    // Resolution on one side clears the conflict on both.
    a.resolve_conflict(b"/f", Resolution::ChooseStrain(1)).unwrap();
    converge(&mut a, &mut b, &mut t);
    let (conflict, s) = assert_same(&a, &b, "/f", "after resolve");
    assert!(!conflict);
    assert_eq!(s.len(), 1);
}

/// A local change to a unit in conflict replaces only the primary strain:
/// write, truncate, extend and a metadata change keep the other side's strain.
/// Before the fix each of them dropped it; over a store the next pull brought
/// it back, through an engine peer a replica then reused an own dot.
#[test]
fn local_changes_keep_the_conflict() {
    let dir = TempDir::new().unwrap();
    let base = vec![1u8; 20_000];
    let (mut a, mut b, mut t) = shared(&dir, &base);
    a.write("/f", 0, &[0xa1; 10]).unwrap();
    b.write("/f", 0, &[0xb1; 10]).unwrap();
    converge(&mut a, &mut b, &mut t);
    assert!(assert_same(&a, &b, "/f", "split").0);
    let b_side = a.unit_strains(b"/f").unwrap()[1].vv.clone();
    type Op = Box<dyn Fn(&mut Engine)>;
    let ops: [(&str, Op); 4] = [
        ("write", Box::new(|e| e.write("/f", 100, &[0xa2; 10]).unwrap())),
        ("truncate", Box::new(|e| e.truncate("/f", 15_000).unwrap())),
        ("extend", Box::new(|e| e.extend("/f", 25_000).unwrap())),
        ("write_meta", Box::new(|e| e.write_meta("/f", b"m").unwrap())),
    ];
    for (name, op) in ops {
        op(&mut a);
        let s = a.unit_strains(b"/f").unwrap();
        assert_eq!(s.len(), 2, "{name}: the conflict is gone on A");
        assert_eq!(s[1].vv, b_side, "{name}: B's strain changed");
        assert!(a.has_conflict(b"/f").unwrap(), "{name}");
    }
    converge(&mut a, &mut b, &mut t);
    let (conflict, s) = assert_same(&a, &b, "/f", "after the local changes");
    assert!(conflict);
    assert_eq!(s.len(), 2);
}

/// A writes twice with a sync in between, B once; and B writes again after
/// its own split, before A pulled.
#[test]
fn intermediate_states_do_not_stay_strains() {
    let base = vec![1u8; 20_000];
    {
        let dir = TempDir::new().unwrap();
        let (mut a, mut b, mut t) = shared(&dir, &base);
        a.write("/f", 0, &[0xa1; 10]).unwrap();
        b.write("/f", 0, &[0xb1; 10]).unwrap();
        sync(&mut a, &mut t);
        a.write("/f", 0, &[0xa3; 10]).unwrap();
        converge(&mut a, &mut b, &mut t);
        let (_, s) = assert_same(&a, &b, "/f", "A twice");
        assert_eq!(s.len(), 2);
    }
    {
        let dir = TempDir::new().unwrap();
        let (mut a, mut b, mut t) = shared(&dir, &base);
        a.write("/f", 0, &[0xa1; 10]).unwrap();
        b.write("/f", 0, &[0xb1; 10]).unwrap();
        sync(&mut a, &mut t);
        sync(&mut b, &mut t);
        b.write("/f", 0, &[0xb3; 10]).unwrap();
        converge(&mut a, &mut b, &mut t);
        let (_, s) = assert_same(&a, &b, "/f", "B after its split");
        assert_eq!(s.len(), 2);
    }
}

/// Truncate on B, extend on A (found by the random model, seed 18): both
/// replicas used to report no conflict and hold different bytes of equal
/// length.  The A strain on B read 25712 of 35356 bytes (the old last
/// fragment, sealed short, lost its zeros).
#[test]
fn concurrent_truncate_and_extend_is_a_conflict_on_both_sides() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = shared(&dir, &vec![1u8; 20_000]);
    b.extend("/f", 20_937).unwrap();
    b.write("/f", 19_028, &[2u8; 4096]).unwrap();
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    b.write("/f", 204, &[3u8; 4096]).unwrap();
    b.truncate("/f", 5_257).unwrap();
    a.extend("/f", 35_356).unwrap();
    let a_side = a.read("/f").unwrap();
    let b_side = b.read("/f").unwrap();
    converge(&mut a, &mut b, &mut t);
    let (conflict, s) = assert_same(&a, &b, "/f", "truncate vs extend");
    assert!(conflict);
    let mut want = vec![a_side, b_side];
    want.sort();
    assert_eq!(s, want);
}

/// A commit stays readable when a sync fast-forwards the unit.
#[test]
fn fast_forward_keeps_a_local_commit() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b, mut t) = pair(&dir);
    let base = vec![1u8; 40_000];
    a.create_unit("/s/f").unwrap();
    a.write("/s/f", 0, &base).unwrap();
    let c1 = a.commit_scope(&["/s/"], "c1", "").unwrap().unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    b.write("/s/f", 0, &[0xb1; 10]).unwrap();
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert!(!a.has_conflict(b"/s/f").unwrap());
    assert_eq!(a.read("/s/f").unwrap(), with(&base, 0, &[0xb1; 10]));
    assert_eq!(a.read_at_commit(c1, "/s/f").unwrap(), base, "c1 after the fast-forward");
    a.defrag().unwrap();
    assert_eq!(a.read_at_commit(c1, "/s/f").unwrap(), base, "c1 after defrag");
    assert_eq!(a.layout_conflicts().unwrap(), Vec::<String>::new());
}

/// A commit stays readable through a conflict and its resolution.
#[test]
fn resolution_keeps_a_local_commit() {
    let dir = TempDir::new().unwrap();
    let file_a = dir.path().join("a.sfs");
    let (mut a, mut b, mut t) = pair(&dir);
    let base = vec![1u8; 40_000];
    a.create_unit("/s/f").unwrap();
    a.write("/s/f", 0, &base).unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    let mine = with(&base, 0, &[0xa1; 10]);
    a.write("/s/f", 0, &[0xa1; 10]).unwrap();
    let c1 = a.commit_scope(&["/s/"], "c1", "").unwrap().unwrap();
    b.write("/s/f", 0, &[0xb1; 10]).unwrap();
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert!(a.has_conflict(b"/s/f").unwrap());
    assert_eq!(a.read_at_commit(c1, "/s/f").unwrap(), mine, "c1 in conflict");
    a.resolve_conflict(b"/s/f", Resolution::ChooseStrain(1)).unwrap();
    assert_eq!(a.read("/s/f").unwrap(), with(&base, 0, &[0xb1; 10]));
    assert_eq!(a.read_at_commit(c1, "/s/f").unwrap(), mine, "c1 after resolve");
    a.write("/s/f", 0, &[0xa2; 20_000]).unwrap();
    a.defrag().unwrap();
    assert_eq!(a.read_at_commit(c1, "/s/f").unwrap(), mine, "c1 after write and defrag");
    assert_eq!(a.layout_conflicts().unwrap(), Vec::<String>::new());
    drop(a);
    let a = Engine::open(&file_a).unwrap();
    assert_eq!(a.read_at_commit(c1, "/s/f").unwrap(), mine, "c1 after reopen");
}

// ── Random model ─────────────────────────────────────────────────────────────

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Unsigned,
    /// Both replicas sign with the same key.
    Signed,
    /// The owner (A) and a second writer (B), each with its own key.
    WriterSet,
}

fn hex(id: &[u8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// One sync round of `e`: against the transport, or with `hub` as the peer
/// (an engine that imports what it is sent and exports it again).
fn sync_via(e: &mut Engine, t: &mut LocalTransport, hub: &mut Option<Engine>) -> Result<SyncReport, SyncError> {
    match hub {
        Some(m) => {
            let mut et = EngineTransport::new(m, ACCOUNT)?;
            SyncEngine::sync(e, &mut et, ACCOUNT)
        }
        None => SyncEngine::sync(e, t, ACCOUNT),
    }
}

fn run_model(seed: u64, steps: usize, mode: Mode, via_peer: bool) -> Result<(), String> {
    let dir = TempDir::new().unwrap();
    let (a, b, mut t) = match mode {
        Mode::Unsigned => pair(&dir),
        Mode::Signed => {
            let open = |n: &str, alias| {
                let mut e = Engine::create_signed_with_key(&dir.path().join(n), [3u8; 32], [9u8; 32]).unwrap();
                e.set_local_alias(alias);
                e
            };
            (open("a.sfs", 1), open("b.sfs", 2), LocalTransport::new())
        }
        Mode::WriterSet => {
            const OWNER: [u8; 32] = [0x11; 32];
            const WRITER_B: [u8; 32] = [0x22; 32];
            let mut a = Engine::create_writerset_with_key(&dir.path().join("a.sfs"), [3u8; 32], OWNER).unwrap();
            a.set_local_alias(1);
            a.add_writer(sfs_core::crypto::sign::keypair_from_seed(&WRITER_B).0).unwrap();
            drop(Engine::create_writerset_with_key(&dir.path().join("b.sfs"), [3u8; 32], OWNER).unwrap());
            let mut b = Engine::open_writerset_with_key(&dir.path().join("b.sfs"), [3u8; 32], WRITER_B).unwrap();
            b.set_local_alias(2);
            (a, b, LocalTransport::new())
        }
    };
    let mut eng = vec![a, b];
    let reopen = |r: usize| -> sfs_core::Result<Engine> {
        let path = dir.path().join(["a.sfs", "b.sfs"][r]);
        let mut e = match mode {
            Mode::Unsigned => Engine::open(&path)?,
            Mode::Signed => Engine::open_signed_with_key(&path, [3u8; 32], [9u8; 32])?,
            Mode::WriterSet => Engine::open_writerset_with_key(&path, [3u8; 32], [[0x11; 32], [0x22; 32]][r])?,
        };
        e.set_local_alias((r + 1) as _);
        Ok(e)
    };
    let mut hub = via_peer.then(|| {
        let p = dir.path().join("m.sfs");
        let mut m = match mode {
            Mode::Unsigned => Engine::create(&p).unwrap(),
            Mode::Signed => Engine::create_signed_with_key(&p, [3u8; 32], [9u8; 32]).unwrap(),
            Mode::WriterSet => Engine::create_writerset_with_key(&p, [3u8; 32], [0x11; 32]).unwrap(),
        };
        m.set_local_alias(3);
        m
    });
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let paths = ["/s/f0", "/s/f1", "/s/f2"];
    for p in paths {
        eng[0].create_unit(p).unwrap();
        let tag = rng.next() as u8;
        let d: Vec<u8> = (0..20_000).map(|i| tag ^ (i as u8).wrapping_mul(31)).collect();
        eng[0].write(p, 0, &d).unwrap();
    }
    eng[0].mkdir_with_meta("/s/d", b"d").unwrap();
    for r in [0usize, 1, 0] {
        sync_via(&mut eng[r], &mut t, &mut hub).map_err(|e| format!("seed {seed}: init sync: {e:?}"))?;
    }
    let mut log = Vec::new();
    // The commits with the replica that made them and what the paths held.
    let mut commits: Vec<(usize, [u8; 16], Vec<Vec<u8>>)> = Vec::new();
    // Per replica and path: the join of the VVs of all strains.  A replica
    // never loses a dot it has seen; a lost own dot is reused by its next
    // change, and two states then carry the same dot.
    let frontier = |e: &Engine, p: &str| -> sfs_core::version::vector::VersionVector {
        e.unit_strains(p.as_bytes())
            .map(|v| v.iter().fold(sfs_core::version::vector::VersionVector::new(), |acc, s| acc.join(&s.vv)))
            .unwrap_or_default()
    };
    let mut seen: Vec<Vec<sfs_core::version::vector::VersionVector>> =
        eng.iter().map(|e| paths.iter().map(|p| frontier(e, p)).collect()).collect();
    for step in 0..steps {
        if step > 0 {
            for (ri, e) in eng.iter().enumerate() {
                for (pi, p) in paths.iter().enumerate() {
                    let now = frontier(e, p);
                    if !now.dominates(&seen[ri][pi]) {
                        return Err(format!(
                            "seed {seed} step {step}: replica {ri} {p} lost dots: {:?} -> {now:?}\n  {}",
                            seen[ri][pi],
                            log.join("\n  ")
                        ));
                    }
                    seen[ri][pi] = now;
                }
            }
        }
        if let Ok(tp) = std::env::var("SFS_SYNC_MODEL_TRACE") {
            let show = |e: &Engine| {
                e.unit_strains(tp.as_bytes())
                    .map(|v| v.iter().map(|s| format!("{}B {:?}", s.size, s.vv.clone())).collect::<Vec<_>>().join(" | "))
                    .unwrap_or_else(|x| format!("{x:?}"))
            };
            eprintln!("TRACE step {step} {}", log.last().map(String::as_str).unwrap_or("init"));
            eprintln!("TRACE   A {}", show(&eng[0]));
            eprintln!("TRACE   B {}", show(&eng[1]));
            if let Some(m) = &hub {
                eprintln!("TRACE   M {}", show(m));
            }
        }
        let r = rng.below(2) as usize;
        let p = paths[rng.below(3) as usize];
        let op = rng.below(12);
        if op == 11 {
            // Close and open the replica: strains, VVs and metadata come
            // from the container alone.
            log.push(format!("{r} reopen"));
            drop(eng.remove(r));
            let e = reopen(r).map_err(|x| format!("seed {seed} step {step}: reopen: {x:?}\n  {}", log.join("\n  ")))?;
            eng.insert(r, e);
            continue;
        }
        let e = &mut eng[r];
        let len = e.read(p).map(|v| v.len()).unwrap_or(0) as u64;
        let res = match op {
            0..=2 => {
                let off = rng.below(len + 1);
                let n = [10usize, 4096, 20_000, 70_000][rng.below(4) as usize];
                let tag = rng.next() as u8;
                let d: Vec<u8> = (0..n).map(|i| tag ^ (i as u8).wrapping_mul(31)).collect();
                log.push(format!("{r} write {p} {off}+{n}"));
                e.write(p, off, &d)
            }
            3 => {
                // To nothing now and then: the other side then decides alone,
                // in the fragment size it has.
                let n = if rng.below(4) == 0 { 0 } else { rng.below(len + 1) };
                log.push(format!("{r} truncate {p} {n}"));
                e.truncate(p, n)
            }
            4 => {
                let n = len + 1 + rng.below(30_000);
                log.push(format!("{r} extend {p} {n}"));
                e.extend(p, n)
            }
            5 => {
                if !e.has_conflict(p.as_bytes()).unwrap() {
                    continue;
                }
                let k = rng.below(2) as usize;
                log.push(format!("{r} resolve {p} {k}"));
                e.resolve_conflict(p.as_bytes(), Resolution::ChooseStrain(k))
            }
            6 => {
                log.push(format!("{r} commit_scope"));
                e.commit_scope(&["/s/"], "c", "").and_then(|made| {
                    if let Some(id) = made {
                        commits.push((r, id, paths.iter().map(|p| e.read(p)).collect::<sfs_core::Result<_>>()?));
                    }
                    Ok(())
                })
            }
            10 => {
                // Maintenance on a replica that may hold strains.
                let res = match rng.below(3) {
                    0 => {
                        log.push(format!("{r} defrag"));
                        e.defrag().map(|_| ())
                    }
                    1 => {
                        log.push(format!("{r} evict"));
                        e.evict(i64::MAX / 4).map(|_| ())
                    }
                    _ => {
                        // Content cipher change on one replica: the peers keep
                        // the blocks under the old suite (the per-fragment suite of the record).
                        let to = if e.header().content_cipher == CIPHER_XTS_AES256 { CIPHER_AES256_GCM } else { CIPHER_XTS_AES256 };
                        log.push(format!("{r} recipher {to:?}"));
                        e.recipher(to).map(|_| ())
                    }
                };
                match e.layout_conflicts() {
                    Ok(c) if c.is_empty() => res,
                    Ok(c) => return Err(format!("seed {seed} step {step}: layout after maintenance: {c:?}\n  {}", log.join("\n  "))),
                    Err(x) => return Err(format!("seed {seed} step {step}: layout_conflicts: {x:?}")),
                }
            }
            9 => {
                // Metadata of a file or of the directory.
                let target = if rng.below(4) == 0 { "/s/d" } else { p };
                let m = format!("{r}:{}", rng.next() % 1000);
                log.push(format!("{r} write_meta {target} {m}"));
                e.write_meta(target, m.as_bytes())
            }
            _ => {
                log.push(format!("{r} sync"));
                // The units exist on both replicas under one uuid each: a
                // path conflict is an error here.
                match sync_via(e, &mut t, &mut hub) {
                    Ok(r) if !r.skipped.iter().any(|s| matches!(s.reason, sfs_sync::SkipReason::PathBound { .. })) => Ok(()),
                    Ok(r) => Err(sfs_core::Error::Integrity(format!("path conflicts {:?}", r.skipped))),
                    Err(e) => Err(sfs_core::Error::Integrity(format!("{e:?}"))),
                }
            }
        };
        res.map_err(|e| format!("seed {seed} step {step}: {e:?}\n  {}", log.join("\n  ")))?;
    }
    for r in [0usize, 1, 0, 1] {
        sync_via(&mut eng[r], &mut t, &mut hub).map_err(|e| format!("seed {seed}: final sync: {e:?}"))?;
    }
    for p in paths.iter().chain(&["/s/d"]) {
        let (ma, mb) = (eng[0].read_meta(p).map_err(|x| format!("{x:?}")), eng[1].read_meta(p).map_err(|x| format!("{x:?}")));
        if ma != mb || ma.is_err() {
            let state = |e: &Engine| {
                let strains: Vec<String> = e
                    .unit_strains(p.as_bytes())
                    .map(|v| v.iter().map(|s| format!("{}B {:?}", s.size, s.vv)).collect())
                    .unwrap_or_default();
                format!("strains {strains:?} meta vv {:?}", e.meta_stream_vv(p))
            };
            return Err(format!(
                "seed {seed} {p}: meta A {ma:?} / B {mb:?}\n  A {}\n  B {}\n  {}",
                state(&eng[0]),
                state(&eng[1]),
                log.join("\n  ")
            ));
        }
    }
    for p in paths {
        let read = |e: &Engine| -> Result<(bool, Vec<Vec<u8>>), String> {
            let n = e.unit_strains(p.as_bytes()).map_err(|x| format!("{x:?}"))?.len().max(1);
            let mut v = Vec::new();
            for i in 0..n {
                v.push(e.read_strain(p, i).map_err(|x| format!("strain {i}: {x:?}"))?);
            }
            v.sort();
            Ok((e.has_conflict(p.as_bytes()).unwrap(), v))
        };
        let (sa, sb) = (read(&eng[0]), read(&eng[1]));
        if let Some(m) = &hub {
            let sm = read(m);
            if sm != sa {
                let vvs = |e: &Engine| e.unit_strains(p.as_bytes()).map(|v| v.iter().map(|s| (s.size, s.vv.clone())).collect::<Vec<_>>());
                return Err(format!(
                    "seed {seed} {p}: peer {:?} / A {:?}\n  peer {:?}\n  A {:?}\n  B {:?}\n  {}",
                    sm.map(|x| x.1.iter().map(Vec::len).collect::<Vec<_>>()),
                    sa.as_ref().map(|x| x.1.iter().map(Vec::len).collect::<Vec<_>>()),
                    vvs(m),
                    vvs(&eng[0]),
                    vvs(&eng[1]),
                    log.join("\n  ")
                ));
            }
        }
        if sa != sb || sa.is_err() {
            let show = |s: &Result<(bool, Vec<Vec<u8>>), String>| match s {
                Ok((c, v)) => format!("conflict {c} {:?}", v.iter().map(Vec::len).collect::<Vec<_>>()),
                Err(e) => e.clone(),
            };
            return Err(format!("seed {seed} {p}: A {} / B {}\n  {}", show(&sa), show(&sb), log.join("\n  ")));
        }
    }
    // Every replica has every commit and the same heads.  At a commit it reads
    // what the author had there, or says that it never got that state.
    let heads = |e: &Engine| {
        let mut h = e.commit_heads().unwrap();
        h.sort_unstable();
        h
    };
    for (r, e) in eng.iter().chain(&hub).enumerate() {
        if heads(e) != heads(&eng[0]) || heads(e).is_empty() != commits.is_empty() {
            return Err(format!("seed {seed}: heads of replica {r}: {:?} / A {:?}\n  {}", heads(e), heads(&eng[0]), log.join("\n  ")));
        }
        for (author, id, held) in &commits {
            for (p, want) in paths.iter().zip(held) {
                match e.read_at_commit(*id, p) {
                    Ok(got) if got == *want => {}
                    Err(sfs_core::Error::NotFound(_)) if r != *author => {}
                    got => {
                        return Err(format!(
                            "seed {seed} {p}: replica {r} at commit {} of {author}: {:?}, not {} bytes\n  {}",
                            hex(id),
                            got.map(|v| v.len()),
                            want.len(),
                            log.join("\n  ")
                        ))
                    }
                }
            }
        }
    }
    for (r, e) in eng.iter().enumerate() {
        let c = e.layout_conflicts().unwrap();
        if !c.is_empty() {
            return Err(format!("seed {seed}: layout replica {r}: {c:?}"));
        }
    }
    Ok(())
}

/// Two replicas, three shared paths, random writes, size changes,
/// resolutions, commits and syncs; after A, B, A, B both hold the same
/// readable strains.  `SFS_SYNC_MODEL_SEEDS` and `SFS_SYNC_MODEL_STEPS` scale
/// the run (default 40 × 30).
#[test]
fn random_concurrent_edits_converge() {
    let seeds: u64 = std::env::var("SFS_SYNC_MODEL_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
    let first: u64 = std::env::var("SFS_SYNC_MODEL_FIRST").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    let steps: usize = std::env::var("SFS_SYNC_MODEL_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
    let mut fails = Vec::new();
    for seed in first..seeds {
        if let Err(e) = run_model(seed, steps, Mode::Unsigned, false) {
            eprintln!("{e}\n");
            fails.push(seed);
        }
    }
    assert!(fails.is_empty(), "seeds {fails:?} diverged");
}

/// The same model with two writers of a WriterSet container, each signing with
/// its own key.
#[test]
fn random_concurrent_edits_converge_writer_set() {
    let seeds: u64 = std::env::var("SFS_SYNC_MODEL_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
    let first: u64 = std::env::var("SFS_SYNC_MODEL_FIRST").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    let steps: usize = std::env::var("SFS_SYNC_MODEL_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
    let mut fails = Vec::new();
    for seed in first..seeds {
        if let Err(e) = run_model(seed, steps, Mode::WriterSet, false) {
            eprintln!("{e}\n");
            fails.push(seed);
        }
    }
    assert!(fails.is_empty(), "seeds {fails:?} diverged");
}

/// The same model in Signed mode: imported records keep their author's
/// signature, which covers the Meta stream.
#[test]
fn random_concurrent_edits_converge_signed() {
    let seeds: u64 = std::env::var("SFS_SYNC_MODEL_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
    let first: u64 = std::env::var("SFS_SYNC_MODEL_FIRST").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    let steps: usize = std::env::var("SFS_SYNC_MODEL_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
    let mut fails = Vec::new();
    for seed in first..seeds {
        if let Err(e) = run_model(seed, steps, Mode::Signed, false) {
            eprintln!("{e}\n");
            fails.push(seed);
        }
    }
    assert!(fails.is_empty(), "seeds {fails:?} diverged");
}

/// The same model with a third engine as the peer of both replicas
/// (`EngineTransport`): it imports every record and serves it again.
fn via_peer(mode: Mode) {
    let seeds: u64 = std::env::var("SFS_SYNC_MODEL_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(40);
    let first: u64 = std::env::var("SFS_SYNC_MODEL_FIRST").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
    let steps: usize = std::env::var("SFS_SYNC_MODEL_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(30);
    let mut fails = Vec::new();
    for seed in first..seeds {
        if let Err(e) = run_model(seed, steps, mode, true) {
            eprintln!("{e}\n");
            fails.push(seed);
        }
    }
    assert!(fails.is_empty(), "seeds {fails:?} diverged");
}

#[test]
fn random_concurrent_edits_converge_via_peer() {
    via_peer(Mode::Unsigned);
}

#[test]
fn random_concurrent_edits_converge_via_peer_signed() {
    via_peer(Mode::Signed);
}

#[test]
fn random_concurrent_edits_converge_via_peer_writer_set() {
    via_peer(Mode::WriterSet);
}
