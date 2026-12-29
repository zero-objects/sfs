//! A sync round works in parts: what it holds in memory at once is bounded,
//! each part is one header commit, and what arrived before an error stays.

use sfs_core::version::store::Engine;
use sfs_sync::{LocalTransport, RankedCap, Result, SyncEngine, SyncError, SyncReport, Transport, Uuid, VersionVector};
use std::cell::Cell;

const ACCOUNT: &str = "acct";
const KEY: [u8; 32] = [0x7a; 32];
/// A part and the largest fragment.
const PART: usize = (64 << 20) + (4 << 20);

/// Notes the largest request, counts the calls, and fails one of them.
struct Watched<'a> {
    inner: &'a mut LocalTransport,
    largest: Cell<usize>,
    gets: Cell<usize>,
    have: Cell<usize>,
    /// The `get_blocks` that fails, counted from 0.
    fail: Option<usize>,
}

impl<'a> Watched<'a> {
    fn new(inner: &'a mut LocalTransport, fail: Option<usize>) -> Self {
        Watched { inner, largest: Cell::new(0), gets: Cell::new(0), have: Cell::new(0), fail }
    }
    fn note(&self, bytes: usize) {
        self.largest.set(self.largest.get().max(bytes));
    }
}

impl Transport for Watched<'_> {
    fn have(&self, a: &str, u: Uuid) -> Result<VersionVector> {
        self.have.set(self.have.get() + 1);
        self.inner.have(a, u)
    }
    fn list_units(&self, a: &str) -> Result<Vec<(Uuid, VersionVector)>> {
        self.inner.list_units(a)
    }
    fn get_block(&self, a: &str, u: Uuid, f: u32, v: u64) -> Result<Vec<u8>> {
        self.inner.get_block(a, u, f, v)
    }
    fn put_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> Result<()> {
        self.inner.put_block(a, u, f, v, ct)
    }
    fn overwrite_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> Result<()> {
        self.inner.overwrite_block(a, u, f, v, ct)
    }
    fn get_blocks(&self, a: &str, keys: &[(Uuid, u32, u64)]) -> Result<Vec<Option<Vec<u8>>>> {
        let n = self.gets.replace(self.gets.get() + 1);
        if self.fail == Some(n) {
            return Err(SyncError::Io("the line went dead".into()));
        }
        let blocks = self.inner.get_blocks(a, keys)?;
        self.note(blocks.iter().flatten().map(Vec::len).sum());
        Ok(blocks)
    }
    fn put_blocks(&mut self, a: &str, blocks: Vec<(Uuid, u32, u64, Vec<u8>)>) -> Result<()> {
        self.note(blocks.iter().map(|b| b.3.len()).sum());
        self.inner.put_blocks(a, blocks)
    }
    fn set_vv(&mut self, a: &str, u: Uuid, vv: VersionVector) -> Result<()> {
        self.inner.set_vv(a, u, vv)
    }
    fn put_record(&mut self, a: &str, u: Uuid, vv: VersionVector, p: Vec<u8>) -> Result<()> {
        self.inner.put_record(a, u, vv, p)
    }
    fn get_records(&self, a: &str, u: Uuid) -> Result<Vec<Vec<u8>>> {
        self.inner.get_records(a, u)
    }
    fn list_records(&self, a: &str) -> Result<Vec<Uuid>> {
        self.inner.list_records(a)
    }
    fn publish_caps(&mut self, a: &str, p: &str, r: &[RankedCap]) -> Result<()> {
        self.inner.publish_caps(a, p, r)
    }
    fn fetch_caps(&self, a: &str) -> Result<Vec<(String, Vec<RankedCap>)>> {
        self.inner.fetch_caps(a)
    }
    fn put_writer_set(&mut self, a: &str, blob: Vec<u8>) -> Result<()> {
        self.inner.put_writer_set(a, blob)
    }
    fn get_writer_set(&self, a: &str) -> Result<Option<Vec<u8>>> {
        self.inner.get_writer_set(a)
    }
    fn put_key_grant(&mut self, a: &str, g: &[u8; 32], blob: Vec<u8>) -> Result<()> {
        self.inner.put_key_grant(a, g, blob)
    }
    fn get_key_grant(&self, a: &str, g: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.inner.get_key_grant(a, g)
    }
}

fn engine(alias: u16) -> Engine {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.set_local_alias(alias);
    e
}

fn sync(e: &mut Engine, t: &mut Watched) -> SyncReport {
    let r = SyncEngine::sync(e, t, ACCOUNT).unwrap();
    assert_eq!(r.skipped, [], "nothing is left out");
    r
}

fn bytes(seed: usize, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i.wrapping_mul(31) ^ (i >> 12) ^ seed) as u8).collect()
}

fn small_files(e: &mut Engine, n: usize) {
    e.begin_batch();
    for i in 0..n {
        let path = format!("/d{}/f{i}", i % 7);
        e.create_unit_with_meta(&path, &bytes(i, 40)).unwrap();
        e.write(&path, 0, &bytes(i, 100 + i)).unwrap();
    }
    e.commit_batch().unwrap();
}

/// 600 files reach the other replica in a few header commits, and neither
/// round asks for the version vector of each unit.
#[test]
fn many_files_take_few_commits() {
    const N: usize = 600;
    let mut t = LocalTransport::new();
    let (mut a, mut b) = (engine(1), engine(2));
    small_files(&mut a, N);
    let mut w = Watched::new(&mut t, None);
    sync(&mut a, &mut w);
    let before = b.header().commit_seq;
    sync(&mut b, &mut w);
    let commits = b.header().commit_seq - before;
    assert!(commits < 20, "{commits} header commits for {N} files");
    assert!(w.have.get() < 20, "{} single questions for {N} files", w.have.get());
    assert_eq!(b.list("/").unwrap(), a.list("/").unwrap());
    for i in 0..N {
        let path = format!("/d{}/f{i}", i % 7);
        assert_eq!(b.read(&path).unwrap(), bytes(i, 100 + i), "{path}");
        assert_eq!(b.read_meta(&path).unwrap().unwrap(), bytes(i, 40), "{path}");
    }
    assert_eq!(b.layout_conflicts().unwrap(), Vec::<String>::new());
}

/// A file larger than a part goes through in requests of a part.
#[test]
fn a_large_file_goes_in_parts() {
    let len = PART * 2 + 12_345;
    let content = bytes(1, len);
    let mut t = LocalTransport::new();
    let (mut a, mut b) = (engine(1), engine(2));
    a.create_unit("/big").unwrap();
    a.write("/big", 0, &content).unwrap();
    let mut w = Watched::new(&mut t, None);
    sync(&mut a, &mut w);
    let pushed = w.largest.replace(0);
    sync(&mut b, &mut w);
    let pulled = w.largest.get();
    assert!(pushed > PART / 4 && pushed <= PART + PART / 100, "{pushed} bytes in one push");
    assert!(pulled > PART / 4 && pulled <= PART + PART / 100, "{pulled} bytes in one pull");
    assert!(b.read("/big").unwrap() == content);
}

/// A round that breaks off keeps the parts it had; the next one brings the
/// rest and not again what is there.
#[test]
fn a_broken_round_keeps_what_arrived() {
    let content = bytes(2, PART * 2);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("b.sfs");
    let mut t = LocalTransport::new();
    let mut a = engine(1);
    small_files(&mut a, 20);
    a.create_unit("/big").unwrap();
    a.write("/big", 0, &content).unwrap();
    sync(&mut a, &mut Watched::new(&mut t, None));

    let mut b = Engine::create_with_key(&file, KEY).unwrap();
    b.set_local_alias(2);
    let mut w = Watched::new(&mut t, Some(1));
    match SyncEngine::sync(&mut b, &mut w, ACCOUNT) {
        Err(SyncError::Io(m)) => assert_eq!(m, "the line went dead"),
        other => panic!("{other:?}"),
    }
    drop(b);
    let mut b = Engine::open_with_key(&file, KEY).unwrap();
    b.set_local_alias(2);
    let there = |e: &Engine| {
        let big = e.unit_strains(b"/big").unwrap();
        big[0].present.iter().filter(|p| **p).count()
    };
    let total = there(&a);
    let first = there(&b);
    assert!(first > 0 && first < total, "{first} of {total} fragments after the broken round");

    let mut w = Watched::new(&mut t, None);
    sync(&mut b, &mut w);
    assert_eq!(there(&b), total);
    assert!(b.read("/big").unwrap() == content);
    assert_eq!(b.list("/").unwrap(), a.list("/").unwrap());
    assert_eq!(b.layout_conflicts().unwrap(), Vec::<String>::new());
}
