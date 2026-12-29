//! Items the receiving side refuses, and items of the store that do not open
//! (rule 5 of the format consolidation v14).
//!
//! A refused record or block is reported in `SyncReport::skipped` and the
//! round goes on.  The transport's version vector for a unit is not written
//! when it refused one of its blocks, so a later round sends the unit again;
//! the refresh of the store after a re-key stays pending until the store took
//! every re-sealed item.

use std::collections::HashSet;

use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::version::store::{projection_key_epoch, Engine};
use sfs_sync::{
    LocalTransport, RankedCap, Result, SkipReason, Skipped, SyncEngine, SyncError, Transport, Uuid, VersionVector,
};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";
const OLD: [u8; 32] = [0xA0; 32];
const NEW: [u8; 32] = [0xB1; 32];

/// A store that refuses the records and blocks it is told to.
#[derive(Default)]
struct Refusing {
    inner: LocalTransport,
    records: HashSet<Uuid>,
    /// Refused by `put_block` and `overwrite_block`.
    blocks: HashSet<(Uuid, u32)>,
    /// What another replica of the account published: a round re-ciphers
    /// only when it agrees on a suite with one.
    other_caps: Vec<(String, Vec<RankedCap>)>,
}

impl Refusing {
    fn check(&self, uuid: Uuid, frag: u32, version: u64) -> Result<()> {
        if self.blocks.contains(&(uuid, frag)) {
            return Err(SyncError::BlockRejected { uuid, frag, version });
        }
        Ok(())
    }

    fn allow_all(&mut self) {
        self.records.clear();
        self.blocks.clear();
    }
}

impl Transport for Refusing {
    fn have(&self, a: &str, u: Uuid) -> Result<VersionVector> {
        self.inner.have(a, u)
    }
    fn list_units(&self, a: &str) -> Result<Vec<(Uuid, VersionVector)>> {
        self.inner.list_units(a)
    }
    fn get_block(&self, a: &str, u: Uuid, f: u32, v: u64) -> Result<Vec<u8>> {
        self.inner.get_block(a, u, f, v)
    }
    fn put_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> Result<()> {
        self.check(u, f, v)?;
        self.inner.put_block(a, u, f, v, ct)
    }
    fn overwrite_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> Result<()> {
        self.check(u, f, v)?;
        self.inner.overwrite_block(a, u, f, v, ct)
    }
    fn set_vv(&mut self, a: &str, u: Uuid, vv: VersionVector) -> Result<()> {
        self.inner.set_vv(a, u, vv)
    }
    fn put_record(&mut self, a: &str, u: Uuid, vv: VersionVector, p: Vec<u8>) -> Result<()> {
        if self.records.contains(&u) {
            return Err(SyncError::RecordRejected(u));
        }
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
        let mut all = self.inner.fetch_caps(a)?;
        all.extend(self.other_caps.iter().cloned());
        Ok(all)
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

fn data(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn open(dir: &TempDir, name: &str, alias: u16) -> Engine {
    let mut e = Engine::create_with_key(&dir.path().join(name), OLD).unwrap();
    e.set_local_alias(alias);
    // GCM ranks first on every machine: no round re-ciphers.
    e.set_ranked_caps_override(vec![RankedCap { suite: CIPHER_AES256_GCM, rank: 1 }]);
    e
}

/// A replica with `/f` (several fragments) and `/g`.
fn replica(dir: &TempDir) -> Engine {
    let mut a = open(dir, "a.sfs", 1);
    for (path, bytes) in [("/f", data(1, 200_000)), ("/g", data(2, 5_000))] {
        a.create_unit(path).unwrap();
        a.write(path, 0, &bytes).unwrap();
    }
    a
}

/// The list of a commit is relative to that of its parent.  A replica that did
/// not get the parent does not take the commit as HEAD before it has both.
#[test]
fn a_commit_waits_for_the_one_its_list_is_relative_to() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b) = (open(&dir, "a.sfs", 1), open(&dir, "b.sfs", 2));
    let mut t = Refusing::default();
    for i in 0..200 {
        let path = format!("/dir/file{i:04}");
        a.create_unit(&path).unwrap();
        a.write(&path, 0, &data(i as u8, 20)).unwrap();
    }
    let c0 = a.commit_scope(&["/"], "zero", "").unwrap().unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    assert_eq!(b.commit_heads().unwrap(), [c0]);
    let mut commits = vec![c0];
    for i in 1..=2u8 {
        a.write("/dir/file0007", 0, &data(100 + i, 20)).unwrap();
        commits.push(a.commit_scope(&["/"], "next", "").unwrap().unwrap());
        assert_eq!(a.debug_commit_depth(commits[i as usize]).unwrap(), i);
    }
    // The record of the second commit does not reach the store, that of the
    // third does.
    t.records.insert(commits[1]);
    assert_eq!(sync(&mut a, &mut t), [refused(commits[1], None, SkipReason::RecordRejected)]);
    sync(&mut b, &mut t);
    assert_eq!(b.commit_heads().unwrap(), [c0]);
    assert_eq!(b.commit_entries(c0).unwrap().len(), 201);
    // Nothing is forgotten on the word of a list that is not here.
    b.gc(1_800_000_000, &Default::default()).unwrap();
    // B still can commit.
    b.write("/dir/file0008", 0, &data(200, 20)).unwrap();
    let own = b.commit_scope(&["/"], "own", "").unwrap().unwrap();
    assert_eq!(b.load_commit(own).unwrap().parents, [c0]);

    t.allow_all();
    a.write("/dir/file0009", 0, &data(201, 20)).unwrap();
    for _ in 0..2 {
        sync(&mut a, &mut t);
        sync(&mut b, &mut t);
    }
    assert_eq!(b.commit_heads().unwrap(), [own, commits[2]]);
    assert_eq!(b.load_commit(commits[2]).unwrap(), a.load_commit(commits[2]).unwrap());
    assert_eq!(b.read_at_commit(commits[2], "/dir/file0007").unwrap(), data(102, 20));
}

fn versions(e: &Engine, path: &str) -> (Uuid, Vec<u64>) {
    let uuid = e.uuid_for_path(path).unwrap();
    (uuid, e.unit_sync_state(uuid).unwrap().unwrap().frag_versions)
}

fn sync(e: &mut Engine, t: &mut dyn Transport) -> Vec<Skipped> {
    SyncEngine::sync(e, t, ACCOUNT).expect("the round goes on").skipped
}

fn refused(uuid: Uuid, block: Option<(u32, u64)>, reason: SkipReason) -> Skipped {
    Skipped { uuid, frag: block.map(|b| b.0), version: block.map(|b| b.1), reason, refused_by_peer: true }
}

/// The key epoch a stored block frame names.
fn frame_epoch(framed: &[u8]) -> u64 {
    assert_ne!(framed[1] & 0x80, 0, "frame with a key epoch");
    u64::from_le_bytes(framed[2..10].try_into().unwrap())
}

/// Two refused blocks of one unit: both are reported, every other block
/// arrives, and the transport holds no version vector for the unit, so the
/// next round completes it.
#[test]
fn refused_blocks_are_reported_and_sent_again() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir);
    let (f, vs) = versions(&a, "/f");
    let (g, _) = versions(&a, "/g");
    assert!(vs.len() >= 4, "/f has {} fragments", vs.len());
    let mut t = Refusing { blocks: HashSet::from([(f, 0), (f, 2)]), ..Default::default() };

    assert_eq!(
        sync(&mut a, &mut t),
        vec![
            refused(f, Some((0, vs[0])), SkipReason::BlockRejected),
            refused(f, Some((2, vs[2])), SkipReason::BlockRejected),
        ]
    );
    for (i, &v) in vs.iter().enumerate() {
        let stored = t.get_block(ACCOUNT, f, i as u32, v).is_ok();
        assert_eq!(stored, i != 0 && i != 2, "fragment {i}");
    }
    assert!(matches!(t.have(ACCOUNT, f), Err(SyncError::NotFound)), "no version vector for a unit with a refused block");
    assert!(t.have(ACCOUNT, g).is_ok(), "the other unit is complete");

    t.allow_all();
    assert_eq!(sync(&mut a, &mut t), vec![]);
    let mut b = open(&dir, "b.sfs", 2);
    assert_eq!(sync(&mut b, &mut t), vec![]);
    assert_eq!(b.read("/f").unwrap(), data(1, 200_000));
}

/// After a re-key the store refuses a re-sealed record, then a re-sealed
/// block: the refresh stays pending each time and is done once the store
/// takes everything.  Before, the first refusal cleared the mark (the record
/// stayed under the earlier key for good) and the second ended the round.
#[test]
fn refused_refresh_stays_pending() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir);
    let mut t = Refusing::default();
    assert_eq!(sync(&mut a, &mut t), vec![]);
    a.rotate_root_key(&NEW).unwrap();
    let (f, vs) = versions(&a, "/f");
    let epoch = a.key_epoch();

    t.records.insert(f);
    assert_eq!(sync(&mut a, &mut t), vec![refused(f, None, SkipReason::RecordRejected)]);
    assert!(a.key_refresh_pending(), "a refused record");

    t.allow_all();
    t.blocks.insert((f, 1));
    assert_eq!(sync(&mut a, &mut t), vec![refused(f, Some((1, vs[1])), SkipReason::BlockRejected)]);
    assert!(a.key_refresh_pending(), "a refused block");

    t.allow_all();
    assert_eq!(sync(&mut a, &mut t), vec![]);
    assert!(!a.key_refresh_pending());
    for blob in t.get_records(ACCOUNT, f).unwrap() {
        assert_eq!(projection_key_epoch(&blob), Some(epoch));
    }
    for (i, &v) in vs.iter().enumerate() {
        assert_eq!(frame_epoch(&t.get_block(ACCOUNT, f, i as u32, v).unwrap()), epoch, "fragment {i}");
    }
}

/// A block of the store that does not open is reported by the refresh; the
/// round goes on and the refresh is done (no later round can re-seal it).
/// Before, every round of the replica that re-keyed ended there.
#[test]
fn refresh_passes_over_a_damaged_block() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir);
    let mut t = Refusing::default();
    assert_eq!(sync(&mut a, &mut t), vec![]);
    let (f, vs) = versions(&a, "/f");
    let mut damaged = t.get_block(ACCOUNT, f, 1, vs[1]).unwrap();
    damaged[20] ^= 0xFF;
    t.overwrite_block(ACCOUNT, f, 1, vs[1], damaged).unwrap();
    // A frame too short for its header.
    t.overwrite_block(ACCOUNT, f, 2, vs[2], vec![1]).unwrap();
    a.rotate_root_key(&NEW).unwrap();

    let unreadable = |frag: u32| Skipped {
        uuid: f,
        frag: Some(frag),
        version: Some(vs[frag as usize]),
        reason: SkipReason::BlockUnreadable,
        refused_by_peer: false,
    };
    assert_eq!(sync(&mut a, &mut t), vec![unreadable(1), unreadable(2)]);
    assert!(!a.key_refresh_pending());
    assert_eq!(a.read("/f").unwrap(), data(1, 200_000), "the replica's own blocks are untouched");
}

/// The next round of `a` re-ciphers to XTS: it and another replica rank
/// nothing else.
fn agree_on_xts(a: &mut Engine, t: &mut Refusing) {
    let xts = vec![RankedCap { suite: CIPHER_XTS_AES256, rank: 1 }];
    a.set_ranked_caps_override(xts.clone());
    t.other_caps = vec![("other".into(), xts)];
}

/// The suite a stored block frame names.
fn frame_suite(framed: &[u8]) -> CipherSuiteId {
    u16::from_le_bytes([framed[0], framed[1]]) & 0x7FFF
}

/// A re-cipher whose refresh (step 6) the receiving side refuses in part: the
/// block is reported, the others take the new suite.
#[test]
fn refused_recipher_refresh_is_reported() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir);
    let mut t = Refusing::default();
    assert_eq!(sync(&mut a, &mut t), vec![]);
    let (f, vs) = versions(&a, "/f");
    agree_on_xts(&mut a, &mut t);
    t.blocks.insert((f, 1));
    assert_eq!(sync(&mut a, &mut t), vec![refused(f, Some((1, vs[1])), SkipReason::BlockRejected)]);
    for (i, &v) in vs.iter().enumerate() {
        let suite = frame_suite(&t.get_block(ACCOUNT, f, i as u32, v).unwrap());
        assert_eq!(suite == CIPHER_XTS_AES256, i != 1, "fragment {i}: suite {suite}");
    }
}

/// A unit whose record the receiving side refused gets no refreshed blocks
/// either (step 6 sends those of units the round exchanged).
#[test]
fn refused_unit_gets_no_refreshed_blocks() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir);
    let mut t = Refusing::default();
    assert_eq!(sync(&mut a, &mut t), vec![]);
    let (f, vs) = versions(&a, "/f");
    let (g, vg) = versions(&a, "/g");
    a.write("/f", 0, b"changed").unwrap();
    agree_on_xts(&mut a, &mut t);
    t.records.insert(f);
    assert_eq!(sync(&mut a, &mut t), vec![refused(f, None, SkipReason::RecordRejected)]);
    for (i, &v) in vs.iter().enumerate().skip(1) {
        let suite = frame_suite(&t.get_block(ACCOUNT, f, i as u32, v).unwrap());
        assert_ne!(suite, CIPHER_XTS_AES256, "fragment {i} of the refused unit");
    }
    assert_eq!(frame_suite(&t.get_block(ACCOUNT, g, 0, vg[0]).unwrap()), CIPHER_XTS_AES256, "/g was exchanged");
}
