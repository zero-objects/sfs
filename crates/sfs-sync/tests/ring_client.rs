//! SaaS peering — the ring client (`RingClient`) against an in-memory ring.
//!
//! `LocalRing` follows the relay's ring rules: numbers from 1, 410
//! below the tail or for another ring id, an empty answer past the head, at
//! most `per_read` entries per answer; kind 1 over `direct_limit` is 413.
//! No network.  The tests cover:
//!
//! - publish and pull, several reads per pull, changed blocks only, no echo;
//! - own entries passed over;
//! - a relay restart and evicted entries: `needs_f7`, F7 puts the cursor on
//!   the head (review focus 1);
//! - an entry over the direct limit goes direct, with and without store
//!   (review focus 2);
//! - concurrent changes of one unit converge in both orders (review focus 3);
//! - a tampered entry is left out, the pull goes on;
//! - the state survives a reopen;
//! - a pull without identity does not take a leading Writer-Set;
//! - a missing block is reported, not fatal, in the sync round and in
//!   the ring client;
//! - refusals of the relay are reported by `publish`, and a refused
//!   Writer-Set holds the units back;
//! - entries that cannot be resolved do not stall the pull;
//! - `catch_up` keeps units the ring has not carried and reads the head
//!   before F7; the client checks ring id and head itself;
//! - a grant not signed by the owner of the local Writer-Set is left out: a
//!   removed member cannot hand a remaining one its own root key;
//!   so is a grant of the same owner for another container;
//! - the F7 need survives a restart until a catch_up succeeds (K1);
//! - a change posted to the old ring after the owner's re-key reaches the
//!   owner over the new ring (K2);
//! - an entry whose uuid is not its record's is left out, and a unit counts
//!   as carried at its record's version vector, not the entry's;
//! - a Writer-Set the partner of a sync round refuses is reported, the round
//!   goes on;
//! - after the reading client was switched on, a replica whose F7 ran before
//!   the others filled it still gets their changes and their Writer-Set (N1);
//! - the F7 need is in the state file before the next read (N2);
//! - F7 against another replica (`catch_up_from`, `use_of`, `found`): a change
//!   sent direct, a gap, a new ring with several groups of replicas, an entry the
//!   ring dropped before the partner's base, a unit the partner has not posted, a
//!   write during the F7, a re-key.

use sfs_core::crypto::channel::ChannelKeys;
use sfs_core::crypto::key_grant::{open_key_grant_full, seal_key_grant_v3};
use sfs_core::crypto::{keypair_from_seed, Identity, CIPHER_AES256_GCM};
use sfs_core::unit::StreamKind;
use sfs_core::version::projection::RecordProjection;
use sfs_core::version::store::{Engine, NameResolution};
use sfs_core::version::WriterSet;
use sfs_sync::ring::{decode_entry, encode_entry, entry_header, EntryBody, EntryKind, RingEntry};
use sfs_sync::replica::{self, AskReplica};
use sfs_sync::ring_client::STORE_ACCOUNT;
use sfs_sync::{
    EngineTransport, LocalTransport, PublishReport, PublishSkipReason, PublishSkipped, PullReport, RankedCap, RingClient, RingRead,
    RingTransport, SkipReason, Skipped, SyncEngine, SyncError, SyncOutcome, SyncReport, Transport, Uuid,
    VersionVector,
};
use std::sync::Mutex;
use tempfile::TempDir;

// ── LocalRing ────────────────────────────────────────────────────────────────

/// An in-memory ring with the relay's rules (see the module documentation).
struct LocalRing {
    ring_id: [u8; 16],
    /// `(seq, entry)`, oldest first.
    entries: Vec<(u64, Vec<u8>)>,
    head: u64,
    /// Kind 1 over this is 413 with this limit.
    direct_limit: u64,
    /// Most entries per read answer (the relay: 1024).
    per_read: usize,
    /// Posts of this kind answer `EntryRefused` with this status.
    refuse: Option<(EntryKind, u16)>,
    /// Answer every read with entries, never 410: the client's own checks
    /// (ring id, head below the cursor) must catch what the relay would.
    no_gap: bool,
    /// Posted right after the next head read (`from = u64::MAX`) was
    /// answered: a post between the head read and F7.
    after_head: Option<Vec<u8>>,
    starts: u8,
}

impl LocalRing {
    fn new() -> Self {
        Self {
            ring_id: [1; 16],
            entries: Vec::new(),
            head: 0,
            direct_limit: u64::MAX,
            per_read: 1024,
            refuse: None,
            no_gap: false,
            after_head: None,
            starts: 1,
        }
    }

    /// A relay restart: a new ring id, no entries, numbers from 1 again.
    fn restart(&mut self) {
        self.starts += 1;
        self.ring_id = [self.starts; 16];
        self.entries.clear();
        self.head = 0;
    }

    /// Evict every entry held.
    fn evict_all(&mut self) {
        self.entries.clear();
    }

    fn decoded(&self) -> Vec<RingEntry> {
        self.entries.iter().map(|(_, e)| decode_entry(e).expect("ring entry")).collect()
    }

    /// The number and entry of the last change of `uuid`.
    fn last_change_of(&self, uuid: Uuid) -> (u64, RingEntry) {
        self.entries
            .iter()
            .rev()
            .map(|(seq, e)| (*seq, decode_entry(e).expect("ring entry")))
            .find(|(_, e)| matches!(&e.body, EntryBody::Change { uuid: u, .. } if *u == uuid))
            .expect("a change of the unit")
    }

    fn replace(&mut self, seq: u64, entry: Vec<u8>) {
        let slot = self.entries.iter_mut().find(|(s, _)| *s == seq).expect("entry held");
        slot.1 = entry;
    }
}

impl RingTransport for LocalRing {
    fn post(&mut self, entry: Vec<u8>) -> sfs_sync::Result<u64> {
        let (kind, _) = entry_header(&entry)?;
        if let Some((k, status)) = self.refuse {
            if k == kind {
                return Err(SyncError::EntryRefused { status });
            }
        }
        if kind == EntryKind::Change && entry.len() as u64 > self.direct_limit {
            return Err(SyncError::EntryTooLarge { limit: self.direct_limit });
        }
        if kind == EntryKind::ChangeDirect {
            decode_entry(&entry)?;
        }
        self.head += 1;
        self.entries.push((self.head, entry));
        Ok(self.head)
    }

    fn read_from(&mut self, ring_id: Option<[u8; 16]>, from: u64, _wait_secs: u32) -> sfs_sync::Result<RingRead> {
        let tail = self.entries.first().map_or(self.head + 1, |(seq, _)| *seq);
        if !self.no_gap && (ring_id.is_some_and(|id| id != self.ring_id) || from < tail) {
            return Ok(RingRead::Gap { ring_id: self.ring_id, tail, head: self.head });
        }
        let entries = self
            .entries
            .iter()
            .filter(|(seq, _)| *seq >= from)
            .take(self.per_read)
            .cloned()
            .collect();
        let answer = RingRead::Entries { ring_id: self.ring_id, head: self.head, entries };
        if from == u64::MAX {
            if let Some(entry) = self.after_head.take() {
                self.head += 1;
                self.entries.push((self.head, entry));
            }
        }
        Ok(answer)
    }
}

/// A store that does not hand out one block: `get_blocks` answers `None`
/// for it, `get_block` `NotFound`.  Everything else goes to `inner`.
struct Lossy<'a> {
    inner: &'a mut LocalTransport,
    missing: (Uuid, u32, u64),
}

impl Transport for Lossy<'_> {
    fn have(&self, a: &str, u: Uuid) -> sfs_sync::Result<VersionVector> {
        self.inner.have(a, u)
    }
    fn list_units(&self, a: &str) -> sfs_sync::Result<Vec<(Uuid, VersionVector)>> {
        self.inner.list_units(a)
    }
    fn get_block(&self, a: &str, u: Uuid, f: u32, v: u64) -> sfs_sync::Result<Vec<u8>> {
        if (u, f, v) == self.missing {
            return Err(SyncError::NotFound);
        }
        self.inner.get_block(a, u, f, v)
    }
    fn get_blocks(&self, a: &str, keys: &[(Uuid, u32, u64)]) -> sfs_sync::Result<Vec<Option<Vec<u8>>>> {
        let mut got = self.inner.get_blocks(a, keys)?;
        for (k, b) in keys.iter().zip(got.iter_mut()) {
            if *k == self.missing {
                *b = None;
            }
        }
        Ok(got)
    }
    fn put_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.put_block(a, u, f, v, ct)
    }
    fn overwrite_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.overwrite_block(a, u, f, v, ct)
    }
    fn set_vv(&mut self, a: &str, u: Uuid, vv: VersionVector) -> sfs_sync::Result<()> {
        self.inner.set_vv(a, u, vv)
    }
    fn put_record(&mut self, a: &str, u: Uuid, vv: VersionVector, p: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.put_record(a, u, vv, p)
    }
    fn get_records(&self, a: &str, u: Uuid) -> sfs_sync::Result<Vec<Vec<u8>>> {
        self.inner.get_records(a, u)
    }
    fn list_records(&self, a: &str) -> sfs_sync::Result<Vec<Uuid>> {
        self.inner.list_records(a)
    }
    fn publish_caps(&mut self, a: &str, p: &str, r: &[RankedCap]) -> sfs_sync::Result<()> {
        self.inner.publish_caps(a, p, r)
    }
    fn fetch_caps(&self, a: &str) -> sfs_sync::Result<Vec<(String, Vec<RankedCap>)>> {
        self.inner.fetch_caps(a)
    }
    fn put_writer_set(&mut self, a: &str, blob: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.put_writer_set(a, blob)
    }
    fn get_writer_set(&self, a: &str) -> sfs_sync::Result<Option<Vec<u8>>> {
        self.inner.get_writer_set(a)
    }
    fn put_key_grant(&mut self, a: &str, g: &[u8; 32], blob: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.put_key_grant(a, g, blob)
    }
    fn get_key_grant(&self, a: &str, g: &[u8; 32]) -> sfs_sync::Result<Option<Vec<u8>>> {
        self.inner.get_key_grant(a, g)
    }
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// A fresh replica; all replicas made this way share the default root key.
fn replica(dir: &TempDir, name: &str, alias: u16) -> Engine {
    let mut e = Engine::create(&dir.path().join(name)).expect("create engine");
    e.set_local_alias(alias);
    e
}

fn client(dir: &TempDir, name: &str) -> RingClient {
    RingClient::open(&dir.path().join(name)).expect("open ring client")
}

fn data(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed ^ (i as u8).wrapping_mul(31) ^ (i >> 9) as u8).collect()
}

fn write(e: &mut Engine, path: &str, bytes: &[u8]) {
    if e.uuid_for_path(path).is_err() {
        e.create_unit(path).expect("create_unit");
    }
    e.write(path, 0, bytes).expect("write");
}

fn publish(c: &mut RingClient, e: &mut Engine, ring: &mut LocalRing) -> PublishReport {
    let r = c.publish(e, ring, None, u64::MAX).expect("publish");
    assert!(r.skipped.is_empty(), "publish skipped {:?}", r.skipped);
    r
}

fn pull(c: &mut RingClient, e: &mut Engine, ring: &mut LocalRing) -> PullReport {
    c.pull(e, ring, None, 0, None).expect("pull")
}

fn clean(r: &PullReport, what: &str) {
    assert_eq!(r.skipped, Vec::<Skipped>::new(), "{what}: skipped");
    assert!(!r.needs_f7, "{what}: needs F7");
    assert!(!r.channel_changed, "{what}: channel changed");
}

fn frag_count(e: &Engine, path: &str) -> usize {
    let uuid = e.uuid_for_path(path).unwrap();
    e.unit_sync_state(uuid).unwrap().unwrap().frag_versions.iter().filter(|&&v| v != 0).count()
}

/// The strain contents (sorted) and the conflict flag.  Every strain must
/// read.
fn strains(e: &Engine, path: &str, who: &str) -> (bool, Vec<Vec<u8>>) {
    let n = e.unit_strains(path.as_bytes()).unwrap().len().max(1);
    let mut v: Vec<Vec<u8>> = (0..n)
        .map(|i| e.read_strain(path, i).unwrap_or_else(|err| panic!("{who}: strain {i} of {path}: {err:?}")))
        .collect();
    v.sort();
    (e.has_conflict(path.as_bytes()).unwrap(), v)
}

fn with(base: &[u8], at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut v = base.to_vec();
    v[at..at + bytes.len()].copy_from_slice(bytes);
    v
}

// ── tests ────────────────────────────────────────────────────────────────────

/// A container of 1.0.0-rc.2 has `/d` and `/d/s` only in the paths of its
/// files.  They come over the ring as units, from `publish` alone and from
/// the `publish` after an F7; before, the files had no path at the receiver.
#[test]
fn directories_of_an_rc2_container_come_over_the_ring() {
    let key = [0x22u8; 32];
    let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sfs-core/tests/fixtures/names_rc2.sfs");
    for f7 in [false, true] {
        let dir = TempDir::new().unwrap();
        let (pa, pb) = (dir.path().join("a.sfs"), dir.path().join("b.sfs"));
        std::fs::copy(&fixture, &pa).unwrap();
        let mut a = Engine::open_with_key(&pa, key).unwrap();
        a.set_local_alias(1);
        assert!(a.uuid_for_path("/d").is_err(), "rc.2 had no unit for /d");
        let mut b = Engine::create_with_key(&pb, key).unwrap();
        b.set_local_alias(2);
        let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
        let mut ring = LocalRing::new();
        if f7 {
            let rep = ca.catch_up(&mut a, &mut LocalTransport::new(), &mut ring, None).expect("F7");
            assert_eq!(rep.skipped, vec![]);
        }
        publish(&mut ca, &mut a, &mut ring);
        clean(&pull(&mut cb, &mut b, &mut ring), "B pulls");
        assert_eq!(b.name_conflicts().unwrap(), vec![], "F7 {f7}");
        for (p, d) in [("/top", None), ("/d/f", Some(&b"f"[..])), ("/d/s/g", Some(&b"g"[..])), ("/e/h", Some(&b"h"[..]))] {
            let got = b.read(p).unwrap_or_else(|e| panic!("F7 {f7}: B reads {p}: {e:?}"));
            assert!(d.is_none_or(|d| got == d), "F7 {f7}: {p}");
        }
        assert_eq!(b.uuid_for_path("/d/s").unwrap(), a.uuid_for_path("/d/s").unwrap());
    }
}

/// A publishes three files and a directory; B pulls them over several reads
/// (two entries per answer).  A changes one fragment: one kind-1 entry with
/// fewer blocks than the unit has, B takes it.  B, which only took what the
/// ring carries, posts nothing back.
#[test]
fn publish_then_pull_converges() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    ring.per_read = 2;

    a.mkdir("/d").unwrap();
    let files = [
        ("/x", data(1, 300_000)),
        ("/y", b"small file y".to_vec()),
        ("/d/z", data(3, 10_000)),
    ];
    for (p, d) in &files {
        write(&mut a, p, d);
    }
    let r = publish(&mut ca, &mut a, &mut ring);
    assert!(r.posted >= 4, "three files and a directory: {}", r.posted);
    assert_eq!((r.direct, r.posted), (0, ring.head));
    assert!(ring.decoded().iter().all(|e| e.kind == EntryKind::Change));

    let r = pull(&mut cb, &mut b, &mut ring);
    clean(&r, "B pulls");
    assert_eq!(r.applied, ring.head);
    assert_eq!((cb.cursor(), cb.ring_id()), (ring.head, Some(ring.ring_id)));
    for (p, d) in &files {
        assert_eq!(&b.read(p).expect("B reads"), d, "{p}");
    }
    assert_eq!(publish(&mut cb, &mut b, &mut ring).posted, 0, "B echoes nothing");
    assert_eq!(publish(&mut ca, &mut a, &mut ring).posted, 0, "nothing changed on A");

    // One fragment of /x changes: only its block travels.
    a.write("/x", 0, &[0xEE; 100]).unwrap();
    let r = publish(&mut ca, &mut a, &mut ring);
    assert_eq!(r.posted, 1);
    let x = a.uuid_for_path("/x").unwrap();
    let (_, entry) = ring.last_change_of(x);
    let EntryBody::Change { blocks, .. } = &entry.body else { unreachable!() };
    let total = frag_count(&a, "/x");
    assert!(total > 1, "/x has {total} fragments");
    assert_eq!(blocks.len(), 1, "the changed block only (of {total})");

    let r = pull(&mut cb, &mut b, &mut ring);
    clean(&r, "B takes the change");
    assert_eq!(r.applied, 1);
    assert_eq!(b.read("/x").unwrap(), a.read("/x").unwrap());
    assert_eq!(publish(&mut cb, &mut b, &mut ring).posted, 0, "no echo of the change");
    let r = pull(&mut ca, &mut a, &mut ring);
    clean(&r, "A reads to the head");
    assert_eq!((r.applied, ca.cursor()), (0, ring.head));
}

/// A client passes over the entries carrying its own id; another client
/// applies them.
#[test]
fn own_entries_are_skipped() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    write(&mut a, "/x", &data(5, 20_000));
    write(&mut a, "/y", &data(6, 3_000));
    publish(&mut ca, &mut a, &mut ring);
    assert!(ring.decoded().iter().all(|e| e.client_id == ca.client_id()));
    let x = a.uuid_for_path("/x").unwrap();
    let vv_before = a.unit_vv(x).unwrap();

    let r = pull(&mut ca, &mut a, &mut ring);
    clean(&r, "A pulls its own entries");
    assert_eq!(r.applied, 0, "own entries are not applied");
    assert_eq!(ca.cursor(), ring.head, "the cursor passes them");
    assert_eq!(a.unit_vv(x).unwrap(), vv_before);

    let r = pull(&mut cb, &mut b, &mut ring);
    clean(&r, "B pulls A's entries");
    assert_eq!(r.applied, ring.head);
    assert_ne!(cb.client_id(), ca.client_id());
}

/// Review focus 1: B follows the ring; the relay restarts (new ring id) and
/// A posts to the new ring.  B's pull reports the gap and applies nothing;
/// F7 against the reading client (a store A synced to) brings A's state and
/// puts the cursor on the new ring's head; then the ring goes on.  Evicted
/// entries give the same gap.
#[test]
fn pull_after_relay_restart_reports_gap() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    let v1 = data(1, 50_000);
    write(&mut a, "/x", &v1);
    publish(&mut ca, &mut a, &mut ring);
    clean(&pull(&mut cb, &mut b, &mut ring), "B follows");
    let (old_id, old_cursor) = (cb.ring_id(), cb.cursor());
    assert_eq!(old_id, Some(ring.ring_id));

    ring.restart();
    let v2 = with(&v1, 0, &[0xAB; 64]);
    a.write("/x", 0, &[0xAB; 64]).unwrap();
    assert_eq!(publish(&mut ca, &mut a, &mut ring).posted, 1);
    let r = pull(&mut cb, &mut b, &mut ring);
    assert!(r.needs_f7, "a new ring id is a gap");
    assert_eq!(r.applied, 0);
    assert_eq!((cb.ring_id(), cb.cursor()), (old_id, old_cursor), "the cursor stays");
    assert_eq!(b.read("/x").unwrap(), v1);

    let mut store = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut store, STORE_ACCOUNT).expect("A fills the store");
    let rep = cb.catch_up(&mut b, &mut store, &mut ring, None).expect("F7");
    assert_eq!(rep.outcome, SyncOutcome::Converged);
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    assert_eq!(b.read("/x").unwrap(), v2);
    assert_eq!((cb.ring_id(), cb.cursor()), (Some(ring.ring_id), ring.head), "cursor on the head");
    assert_eq!(publish(&mut cb, &mut b, &mut ring).posted, 0, "F7 brought nothing to post");

    write(&mut a, "/y", b"after the restart");
    publish(&mut ca, &mut a, &mut ring);
    let r = pull(&mut cb, &mut b, &mut ring);
    clean(&r, "the ring goes on");
    assert_eq!(r.applied, 1);
    assert_eq!(b.read("/y").unwrap(), b"after the restart");

    // Entries evicted before B read them: the same gap.
    write(&mut a, "/z", b"evicted");
    publish(&mut ca, &mut a, &mut ring);
    ring.evict_all();
    let r = pull(&mut cb, &mut b, &mut ring);
    assert!(r.needs_f7, "evicted entries are a gap");
    assert!(b.read("/z").is_err());
}

/// Review focus 2: an entry over the direct limit goes direct.  With a store
/// the blocks go there first and the entry is kind 2; B pulls with the
/// store and reads the unit.  C pulls without a store: the change is not
/// applied, `needs_f7`; F7 brings it.  A 413 of the ring lowers the limit
/// for the rest.
#[test]
fn oversize_change_goes_direct() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let mut c = replica(&dir, "c.sfs", 3);
    let (mut ca, mut cb, mut cc) = (client(&dir, "a.state"), client(&dir, "b.state"), client(&dir, "c.state"));
    let mut ring = LocalRing::new();
    ring.direct_limit = 64 * 1024;
    let mut store = LocalTransport::new();

    let big = data(7, 300_000);
    write(&mut a, "/big", &big);
    write(&mut a, "/small", b"small");
    let limit = ring.direct_limit;
    let r = ca.publish(&mut a, &mut ring, Some(&mut store), limit).expect("publish");
    assert_eq!(r.skipped, Vec::<PublishSkipped>::new());
    assert_eq!((r.posted, r.direct), (2, 1));
    let big_uuid = a.uuid_for_path("/big").unwrap();
    let (_, entry) = ring.last_change_of(big_uuid);
    assert_eq!(entry.kind, EntryKind::ChangeDirect);
    let st = a.unit_sync_state(big_uuid).unwrap().unwrap();
    for (f, &v) in st.frag_versions.iter().enumerate().filter(|(_, &v)| v != 0) {
        assert!(store.get_block(STORE_ACCOUNT, big_uuid, f as u32, v).is_ok(), "block {f} in the store");
    }

    let r = cb.pull(&mut b, &mut ring, Some(&store), 0, None).expect("B pulls with the store");
    clean(&r, "B with store");
    assert_eq!(r.applied, 2);
    assert_eq!(b.read("/big").unwrap(), big);

    let r = cc.pull(&mut c, &mut ring, None, 0, None).expect("C pulls without store");
    assert!(r.needs_f7, "kind 2 without store");
    assert_eq!(r.applied, 1, "only /small");
    assert_eq!(c.read("/small").unwrap(), b"small");
    assert!(c.read("/big").is_err(), "the direct change is not applied");
    assert_eq!(cc.cursor(), ring.head, "the cursor passes it");
    SyncEngine::sync(&mut a, &mut store, STORE_ACCOUNT).expect("A's F7");
    let rep = cc.catch_up(&mut c, &mut store, &mut ring, None).expect("C's F7");
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    assert_eq!(c.read("/big").unwrap(), big);

    // The caller does not know the limit: the ring's 413 names it.
    let big2 = data(9, 200_000);
    write(&mut a, "/big2", &big2);
    let r = ca.publish(&mut a, &mut ring, Some(&mut store), u64::MAX).expect("publish");
    assert_eq!(r.skipped, Vec::<PublishSkipped>::new());
    assert_eq!((r.posted, r.direct, r.direct_limit), (1, 1, 64 * 1024));
    let r = cb.pull(&mut b, &mut ring, Some(&store), 0, None).expect("B pulls");
    clean(&r, "B takes /big2");
    assert_eq!(b.read("/big2").unwrap(), big2);
}

/// Publish and pull until neither side posts.
fn settle(a: &mut Engine, b: &mut Engine, ca: &mut RingClient, cb: &mut RingClient, ring: &mut LocalRing) {
    for round in 0..6 {
        let pa = publish(ca, a, ring).posted;
        let pb = publish(cb, b, ring).posted;
        clean(&pull(ca, a, ring), &format!("round {round}: A"));
        clean(&pull(cb, b, ring), &format!("round {round}: B"));
        if pa == 0 && pb == 0 {
            return;
        }
    }
    panic!("A and B keep posting after 6 rounds");
}

/// Review focus 3: A and B change the same unit at the same time; each
/// applies the other's entry (A takes B's, B takes A's).  The same fragment
/// on both sides: both end with the same two strains.  Different fragments:
/// both end with the same merged content.
#[test]
fn concurrent_entries_converge() {
    for same_fragment in [true, false] {
        let what = if same_fragment { "same fragment" } else { "other fragments" };
        let dir = TempDir::new().unwrap();
        let mut a = replica(&dir, "a.sfs", 1);
        let mut b = replica(&dir, "b.sfs", 2);
        let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
        let mut ring = LocalRing::new();
        // Fragments of 16 KiB: the second one begins at 16_384.
        let base = vec![1u8; 40_000];
        write(&mut a, "/f", &base);
        publish(&mut ca, &mut a, &mut ring);
        clean(&pull(&mut cb, &mut b, &mut ring), what);
        assert_eq!(b.read("/f").unwrap(), base);

        let b_at = if same_fragment { 0 } else { 20_000 };
        a.write("/f", 0, &[0xA1; 10]).unwrap();
        b.write("/f", b_at, &[0xB1; 10]).unwrap();
        assert_eq!(publish(&mut ca, &mut a, &mut ring).posted, 1);
        assert_eq!(publish(&mut cb, &mut b, &mut ring).posted, 1);
        let r = pull(&mut ca, &mut a, &mut ring);
        clean(&r, &format!("{what}: A takes B's entry"));
        assert_eq!(r.applied, 1);
        let r = pull(&mut cb, &mut b, &mut ring);
        clean(&r, &format!("{what}: B takes A's entry"));
        assert_eq!(r.applied, 1);
        settle(&mut a, &mut b, &mut ca, &mut cb, &mut ring);

        let sa = strains(&a, "/f", "A");
        let sb = strains(&b, "/f", "B");
        assert_eq!(sa, sb, "{what}: A and B hold the same strains");
        let ours = with(&base, 0, &[0xA1; 10]);
        if same_fragment {
            let mut want = vec![ours, with(&base, 0, &[0xB1; 10])];
            want.sort();
            assert_eq!(sa, (true, want), "{what}: one strain each");
        } else {
            let merged = with(&ours, b_at as usize, &[0xB1; 10]);
            assert_eq!(sa, (false, vec![merged.clone()]), "{what}: merged");
            assert_eq!(a.read("/f").unwrap(), merged);
            assert_eq!(b.read("/f").unwrap(), merged);
        }
    }
}

/// A projection changed in the ring (one byte) does not open: B leaves the
/// entry out as `RecordRejected` and applies the others.
#[test]
fn tampered_entry_is_skipped() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    write(&mut a, "/x", &data(2, 20_000));
    write(&mut a, "/y", b"untouched");
    publish(&mut ca, &mut a, &mut ring);
    let x = a.uuid_for_path("/x").unwrap();
    let (seq, mut entry) = ring.last_change_of(x);
    let EntryBody::Change { projection, .. } = &mut entry.body else { unreachable!() };
    *projection.last_mut().unwrap() ^= 0x01;
    ring.replace(seq, encode_entry(&entry));

    let r = pull(&mut cb, &mut b, &mut ring);
    assert_eq!(
        r.skipped,
        vec![Skipped {
            uuid: x,
            frag: None,
            version: None,
            reason: SkipReason::RecordRejected,
            refused_by_peer: false,
        }]
    );
    assert!(!r.needs_f7);
    assert_eq!(r.applied, ring.head - 1, "the other entries are applied");
    assert_eq!(cb.cursor(), ring.head, "the pull went on");
    assert!(b.read("/x").is_err());
    assert_eq!(b.read("/y").unwrap(), b"untouched");
}

/// The state file keeps client id, ring id, cursor and the versions the ring
/// carries: after a reopen B applies only what is new, and A posts nothing
/// again.
#[test]
fn state_survives_reopen() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let mut ring = LocalRing::new();
    write(&mut a, "/x", &data(4, 30_000));
    let (id_a, id_b, cursor_b, ring_b, vv_x);
    {
        let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
        publish(&mut ca, &mut a, &mut ring);
        clean(&pull(&mut cb, &mut b, &mut ring), "B");
        id_a = ca.client_id();
        id_b = cb.client_id();
        cursor_b = cb.cursor();
        ring_b = cb.ring_id();
        vv_x = ca.published_vv(&a.uuid_for_path("/x").unwrap()).cloned();
        assert!(vv_x.is_some());
    }
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    assert_eq!((ca.client_id(), cb.client_id()), (id_a, id_b));
    assert_eq!((cb.cursor(), cb.ring_id()), (cursor_b, ring_b));
    let x = a.uuid_for_path("/x").unwrap();
    assert_eq!(ca.published_vv(&x).cloned(), vv_x);
    assert_eq!(cb.published_vv(&x).cloned(), vv_x, "B took exactly that version");
    assert_eq!(publish(&mut ca, &mut a, &mut ring).posted, 0, "A posts nothing again");

    write(&mut a, "/y", b"new");
    publish(&mut ca, &mut a, &mut ring);
    let r = pull(&mut cb, &mut b, &mut ring);
    clean(&r, "B after reopen");
    assert_eq!(r.applied, 1, "only the new entry");
    assert_eq!(b.read("/y").unwrap(), b"new");
}

const OLD: [u8; 32] = [0xA0; 32];
const NEW: [u8; 32] = [0xB1; 32];
const OWNER: [u8; 32] = [0x11; 32];
const C_SEED: [u8; 32] = [0x33; 32];

/// Owner O (WriterSet, root key `OLD`) with member C (`C_SEED`) and `/x`;
/// C opens a copy with its grant.  Returns O, C, C's path and C's grant.
fn owner_and_member(dir: &TempDir) -> (Engine, Engine, std::path::PathBuf, Vec<u8>) {
    let (po, pc) = (dir.path().join("o.sfs"), dir.path().join("c.sfs"));
    let c_id = Identity::from_seed(&C_SEED);
    let grant_c;
    {
        let mut o = Engine::create_writerset_with_key(&po, OLD, OWNER).unwrap();
        o.set_local_alias(1);
        o.add_writer(c_id.signing_pubkey()).unwrap();
        write(&mut o, "/x", &data(8, 20_000));
        grant_c = o.grant_read(&c_id.x25519_pubkey()).unwrap();
    }
    std::fs::copy(&po, &pc).unwrap();
    let mut o = Engine::open_writerset_with_key(&po, OLD, OWNER).unwrap();
    o.set_local_alias(1);
    let mut c = Engine::open_with_grant(&pc, &grant_c, &C_SEED).unwrap();
    c.set_local_alias(3);
    (o, c, pc, grant_c)
}

/// The skip entry of a ring entry that names no unit (kinds 3 and 4).
fn entry_skip(reason: SkipReason) -> Skipped {
    Skipped { uuid: [0; 16], frag: None, version: None, reason, refused_by_peer: false }
}

/// The owner re-keys and posts C's grant and the Writer-Set (kind 3,
/// leading key epoch).  C pulls without identity: the Writer-Set is not
/// taken, C stays at its key epoch and Writer-Set, the pull asks for F7,
/// and the container opens again.  With identity the same entries
/// apply the re-key.
#[test]
fn plain_pull_does_not_adopt_leading_writer_set() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, pc, grant_c) = owner_and_member(&dir);
    let ws_epoch_c = c.header().writer_set_epoch;

    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o.state");
    let grants = o.revoke(&NEW, &[c_id.x25519_pubkey()], &[]).unwrap();
    for (pk, g) in grants {
        co.post_grant(&mut ring, pk, g).unwrap();
    }
    publish(&mut co, &mut o, &mut ring);
    let kinds: Vec<EntryKind> = ring.decoded().iter().map(|e| e.kind).collect();
    let ws_at = kinds.iter().position(|k| *k == EntryKind::WriterSet).expect("kind 3 posted");
    assert_eq!(kinds[0], EntryKind::Grant);
    assert!(kinds[ws_at + 1..].iter().all(|k| *k == EntryKind::Change), "kind 3 before the changes");

    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, None).expect("plain pull");
    assert!(!r.channel_changed);
    assert!(r.needs_f7, "a leading key epoch not taken");
    assert!(r.rekey_pending, "and reported as such");
    assert_eq!(c.key_epoch(), 0, "the key epoch stays");
    assert_eq!(c.header().writer_set_epoch, ws_epoch_c, "the Writer-Set is not taken");
    assert_eq!(cc.cursor(), ring.head);
    drop(c);
    let mut c = Engine::open_with_grant(&pc, &grant_c, &C_SEED).expect("the container opens again");
    c.set_local_alias(3);
    assert_eq!(c.key_epoch(), 0);
    assert_eq!(c.read("/x").unwrap(), data(8, 20_000));

    let mut cc2 = client(&dir, "c2.state");
    let r = cc2.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("pull with identity");
    assert!(r.channel_changed, "the re-key is applied");
    assert_eq!(c.key_epoch(), 1);
    assert_eq!(cc2.cursor() as usize, ws_at + 1, "the pull ends after the kind-3 entry");
}

/// G9: the member restarts between the grant and the Writer-Set of a re-key.
/// The grant comes from the state file, and the re-key is applied without F7.
#[test]
fn grant_survives_a_restart_before_the_writer_set() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o.state");
    for (pk, g) in o.revoke(&NEW, &[c_id.x25519_pubkey()], &[]).unwrap() {
        co.post_grant(&mut ring, pk, g).unwrap();
    }
    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("the grant");
    assert_eq!((r.applied, r.channel_changed, r.needs_f7), (1, false, false));
    assert_eq!(cc.cursor(), ring.head);
    drop(cc);

    publish(&mut co, &mut o, &mut ring);
    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("the Writer-Set");
    assert!(r.channel_changed, "the re-key is applied");
    assert!(!r.needs_f7 && !r.rekey_pending);
    assert_eq!(c.key_epoch(), 1);
    // Applied, the grant is gone from the state.
    let size = std::fs::metadata(dir.path().join("c.state")).unwrap().len();
    assert!(size < 222 + 60, "{size}");
}

/// A kind-3 entry whose blob does not open is reported as
/// `WriterSetRejected`; the pull goes on with the entries after it.
#[test]
fn broken_writer_set_entry_does_not_stall() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    let mut ring = LocalRing::new();
    let broken = RingEntry {
        kind: EntryKind::WriterSet,
        client_id: [0xEE; 16],
        body: EntryBody::WriterSet(b"not a writer set".to_vec()),
    };
    ring.post(encode_entry(&broken)).unwrap();
    write(&mut o, "/y", b"after the broken entry");
    let mut co = client(&dir, "o.state");
    publish(&mut co, &mut o, &mut ring);

    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("the pull goes on");
    assert_eq!(r.skipped, vec![entry_skip(SkipReason::WriterSetRejected)]);
    assert!(!r.needs_f7 && !r.channel_changed);
    assert_eq!(cc.cursor(), ring.head);
    assert_eq!(c.read("/y").unwrap(), b"after the broken entry");
    // The second pull does not meet the entry again.
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("again");
    assert_eq!((r.applied, r.skipped.len()), (0, 0));
}

/// A kind-4 entry for C's identity that does not open is reported as
/// `GrantRejected` and not kept.  Alone, the kind-3 entry after it is not
/// taken and the pull asks for F7, without an error.  After a valid grant,
/// the valid one stays and the re-key applies.
#[test]
fn unopenable_grant_is_ignored() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    let mut grants = o.revoke(&NEW, &[c_id.x25519_pubkey()], &[]).unwrap();
    let (grantee, good) = grants.pop().expect("a grant for C");
    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 0x01;

    // Only the damaged grant.
    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o.state");
    co.post_grant(&mut ring, grantee, bad.clone()).unwrap();
    publish(&mut co, &mut o, &mut ring);
    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("no error");
    assert!(r.skipped.contains(&entry_skip(SkipReason::GrantRejected)), "{:?}", r.skipped);
    assert!(r.needs_f7);
    assert!(!r.channel_changed);
    assert_eq!(c.key_epoch(), 0);
    assert_eq!(cc.cursor(), ring.head);

    // The valid grant, then the damaged one: the valid one stays.
    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o2.state");
    co.post_grant(&mut ring, grantee, good).unwrap();
    co.post_grant(&mut ring, grantee, bad).unwrap();
    publish(&mut co, &mut o, &mut ring);
    let mut cc = client(&dir, "c2.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("no error");
    assert_eq!(r.skipped, vec![entry_skip(SkipReason::GrantRejected)]);
    assert!(r.channel_changed, "the valid grant applies the re-key");
    assert_eq!(c.key_epoch(), 1);
}

/// In a container in mode Signed no kind 3 applies a grant.  A kind-4
/// entry, good or damaged, is passed over: not reported, not counted, no F7.
#[test]
fn grant_in_a_signed_container_is_passed_over() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (po, pc) = (dir.path().join("o.sfs"), dir.path().join("c.sfs"));
    let mut o = Engine::create_signed_with_key(&po, OLD, OWNER).unwrap();
    o.set_local_alias(1);
    write(&mut o, "/x", &data(8, 20_000));
    let good = o.grant_read(&c_id.x25519_pubkey()).expect("the owner grants");
    drop(o);
    std::fs::copy(&po, &pc).unwrap();
    let mut c = Engine::open_with_key(&pc, OLD).unwrap();
    c.set_local_alias(3);

    let mut bad = good.clone();
    *bad.last_mut().unwrap() ^= 0x01;
    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o.state");
    let mut cc = client(&dir, "c.state");
    for blob in [good, bad] {
        co.post_grant(&mut ring, c_id.x25519_pubkey(), blob).unwrap();
        let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("no error");
        clean(&r, "the grant");
        assert_eq!((r.applied, r.rekey_pending), (0, false));
        assert_eq!(cc.cursor(), ring.head, "the pull passes the entry");
    }
    assert_eq!(c.key_epoch(), 0);
    assert_eq!(c.read("/x").unwrap(), data(8, 20_000));
}

/// The owner re-keys without a grant for C.  C's pull with identity
/// does not take the Writer-Set, asks for F7, and passes the entry.
#[test]
fn rekey_without_grant_requests_f7() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    assert!(o.revoke(&NEW, &[], &[]).unwrap().is_empty());
    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o.state");
    publish(&mut co, &mut o, &mut ring);
    assert!(ring.decoded().iter().any(|e| e.kind == EntryKind::WriterSet));

    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("no error");
    assert!(r.needs_f7, "a leading key epoch without grant");
    assert!(!r.channel_changed);
    assert_eq!(c.key_epoch(), 0);
    assert_eq!(cc.cursor(), ring.head, "the pull passes the entry");
}

/// The ring does not take the Writer-Set: no unit goes out in that
/// round, their versions stay unwritten; the next round posts both.
#[test]
fn skipped_writer_set_holds_back_units() {
    let dir = TempDir::new().unwrap();
    let (mut o, _c, _, _) = owner_and_member(&dir);
    let mut ring = LocalRing::new();
    ring.refuse = Some((EntryKind::WriterSet, 409));
    let mut co = client(&dir, "o.state");
    let r = co.publish(&mut o, &mut ring, None, u64::MAX).expect("publish");
    assert_eq!(r.posted, 0);
    assert_eq!(
        r.skipped,
        vec![PublishSkipped {
            kind: EntryKind::WriterSet,
            uuid: None,
            reason: PublishSkipReason::Refused { status: 409 },
        }]
    );
    let x = o.uuid_for_path("/x").unwrap();
    assert_eq!(co.published_vv(&x), None);
    assert_eq!(co.ws_epoch(), 0);

    ring.refuse = None;
    let r = publish(&mut co, &mut o, &mut ring);
    assert!(r.posted >= 2, "Writer-Set and /x");
    assert_eq!(co.ws_epoch(), o.header().writer_set_epoch);
    assert!(co.published_vv(&x).is_some());
}

/// A block the transport does not hold is reported as
/// `BlockUnavailable` and the round goes on; the next round fetches it.  In
/// the ring client a kind-2 entry whose block the store lacks is reported as
/// `BlocksDirectUnavailable` for that block (K1) and sets `needs_f7`.
#[test]
fn missing_block_is_skipped_not_fatal() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let x_data = data(11, 300_000);
    write(&mut a, "/x", &x_data);
    write(&mut a, "/y", b"y");
    let mut t = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut t, STORE_ACCOUNT).unwrap();
    let x = a.uuid_for_path("/x").unwrap();
    let v1 = a.unit_sync_state(x).unwrap().unwrap().frag_versions[1];
    assert_ne!(v1, 0);

    let rep = SyncEngine::sync(&mut b, &mut Lossy { inner: &mut t, missing: (x, 1, v1) }, STORE_ACCOUNT)
        .expect("the round goes on");
    assert_eq!(
        rep.skipped,
        vec![Skipped {
            uuid: x,
            frag: Some(1),
            version: Some(v1),
            reason: SkipReason::BlockUnavailable { frag: 1, version: v1 },
            refused_by_peer: false,
        }]
    );
    assert_eq!(b.read("/y").unwrap(), b"y");
    let rep = SyncEngine::sync(&mut b, &mut t, STORE_ACCOUNT).expect("next round");
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    assert_eq!(b.read("/x").unwrap(), x_data);

    // The ring client: /z goes direct, the store lacks one of its blocks.
    let mut c = replica(&dir, "c.sfs", 3);
    let (mut ca, mut cc) = (client(&dir, "a.state"), client(&dir, "c.state"));
    let mut ring = LocalRing::new();
    ring.direct_limit = 16 * 1024;
    let z_data = data(12, 300_000);
    write(&mut a, "/z", &z_data);
    let mut store = LocalTransport::new();
    let limit = ring.direct_limit;
    let r = ca.publish(&mut a, &mut ring, Some(&mut store), limit).expect("publish");
    assert!(r.direct >= 1);
    let z = a.uuid_for_path("/z").unwrap();
    let zv1 = a.unit_sync_state(z).unwrap().unwrap().frag_versions[1];
    let lossy = Lossy { inner: &mut store, missing: (z, 1, zv1) };
    let r = cc.pull(&mut c, &mut ring, Some(&lossy), 0, None).expect("the pull goes on");
    assert!(r.needs_f7);
    assert!(
        r.skipped.contains(&Skipped {
            uuid: z,
            frag: Some(1),
            version: Some(zv1),
            reason: SkipReason::BlocksDirectUnavailable,
            refused_by_peer: false,
        }),
        "{:?}",
        r.skipped
    );
    assert_eq!(c.read("/y").unwrap(), b"y", "the other entries are applied");
    assert_eq!(cc.cursor(), ring.head);
    SyncEngine::sync(&mut a, &mut store, STORE_ACCOUNT).unwrap();
    let rep = cc.catch_up(&mut c, &mut store, &mut ring, None).expect("F7");
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    assert_eq!(c.read("/z").unwrap(), z_data);
}

/// A refusal of the relay's reading client is reported per entry and
/// the publish goes on; the refused unit goes out again with the next
/// publish.
#[test]
fn refused_entries_are_reported() {
    let dir = TempDir::new().unwrap();
    let mut a = {
        let mut a = replica(&dir, "a.sfs", 1);
        write(&mut a, "/x", b"x");
        write(&mut a, "/y", b"y");
        a
    };
    let mut ca = client(&dir, "a.state");
    let mut ring = LocalRing::new();
    ring.refuse = Some((EntryKind::Change, 500));
    let r = ca.publish(&mut a, &mut ring, None, u64::MAX).expect("publish goes on");
    assert_eq!(r.posted, 0);
    let refused: Vec<Option<Uuid>> = r.skipped.iter().map(|s| s.uuid).collect();
    assert_eq!(refused.len(), 2);
    for path in ["/x", "/y"] {
        assert!(refused.contains(&Some(a.uuid_for_path(path).unwrap())), "{path}");
    }
    assert!(r
        .skipped
        .iter()
        .all(|s| s.kind == EntryKind::Change && s.reason == PublishSkipReason::Refused { status: 500 }));
    assert_eq!(ca.published_vv(&a.uuid_for_path("/x").unwrap()), None);

    ring.refuse = None;
    let r = publish(&mut ca, &mut a, &mut ring);
    assert_eq!(r.posted, 2, "both go out again");
}

/// B makes a unit, then misses entries (relay restart).  After F7 the
/// unit still has no version the ring carries, so B's publish posts it, and
/// A takes it from the ring.
#[test]
fn catch_up_keeps_unpublished_local_unit() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    write(&mut a, "/x", &data(1, 20_000));
    publish(&mut ca, &mut a, &mut ring);
    clean(&pull(&mut cb, &mut b, &mut ring), "B follows");

    write(&mut b, "/local", b"made on B, not posted");
    let local = b.uuid_for_path("/local").unwrap();
    ring.restart();
    assert!(pull(&mut cb, &mut b, &mut ring).needs_f7);
    let mut store = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut store, STORE_ACCOUNT).unwrap();
    let rep = cb.catch_up(&mut b, &mut store, &mut ring, None).expect("F7");
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    assert_eq!(cb.published_vv(&local), None, "the ring has not carried /local");
    let x = b.uuid_for_path("/x").unwrap();
    assert_eq!(cb.published_vv(&x), b.unit_vv(x).unwrap().as_ref(), "/x is carried");

    let r = publish(&mut cb, &mut b, &mut ring);
    assert_eq!(r.posted, 1, "/local only");
    ring.last_change_of(local);
    assert!(cb.published_vv(&local).is_some());
    // A never read the old ring: it takes the new one from entry 1 on.
    let r = pull(&mut ca, &mut a, &mut ring);
    clean(&r, "A takes /local from the ring");
    assert_eq!(r.applied, 1);
    assert_eq!(a.read("/local").unwrap(), b"made on B, not posted");
}

/// Catch_up reads the head before F7.  An entry posted after the head
/// read and missing from the F7 partner is applied by the next pull.
#[test]
fn catch_up_reads_head_before_f7() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    write(&mut a, "/x", &data(1, 20_000));
    publish(&mut ca, &mut a, &mut ring);
    let mut store = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut store, STORE_ACCOUNT).unwrap();

    // A's next change reaches the ring only after B read the head, and the
    // store does not hold it.
    write(&mut a, "/late", b"posted during F7");
    let mut scratch = LocalRing::new();
    publish(&mut ca, &mut a, &mut scratch);
    assert_eq!(scratch.head, 1);
    ring.after_head = Some(scratch.entries[0].1.clone());
    let head_before = ring.head;

    let rep = cb.catch_up(&mut b, &mut store, &mut ring, None).expect("F7");
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    assert_eq!(ring.head, head_before + 1, "the post came between head read and F7");
    assert_eq!(cb.cursor(), head_before, "the cursor is the head read before F7");
    assert!(b.read("/late").is_err(), "F7 did not bring it");
    let r = pull(&mut cb, &mut b, &mut ring);
    clean(&r, "the next pull");
    assert_eq!(r.applied, 1);
    assert_eq!(b.read("/late").unwrap(), b"posted during F7");
}

/// The client's own checks, with a ring that never answers 410: another
/// ring id, and a head below the cursor, give `needs_f7` and apply nothing.
#[test]
fn pull_checks_ring_id_and_head_itself() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    write(&mut a, "/x", b"x");
    write(&mut a, "/y", b"y");
    publish(&mut ca, &mut a, &mut ring);
    clean(&pull(&mut cb, &mut b, &mut ring), "B follows");
    let (cursor, ring_id) = (cb.cursor(), cb.ring_id());
    assert!(cursor >= 2);

    // More entries on the new ring than B's cursor: its head is not below
    // the cursor, only the ring id tells the rings apart.
    ring.no_gap = true;
    ring.restart();
    for i in 0..=cursor {
        write(&mut a, &format!("/z{i}"), b"z");
    }
    publish(&mut ca, &mut a, &mut ring);
    assert!(ring.head > cursor, "head {} above cursor {cursor}", ring.head);
    let r = pull(&mut cb, &mut b, &mut ring);
    assert!(r.needs_f7, "another ring id");
    assert_eq!(r.applied, 0);
    assert_eq!((cb.cursor(), cb.ring_id()), (cursor, ring_id));
    assert!(b.read(&format!("/z{cursor}")).is_err(), "nothing of the other ring is applied");

    // The same ring id as B's, but its head lies below B's cursor.
    let mut short = LocalRing::new();
    short.no_gap = true;
    assert_eq!(Some(short.ring_id), ring_id);
    let grant = RingEntry {
        kind: EntryKind::Grant,
        client_id: [0xEE; 16],
        body: EntryBody::Grant { grantee: [9; 32], blob: b"g".to_vec() },
    };
    short.post(encode_entry(&grant)).unwrap();
    assert!(short.head < cursor, "head {} below cursor {cursor}", short.head);
    let r = pull(&mut cb, &mut b, &mut short);
    assert!(r.needs_f7, "head below the cursor");
    assert_eq!(r.applied, 0);
    assert_eq!(cb.cursor(), cursor);
}

/// In step 5b of the sync round: B splits a strain off A's
/// concurrent version; the store lacks A's block of the conflicting
/// fragment.  The round reports `BlockUnavailable` and goes on; the next
/// round completes the strain.
#[test]
fn missing_strain_block_is_skipped_not_fatal() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let mut t = LocalTransport::new();
    let base = vec![1u8; 20_000];
    write(&mut a, "/f", &base);
    for e in [&mut a, &mut b] {
        SyncEngine::sync(e, &mut t, STORE_ACCOUNT).unwrap();
    }
    assert_eq!(b.read("/f").unwrap(), base);
    a.write("/f", 0, &[0xA1; 10]).unwrap();
    b.write("/f", 0, &[0xB1; 10]).unwrap();
    SyncEngine::sync(&mut a, &mut t, STORE_ACCOUNT).unwrap();
    let f = a.uuid_for_path("/f").unwrap();
    let a_dot = a.unit_sync_state(f).unwrap().unwrap().frag_versions[0];

    let rep = SyncEngine::sync(&mut b, &mut Lossy { inner: &mut t, missing: (f, 0, a_dot) }, STORE_ACCOUNT)
        .expect("the round goes on");
    assert_eq!(
        rep.skipped,
        vec![Skipped {
            uuid: f,
            frag: Some(0),
            version: Some(a_dot),
            reason: SkipReason::BlockUnavailable { frag: 0, version: a_dot },
            refused_by_peer: false,
        }]
    );
    assert!(b.has_conflict(b"/f").unwrap(), "A's version is a strain on B");

    let rep = SyncEngine::sync(&mut b, &mut t, STORE_ACCOUNT).expect("next round");
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    let (_, s) = strains(&b, "/f", "B");
    let mut want = vec![with(&base, 0, &[0xA1; 10]), with(&base, 0, &[0xB1; 10])];
    want.sort();
    assert_eq!(s, want);
}

/// The projection `blob` of `e` without its signature, sealed again with
/// the right key (a valid envelope).
fn strip_signature(e: &Engine, blob: &[u8]) -> Vec<u8> {
    let (uuid, plain) = e.debug_unwrap_projection(blob).unwrap();
    let mut proj = RecordProjection::decode(&plain).unwrap();
    assert!(proj.signature.is_some(), "a signed projection");
    proj.signature = None;
    e.debug_wrap_projection(&uuid, &proj.encode())
}

/// Round 2, damage 1: a projection without its signature in a WriterSet
/// container, in a valid envelope.  sfs-core refuses it as the sender's
/// (`RecordRejected`): the ring client and the sync round leave it out and
/// go on.
#[test]
fn tampered_signature_is_skipped() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    write(&mut o, "/n", &data(3, 9_000));
    write(&mut o, "/m", b"untouched");
    let n = o.uuid_for_path("/n").unwrap();
    let rejected = Skipped { uuid: n, frag: None, version: None, reason: SkipReason::RecordRejected, refused_by_peer: false };

    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o.state");
    publish(&mut co, &mut o, &mut ring);
    let (seq, mut entry) = ring.last_change_of(n);
    let EntryBody::Change { projection, .. } = &mut entry.body else { unreachable!() };
    *projection = strip_signature(&o, projection);
    ring.replace(seq, encode_entry(&entry));
    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("the pull goes on");
    assert_eq!(r.skipped, vec![rejected.clone()]);
    assert_eq!(cc.cursor(), ring.head);
    assert!(c.uuid_for_path("/n").is_err(), "nothing imported");
    assert_eq!(c.read("/m").unwrap(), b"untouched");

    // The sync round: the store holds the stripped record for /n.
    let mut t = LocalTransport::new();
    SyncEngine::sync(&mut o, &mut t, STORE_ACCOUNT).unwrap();
    let blob = t.get_records(STORE_ACCOUNT, n).unwrap().remove(0);
    let vv = o.unit_vv(n).unwrap().expect("vv of /n");
    t.put_record(STORE_ACCOUNT, n, vv, strip_signature(&o, &blob)).unwrap();
    let rep = SyncEngine::sync(&mut c, &mut t, STORE_ACCOUNT).expect("the round goes on");
    assert!(rep.skipped.contains(&rejected), "{:?}", rep.skipped);
    assert!(c.uuid_for_path("/n").is_err());
}

/// Round 2, damage 1: the metadata of a projection swapped (same length,
/// valid envelope): it no longer matches the signed MAC.  `RecordRejected`
/// in the ring client and in the sync round; the other units are taken.
#[test]
fn swapped_meta_is_skipped() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let mut c = replica(&dir, "c.sfs", 3);
    a.create_unit_with_meta("/d", b"meta-of-the-writer-0123").unwrap();
    write(&mut a, "/y", b"y");
    let d = a.uuid_for_path("/d").unwrap();
    let swap = |a: &Engine, blob: &[u8]| {
        let (uuid, mut plain) = a.debug_unwrap_projection(blob).unwrap();
        assert!(plain.ends_with(b"meta-of-the-writer-0123"), "the projection ends with the metadata");
        let at = plain.len() - 23;
        plain[at..].copy_from_slice(b"meta-of-the-forger-0123");
        a.debug_wrap_projection(&uuid, &plain)
    };
    let rejected = Skipped { uuid: d, frag: None, version: None, reason: SkipReason::RecordRejected, refused_by_peer: false };

    let mut ring = LocalRing::new();
    let mut ca = client(&dir, "a.state");
    publish(&mut ca, &mut a, &mut ring);
    let (seq, mut entry) = ring.last_change_of(d);
    let EntryBody::Change { projection, .. } = &mut entry.body else { unreachable!() };
    *projection = swap(&a, &projection[..]);
    ring.replace(seq, encode_entry(&entry));
    let mut cb = client(&dir, "b.state");
    let r = pull(&mut cb, &mut b, &mut ring);
    assert_eq!(r.skipped, vec![rejected.clone()]);
    assert_eq!(cb.cursor(), ring.head);
    assert!(b.uuid_for_path("/d").is_err());
    assert_eq!(b.read("/y").unwrap(), b"y");

    let mut t = LocalTransport::new();
    let vv = a.unit_vv(d).unwrap().expect("vv of /d");
    let forged = swap(&a, &a.export_record(b"/d").unwrap());
    SyncEngine::sync(&mut a, &mut t, STORE_ACCOUNT).unwrap();
    t.put_record(STORE_ACCOUNT, d, vv, forged).unwrap();
    let rep = SyncEngine::sync(&mut c, &mut t, STORE_ACCOUNT).expect("the round goes on");
    assert!(rep.skipped.contains(&rejected), "{:?}", rep.skipped);
    assert!(c.uuid_for_path("/d").is_err());
    assert_eq!(c.read("/y").unwrap(), b"y");
}

/// Round 2, damage 2: a Writer-Set of another owner, with a leading key
/// epoch, is `WriterSetRejected` without F7; the pull goes on.
#[test]
fn foreign_owner_writer_set_is_rejected_without_f7() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    let (pk, sk) = keypair_from_seed(&[0x55; 32]);
    let foreign = WriterSet {
        epoch: 9,
        key_epoch: 5,
        owner_pubkey: pk,
        container: [0xC0; 16],
        before_v14: false,
        writers: vec![pk],
        removed: Vec::new(),
        removed_at: Vec::new(),
    }
    .seal(&sk);
    let mut ring = LocalRing::new();
    let entry = RingEntry { kind: EntryKind::WriterSet, client_id: [0xEE; 16], body: EntryBody::WriterSet(foreign) };
    ring.post(encode_entry(&entry)).unwrap();
    write(&mut o, "/y", b"after the foreign set");
    let mut co = client(&dir, "o.state");
    publish(&mut co, &mut o, &mut ring);

    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("the pull goes on");
    assert_eq!(r.skipped, vec![entry_skip(SkipReason::WriterSetRejected)]);
    assert!(!r.needs_f7, "F7 does not help with another owner's set");
    assert!(!r.channel_changed);
    assert_eq!(c.key_epoch(), 0);
    assert_eq!(cc.cursor(), ring.head);
    assert_eq!(c.read("/y").unwrap(), b"after the foreign set");
}

/// A Writer-Set of another container of the same owner is left out as well: C
/// has no part in it, and its members would be writers here.
#[test]
fn writer_set_of_another_container_is_rejected_without_f7() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (_o, mut c, _, _) = owner_and_member(&dir);
    let mut other = Engine::create_writerset_with_key(&dir.path().join("d.sfs"), [0xD0; 32], OWNER).unwrap();
    let stranger = keypair_from_seed(&[0x55; 32]).0;
    other.add_writer(c_id.signing_pubkey()).unwrap();
    while other.current_writer_set().unwrap().epoch < 9 {
        other.add_writer(stranger).unwrap();
    }
    let foreign = other.sealed_writer_set_blob().unwrap();
    let mut ring = LocalRing::new();
    let entry = RingEntry { kind: EntryKind::WriterSet, client_id: [0xEE; 16], body: EntryBody::WriterSet(foreign) };
    ring.post(encode_entry(&entry)).unwrap();
    let r = client(&dir, "c.state").pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("the pull goes on");
    assert_eq!(r.skipped, vec![entry_skip(SkipReason::WriterSetRejected)]);
    assert!(!r.needs_f7);
    assert!(!c.current_writer_set().unwrap().contains(&stranger));
}

/// Round 2, damage 4: a grant for C's identity from a container of another
/// owner (signed by that owner, carrying its container's integrity key) is
/// `GrantRejected` on receipt and not kept: it is not signed by the owner of
/// C's Writer-Set (grant v3).  The Writer-Set after it is not taken
/// (no grant): `needs_f7`, no error.
#[test]
fn grant_of_another_owner_is_rejected() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    // Another container, re-keyed once: its grant for C is of key epoch 1,
    // the epoch of O's re-key below.
    let mut other = Engine::create_writerset_with_key(&dir.path().join("d.sfs"), [0xD0; 32], [0x66; 32]).unwrap();
    other.set_local_alias(9);
    let (_, foreign_grant) = other.revoke(&[0xD1; 32], &[c_id.x25519_pubkey()], &[]).unwrap().remove(0);
    o.revoke(&NEW, &[c_id.x25519_pubkey()], &[]).unwrap();

    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o.state");
    co.post_grant(&mut ring, c_id.x25519_pubkey(), foreign_grant).unwrap();
    publish(&mut co, &mut o, &mut ring);
    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("no error");
    assert!(r.skipped.contains(&entry_skip(SkipReason::GrantRejected)), "{:?}", r.skipped);
    assert!(r.needs_f7, "no grant for the re-key");
    assert!(!r.channel_changed);
    assert_eq!(c.key_epoch(), 0);
    assert_eq!(cc.cursor(), ring.head);
}

/// A grant for C from another container of the same owner (same owner seed,
/// another root key, re-keyed once: key epoch 1, the epoch of O's re-key
/// below) opens for C and verifies under C's owner key, but carries the other
/// container's integrity key: `GrantRejected` on receipt, not kept.  The pull
/// goes on: the Writer-Set after it is not taken (no grant for the re-key),
/// `needs_f7`, no error, the cursor on the head.  Before, it was kept and its
/// adoption failed with an error at the kind-3 entry.
#[test]
fn grant_of_same_owner_other_container_is_rejected() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    let mut other = Engine::create_writerset_with_key(&dir.path().join("d.sfs"), [0xD0; 32], OWNER).unwrap();
    other.set_local_alias(9);
    let (_, other_grant) = other.revoke(&[0xD1; 32], &[c_id.x25519_pubkey()], &[]).unwrap().remove(0);
    assert_eq!(
        open_key_grant_full(&other_grant, &c_id, &keypair_from_seed(&OWNER).0).unwrap().key_epoch,
        1,
        "the other container's grant opens for C under the same owner key"
    );
    o.revoke(&NEW, &[c_id.x25519_pubkey()], &[]).unwrap();

    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o.state");
    co.post_grant(&mut ring, c_id.x25519_pubkey(), other_grant).unwrap();
    publish(&mut co, &mut o, &mut ring);
    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("the pull goes on");
    assert!(r.skipped.contains(&entry_skip(SkipReason::GrantRejected)), "{:?}", r.skipped);
    assert!(r.needs_f7, "no grant of this container for the re-key");
    assert!(!r.channel_changed);
    assert_eq!(c.key_epoch(), 0);
    assert_eq!(cc.cursor(), ring.head);
}

/// A removed member cannot hand a remaining one its own root key.
/// O (owner) has members M and R.  O re-keys without R and posts M's grant
/// (kind 4).  R still holds what its grant gave it (the root key of epoch 0
/// and the integrity key); it seals a grant v3 of its own root key for M at
/// the new key epoch, signs it with a key of its own (not the owner's) and
/// posts it between O's
/// kind 4 and O's kind 3.  M reports R's grant as `GrantRejected` and keeps
/// O's; with the Writer-Set it takes O's root key, and its channel keys are
/// O's.
#[test]
fn forged_grant_from_removed_member_is_ignored() {
    const M_SEED: [u8; 32] = [0x44; 32];
    const R_SEED: [u8; 32] = [0x55; 32];
    const R_ROOT: [u8; 32] = [0xEE; 32];
    let dir = TempDir::new().unwrap();
    let (po, pm) = (dir.path().join("o.sfs"), dir.path().join("m.sfs"));
    let (m_id, r_id) = (Identity::from_seed(&M_SEED), Identity::from_seed(&R_SEED));
    let x = data(8, 20_000);
    let (gm, gr);
    {
        let mut o = Engine::create_writerset_with_key(&po, OLD, OWNER).unwrap();
        o.set_local_alias(1);
        o.add_writer(m_id.signing_pubkey()).unwrap();
        o.add_writer(r_id.signing_pubkey()).unwrap();
        write(&mut o, "/x", &x);
        gm = o.grant_read(&m_id.x25519_pubkey()).unwrap();
        gr = o.grant_read(&r_id.x25519_pubkey()).unwrap();
    }
    std::fs::copy(&po, &pm).unwrap();
    let mut o = Engine::open_writerset_with_key(&po, OLD, OWNER).unwrap();
    o.set_local_alias(1);
    let mut m = Engine::open_with_grant_and_signing(&pm, &gm, &M_SEED).unwrap();
    m.set_local_alias(2);
    // What R's grant gave R.
    let integrity = open_key_grant_full(&gr, &r_id, &keypair_from_seed(&OWNER).0).unwrap().integrity_key;

    let mut ring = LocalRing::new();
    let (mut co, mut cr) = (client(&dir, "o.state"), client(&dir, "r.state"));
    // O re-keys without R; M's grant first (kind 4).
    let grants = o.revoke(&NEW, &[m_id.x25519_pubkey()], &[r_id.signing_pubkey()]).unwrap();
    assert_eq!(o.key_epoch(), 1);
    for (pk, g) in grants {
        co.post_grant(&mut ring, pk, g).unwrap();
    }
    // R: its own root key for M at key epoch 1, signed with a key of R's.
    let forged = seal_key_grant_v3(&R_ROOT, 1, &integrity, &m_id.x25519_pubkey(), &keypair_from_seed(&R_SEED).1);
    cr.post_grant(&mut ring, m_id.x25519_pubkey(), forged).unwrap();
    // O's kind 3 and the changes.
    publish(&mut co, &mut o, &mut ring);
    let kinds: Vec<EntryKind> = ring.decoded().iter().map(|e| e.kind).collect();
    assert_eq!(kinds[..3], [EntryKind::Grant, EntryKind::Grant, EntryKind::WriterSet], "O's grant, R's, O's set");

    let mut cm = client(&dir, "m.state");
    let r = cm.pull(&mut m, &mut ring, None, 0, Some(&m_id)).expect("M pulls");
    assert_eq!(r.skipped, vec![entry_skip(SkipReason::GrantRejected)], "R's grant is left out");
    assert!(r.channel_changed, "M applies the re-key with O's grant");
    assert_eq!(m.key_epoch(), 1);
    let (km, ko) = (m.channel_keys().unwrap(), o.channel_keys().unwrap());
    assert_eq!((km.id, km.secret, km.key_epoch), (ko.id, ko.secret, ko.key_epoch), "M holds O's root key");
    assert_ne!(km.id, ChannelKeys::derive(&R_ROOT, 1).id, "not R's");
    assert_eq!(m.read("/x").unwrap(), x);
}

/// Round 2, damage 5: a grant of an earlier key epoch does not replace a
/// later one kept.  The ring holds C's grant of epoch 2, then the one of
/// epoch 1, then the Writer-Set of epoch 2: the re-key to epoch 2 applies.
#[test]
fn older_grant_does_not_replace_newer() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    let (_, g1) = o.revoke(&NEW, &[c_id.x25519_pubkey()], &[]).unwrap().remove(0);
    let (_, g2) = o.revoke(&[0xB2; 32], &[c_id.x25519_pubkey()], &[]).unwrap().remove(0);
    let mut ring = LocalRing::new();
    let mut co = client(&dir, "o.state");
    co.post_grant(&mut ring, c_id.x25519_pubkey(), g2).unwrap();
    co.post_grant(&mut ring, c_id.x25519_pubkey(), g1).unwrap();
    publish(&mut co, &mut o, &mut ring);
    let mut cc = client(&dir, "c.state");
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("pull");
    assert!(r.channel_changed, "{r:?}");
    assert_eq!(c.key_epoch(), 2);
}

/// Round 2, risk 4: a new client on a copy of the container.  The units the
/// partner held before F7 count as carried; a unit made here, which F7
/// brought to the partner only, is posted.
#[test]
fn catch_up_marks_units_partner_already_had() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    write(&mut a, "/x", &data(1, 20_000));
    write(&mut a, "/y", b"y");
    let mut store = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut store, STORE_ACCOUNT).unwrap();
    // B holds the same units (a copy), and one of its own.
    SyncEngine::sync(&mut b, &mut store, STORE_ACCOUNT).unwrap();
    write(&mut b, "/own", b"made on B");
    let mut ring = LocalRing::new();
    let mut cb = client(&dir, "b.state");
    let rep = cb.catch_up(&mut b, &mut store, &mut ring, None).expect("F7");
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    for path in ["/x", "/y"] {
        let u = b.uuid_for_path(path).unwrap();
        assert_eq!(cb.published_vv(&u), b.unit_vv(u).unwrap().as_ref(), "{path}: carried");
    }
    let own = b.uuid_for_path("/own").unwrap();
    assert_eq!(cb.published_vv(&own), None, "/own was news to the partner");
    let r = publish(&mut cb, &mut b, &mut ring);
    assert_eq!(r.posted, 1, "/own only");
    ring.last_change_of(own);
}

/// Round 3, N1: a block that does not open.  From a ring entry it is the
/// sender's: `BlockUnreadable`, the pull goes on and asks for F7.  From this
/// replica's own container (B copies a fragment of its primary into the
/// strain of A's concurrent version, and B's block is damaged on disk) it
/// is damage here: the pull ends with an error before the entry.
#[test]
fn own_unreadable_block_is_an_error() {
    let dir = TempDir::new().unwrap();
    let gcm = |name: &str, alias: u16| {
        let mut e = Engine::create_with_cipher(&dir.path().join(name), CIPHER_AES256_GCM).unwrap();
        e.set_local_alias(alias);
        e
    };
    let (mut a, mut b, mut c) = (gcm("a.sfs", 1), gcm("b.sfs", 2), gcm("c.sfs", 3));
    let (mut ca, mut cb, mut cc) = (client(&dir, "a.state"), client(&dir, "b.state"), client(&dir, "c.state"));
    let mut ring = LocalRing::new();
    let base = vec![1u8; 20_000];
    write(&mut a, "/f", &base);
    publish(&mut ca, &mut a, &mut ring);
    clean(&pull(&mut cb, &mut b, &mut ring), "B takes /f");

    // Foreign: a block of a ring entry, one ciphertext byte flipped.
    write(&mut a, "/g", &data(4, 9_000));
    publish(&mut ca, &mut a, &mut ring);
    let g = a.uuid_for_path("/g").unwrap();
    let (seq, mut entry) = ring.last_change_of(g);
    let EntryBody::Change { blocks, .. } = &mut entry.body else { unreachable!() };
    let (f0, v0) = (blocks[0].0, blocks[0].1);
    blocks[0].2[12] ^= 0xFF;
    ring.replace(seq, encode_entry(&entry));
    let r = pull(&mut cc, &mut c, &mut ring);
    assert!(
        r.skipped.contains(&Skipped {
            uuid: g,
            frag: Some(f0),
            version: Some(v0),
            reason: SkipReason::BlockUnreadable,
            refused_by_peer: false,
        }),
        "{:?}",
        r.skipped
    );
    assert!(r.needs_f7);
    assert_eq!(cc.cursor(), ring.head, "the pull went on");
    let r = pull(&mut cb, &mut b, &mut ring);
    assert!(!r.skipped.is_empty(), "B reports the damaged block of /g");
    assert!(r.skipped.iter().all(|s| s.uuid == g && s.reason == SkipReason::BlockUnreadable), "{:?}", r.skipped);
    assert_eq!(cb.cursor(), ring.head, "B passes over the damaged block of /g as well");

    // Own: A and B change fragment 0; B's block of fragment 1 is damaged.
    a.write("/f", 0, &[0xA1; 10]).unwrap();
    b.write("/f", 0, &[0xB1; 10]).unwrap();
    publish(&mut ca, &mut a, &mut ring);
    let rec = b.read_record_at(b.head_record_addr("/f").unwrap()).unwrap();
    let loc = rec.streams[StreamKind::Content as usize].as_ref().expect("content").frags[1].loc;
    let mut bytes = vec![0u8; loc.len as usize];
    b.backend().read_at(loc.addr, &mut bytes).unwrap();
    bytes[0] ^= 0xFF;
    b.debug_write_raw(loc.addr, &bytes).unwrap();
    let cursor = cb.cursor();
    match cb.pull(&mut b, &mut ring, None, 0, None) {
        Err(SyncError::Io(m)) => assert!(m.contains("does not open"), "{m}"),
        other => panic!("a block of this replica that does not open: {other:?}"),
    }
    assert_eq!(cb.cursor(), cursor, "the pull ends before the entry");
}

/// A store whose pull fails: `list_records` (step 3 of a round, after the
/// push) answers an error.  Everything else goes to `inner`.
struct FailPull<'a> {
    inner: &'a mut LocalTransport,
}

impl Transport for FailPull<'_> {
    fn have(&self, a: &str, u: Uuid) -> sfs_sync::Result<VersionVector> {
        self.inner.have(a, u)
    }
    fn list_units(&self, a: &str) -> sfs_sync::Result<Vec<(Uuid, VersionVector)>> {
        self.inner.list_units(a)
    }
    fn get_block(&self, a: &str, u: Uuid, f: u32, v: u64) -> sfs_sync::Result<Vec<u8>> {
        self.inner.get_block(a, u, f, v)
    }
    fn put_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.put_block(a, u, f, v, ct)
    }
    fn overwrite_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.overwrite_block(a, u, f, v, ct)
    }
    fn set_vv(&mut self, a: &str, u: Uuid, vv: VersionVector) -> sfs_sync::Result<()> {
        self.inner.set_vv(a, u, vv)
    }
    fn put_record(&mut self, a: &str, u: Uuid, vv: VersionVector, p: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.put_record(a, u, vv, p)
    }
    fn get_records(&self, a: &str, u: Uuid) -> sfs_sync::Result<Vec<Vec<u8>>> {
        self.inner.get_records(a, u)
    }
    fn list_records(&self, _a: &str) -> sfs_sync::Result<Vec<Uuid>> {
        Err(SyncError::Io("the pull fails".into()))
    }
}

/// Round 3, N2: B made `/local` and missed entries.  Its first catch_up
/// pushes `/local` to the partner, then the pull fails.  The pending set,
/// written before F7, survives a reopen; the second catch_up does not count
/// `/local` as carried although the partner holds it now, and publish
/// posts it.
#[test]
fn aborted_catch_up_does_not_hide_local_unit() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    write(&mut a, "/x", &data(1, 20_000));
    publish(&mut ca, &mut a, &mut ring);
    clean(&pull(&mut cb, &mut b, &mut ring), "B follows");
    write(&mut b, "/local", b"made on B");
    let local = b.uuid_for_path("/local").unwrap();
    ring.restart();
    assert!(pull(&mut cb, &mut b, &mut ring).needs_f7);
    let mut store = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut store, STORE_ACCOUNT).unwrap();

    match cb.catch_up(&mut b, &mut FailPull { inner: &mut store }, &mut ring, None) {
        Err(SyncError::Io(_)) => {}
        other => panic!("the F7 fails after the push: {other:?}"),
    }
    assert!(
        store.list_units(STORE_ACCOUNT).unwrap().iter().any(|(u, _)| *u == local),
        "the failed F7 pushed /local"
    );
    drop(cb);
    let mut cb = client(&dir, "b.state");
    assert!(cb.pending().contains(&local), "pending survives the reopen");

    let rep = cb.catch_up(&mut b, &mut store, &mut ring, None).expect("second F7");
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    assert_eq!(cb.published_vv(&local), None, "/local is not counted as carried");
    let r = publish(&mut cb, &mut b, &mut ring);
    assert_eq!(r.posted, 1, "/local only");
    ring.last_change_of(local);
    assert!(cb.pending().is_empty());
}

/// Round 3, N2: two catch_ups before a publish.  The second finds `/own` at
/// the partner (pushed by the first) and still does not count it as
/// carried; publish posts it and clears it from pending.
#[test]
fn second_catch_up_before_publish_keeps_pending() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    write(&mut a, "/x", &data(1, 20_000));
    let mut store = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut store, STORE_ACCOUNT).unwrap();
    SyncEngine::sync(&mut b, &mut store, STORE_ACCOUNT).unwrap();
    write(&mut b, "/own", b"made on B");
    let own = b.uuid_for_path("/own").unwrap();
    let x = b.uuid_for_path("/x").unwrap();
    let mut ring = LocalRing::new();
    let mut cb = client(&dir, "b.state");

    for round in 0..2 {
        let rep = cb.catch_up(&mut b, &mut store, &mut ring, None).expect("F7");
        assert_eq!(rep.skipped, Vec::<Skipped>::new(), "round {round}");
        assert!(cb.pending().contains(&own), "round {round}: /own pending");
        assert!(!cb.pending().contains(&x), "round {round}: the partner held /x");
        assert_eq!(cb.published_vv(&own), None, "round {round}: /own not carried");
    }
    let r = publish(&mut cb, &mut b, &mut ring);
    assert_eq!(r.posted, 1, "/own only");
    ring.last_change_of(own);
    assert!(cb.pending().is_empty());
}

/// K1: a pull's F7 need is kept in the state file until a catch_up
/// succeeds.  C pulls a kind-2 entry without store
/// (`BlocksDirectUnavailable`, `needs_f7`); after a reopen, and after a pull
/// that needs nothing more, `f7_needed` still holds.  The catch_up clears
/// it, also in the state file.
#[test]
fn f7_need_survives_restart() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut c = replica(&dir, "c.sfs", 3);
    let mut ca = client(&dir, "a.state");
    let mut ring = LocalRing::new();
    ring.direct_limit = 16 * 1024;
    let mut store = LocalTransport::new();
    let big = data(13, 300_000);
    write(&mut a, "/big", &big);
    let limit = ring.direct_limit;
    let r = ca.publish(&mut a, &mut ring, Some(&mut store), limit).expect("publish");
    assert_eq!(r.skipped, Vec::<PublishSkipped>::new());
    assert_eq!(r.direct, 1, "/big goes direct");
    let big_uuid = a.uuid_for_path("/big").unwrap();
    {
        let mut cc = client(&dir, "c.state");
        assert!(!cc.f7_needed(), "a new state");
        let r = cc.pull(&mut c, &mut ring, None, 0, None).expect("C pulls without store");
        assert!(r.needs_f7);
        assert_eq!(
            r.skipped,
            vec![Skipped {
                uuid: big_uuid,
                frag: None,
                version: None,
                reason: SkipReason::BlocksDirectUnavailable,
                refused_by_peer: false,
            }]
        );
        assert!(cc.f7_needed());
    }
    let mut cc = client(&dir, "c.state");
    assert!(cc.f7_needed(), "the need survives the reopen");
    let r = cc.pull(&mut c, &mut ring, None, 0, None).expect("nothing new");
    assert!(!r.needs_f7, "this pull needs nothing");
    assert!(cc.f7_needed(), "the need stays until F7");

    SyncEngine::sync(&mut a, &mut store, STORE_ACCOUNT).expect("A fills the store");
    let rep = cc.catch_up(&mut c, &mut store, &mut ring, None).expect("F7");
    assert_eq!(rep.outcome, SyncOutcome::Converged);
    assert!(!cc.f7_needed(), "F7 ran");
    assert_eq!(c.read("/big").unwrap(), big);
    drop(cc);
    assert!(!client(&dir, "c.state").f7_needed(), "cleared in the state file");
}

/// K2: owner O re-keys (M's grant and the Writer-Set in the old ring) and
/// moves to the new channel.  M, not yet at the new key epoch, posts `/m`
/// to the old ring; its state then holds `/m` at exactly M's version, but
/// of the old ring.  M applies the re-key, reads a gap on the new ring and
/// catches up against the new channel's reading client.  The stored version
/// of the old ring does not count: `/m`, which the reading client did not
/// hold, is pending, M posts it to the new ring, and O takes it there.
#[test]
fn rekey_change_posted_to_old_ring_reaches_new_ring() {
    const M_SEED: [u8; 32] = [0x44; 32];
    let dir = TempDir::new().unwrap();
    let (po, pm) = (dir.path().join("o.sfs"), dir.path().join("m.sfs"));
    let m_id = Identity::from_seed(&M_SEED);
    let gm;
    {
        let mut o = Engine::create_writerset_with_key(&po, OLD, OWNER).unwrap();
        o.set_local_alias(1);
        o.add_writer(m_id.signing_pubkey()).unwrap();
        write(&mut o, "/x", &data(8, 20_000));
        gm = o.grant_read(&m_id.x25519_pubkey()).unwrap();
    }
    std::fs::copy(&po, &pm).unwrap();
    let mut o = Engine::open_writerset_with_key(&po, OLD, OWNER).unwrap();
    o.set_local_alias(1);
    let mut m = Engine::open_with_grant_and_signing(&pm, &gm, &M_SEED).unwrap();
    m.set_local_alias(2);

    // Both follow the old ring.
    let mut old = LocalRing::new();
    let (mut co, mut cm) = (client(&dir, "o.state"), client(&dir, "m.state"));
    publish(&mut co, &mut o, &mut old);
    let r = cm.pull(&mut m, &mut old, None, 0, Some(&m_id)).expect("M follows");
    assert!(!r.needs_f7 && !r.channel_changed, "{r:?}");

    // O re-keys: M's grant, then the Writer-Set, in the old ring.
    let grants = o.revoke(&NEW, &[m_id.x25519_pubkey()], &[]).unwrap();
    for (pk, g) in grants {
        co.post_grant(&mut old, pk, g).unwrap();
    }
    publish(&mut co, &mut o, &mut old);

    // M, still at key epoch 0, posts a change to the old ring.
    write(&mut m, "/m", b"posted to the old ring");
    let mu = m.uuid_for_path("/m").unwrap();
    let r = cm.publish(&mut m, &mut old, None, u64::MAX).expect("M publishes");
    assert_eq!(r.skipped, Vec::<PublishSkipped>::new());
    assert!(cm.published_vv(&mu).is_some(), "the old ring took /m");

    // M applies the re-key; its channel changes.
    let r = cm.pull(&mut m, &mut old, None, 0, Some(&m_id)).expect("M pulls the re-key");
    assert!(r.channel_changed, "{r:?}");
    assert_eq!(m.key_epoch(), 1);
    assert_eq!(
        cm.published_vv(&mu),
        m.unit_vv(mu).unwrap().as_ref(),
        "M's state holds /m at M's version, from the old ring"
    );

    // The new channel: another ring, and its reading client.  O moves first.
    let mut new = LocalRing::new();
    new.restart();
    assert_ne!(new.ring_id, old.ring_id);
    let mut store = LocalTransport::new();
    let rep = co.catch_up(&mut o, &mut store, &mut new, None).expect("O's F7");
    assert_eq!(rep.outcome, SyncOutcome::Converged);
    publish(&mut co, &mut o, &mut new);

    // M: a gap on the new ring, F7 against the reading client.
    let r = cm.pull(&mut m, &mut new, None, 0, Some(&m_id)).expect("M pulls the new ring");
    assert!(r.needs_f7, "another ring id");
    let rep = cm.catch_up(&mut m, &mut store, &mut new, Some(&m_id)).expect("M's F7");
    assert_eq!(rep.outcome, SyncOutcome::Converged);
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    assert!(cm.pending().contains(&mu), "the new ring has not carried /m");
    assert_eq!(cm.published_vv(&mu), None, "no version of the old ring is kept");
    let r = cm.publish(&mut m, &mut new, None, u64::MAX).expect("M publishes to the new ring");
    assert_eq!(r.skipped, Vec::<PublishSkipped>::new());
    new.last_change_of(mu);
    assert!(cm.pending().is_empty());

    // O follows the new ring and takes /m.
    let r = co.pull(&mut o, &mut new, None, 0, None).expect("O pulls");
    assert_eq!(r.skipped, Vec::<Skipped>::new());
    assert_eq!(o.read("/m").unwrap(), b"posted to the old ring");
}

/// W2, the uuid: the entry of `/y` carries `/x`'s uuid outside its record.
/// B leaves it out as `RecordRejected` for the entry's uuid; the record (of
/// `/y`, valid) is imported, but its blocks are not taken from the entry
/// (they are fetched like any other's: here from nowhere,
/// `BlockUnavailable`), and `/y` does not count as carried.
///
/// W2, the version vector: B changed `/x`; an entry carries `/x`'s old
/// record with B's current version vector outside it.  B keeps its version
/// and does not count it as carried (the record's vector is the old one), so
/// B's publish posts its change.
#[test]
fn entry_with_foreign_outer_uuid_is_skipped() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    let x_data = data(5, 20_000);
    write(&mut a, "/x", &x_data);
    write(&mut a, "/y", b"y");
    publish(&mut ca, &mut a, &mut ring);
    let (x, y) = (a.uuid_for_path("/x").unwrap(), a.uuid_for_path("/y").unwrap());
    // /x's own entry, before another one names /x.
    let (_, x_entry) = ring.last_change_of(x);
    let (seq, mut entry) = ring.last_change_of(y);
    let EntryBody::Change { uuid, .. } = &mut entry.body else { unreachable!() };
    *uuid = x;
    ring.replace(seq, encode_entry(&entry));

    let r = pull(&mut cb, &mut b, &mut ring);
    assert!(
        r.skipped.contains(&Skipped { uuid: x, frag: None, version: None, reason: SkipReason::RecordRejected, refused_by_peer: false }),
        "{:?}",
        r.skipped
    );
    assert!(
        r.skipped.iter().any(|s| s.uuid == y && matches!(s.reason, SkipReason::BlockUnavailable { .. })),
        "{:?}",
        r.skipped
    );
    assert!(r.needs_f7, "a block of /y is missing");
    assert_eq!(r.applied, 1, "only /x's own entry");
    assert_eq!(cb.cursor(), ring.head);
    assert_eq!(b.read("/x").unwrap(), x_data);
    assert_eq!(cb.published_vv(&y), None, "/y is not carried");
    assert_eq!(cb.published_vv(&x), b.unit_vv(x).unwrap().as_ref(), "/x is carried");

    // B changes /x; an entry carries /x's old record under B's new vector.
    b.write("/x", 0, &[0xB2; 32]).unwrap();
    let b_vv = b.unit_vv(x).unwrap().expect("vv of /x");
    let EntryBody::Change { projection, .. } = x_entry.body else { unreachable!() };
    let forged = RingEntry {
        kind: EntryKind::Change,
        client_id: [0xEE; 16],
        body: EntryBody::Change { uuid: x, vv: b_vv.clone(), projection, blocks: Vec::new() },
    };
    ring.post(encode_entry(&forged)).unwrap();
    let r = pull(&mut cb, &mut b, &mut ring);
    assert!(!r.skipped.iter().any(|s| s.uuid == x), "{:?}", r.skipped);
    assert_eq!(b.unit_vv(x).unwrap().as_ref(), Some(&b_vv), "B keeps its version");
    assert_ne!(cb.published_vv(&x), Some(&b_vv), "not carried at the entry's vector");
    let r = cb.publish(&mut b, &mut ring, None, u64::MAX).expect("B publishes");
    assert!(r.posted >= 1, "B's change of /x goes out");
    let (_, last) = ring.last_change_of(x);
    assert_eq!(last.client_id, cb.client_id());
}

/// A store whose `put_writer_set` refuses every Writer-Set as a downgrade
/// (the reading client's 409).  Everything else goes to `inner`.
struct RefuseWriterSet<'a> {
    inner: &'a mut LocalTransport,
}

impl Transport for RefuseWriterSet<'_> {
    fn have(&self, a: &str, u: Uuid) -> sfs_sync::Result<VersionVector> {
        self.inner.have(a, u)
    }
    fn list_units(&self, a: &str) -> sfs_sync::Result<Vec<(Uuid, VersionVector)>> {
        self.inner.list_units(a)
    }
    fn get_block(&self, a: &str, u: Uuid, f: u32, v: u64) -> sfs_sync::Result<Vec<u8>> {
        self.inner.get_block(a, u, f, v)
    }
    fn get_blocks(&self, a: &str, keys: &[(Uuid, u32, u64)]) -> sfs_sync::Result<Vec<Option<Vec<u8>>>> {
        self.inner.get_blocks(a, keys)
    }
    fn put_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.put_block(a, u, f, v, ct)
    }
    fn overwrite_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.overwrite_block(a, u, f, v, ct)
    }
    fn set_vv(&mut self, a: &str, u: Uuid, vv: VersionVector) -> sfs_sync::Result<()> {
        self.inner.set_vv(a, u, vv)
    }
    fn put_record(&mut self, a: &str, u: Uuid, vv: VersionVector, p: Vec<u8>) -> sfs_sync::Result<()> {
        self.inner.put_record(a, u, vv, p)
    }
    fn get_records(&self, a: &str, u: Uuid) -> sfs_sync::Result<Vec<Vec<u8>>> {
        self.inner.get_records(a, u)
    }
    fn list_records(&self, a: &str) -> sfs_sync::Result<Vec<Uuid>> {
        self.inner.list_records(a)
    }
    fn put_writer_set(&mut self, _a: &str, _blob: Vec<u8>) -> sfs_sync::Result<()> {
        Err(SyncError::WriterSetDowngrade("refused by the test store".into()))
    }
    fn get_writer_set(&self, a: &str) -> sfs_sync::Result<Option<Vec<u8>>> {
        self.inner.get_writer_set(a)
    }
}

/// The partner of a sync round refuses the owner's Writer-Set (step
/// 0b).  The round reports it as `WriterSetRejected` with `refused_by_peer`
/// and goes on: the units reach the partner.  Before, the round ended with
/// the error.
#[test]
fn writer_set_refused_by_partner_is_skipped() {
    let dir = TempDir::new().unwrap();
    let (mut o, _c, _, _) = owner_and_member(&dir);
    let mut store = LocalTransport::new();
    let rep = SyncEngine::sync(&mut o, &mut RefuseWriterSet { inner: &mut store }, STORE_ACCOUNT)
        .expect("the round goes on");
    assert_eq!(rep.outcome, SyncOutcome::Converged);
    assert_eq!(
        rep.skipped,
        vec![Skipped { uuid: [0; 16], frag: None, version: None, reason: SkipReason::WriterSetRejected, refused_by_peer: true }]
    );
    let x = o.uuid_for_path("/x").unwrap();
    assert!(store.list_units(STORE_ACCOUNT).unwrap().iter().any(|(u, _)| *u == x), "/x reached the partner");
    assert_eq!(store.get_writer_set(STORE_ACCOUNT).unwrap(), None, "the partner kept no set");
}

/// N1: A's `/x` left the ring before B read it; then the reading client is
/// switched on.  B's F7 runs first, against the empty reading client, and
/// puts B's cursor on the head.  A's F7 fills the reading client; although
/// A's state says that this ring carried `/x`, A posts it again, and B takes
/// it.  A later F7 of A posts nothing more.
#[test]
fn change_reaches_replica_whose_f7_ran_before_the_reader_was_filled() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    let x = data(21, 20_000);
    write(&mut a, "/x", &x);
    publish(&mut ca, &mut a, &mut ring);
    let xu = a.uuid_for_path("/x").unwrap();
    assert!(ca.published_vv(&xu).is_some(), "the ring took /x");
    ring.evict_all();
    assert!(pull(&mut cb, &mut b, &mut ring).needs_f7, "B missed /x");

    let mut store = LocalTransport::new();
    ca.note_reader(Some([1; 16])).unwrap();
    cb.note_reader(Some([1; 16])).unwrap();
    // The switch is kept over a restart.
    drop(ca);
    let mut ca = client(&dir, "a.state");

    let rep = cb.catch_up(&mut b, &mut store, &mut ring, None).expect("B's F7");
    assert_eq!(rep.outcome, SyncOutcome::Converged);
    assert!(!cb.f7_needed());
    assert!(b.uuid_for_path("/x").is_err(), "the reading client was empty");

    let rep = ca.catch_up(&mut a, &mut store, &mut ring, None).expect("A's F7");
    assert_eq!(rep.outcome, SyncOutcome::Converged);
    assert!(ca.pending().contains(&xu), "/x is posted again");
    assert_eq!(ca.published_vv(&xu), None);
    let r = ca.publish(&mut a, &mut ring, Some(&mut store), u64::MAX).expect("A publishes");
    assert_eq!((r.posted, r.skipped.len()), (1, 0));

    let r = cb.pull(&mut b, &mut ring, Some(&store), 0, None).expect("B pulls");
    clean(&r, "B takes /x");
    assert_eq!(b.read("/x").unwrap(), x);

    // The reading client is filled: the stored versions count again.
    let rep = ca.catch_up(&mut a, &mut store, &mut ring, None).expect("A's second F7");
    assert_eq!(rep.outcome, SyncOutcome::Converged);
    assert!(ca.pending().is_empty());
    let r = ca.publish(&mut a, &mut ring, Some(&mut store), u64::MAX).expect("A publishes again");
    assert_eq!(r.posted, 0, "nothing new");
}

/// N1, the Writer-Set: O added a writer, and the kind-3 entry left the ring
/// before C read it.  C's F7 runs first (its own, older set goes to the
/// reading client).  O's F7 brings the current set there, and O posts it
/// again, so C takes it from the ring.
#[test]
fn writer_set_reaches_replica_whose_f7_ran_before_the_reader_was_filled() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _, _) = owner_and_member(&dir);
    let (mut co, mut cc) = (client(&dir, "o.state"), client(&dir, "c.state"));
    let mut ring = LocalRing::new();
    publish(&mut co, &mut o, &mut ring);
    let r = cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("C follows");
    clean(&r, "C follows");

    o.add_writer(Identity::from_seed(&[0x55; 32]).signing_pubkey()).unwrap();
    publish(&mut co, &mut o, &mut ring);
    let epoch = o.header().writer_set_epoch;
    assert_eq!(co.ws_epoch(), epoch, "the ring took the set");
    ring.evict_all();
    assert!(cc.pull(&mut c, &mut ring, None, 0, Some(&c_id)).expect("a gap").needs_f7);

    let mut store = LocalTransport::new();
    co.note_reader(Some([1; 16])).unwrap();
    cc.note_reader(Some([1; 16])).unwrap();
    cc.catch_up(&mut c, &mut store, &mut ring, Some(&c_id)).expect("C's F7");
    assert!(c.header().writer_set_epoch < epoch, "the reading client did not hold O's set");
    co.catch_up(&mut o, &mut store, &mut ring, None).expect("O's F7");
    let r = co.publish(&mut o, &mut ring, Some(&mut store), u64::MAX).expect("O publishes");
    assert_eq!(r.skipped, Vec::<PublishSkipped>::new());
    assert_eq!(ring.decoded()[0].kind, EntryKind::WriterSet, "the set is posted again, first");
    assert_eq!(co.ws_epoch(), epoch);

    let r = cc.pull(&mut c, &mut ring, Some(&store), 0, Some(&c_id)).expect("C pulls");
    clean(&r, "C takes the set");
    assert_eq!(c.header().writer_set_epoch, epoch);
}

/// A ring that reads the client's state file before every read.
struct StateSpy<'a> {
    inner: &'a mut LocalRing,
    state: std::path::PathBuf,
    /// `(cursor, f7_needed)` on disk at each read.
    seen: Vec<(u64, bool)>,
}

impl RingTransport for StateSpy<'_> {
    fn post(&mut self, entry: Vec<u8>) -> sfs_sync::Result<u64> {
        self.inner.post(entry)
    }
    fn read_from(&mut self, ring_id: Option<[u8; 16]>, from: u64, wait: u32) -> sfs_sync::Result<RingRead> {
        let on_disk = RingClient::open(&self.state)?;
        self.seen.push((on_disk.cursor(), on_disk.f7_needed()));
        self.inner.read_from(ring_id, from, wait)
    }
}

/// N2: an entry that does not decode needs F7.  The state saved with the
/// cursor behind that entry already holds the need: a crash before the next
/// read loses neither.
#[test]
fn f7_need_is_saved_with_the_cursor() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let mut ring = LocalRing::new();
    ring.per_read = 1;
    write(&mut a, "/x", b"first");
    publish(&mut ca, &mut a, &mut ring);
    write(&mut a, "/y", b"second");
    publish(&mut ca, &mut a, &mut ring);
    ring.replace(1, b"no ring entry".to_vec());

    let mut spy = StateSpy { inner: &mut ring, state: dir.path().join("b.state"), seen: Vec::new() };
    let r = cb.pull(&mut b, &mut spy, None, 0, None).expect("the pull goes on");
    assert!(r.needs_f7);
    assert_eq!(spy.seen[0], (0, false), "before the first read");
    assert_eq!(spy.seen[1], (1, true), "the cursor and the need are saved together");
}

/// Over the ring: the blocks of a unit whose name is taken here come
/// from its entry.  The cursor passes the entry, and without the reading
/// client nothing else brings them; before, they were dropped.
#[test]
fn a_unit_without_a_name_takes_its_blocks_from_the_entry() {
    let dir = TempDir::new().unwrap();
    let mut ring = LocalRing::new();
    let (mut a, mut b) = (replica(&dir, "a.sfs", 1), replica(&dir, "b.sfs", 2));
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));
    let from_a = data(3, 200_000);
    write(&mut a, "/n", &from_a);
    write(&mut b, "/n", b"n from B");
    let ua = a.uuid_for_path("/n").unwrap();
    publish(&mut ca, &mut a, &mut ring);

    let r = pull(&mut cb, &mut b, &mut ring);
    assert_eq!(
        r.skipped,
        vec![Skipped {
            uuid: ua,
            frag: None,
            version: None,
            reason: SkipReason::PathBound { path: "/n".into() },
            refused_by_peer: false,
        }]
    );
    ring.evict_all();
    b.resolve_name_conflict(ua, NameResolution::RenameTheirs("/n-from-a".into())).expect("resolve");
    assert_eq!(b.read("/n-from-a").expect("every block is here"), from_a);
}

// ── the engine shared with others ────────────────────────────────────────────

/// A ring that changes a unit of the replica while the first entry is posted,
/// as another thread does that shares the engine.
struct Meanwhile<'a> {
    ring: &'a mut LocalRing,
    engine: &'a Mutex<Engine>,
    change: Option<fn(&mut Engine)>,
}

impl RingTransport for Meanwhile<'_> {
    fn post(&mut self, entry: Vec<u8>) -> sfs_sync::Result<u64> {
        if let Some(change) = self.change.take() {
            // Not held while the ring is asked, or this would not return.
            change(&mut self.engine.lock().unwrap());
        }
        self.ring.post(entry)
    }

    fn read_from(&mut self, ring_id: Option<[u8; 16]>, from: u64, wait_secs: u32) -> sfs_sync::Result<RingRead> {
        drop(self.engine.lock().unwrap());
        self.ring.read_from(ring_id, from, wait_secs)
    }
}

/// While a round posts its first unit the others are written, renamed and
/// removed.  What goes out is what they are then, and the next round has
/// nothing left to send.
#[test]
fn a_unit_changed_during_the_round_goes_out_as_it_is_then() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    for path in ["/1", "/2", "/3", "/4"] {
        write(&mut a, path, b"before");
    }
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.ring"), client(&dir, "b.ring"));
    let mut ring = LocalRing::new();

    let shared = Mutex::new(a);
    let mut engine = &shared;
    let mut meanwhile = Meanwhile {
        ring: &mut ring,
        engine: &shared,
        change: Some(|e| {
            for path in ["/1", "/2", "/3", "/4"] {
                e.write(path, 0, b"after!").expect("write");
            }
            e.rename("/2", "/two").expect("rename");
            e.remove("/3").expect("remove");
        }),
    };
    let first = ca.publish(&mut engine, &mut meanwhile, None, u64::MAX).expect("publish");
    assert!(first.skipped.is_empty(), "{first:?}");
    ca.publish(&mut engine, &mut meanwhile, None, u64::MAX).expect("publish");
    let last = ca.publish(&mut engine, &mut meanwhile, None, u64::MAX).expect("publish");
    assert_eq!(last.posted, 0, "nothing left: {last:?}");

    clean(&pull(&mut cb, &mut b, &mut ring), "B");
    for path in ["/1", "/two", "/4"] {
        assert_eq!(b.read(path).expect(path), b"after!", "{path}");
    }
    assert!(b.read("/2").is_err() && b.read("/3").is_err());
}

/// An answer read elsewhere is taken by the next pull, once, and only where the
/// client still stands where it was asked for.
#[test]
fn an_answer_read_ahead_is_taken_where_it_fits() {
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (mut ca, mut cb) = (client(&dir, "a.ring"), client(&dir, "b.ring"));
    let mut ring = LocalRing::new();
    write(&mut a, "/1", b"one");
    publish(&mut ca, &mut a, &mut ring);

    let (at, from) = (cb.ring_id(), cb.cursor() + 1);
    let answer = ring.read_from(at, from, 0).expect("read");
    let held = std::mem::take(&mut ring.entries);
    cb.put_ahead(at, from, answer);
    // The ring itself has the entry no more: a question would be a gap.
    let r = cb.pull(&mut b, &mut ring, None, 0, None).expect("pull");
    assert_eq!((r.applied, b.read("/1").unwrap()), (1, b"one".to_vec()));
    ring.entries = held;

    // The answer for a place the client has left is dropped.
    write(&mut a, "/2", b"two");
    publish(&mut ca, &mut a, &mut ring);
    let stale = RingRead::Entries { ring_id: ring.ring_id, head: ring.head, entries: Vec::new() };
    cb.put_ahead(at, from, stale);
    clean(&pull(&mut cb, &mut b, &mut ring), "after a stale answer");
    assert_eq!(b.read("/2").unwrap(), b"two");
}


// ── F7 against another replica ───────────────────────────────────────────────

/// A replica: container and ring state.
struct Peer {
    engine: Engine,
    state: RingClient,
}

impl Peer {
    fn new(dir: &TempDir, name: &str, alias: u16) -> Peer {
        Peer { engine: replica(dir, &format!("{name}.sfs"), alias), state: client(dir, &format!("{name}.ring")) }
    }

    fn write(&mut self, path: &str, bytes: &[u8]) {
        write(&mut self.engine, path, bytes);
    }

    /// What it posts.
    fn publish(&mut self, ring: &mut LocalRing) -> u64 {
        publish(&mut self.state, &mut self.engine, ring).posted
    }

    fn pull(&mut self, ring: &mut LocalRing) -> PullReport {
        pull(&mut self.state, &mut self.engine, ring)
    }

    /// Pull and publish, as a round without a reading client does.
    fn round(&mut self, ring: &mut LocalRing) {
        self.pull(ring);
        self.publish(ring);
    }

    /// F7 against `other`.
    fn take(&mut self, other: &mut Peer) -> SyncReport {
        let mut near = Near { engine: &mut other.engine, state: &other.state, before_blocks: None };
        self.state.catch_up_from(&mut self.engine, &mut near, None).expect("F7 against a replica")
    }

    fn use_of(&self, other: &Peer) -> Option<u8> {
        self.state.use_of(&other.state.standing(), true)
    }

    fn has(&self, path: &str, bytes: &[u8], who: &str) {
        assert_eq!(self.engine.read(path).unwrap_or_else(|e| panic!("{who}: {path}: {e:?}")), bytes, "{who}: {path}");
    }
}

/// Another replica, asked in this process.
struct Near<'a> {
    engine: &'a mut Engine,
    state: &'a RingClient,
    /// Runs before the first question for blocks.
    before_blocks: Option<Box<dyn FnOnce() + 'a>>,
}

impl AskReplica for Near<'_> {
    fn ask(&mut self, question: &[u8]) -> sfs_sync::Result<Vec<u8>> {
        assert!(question.len() <= replica::MAX_QUESTION);
        if question[0] == 6 {
            if let Some(run) = self.before_blocks.take() {
                run();
            }
        }
        Ok(replica::answer(self.engine, self.state, question))
    }
}

/// What the rounds of all `peers` do until none helps another any more: F7 with
/// those that help, and a place at the ring when no other one has one.
fn meet(peers: &mut [Peer], ring: &mut LocalRing) {
    for _ in 0..peers.len() + 2 {
        let mut calm = true;
        for i in 0..peers.len() {
            let (left, rest) = peers.split_at_mut(i);
            let (own, right) = rest.split_first_mut().unwrap();
            own.pull(ring);
            let mut others: Vec<&mut Peer> = left.iter_mut().chain(right).collect();
            others.sort_by_key(|o| own.use_of(o));
            let mut taken = 0;
            for other in &mut others {
                if own.use_of(other).is_some() {
                    own.take(other);
                    taken += 1;
                }
            }
            if taken == others.len() {
                own.state.found(&mut own.engine).unwrap();
            }
            calm &= taken == 0 && own.publish(ring) == 0;
        }
        if calm {
            return;
        }
    }
    panic!("the replicas still ask each other");
}

/// `/big` is over the direct limit and there is no reading client: B takes it
/// from A, and with it A's place.  Nothing is posted again, and the ring goes on.
#[test]
fn a_change_sent_direct_comes_from_another_replica() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b) = (Peer::new(&dir, "a", 1), Peer::new(&dir, "b", 2));
    let mut ring = LocalRing::new();
    a.pull(&mut ring);
    a.write("/big", &data(1, 200_000));
    a.write("/gone", b"soon");
    a.engine.remove("/gone").unwrap();
    a.state.publish(&mut a.engine, &mut ring, None, 1024).expect("publish");
    a.pull(&mut ring);
    assert!(b.pull(&mut ring).needs_f7);
    assert!(b.engine.read("/big").is_err());

    assert_eq!((a.use_of(&b), b.use_of(&a)), (None, Some(0)));
    let report = b.take(&mut a);
    assert_eq!((report.outcome, report.skipped), (SyncOutcome::Converged, vec![]));
    b.has("/big", &data(1, 200_000), "B");
    assert_eq!(b.state.standing(), a.state.standing());
    assert!(!b.state.f7_needed());
    assert_eq!((a.use_of(&b), b.use_of(&a)), (None, None));
    assert_eq!(b.publish(&mut ring), 0, "the ring carries all of it");

    a.write("/big", &with(&data(1, 200_000), 5, b"later"));
    a.publish(&mut ring);
    clean(&b.pull(&mut ring), "B");
    b.has("/big", &with(&data(1, 200_000), 5, b"later"), "B");
}

/// B is behind entries the ring no longer has.  Off the ring it asks every
/// replica; the place comes from the one that has one.
#[test]
fn a_gap_is_filled_by_another_replica() {
    let dir = TempDir::new().unwrap();
    let (mut a, mut b) = (Peer::new(&dir, "a", 1), Peer::new(&dir, "b", 2));
    let mut ring = LocalRing::new();
    b.write("/b", b"not posted yet");
    for i in 0..5 {
        a.write(&format!("/{i}"), &[i]);
    }
    a.round(&mut ring);
    a.pull(&mut ring);
    ring.evict_all();
    assert!(b.pull(&mut ring).needs_f7);
    assert!(b.state.off_the_ring());

    assert_eq!(b.use_of(&a), Some(0));
    b.take(&mut a);
    assert!(!b.state.off_the_ring());
    assert_eq!(b.state.standing(), a.state.standing());
    assert_eq!(b.publish(&mut ring), 1, "/b");
    clean(&a.pull(&mut ring), "A");
    clean(&b.pull(&mut ring), "B");
    for i in 0..5 {
        b.has(&format!("/{i}"), &[i], "B");
    }
    a.has("/b", b"not posted yet", "A");
}

/// A posts more than the ring holds: its own entries, gone before it read them,
/// do not take it off the ring.  Those of another replica do.
#[test]
fn own_entries_do_not_take_a_replica_off_the_ring() {
    let dir = TempDir::new().unwrap();
    let mut ring = LocalRing::new();
    let (mut a, mut b) = (Peer::new(&dir, "a", 1), Peer::new(&dir, "b", 2));
    a.pull(&mut ring);
    b.pull(&mut ring);
    for i in 0..5 {
        a.write(&format!("/{i}"), &[i]);
    }
    a.publish(&mut ring);
    ring.evict_all();
    clean(&a.pull(&mut ring), "A");
    b.write("/b", b"b");
    b.publish(&mut ring);
    a.write("/5", b"5");
    a.publish(&mut ring);
    assert_eq!(a.state.cursor(), 5, "before the entry of B");
    ring.evict_all();
    assert!(a.pull(&mut ring).needs_f7);
}

/// After a restart of the relay nobody has a place at the new ring.  A takes in
/// what B holds, and takes one; B takes it from A.
#[test]
fn two_replicas_go_on_at_a_new_ring() {
    let dir = TempDir::new().unwrap();
    let mut peers = [Peer::new(&dir, "a", 1), Peer::new(&dir, "b", 2)];
    let mut ring = LocalRing::new();
    peers[0].write("/a", b"a");
    peers[0].round(&mut ring);
    peers[1].round(&mut ring);
    ring.restart();
    // Written while the relay was down.
    peers[0].write("/a2", b"a2");
    peers[1].write("/b2", b"b2");
    let [a, b] = &mut peers;
    a.pull(&mut ring);
    b.pull(&mut ring);
    assert_eq!((a.use_of(b), b.use_of(a)), (Some(2), Some(2)));
    a.take(b);
    assert!(a.state.off_the_ring(), "B has no place to give");
    a.state.found(&mut a.engine).unwrap();
    assert_eq!((a.use_of(b), b.use_of(a)), (None, Some(0)));
    assert_eq!(a.publish(&mut ring), 0, "B takes it with A's base");
    b.take(a);
    assert_eq!(b.state.standing(), a.state.standing());
    assert_eq!(b.publish(&mut ring), 0);
    for (who, peer) in [("A", &a), ("B", &b)] {
        for (path, bytes) in [("/a", "a"), ("/a2", "a2"), ("/b2", "b2")] {
            peer.has(path, bytes.as_bytes(), who);
        }
    }
    a.write("/later", b"later");
    a.publish(&mut ring);
    clean(&b.pull(&mut ring), "B");
    b.has("/later", b"later", "B");

    // Without a gap there is no place to take.
    let before = b.state.standing();
    b.state.found(&mut b.engine).unwrap();
    assert_eq!(b.state.standing(), before);
}

/// C posted `/c` to the old ring, and only P read it.  At the new ring C and P
/// meet, and Q and R, each pair on its own: when the four are together, Q and R
/// get `/c` as well.
#[test]
fn groups_that_met_apart_agree() {
    let dir = TempDir::new().unwrap();
    let mut ring = LocalRing::new();
    let mut left = [Peer::new(&dir, "c", 1), Peer::new(&dir, "p", 2)];
    let mut right = [Peer::new(&dir, "q", 3), Peer::new(&dir, "r", 4)];
    for peer in left.iter_mut().chain(&mut right) {
        peer.round(&mut ring);
    }
    left[0].write("/c", b"c");
    left[0].publish(&mut ring);
    left[1].pull(&mut ring);
    ring.restart();
    right[0].write("/q", b"q");
    meet(&mut left, &mut ring);
    meet(&mut right, &mut ring);
    assert!(right[1].engine.read("/c").is_err(), "nobody of the two had it");

    let mut all: Vec<Peer> = left.into_iter().chain(right).collect();
    meet(&mut all, &mut ring);
    for (i, peer) in all.iter_mut().enumerate() {
        peer.pull(&mut ring);
        peer.has("/c", b"c", &format!("replica {i}"));
        peer.has("/q", b"q", &format!("replica {i}"));
    }
    let bases: std::collections::HashSet<[u8; 16]> = all.iter().map(|p| p.state.standing().base).collect();
    assert_eq!(bases.len(), 1, "one base");
}

/// `/only` was posted by A, dropped by the ring and read by nobody when F took a
/// place at it.  A takes F's base, and posts `/only` again: F lacks it.
#[test]
fn what_the_ring_dropped_before_the_partners_base_goes_out_again() {
    let dir = TempDir::new().unwrap();
    let mut ring = LocalRing::new();
    let (mut a, mut f, mut g) = (Peer::new(&dir, "a", 1), Peer::new(&dir, "f", 2), Peer::new(&dir, "g", 3));
    a.write("/only", b"only");
    a.round(&mut ring);
    a.pull(&mut ring);
    ring.evict_all();
    f.write("/f", b"f");
    f.pull(&mut ring);
    g.pull(&mut ring);
    f.take(&mut g);
    f.state.found(&mut f.engine).unwrap();
    assert!(f.engine.read("/only").is_err());

    // As a single round does, which others cannot ask.
    assert_eq!(a.state.use_of(&f.state.standing(), false), Some(0));
    a.take(&mut f);
    assert_eq!(a.state.standing().base, f.state.standing().base);
    a.has("/f", b"f", "A");
    assert_eq!(a.publish(&mut ring), 1, "/only");
    clean(&f.pull(&mut ring), "F");
    f.has("/only", b"only", "F");
}

/// Of two bases the lower one wins, so that two replicas do not swap them.
#[test]
fn one_of_two_bases_wins() {
    let dir = TempDir::new().unwrap();
    let mut ring = LocalRing::new();
    let (mut a, mut b) = (Peer::new(&dir, "a", 1), Peer::new(&dir, "b", 2));
    a.round(&mut ring);
    b.round(&mut ring);
    let (sa, sb) = (a.state.standing(), b.state.standing());
    assert_ne!(sa.base, sb.base);
    let (low, high) = if sa.base < sb.base { (&mut a, &mut b) } else { (&mut b, &mut a) };
    assert_eq!((low.use_of(high), high.use_of(low)), (None, Some(0)));
    high.take(low);
    assert_eq!((low.use_of(high), high.use_of(low)), (None, None));
}

/// A has not posted `/x` when B takes it: B posts it, so that C gets it also when
/// A is gone.
#[test]
fn a_unit_the_partner_has_not_posted_goes_out() {
    let dir = TempDir::new().unwrap();
    let mut ring = LocalRing::new();
    let (mut a, mut b, mut c) = (Peer::new(&dir, "a", 1), Peer::new(&dir, "b", 2), Peer::new(&dir, "c", 3));
    a.write("/big", &data(3, 50_000));
    a.pull(&mut ring);
    a.state.publish(&mut a.engine, &mut ring, None, 1024).expect("publish");
    a.write("/x", b"x");
    assert!(b.pull(&mut ring).needs_f7);
    b.take(&mut a);
    drop(a);
    let x = b.engine.uuid_for_path("/x").unwrap();
    assert_eq!(b.state.open_units(&b.engine).unwrap(), vec![x]);
    assert_eq!(b.publish(&mut ring), 1);
    c.pull(&mut ring);
    c.has("/x", b"x", "C");
}

/// Two replicas of one base lack the same change: what the other one has does not
/// end the need, and the place stays.
#[test]
fn a_need_the_partner_has_too_stays() {
    let dir = TempDir::new().unwrap();
    let mut ring = LocalRing::new();
    let (mut a, mut b, mut q) = (Peer::new(&dir, "a", 1), Peer::new(&dir, "b", 2), Peer::new(&dir, "q", 3));
    for peer in [&mut a, &mut b, &mut q] {
        peer.round(&mut ring);
    }
    b.take(&mut a);
    q.write("/big", &data(3, 50_000));
    q.state.publish(&mut q.engine, &mut ring, None, 1024).expect("publish");
    a.write("/a", b"a");
    a.publish(&mut ring);
    assert!(a.pull(&mut ring).needs_f7 && b.pull(&mut ring).needs_f7);
    assert_eq!((a.use_of(&b), a.use_of(&q)), (Some(1), Some(0)));
    let place = a.state.standing();
    a.take(&mut b);
    assert_eq!(a.state.standing(), place);
    assert!(a.engine.read("/big").is_err());
    q.pull(&mut ring);
    a.take(&mut q);
    a.has("/big", &data(3, 50_000), "A");
    assert!(!a.state.f7_needed());
    assert_eq!(b.use_of(&a), Some(0), "B gets it from A now");
    b.take(&mut a);
    b.has("/big", &data(3, 50_000), "B");
}

/// `/u` is written here between the record and the blocks of the partner's
/// version: the write stays, and the block that nobody needs any more is not
/// taken.
#[test]
fn a_write_during_the_f7_stays() {
    let dir = TempDir::new().unwrap();
    let mut ring = LocalRing::new();
    let (mut a, mut b) = (Peer::new(&dir, "a", 1), Peer::new(&dir, "b", 2));
    a.write("/u", &data(1, 3000));
    a.write("/v", &data(2, 300_000));
    a.round(&mut ring);
    a.pull(&mut ring);
    ring.evict_all();
    b.pull(&mut ring);

    let shared = Mutex::new(b.engine);
    let mut near = Near {
        engine: &mut a.engine,
        state: &a.state,
        before_blocks: Some(Box::new(|| {
            // Not held while the partner is asked, or this would not return.
            shared.lock().unwrap().write("/u", 0, &data(9, 3000)).expect("a write of the whole unit");
        })),
    };
    let report = b.state.catch_up_from(&mut &shared, &mut near, None).expect("F7");
    drop(near);
    assert_eq!(report.skipped, vec![]);
    b.engine = shared.into_inner().unwrap();
    b.has("/u", &data(9, 3000), "B");
    b.has("/v", &data(2, 300_000), "B");
    assert!(!b.state.f7_needed());
    assert_eq!(b.publish(&mut ring), 1, "/u");
    clean(&a.pull(&mut ring), "A");
    assert_eq!(strains(&a.engine, "/u", "A"), (false, vec![data(9, 3000)]));
}

/// The partner's container was re-keyed.  Without an identity nothing changes and
/// the need stays; with it the re-key is applied from the partner's grant.
#[test]
fn a_rekey_met_at_another_replica() {
    let dir = TempDir::new().unwrap();
    let c_id = Identity::from_seed(&C_SEED);
    let (mut o, mut c, _pc, _grant) = owner_and_member(&dir);
    for (pk, grant) in o.revoke(&NEW, &[c_id.x25519_pubkey()], &[]).unwrap() {
        // The owner keeps the grants in the container.
        EngineTransport::new(&mut o, STORE_ACCOUNT).unwrap().put_key_grant(STORE_ACCOUNT, &pk, grant).unwrap();
    }
    write(&mut o, "/after", b"after");
    let co = client(&dir, "o.ring");
    let mut cc = client(&dir, "c.ring");
    let before = cc.standing();
    let report = cc
        .catch_up_from(&mut c, &mut Near { engine: &mut o, state: &co, before_blocks: None }, None)
        .expect("F7 without an identity");
    assert!(matches!(report.outcome, SyncOutcome::RekeyPending | SyncOutcome::Revoked), "{report:?}");
    assert_eq!((c.key_epoch(), cc.standing()), (0, before));
    assert!(c.read("/after").is_err());

    let report = cc
        .catch_up_from(&mut c, &mut Near { engine: &mut o, state: &co, before_blocks: None }, Some(&c_id))
        .expect("F7 with one");
    assert_eq!((report.outcome, c.key_epoch()), (SyncOutcome::RekeyApplied, 1));
    assert_eq!(c.read("/after").unwrap(), b"after");
}

/// A question that does not decode is answered with an error, not a panic, and
/// one for what is not there with that.
#[test]
fn questions_are_answered_strictly() {
    let dir = TempDir::new().unwrap();
    let mut a = Peer::new(&dir, "a", 1);
    a.write("/x", b"x");
    let mut ask = |question: &[u8]| replica::answer(&mut a.engine, &a.state, question);
    for bad in [&[][..], &[0], &[9], &[1, 0], &[4, 1], &[5, 1, 0, 0, 0], &[6, 255, 255, 255, 255]] {
        assert_eq!(ask(bad)[0], 1, "{bad:?}");
    }
    let unknown = [&[5, 1, 0, 0, 0][..], &[7; 16]].concat();
    assert_eq!(ask(&unknown), [0, 0, 0, 0, 0], "no record");
    let unknown = [&[6, 1, 0, 0, 0][..], &[7; 28]].concat();
    assert_eq!(ask(&unknown), [0, 0], "no block");
}
