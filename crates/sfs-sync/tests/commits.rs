//! Commits reach the other replicas: over a store, a live engine and in a
//! container with writers and readers.

use sfs_core::version::store::{Engine, GcOptions};
use sfs_core::{inspect, Error};
use sfs_sync::{EngineTransport, LocalTransport, SyncEngine};

const ACCOUNT: &str = "acct";
const KEY: [u8; 32] = [0x6c; 32];
const FRAG: usize = 16 * 1024;

fn engine(alias: u16) -> Engine {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.set_local_alias(alias);
    e
}

fn sync(e: &mut Engine, t: &mut LocalTransport) {
    let r = SyncEngine::sync(e, t, ACCOUNT).unwrap();
    assert_eq!(r.skipped, [], "nothing is left out");
}

fn put(e: &mut Engine, path: &str, data: &[u8]) {
    if e.read(path).is_err() {
        e.create_unit(path).unwrap();
    }
    e.truncate(path, 0).unwrap();
    e.write(path, 0, data).unwrap();
}

fn commit(e: &mut Engine, title: &str) -> [u8; 16] {
    e.commit_scope(&["/"], title, "").unwrap().expect("something changed")
}

fn titles(e: &Engine) -> Vec<String> {
    let l = inspect::commits(e).unwrap();
    assert!(l.unreadable.is_empty(), "{:?}", l.unreadable);
    let mut t: Vec<String> = l.items.into_iter().map(|c| c.title).collect();
    t.sort();
    t
}

fn content(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed ^ (i % 251) as u8).collect()
}

#[test]
fn a_replica_gets_the_history_and_goes_on() {
    let (mut a, mut b, mut t) = (engine(1), engine(2), LocalTransport::new());
    put(&mut a, "/d/same", b"same");
    put(&mut a, "/d/changes", b"first");
    a.mkdir("/empty").unwrap();
    let c1 = commit(&mut a, "one");
    put(&mut a, "/d/changes", b"second");
    // A message longer than a fragment: the parents are not in the first one.
    let long = "x".repeat(3 * FRAG);
    let c2 = a.commit_scope(&["/"], "two", &long).unwrap().unwrap();
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);

    assert_eq!(b.commit_heads().unwrap(), [c2]);
    assert_eq!(titles(&b), ["one", "two"]);
    assert_eq!(b.load_commit(c2).unwrap(), a.load_commit(c2).unwrap());
    assert_eq!(b.list("/").unwrap(), a.list("/").unwrap(), "a commit has no path");
    assert_eq!(b.commit_scope(&["/"], "nothing", "").unwrap(), None, "B is at the commit");

    // What a commit names stays on B after it changed there.
    put(&mut b, "/d/changes", b"third");
    put(&mut b, "/d/same", b"other");
    b.gc(1_800_000_000, &GcOptions::default()).unwrap();
    for (c, path, want) in [(c2, "/d/changes", b"second" as &[u8]), (c2, "/d/same", b"same"), (c1, "/d/same", b"same")] {
        assert_eq!(b.read_at_commit(c, path).unwrap(), want, "{path}");
        assert_eq!(a.read_at_commit(c, path).unwrap(), want, "{path}");
    }
    // The state before the last one never came to B.
    assert!(matches!(b.read_at_commit(c1, "/d/changes"), Err(Error::NotFound(_))));

    // B goes on from there, and A follows.
    let c3 = commit(&mut b, "three");
    assert_eq!(b.load_commit(c3).unwrap().parents, [c2]);
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert_eq!(a.commit_heads().unwrap(), [c3]);
    assert_eq!(titles(&a), ["one", "three", "two"]);
    assert_eq!(a.read_at_commit(c3, "/d/changes").unwrap(), b"third");
    assert_eq!(a.read_at_commit(c1, "/d/changes").unwrap(), b"first");
    assert_eq!(a.commit_scope(&["/"], "nothing", "").unwrap(), None);
    put(&mut a, "/d/new", b"new");
    let c4 = commit(&mut a, "four");
    let entries = a.commit_entries(c4).unwrap();
    assert_eq!(entries.len(), a.list("/").unwrap().len());
    assert_eq!(a.read_at_commit(c4, "/d/changes").unwrap(), b"third");
}

#[test]
fn two_histories_meet_in_the_next_commit() {
    let (mut a, mut b, mut c, mut t) = (engine(1), engine(2), engine(3), LocalTransport::new());
    put(&mut a, "/base", b"base");
    let base = commit(&mut a, "base");
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    put(&mut a, "/a", b"from a");
    put(&mut b, "/b", b"from b");
    let (ca, cb) = (commit(&mut a, "a"), commit(&mut b, "b"));
    for _ in 0..2 {
        sync(&mut a, &mut t);
        sync(&mut b, &mut t);
    }
    // Each stays on its own commit and knows the other one.
    assert_eq!(a.commit_heads().unwrap(), [ca, cb]);
    assert_eq!(b.commit_heads().unwrap(), [cb, ca]);
    assert_eq!((titles(&a), titles(&b)), (vec!["a".into(), "b".into(), "base".into()], titles(&a)));
    assert_eq!(b.read_at_commit(ca, "/a").unwrap(), b"from a");
    // One that comes new takes the greater uuid.
    sync(&mut c, &mut t);
    assert_eq!(c.commit_heads().unwrap(), [ca.max(cb), ca.min(cb)]);

    let m = commit(&mut b, "both");
    assert_eq!(b.load_commit(m).unwrap().parents, [cb, ca]);
    assert_eq!(b.commit_heads().unwrap(), [m]);
    sync(&mut b, &mut t);
    for e in [&mut a, &mut c] {
        sync(e, &mut t);
        assert_eq!(e.commit_heads().unwrap(), [m]);
        assert_eq!(e.commit_scope(&["/"], "nothing", "").unwrap(), None);
        for (commit, path, want) in [(m, "/a", b"from a" as &[u8]), (m, "/b", b"from b"), (base, "/base", b"base")] {
            assert_eq!(e.read_at_commit(commit, path).unwrap(), want);
        }
    }
}

/// The highest version alone does not name a state: B merges A's change with
/// one of its own that has a lower version.
#[test]
fn a_merged_state_is_not_taken_for_the_committed_one() {
    let (mut a, mut b, mut t) = (engine(1), engine(2), LocalTransport::new());
    put(&mut a, "/f", &content(1, 4 * FRAG));
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    b.write("/f", 3 * FRAG as u64, b"by b").unwrap();
    for i in 0..5u8 {
        a.write("/f", 0, &[b'0' + i; 4]).unwrap();
    }
    let committed = a.read("/f").unwrap();
    let c = commit(&mut a, "a's state");
    sync(&mut a, &mut t);
    sync(&mut b, &mut t);
    let merged = b.read("/f").unwrap();
    assert!(merged != committed && merged[..4] == committed[..4]);
    assert_eq!(b.commit_heads().unwrap(), [c]);
    assert!(matches!(b.read_at_commit(c, "/f"), Err(Error::NotFound(_))), "B never had that state");
    sync(&mut b, &mut t);
    sync(&mut a, &mut t);
    assert!(a.read("/f").unwrap() == merged);
    assert!(a.read_at_commit(c, "/f").unwrap() == committed);
}

/// Without a store: the peer that is written to has no round of its own.
#[test]
fn a_live_peer_takes_commits_in() {
    let (mut a, mut b) = (engine(1), engine(2));
    put(&mut a, "/f", b"one");
    let c1 = commit(&mut a, "one");
    let round = |a: &mut Engine, b: &mut Engine| {
        let r = SyncEngine::sync(a, &mut EngineTransport::new(b, ACCOUNT).unwrap(), ACCOUNT).unwrap();
        assert_eq!(r.skipped, []);
    };
    round(&mut a, &mut b);
    assert_eq!(b.commit_heads().unwrap(), [c1]);
    assert_eq!(b.commit_scope(&["/"], "nothing", "").unwrap(), None);
    put(&mut b, "/f", b"two");
    let c2 = commit(&mut b, "two");
    round(&mut a, &mut b);
    assert_eq!(a.commit_heads().unwrap(), [c2]);
    for (e, name) in [(&a, "a"), (&b, "b")] {
        assert_eq!(e.read_at_commit(c1, "/f").unwrap(), b"one", "{name}");
        assert_eq!(e.read_at_commit(c2, "/f").unwrap(), b"two", "{name}");
    }
}

/// Signed records: a reader follows the writers' HEAD and signs nothing.
#[test]
fn a_reader_follows_the_writers() {
    let dir = tempfile::tempdir().unwrap();
    let (pa, pr) = (dir.path().join("a.sfs"), dir.path().join("r.sfs"));
    let mut a = Engine::create_writerset_with_key(&pa, KEY, [0x61; 32]).unwrap();
    std::fs::copy(&pa, &pr).unwrap();
    a.set_local_alias(1);
    let mut t = LocalTransport::new();
    put(&mut a, "/f", b"one");
    let c1 = commit(&mut a, "one");
    sync(&mut a, &mut t);
    let mut r = Engine::open_with_key(&pr, KEY).unwrap();
    r.set_local_alias(2);
    sync(&mut r, &mut t);
    assert_eq!(r.commit_heads().unwrap(), [c1]);
    put(&mut a, "/f", b"two");
    let c2 = commit(&mut a, "two");
    sync(&mut a, &mut t);
    sync(&mut r, &mut t);
    drop(r);
    let mut r = Engine::open_with_key(&pr, KEY).unwrap();
    r.set_local_alias(2);
    assert_eq!(r.commit_heads().unwrap(), [c2]);
    assert_eq!(titles(&r), ["one", "two"]);
    assert_eq!(r.read_at_commit(c1, "/f").unwrap(), b"one");
    assert_eq!(r.read_at_commit(c2, "/f").unwrap(), b"two");
    // Rounds without news write nothing.
    sync(&mut r, &mut t);
    let seq = r.header().commit_seq;
    sync(&mut r, &mut t);
    assert_eq!(r.header().commit_seq, seq);
}

/// Many commits in one round, and a round that ends before their blocks: the
/// next one takes them in.
#[test]
fn an_interrupted_round_is_made_up_for() {
    let (mut a, mut b, mut t) = (engine(1), engine(2), LocalTransport::new());
    let mut last = [0; 16];
    for i in 0..40 {
        put(&mut a, &format!("/f{}", i % 7), format!("state {i}").as_bytes());
        last = commit(&mut a, &format!("c{i:02}"));
    }
    sync(&mut a, &mut t);
    // Only the records.
    b.begin_batch();
    for unit in a.sync_manifest().unwrap() {
        b.import_record(&a.export_record(&unit.key).unwrap()).unwrap();
    }
    b.commit_batch().unwrap();
    b.finish_import_round().unwrap();
    assert!(!b.settle_commits().unwrap(), "no commit is complete");
    assert!(b.commit_heads().unwrap().is_empty());
    sync(&mut b, &mut t);
    assert_eq!(b.commit_heads().unwrap(), [last]);
    assert_eq!(titles(&b).len(), 40);
    for i in 0..7 {
        let p = format!("/f{i}");
        assert_eq!(b.read_at_commit(last, &p).unwrap(), a.read_at_commit(last, &p).unwrap());
    }
    let report = sfs_core::fsck::check(&b);
    assert!(report.ok, "{report:?}");
}
