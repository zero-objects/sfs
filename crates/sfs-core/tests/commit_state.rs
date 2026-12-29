//! A commit, `history` and `checkout` name one state of a unit, also when
//! several replicas write it.

use sfs_core::version::store::Engine;

const KEY: [u8; 32] = [0x5c; 32];
const FRAG: usize = 16 * 1024;

fn replica(alias: u16) -> Engine {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.set_local_alias(alias);
    e
}

/// Four fragments of 16 KiB.
fn content(seed: u8) -> Vec<u8> {
    (0..4 * FRAG).map(|i| seed ^ (i % 251) as u8).collect()
}

/// Takes `path` over from `from`, with every block the record `to` then has
/// names (a merge keeps its own fragment where that one is newer).
fn pull(from: &Engine, to: &mut Engine, path: &str) {
    let uuid = to.import_record(&from.export_record(path.as_bytes()).unwrap()).unwrap();
    let st = from.unit_sync_state(uuid).unwrap().unwrap();
    let last = st.frag_versions.len() - 1;
    let named = to.unit_sync_state(uuid).unwrap().unwrap().frag_versions;
    for (f, &v) in st.frag_versions.iter().enumerate().filter(|&(f, &v)| v != 0 && named.get(f) == Some(&v)) {
        let (ct, suite) = from.export_block(uuid, f as u32, v).unwrap();
        let len = if f == last { st.last_frag_length } else { 1 << st.fragsize_exp };
        to.import_block(uuid, f as u32, v, &ct, len, suite).unwrap();
    }
}

/// `history` lists every state once, newest first, and `checkout` of each
/// version gives its content.
fn check_history(e: &Engine, path: &str, states: &[(u64, Vec<u8>)]) {
    let versions = e.history(path).unwrap();
    assert!(versions.windows(2).all(|w| w[0] > w[1]), "{versions:x?}");
    for (v, want) in states {
        assert!(versions.contains(v), "{v:#x} in {versions:x?}");
        assert!(e.checkout(path, *v).unwrap() == *want, "version {v:#x}");
    }
}

fn state(e: &Engine, path: &str) -> (u64, Vec<u8>) {
    (e.history(path).unwrap()[0], e.read(path).unwrap())
}

/// The first write of a replica to a unit another one wrote often: its
/// version was lower than the ones it replaced.
#[test]
fn replicas_that_write_in_turn() {
    let (mut a, mut b) = (replica(1), replica(2));
    a.create_unit("/f").unwrap();
    for i in 0..5 {
        a.write("/f", 0, &content(i)).unwrap();
    }
    pull(&a, &mut b, "/f");
    let (mut commits, mut states) = (Vec::new(), Vec::new());
    for turn in 0..6u8 {
        let e = if turn % 2 == 0 { &mut b } else { &mut a };
        e.write("/f", FRAG as u64 * u64::from(turn % 4), &[turn; 100]).unwrap();
        if turn % 2 == 0 {
            commits.push((b.commit(&["/f"], "turn", "").unwrap(), b.read("/f").unwrap()));
            states.push(state(&b, "/f"));
            pull(&b, &mut a, "/f");
        } else {
            pull(&a, &mut b, "/f");
        }
        assert!(a.read("/f").unwrap() == b.read("/f").unwrap());
    }
    let check = |e: &Engine| {
        for (id, want) in &commits {
            assert!(e.read_at_commit(*id, "/f").unwrap() == *want);
        }
        check_history(e, "/f", &states);
    };
    check(&b);
    b.rotate_root_key(&[0x5d; 32]).unwrap();
    for (id, want) in &commits {
        assert!(b.read_at_commit(*id, "/f").unwrap() == *want, "after a re-key");
    }
}

/// A merge combines the fragments of both sides.  Its highest fragment
/// version can be the one of the local state before it: a read at a commit of
/// that state returned the merge, and `commit_scope` took the merge for
/// unchanged and did not keep it.
#[test]
fn a_merge_is_a_state_of_its_own() {
    for more_on_b in [false, true] {
        let (mut a, mut b) = (replica(1), replica(2));
        a.create_unit("/f").unwrap();
        a.write("/f", 0, &content(1)).unwrap();
        pull(&a, &mut b, "/f");
        a.write("/f", 0, &[0xa1; 100]).unwrap();
        for i in 0..if more_on_b { 3 } else { 1 } {
            b.write("/f", 2 * FRAG as u64, &[0xb0 + i; 100]).unwrap();
        }
        let mut commits = Vec::new();
        let mut states = Vec::new();
        for e in [&mut a, &mut b] {
            let id = e.commit_scope(&["/"], "before", "").unwrap().expect("a commit");
            commits.push((id, e.read("/f").unwrap()));
            states.push(state(e, "/f"));
        }
        let old_b = commits[1].1.clone();
        pull(&a, &mut b, "/f");
        let merged = b.read("/f").unwrap();
        assert!(merged[..100] == [0xa1; 100] && merged[2 * FRAG..2 * FRAG + 100] == old_b[2 * FRAG..2 * FRAG + 100]);
        assert!(b.read_at_commit(commits[1].0, "/f").unwrap() == old_b, "more on b: {more_on_b}");
        let id = b.commit_scope(&["/"], "merged", "").unwrap().expect("the merge is a change");
        states.push(state(&b, "/f"));
        assert!(b.commit_scope(&["/"], "again", "").unwrap().is_none(), "nothing changed since");
        b.write("/f", 0, &content(9)).unwrap();
        assert!(b.read_at_commit(id, "/f").unwrap() == merged);
        assert!(b.read_at_commit(commits[1].0, "/f").unwrap() == old_b);
        check_history(&b, "/f", &states[1..]);
    }
}

/// A hole that is written after the commit is no longer what the commit has.
#[test]
fn a_hole_written_after_the_commit() {
    let (mut a, mut b) = (replica(1), replica(2));
    a.create_unit("/f").unwrap();
    a.write("/f", 0, &content(3)[..FRAG]).unwrap();
    a.extend("/f", 6 * FRAG as u64).unwrap();
    pull(&a, &mut b, "/f");
    let sparse = b.read("/f").unwrap();
    let id = b.commit(&["/f"], "sparse", "").unwrap();
    let keep = a.commit(&["/f"], "sparse", "").unwrap();
    a.write_raw_key(b"/f", 2 * FRAG as u64, &[0xcc; 100]).unwrap();
    assert!(a.read("/f").unwrap() != sparse);
    pull(&a, &mut b, "/f");
    assert!(a.read("/f").unwrap() == b.read("/f").unwrap());
    assert!(a.read_at_commit(keep, "/f").unwrap() == sparse, "written here");
    assert!(b.read_at_commit(id, "/f").unwrap() == sparse, "taken over by the sync");
}
