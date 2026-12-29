//! A commit inside a write batch keeps its versions readable when the batch
//! overwrites them again.
//!
//! The first overwrite of a fragment in a batch saves the committed version
//! in the tail and marks the fragment, so later overwrites in the same batch
//! do not copy uncommitted values.  A commit made inside the batch pins the
//! current, uncommitted version; before the fix the next overwrite skipped
//! the copy because the fragment was marked, and `read_at_commit` of that
//! commit failed for good ("superseded fragment … not found in tail").

use sfs_core::version::store::Engine;

const KEY: [u8; 32] = [0x39; 32];

fn scenario(commit_before_batch: bool, same_footprint: bool) {
    let what = format!("commit before batch {commit_before_batch}, same footprint {same_footprint}");
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit("/a").unwrap();
    e.write("/a", 0, &[1u8; 9000]).unwrap();
    let c0 = commit_before_batch.then(|| e.commit(&["/a"], "c0", "").unwrap());
    e.begin_batch();
    e.write("/a", 0, &[2u8; 9000]).unwrap();
    let c1 = e.commit(&["/a"], "c1", "").unwrap();
    if same_footprint {
        e.write("/a", 100, &[3u8; 50]).unwrap();
    } else {
        e.write("/a", 8990, &[3u8; 70_000]).unwrap();
    }
    let c2 = e.commit(&["/a"], "c2", "").unwrap();
    e.write("/a", 0, &[4u8; 10]).unwrap();
    let want2 = {
        let mut v = vec![2u8; 9000];
        if same_footprint {
            v[100..150].fill(3);
        } else {
            v.truncate(8990);
            v.extend_from_slice(&[3u8; 70_000]);
        }
        v
    };
    let check = |e: &Engine, when: &str| {
        if let Some(c0) = c0 {
            assert_eq!(e.read_at_commit(c0, "/a").unwrap(), vec![1u8; 9000], "{what}, {when}: c0");
        }
        assert_eq!(e.read_at_commit(c1, "/a").unwrap(), vec![2u8; 9000], "{what}, {when}: c1");
        assert_eq!(e.read_at_commit(c2, "/a").unwrap(), want2, "{what}, {when}: c2");
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}, {when}: layout");
    };
    check(&e, "in the batch");
    e.commit_batch().unwrap();
    check(&e, "after the batch");
    let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    check(&r, "after reopen");
}

#[test]
fn commit_inside_a_batch_keeps_its_history() {
    for commit_before_batch in [false, true] {
        for same_footprint in [true, false] {
            scenario(commit_before_batch, same_footprint);
        }
    }
}
