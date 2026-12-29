//! A replica that cannot sign (WriterSet, opened with the root key alone)
//! takes the concurrent changes of two writers.
//!
//! Merging them is a new state and needs a signature.  The import tried to
//! sign it, failed, and ended this and every later sync round.  The replica
//! keeps the writers' records as they signed them until a writer's merge
//! arrives.

use std::path::Path;

use sfs_core::crypto::keypair_from_seed;
use sfs_core::version::store::{Engine, NameConflictKind};

const ROOT: [u8; 32] = [0x6a; 32];
const A: [u8; 32] = [0x61; 32];
const B: [u8; 32] = [0x62; 32];
const LEN: usize = 300_000;

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(11) ^ (i >> 10) as u8).collect()
}

/// Writers A and B and the reader R, all with `/f` and the directory `/d`.
fn trio(dir: &Path) -> (Engine, Engine, Engine) {
    let (pa, pb, pr) = (dir.join("a.sfs"), dir.join("b.sfs"), dir.join("r.sfs"));
    {
        let mut a = Engine::create_writerset_with_key(&pa, ROOT, A).unwrap();
        a.set_local_alias(1);
        a.add_writer(keypair_from_seed(&B).0).unwrap();
        a.create_unit_with_meta("/f", b"meta").unwrap();
        a.write("/f", 0, &bytes(1, LEN)).unwrap();
        a.mkdir("/d").unwrap();
        a.write_meta("/d", b"dir").unwrap();
    }
    std::fs::copy(&pa, &pb).unwrap();
    std::fs::copy(&pa, &pr).unwrap();
    let mut a = Engine::open_writerset_with_key(&pa, ROOT, A).unwrap();
    let mut b = Engine::open_writerset_with_key(&pb, ROOT, B).unwrap();
    let mut r = Engine::open_with_key(&pr, ROOT).unwrap();
    a.set_local_alias(1);
    b.set_local_alias(2);
    r.set_local_alias(3);
    assert!(r.write("/f", 0, b"x").is_err(), "the reader cannot write");
    (a, b, r)
}

/// Imports the record at `key` and every block a head in `to` lacks.
fn pull(from: &Engine, to: &mut Engine, key: &str) {
    let rec = from.export_record(key.as_bytes()).unwrap();
    let uuid = to.import_record(&rec).unwrap_or_else(|e| panic!("import {key}: {e:?}"));
    for s in to.unit_strains_of(uuid).unwrap().unwrap() {
        for (f, &version) in s.frag_versions.iter().enumerate() {
            if version == 0 || s.present[f] {
                continue;
            }
            let Ok((ct, suite)) = from.export_block(uuid, f as u32, version) else { continue };
            let len = if f + 1 == s.frag_versions.len() { s.last_frag_length } else { 1 << s.fragsize_exp };
            to.import_block(uuid, f as u32, version, &ct, len, suite).unwrap();
        }
    }
}

#[test]
fn concurrent_writes_and_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut r) = trio(dir.path());
    // Different fragments: a writer merges them without a conflict.
    a.write("/f", 0, &[0xaa; 100]).unwrap();
    a.write_meta("/f", b"meta-a").unwrap();
    b.write("/f", LEN as u64 - 100, &[0xbb; 100]).unwrap();
    b.write_meta("/f", b"meta-b").unwrap();

    for round in 0..2 {
        pull(&a, &mut r, "/f");
        pull(&b, &mut r, "/f");
        assert_eq!(r.unit_strains(b"/f").unwrap().len(), 2, "round {round}: both writers' states");
    }
    assert!(r.read_strain("/f", 0).unwrap() == a.read("/f").unwrap());
    assert!(r.read_strain("/f", 1).unwrap() == b.read("/f").unwrap());
    assert_eq!(r.record_signer("/f").unwrap(), Some(keypair_from_seed(&A).0), "the head stays A's");

    pull(&a, &mut b, "/f");
    assert_eq!(b.unit_strains(b"/f").unwrap().len(), 1, "B merges");
    pull(&b, &mut r, "/f");
    assert_eq!(r.unit_strains(b"/f").unwrap().len(), 1, "the merge replaces both states");
    let mut want = bytes(1, LEN);
    want[..100].fill(0xaa);
    want[LEN - 100..].fill(0xbb);
    assert!(r.read("/f").unwrap() == want);
    assert_eq!(r.read_meta("/f").unwrap(), b.read_meta("/f").unwrap());
}

#[test]
fn concurrent_directory_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut r) = trio(dir.path());
    a.write_meta("/d", b"dir-a").unwrap();
    b.write_meta("/d", b"dir-b").unwrap();
    for _ in 0..2 {
        pull(&a, &mut r, "/d");
        pull(&b, &mut r, "/d");
    }
    let got = r.read_meta("/d").unwrap().unwrap();
    pull(&a, &mut b, "/d");
    pull(&b, &mut r, "/d");
    assert_eq!(r.read_meta("/d").unwrap(), b.read_meta("/d").unwrap());
    assert_eq!(r.read_meta("/d").unwrap().unwrap(), got, "the side that wins is the same without the merge");
}

#[test]
fn concurrent_renames() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut r) = trio(dir.path());
    a.rename("/f", "/fa").unwrap();
    b.rename("/f", "/fb").unwrap();
    for _ in 0..2 {
        pull(&a, &mut r, "/fa");
        pull(&b, &mut r, "/fb");
    }
    r.finish_import_round().unwrap();
    // The names of the head's author; the other ones come with the merge.
    assert!(r.read("/fa").unwrap() == bytes(1, LEN));
    assert!(r.read("/fb").is_err() && r.read("/f").is_err());

    pull(&a, &mut b, "/fa");
    b.finish_import_round().unwrap();
    let name = b.list("/f").unwrap();
    assert_eq!(name.len(), 1, "{name:?}");
    pull(&b, &mut r, &name[0]);
    r.finish_import_round().unwrap();
    assert_eq!(r.list("/f").unwrap(), name);
    assert!(r.read(&name[0]).unwrap() == bytes(1, LEN));
}

/// A file arrives before its directory, over a reopen of the reader: it
/// waits for the directory and has its path then.
#[test]
fn an_entry_waits_for_its_directory() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, _, mut r) = trio(dir.path());
    a.mkdir("/new").unwrap();
    a.create_unit("/new/x").unwrap();
    a.write("/new/x", 0, b"x").unwrap();
    pull(&a, &mut r, "/new/x");
    r.finish_import_round().unwrap();
    let list = r.name_conflicts().unwrap();
    let kinds: Vec<_> = list.iter().map(|c| (c.uuid, c.kind)).collect();
    assert_eq!(kinds, vec![(a.uuid_for_path("/new/x").unwrap(), NameConflictKind::AwaitingParent)]);

    drop(r);
    let mut r = Engine::open_with_key(&dir.path().join("r.sfs"), ROOT).unwrap();
    assert_eq!(r.name_conflicts().unwrap(), list, "after a reopen");
    pull(&a, &mut r, "/new");
    assert_eq!(r.read("/new/x").unwrap(), b"x");
    assert_eq!(r.name_conflicts().unwrap(), vec![]);
}

/// A name another unit holds at the reader stays taken over a reopen.
#[test]
fn a_taken_name_is_listed_after_a_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut r) = trio(dir.path());
    for (e, data) in [(&mut a, b"A"), (&mut b, b"B")] {
        e.create_unit("/n").unwrap();
        e.write("/n", 0, data).unwrap();
    }
    pull(&a, &mut r, "/n");
    pull(&b, &mut r, "/n");
    r.finish_import_round().unwrap();
    let list = r.name_conflicts().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].kind, list[0].path.as_str()), (NameConflictKind::NameTaken, "/n"));
    drop(r);
    let r = Engine::open_with_key(&dir.path().join("r.sfs"), ROOT).unwrap();
    assert_eq!(r.read("/n").unwrap(), b"A");
    assert_eq!(r.name_conflicts().unwrap(), list);
}

/// The key under which the unit at `path` is listed once it is removed.
fn removed_key(e: &Engine, path: &str) -> String {
    let uuid = e.uuid_for_path(path).unwrap();
    format!(".sfs/removed/{}", uuid.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// A removes `/d`, which is empty there; R holds B's new `/d/x`.  The
/// removal is put off and, at the end of the round, reported as a conflict.
#[test]
fn removed_directory_with_entries() {
    let dir = tempfile::tempdir().unwrap();
    let (mut a, mut b, mut r) = trio(dir.path());
    b.create_unit("/d/x").unwrap();
    b.write("/d/x", 0, b"x").unwrap();
    let removed = removed_key(&a, "/d");
    a.remove("/d").unwrap();
    pull(&b, &mut r, "/d/x");
    pull(&a, &mut r, &removed);
    r.finish_import_round().unwrap();
    assert_eq!(r.read("/d/x").unwrap(), b"x");
    assert_eq!(r.name_conflicts().unwrap().len(), 1);

    // An empty directory goes.
    let dir = tempfile::tempdir().unwrap();
    let (mut a, _, mut r) = trio(dir.path());
    let removed = removed_key(&a, "/d");
    a.remove("/d").unwrap();
    pull(&a, &mut r, &removed);
    r.finish_import_round().unwrap();
    assert!(r.uuid_for_path("/d").is_err());
}

/// A replica with a signing key outside the Writer-Set makes no directory
/// units at its first sync; before, that ended the sync.
#[test]
fn a_key_outside_the_writer_set_creates_no_directories() {
    let dir = tempfile::tempdir().unwrap();
    drop(trio(dir.path()));
    let mut n = Engine::open_writerset_with_key(&dir.path().join("r.sfs"), ROOT, [0x63; 32]).unwrap();
    assert!(n.create_unit("/x").is_err(), "not a member");
    assert_eq!(n.ensure_parent_dirs().unwrap(), 0);
    assert_eq!(n.list(".sfs/local/").unwrap(), Vec::<String>::new());
}
