//! The two forms of the signed part of a record (format consolidation v14,
//! task 5; spec "Record", "Altrecord").
//!
//! - Maintenance paths (defrag, re-cipher, re-key) change only the local part
//!   of a record and keep an Altrecord (`Signed::Alt`) as it is: the old
//!   signed part stays byte-identical and its signature verifies.
//! - The first write on an Altrecord, and a merge against one, read the unit
//!   once in full and write a `Signed::V14` record with the MAC of every
//!   fragment, in every container mode.
//!
//! - An import does not convert an Altrecord: names that arrive for one go
//!   to the catalog alone, and no import step fails because a block for the
//!   conversion has not arrived.  A merge with an input in the old form
//!   gets a dot of its own.  A block a v14 head needs is checked
//!   against that head's MAC.
//!
//! Fixtures (copies only, never opened in place):
//! - `v13.sfs`: unsigned, GCM, root key `[0x13; 32]`, `/x` = "v13-x",
//!   `/y` = "v13-y", `/z` = `bytes(3, 64 KiB)` (four fragments of 16 KiB) with
//!   metadata "v13-zm".
//! - `signed_rc2.sfs`: WriterSet, root key `[0xA0; 32]`, owner A (signing
//!   seed `[0x11; 32]`), member B (identity seed `[0x22; 32]`); `/a` = 200 KiB
//!   by A, `/b` = 3 MiB by B.
//!
//! The tests are written for the end state (header 14 after the lift of
//! task 9); the engine already writes v14 records into a v12/v13 container.

use std::path::{Path, PathBuf};

use sfs_core::alt;
use sfs_core::alt::record::{AltRecord, AltStreamMeta};
use sfs_core::block::pack_dot;
use sfs_core::container::segment::BlockLoc;
use sfs_core::crypto::integrity::{derive_integrity_key, frag_mac, HOLE_MAC};
use sfs_core::crypto::{keypair_from_seed, sign, verify, BlockCtx, CipherRegistry, Identity, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::unit::{Signed, StreamKind, StreamMeta, UnitRecord};
use sfs_core::version::store::Engine;
use sfs_core::Error;
use tempfile::TempDir;

const ROOT_V13: [u8; 32] = [0x13; 32];
const ROOT_RC2: [u8; 32] = [0xA0; 32];
const ROOT_NEW: [u8; 32] = [0xB7; 32];
const SEED_A: [u8; 32] = [0x11; 32];
const SEED_B: [u8; 32] = [0x22; 32];
const X_ALIAS: u16 = 3;
const Y_ALIAS: u16 = 4;
const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

/// A copy of a fixture in `dir` under `as_name`; the fixture itself is never
/// opened.
fn copy_of(dir: &TempDir, name: &str, as_name: &str) -> PathBuf {
    let to = dir.path().join(as_name);
    std::fs::copy(fixture(name), &to).expect("copy fixture");
    to
}

/// The content the rc.2 generator wrote (`fixtures/gen_rc2`).
fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn head(e: &Engine, path: &str) -> UnitRecord {
    e.read_record_at(e.head_record_addr(path).expect("head address")).expect("head record")
}

fn content(rec: &UnitRecord) -> &StreamMeta {
    rec.streams[StreamKind::Content as usize].as_ref().expect("content stream")
}

fn is_hole(loc: BlockLoc) -> bool {
    loc.addr == 0 && loc.len == 0
}

/// The old signed part and its signature of the head of `path`; panics when
/// the head is not an Altrecord with a signature.
fn alt_head(e: &Engine, path: &str) -> (Vec<u8>, [u8; 64]) {
    match head(e, path).signed {
        Signed::Alt { payload, signature: Some(sig) } => (payload, sig),
        other => panic!("{path}: expected the old form with a signature, got {other:?}"),
    }
}

/// Every fragment of the Content stream of `rec` carries
/// `frag_mac(k_int, uuid, 0, f, v, plaintext_f)`, the plaintext taken from
/// `content` (the unit as `read` returns it); a fragment with a version
/// never carries `HOLE_MAC`.
fn assert_content_macs(rec: &UnitRecord, content: &[u8], k_int: &[u8; 32], what: &str) {
    let sm: &StreamMeta = rec.streams[StreamKind::Content as usize].as_ref().expect("content stream");
    let fragsize = 1usize << sm.fragsize_exp;
    assert!(!sm.frags.is_empty(), "{what}: fragments");
    for (f, e) in sm.frags.iter().enumerate() {
        let start = f * fragsize;
        let end = (start + fragsize).min(content.len());
        let want = frag_mac(k_int, &rec.uuid, StreamKind::Content as u8, f as u32, e.version, &content[start..end]);
        assert_eq!(e.mac, want, "{what}: MAC of fragment {f}");
        if e.version != 0 {
            assert_ne!(e.mac, HOLE_MAC, "{what}: fragment {f} has a version and a MAC");
        }
    }
}

/// `rec` as a record before v14, for its old signed part
/// ([`alt::record::signing_payload`] covers uuid, versions, vv, geometry and
/// the NoSQL head; the rest is the local part).
fn alt_of(rec: &UnitRecord) -> AltRecord {
    let stream = |sm: &StreamMeta| AltStreamMeta {
        unit_map: sm.frags.iter().map(|f| f.version).collect(),
        locations: sm.frags.iter().map(|f| f.loc).collect(),
        vv: sm.vv.clone(),
        fragsize_exp: sm.fragsize_exp,
        last_frag_length: sm.last_frag_length,
        pins: sm.pins.clone(),
        macs: Vec::new(),
        frag_tags: Vec::new(),
    };
    AltRecord {
        uuid: rec.uuid,
        streams: [rec.streams[0].as_ref().map(stream), rec.streams[1].as_ref().map(stream)],
        parent: rec.parent,
        concurrent_strains: rec.concurrent_strains.clone(),
        content_suite: None,
        frag_suites: Vec::new(),
        signature: rec.signature(),
        db: rec.db,
        superseded: rec.superseded.clone(),
        binding: None,
        ws_key_epoch: None,
    }
}

/// Changes the head of `path` in the container `file` (opened as A) by
/// `change` and seals the result in place with
/// [`Engine::debug_reseal_record_at`], which writes the record as given, the
/// signed part included.  The record must fit the blocks of the one it
/// replaces (GCM: len u32 | nonce 12 | ciphertext with a 16-byte tag).
/// Returns the head as it was.
fn reseal_head(file: &Path, path: &str, change: impl FnOnce(&mut UnitRecord)) -> UnitRecord {
    let mut e = Engine::open_writerset_with_key(file, ROOT_RC2, SEED_A).expect("open as A");
    assert_eq!(e.header().cipher, CIPHER_AES256_GCM, "records are GCM-sealed");
    let addr = e.head_record_addr(path).unwrap();
    let old = e.read_record_at(addr).unwrap();
    let mut rec = old.clone();
    change(&mut rec);
    let mut len = [0u8; 4];
    e.backend().read_at(addr, &mut len).unwrap();
    let footprint = (4 + 12 + u32::from_le_bytes(len) as u64).next_multiple_of(4096);
    assert!(4 + 12 + rec.encode_unchecked().len() as u64 + 16 <= footprint, "the changed record fits in place");
    e.debug_reseal_record_at(addr, &rec).unwrap();
    old
}

/// [`reseal_head`] with a change of the old signed part: `change` edits the
/// fields, and the old signed part of the result is signed with A's key (an
/// Altrecord as an rc.2 replica of A writes it for a change made without
/// content).
fn forge_alt_head(file: &Path, path: &str, change: impl FnOnce(&mut UnitRecord)) {
    let (_, sk_a) = keypair_from_seed(&SEED_A);
    reseal_head(file, path, |rec| {
        let Signed::Alt { payload, .. } = &rec.signed else { panic!("{path} is an Altrecord") };
        assert_eq!(alt::record::signing_payload(&alt_of(rec)), *payload, "the old signed part from the record's fields");
        change(rec);
        let payload = alt::record::signing_payload(&alt_of(rec));
        let sig = sign(&sk_a, &payload);
        rec.signed = Signed::Alt { payload, signature: Some(sig) };
    });
}

/// Two replicas of `signed_rc2.sfs`, both opened as A (X alias 3, Y alias 4),
/// with concurrent changes to `/a`: on Y the head, an Altrecord, is changed
/// by `change_y` ([`forge_alt_head`]); on X `write_x` runs (the first write
/// on A's Altrecord gives the v14 form).  Returns `(X, Y)`.
fn concurrent_on_a(dir: &TempDir, change_y: impl FnOnce(&mut UnitRecord), write_x: impl FnOnce(&mut Engine)) -> (Engine, Engine) {
    let px = copy_of(dir, "signed_rc2.sfs", "x.sfs");
    let py = copy_of(dir, "signed_rc2.sfs", "y.sfs");
    forge_alt_head(&py, "/a", change_y);
    let mut y = Engine::open_writerset_with_key(&py, ROOT_RC2, SEED_A).expect("reopen Y");
    y.set_local_alias(Y_ALIAS);
    assert!(matches!(head(&y, "/a").signed, Signed::Alt { .. }), "Y: the head of /a is an Altrecord");
    let mut x = Engine::open_writerset_with_key(&px, ROOT_RC2, SEED_A).expect("open X as A");
    x.set_local_alias(X_ALIAS);
    write_x(&mut x);
    (x, y)
}

/// A new container Z of A with the root key of rc.2 that has the Writer-Set of
/// `lifted`, a container from before v14: it takes Altrecords.
fn z_like(dir: &TempDir, lifted: &mut Engine) -> Engine {
    let mut z = Engine::create_writerset_with_key(&dir.path().join("z.sfs"), ROOT_RC2, SEED_A).expect("create Z as A");
    z.set_local_alias(5);
    lifted.bind_writer_set().expect("A signs the set of the lifted container");
    assert!(z.adopt_writer_set(lifted.sealed_writer_set_blob().unwrap()).unwrap(), "Z takes it");
    z
}

/// Y's change of [`concurrent_on_a`] that writes no content: a dot of Y in
/// the version vector.
fn y_dot(rec: &mut UnitRecord) {
    rec.streams[StreamKind::Content as usize].as_mut().unwrap().vv.bump(Y_ALIAS).unwrap();
}

/// Y's change of [`concurrent_on_a`] to fragment 2: a dot of Y as its
/// version (its block stays the old one; nothing reads it here).
fn y_frag2(rec: &mut UnitRecord) {
    let sm = rec.streams[StreamKind::Content as usize].as_mut().unwrap();
    let n = sm.vv.bump(Y_ALIAS).unwrap();
    sm.frags[2].version = pack_dot(Y_ALIAS, n);
}

/// X writes 4 KiB into fragment 2 of `/a`.
fn x_frag2(x: &mut Engine) {
    let fragsize = 1usize << content(&head(x, "/a")).fragsize_exp;
    x.write("/a", 2 * fragsize as u64, &bytes(8, 4 * KIB)).expect("X writes fragment 2 of /a");
}

/// Imports the record of `path` from `from` into `to`, then every block the
/// head in `to` names and lacks, as a sync round pulls them.
fn pull(from: &Engine, to: &mut Engine, path: &str) {
    let blob = from.export_record(path.as_bytes()).expect("export the record");
    to.import_record(&blob).expect("import the record");
    let rec = head(to, path);
    let sm = content(&rec).clone();
    for (f, e) in sm.frags.iter().enumerate() {
        if e.version == 0 || !is_hole(e.loc) {
            continue;
        }
        let (ct, suite) = from.export_block(rec.uuid, f as u32, e.version).expect("the source has the block");
        let frag_len = if f + 1 == sm.frags.len() { sm.last_frag_length } else { 1u32 << sm.fragsize_exp };
        to.import_block(rec.uuid, f as u32, e.version, &ct, frag_len, suite).expect("import the block");
    }
}

/// Unsigned container: the first write on an Altrecord gives the unit a v14
/// record with the MAC of every fragment (MACs exist in every mode).  The
/// write goes into the middle of `/z` (fragment 1 of four): the fragments it
/// does not touch keep version and block, and their MACs come from the
/// conversion (read from their blocks); the Meta stream gets its MAC as well.
/// The units nobody wrote keep the old form.
#[test]
fn unsigned_alt_becomes_v14_on_first_write() {
    let dir = TempDir::new().unwrap();
    let copy = copy_of(&dir, "v13.sfs", "v13.sfs");
    let mut e = Engine::open_with_key(&copy, ROOT_V13).expect("open copy of v13.sfs");
    let k_int = derive_integrity_key(&ROOT_V13);
    let before = head(&e, "/z");
    assert!(matches!(before.signed, Signed::Alt { signature: None, .. }), "a v13 record has the old form");
    let old = e.read("/z").unwrap();
    assert_eq!(old, bytes(3, 64 * KIB));
    assert_eq!(e.read_meta("/z").unwrap().as_deref(), Some(&b"v13-zm"[..]));
    let old_sm = content(&before).clone();
    let fragsize = 1usize << old_sm.fragsize_exp;
    assert!(old_sm.frags.len() >= 3, "/z has fragments on both sides of fragment 1: {}", old_sm.frags.len());

    let at = fragsize + fragsize / 4;
    let patch = bytes(7, 4 * KIB);
    assert!(at + patch.len() <= 2 * fragsize, "the write stays inside fragment 1");
    e.write("/z", at as u64, &patch).expect("write 4 KiB into the middle of /z");

    let mut want = old.clone();
    want[at..at + patch.len()].copy_from_slice(&patch);
    let rec = head(&e, "/z");
    match rec.signed {
        Signed::V14 { write_epoch, signature: None } => assert_eq!(write_epoch, e.header().key_epoch),
        ref other => panic!("/z after the first write: expected the v14 form without a signature, got {other:?}"),
    }
    assert_eq!(rec.uuid, e.uuid_for_path("/z").unwrap());
    let read = e.read("/z").unwrap();
    assert_eq!(read, want, "the old content with the new part");
    let sm = content(&rec);
    assert_eq!(
        (sm.frags.len(), sm.fragsize_exp, sm.last_frag_length),
        (old_sm.frags.len(), old_sm.fragsize_exp, old_sm.last_frag_length),
        "the geometry stays"
    );
    for (f, (new, old)) in sm.frags.iter().zip(&old_sm.frags).enumerate() {
        if f == 1 {
            assert_ne!(new.version, old.version, "fragment 1 is written");
        } else {
            assert_eq!((new.version, new.loc), (old.version, old.loc), "fragment {f} is not written: same version and block");
        }
    }
    // Every fragment, the three the write did not touch included.
    assert_content_macs(&rec, &read, &k_int, "/z");
    let meta = e.read_meta("/z").unwrap().expect("/z keeps its metadata");
    assert_eq!(meta, b"v13-zm");
    let msm = rec.streams[StreamKind::Meta as usize].as_ref().expect("meta stream");
    assert_eq!(msm.frags.len(), 1, "one meta fragment");
    let mv = msm.frags[0].version;
    assert_ne!(mv, 0);
    assert_eq!(msm.frags[0].mac, frag_mac(&k_int, &rec.uuid, StreamKind::Meta as u8, 0, mv, &meta), "MAC of the Meta stream");
    assert!(rec.binding.is_some(), "the v14 record names its binding (from the catalog)");

    drop(e);
    let e = Engine::open_with_key(&copy, ROOT_V13).expect("reopen");
    assert_eq!(e.read("/z").unwrap(), want, "reopened");
    assert_eq!(head(&e, "/z"), rec, "reopened: the same record");
    for (p, data) in [("/x", &b"v13-x"[..]), ("/y", b"v13-y")] {
        assert!(matches!(head(&e, p).signed, Signed::Alt { .. }), "{p} was not written: it keeps the old form");
        assert_eq!(e.read(p).unwrap(), data);
    }
}

/// Schwerpunkt 2: defrag, re-cipher and re-key in a signed container with a
/// foreign Altrecord change only its local part.  After each step the head of
/// `/b` (B's) is `Signed::Alt` with the old signed part and signature byte for
/// byte, the signature verifies under B's key, and the content reads the same.
///
/// A copy of `signed_rc2.sfs` (key epoch 0).  Defrag relocates only a head
/// without a parent: the head of `/b` first gets `parent: None`, a change of
/// its local part sealed in place ([`reseal_head`]; the signed part is not
/// touched).  Defrag moves a block only into a free gap below it, and the
/// container has none of a fragment's size: the re-cipher, the first step,
/// writes the blocks of `/b` anew above the old ones, which then belong to no
/// record (no parent) and are free on the next open.  (`remove("/a")` would
/// leave no gap: it removes the name only, the chain and blocks of `/a` stay
/// live, and defrag counts every record of every chain.)  Defrag then moves
/// the blocks of `/b` down and writes a new head for it.
#[test]
fn defrag_recipher_rekey_keep_alt() {
    let dir = TempDir::new().unwrap();
    let copy = copy_of(&dir, "signed_rc2.sfs", "a.sfs");
    let original = reseal_head(&copy, "/b", |rec| rec.parent = None);
    assert!(original.parent.is_some(), "the fixture's head of /b has a parent (its create record)");
    let Signed::Alt { payload, signature: Some(sig) } = original.signed.clone() else {
        panic!("/b: expected the old form with a signature, got {:?}", original.signed)
    };
    let pk_b = Identity::from_seed(&SEED_B).signing_pubkey();
    assert!(verify(&pk_b, &payload, &sig), "/b is B's");
    let data = bytes(2, 3 * MIB);

    let check = |e: &Engine, step: &str| {
        let (p, s) = alt_head(e, "/b");
        assert_eq!(p, payload, "{step}: the old signed part");
        assert_eq!(s, sig, "{step}: the signature");
        assert!(verify(&pk_b, &p, &s), "{step}: B's signature verifies");
        assert_eq!(e.read("/b").unwrap(), data, "{step}: content");
    };
    let locs = |r: &UnitRecord| content(r).frags.iter().map(|f| f.loc).collect::<Vec<_>>();

    let mut a = Engine::open_writerset_with_key(&copy, ROOT_RC2, SEED_A).expect("open as A");
    a.set_local_alias(1);
    let before = head(&a, "/b");
    assert!(before.parent.is_none(), "/b has no parent now");
    assert_eq!((&before.streams, &before.signed), (&original.streams, &original.signed), "only the parent changed");
    check(&a, "parent: None");

    a.recipher(CIPHER_XTS_AES256).expect("recipher to XTS");
    check(&a, "recipher");
    let after_recipher = head(&a, "/b");
    assert!(after_recipher.parent.is_none(), "recipher keeps the parent: none");
    assert!(content(&after_recipher).frags.iter().all(|f| f.suite == CIPHER_XTS_AES256), "recipher: the local part is under XTS");
    assert_ne!(locs(&after_recipher), locs(&before), "recipher wrote new blocks for /b");

    // Reopened: no block the recipher retired is held back for its header.
    drop(a);
    let mut a = Engine::open_writerset_with_key(&copy, ROOT_RC2, SEED_A).expect("reopen as A");
    a.set_local_alias(1);
    let before = head(&a, "/b");
    let addr_before = a.head_record_addr("/b").unwrap();
    let report = a.defrag().expect("defrag");
    assert!(report.blocks_moved > 0, "defrag relocated blocks: {report:?}");
    let after = head(&a, "/b");
    assert_ne!(a.head_record_addr("/b").unwrap(), addr_before, "defrag wrote a new head for /b");
    assert_ne!(locs(&after), locs(&before), "defrag relocated the blocks of /b");
    assert!(
        locs(&after).iter().zip(locs(&before)).any(|(n, o)| n.addr < o.addr),
        "a block of /b moved to a lower address"
    );
    check(&a, "defrag");

    a.rotate_root_key(&ROOT_NEW).expect("rotate_root_key");
    check(&a, "rotate_root_key");

    drop(a);
    let a = Engine::open_writerset_with_key(&copy, ROOT_NEW, SEED_A).expect("reopen under the new key");
    check(&a, "reopened");
}

/// A concurrent change against a local Altrecord: the merge is a v14 record
/// (signed here) with the MAC of every fragment, the local ones read from the
/// blocks.
///
/// [`concurrent_on_a`]: on Y the head of `/a` has a dot X has not seen (an
/// rc.2 replica that changed `/a` without writing content); X writes 4 KiB
/// at offset 0 of `/a`.  Y imports X's record and block.
#[test]
fn merge_against_alt_produces_v14() {
    let dir = TempDir::new().unwrap();
    let patch = bytes(8, 4 * KIB);
    let (x, mut y) = concurrent_on_a(&dir, y_dot, |x| x.write("/a", 0, &patch).expect("X writes /a"));
    let (pk_a, _) = keypair_from_seed(&SEED_A);
    let k_int = derive_integrity_key(&ROOT_RC2);
    let y_before = head(&y, "/a");
    assert_eq!(y.read("/a").unwrap(), bytes(1, 200 * KIB));

    let mut want = bytes(1, 200 * KIB);
    want[..patch.len()].copy_from_slice(&patch);
    assert_eq!(x.read("/a").unwrap(), want);
    let x_head = head(&x, "/a");
    assert!(matches!(x_head.signed, Signed::V14 { signature: Some(_), .. }), "X: the first write gives the v14 form");
    assert_content_macs(&x_head, &want, &k_int, "X /a");

    let x_vv = content(&x_head).vv.clone();
    let y_vv = content(&y_before).vv.clone();
    assert!(!x_vv.dominates(&y_vv) && !y_vv.dominates(&x_vv), "the changes are concurrent");

    // Y imports X's record, then the blocks its head names and lacks.
    pull(&x, &mut y, "/a");

    let merged = head(&y, "/a");
    match merged.signed {
        Signed::V14 { signature: Some(sig), .. } => {
            assert!(verify(&pk_a, &merged.signed_message(&y.container_id().unwrap().unwrap()), &sig), "the merge is signed here (A's key)")
        }
        ref other => panic!("Y: the merge record has the v14 form, got {other:?}"),
    }
    assert!(merged.concurrent_strains.is_empty(), "an auto-merge, no strain split");
    let merged_vv = &content(&merged).vv;
    assert!(merged_vv.dominates(&x_vv) && merged_vv.dominates(&y_vv), "the merge has seen both changes");
    let read = y.read("/a").unwrap();
    assert_eq!(read, want, "Y reads X's change");
    assert_content_macs(&merged, &read, &k_int, "Y /a");
}

/// A merge with an input in the old form gets a dot of its own, also
/// when its state is one input's (here X's: X's fragment 0 wins, the others
/// are the same on both sides).  Without it the merge's version vector is
/// the join, which a replica that split instead reports as `have`, and the
/// merge never reaches it.  X, importing Y's merge, takes it as it is (a
/// fast-forward).
#[test]
fn merge_with_alt_input_has_own_dot() {
    let dir = TempDir::new().unwrap();
    let patch = bytes(8, 4 * KIB);
    let (mut x, mut y) = concurrent_on_a(&dir, y_dot, |x| x.write("/a", 0, &patch).expect("X writes /a"));
    let mut want = bytes(1, 200 * KIB);
    want[..patch.len()].copy_from_slice(&patch);
    let x_head = head(&x, "/a");
    let join = content(&x_head).vv.join(&content(&head(&y, "/a")).vv);

    pull(&x, &mut y, "/a");
    let merged = head(&y, "/a");
    assert!(merged.concurrent_strains.is_empty(), "an auto-merge");
    assert_eq!(
        content(&merged).versions().collect::<Vec<_>>(),
        content(&x_head).versions().collect::<Vec<_>>(),
        "the merge has X's fragment versions"
    );
    let merged_vv = content(&merged).vv.clone();
    assert!(merged_vv.dominates(&join) && merged_vv != join, "the merge has a dot beyond the join: {merged_vv:?} vs {join:?}");
    assert_eq!(merged_vv.get(Y_ALIAS), join.get(Y_ALIAS) + 1, "the dot is Y's");
    assert_eq!(y.read("/a").unwrap(), want);

    pull(&y, &mut x, "/a");
    let x_after = head(&x, "/a");
    assert!(x_after.concurrent_strains.is_empty(), "X: a fast-forward, no strain");
    assert_eq!(content(&x_after).vv, merged_vv, "X takes the merge's version vector");
    assert_eq!(x_after.signed, merged.signed, "X keeps the merge's signed part");
    assert_eq!(x.read("/a").unwrap(), want);
}

/// A block that a v14 strain needs is checked against the strain's MAC,
/// also when the primary is an Altrecord that names the same version and
/// holds its block (before, the MAC came from the primary, which has none).
///
/// [`concurrent_on_a`]: Y changed fragment 2 of `/a` (forged), X wrote it
/// (v14).  Y imports X's record: both changed fragment 2, the import splits,
/// X's record is a strain whose fragments are holes.  Fragment 0 has one
/// version on both heads; Y's primary holds its block.  A block for it that
/// opens under the content key but is not the one X signed is
/// `BlockRejected`; X's block goes into the strain.
#[test]
fn v14_strain_block_checked_against_its_mac() {
    let dir = TempDir::new().unwrap();
    let (x, mut y) = concurrent_on_a(&dir, y_frag2, x_frag2);
    let uuid = y.uuid_for_path("/a").unwrap();
    y.import_record(&x.export_record(b"/a").expect("export /a")).expect("import /a on Y");

    let primary = head(&y, "/a");
    assert!(matches!(primary.signed, Signed::Alt { .. }), "Y keeps its Altrecord as the primary");
    assert_eq!(primary.concurrent_strains.len(), 1, "a strain split");
    let strain = y.read_record_at(primary.concurrent_strains[0]).unwrap();
    assert!(matches!(strain.signed, Signed::V14 { signature: Some(_), .. }), "the strain is X's v14 record");
    let (p0, s0) = (content(&primary).frags[0].clone(), content(&strain).frags[0].clone());
    assert_eq!(p0.version, s0.version, "fragment 0 has one version on both heads");
    assert!(!is_hole(p0.loc) && is_hole(s0.loc), "the primary holds the block, the strain needs it");
    assert_ne!(s0.mac, HOLE_MAC, "the strain names a MAC for it");

    let fragsize = 1usize << content(&strain).fragsize_exp;
    let (good, suite) = x.export_block(uuid, 0, s0.version).expect("X has the block");
    let ctx = BlockCtx { uuid, frag: 0, version: s0.version, key_epoch: y.header().key_epoch };
    let forged = CipherRegistry::get(suite).expect("suite").seal(&ROOT_RC2, &ctx, &bytes(9, fragsize)).expect("seal");
    match y.import_block(uuid, 0, s0.version, &forged, fragsize as u32, suite) {
        Err(Error::BlockRejected { uuid: u, frag: 0, version }) if u == uuid && version == s0.version => {}
        other => panic!("a block that is not the signed one: expected BlockRejected, got {other:?}"),
    }
    let strain_at = |y: &Engine| y.read_record_at(head(y, "/a").concurrent_strains[0]).unwrap();
    assert!(is_hole(content(&strain_at(&y)).frags[0].loc), "the rejected block is not placed");

    y.import_block(uuid, 0, s0.version, &good, fragsize as u32, suite).expect("X's block");
    assert!(!is_hole(content(&strain_at(&y)).frags[0].loc), "the strain holds the block");
    assert_eq!(content(&head(&y, "/a")).frags[0].loc, p0.loc, "the primary keeps its own block");
}

/// Names that arrive for a unit whose head here is an Altrecord
/// with a fragment not synced yet go to the catalog alone; the head stays
/// as it is, and the import does not fail.  Before, the binding step
/// converted the head, the conversion found no block, and the error ended
/// the sync round, in every round.
///
/// Z holds Y's Altrecord of `/a` ([`concurrent_on_a`], fragment 2 changed)
/// without any block (the record imported, nothing pulled).  X changed
/// fragment 2 and renamed `/a` to `/a2`.  Z imports X's record: the changes
/// conflict, the import splits, and X's names arrive.
#[test]
fn import_names_onto_alt_head_without_blocks() {
    let dir = TempDir::new().unwrap();
    let (mut x, y) = concurrent_on_a(&dir, y_frag2, |x| {
        x_frag2(x);
        x.rename("/a", "/a2").expect("X renames /a");
    });
    let mut z = z_like(&dir, &mut x);
    let uuid = z.import_record(&y.export_record(b"/a").expect("export Y's /a")).expect("Z imports Y's /a");
    let y_head = head(&y, "/a");
    let z_head = head(&z, "/a");
    assert_eq!(z_head.signed, y_head.signed, "Z: Y's Altrecord as it is");
    assert!(content(&z_head).frags.iter().all(|f| f.version != 0 && is_hole(f.loc)), "Z has no block of /a");

    let got = z.import_record(&x.export_record(b"/a2").expect("export X's /a2")).expect("the import of X's record does not fail");
    assert_eq!(got, uuid);
    let after = head(&z, "/a2");
    assert_eq!(after.uuid, uuid);
    assert_eq!(after.signed, y_head.signed, "the head stays Y's Altrecord: old signed part and signature");
    assert!(after.binding.is_none(), "an Altrecord names no binding (its names are the catalog's)");
    assert_eq!(after.concurrent_strains.len(), 1, "X's change is a strain");
    assert_eq!(z.uuid_for_path("/a2").unwrap(), uuid, "X's name is in the catalog");
    assert!(z.uuid_for_path("/a").is_err(), "the old name is gone");
}

/// A direct caller: a block for a version no head names is not
/// taken by a unit with a history, in either record form: the version comes
/// with a record.  The head stays as it is.  (A sync round does not offer
/// such a block: it pulls only versions a head names.)
#[test]
fn import_block_of_a_version_no_head_names_is_refused() {
    let dir = TempDir::new().unwrap();
    let py = copy_of(&dir, "signed_rc2.sfs", "y.sfs");
    let mut y = Engine::open_writerset_with_key(&py, ROOT_RC2, SEED_A).expect("open Y as A");
    let mut z = z_like(&dir, &mut y);
    let uuid = z.import_record(&y.export_record(b"/a").expect("export /a")).expect("Z imports /a");
    let before = head(&z, "/a");
    assert!(matches!(before.signed, Signed::Alt { .. }), "Z: A's Altrecord");
    assert!(content(&before).frags.iter().all(|f| f.version != 0 && is_hole(f.loc)), "Z has no block of /a");

    let v0 = content(&before).frags[0].version;
    let (ct, suite) = y.export_block(uuid, 0, v0).expect("Y has the block");
    let new_version = pack_dot(5, 1);
    let fragsize = 1u32 << content(&before).fragsize_exp;
    match z.import_block(uuid, 0, new_version, &ct, fragsize, suite) {
        Err(Error::NotFound(msg)) => assert!(msg.contains("import its record first"), "the error says why: {msg}"),
        other => panic!("a block for a version no head names on an Altrecord: expected the refusal, got {other:?}"),
    }
    assert_eq!(head(&z, "/a"), before, "the head stays as it is");

    // The v14 form, in a container without signatures: nothing else would
    // refuse the block there.
    let mut p = Engine::create_with_key(&dir.path().join("p.sfs"), ROOT_RC2).expect("create P");
    p.set_local_alias(1);
    p.create_unit("/u").unwrap();
    p.write("/u", 0, b"first").unwrap();
    let mut q = Engine::create_with_key(&dir.path().join("q.sfs"), ROOT_RC2).expect("create Q");
    q.set_local_alias(2);
    let unit = q.import_record(&p.export_record(b"/u").unwrap()).expect("Q imports /u");
    p.write("/u", 0, b"other").unwrap();
    let v = content(&head(&p, "/u")).frags[0].version;
    let (ct, suite) = p.export_block(unit, 0, v).expect("P has the block");
    let before = head(&q, "/u");
    let got = q.import_block(unit, 0, v, &ct, 5, suite);
    assert!(matches!(got, Err(Error::NotFound(_))), "expected the refusal, got {got:?}");
    assert_eq!(head(&q, "/u"), before, "the head stays as it is");

    // With the record of that version the same block is taken.
    q.import_record(&p.export_record(b"/u").unwrap()).expect("Q imports the new state");
    q.import_block(unit, 0, v, &ct, 5, suite).expect("the block of a version the head names");
    assert_eq!(q.read("/u").unwrap(), b"other");
}

/// The names of both sides on a replica without a signing key: its head of `/a` is an
/// Altrecord, a second name is in its catalog.  A newer Altrecord brings one
/// name and removes none; the names go to the catalog alone, nothing has to
/// be signed.
#[test]
fn replica_without_a_signing_key_keeps_two_names_of_an_altrecord() {
    let dir = TempDir::new().unwrap();
    let px = copy_of(&dir, "signed_rc2.sfs", "x.sfs");
    let py = copy_of(&dir, "signed_rc2.sfs", "y.sfs");
    forge_alt_head(&py, "/a", y_dot);
    let y = Engine::open_writerset_with_key(&py, ROOT_RC2, SEED_A).expect("open Y as A");

    let mut x = Engine::open_with_key(&px, ROOT_RC2).expect("open X without a signing key");
    x.debug_add_catalog_key("/a", "/a2").expect("a second catalog key");
    let uuid = x.uuid_for_path("/a").unwrap();
    x.import_record(&y.export_record(b"/a").unwrap()).expect("X imports Y's newer /a");
    let h = head(&x, "/a");
    assert_eq!(h.signed, head(&y, "/a").signed, "X: Y's signed part");
    assert_eq!(content(&h).vv, content(&head(&y, "/a")).vv, "X: Y's version");
    for name in ["/a", "/a2"] {
        assert_eq!(x.uuid_for_path(name).unwrap(), uuid, "{name}");
        assert_eq!(x.read(name).unwrap(), bytes(1, 200 * KIB), "{name}");
    }
}
