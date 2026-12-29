//! Record projection v14 (format consolidation v14, task 10; spec
//! "Projektion (Sync)", "Annahme fremder Records").
//!
//! The projection carries the catalog key, the signed part in its form (v14
//! or the old payload of an Altrecord), the signature in a signed container
//! and the metadata in plaintext, sealed in the envelope with key epoch
//! (AAD `rec-proj-v3`).  The import reads every field from the signed part,
//! in every sign mode; projections before v14 are read through
//! `sfs_core::alt::projection`.
//!
//! Fixtures (copies only, never opened in place), in `sfs-core/tests/fixtures`:
//! - `signed_rc2.sfs`, `projections_rc2.bin` (generator `gen_rc2`, sfs
//!   1.0.0-rc.2): WriterSet, root key `[0xA0; 32]`, owner A (signing seed
//!   `[0x11; 32]`), member B (identity seed `[0x22; 32]`); `/a` = 200 KiB by
//!   A, `/b` = 3 MiB by B.  `projections_rc2.bin` holds `export_record` of
//!   both units, per unit `uuid | vv_len u32 | vv | len u32 | projection`.
//! - `v13.sfs`: unsigned, GCM, root key `[0x13; 32]`; `/z` =
//!   `bytes(3, 64 KiB)` (four fragments of 16 KiB) with metadata "v13-zm".

use std::path::{Path, PathBuf};

use sfs_core::alt;
use sfs_core::alt::record::{AltRecord, AltStreamMeta};
use sfs_core::block::pack_dot;
use sfs_core::container::segment::BlockLoc;
use sfs_core::crypto::{
    derive_meta_key, keypair_from_seed, verify, AeadAes256Gcm, Identity, CIPHER_AES256_GCM, CIPHER_XTS_AES256,
};
use sfs_core::unit::{Signed, StreamKind, StreamMeta, UnitRecord};
use sfs_core::version::store::Engine;
use sfs_core::version::vector::VersionVector;
use sfs_core::Error;
use sfs_sync::{LocalTransport, RankedCap, SyncEngine, Transport};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";
const ROOT: [u8; 32] = [0x5c; 32];
const WRITER: [u8; 32] = [0x5d; 32];
const ROOT_V13: [u8; 32] = [0x13; 32];
const ROOT_RC2: [u8; 32] = [0xA0; 32];
const SEED_A: [u8; 32] = [0x11; 32];
const SEED_B: [u8; 32] = [0x22; 32];
const X_ALIAS: u16 = 3;
const Y_ALIAS: u16 = 4;
const KIB: usize = 1024;
const MIB: usize = 1024 * 1024;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sfs-core/tests/fixtures").join(name)
}

/// A copy of a fixture in `dir` under `as_name`; the fixture itself is never
/// opened.
fn copy_of(dir: &TempDir, name: &str, as_name: &str) -> PathBuf {
    let to = dir.path().join(as_name);
    std::fs::copy(fixture(name), &to).expect("copy fixture");
    to
}

/// The content the generators wrote (`gen_rc2`, `gen_v13`).
fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn spk(seed: &[u8; 32]) -> [u8; 32] {
    Identity::from_seed(seed).signing_pubkey()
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

/// GCM ranked first: step 0 of a round re-ciphers nothing, the test does not
/// depend on the benchmark.
fn gcm_first() -> Vec<RankedCap> {
    vec![RankedCap { suite: CIPHER_AES256_GCM, rank: 1 }, RankedCap { suite: CIPHER_XTS_AES256, rank: 2 }]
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

/// `rec` as a record before v14, for its old signed part
/// (`alt::record::signing_payload` covers uuid, versions, vv, geometry and
/// the NoSQL head; the rest is the local part).  No MACs: an Altrecord as a
/// replica before rc.3 writes it.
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
        signature: None,
        db: rec.db,
        superseded: rec.superseded.clone(),
        binding: None,
        ws_key_epoch: None,
    }
}

/// Changes the head of `path` (an unsigned Altrecord) in the copy of
/// `v13.sfs` at `file` by `change` and seals the result in place with
/// `Engine::debug_reseal_record_at`; the old signed part is built anew from
/// the changed fields, without a signature (an Altrecord as an unsigned
/// replica before v14 writes it).
fn forge_unsigned_alt_head(file: &Path, path: &str, change: impl FnOnce(&mut UnitRecord)) {
    let mut e = Engine::open_with_key(file, ROOT_V13).expect("open the copy of v13.sfs");
    assert_eq!(e.header().cipher, CIPHER_AES256_GCM, "records are GCM-sealed");
    let addr = e.head_record_addr(path).unwrap();
    let mut rec = e.read_record_at(addr).unwrap();
    assert!(matches!(rec.signed, Signed::Alt { signature: None, .. }), "{path} is an unsigned Altrecord");
    change(&mut rec);
    rec.signed = Signed::Alt { payload: alt::record::signing_payload(&alt_of(&rec)), signature: None };
    reseal_in_place(&mut e, addr, &rec);
}

/// Writes `rec` sealed at `addr` (`Engine::debug_reseal_record_at`) after
/// checking that it fits the blocks of the record there.
fn reseal_in_place(e: &mut Engine, addr: u64, rec: &UnitRecord) {
    let mut len = [0u8; 4];
    e.backend().read_at(addr, &mut len).unwrap();
    let footprint = (4 + 12 + u32::from_le_bytes(len) as u64).next_multiple_of(4096);
    assert!(4 + 12 + rec.encode_unchecked().len() as u64 + 16 <= footprint, "the changed record fits in place");
    e.debug_reseal_record_at(addr, rec).unwrap();
}

/// A metadata change of `path` as a replica before v14 made it, in the copy
/// of `v13.sfs` at `file`: `meta` (as long as the old metadata) sealed in the
/// old block under a new dot of X, the Meta VV with that dot, the Content VV
/// as it was (`write_meta` before v14 left it as it was).
fn forge_old_meta_change(file: &Path, path: &str, meta: &[u8]) {
    let dot = {
        let mut e = Engine::open_with_key(file, ROOT_V13).expect("open the copy of v13.sfs");
        let rec = head(&e, path);
        let sm = rec.streams[StreamKind::Meta as usize].as_ref().expect("a Meta stream");
        let loc = sm.frags[0].loc;
        assert_eq!(loc.len as usize, 12 + meta.len() + 16, "the new metadata fill the old block");
        let dot = pack_dot(X_ALIAS, sm.vv.get(X_ALIAS) + 1);
        // The sealed form of a Meta block: `nonce | ct | tag`, AAD
        // `0x02 | uuid | addr LE | version LE`, under the meta key.
        let mut aad = vec![0x02u8];
        aad.extend_from_slice(&rec.uuid);
        aad.extend_from_slice(&loc.addr.to_le_bytes());
        aad.extend_from_slice(&dot.to_le_bytes());
        let nonce = [0x4du8; 12];
        let mut stored = nonce.to_vec();
        stored.extend_from_slice(&AeadAes256Gcm::seal_with_nonce(&derive_meta_key(&ROOT_V13), &nonce, &aad, meta));
        e.debug_write_raw(loc.addr, &stored).unwrap();
        dot
    };
    forge_unsigned_alt_head(file, path, |rec| {
        let sm = rec.streams[StreamKind::Meta as usize].as_mut().unwrap();
        sm.vv = with_old_dot(&sm.vv, X_ALIAS);
        sm.frags[0].version = dot;
    });
}

/// A copy of `v13.sfs` in `dir` under `as_name`, opened as X, with a second
/// name `/z2` for `/z` as a link before v14 made it (the catalog key alone,
/// `Engine::debug_add_catalog_key`): its head stays an Altrecord.
fn x_with_two_names(dir: &TempDir, as_name: &str) -> Engine {
    let p = copy_of(dir, "v13.sfs", as_name);
    let mut x = Engine::open_with_key(&p, ROOT_V13).unwrap();
    x.set_local_alias(X_ALIAS);
    x.debug_add_catalog_key("/z", "/z2").expect("a second catalog key for /z");
    let uuid = x.uuid_for_path("/z").unwrap();
    assert_eq!(x.uuid_for_path("/z2").unwrap(), uuid, "/z2 names /z");
    assert!(matches!(head(&x, "/z").signed, Signed::Alt { .. }), "X: /z is an Altrecord");
    assert_eq!(names_of(&x, uuid), two_names(), "X: the names of its catalog");
    x
}

/// The names of `uuid` in `e`, as paths below the root, sorted.
fn names_of(e: &Engine, uuid: [u8; 16]) -> Vec<Vec<u8>> {
    let mut names: Vec<Vec<u8>> = e.binding_of(uuid).unwrap().expect("a binding").names.into_iter().map(|n| n.name).collect();
    names.sort();
    names
}

fn two_names() -> Vec<Vec<u8>> {
    vec![b"z".to_vec(), b"z2".to_vec()]
}

/// `vv` with the next dot of `alias` as a replica before v14 counted it: one
/// more than its own last, whatever the counters of the others are.
fn with_old_dot(vv: &VersionVector, alias: u16) -> VersionVector {
    let mut own = VersionVector::new();
    for _ in 0..=vv.get(alias) {
        own.bump(alias).unwrap();
    }
    vv.join(&own)
}

/// Y's change without content: a dot of Y in the version vector.
fn y_dot(rec: &mut UnitRecord) {
    let sm = rec.streams[StreamKind::Content as usize].as_mut().unwrap();
    sm.vv = with_old_dot(&sm.vv, Y_ALIAS);
}

/// Y's change to fragment 2: a dot of Y as its version (its block stays the
/// old one; nothing reads it here).
fn y_frag2(rec: &mut UnitRecord) {
    let sm = rec.streams[StreamKind::Content as usize].as_mut().unwrap();
    sm.vv = with_old_dot(&sm.vv, Y_ALIAS);
    sm.frags[2].version = pack_dot(Y_ALIAS, sm.vv.get(Y_ALIAS));
}

/// `export_record` → `import_record` on a second replica, in each sign mode:
/// the second replica has the same content, the same names and the same MAC
/// per fragment (Content and Meta), and its record carries the author's
/// signed part.  `/d/f` has a second name `/g` and metadata; `/d` is a
/// directory with metadata.
#[test]
fn v14_projection_roundtrip() {
    for mode in ["Unsigned", "Signed", "WriterSet"] {
        let dir = TempDir::new().unwrap();
        let create = |name: &str| {
            let path = dir.path().join(name);
            let created = match mode {
                "Unsigned" => Engine::create_with_key(&path, ROOT),
                "Signed" => Engine::create_signed_with_key(&path, ROOT, WRITER),
                _ => Engine::create_writerset_with_key(&path, ROOT, WRITER),
            };
            created.unwrap_or_else(|e| panic!("{mode}: create {name}: {e}"))
        };
        let mut a = create("a.sfs");
        a.set_local_alias(1);
        let mut b = create("b.sfs");
        b.set_local_alias(2);

        let data = bytes(5, 70_000);
        a.mkdir_with_meta("/d", b"meta-of-d").unwrap();
        a.create_unit_with_meta("/d/f", b"meta-of-f").unwrap();
        a.write("/d/f", 0, &data).unwrap();
        a.link("/d/f", "/g").unwrap();

        // The directory first, so the names below it have their parent.
        b.import_record(&a.export_record(b"/d").unwrap()).unwrap_or_else(|e| panic!("{mode}: import /d: {e}"));
        pull(&a, &mut b, "/d/f");

        let uuid = a.uuid_for_path("/d/f").unwrap();
        assert_eq!(b.uuid_for_path("/d/f").unwrap(), uuid, "{mode}: /d/f");
        assert_eq!(b.uuid_for_path("/g").unwrap(), uuid, "{mode}: the second name");
        assert_eq!(b.binding_of(uuid).unwrap(), a.binding_of(uuid).unwrap(), "{mode}: the same names");
        let d = a.uuid_for_path("/d").unwrap();
        assert_eq!(b.binding_of(d).unwrap(), a.binding_of(d).unwrap(), "{mode}: the directory's names");
        assert_eq!(b.read("/d/f").unwrap(), data, "{mode}: the same content");
        assert_eq!(b.read("/g").unwrap(), data, "{mode}: the same content under the second name");
        assert_eq!(b.read_meta("/d/f").unwrap().as_deref(), Some(&b"meta-of-f"[..]), "{mode}: metadata");
        assert_eq!(b.read_meta("/d").unwrap().as_deref(), Some(&b"meta-of-d"[..]), "{mode}: directory metadata");

        let (ha, hb) = (head(&a, "/d/f"), head(&b, "/d/f"));
        assert!(matches!(ha.signed, Signed::V14 { .. }), "{mode}: a v14 record");
        assert_eq!(hb.signed, ha.signed, "{mode}: the author's signed part, as it is");
        assert_eq!(hb.signing_payload(), ha.signing_payload(), "{mode}: the same signed part");
        for kind in [StreamKind::Content, StreamKind::Meta] {
            let (sa, sb) = (ha.streams[kind as usize].as_ref().unwrap(), hb.streams[kind as usize].as_ref().unwrap());
            assert_eq!(sa.frags.len(), sb.frags.len(), "{mode}: {kind:?} fragments");
            for (f, (fa, fb)) in sa.frags.iter().zip(&sb.frags).enumerate() {
                assert_eq!((fa.version, fa.mac), (fb.version, fb.mac), "{mode}: {kind:?} fragment {f}: version and MAC");
            }
        }
    }
}

/// Schwerpunkt 4: a replica of v14 pulls from a store with the envelopes of
/// rc.2: the records of `projections_rc2.bin` (envelope without key epoch,
/// plaintext before v14) and the blocks of `signed_rc2.sfs` in the frame of
/// rc.2 (`[suite u16 LE | ciphertext]`, no key epoch).
///
/// - C, a lifted copy of `signed_rc2.sfs` with a new unit history (A writes
///   `/c`), syncs: it holds `/a` and `/b` at the store's version vectors, so
///   it pushes `/c` only and the store keeps the rc.2 records.
/// - R, a v14 replica of the owner (B added as writer) without the history
///   of `/a` and `/b`, syncs: it pulls the rc.2 records and blocks.
///
/// Both read every unit and skip nothing.  R keeps `/a` and `/b` as
/// Altrecords whose signatures verify under their authors' keys.
///
/// (The task names one lifted copy with a new unit history; a copy of
/// `signed_rc2.sfs` already holds `/a` and `/b` and pulls nothing of them.
/// R is the replica that pulls the old forms.)
#[test]
fn old_store_still_pulls() {
    let dir = TempDir::new().unwrap();
    let mut t = LocalTransport::new();
    let (pk_a, _) = keypair_from_seed(&SEED_A);
    let pk_b = spk(&SEED_B);

    // The records of rc.2, as the store holds them.
    let bin = std::fs::read(fixture("projections_rc2.bin")).unwrap();
    let mut stored: Vec<([u8; 16], Vec<u8>)> = Vec::new();
    let mut off = 0usize;
    while off < bin.len() {
        let uuid: [u8; 16] = bin[off..off + 16].try_into().unwrap();
        off += 16;
        let vv_len = u32::from_le_bytes(bin[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let vv = VersionVector::from_bytes(&bin[off..off + vv_len]).unwrap();
        off += vv_len;
        let len = u32::from_le_bytes(bin[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let proj = bin[off..off + len].to_vec();
        off += len;
        assert_eq!(sfs_core::version::store::projection_key_epoch(&proj), None, "an envelope without key epoch");
        t.put_record(ACCOUNT, uuid, vv.clone(), proj.clone()).unwrap();
        t.set_vv(ACCOUNT, uuid, vv).unwrap();
        stored.push((uuid, proj));
    }
    assert_eq!(stored.len(), 2, "/a and /b");

    // The blocks of rc.2, from a copy of the fixture, in the frame of rc.2.
    let ps = copy_of(&dir, "signed_rc2.sfs", "s.sfs");
    {
        let s = Engine::open_writerset_with_key(&ps, ROOT_RC2, SEED_A).expect("open the block source as A");
        assert!(!s.is_format_v14(), "the fixture is a container before v14");
        let mut n = 0;
        for u in s.sync_manifest().unwrap() {
            for (f, &v) in u.frag_versions.iter().enumerate() {
                if v == 0 {
                    continue;
                }
                let (ct, suite) = s.export_block(u.uuid, f as u32, v).expect("the fixture has the block");
                let mut framed = suite.to_le_bytes().to_vec();
                framed.extend_from_slice(&ct);
                t.put_block(ACCOUNT, u.uuid, f as u32, v, framed).unwrap();
                n += 1;
            }
            if u.key == b"/a" || u.key == b"/b" {
                assert!(stored.iter().any(|(uuid, _)| *uuid == u.uuid), "{:?}: the store holds its record", u.key);
            }
        }
        assert!(n > 0, "blocks in the store");
    }

    // C: a lifted copy with a new unit history.
    let pc = copy_of(&dir, "signed_rc2.sfs", "c.sfs");
    let mut c = Engine::open_writerset_with_key(&pc, ROOT_RC2, SEED_A).expect("open C as A");
    c.set_local_alias(3);
    c.set_ranked_caps_override(gcm_first());
    c.upgrade().unwrap();
    assert!(c.is_format_v14(), "C is lifted");
    let data_c = bytes(3, 50_000);
    c.create_unit("/c").unwrap();
    c.write("/c", 0, &data_c).unwrap();
    let rep = SyncEngine::sync(&mut c, &mut t, ACCOUNT).expect("C's round");
    assert_eq!(rep.skipped, vec![], "C skips nothing");
    for (uuid, proj) in &stored {
        assert_eq!(t.get_records(ACCOUNT, *uuid).unwrap(), vec![proj.clone()], "the store keeps the rc.2 record");
    }

    // R: a replica of v14 without the history of /a and /b.
    let mut r = Engine::create_writerset_with_key(&dir.path().join("r.sfs"), ROOT_RC2, SEED_A).expect("create R as A");
    r.set_local_alias(4);
    r.set_ranked_caps_override(gcm_first());
    r.add_writer(pk_b).unwrap();
    let rep = SyncEngine::sync(&mut r, &mut t, ACCOUNT).expect("R's round");
    assert_eq!(rep.skipped, vec![], "R skips nothing");

    for e in [&c, &r] {
        assert_eq!(e.read("/a").unwrap(), bytes(1, 200 * KIB), "/a");
        assert_eq!(e.read("/b").unwrap(), bytes(2, 3 * MIB), "/b");
        assert_eq!(e.read("/c").unwrap(), data_c, "/c");
    }
    for (path, author) in [("/a", pk_a), ("/b", pk_b)] {
        let rec = head(&r, path);
        match &rec.signed {
            Signed::Alt { payload, signature: Some(sig) } => {
                assert!(verify(&author, payload, sig), "R {path}: the author's signature verifies")
            }
            other => panic!("R {path}: expected the old form with a signature, got {other:?}"),
        }
        assert_eq!(r.record_signer(path).unwrap(), Some(author), "R {path}: signer");
        let uuid = r.uuid_for_path(path).unwrap();
        assert!(stored.iter().any(|(u, _)| *u == uuid), "R {path}: the uuid of the rc.2 record");
    }
}

/// The metadata in the projection changed (same length, envelope sealed
/// with the right key): the MAC in the signed part no longer matches, the
/// import refuses it as the sender's, `Err(RecordRejected)` (SaaS peering,
/// rule 5; before, `Err(Integrity)`), also in an Unsigned container.  The
/// unchanged projection is taken.
#[test]
fn tampered_meta_refused() {
    for signed in [false, true] {
        let dir = TempDir::new().unwrap();
        let create = |name: &str| {
            let path = dir.path().join(name);
            let created =
                if signed { Engine::create_signed_with_key(&path, ROOT, WRITER) } else { Engine::create_with_key(&path, ROOT) };
            created.unwrap()
        };
        let mut a = create("a.sfs");
        a.set_local_alias(1);
        let mut b = create("b.sfs");
        b.set_local_alias(2);
        a.create_unit_with_meta("/d", b"meta-of-the-writer-0123").unwrap();
        let blob = a.export_record(b"/d").unwrap();
        let (uuid, mut plain) = a.debug_unwrap_projection(&blob).unwrap();
        assert!(plain.ends_with(b"meta-of-the-writer-0123"), "the projection v14 ends with the metadata");
        let at = plain.len() - 23;
        plain[at..].copy_from_slice(b"meta-of-the-forger-0123");
        let forged = a.debug_wrap_projection(&uuid, &plain);
        match b.import_record(&forged) {
            Err(Error::RecordRejected { uuid: u }) => assert_eq!(u, uuid, "signed {signed}"),
            other => panic!("signed {signed}: forged metadata: {other:?}"),
        }
        assert!(b.uuid_for_path("/d").is_err(), "signed {signed}: nothing imported");
        b.import_record(&blob).unwrap();
        assert_eq!(b.read_meta("/d").unwrap().as_deref(), Some(&b"meta-of-the-writer-0123"[..]));
    }
}

/// An Altrecord imported into an Unsigned container keeps the old form
/// (old signed part as it is, no signature), as head after a fast-forward
/// and as strain after a conflict; its names go to the catalog (no binding
/// in the record).  The strain carries the author's metadata (before v14 an
/// Unsigned container left it out of the strain until the blocks came).
#[test]
fn unsigned_import_keeps_alt_form() {
    let dir = TempDir::new().unwrap();

    // Fast-forward: a fresh Unsigned replica takes /z of v13.sfs.
    let ps = copy_of(&dir, "v13.sfs", "s.sfs");
    let s = Engine::open_with_key(&ps, ROOT_V13).expect("open the copy of v13.sfs");
    let src = head(&s, "/z");
    assert!(matches!(src.signed, Signed::Alt { signature: None, .. }), "/z is an unsigned Altrecord");
    let mut z = Engine::create_with_key(&dir.path().join("z.sfs"), ROOT_V13).unwrap();
    z.set_local_alias(5);
    pull(&s, &mut z, "/z");
    let got = head(&z, "/z");
    assert_eq!(got.signed, src.signed, "Z: the old signed part as it is, without a signature");
    assert!(got.binding.is_none(), "Z: an Altrecord names no binding");
    assert_eq!(z.uuid_for_path("/z").unwrap(), src.uuid, "Z: the name is in the catalog");
    assert_eq!(z.read("/z").unwrap(), bytes(3, 64 * KIB), "Z reads /z");
    assert_eq!(z.read_meta("/z").unwrap().as_deref(), Some(&b"v13-zm"[..]), "Z: metadata");

    // Strain: X wrote fragment 2 of /z (v14), Y changed it as an Altrecord.
    // X imports Y's record: the changes conflict, Y's record is a strain.
    let px = copy_of(&dir, "v13.sfs", "x.sfs");
    let py = copy_of(&dir, "v13.sfs", "y.sfs");
    forge_unsigned_alt_head(&py, "/z", y_frag2);
    let mut y = Engine::open_with_key(&py, ROOT_V13).unwrap();
    y.set_local_alias(Y_ALIAS);
    let mut x = Engine::open_with_key(&px, ROOT_V13).unwrap();
    x.set_local_alias(X_ALIAS);
    let fragsize = 1usize << content(&head(&x, "/z")).fragsize_exp;
    x.write("/z", 2 * fragsize as u64, &bytes(8, 4 * KIB)).expect("X writes fragment 2 of /z");
    assert!(matches!(head(&x, "/z").signed, Signed::V14 { signature: None, .. }), "X: the v14 form");
    let y_head = head(&y, "/z");
    x.import_record(&y.export_record(b"/z").unwrap()).expect("X imports Y's /z");
    let primary = head(&x, "/z");
    assert_eq!(primary.concurrent_strains.len(), 1, "X: Y's change is a strain");
    let strain = x.read_record_at(primary.concurrent_strains[0]).unwrap();
    assert_eq!(strain.signed, y_head.signed, "the strain keeps Y's old signed part, without a signature");
    assert!(strain.binding.is_none(), "the strain names no binding");
    assert_eq!(
        content(&strain).frags.iter().map(|f| f.version).collect::<Vec<_>>(),
        content(&y_head).frags.iter().map(|f| f.version).collect::<Vec<_>>(),
        "the strain has Y's versions"
    );
    let meta = strain.streams[StreamKind::Meta as usize].as_ref().expect("the strain carries Y's metadata");
    let y_meta = y_head.streams[StreamKind::Meta as usize].as_ref().unwrap();
    assert_eq!((meta.frags[0].version, &meta.vv), (y_meta.frags[0].version, &y_meta.vv), "Y's Meta stream");
    // Y's record again: already a strain, nothing changes.
    x.import_record(&y.export_record(b"/z").unwrap()).unwrap();
    assert_eq!(head(&x, "/z").concurrent_strains.len(), 1, "X: still one strain");
}

/// In an Unsigned container: a merge with an input in the old form gets
/// a dot of its own, also when its state is one input's.  X (v14 after a
/// write to fragment 0) imports Y's Altrecord (a dot of Y only): X's
/// fragment 0 wins, the others are the same on both sides, the merge equals
/// X's state, and it has X's dot beyond the join.  Before v14 the import of
/// an Unsigned container did not know the incoming form (no signed part in
/// the projection) and the merge got no dot.  Y, importing X's merge, takes
/// it as it is (a fast-forward).
#[test]
fn unsigned_merge_with_alt_input_has_own_dot() {
    let dir = TempDir::new().unwrap();
    let px = copy_of(&dir, "v13.sfs", "x.sfs");
    let py = copy_of(&dir, "v13.sfs", "y.sfs");
    forge_unsigned_alt_head(&py, "/z", y_dot);
    let mut y = Engine::open_with_key(&py, ROOT_V13).unwrap();
    y.set_local_alias(Y_ALIAS);
    let mut x = Engine::open_with_key(&px, ROOT_V13).unwrap();
    x.set_local_alias(X_ALIAS);
    let patch = bytes(8, 4 * KIB);
    x.write("/z", 0, &patch).expect("X writes /z");
    let mut want = bytes(3, 64 * KIB);
    want[..patch.len()].copy_from_slice(&patch);

    let x_head = head(&x, "/z");
    assert!(matches!(x_head.signed, Signed::V14 { signature: None, .. }), "X: the v14 form");
    let y_head = head(&y, "/z");
    assert!(matches!(y_head.signed, Signed::Alt { signature: None, .. }), "Y: an unsigned Altrecord");
    let (x_vv, y_vv) = (content(&x_head).vv.clone(), content(&y_head).vv.clone());
    assert!(!x_vv.dominates(&y_vv) && !y_vv.dominates(&x_vv), "the changes are concurrent");
    let join = x_vv.join(&y_vv);

    pull(&y, &mut x, "/z");
    let merged = head(&x, "/z");
    assert!(merged.concurrent_strains.is_empty(), "an auto-merge");
    assert!(matches!(merged.signed, Signed::V14 { signature: None, .. }), "the merge has the v14 form");
    assert_eq!(
        content(&merged).versions().collect::<Vec<_>>(),
        content(&x_head).versions().collect::<Vec<_>>(),
        "the merge has X's fragment versions"
    );
    let merged_vv = content(&merged).vv.clone();
    assert!(merged_vv.dominates(&join) && merged_vv != join, "the merge has a dot beyond the join: {merged_vv:?} vs {join:?}");
    assert_eq!(merged_vv.get(X_ALIAS), join.get(X_ALIAS) + 1, "the dot is X's");
    assert_eq!(x.read("/z").unwrap(), want);

    pull(&x, &mut y, "/z");
    let y_after = head(&y, "/z");
    assert!(y_after.concurrent_strains.is_empty(), "Y: a fast-forward, no strain");
    assert_eq!(content(&y_after).vv, merged_vv, "Y takes the merge's version vector");
    assert_eq!(y_after.signed, merged.signed, "Y keeps the merge's signed part");
    assert_eq!(y.read("/z").unwrap(), want);
}

/// A metadata change before v14 left the Content VV as it was.  X holds
/// such a change of /z (other metadata under a dot of X, the Content VV of
/// `v13.sfs`); Y, another copy, writes /z in v14 without having seen it.  X
/// imports Y's record: Y's content (a fast-forward), X's metadata with X's
/// Meta VV, a v14 record of X with a dot of X beyond Y's VV (a state no
/// replica had; without it the sync would never carry X's metadata to Y).
/// Before, the fast-forward took Y's metadata as they were.  Y, importing
/// X's record, takes it as it is.
#[test]
fn fast_forward_keeps_unsynced_old_meta() {
    let dir = TempDir::new().unwrap();
    let px = copy_of(&dir, "v13.sfs", "x.sfs");
    let py = copy_of(&dir, "v13.sfs", "y.sfs");
    forge_old_meta_change(&px, "/z", b"v13-zx");
    let mut x = Engine::open_with_key(&px, ROOT_V13).unwrap();
    x.set_local_alias(X_ALIAS);
    let mut y = Engine::open_with_key(&py, ROOT_V13).unwrap();
    y.set_local_alias(Y_ALIAS);
    assert_eq!(x.read_meta("/z").unwrap().as_deref(), Some(&b"v13-zx"[..]), "X: its metadata from before v14");
    let x_meta_vv = x.meta_stream_vv("/z").unwrap().expect("X: a Meta stream");
    let x_vv = content(&head(&x, "/z")).vv.clone();

    let patch = bytes(9, 4 * KIB);
    y.write("/z", 0, &patch).expect("Y writes /z");
    let mut want = bytes(3, 64 * KIB);
    want[..patch.len()].copy_from_slice(&patch);
    let y_head = head(&y, "/z");
    assert!(matches!(y_head.signed, Signed::V14 { .. }), "Y: the v14 form");
    let y_vv = content(&y_head).vv.clone();
    assert!(y_vv.dominates(&x_vv) && y_vv != x_vv, "Y's record is a fast-forward for X");
    let y_meta_vv = y.meta_stream_vv("/z").unwrap().expect("Y: a Meta stream");
    assert!(!y_meta_vv.dominates(&x_meta_vv), "Y has not seen X's metadata change");

    pull(&y, &mut x, "/z");
    let h = head(&x, "/z");
    assert!(h.concurrent_strains.is_empty(), "X: no strain");
    assert!(matches!(h.signed, Signed::V14 { signature: None, .. }), "X: a v14 record of X");
    assert_eq!(x.read("/z").unwrap(), want, "X: Y's content");
    assert_eq!(x.read_meta("/z").unwrap().as_deref(), Some(&b"v13-zx"[..]), "X keeps its metadata");
    assert_eq!(x.meta_stream_vv("/z").unwrap(), Some(x_meta_vv), "X keeps its Meta VV");
    let xv = content(&h).vv.clone();
    assert!(
        xv.dominates(&y_vv) && xv.latest_dot() == pack_dot(X_ALIAS, xv.get(X_ALIAS)) && xv.latest_dot() > y_vv.latest_dot(),
        "X: a dot of its own beyond Y's VV: {xv:?} vs {y_vv:?}"
    );

    pull(&x, &mut y, "/z");
    let hy = head(&y, "/z");
    assert!(hy.concurrent_strains.is_empty(), "Y: a fast-forward, no strain");
    assert_eq!(hy.signed, h.signed, "Y: X's signed part");
    assert_eq!(content(&hy).vv, xv, "Y: X's VV");
    assert_eq!(y.read_meta("/z").unwrap().as_deref(), Some(&b"v13-zx"[..]), "Y: X's metadata");
    assert_eq!(y.read("/z").unwrap(), want, "Y: its content");
}

/// With an Altrecord: X holds a metadata change of /z from before v14,
/// Y's newer Altrecord changes fragment 2, whose block X does not have.  The
/// fast-forward record would have to stay an Altrecord with Y's metadata
/// (no v14 form without the block); the import keeps both states
/// instead, as a merge that cannot name the MACs does: X's head with
/// X's metadata, Y's record as a strain with Y's.  Before, X's metadata
/// were replaced.
#[test]
fn alt_fast_forward_without_block_keeps_old_meta() {
    let dir = TempDir::new().unwrap();
    let px = copy_of(&dir, "v13.sfs", "x.sfs");
    let py = copy_of(&dir, "v13.sfs", "y.sfs");
    forge_old_meta_change(&px, "/z", b"v13-zx");
    forge_unsigned_alt_head(&py, "/z", y_frag2);
    let mut x = Engine::open_with_key(&px, ROOT_V13).unwrap();
    x.set_local_alias(X_ALIAS);
    let y = Engine::open_with_key(&py, ROOT_V13).unwrap();
    let x_head = head(&x, "/z");
    let y_head = head(&y, "/z");
    assert!(content(&y_head).vv.dominates(&content(&x_head).vv), "Y's record is newer");

    x.import_record(&y.export_record(b"/z").unwrap()).expect("X imports Y's /z");
    let primary = head(&x, "/z");
    assert_eq!(x.read_meta("/z").unwrap().as_deref(), Some(&b"v13-zx"[..]), "X keeps its metadata");
    assert_eq!(content(&primary).vv, content(&x_head).vv, "X's head keeps its content");
    assert_eq!(primary.concurrent_strains.len(), 1, "X: Y's record is a strain");
    let strain = x.read_record_at(primary.concurrent_strains[0]).unwrap();
    assert_eq!(strain.signed, y_head.signed, "the strain is Y's Altrecord");
    let (sm, ym) = (
        strain.streams[StreamKind::Meta as usize].as_ref().expect("the strain carries Y's metadata"),
        y_head.streams[StreamKind::Meta as usize].as_ref().unwrap(),
    );
    assert_eq!((sm.frags[0].version, &sm.vv), (ym.frags[0].version, &ym.vv), "Y's Meta stream");
}

/// An Altrecord carries no change of names (a change of names takes
/// the v14 form, `change_names`), so its import adds its name and removes
/// no local one.  X has the names /z and /z2 for /z, its head an Altrecord
/// (`x_with_two_names`).  X keeps both after importing the same Altrecord
/// (from S), a newer one (Y, a dot of Y), and a v14 record that took the
/// names of its catalog (W writes /z: a binding without a dot).  Before,
/// the incoming name replaced both.
#[test]
fn alt_record_keeps_local_hardlinks() {
    let dir = TempDir::new().unwrap();

    // The same Altrecord.
    let mut x = x_with_two_names(&dir, "x1.sfs");
    let uuid = x.uuid_for_path("/z").unwrap();
    let s = Engine::open_with_key(&copy_of(&dir, "v13.sfs", "s.sfs"), ROOT_V13).unwrap();
    x.import_record(&s.export_record(b"/z").unwrap()).expect("X imports S's /z");
    assert_eq!(names_of(&x, uuid), two_names(), "the same Altrecord: both names");
    assert_eq!(x.uuid_for_path("/z2").unwrap(), uuid, "/z2 is in the catalog");

    // A newer Altrecord (a fast-forward).
    let mut x = x_with_two_names(&dir, "x2.sfs");
    let py = copy_of(&dir, "v13.sfs", "y.sfs");
    forge_unsigned_alt_head(&py, "/z", y_dot);
    let y = Engine::open_with_key(&py, ROOT_V13).unwrap();
    x.import_record(&y.export_record(b"/z").unwrap()).expect("X imports Y's /z");
    let h = head(&x, "/z");
    assert!(matches!(h.signed, Signed::Alt { .. }), "X: Y's Altrecord");
    assert_eq!(content(&h).vv, content(&head(&y, "/z")).vv, "X: Y's VV");
    assert_eq!(names_of(&x, uuid), two_names(), "a newer Altrecord: both names");
    assert_eq!(x.uuid_for_path("/z2").unwrap(), uuid, "/z2 is in the catalog");

    // A v14 record with the names of its catalog.
    let mut x = x_with_two_names(&dir, "x3.sfs");
    let mut w = Engine::open_with_key(&copy_of(&dir, "v13.sfs", "w.sfs"), ROOT_V13).unwrap();
    w.set_local_alias(6);
    let patch = bytes(9, 4 * KIB);
    w.write("/z", 0, &patch).expect("W writes /z");
    let mut want = bytes(3, 64 * KIB);
    want[..patch.len()].copy_from_slice(&patch);
    let wb = w.binding_of(uuid).unwrap().expect("W: a binding");
    assert_eq!(wb.vv, VersionVector::new(), "W: the names of its catalog, without a dot");
    assert_eq!(names_of(&w, uuid), vec![b"z".to_vec()], "W: one name");
    pull(&w, &mut x, "/z");
    assert_eq!(x.read("/z").unwrap(), want, "X: W's content");
    assert_eq!(names_of(&x, uuid), two_names(), "a v14 record without a dot in its binding: both names");
    assert_eq!(x.read("/z2").unwrap(), want, "/z2 names the unit");
}

/// An implicit directory (`ensure_dir_path`) has a Meta stream without
/// a fragment.  Its projection carries no metadata, its signed part the
/// empty stream; a replica without the directory takes it from the record,
/// in each sign mode, with the author's signed part.  A rename of the
/// directory reaches it the same way.  Before, the import refused the
/// record (metadata presence), and a sync round that pulled it ended.
#[test]
fn implicit_directory_reaches_a_new_replica() {
    use sfs_core::version::store::implicit_dir_uuid;
    for mode in ["Unsigned", "Signed", "WriterSet"] {
        let dir = TempDir::new().unwrap();
        let create = |name: &str| {
            let path = dir.path().join(name);
            let created = match mode {
                "Unsigned" => Engine::create_with_key(&path, ROOT),
                "Signed" => Engine::create_signed_with_key(&path, ROOT, WRITER),
                _ => Engine::create_writerset_with_key(&path, ROOT, WRITER),
            };
            created.unwrap_or_else(|e| panic!("{mode}: create {name}: {e}"))
        };
        let mut a = create("a.sfs");
        a.set_local_alias(1);
        let mut b = create("b.sfs");
        b.set_local_alias(2);

        a.create_unit("/d/f").unwrap();
        a.write("/d/f", 0, b"f").unwrap();
        let d = a.uuid_for_path("/d").unwrap();
        assert_eq!(d, implicit_dir_uuid(b"/d"), "{mode}: /d is an implicit directory");
        let ha = head(&a, "/d");
        let sm = ha.streams[StreamKind::Meta as usize].as_ref().expect("a Meta stream");
        assert!(sm.frags.is_empty(), "{mode}: the Meta stream has no fragment");

        b.import_record(&a.export_record(b"/d").unwrap()).unwrap_or_else(|e| panic!("{mode}: import /d: {e}"));
        let hb = head(&b, "/d");
        assert_eq!(b.uuid_for_path("/d").unwrap(), d, "{mode}: /d");
        assert_eq!(hb.signed, ha.signed, "{mode}: the author's signed part");
        assert_eq!(hb.signing_payload(), ha.signing_payload(), "{mode}: the same signed part");
        assert_eq!(b.read_meta("/d").unwrap(), None, "{mode}: no metadata");
        pull(&a, &mut b, "/d/f");
        assert_eq!(b.read("/d/f").unwrap(), b"f", "{mode}: /d/f");

        a.rename_prefix("/d", "/D").unwrap();
        b.import_record(&a.export_record(b"/D").unwrap()).unwrap_or_else(|e| panic!("{mode}: import /D: {e}"));
        assert_eq!(b.uuid_for_path("/D").unwrap(), d, "{mode}: the directory under its new name");
        assert_eq!(head(&b, "/D").signed, head(&a, "/D").signed, "{mode}: the author's signed part after the rename");
        assert_eq!(b.read("/D/f").unwrap(), b"f", "{mode}: /D/f");
        assert!(b.read("/d/f").is_err(), "{mode}: /d/f is gone");
    }
}

/// A replica that cannot sign a record of its own (a Signed
/// container opened without the signing key) takes the author's state where
/// the import would merge into a record of its own.  K holds a metadata change of
/// /m that the writer W has not seen: a dot of K in the Meta VV, the Content
/// VV as it was (the state `write_meta` before v14 left; forged and signed
/// again with W's key; metadata, version and MAC as they were).  W writes
/// new metadata.  K's sync round ends without `Err` and K has W's record:
/// W's metadata, Meta VV and signed part.  Before, 4c merged into a record K
/// could not sign, and every round ended with `Err`.
#[test]
fn keyless_replica_takes_author_meta() {
    const K_ALIAS: u16 = 5;
    let dir = TempDir::new().unwrap();
    let (pw, pk) = (dir.path().join("w.sfs"), dir.path().join("k.sfs"));
    {
        let mut w = Engine::create_signed_with_key(&pw, ROOT, WRITER).unwrap();
        w.set_local_alias(1);
        w.create_unit_with_meta("/m", b"meta-0").unwrap();
        w.write("/m", 0, &bytes(6, 20 * KIB)).unwrap();
    }
    std::fs::copy(&pw, &pk).unwrap();
    {
        let mut e = Engine::open_with_key(&pk, ROOT).unwrap();
        let addr = e.head_record_addr("/m").unwrap();
        let mut rec = e.read_record_at(addr).unwrap();
        let Signed::V14 { write_epoch, .. } = rec.signed else { panic!("/m: a v14 record") };
        rec.streams[StreamKind::Meta as usize].as_mut().expect("a Meta stream").vv.bump(K_ALIAS).unwrap();
        rec.signed = Signed::V14 { write_epoch, signature: None };
        let (_, sk) = keypair_from_seed(&WRITER);
        let sig = sfs_core::crypto::sign::sign(&sk, &rec.signed_message(&e.container_id().unwrap().unwrap()));
        rec.signed = Signed::V14 { write_epoch, signature: Some(sig) };
        reseal_in_place(&mut e, addr, &rec);
    }
    let mut w = Engine::open_signed_with_key(&pw, ROOT, WRITER).unwrap();
    w.set_local_alias(1);
    let mut k = Engine::open_with_key(&pk, ROOT).expect("open K without the signing key");
    k.set_local_alias(K_ALIAS);
    let k_meta_vv = k.meta_stream_vv("/m").unwrap().expect("K: a Meta stream");
    assert_ne!(k_meta_vv.get(K_ALIAS), 0, "K: its metadata change");

    w.write_meta("/m", b"meta-1").unwrap();
    let w_meta_vv = w.meta_stream_vv("/m").unwrap().expect("W: a Meta stream");
    assert!(!w_meta_vv.dominates(&k_meta_vv), "W has not seen K's metadata change");
    assert!(
        content(&head(&w, "/m")).vv.dominates(&content(&head(&k, "/m")).vv),
        "W's record is a fast-forward for K"
    );

    let mut t = LocalTransport::new();
    SyncEngine::sync(&mut w, &mut t, ACCOUNT).expect("W's round");
    let rep = SyncEngine::sync(&mut k, &mut t, ACCOUNT).expect("K's round ends without Err");
    assert_eq!(rep.skipped, vec![], "K skips nothing");
    let (hk, hw) = (head(&k, "/m"), head(&w, "/m"));
    assert_eq!(hk.signed, hw.signed, "K: W's signed part");
    assert_eq!(k.read_meta("/m").unwrap().as_deref(), Some(&b"meta-1"[..]), "K: W's metadata");
    assert_eq!(k.meta_stream_vv("/m").unwrap(), Some(w_meta_vv), "K: W's Meta VV");
    assert_eq!(k.read("/m").unwrap(), w.read("/m").unwrap(), "K: W's content");
    let again = SyncEngine::sync(&mut k, &mut t, ACCOUNT).expect("K's next round");
    assert_eq!(again.skipped, vec![], "K's next round skips nothing");
}

/// A directory has one name, an import adds none to it.  Y, a copy of
/// `names_rc2.sfs`, renames the directory /e to /E as rc.2 did (the catalog
/// keys alone, /e → /E and /e/h → /E/h; the record stays the Altrecord).
/// X, another copy, imports Y's record of the directory: one name /E, the
/// entry /E/h below it, /e gone.
#[test]
fn alt_directory_renamed_before_v14_moves() {
    const ROOT_NAMES: [u8; 32] = [0x22; 32];
    let dir = TempDir::new().unwrap();
    let mut y = Engine::open_with_key(&copy_of(&dir, "names_rc2.sfs", "y.sfs"), ROOT_NAMES).unwrap();
    y.set_local_alias(2);
    let e = y.uuid_for_path("/e").unwrap();
    let h = y.uuid_for_path("/e/h").unwrap();
    y.debug_add_catalog_key("/e", "/E").unwrap();
    y.debug_add_catalog_key("/e/h", "/E/h").unwrap();
    y.debug_remove_catalog_key("/e/h").unwrap();
    y.debug_remove_catalog_key("/e").unwrap();
    assert!(matches!(head(&y, "/E").signed, Signed::Alt { .. }), "Y: the directory is an Altrecord");

    let mut x = Engine::open_with_key(&copy_of(&dir, "names_rc2.sfs", "x.sfs"), ROOT_NAMES).unwrap();
    x.set_local_alias(1);
    x.import_record(&y.export_record(b"/E").unwrap()).expect("X imports Y's /E");
    assert_eq!(names_of(&x, e), vec![b"E".to_vec()], "X: the directory has one name");
    assert_eq!(x.uuid_for_path("/E").unwrap(), e, "X: /E");
    assert!(x.uuid_for_path("/e").is_err(), "X: /e is gone");
    assert_eq!(x.uuid_for_path("/E/h").unwrap(), h, "X: the entry moved along");
    assert_eq!(x.read("/E/h").unwrap(), b"h", "X: /E/h");
    assert!(matches!(head(&x, "/E").signed, Signed::Alt { .. }), "X: the directory stays an Altrecord");
}

/// With concurrent Meta VVs: X holds a metadata change of /z from
/// before v14 (a dot of X), Y changes the metadata in v14 (a dot of Y, and
/// of Y in the Content VV: a fast-forward for X).  X's 4c takes the larger
/// dot, Y's (`meta_merge`: in v14 a new dot is larger than all it has seen),
/// under the join of both Meta VVs, and the head gets a dot of X.  Y takes X's
/// record as it is.
#[test]
fn fast_forward_with_concurrent_old_meta_takes_the_join() {
    let dir = TempDir::new().unwrap();
    let px = copy_of(&dir, "v13.sfs", "x.sfs");
    let py = copy_of(&dir, "v13.sfs", "y.sfs");
    forge_old_meta_change(&px, "/z", b"v13-zx");
    let mut x = Engine::open_with_key(&px, ROOT_V13).unwrap();
    x.set_local_alias(X_ALIAS);
    let mut y = Engine::open_with_key(&py, ROOT_V13).unwrap();
    y.set_local_alias(Y_ALIAS);
    y.write_meta("/z", b"y-meta").expect("Y writes the metadata of /z");

    let x_meta_vv = x.meta_stream_vv("/z").unwrap().unwrap();
    let y_meta_vv = y.meta_stream_vv("/z").unwrap().unwrap();
    assert!(!x_meta_vv.dominates(&y_meta_vv) && !y_meta_vv.dominates(&x_meta_vv), "concurrent Meta VVs");
    assert_eq!((x_meta_vv.get(X_ALIAS), y_meta_vv.get(Y_ALIAS)), (1, 2), "one dot each");
    let join = x_meta_vv.join(&y_meta_vv);
    let y_vv = content(&head(&y, "/z")).vv.clone();
    assert!(y_vv.dominates(&content(&head(&x, "/z")).vv), "Y's record is a fast-forward for X");

    pull(&y, &mut x, "/z");
    let h = head(&x, "/z");
    assert!(matches!(h.signed, Signed::V14 { signature: None, .. }), "X: a v14 record of X");
    assert_eq!(x.read_meta("/z").unwrap().as_deref(), Some(&b"y-meta"[..]), "X: Y's metadata (the larger dot)");
    assert_eq!(x.meta_stream_vv("/z").unwrap(), Some(join.clone()), "X: the join of both Meta VVs");
    let xv = content(&h).vv.clone();
    assert!(
        xv.dominates(&y_vv) && xv.latest_dot() == pack_dot(X_ALIAS, xv.get(X_ALIAS)) && xv.latest_dot() > y_vv.latest_dot(),
        "X: a dot of its own beyond Y's VV: {xv:?} vs {y_vv:?}"
    );
    assert_eq!(x.read("/z").unwrap(), bytes(3, 64 * KIB), "X: the content");

    pull(&x, &mut y, "/z");
    let hy = head(&y, "/z");
    assert_eq!(hy.signed, h.signed, "Y: X's signed part");
    assert_eq!(y.meta_stream_vv("/z").unwrap(), Some(join), "Y: the join");
    assert_eq!(y.read_meta("/z").unwrap().as_deref(), Some(&b"y-meta"[..]), "Y: the metadata");
}

/// A name removed in v14 (a dot in the binding) wins over names a replica
/// derived from its catalog, and that replica passes the removal on: W
/// removes /z2, X takes it from W, V from X.  X and V hold /z as an
/// Altrecord with both names.
#[test]
fn a_removed_name_passes_over_derived_bindings() {
    let dir = TempDir::new().unwrap();
    let mut w = x_with_two_names(&dir, "w.sfs");
    w.set_local_alias(6);
    let mut x = x_with_two_names(&dir, "x.sfs");
    let mut v = x_with_two_names(&dir, "v.sfs");
    v.set_local_alias(7);
    let uuid = w.uuid_for_path("/z").unwrap();

    w.remove("/z2").expect("W removes one name");
    assert_eq!(w.binding_of(uuid).unwrap().unwrap().vv.get(6), 1, "W: the removal has a dot");
    pull(&w, &mut x, "/z");
    pull(&x, &mut v, "/z");
    for (who, e) in [("X", &x), ("V", &v)] {
        assert_eq!(names_of(e, uuid), vec![b"z".to_vec()], "{who}: one name");
        assert!(e.uuid_for_path("/z2").is_err(), "{who}: /z2 is gone");
        assert_eq!(e.read("/z").unwrap(), bytes(3, 64 * KIB), "{who}: content");
        assert_eq!(head(e, "/z").signed, head(&w, "/z").signed, "{who}: W's signed part");
    }
}

/// The merge of `unsigned_merge_with_alt_input_has_own_dot` through the
/// store: X's round pulls Y's Altrecord and merges, its next one pushes the
/// merge, which differs from X's own state in the version vector alone; Y's
/// next round takes it.  Without a dot of its own the store would count the merge as
/// there already.
#[test]
fn a_merge_with_an_altrecord_reaches_the_other_replica_through_the_store() {
    let dir = TempDir::new().unwrap();
    let px = copy_of(&dir, "v13.sfs", "x.sfs");
    let py = copy_of(&dir, "v13.sfs", "y.sfs");
    forge_unsigned_alt_head(&py, "/z", y_dot);
    let open = |p: &Path, alias: u16| {
        let mut e = Engine::open_with_key(p, ROOT_V13).unwrap();
        e.set_local_alias(alias);
        e.set_ranked_caps_override(gcm_first());
        e
    };
    let (mut x, mut y) = (open(&px, X_ALIAS), open(&py, Y_ALIAS));
    let mut t = LocalTransport::new();
    let round = |e: &mut Engine, t: &mut LocalTransport, who: &str| {
        let rep = SyncEngine::sync(e, t, ACCOUNT).unwrap_or_else(|err| panic!("{who}: {err}"));
        assert_eq!(rep.skipped, vec![], "{who} skips nothing");
    };

    round(&mut y, &mut t, "Y, first round");
    let patch = bytes(8, 4 * KIB);
    x.write("/z", 0, &patch).unwrap();
    let mut want = bytes(3, 64 * KIB);
    want[..patch.len()].copy_from_slice(&patch);
    round(&mut x, &mut t, "X, merging round");
    let merged = head(&x, "/z");
    assert!(merged.concurrent_strains.is_empty(), "X: an auto-merge");
    assert_eq!(content(&merged).vv.get(Y_ALIAS), 1, "X: Y's dot is in it");
    round(&mut x, &mut t, "X, pushing round");

    round(&mut y, &mut t, "Y, second round");
    let hy = head(&y, "/z");
    assert_eq!(content(&hy).vv, content(&merged).vv, "Y: the merge's version vector");
    assert_eq!(hy.signed, merged.signed, "Y: the merge's signed part");
    assert_eq!(y.read("/z").unwrap(), want, "Y: X's change");
}

/// One sync of the owner's replica makes the Writer-Set of an rc.2 container
/// name it, and the next one brings that set to a member's replica.
#[test]
fn a_sync_binds_the_writer_set_of_rc2() {
    let dir = TempDir::new().unwrap();
    let mut a = Engine::open_writerset_with_key(&copy_of(&dir, "signed_rc2.sfs", "a.sfs"), ROOT_RC2, SEED_A).unwrap();
    let grant = a.grant_read(&Identity::from_seed(&SEED_B).x25519_pubkey()).unwrap();
    let mut b = Engine::open_with_grant_and_signing(&copy_of(&dir, "signed_rc2.sfs", "b.sfs"), &grant, &SEED_B).unwrap();
    a.set_local_alias(1);
    b.set_local_alias(2);
    let mut t = LocalTransport::new();
    // The member first: its store holds the old set, and it signs none.
    SyncEngine::sync(&mut b, &mut t, ACCOUNT).unwrap();
    let id = a.container_id().unwrap().unwrap();
    let named = |e: &Engine| e.current_writer_set().unwrap().container == id;
    assert!(!named(&b));
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();
    assert!(named(&a));
    let rep = SyncEngine::sync(&mut b, &mut t, ACCOUNT).unwrap();
    assert_eq!(rep.skipped, vec![]);
    assert!(named(&b));
    assert_eq!(a.current_writer_set(), b.current_writer_set());
    b.write("/b", 0, b"from B").unwrap();
    SyncEngine::sync(&mut b, &mut t, ACCOUNT).unwrap();
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();
    assert_eq!(a.read_at("/b", 0, 6).unwrap(), b"from B");
}
