//! From the record form before v14 to v14: every change that converts an
//! Altrecord, conflicts with an input in the old form, blocks for a record
//! without MACs, and the MAC of the metadata in a projection before v14.
//!
//! `v13.sfs` (generator `fixtures/gen_v13`, used as a copy only): unsigned,
//! GCM, root key `[0x13; 32]`, `/z` = `bytes(3, 64 KiB)` (four fragments of
//! 16 KiB) with metadata "v13-zm".

use std::path::{Path, PathBuf};

use sfs_core::alt;
use sfs_core::alt::record::{AltRecord, AltStreamMeta};
use sfs_core::block::pack_dot;
use sfs_core::container::segment::BlockLoc;
use sfs_core::crypto::integrity::{derive_integrity_key, frag_mac};
use sfs_core::crypto::{
    derive_meta_key, keypair_from_seed, sign, AeadAes256Gcm, BlockCtx, CipherRegistry, CIPHER_AES256_GCM,
    CIPHER_AES256_GCM_NT,
};
use sfs_core::unit::{Signed, StreamKind, StreamMeta, UnitRecord};
use sfs_core::version::store::{Engine, Resolution};
use sfs_core::version::vector::VersionVector;
use sfs_core::Error;
use tempfile::TempDir;

const ROOT: [u8; 32] = [0x13; 32];
const X_ALIAS: u16 = 3;
const Y_ALIAS: u16 = 4;
const KIB: usize = 1024;

fn copy_of(dir: &TempDir, as_name: &str) -> PathBuf {
    let from = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v13.sfs");
    let to = dir.path().join(as_name);
    std::fs::copy(from, &to).expect("copy fixture");
    to
}

/// The content the generators wrote.
fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn head(e: &Engine, path: &str) -> UnitRecord {
    e.read_record_at(e.head_record_addr(path).expect("head address")).expect("head record")
}

fn content(rec: &UnitRecord) -> &StreamMeta {
    rec.streams[StreamKind::Content as usize].as_ref().expect("content stream")
}

/// `rec` has the v14 form and names the MAC of every fragment: the Content
/// over `want`, the Meta stream over `meta`.
fn assert_v14(rec: &UnitRecord, want: &[u8], meta: &[u8], what: &str) {
    assert!(matches!(rec.signed, Signed::V14 { signature: None, .. }), "{what}: the v14 form, got {:?}", rec.signed);
    assert!(rec.binding.is_some(), "{what}: the record names its binding");
    let k_int = derive_integrity_key(&ROOT);
    let sm = content(rec);
    let fragsize = 1usize << sm.fragsize_exp;
    for (f, e) in sm.frags.iter().enumerate() {
        let part = &want[f * fragsize..((f + 1) * fragsize).min(want.len())];
        // `frag_mac` gives the MAC of a hole for version 0.
        let mac = frag_mac(&k_int, &rec.uuid, StreamKind::Content as u8, f as u32, e.version, part);
        assert_eq!(e.mac, mac, "{what}: MAC of fragment {f}");
    }
    let msm = rec.streams[StreamKind::Meta as usize].as_ref().expect("meta stream");
    let m = &msm.frags[0];
    let mac = frag_mac(&k_int, &rec.uuid, StreamKind::Meta as u8, 0, m.version, meta);
    assert_eq!(m.mac, mac, "{what}: MAC of the metadata");
}

/// The old signed part of `rec`, an unsigned record before v14 without MACs.
fn old_signed_part(rec: &UnitRecord) -> Signed {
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
    let old = AltRecord {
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
    };
    Signed::Alt { payload: alt::record::signing_payload(&old), signature: None }
}

/// Changes the head of `/z` in the copy at `file` by `change` and seals it in
/// place, still in the old form.  A changed fragment's block is written by
/// `change` through the engine.
fn forge_alt_head(file: &Path, change: impl FnOnce(&mut Engine, &mut UnitRecord)) {
    let mut e = Engine::open_with_key(file, ROOT).expect("open the copy");
    let addr = e.head_record_addr("/z").unwrap();
    let mut rec = e.read_record_at(addr).unwrap();
    assert_eq!(old_signed_part(&rec), rec.signed, "the old signed part from the record's fields");
    change(&mut e, &mut rec);
    rec.signed = old_signed_part(&rec);
    e.debug_reseal_record_at(addr, &rec).unwrap();
}

/// Y's change of fragment 2 of `/z` before v14: `data` sealed into the
/// fragment's block under a dot of Y.
fn change_fragment_2(data: &[u8]) -> impl FnOnce(&mut Engine, &mut UnitRecord) + '_ {
    move |e, rec| {
        let (uuid, key_epoch) = (rec.uuid, e.header().key_epoch);
        let sm = rec.streams[StreamKind::Content as usize].as_mut().unwrap();
        let n = sm.vv.bump(Y_ALIAS).unwrap();
        let f = &mut sm.frags[2];
        f.version = pack_dot(Y_ALIAS, n);
        assert_eq!(f.suite, CIPHER_AES256_GCM, "suite 1: the tag is in the block");
        let ctx = BlockCtx { uuid, frag: 2, version: f.version, key_epoch };
        let sealed = CipherRegistry::get(f.suite).unwrap().seal(&ROOT, &ctx, data).unwrap();
        assert_eq!(sealed.len(), f.loc.len as usize, "the new block has the old one's size");
        e.debug_write_raw(f.loc.addr, &sealed).unwrap();
    }
}

/// Imports the record of `/z`, then every block its head and strains here
/// name and lack.
fn pull(from: &Engine, to: &mut Engine) {
    to.import_record(&from.export_record(b"/z").expect("export")).expect("import");
    let primary = head(to, "/z");
    let mut recs = vec![primary.clone()];
    recs.extend(primary.concurrent_strains.iter().map(|&a| to.read_record_at(a).unwrap()));
    for rec in recs {
        let sm = content(&rec);
        for (f, e) in sm.frags.iter().enumerate() {
            if e.version == 0 || e.loc != (BlockLoc { addr: 0, len: 0 }) {
                continue;
            }
            // A version only the receiver's own strain names is not there.
            let Ok((ct, suite)) = from.export_block(rec.uuid, f as u32, e.version) else { continue };
            let len = if f + 1 == sm.frags.len() { sm.last_frag_length } else { 1 << sm.fragsize_exp };
            to.import_block(rec.uuid, f as u32, e.version, &ct, len, suite).expect("import the block");
        }
    }
}

// ── Changes ──────────────────────────────────────────────────────────────────

/// Each change of a unit writes its record in the v14 form, with the MAC of
/// every fragment, also of those it does not touch.  (`write`:
/// `record_forms.rs`.)
#[test]
fn every_change_of_an_altrecord_gives_v14() {
    type Change = fn(&mut Engine) -> sfs_core::Result<()>;
    let old = bytes(3, 64 * KIB);
    let mut longer = old.clone();
    longer.resize(70_000, 0);
    // What, the change, the path after it, its content and its metadata.
    type Case = (&'static str, Change, &'static str, Vec<u8>, &'static [u8]);
    let cases: [Case; 6] = [
        ("rename", |e| e.rename("/z", "/z1"), "/z1", old.clone(), b"v13-zm"),
        ("link", |e| e.link("/z", "/z1"), "/z1", old.clone(), b"v13-zm"),
        ("truncate", |e| e.truncate("/z", 20_000), "/z", old[..20_000].to_vec(), b"v13-zm"),
        ("extend", |e| e.extend("/z", 70_000), "/z", longer, b"v13-zm"),
        ("write_meta", |e| e.write_meta("/z", b"new"), "/z", old.clone(), b"new"),
        (
            "remove one of two names",
            |e| {
                // The second name as before v14: the catalog key alone.
                e.debug_add_catalog_key("/z", "/z1")?;
                e.remove("/z")
            },
            "/z1",
            old.clone(),
            b"v13-zm",
        ),
    ];
    for (what, change, path, want, meta) in cases {
        let dir = TempDir::new().unwrap();
        let file = copy_of(&dir, "c.sfs");
        let mut e = Engine::open_with_key(&file, ROOT).unwrap();
        assert!(matches!(head(&e, "/z").signed, Signed::Alt { .. }), "{what}: the fixture has the old form");
        change(&mut e).unwrap_or_else(|err| panic!("{what}: {err}"));
        let rec = head(&e, path);
        assert_eq!(e.read(path).unwrap(), want, "{what}: content");
        assert_eq!(e.read_meta(path).unwrap().as_deref(), Some(meta), "{what}: metadata");
        assert_v14(&rec, &want, meta, what);
        drop(e);
        let e = Engine::open_with_key(&file, ROOT).unwrap();
        assert_eq!(head(&e, path), rec, "{what}: the same record after reopen");
        assert_eq!(e.read(path).unwrap(), want, "{what}: content after reopen");
    }
}

/// `remove` of the only name: the record says so itself, with a dot, so the
/// removal reaches other replicas.
#[test]
fn remove_of_an_altrecord_is_in_its_record() {
    let dir = TempDir::new().unwrap();
    let mut e = Engine::open_with_key(&copy_of(&dir, "c.sfs"), ROOT).unwrap();
    e.set_local_alias(X_ALIAS);
    let uuid = e.uuid_for_path("/z").unwrap();
    e.remove("/z").unwrap();
    assert!(e.uuid_for_path("/z").is_err());
    let binding = e.binding_of(uuid).unwrap().expect("a binding");
    assert!(binding.names.is_empty(), "no name left: {:?}", binding.names);
    assert_eq!(binding.vv.get(X_ALIAS), 1, "the removal has a dot");
}

/// The MAC covers the logical bytes of a fragment.  A block may carry bytes
/// past its end (padding): here the last fragment ends at 10 000 of the
/// 16 384 bytes its block holds.
#[test]
fn conversion_cuts_a_fragment_at_its_logical_length() {
    let dir = TempDir::new().unwrap();
    let file = copy_of(&dir, "c.sfs");
    forge_alt_head(&file, |_, rec| {
        let sm = rec.streams[StreamKind::Content as usize].as_mut().unwrap();
        assert_eq!((sm.fragsize_exp, sm.last_frag_length), (14, 16 * KIB as u32));
        sm.last_frag_length = 10_000;
    });
    let mut e = Engine::open_with_key(&file, ROOT).unwrap();
    let want = bytes(3, 64 * KIB)[..3 * 16 * KIB + 10_000].to_vec();
    assert_eq!(e.read("/z").unwrap(), want);
    e.write_meta("/z", b"m").unwrap();
    assert_eq!(e.read("/z").unwrap(), want);
    assert_v14(&head(&e, "/z"), &want, b"m", "padded last fragment");
}

// ── Conflicts ────────────────────────────────────────────────────────────────

/// Both replicas changed fragment 2 of `/z`, Y before v14 and X in v14.  The
/// unit has two states on either side; each resolution gives one v14 record,
/// whichever of the two is the primary.
#[test]
fn resolving_a_conflict_with_an_altrecord_gives_v14() {
    let (y_part, x_part) = (bytes(0x71, 16 * KIB), bytes(0x72, 16 * KIB));
    let at = 2 * 16 * KIB;
    let with = |part: &[u8]| {
        let mut c = bytes(3, 64 * KIB);
        c[at..at + part.len()].copy_from_slice(part);
        c
    };
    let (y_content, x_content) = (with(&y_part), with(&x_part));
    let merged = b"merged by hand".to_vec();

    for alt_is_primary in [true, false] {
        for choice in 0..3usize {
            let what = format!("Altrecord primary: {alt_is_primary}, choice {choice}");
            let dir = TempDir::new().unwrap();
            let (px, py) = (copy_of(&dir, "x.sfs"), copy_of(&dir, "y.sfs"));
            forge_alt_head(&py, change_fragment_2(&y_part));
            let mut y = Engine::open_with_key(&py, ROOT).unwrap();
            y.set_local_alias(Y_ALIAS);
            assert_eq!(y.read("/z").unwrap(), y_content, "{what}: Y's change before v14 reads");
            let mut x = Engine::open_with_key(&px, ROOT).unwrap();
            x.set_local_alias(X_ALIAS);
            x.write("/z", at as u64, &x_part).unwrap();

            let (mut e, primary, strain) = if alt_is_primary {
                pull(&x, &mut y);
                (y, &y_content, &x_content)
            } else {
                pull(&y, &mut x);
                (x, &x_content, &y_content)
            };
            let h = head(&e, "/z");
            assert_eq!(h.concurrent_strains.len(), 1, "{what}: a conflict");
            assert_eq!(matches!(h.signed, Signed::Alt { .. }), alt_is_primary, "{what}");
            assert_eq!(&e.read_strain("/z", 1).unwrap(), strain, "{what}: the strain reads");

            let (resolution, want) = match choice {
                0 => (Resolution::ChooseStrain(0), primary),
                1 => (Resolution::ChooseStrain(1), strain),
                _ => (Resolution::MergedContent(merged.clone()), &merged),
            };
            e.resolve_conflict(b"/z", resolution).unwrap_or_else(|err| panic!("{what}: {err}"));
            let rec = head(&e, "/z");
            assert!(rec.concurrent_strains.is_empty(), "{what}: resolved");
            assert_eq!(&e.read("/z").unwrap(), want, "{what}: content");
            assert_v14(&rec, want, b"v13-zm", &what);
        }
    }
}

// ── Blocks of a record without MACs ──────────────────────────────────────────

/// A replica in v14 (content suite 4) takes an Altrecord and its blocks.
/// Without a MAC only the tag of the cipher suite checks a block: a damaged
/// one is refused, one that a key holder sealed anew for the same version is
/// taken (`docs/SECURITY-MODEL.md`, section 4, item 9).  The blocks keep
/// suite 1, tag in the block, until `recipher(GCM)` moves them to suite 4.
#[test]
fn blocks_of_an_altrecord_are_checked_by_their_suite_and_move_to_suite_4() {
    let dir = TempDir::new().unwrap();
    let s = Engine::open_with_key(&copy_of(&dir, "s.sfs"), ROOT).unwrap();
    let mut z = Engine::create_with_key(&dir.path().join("z.sfs"), ROOT).unwrap();
    z.set_local_alias(5);
    assert_eq!(z.header().content_cipher, CIPHER_AES256_GCM_NT, "a new container writes suite 4");
    let uuid = z.import_record(&s.export_record(b"/z").unwrap()).unwrap();
    let signed = head(&z, "/z").signed;
    assert!(matches!(signed, Signed::Alt { .. }));

    let v0 = content(&head(&z, "/z")).frags[0].version;
    let (ct, suite) = s.export_block(uuid, 0, v0).unwrap();
    assert_eq!(suite, CIPHER_AES256_GCM);
    let mut damaged = ct.clone();
    damaged[100] ^= 1;
    let got = z.import_block(uuid, 0, v0, &damaged, 16 * KIB as u32, suite);
    assert!(matches!(got, Err(Error::BlockUnreadable { .. })), "a damaged block: {got:?}");
    let loc = content(&head(&z, "/z")).frags[0].loc;
    assert_eq!(loc, BlockLoc { addr: 0, len: 0 }, "the fragment stays a hole, to be fetched again");
    let ctx = BlockCtx { uuid, frag: 0, version: v0, key_epoch: 0 };
    let other = bytes(0x55, 16 * KIB);
    let resealed = CipherRegistry::get(suite).unwrap().seal(&ROOT, &ctx, &other).unwrap();
    z.import_block(uuid, 0, v0, &resealed, 16 * KIB as u32, suite).expect("no MAC to compare it with");

    pull(&s, &mut z);
    let mut want = bytes(3, 64 * KIB);
    want[..16 * KIB].copy_from_slice(&other);
    assert_eq!(z.read("/z").unwrap(), want);
    assert!(content(&head(&z, "/z")).frags.iter().all(|f| f.suite == CIPHER_AES256_GCM && f.tag.is_empty()));

    let moved = z.recipher(CIPHER_AES256_GCM).unwrap();
    assert_eq!(moved.len(), 4, "every fragment is sealed again: {moved:?}");
    let h = head(&z, "/z");
    assert!(content(&h).frags.iter().all(|f| f.suite == CIPHER_AES256_GCM_NT && f.tag.len() == 28));
    assert_eq!(h.signed, signed, "the signed part stays");
    assert_eq!(z.read("/z").unwrap(), want);
    let seq = z.header().commit_seq;
    assert!(z.recipher(CIPHER_AES256_GCM).unwrap().is_empty(), "nothing left to move");
    assert_eq!(z.header().commit_seq, seq, "no header commit for it");
}

// ── Metadata in a projection before v14 ──────────────────────────────────────

/// A directory `/d` with `meta`, as a projection before v14 of a signed
/// container: `sent` travels as the metadata, the signed part names the MAC
/// of `meta` when `with_mac`.
fn old_directory_projection(meta: &[u8], sent: &[u8], with_mac: bool, root: &[u8; 32], writer: &[u8; 32]) -> Vec<u8> {
    let uuid = [0xD1; 16];
    let mut vv = VersionVector::new();
    let version = pack_dot(1, vv.bump(1).unwrap());
    let mac = frag_mac(&derive_integrity_key(root), &uuid, StreamKind::Meta as u8, 0, version, meta);
    let rec = AltRecord {
        uuid,
        streams: [
            None,
            Some(AltStreamMeta {
                unit_map: vec![version],
                locations: vec![BlockLoc { addr: 0, len: 0 }],
                vv: vv.clone(),
                fragsize_exp: 0,
                // The sealed length: nonce, metadata, tag.
                last_frag_length: (12 + meta.len() + 16) as u32,
                pins: Vec::new(),
                macs: if with_mac { vec![mac] } else { Vec::new() },
                frag_tags: Vec::new(),
            }),
        ],
        parent: None,
        concurrent_strains: Vec::new(),
        content_suite: None,
        frag_suites: Vec::new(),
        signature: None,
        db: None,
        superseded: Vec::new(),
        binding: None,
        ws_key_epoch: None,
    };
    let payload = alt::record::signing_payload(&rec);
    let sig = sign(&keypair_from_seed(writer).1, &payload);

    let field = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(&(b.len() as u32).to_le_bytes());
        out.extend_from_slice(b);
    };
    let mut plain = Vec::new();
    field(&mut plain, b"/d");
    // No content: exponent, last length, no fragment, an empty vector.
    plain.push(0);
    plain.extend_from_slice(&0u32.to_le_bytes());
    plain.extend_from_slice(&0u32.to_le_bytes());
    field(&mut plain, &VersionVector::new().to_bytes());
    plain.extend_from_slice(&sig);
    field(&mut plain, &payload);
    plain.extend_from_slice(b"MSx1");
    plain.extend_from_slice(&[0, 1]);
    plain.extend_from_slice(&version.to_le_bytes());
    field(&mut plain, &vv.to_bytes());
    field(&mut plain, sent);

    // The envelope without key epoch.
    let nonce = [0x17u8; 12];
    let mut aad = uuid.to_vec();
    aad.extend_from_slice(b"rec-proj-v1");
    let mut out = uuid.to_vec();
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&AeadAes256Gcm::seal_with_nonce(&derive_meta_key(root), &nonce, &aad, &plain));
    out
}

/// An old signed part that carries MACs protects the metadata like a v14
/// one; without MACs a key holder can swap them (the limit named above).
#[test]
fn metadata_of_an_altrecord_with_macs_is_checked() {
    const SIGNED_ROOT: [u8; 32] = [0x5c; 32];
    const WRITER: [u8; 32] = [0x5d; 32];
    let dir = TempDir::new().unwrap();
    let replica = |name: &str| Engine::create_signed_with_key(&dir.path().join(name), SIGNED_ROOT, WRITER).unwrap();
    let blob = |sent: &[u8], with_mac| old_directory_projection(b"mode=755", sent, with_mac, &SIGNED_ROOT, &WRITER);

    let mut r = replica("genuine.sfs");
    r.import_record(&blob(b"mode=755", true)).expect("the author's metadata");
    assert_eq!(r.read_meta("/d").unwrap().as_deref(), Some(&b"mode=755"[..]));
    assert!(matches!(head(&r, "/d").signed, Signed::Alt { .. }));

    let mut r = replica("swapped.sfs");
    let got = r.import_record(&blob(b"mode=777", true));
    assert!(matches!(got, Err(Error::RecordRejected { .. })), "swapped metadata: {got:?}");
    assert!(r.uuid_for_path("/d").is_err(), "nothing imported");

    let mut r = replica("without.sfs");
    r.import_record(&blob(b"mode=777", false)).expect("no MAC to compare it with");
    assert_eq!(r.read_meta("/d").unwrap().as_deref(), Some(&b"mode=777"[..]));
}
