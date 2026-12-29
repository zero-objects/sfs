//! Readers of the layouts before v14 (`sfs_core::alt`).
//!
//! Format consolidation v14, task 1: the readers of the old layouts live in
//! `alt`; these tests pin what they read.  Fixtures are real bytes of the old
//! versions, used as copies only (never opened in place):
//!
//! - `signed_rc2.sfs`, `projections_rc2.bin` (generator `fixtures/gen_rc2`,
//!   sfs 1.0.0-rc.2): WriterSet container, root key `[0xA0; 32]`, owner A
//!   (signing seed `[0x11; 32]`), member B (identity seed `[0x22; 32]`);
//!   `/a` (200 KiB, written by A) and `/b` (3 MiB, written by B).

use std::path::PathBuf;

use sfs_core::alt;
use sfs_core::alt::record::{AltRecord, AltStreamMeta};
use sfs_core::container::header::SignMode;
use sfs_core::container::segment::BlockLoc;
use sfs_core::crypto::integrity::NO_CONTAINER;
use sfs_core::crypto::{derive_meta_key, keypair_from_seed, verify, AeadAes256Gcm, Identity, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::unit::{Binding, CommitBitmap, DbHead, NameEntry, Signed, UnitKind};
use sfs_core::version::store::{Engine, EvictedBlock};
use sfs_core::version::vector::VersionVector;
use sfs_core::version::writerset::WriterSet;
use tempfile::TempDir;

const ROOT_RC2: [u8; 32] = [0xA0; 32];
const SEED_A: [u8; 32] = [0x11; 32];
const SEED_B: [u8; 32] = [0x22; 32];

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(name)
}

/// A copy of a fixture in `dir`; the fixture itself is never opened.
fn copy_of(dir: &TempDir, name: &str) -> PathBuf {
    let to = dir.path().join(name);
    std::fs::copy(fixture(name), &to).expect("copy fixture");
    to
}

fn stream(frags: usize) -> AltStreamMeta {
    let mut vv = VersionVector::new();
    vv.bump(1).unwrap();
    vv.bump(2).unwrap();
    AltStreamMeta {
        unit_map: (1..=frags as u64).collect(),
        locations: (0..frags).map(|i| BlockLoc { addr: 0x4000 + i as u64 * 0x1000, len: 4096 }).collect(),
        vv,
        fragsize_exp: 12,
        last_frag_length: 100,
        pins: vec![CommitBitmap { commit: [7; 16], bits: vec![0b1010_0000] }],
        macs: (0..frags).map(|i| [0x40 + i as u8; 32]).collect(),
        frag_tags: (0..frags).map(|i| [0x80 + i as u8; 16]).collect(),
    }
}

/// `decode(encode(r)) == r` for a record with every interim field of v13:
/// binding, fragment MACs, detached tags, per-fragment suites and the signer's
/// Writer-Set key epoch.
#[test]
fn alt_record_roundtrip_with_interim_fields() {
    let mut meta = stream(1);
    meta.macs = vec![[0x55; 32]];
    meta.frag_tags = Vec::new();
    meta.fragsize_exp = 0;
    meta.pins = Vec::new();
    let binding = Binding::new_single(NameEntry { parent: [3; 16], name: b"name".to_vec() }, 2);
    let r = AltRecord {
        uuid: [9; 16],
        streams: [Some(stream(3)), Some(meta)],
        parent: Some(0x1000),
        concurrent_strains: vec![0x2000, 0x3000],
        content_suite: Some(1),
        frag_suites: vec![1, 3, 1],
        signature: Some([0xEE; 64]),
        db: Some(DbHead { store: [1; 16], pk: [2; 16], kind: UnitKind::KvRecord }),
        superseded: vec![0x5000],
        binding: Some(binding),
        ws_key_epoch: Some(4),
    };
    assert!(r.has_macs());
    let back = alt::record::decode(&r.encode()).unwrap();
    assert_eq!(back, r);

    // The signed payload carries the interim tails (`sfsu-mac`, `sfsu-ke`) and
    // parses back to the signed fields.
    let payload = alt::record::signing_payload(&r);
    assert!(payload.windows(8).any(|w| w == b"sfsu-mac"));
    assert!(payload.windows(7).any(|w| w == b"sfsu-ke"));
    let parsed = alt::record::parse_payload(&payload).unwrap();
    assert_eq!(parsed.uuid, r.uuid);
    assert_eq!(parsed.ws_key_epoch, Some(4));
    assert_eq!(parsed.binding, r.binding);
    assert_eq!(parsed.content.unwrap().macs, r.streams[0].as_ref().unwrap().macs);
}

/// The head records of both units of the rc.2 container verify against their
/// authors: `/a` against A, `/b` against B, over the payload the alt module
/// computes from the record (`UnitRecord::from_alt` keeps it in
/// `Signed::Alt`).
#[test]
fn alt_payload_verifies_rc2_signature() {
    let dir = TempDir::new().unwrap();
    let copy = copy_of(&dir, "signed_rc2.sfs");
    let mut e = Engine::open_read_only(&copy, ROOT_RC2).expect("open copy");
    e.ensure_writer_set_loaded().expect("writer set");

    let pk_a = keypair_from_seed(&SEED_A).0;
    let pk_b = Identity::from_seed(&SEED_B).signing_pubkey();
    for (path, author, other) in [("/a", pk_a, pk_b), ("/b", pk_b, pk_a)] {
        let r = e.read_record_at(e.head_record_addr(path).unwrap()).expect("head record");
        let Signed::Alt { payload, signature } = &r.signed else {
            panic!("{path}: an rc.2 record keeps its old signed part");
        };
        let sig = signature.unwrap_or_else(|| panic!("{path}: rc.2 record without signature"));
        assert_eq!(r.signing_payload(), *payload, "{path}");
        assert!(verify(&author, payload, &sig), "{path}: author's signature");
        assert!(!verify(&other, payload, &sig), "{path}: not the other member's");
        assert!(r.binding.is_none(), "{path}: names come from the catalog");
        let parsed = alt::record::parse_payload(payload).unwrap();
        assert!(
            parsed.binding.is_none() && parsed.ws_key_epoch.is_none() && parsed.content.unwrap().macs.is_empty(),
            "{path}: rc.2 has no interim fields"
        );
    }
}

/// A tail block written before the tag field (`b2`) decodes with no tag.
#[test]
fn tail_b2_decodes() {
    let payload = vec![0x5a; 100];
    let mut v2 = Vec::new();
    v2.extend_from_slice(&alt::tail::MAGIC_B2);
    v2.extend_from_slice(&[9u8; 16]);
    v2.extend_from_slice(&3u32.to_le_bytes());
    v2.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v2.extend_from_slice(&7u64.to_le_bytes());
    v2.extend_from_slice(&1u32.to_le_bytes());
    v2.extend_from_slice(&1_700_000_000i64.to_le_bytes());
    v2.extend_from_slice(&0u64.to_le_bytes());
    v2.extend_from_slice(&5u64.to_le_bytes());
    v2.extend_from_slice(&[1u8; 16]);
    v2.extend_from_slice(&payload);
    let crc = crc32fast::hash(&v2);
    v2.extend_from_slice(&crc.to_le_bytes());
    let ev = alt::tail::decode(&v2, payload.len(), sfs_core::version::store::alt_suites(CIPHER_AES256_GCM)).unwrap();
    assert_eq!((ev.uuid, ev.frag, ev.old_version, ev.target_commit_seq), ([9u8; 16], 3, 7, 5));
    assert_eq!(ev.commits, vec![[1u8; 16]]);
    assert_eq!(ev.bytes, payload);
    assert!(ev.tag.is_empty(), "no tag");
    assert_eq!(ev.suite, CIPHER_AES256_GCM, "no tag: the container's suite");
    assert_eq!(
        EvictedBlock::decode(&v2, payload.len(), sfs_core::version::store::alt_suites(CIPHER_AES256_GCM)).unwrap(),
        ev,
        "the public decode reads it the same"
    );
    // Under an XTS container the same block is suite 2.
    let xts = sfs_core::version::store::alt_suites(CIPHER_XTS_AES256);
    assert_eq!(EvictedBlock::decode(&v2, payload.len(), xts).unwrap().suite, CIPHER_XTS_AES256);
}

/// A Writer-Set blob in the old form (tag `sfsu-wset`), sealed by `owner`;
/// with `removed_at` appended when `with_epochs`.
fn old_writerset_blob(ws: &WriterSet, with_epochs: bool, owner: &sfs_core::crypto::SigningKeyHandle) -> Vec<u8> {
    let mut b = b"sfsu-wset".to_vec();
    b.extend_from_slice(&ws.epoch.to_le_bytes());
    b.extend_from_slice(&ws.key_epoch.to_le_bytes());
    b.extend_from_slice(&ws.owner_pubkey);
    b.extend_from_slice(&(ws.writers.len() as u32).to_le_bytes());
    for w in &ws.writers {
        b.extend_from_slice(w);
    }
    b.extend_from_slice(&(ws.removed.len() as u32).to_le_bytes());
    for r in &ws.removed {
        b.extend_from_slice(r);
    }
    if with_epochs {
        for at in &ws.removed_at {
            b.extend_from_slice(&at.to_le_bytes());
        }
    }
    let sig = sfs_core::crypto::sign(owner, &b);
    b.extend_from_slice(&sig);
    b
}

/// A Writer-Set sealed with `sfsu-wset` and without removal epochs opens with
/// zeros: the removal epoch is unknown and accepts no v14 record of the member.
#[test]
fn writerset_old_form_has_zero_removal_epochs() {
    let (owner_pk, owner) = keypair_from_seed(&[0x42; 32]);
    let (b, _) = keypair_from_seed(&[1; 32]);
    let (d, _) = keypair_from_seed(&[3; 32]);
    let ws = WriterSet {
        epoch: 4,
        key_epoch: 2,
        owner_pubkey: owner_pk,
        container: NO_CONTAINER,
        before_v14: true,
        writers: vec![owner_pk],
        removed: vec![b, d],
        removed_at: vec![0, 0],
    };
    let blob = old_writerset_blob(&ws, false, &owner);
    let opened = alt::writerset::open(&blob).unwrap();
    assert_eq!(opened.removed_at, vec![0, 0]);
    assert_eq!((opened.epoch, opened.key_epoch, opened.removed.clone()), (4, 2, vec![b, d]));
    let v14 = |write_epoch| Signed::V14 { write_epoch, signature: None };
    assert!(!opened.accepts(&b, &v14(0)), "unknown removal epoch accepts no v14 record");
    // With epochs in the blob they are kept.
    let with = WriterSet { removed_at: vec![1, 2], ..ws.clone() };
    assert_eq!(
        alt::writerset::open(&old_writerset_blob(&with, true, &owner)).unwrap().removed_at,
        vec![1, 2]
    );
}

/// The envelope without key epoch (rc.1, rc.2: `uuid | nonce | ct`, AAD
/// `uuid || "rec-proj-v1"`) opens to `(uuid, None, plaintext)`.
#[test]
fn old_envelope_without_epoch_opens() {
    let root = [3u8; 32];
    let writer = [9u8; 32];
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create_signed_with_key(&dir.path().join("a.sfs"), root, writer).unwrap();
    a.set_local_alias(1);
    a.create_unit_with_meta("/d", b"meta-of-the-writer-0123").unwrap();
    let blob = a.export_record(b"/d").unwrap();
    let (uuid, plain) = a.debug_unwrap_projection(&blob).unwrap();

    let nonce = [0x17u8; 12];
    let mut aad = uuid.to_vec();
    aad.extend_from_slice(b"rec-proj-v1");
    let mut old = uuid.to_vec();
    old.extend_from_slice(&nonce);
    old.extend_from_slice(&AeadAes256Gcm::seal_with_nonce(&derive_meta_key(&root), &nonce, &aad, &plain));

    let (u, epoch, p) = alt::projection::open(&derive_meta_key(&root), &old).unwrap();
    assert_eq!((u, epoch), (uuid, None));
    assert_eq!(p, plain);
    assert_eq!(alt::projection::epoch(&old), None);
    // A wrong key does not open it.
    assert!(alt::projection::open(&derive_meta_key(&[4u8; 32]), &old).is_err());
    // The envelope the engine writes is the one of v14 (AAD `rec-proj-v3`,
    // `sfs_core::version::projection`): it names its epoch, `alt` does not
    // read it.
    assert_eq!(sfs_core::version::projection::key_epoch(&blob), Some(0));
    assert!(alt::projection::open(&derive_meta_key(&root), &blob).is_err());
}

/// `export_record` bytes of rc.2 (`projections_rc2.bin`): the envelope opens
/// without epoch, the plaintext parses with its signature block and the
/// payload verifies against the author.
#[test]
fn projections_rc2_open_and_parse() {
    let bin = std::fs::read(fixture("projections_rc2.bin")).unwrap();
    let pk_a = keypair_from_seed(&SEED_A).0;
    let pk_b = Identity::from_seed(&SEED_B).signing_pubkey();
    let mut off = 0usize;
    let mut seen = Vec::new();
    while off < bin.len() {
        let uuid: [u8; 16] = bin[off..off + 16].try_into().unwrap();
        off += 16;
        let vv_len = u32::from_le_bytes(bin[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let vv = &bin[off..off + vv_len];
        off += vv_len;
        let len = u32::from_le_bytes(bin[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        let proj = &bin[off..off + len];
        off += len;

        let (u, epoch, plain) = alt::projection::open(&derive_meta_key(&ROOT_RC2), proj).unwrap();
        assert_eq!((u, epoch), (uuid, None));
        let p = alt::projection::parse(&plain, SignMode::WriterSet).unwrap();
        assert_eq!(p.vv_bytes, vv, "the projection carries the content vv");
        assert!(p.has_content && p.meta.is_none() && p.binding.is_none());
        let signed = p.signature.expect("WriterSet projection carries the signature");
        let parsed = alt::record::parse_payload(&signed.payload).unwrap();
        assert_eq!(parsed.uuid, uuid);
        assert_eq!(parsed.content.as_ref().unwrap().unit_map, p.unit_map);
        let author = if p.key == b"/a" { pk_a } else { pk_b };
        assert!(verify(&author, &signed.payload, &signed.sig));
        seen.push(p.key);
    }
    assert_eq!(seen, vec![b"/a".to_vec(), b"/b".to_vec()]);
}

/// `v13.sfs` (generator `fixtures/gen_v13`, commit 6451507: header body of 215
/// bytes, no key ring) opens and reads: root key `[0x13; 32]`, `/x` = "v13-x",
/// `/y` = "v13-y".
#[test]
fn v13_fixture_opens_and_reads() {
    let dir = TempDir::new().unwrap();
    let copy = copy_of(&dir, "v13.sfs");
    let e = Engine::open_with_key(&copy, [0x13; 32]).expect("open copy of v13.sfs");
    assert_eq!(e.read("/x").unwrap(), b"v13-x");
    assert_eq!(e.read("/y").unwrap(), b"v13-y");
}

fn plain_stream(frags: u64) -> AltStreamMeta {
    let mut vv = VersionVector::new();
    vv.bump(0).unwrap();
    vv.bump(0).unwrap();
    AltStreamMeta {
        unit_map: (1..=frags).collect(),
        locations: (0..frags).map(|i| BlockLoc { addr: 0x2000 + i * 0x1000, len: 4096 }).collect(),
        vv,
        fragsize_exp: 12,
        last_frag_length: if frags == 0 { 0 } else { 512 },
        pins: Vec::new(),
        macs: Vec::new(),
        frag_tags: Vec::new(),
    }
}

fn plain_record(uuid: u8) -> AltRecord {
    AltRecord {
        uuid: [uuid; 16],
        streams: [Some(plain_stream(2)), None],
        parent: None,
        concurrent_strains: vec![],
        content_suite: None,
        frag_suites: Vec::new(),
        signature: None,
        db: None,
        superseded: Vec::new(),
        binding: None,
        ws_key_epoch: None,
    }
}

/// The signer's Writer-Set key epoch of a record before v14
/// survives encode and decode and is in its signed payload (formerly in
/// `tests/unit_record.rs`).
#[test]
fn alt_ws_key_epoch_roundtrip_and_signed() {
    let rec = AltRecord { signature: Some([9u8; 64]), ws_key_epoch: Some(3), ..plain_record(0x12) };
    assert_eq!(alt::record::decode(&rec.encode()).unwrap(), rec);
    let parsed = alt::record::parse_payload(&alt::record::signing_payload(&rec)).unwrap();
    assert_eq!(parsed.ws_key_epoch, Some(3));
    let none = AltRecord { ws_key_epoch: None, ..rec.clone() };
    assert_ne!(alt::record::signing_payload(&none), alt::record::signing_payload(&rec), "the epoch is signed");
    assert_eq!(alt::record::parse_payload(&alt::record::signing_payload(&none)).unwrap().ws_key_epoch, None);
}

/// A record of an older writer (no db, superseded and interim trailing fields)
/// decodes to `db: None` and keeps its signature.
#[test]
fn alt_older_record_without_db_field_decodes_to_none() {
    let rec = AltRecord {
        streams: [Some(plain_stream(3)), None],
        signature: Some([5u8; 64]),
        ..plain_record(0x33)
    };
    // Wire tail: ...signature | db_flag (1) | superseded_count (4) | bind_flag,
    // mac_flag, tag_flag, ke_flag (4) | crc (4).  A record without db ends
    // right after the signature.
    let enc = rec.encode();
    let body_end = enc.len() - 4;
    let old_body = &enc[..body_end - 4 - 4 - 1];
    let mut old_wire = old_body.to_vec();
    old_wire.extend_from_slice(&crc32fast::hash(old_body).to_le_bytes());

    let decoded = alt::record::decode(&old_wire).expect("a record without db must decode");
    assert_eq!(decoded.db, None, "absent db field decodes to None");
    assert!(decoded.superseded.is_empty(), "absent superseded field decodes to empty");
    assert_eq!(decoded.signature, Some([5u8; 64]), "signature still read when db field is absent");
}

/// The signed payload of a blob record before v14 (db None) carries no db
/// tail; a KV record's does (formerly in `tests/unit_record.rs`).
#[test]
fn alt_signing_payload_unchanged_for_blob_records() {
    let base = AltRecord {
        parent: Some(123),
        concurrent_strains: vec![1, 2],
        content_suite: Some(1),
        ..plain_record(0x44)
    };
    let blob_payload = alt::record::signing_payload(&base);
    let kv = AltRecord {
        db: Some(DbHead { store: [1u8; 16], pk: [0x55; 16], kind: UnitKind::KvRecord }),
        ..base.clone()
    };
    assert!(alt::record::signing_payload(&kv).len() > blob_payload.len(), "db-Some must extend the signing payload");
    assert!(!blob_payload.windows(7).any(|w| w == b"sfsu-db"), "db-None payload must not include the db domain tag");
}

/// A tail block of the v13 interim form (`b3`: tag in the header, no
/// suite) is read by `alt::tail` through the one switch `EvictedBlock::decode`:
/// a tag in the header is the tag of suite 3.
#[test]
fn tail_b3_decodes() {
    // The b3 layout of `alt::tail`: magic | uuid | frag | length | old_version |
    // commits_count | timestamp | inplace_addr | target_commit_seq | tag | commits | bytes | crc.
    let encode_b3 = |tag: [u8; 16], payload: &[u8]| -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&sfs_core::alt::tail::MAGIC_B3);
        v.extend_from_slice(&[9u8; 16]);
        v.extend_from_slice(&3u32.to_le_bytes());
        v.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        v.extend_from_slice(&7u64.to_le_bytes());
        v.extend_from_slice(&1u32.to_le_bytes());
        v.extend_from_slice(&1_700_000_000i64.to_le_bytes());
        v.extend_from_slice(&0u64.to_le_bytes());
        v.extend_from_slice(&5u64.to_le_bytes());
        v.extend_from_slice(&tag);
        v.extend_from_slice(&[1u8; 16]);
        v.extend_from_slice(payload);
        let crc = crc32fast::hash(&v);
        v.extend_from_slice(&crc.to_le_bytes());
        v
    };
    let payload = vec![0x5a; 100];
    let b3 = encode_b3([0x77; 16], &payload);
    assert!(sfs_core::version::store::is_evict_magic(&b3));
    assert_eq!(sfs_core::version::store::evict_encoded_len(&b3).unwrap(), (payload.len(), b3.len()));
    let ev = EvictedBlock::decode(&b3, payload.len(), sfs_core::version::store::alt_suites(CIPHER_AES256_GCM)).unwrap();
    assert_eq!((ev.uuid, ev.frag, ev.old_version, ev.target_commit_seq), ([9u8; 16], 3, 7, 5));
    assert_eq!((ev.length, ev.timestamp, ev.inplace_addr, ev.commits.clone()), (100, 1_700_000_000, 0, vec![[1u8; 16]]));
    assert_eq!((ev.suite, ev.tag.clone()), (sfs_core::crypto::CIPHER_AES256_GCM_RT, vec![0x77; 16]));
    assert_eq!(ev.bytes, payload);
    // The old reading of b3: a header tag of zeros stands for no tag.
    let none = EvictedBlock::decode(&encode_b3([0; 16], &payload), payload.len(), sfs_core::version::store::alt_suites(CIPHER_AES256_GCM)).unwrap();
    assert_eq!((none.suite, none.tag), (CIPHER_AES256_GCM, Vec::new()));
    // Only b4 is written: re-encoding the b3 block gives the v14 head.
    assert_eq!(&ev.encode().unwrap()[..8], &sfs_core::version::store::EVICT_MAGIC);
}

/// `WriterSet::open` reads the old tag `sfsu-wset` through the Alt module: a
/// blob without removal epochs opens with zeros, one with them keeps them.
/// Sealing again writes `sfsu-wse2`.  A removal epoch of 0 accepts no v14
/// record of the member and every old record of it.
#[test]
fn writerset_open_reads_the_old_tag() {
    let (owner_pk, owner) = keypair_from_seed(&[0x42u8; 32]);
    let (b, c) = (keypair_from_seed(&[1; 32]).0, keypair_from_seed(&[2; 32]).0);
    let ws = WriterSet {
        epoch: 4,
        key_epoch: 2,
        owner_pubkey: owner_pk,
        container: NO_CONTAINER,
        before_v14: true,
        writers: vec![owner_pk, c],
        removed: vec![b],
        removed_at: vec![0],
    };
    let old = old_writerset_blob(&ws, false, &owner);
    assert_eq!(&old[..9], b"sfsu-wset");
    let opened = WriterSet::open(&old).unwrap();
    assert_eq!(opened, ws);
    assert_eq!(opened.removed_at, vec![0]);
    let v14 = |write_epoch| Signed::V14 { write_epoch, signature: None };
    let alt_form = || Signed::Alt { payload: Vec::new(), signature: None };
    assert!(!opened.accepts(&b, &v14(0)), "removed before any v14 record: none counts");
    assert!(opened.accepts(&b, &alt_form()), "an old record still counts");
    assert!(opened.accepts(&c, &v14(0)));

    let bound = WriterSet { container: [0xC0; 16], ..opened };
    let resealed = bound.seal(&owner);
    assert_eq!(&resealed[..9], b"sfsu-wse2", "every new seal writes the v14 form");
    assert_eq!(WriterSet::open(&resealed).unwrap(), bound);

    let with = WriterSet { removed_at: vec![1], ..ws.clone() };
    assert_eq!(WriterSet::open(&old_writerset_blob(&with, true, &owner)).unwrap(), with);

    // A wrong tag is refused.
    let mut bad = old.clone();
    bad[..9].copy_from_slice(b"sfsu-wsex");
    assert!(matches!(WriterSet::open(&bad), Err(sfs_core::Error::Integrity(_))));
}

/// The grant v1 of rc.2 (`rotated_small_rc2.grant_v1`: root key
/// `[0xC1; 32]`, key epoch 1, grantee seed `[0x5A; 32]`) opens for its
/// grantee alone, and no changed byte passes.
#[test]
fn grant_v1_opens_for_its_grantee_alone() {
    use alt::key::{grant_v1_key_epoch, is_grant_v1, open_grant_v1, BLOB_LEN};
    let blob = std::fs::read(fixture("rotated_small_rc2.grant_v1")).unwrap();
    let grantee = Identity::from_seed(&[0x5A; 32]);
    assert_eq!(blob.len(), BLOB_LEN);
    assert!(is_grant_v1(&blob));
    assert_eq!(open_grant_v1(&blob, &grantee).unwrap(), ([0xC1; 32], 1));
    assert_eq!(grant_v1_key_epoch(&blob, &grantee).unwrap(), 1);

    assert!(open_grant_v1(&blob, &Identity::from_seed(&[0x5B; 32])).is_err(), "another grantee");
    for at in 0..blob.len() {
        let mut t = blob.clone();
        t[at] ^= 1;
        assert!(open_grant_v1(&t, &grantee).is_err(), "byte {at} changed");
        assert!(open_grant_v1(&blob[..at], &grantee).is_err(), "cut to {at} bytes");
    }
    let mut longer = blob.clone();
    longer.push(0);
    assert!(open_grant_v1(&longer, &grantee).is_err() && !is_grant_v1(&longer), "one byte more");
    // An ephemeral key of small order (after the magic, 10 bytes).
    let mut weak = blob.clone();
    weak[10..42].fill(0);
    match open_grant_v1(&weak, &grantee) {
        Err(sfs_core::Error::Integrity(m)) => assert!(m.contains("non-contributory"), "{m}"),
        other => panic!("small-order point: {:?}", other.map(|(_, e)| e)),
    }
}

/// A projection before v14 of a signed container carries fields twice, in
/// the clear section and in the signed part.  `to_v14` refuses one whose
/// copies disagree; the genuine one passes with the author's payload.
#[test]
fn to_v14_compares_the_copies_with_the_signed_part() {
    use alt::projection::{to_v14, AltMetaPart, AltProjection};
    let bin = std::fs::read(fixture("projections_rc2.bin")).unwrap();
    let uuid: [u8; 16] = bin[..16].try_into().unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(bin[at..at + 4].try_into().unwrap()) as usize;
    let at = 20 + u32_at(16);
    let proj = &bin[at + 4..at + 4 + u32_at(at)];
    let (_, _, plain) = alt::projection::open(&derive_meta_key(&ROOT_RC2), proj).unwrap();
    let genuine = alt::projection::parse(&plain, SignMode::WriterSet).unwrap();
    let convert = |p: AltProjection| to_v14(p, &uuid, None, &|n| n + 28);

    let out = convert(genuine.clone()).expect("the genuine projection");
    let part = genuine.signature.clone().unwrap();
    assert_eq!((out.key, out.payload, out.signature), (genuine.key.clone(), part.payload, Some(part.sig)));
    assert!(out.meta.is_none());

    let mut vv = VersionVector::from_bytes(&genuine.vv_bytes).unwrap();
    vv.bump(9).unwrap();
    type Tamper<'a> = Box<dyn Fn(&mut AltProjection) + 'a>;
    let cases: Vec<(&str, Tamper)> = vec![
        ("content presence", Box::new(|p| p.has_content = false)),
        ("unit_map", Box::new(|p| p.unit_map[0] ^= 1)),
        ("unit_map", Box::new(|p| p.unit_map.truncate(p.unit_map.len() - 1))),
        ("fragsize_exp", Box::new(|p| p.fragsize_exp += 1)),
        ("last_frag_length", Box::new(|p| p.last_frag_length -= 1)),
        ("vv", Box::new(|p| p.vv_bytes = vv.to_bytes())),
        ("metadata presence", Box::new(|p| {
            p.meta = Some(AltMetaPart { version: 1, vv_bytes: VersionVector::new().to_bytes(), plain: b"m".to_vec() })
        })),
        ("binding", Box::new(|p| {
            p.binding = Some(Binding::new_single(NameEntry { parent: [0; 16], name: b"other".to_vec() }, 1))
        })),
    ];
    for (what, tamper) in cases {
        let mut p = genuine.clone();
        tamper(&mut p);
        match convert(p) {
            Err(sfs_core::Error::Integrity(m)) => {
                assert!(m.contains(&format!("projection {what} disagrees with signed payload")), "{what}: {m}")
            }
            other => panic!("{what}: expected the refusal, got {other:?}"),
        }
    }
}
