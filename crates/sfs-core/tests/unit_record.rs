//! Integration tests for `sfs_core::unit`: the record v14.
//!
//! Test levels:
//! - Unit: covered inline in `unit.rs` (decoder robustness, `from_alt`
//!   suites, the signed part v14).
//! - Record v14: encoding, the fixed signed part, records before v14 in the
//!   old form, suite and tag checks.
//! - Wireup: write an encoded record into a real Backend, read it back,
//!   decode == original.
//!
//! Records before v14 and their interim fields are tested in `tests/alt.rs`.

use sfs_core::alt;
use sfs_core::alt::record::{AltRecord, AltStreamMeta};
use sfs_core::container::backend::Backend;
use sfs_core::container::segment::BlockLoc;
use sfs_core::crypto::integrity::HOLE_MAC;
use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_AES256_GCM_RT, CIPHER_XTS_AES256};
use sfs_core::unit::{
    AltSuites, Binding, CommitBitmap, DbHead, FragEntry, NameEntry, Signed, StreamKind, StreamMeta, UnitKind,
    UnitRecord, Written, RECORD_MAGIC, ROOT_PARENT,
};
use sfs_core::version::vector::VersionVector;
use sfs_core::Error;
use tempfile::tempdir;

/// Header suites of a GCM container for records before v14: content GCM,
/// Meta blocks sealed under `header.cipher` (GCM).
const ALT: AltSuites = AltSuites { content: CIPHER_AES256_GCM, meta: CIPHER_AES256_GCM };

// ── helpers ───────────────────────────────────────────────────────────────────

fn make_uuid(seed: u8) -> [u8; 16] {
    [seed; 16]
}

fn make_vv(bumps: u32) -> VersionVector {
    let mut vv = VersionVector::new();
    for _ in 0..bumps {
        vv.bump(1).unwrap();
    }
    vv
}

/// Fragment `i` under `suite`, with a tag of the suite's length.
fn frag(i: u64, suite: CipherSuiteId) -> FragEntry {
    FragEntry {
        version: i + 1,
        mac: [0x30 + i as u8; 32],
        loc: BlockLoc { addr: 0x2000 + i * 0x1000, len: 4096 },
        suite,
        tag: if suite == CIPHER_AES256_GCM_RT { vec![0xA0 + i as u8; 16] } else { Vec::new() },
    }
}

fn make_stream(n_frags: u64, pin_count: usize) -> StreamMeta {
    let pins = (0..pin_count)
        .map(|i| CommitBitmap {
            commit: make_uuid(i as u8 + 1),
            bits: if n_frags == 0 { vec![] } else { vec![0b1010_1010; (n_frags as usize).div_ceil(8)] },
        })
        .collect();
    StreamMeta {
        frags: (0..n_frags).map(|i| frag(i, CIPHER_AES256_GCM_RT)).collect(),
        vv: make_vv(2),
        fragsize_exp: 12,
        last_frag_length: if n_frags == 0 { 0 } else { 512 },
        pins,
    }
}

fn make_record(uuid: u8, streams: [Option<StreamMeta>; 2]) -> UnitRecord {
    UnitRecord {
        uuid: make_uuid(uuid),
        streams,
        parent: None,
        concurrent_strains: vec![],
        superseded: vec![],
        written: Written::default(),
        entries_changed: None,
        db: None,
        binding: None,
        signed: Signed::V14 { write_epoch: 0, signature: None },
    }
}

fn binding() -> Binding {
    Binding::new_single(NameEntry { parent: ROOT_PARENT, name: b"file".to_vec() }, 1)
}

/// The record of the brief's roundtrip: both streams, a binding, a NoSQL
/// head, `write_epoch = 3`, a GCM-RT fragment with a 16-byte tag and an XTS
/// fragment with an empty tag.
fn full_record() -> UnitRecord {
    let content = StreamMeta {
        frags: vec![frag(0, CIPHER_AES256_GCM_RT), frag(1, CIPHER_XTS_AES256)],
        vv: make_vv(2),
        fragsize_exp: 12,
        last_frag_length: 700,
        pins: vec![CommitBitmap { commit: make_uuid(0xC1), bits: vec![0b1000_0000] }],
    };
    let meta = StreamMeta {
        frags: vec![frag(0, CIPHER_AES256_GCM)],
        vv: make_vv(1),
        fragsize_exp: 0,
        last_frag_length: 40,
        pins: vec![],
    };
    UnitRecord {
        uuid: make_uuid(0x5E),
        streams: [Some(content), Some(meta)],
        parent: Some(0x0000_CAFE_0000),
        concurrent_strains: vec![0x7000, 0x8000],
        superseded: vec![0x9000],
        written: Written::default(),
        entries_changed: Some((1_790_000_000, 999_999_999)),
        db: Some(DbHead { store: [7u8; 16], pk: make_uuid(0x22), kind: UnitKind::KvRecord }),
        binding: Some(binding()),
        signed: Signed::V14 { write_epoch: 3, signature: Some([0x5A; 64]) },
    }
}

fn alt_stream(n: u64) -> AltStreamMeta {
    AltStreamMeta {
        unit_map: (1..=n).collect(),
        locations: (0..n).map(|i| BlockLoc { addr: 0x4000 + i * 0x1000, len: 4096 }).collect(),
        vv: make_vv(1),
        fragsize_exp: 12,
        last_frag_length: 100,
        pins: vec![CommitBitmap { commit: [7; 16], bits: vec![0b1100_0000] }],
        macs: Vec::new(),
        frag_tags: Vec::new(),
    }
}

fn expect_integrity(r: sfs_core::Result<UnitRecord>, what: &str) -> String {
    match r {
        Err(Error::Integrity(m)) => m,
        other => panic!("{what}: expected Err(Integrity), got {other:?}"),
    }
}

// ── Magic, stream kinds ──────────────────────────────────────────────────────

#[test]
fn record_magic_is_exported_and_distinct() {
    assert_eq!(RECORD_MAGIC, *b"sfsu\x00r2\x00");
    assert_ne!(RECORD_MAGIC, *b"sfs\x00v1\x00\x00", "differs from the header magic");
    assert!(!alt::record::has_magic(&RECORD_MAGIC), "differs from the record before v14");
}

#[test]
fn stream_kind_discriminants() {
    assert_eq!(StreamKind::Content as usize, 0);
    assert_eq!(StreamKind::Meta as usize, 1);
}

// ── Record v14 ───────────────────────────────────────────────────────────────

/// `decode(encode(r)) == r` with both streams, binding, NoSQL head,
/// `write_epoch = 3`, a GCM-RT fragment with a 16-byte tag and an XTS
/// fragment with an empty tag.
#[test]
fn v14_roundtrip() {
    let r = full_record();
    let content = r.streams[0].as_ref().unwrap();
    assert_eq!((content.frags[0].suite, content.frags[0].tag.len()), (CIPHER_AES256_GCM_RT, 16));
    assert_eq!((content.frags[1].suite, content.frags[1].tag.len()), (CIPHER_XTS_AES256, 0));

    let bytes = r.encode();
    assert!(bytes.starts_with(&RECORD_MAGIC));
    let back = UnitRecord::decode(&bytes, ALT).expect("decode v14");
    assert_eq!(back, r);
    assert_eq!(back.signed, Signed::V14 { write_epoch: 3, signature: Some([0x5A; 64]) });
    assert_eq!(back.signature(), Some([0x5A; 64]));

    // Unsigned and without the optional parts as well.
    let plain = UnitRecord {
        db: None,
        binding: None,
        parent: None,
        signed: Signed::V14 { write_epoch: 3, signature: None },
        ..r
    };
    assert_eq!(UnitRecord::decode(&plain.encode(), ALT).unwrap(), plain);
}

/// The signed part v14 covers `write_epoch`, the MACs, the versions and the
/// binding; location, tag, suite, pins, predecessor and strains are local.
#[test]
fn v14_payload_is_fixed() {
    let r = full_record();
    let base = r.signing_payload();
    assert!(base.starts_with(b"sfsu-v14-sig"));
    let p = sfs_core::unit::parse_signing_payload_v14(&base).expect("parse the signed part");
    assert_eq!((p.uuid, p.write_epoch, &p.binding, p.db), (r.uuid, 3, &r.binding, r.db));

    /// A named change of a record.
    type Change = (&'static str, fn(&mut UnitRecord));
    let signed_changes: [Change; 4] = [
        ("write_epoch", |r| r.signed = Signed::V14 { write_epoch: 4, signature: Some([0x5A; 64]) }),
        ("mac", |r| r.streams[0].as_mut().unwrap().frags[1].mac[0] ^= 1),
        ("version", |r| r.streams[1].as_mut().unwrap().frags[0].version += 1),
        ("binding", |r| r.binding.as_mut().unwrap().names[0].name = b"other".to_vec()),
    ];
    for (what, change) in signed_changes {
        let mut c = r.clone();
        change(&mut c);
        assert_ne!(c.signing_payload(), base, "{what} is signed");
    }

    let local_changes: [Change; 7] = [
        ("location", |r| r.streams[0].as_mut().unwrap().frags[0].loc = BlockLoc { addr: 0x10_0000, len: 1 }),
        ("tag", |r| r.streams[0].as_mut().unwrap().frags[0].tag[0] ^= 1),
        ("suite", |r| {
            let f = &mut r.streams[0].as_mut().unwrap().frags[1];
            f.suite = CIPHER_AES256_GCM_RT;
            f.tag = vec![1; 16];
        }),
        ("pins", |r| r.streams[0].as_mut().unwrap().pins.clear()),
        ("parent", |r| r.parent = None),
        ("strains", |r| r.concurrent_strains.push(0xAAAA)),
        ("signature", |r| r.signed = Signed::V14 { write_epoch: 3, signature: None }),
    ];
    for (what, change) in local_changes {
        let mut c = r.clone();
        change(&mut c);
        assert_eq!(c.signing_payload(), base, "{what} is not signed");
    }
}

/// Bytes of a record before v14 decode to the old form: the signed part is
/// the old payload unchanged, and there is no binding.
#[test]
fn alt_record_decodes_to_alt_form() {
    let mut content = alt_stream(2);
    content.frag_tags = vec![[0x11; 16], [0x22; 16]];
    let mut meta = alt_stream(1);
    meta.fragsize_exp = 0;
    let a = AltRecord {
        uuid: make_uuid(0xA1),
        streams: [Some(content), Some(meta)],
        parent: Some(0x1000),
        concurrent_strains: vec![0x2000],
        content_suite: Some(CIPHER_AES256_GCM),
        frag_suites: Vec::new(),
        signature: Some([0xEE; 64]),
        db: Some(DbHead { store: [3; 16], pk: [4; 16], kind: UnitKind::KvRecord }),
        superseded: vec![0x3000],
        binding: Some(binding()),
        ws_key_epoch: Some(2),
    };
    let bytes = a.encode();
    let r = UnitRecord::decode(&bytes, ALT).expect("decode a record before v14");

    match &r.signed {
        Signed::Alt { payload, signature } => {
            assert_eq!(*payload, alt::record::signing_payload(&a));
            assert_eq!(*signature, a.signature);
        }
        other => panic!("expected the old form, got {other:?}"),
    }
    assert_eq!(r.binding, None, "names come from the catalog");
    assert_eq!(r.signing_payload(), alt::record::signing_payload(&a));
    assert_eq!(r.signature(), Some([0xEE; 64]));
    assert_eq!((r.uuid, r.parent, &r.concurrent_strains, &r.superseded, r.db), (a.uuid, a.parent, &a.concurrent_strains, &a.superseded, a.db));

    // Fragments: version, location and pins taken over, GCM with a tag
    // becomes suite 3, no MAC.
    let sm = r.streams[0].as_ref().unwrap();
    let old = a.streams[0].as_ref().unwrap();
    assert_eq!(sm.frags.len(), 2);
    for (i, f) in sm.frags.iter().enumerate() {
        assert_eq!((f.version, f.loc), (old.unit_map[i], old.locations[i]));
        assert_eq!((f.suite, f.tag.as_slice()), (CIPHER_AES256_GCM_RT, &old.frag_tags[i][..]));
        assert_eq!(f.mac, HOLE_MAC);
    }
    assert_eq!((&sm.vv, sm.fragsize_exp, sm.last_frag_length, &sm.pins), (&old.vv, old.fragsize_exp, old.last_frag_length, &old.pins));
    let meta = r.streams[1].as_ref().unwrap();
    assert_eq!((meta.frags[0].suite, meta.frags[0].tag.len()), (ALT.meta, 0), "Meta: alt.meta, no tag");

    // Written again in the v14 layout, the old form decodes to itself.
    let again = r.encode();
    assert!(again.starts_with(&RECORD_MAGIC));
    assert_eq!(UnitRecord::decode(&again, ALT).unwrap(), r);
}

/// A tag of 15 bytes under suite 3 is refused.
#[test]
fn decode_rejects_tag_length_mismatch() {
    let mut r = make_record(0x15, [Some(make_stream(2, 0)), None]);
    let f = &mut r.streams[0].as_mut().unwrap().frags[1];
    assert_eq!(f.suite, CIPHER_AES256_GCM_RT);
    f.tag.truncate(15);
    let msg = expect_integrity(UnitRecord::decode(&r.encode_unchecked(), ALT), "15-byte tag");
    assert!(msg.contains("tag of 15 bytes"), "{msg}");

    // A tag under a suite that keeps none is refused as well.
    let mut r = make_record(0x16, [Some(make_stream(1, 0)), None]);
    r.streams[0].as_mut().unwrap().frags[0].suite = CIPHER_XTS_AES256;
    expect_integrity(UnitRecord::decode(&r.encode_unchecked(), ALT), "XTS with a tag");
}

/// An unknown suite is refused.
#[test]
fn decode_rejects_unknown_suite() {
    let mut r = make_record(0x17, [Some(make_stream(1, 0)), None]);
    let f = &mut r.streams[0].as_mut().unwrap().frags[0];
    f.suite = 5;
    f.tag = Vec::new();
    let msg = expect_integrity(UnitRecord::decode(&r.encode_unchecked(), ALT), "suite 5");
    assert!(msg.contains("unknown cipher suite"), "{msg}");
}

/// In the v14 form every fragment with a version carries its MAC, in
/// every container mode.  A fragment with a version and `HOLE_MAC` is refused
/// by `decode` and by the parser of the signed part, in either stream; a hole
/// (version 0) keeps `HOLE_MAC`.
#[test]
fn v14_rejects_hole_mac_on_real_fragment() {
    let r = full_record();
    assert_eq!(UnitRecord::decode(&r.encode(), ALT).unwrap(), r);
    for (stream, frag) in [(StreamKind::Content as usize, 1usize), (StreamKind::Meta as usize, 0)] {
        let mut bad = r.clone();
        bad.streams[stream].as_mut().unwrap().frags[frag].mac = HOLE_MAC;
        let msg = expect_integrity(UnitRecord::decode(&bad.encode_unchecked(), ALT), "fragment with a version and HOLE_MAC");
        assert!(msg.contains("without a MAC"), "stream {stream}: {msg}");
        assert!(
            sfs_core::unit::parse_signing_payload_v14(&bad.signing_payload()).is_err(),
            "stream {stream}: the signed part names a fragment without a MAC"
        );
    }
    let mut hole = r.clone();
    let f = &mut hole.streams[StreamKind::Content as usize].as_mut().unwrap().frags[1];
    (f.version, f.mac) = (0, HOLE_MAC);
    assert_eq!(UnitRecord::decode(&hole.encode(), ALT).unwrap(), hole, "a hole carries HOLE_MAC");
}

#[test]
fn db_head_roundtrip() {
    let rec = UnitRecord {
        db: Some(DbHead { store: [7u8; 16], pk: make_uuid(0x22), kind: UnitKind::KvRecord }),
        signed: Signed::V14 { write_epoch: 1, signature: Some([9u8; 64]) },
        ..make_record(0x11, [Some(make_stream(2, 0)), None])
    };
    let decoded = UnitRecord::decode(&rec.encode(), ALT).expect("decode KV record");
    assert_eq!(rec, decoded, "KV record must survive encode/decode");
    assert_eq!(decoded.db.unwrap().kind, UnitKind::KvRecord);

    // A blob record (db None) roundtrips with db None, and its signed part
    // differs from the KV record's.
    let blob = UnitRecord { db: None, ..rec.clone() };
    let decoded_blob = UnitRecord::decode(&blob.encode(), ALT).expect("decode blob");
    assert_eq!(decoded_blob.db, None);
    assert_ne!(blob.signing_payload(), rec.signing_payload(), "the NoSQL head is signed");
}

// ── Wireup: encode → Backend → decode roundtrip ───────────────────────────────

/// Writes `rec` into a real Backend file, reads it back and decodes it.
fn through_backend(name: &str, rec: &UnitRecord) -> UnitRecord {
    let dir = tempdir().unwrap();
    let path = dir.path().join(name);
    let encoded = rec.encode();
    let mut backend = Backend::create(&path, encoded.len() as u64).expect("create backend");
    backend.write_at(0, &encoded).expect("write_at");
    backend.flush().expect("flush");
    let mut buf = vec![0u8; encoded.len()];
    backend.read_at(0, &mut buf).expect("read_at");
    UnitRecord::decode(&buf, ALT).expect("decode after storage roundtrip")
}

#[test]
fn wireup_content_only_survives_storage() {
    let rec = make_record(0xAB, [Some(make_stream(4, 1)), None]);
    assert_eq!(through_backend("unit_content.sfs", &rec), rec, "content-only record must survive Backend roundtrip");
}

/// Meta-only = directory (D-13 pattern).
#[test]
fn wireup_meta_only_directory_survives_storage() {
    let mut meta = make_stream(0, 0);
    meta.fragsize_exp = 0;
    let rec = make_record(0xDD, [None, Some(meta)]);
    let decoded = through_backend("unit_dir.sfs", &rec);
    assert_eq!(rec, decoded, "meta-only (directory) record must survive Backend roundtrip");
    assert!(decoded.streams[StreamKind::Content as usize].is_none());
    assert!(decoded.streams[StreamKind::Meta as usize].is_some());
}

/// Both streams + parent address survives storage.
#[test]
fn wireup_both_streams_with_parent_survives_storage() {
    let rec = UnitRecord {
        parent: Some(0x0000_CAFE_BABE_0000),
        ..make_record(0xBB, [Some(make_stream(8, 2)), Some(make_stream(1, 0))])
    };
    assert_eq!(through_backend("unit_both.sfs", &rec), rec, "both-streams record with parent must survive Backend roundtrip");
}

/// Re-open the file (new handle) and verify the record is still readable.
#[test]
fn wireup_record_survives_handle_reopen() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("unit_reopen.sfs");
    let rec = UnitRecord {
        parent: Some(8192),
        ..make_record(0xCC, [Some(make_stream(2, 1)), None])
    };
    let encoded = rec.encode();
    {
        let mut b = Backend::create(&path, encoded.len() as u64).expect("create");
        b.write_at(0, &encoded).expect("write");
        b.flush().expect("flush");
    }
    let b2 = Backend::open(&path).expect("reopen");
    let mut buf = vec![0u8; encoded.len()];
    b2.read_at(0, &mut buf).expect("read after reopen");
    assert_eq!(UnitRecord::decode(&buf, ALT).expect("decode after reopen"), rec);
}
