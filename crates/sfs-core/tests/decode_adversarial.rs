//! Adversarial decoder robustness (release gate).
//!
//! Every hand-rolled decoder that can ever see foreign bytes must be total:
//! malformed input yields `Err`, never a panic, out-of-bounds access, or
//! runaway allocation.  These tests drive the PUBLIC decode surfaces with
//! (a) pure random bytes, (b) truncations of valid encodings at every length,
//! and (c) bit-flip mutations of valid encodings **with the trailing CRC
//! re-fixed**, so the flip penetrates past the checksum gate into the actual
//! field parsers — the real attack surface.
//!
//! This is the stable-toolchain complement to a coverage-guided fuzzing
//! campaign (cargo-fuzz needs nightly; tracked as a pre-production item in
//! docs/SECURITY-MODEL.md).

use proptest::prelude::*;
use sfs_core::alt::record::{AltRecord, AltStreamMeta, UNIT_MAGIC};
use sfs_core::commit::{Commit, CommitRecord, COMMIT_MAGIC_C5};
use sfs_core::container::segment::BlockLoc;
use sfs_core::crypto::{CIPHER_AES256_GCM, CIPHER_AES256_GCM_RT, CIPHER_XTS_AES256};
use sfs_core::unit::{
    AltSuites, Binding, CommitBitmap, DbHead, FragEntry, NameEntry, Signed, StreamMeta, UnitKind, UnitRecord, Written,
    RECORD_MAGIC, ROOT_PARENT,
};
use sfs_core::version::store::EvictedBlock;
use sfs_core::version::vector::VersionVector;

/// Header suites of a GCM container for records before v14.
const ALT: AltSuites = AltSuites { content: CIPHER_AES256_GCM, meta: CIPHER_AES256_GCM };

// ── Helpers ───────────────────────────────────────────────────────────────────

/// A small but structurally rich valid record v14: both streams, a GCM-RT
/// fragment with its tag, an XTS fragment, a hole, pins, binding, NoSQL head,
/// parent, strains, signature.
fn sample_record() -> UnitRecord {
    let mut vv = VersionVector::new();
    vv.bump(1).unwrap();
    let content = StreamMeta {
        frags: vec![
            FragEntry {
                version: 1,
                mac: [0x31; 32],
                loc: BlockLoc { addr: 0x2000, len: 4096 },
                suite: CIPHER_AES256_GCM_RT,
                tag: vec![0x41; 16],
            },
            FragEntry {
                version: 0,
                mac: [0; 32],
                loc: BlockLoc { addr: 0, len: 0 },
                suite: CIPHER_XTS_AES256,
                tag: Vec::new(),
            },
            FragEntry {
                version: 2,
                mac: [0x32; 32],
                loc: BlockLoc { addr: 0x3000, len: 128 },
                suite: CIPHER_XTS_AES256,
                tag: Vec::new(),
            },
        ],
        vv: vv.clone(),
        fragsize_exp: 12,
        last_frag_length: 128,
        pins: vec![CommitBitmap { commit: [5; 16], bits: vec![0b1010_0000] }],
    };
    let meta = StreamMeta {
        frags: vec![FragEntry {
            version: 3,
            mac: [0x33; 32],
            loc: BlockLoc { addr: 0x4000, len: 64 },
            suite: CIPHER_AES256_GCM,
            tag: Vec::new(),
        }],
        vv,
        fragsize_exp: 0,
        last_frag_length: 64,
        pins: Vec::new(),
    };
    UnitRecord {
        uuid: [7u8; 16],
        streams: [Some(content), Some(meta)],
        parent: Some(0xABCD_EF00),
        concurrent_strains: vec![0x5000],
        superseded: vec![0x6000],
        written: Written::default(),
        entries_changed: None,
        db: Some(DbHead { store: [1; 16], pk: [2; 16], kind: UnitKind::KvRecord }),
        binding: Some(Binding::new_single(NameEntry { parent: ROOT_PARENT, name: b"f".to_vec() }, 1)),
        signed: Signed::V14 { write_epoch: 2, signature: Some([0x5A; 64]) },
    }
}

/// A record before v14 (with a detached GCM tag and the old signed payload).
fn sample_alt() -> AltRecord {
    let mut vv = VersionVector::new();
    vv.bump(2).unwrap();
    let sm = AltStreamMeta {
        unit_map: vec![1, 2],
        locations: vec![BlockLoc { addr: 0x2000, len: 4096 }, BlockLoc { addr: 0x3000, len: 128 }],
        vv,
        fragsize_exp: 12,
        last_frag_length: 128,
        pins: Vec::new(),
        macs: Vec::new(),
        frag_tags: vec![[0x77; 16], [0; 16]],
    };
    AltRecord {
        uuid: [8u8; 16],
        streams: [Some(sm), None],
        parent: Some(0xABCD_EF00),
        concurrent_strains: Vec::new(),
        content_suite: Some(CIPHER_AES256_GCM),
        frag_suites: Vec::new(),
        signature: Some([0x6B; 64]),
        db: None,
        superseded: Vec::new(),
        binding: None,
        ws_key_epoch: None,
    }
}

/// The record before v14 in the v14 layout (old signed part, form 2).
fn sample_alt_form() -> UnitRecord {
    UnitRecord::from_alt(sample_alt(), ALT)
}

/// Encodings the record tests drive: v14 form, old form in the v14 layout,
/// and the layout before v14.
fn record_encodings() -> [Vec<u8>; 3] {
    [sample_record().encode(), sample_alt_form().encode(), sample_alt().encode()]
}

fn sample_commit() -> Commit {
    Commit {
        title: "t".into(),
        message: "m".into(),
        commitish: [9u8; 16],
        parents: vec![[1u8; 16]],
        entries: vec![([3u8; 16], 1, 2)],
        paths: vec![],
        scope: None,
        pinned_by: vec![],
        states: vec![],
    }
}

/// A commit whose list is relative to that of its parent.
fn sample_relative_commit() -> CommitRecord {
    CommitRecord {
        commit: Commit {
            paths: vec!["/a".into()],
            scope: Some(vec!["/".into()]),
            pinned_by: vec![[1u8; 16]],
            states: vec![[4u8; 8]],
            ..sample_commit()
        },
        depth: 1,
        removed: vec!["/b".into(), "/c".into()],
    }
}

/// Re-fix a trailing little-endian CRC32 (crc over all preceding bytes).
fn refix_trailing_crc(buf: &mut [u8]) {
    if buf.len() < 4 {
        return;
    }
    let body = buf.len() - 4;
    let crc = crc32fast::hash(&buf[..body]);
    buf[body..].copy_from_slice(&crc.to_le_bytes());
}

// ── (a) pure random bytes ─────────────────────────────────────────────────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn unit_record_decode_never_panics_on_random(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = UnitRecord::decode(&bytes, ALT); // Err is fine; panic is the bug
    }

    /// Random bodies behind `RECORD_MAGIC` (and behind the magic before v14)
    /// with a valid CRC reach the field parsers.
    #[test]
    fn unit_record_decode_never_panics_on_random_body_with_magic(
        body in proptest::collection::vec(any::<u8>(), 0..4096),
        alt in any::<bool>(),
    ) {
        let mut buf = if alt { UNIT_MAGIC.to_vec() } else { RECORD_MAGIC.to_vec() };
        buf.extend_from_slice(&body);
        buf.extend_from_slice(&[0; 4]);
        refix_trailing_crc(&mut buf);
        let _ = UnitRecord::decode(&buf, ALT);
    }

    #[test]
    fn commit_decode_never_panics_on_random(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = CommitRecord::decode(&bytes);
        let mut buf = [&COMMIT_MAGIC_C5[..], &bytes, &[0; 4]].concat();
        refix_trailing_crc(&mut buf);
        let _ = CommitRecord::decode(&buf);
    }

    #[test]
    fn evicted_block_decode_never_panics_on_random(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096),
        byte_len in 0usize..8192,
    ) {
        let _ = EvictedBlock::decode(&bytes, byte_len, sfs_core::version::store::alt_suites(sfs_core::crypto::CIPHER_AES256_GCM));
    }
}

// ── (b) truncations at every length ──────────────────────────────────────────

/// Every prefix of every record encoding is an error, with the CRC as
/// stored and with the CRC fixed over the prefix.
#[test]
fn unit_record_decode_survives_every_truncation() {
    for full in record_encodings() {
        assert!(UnitRecord::decode(&full, ALT).is_ok(), "the sample decodes");
        for cut in 0..full.len() {
            assert!(UnitRecord::decode(&full[..cut], ALT).is_err(), "cut {cut}");
            if cut >= 12 {
                let mut fixed = full[..cut].to_vec();
                refix_trailing_crc(&mut fixed);
                let _ = UnitRecord::decode(&fixed, ALT);
            }
        }
    }
}

#[test]
fn commit_decode_survives_every_truncation() {
    for full in [sample_commit().encode(), sample_relative_commit().encode()] {
        assert!(CommitRecord::decode(&full).is_ok(), "the sample decodes");
        for cut in 0..full.len() {
            assert!(CommitRecord::decode(&full[..cut]).is_err(), "cut {cut}");
        }
    }
}

// ── (c) CRC-fixed bit-flip mutations (penetrate the checksum gate) ───────────

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn unit_record_decode_survives_crc_fixed_mutations(
        which in 0usize..3,
        idx in 0usize..1024,
        bit in 0u8..8,
    ) {
        let mut buf = record_encodings()[which].clone();
        let body_len = buf.len().saturating_sub(4);
        if body_len == 0 { return Ok(()); }
        let i = idx % body_len;
        buf[i] ^= 1 << bit;
        refix_trailing_crc(&mut buf);
        let _ = UnitRecord::decode(&buf, ALT); // any Result is fine; panic is the bug
    }

    /// Length and count fields set to extreme values (CRC fixed): an error or
    /// a record, never a panic or a huge allocation.
    #[test]
    fn unit_record_decode_survives_extreme_u32_fields(
        which in 0usize..3,
        idx in 0usize..1024,
        value in prop_oneof![Just(u32::MAX), Just(0x7FFF_FFFF), Just(0x0FFF_FFFF), Just(0u32), Just(1u32)],
    ) {
        let mut buf = record_encodings()[which].clone();
        if buf.len() < 8 + 4 + 4 { return Ok(()); }
        let body_len = buf.len() - 4;
        let i = 8 + idx % (body_len - 8 - 4 + 1);
        buf[i..i + 4].copy_from_slice(&value.to_le_bytes());
        refix_trailing_crc(&mut buf);
        let _ = UnitRecord::decode(&buf, ALT);
    }

    #[test]
    fn commit_decode_survives_crc_fixed_mutations(
        idx in 0usize..512,
        bit in 0u8..8,
    ) {
        for mut buf in [sample_commit().encode(), sample_relative_commit().encode()] {
            let i = idx % (buf.len() - 4);
            buf[i] ^= 1 << bit;
            refix_trailing_crc(&mut buf);
            let _ = CommitRecord::decode(&buf);
        }
    }
}

// ── Container header: random file must Err cleanly on open ───────────────────

#[test]
fn header_load_on_garbage_file_errs_cleanly() {
    use sfs_core::container::backend::{Backend, BASE_BLOCK};
    use sfs_core::container::header::ContainerHeader;

    let dir = tempfile::tempdir().unwrap();
    // Deterministic xorshift garbage across both header slots.
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..64 {
        let path = dir.path().join(format!("garbage-{round}.sfs"));
        let mut b = Backend::create(&path, 4 * BASE_BLOCK as u64).unwrap();
        let mut block = vec![0u8; 2 * BASE_BLOCK as usize];
        for chunk in block.chunks_mut(8) {
            let v = next().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
        b.write_at(0, &block).unwrap();
        // Must be a clean Err — never a panic.
        assert!(ContainerHeader::load(&b, None).is_err(), "garbage header must not load");
    }
}

// ── additional decode surfaces (writerset, key-grant, peer registry) ─────────

use sfs_core::crypto::identity::Identity;
use sfs_core::crypto::key_grant::open_key_grant_full;
use sfs_core::version::vector::PeerEntry;
use sfs_core::version::writerset::WriterSet;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn writerset_open_never_panics_on_random(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = WriterSet::open(&bytes);
    }

    #[test]
    fn open_key_grant_never_panics_on_random(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        // A fixed grantee identity and owner key — the fuzzed input is the
        // sealed blob.
        let id = Identity::from_seed(&[0x42u8; 32]);
        let owner = Identity::from_seed(&[0x43u8; 32]).signing_pubkey();
        let _ = open_key_grant_full(&bytes, &id, &owner);
        let _ = sfs_core::crypto::key_grant::verify_key_grant(&bytes, &id.x25519_pubkey(), &owner);
        let _ = sfs_core::alt::key::open_grant_v1(&bytes, &id);
    }

    #[test]
    fn peer_entry_decode_never_panics_on_random(
        alias in any::<u16>(),
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        let _ = PeerEntry::decode(alias, &bytes);
    }
}

/// `import_record` with every truncation of a projection that is validly
/// sealed (a key holder can produce one): an error, never a panic.  The meta
/// trailer guard of the layout before v14 checked 5 bytes and read the sixth;
/// the projection v14 ends with its metadata.
#[test]
fn import_record_survives_every_truncation_of_the_projection() {
    use sfs_core::version::store::Engine;
    let key = [0x5au8; 32];
    let mut e = Engine::create_in_memory_with_key(key).unwrap();
    e.create_unit("/p").unwrap();
    e.write("/p", 0, b"content").unwrap();
    e.write_meta("/p", b"meta").unwrap();
    let blob = e.export_record(b"/p").unwrap();
    let (uuid, plain) = e.debug_unwrap_projection(&blob).unwrap();
    assert!(plain.ends_with(b"meta"), "the projection v14 ends with the metadata");
    for cut in 0..=plain.len() {
        let sealed = e.debug_wrap_projection(&uuid, &plain[..cut]);
        let mut f = Engine::create_in_memory_with_key(key).unwrap();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = f.import_record(&sealed);
        }));
        assert!(r.is_ok(), "import_record panicked on a projection cut to {cut} of {} bytes", plain.len());
    }
}
