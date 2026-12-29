//! The GCM tag of a content fragment in the record.
//!
//! Before, a GCM block held `ciphertext || tag`, 16 bytes more than the
//! plaintext, and a full fragment of `2^exp` bytes took one block more on
//! disk (twice the space for units of 4–16 KiB).  The block now holds the
//! ciphertext alone and the record the tag (`FragEntry::tag`); a tail
//! copy of the history keeps it in its header; over the sync a block is
//! still `ciphertext || tag`.

use sfs_core::crypto::tag::{NONCE_TAG_LEN, TAG_LEN};
use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_AES256_GCM_NT, CIPHER_AES256_GCM_RT, CIPHER_NONE, CIPHER_XTS_AES256};
use sfs_core::unit::StreamKind;
use sfs_core::version::store::{evict_encoded_len, Engine, EvictedBlock, EVICT_MAGIC};
use std::path::PathBuf;
use tempfile::TempDir;

const KEY: [u8; 32] = [0x41; 32];
/// Root key of `tests/fixtures/v13.sfs` (generator `fixtures/gen_v13`).
const ROOT_V13: [u8; 32] = [0x13; 32];

/// The pattern of the v13 generator for `/z` (`bytes(3, 64 KiB)` there).
fn v13_bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

/// A copy of `v13.sfs` (GCM, unsigned, old records: every fragment of suite 1
/// with `ciphertext || tag` in its block); the fixture itself is never opened.
fn v13_copy(dir: &TempDir) -> PathBuf {
    let to = dir.path().join("v13.sfs");
    std::fs::copy(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/v13.sfs"), &to).expect("copy fixture");
    to
}

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8 | 1).collect()
}

fn content(e: &Engine, path: &str) -> sfs_core::unit::StreamMeta {
    let rec = e.read_record_at(e.head_record_addr(path).unwrap()).unwrap();
    rec.streams[StreamKind::Content as usize].clone().unwrap()
}

/// Every fragment carries nonce and GCM tag in the record: suite 4, 28 bytes,
/// and a version (no hole).  The stream is not empty.
fn all_tagged(sm: &sfs_core::unit::StreamMeta) -> bool {
    !sm.frags.is_empty()
        && sm.frags.iter().all(|f| f.suite == CIPHER_AES256_GCM_NT && f.tag.len() == NONCE_TAG_LEN && f.version != 0)
}

/// No fragment carries a tag in the record.
fn none_tagged(sm: &sfs_core::unit::StreamMeta) -> bool {
    sm.frags.iter().all(|f| f.tag.is_empty())
}

fn full_fragments_take_their_size(suite: CipherSuiteId) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("t.sfs");
    let mut e = Engine::create_with_cipher_and_key(&path, suite, KEY).unwrap();
    // 4 KiB: one fragment of 2^12; 32 KiB: two of 2^14.
    let (a, b) = (bytes(1, 4096), bytes(2, 32 * 1024));
    e.create_unit("/a").unwrap();
    e.write("/a", 0, &a).unwrap();
    e.create_unit("/b").unwrap();
    e.write("/b", 0, &b).unwrap();
    for (p, frag) in [("/a", 4096u32), ("/b", 16 * 1024)] {
        let sm = content(&e, p);
        for (i, f) in sm.frags.iter().enumerate() {
            assert_eq!(f.loc.len, frag, "suite {suite} {p} fragment {i}: the block holds the ciphertext alone");
        }
        if suite == CIPHER_AES256_GCM {
            assert!(all_tagged(&sm), "suite {suite} {p}");
        } else {
            assert!(none_tagged(&sm), "suite {suite} {p}: no tag");
        }
    }
    assert_eq!(e.read("/a").unwrap(), a);
    assert_eq!(e.read_at("/b", 10_000, 9_000).unwrap(), b[10_000..19_000].to_vec());
    drop(e);
    let e = Engine::open_with_key(&path, KEY).unwrap();
    assert_eq!(e.read("/a").unwrap(), a, "suite {suite}, reopened");
    assert_eq!(e.read("/b").unwrap(), b, "suite {suite}, reopened");
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

#[test]
fn full_fragments_take_their_size_gcm() {
    full_fragments_take_their_size(CIPHER_AES256_GCM);
    // The header names suite 4 for the content; the metadata suite stays 1.
    let dir = TempDir::new().unwrap();
    let e = Engine::create_with_cipher_and_key(&dir.path().join("h.sfs"), CIPHER_AES256_GCM, KEY).unwrap();
    assert_eq!(e.header().content_cipher, CIPHER_AES256_GCM_NT);
    assert_eq!(e.header().cipher, CIPHER_AES256_GCM);
}

#[test]
fn full_fragments_take_their_size_xts() {
    full_fragments_take_their_size(CIPHER_XTS_AES256);
}

#[test]
fn full_fragments_take_their_size_none() {
    full_fragments_take_their_size(CIPHER_NONE);
}

/// Each block of a 16 KiB GCM unit took two 4 KiB blocks before.
#[test]
fn gcm_unit_of_16_kib_takes_16_kib() {
    let dir = TempDir::new().unwrap();
    let mut e = Engine::create_with_cipher_and_key(&dir.path().join("s.sfs"), CIPHER_AES256_GCM, KEY).unwrap();
    e.create_unit("/s").unwrap();
    e.write("/s", 0, &bytes(3, 12 * 1024)).unwrap();
    let sm = content(&e, "/s");
    let on_disk: u64 = sm.frags.iter().map(|f| (f.loc.len as u64).div_ceil(4096) * 4096).sum();
    assert_eq!(on_disk, 12 * 1024, "three fragments of 4 KiB in three blocks");
}

/// The suites of a container with the header cipher GCM (`alt_suites`).
fn gcm_alt() -> sfs_core::unit::AltSuites {
    sfs_core::version::store::alt_suites(CIPHER_AES256_GCM)
}

/// Every tail block of `e`, read as stored (`b4`: magic `EVICT_MAGIC`).
fn tail_blocks(e: &Engine) -> Vec<EvictedBlock> {
    let b = e.backend();
    let mut out = Vec::new();
    let mut addr = e.alloc_tail_low();
    while addr + 8 <= e.container_len() {
        let mut magic = [0u8; 8];
        if b.read_at(addr, &mut magic).is_ok() && magic == EVICT_MAGIC {
            let mut hdr = vec![0u8; sfs_core::version::store::EVICT_HEADER_SIZE];
            b.read_at(addr, &mut hdr).unwrap();
            let (byte_len, total) = evict_encoded_len(&hdr).expect("tail header");
            let mut buf = vec![0u8; total];
            b.read_at(addr, &mut buf).unwrap();
            out.push(EvictedBlock::decode(&buf, byte_len, gcm_alt()).expect("tail block"));
        }
        addr += sfs_core::container::backend::BASE_BLOCK as u64;
    }
    out
}

/// A version the head no longer names is read from the tail with the tag
/// in the tail block's header; an overwrite in place keeps the slot.
#[test]
fn history_reads_the_tag_from_the_tail() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("h.sfs");
    let mut e = Engine::create_with_cipher_and_key(&path, CIPHER_AES256_GCM, KEY).unwrap();
    let (v1, v2, v3) = (bytes(4, 8192), bytes(5, 8192), bytes(6, 8192));
    e.create_unit("/h").unwrap();
    e.write("/h", 0, &v1).unwrap();
    let ver1 = *e.history("/h").unwrap().last().unwrap();
    let slot = content(&e, "/h").frags[0].loc;
    e.write("/h", 0, &v2).unwrap();
    let ver2 = *e.history("/h").unwrap().last().unwrap();
    assert_eq!(content(&e, "/h").frags[0].loc.addr, slot.addr, "overwritten in place");
    e.write("/h", 0, &v3).unwrap();
    assert_eq!(e.checkout("/h", ver1).unwrap(), v1);
    assert_eq!(e.checkout("/h", ver2).unwrap(), v2);
    let tail = tail_blocks(&e);
    assert!(!tail.is_empty(), "the overwrites left tail blocks");
    for ev in &tail {
        assert_eq!(ev.suite, CIPHER_AES256_GCM_NT, "the tail block names suite 4");
        assert_eq!(ev.tag.len(), NONCE_TAG_LEN, "and keeps nonce and tag in the header");
    }
    drop(e);
    let e = Engine::open_with_key(&path, KEY).unwrap();
    assert_eq!(e.checkout("/h", ver1).unwrap(), v1, "reopened");
    assert_eq!(e.read("/h").unwrap(), v3);
}

/// Over the sync a block is `ciphertext || nonce || tag`; the importer splits
/// it.
#[test]
fn sync_block_carries_the_tag() {
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create_with_cipher_and_key(&dir.path().join("a.sfs"), CIPHER_AES256_GCM, KEY).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create_with_cipher_and_key(&dir.path().join("b.sfs"), CIPHER_AES256_GCM, KEY).unwrap();
    b.set_local_alias(2);
    let x = bytes(7, 20_000);
    a.create_unit("/x").unwrap();
    a.write("/x", 0, &x).unwrap();
    let blob = a.export_record(b"/x").unwrap();
    let uuid = b.import_record(&blob).unwrap();
    let st = a.unit_sync_state(uuid).unwrap().unwrap();
    let n = st.frag_versions.len();
    for (f, &v) in st.frag_versions.iter().enumerate() {
        let (ct, suite) = a.export_block(uuid, f as u32, v).unwrap();
        let len = if f == n - 1 { st.last_frag_length } else { 1u32 << st.fragsize_exp };
        assert_eq!(ct.len(), len as usize + NONCE_TAG_LEN, "fragment {f}: ciphertext, nonce and tag");
        b.import_block(uuid, f as u32, v, &ct, len, suite).unwrap();
    }
    assert_eq!(b.read("/x").unwrap(), x);
    let sm = content(&b, "/x");
    assert!(all_tagged(&sm));
    assert_eq!(sm.frags[0].loc.len, 1u32 << st.fragsize_exp);
}

/// Re-key and re-cipher re-seal every block; the tags follow.
#[test]
fn rekey_and_recipher_keep_reads() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("r.sfs");
    let mut e = Engine::create_with_cipher_and_key(&path, CIPHER_AES256_GCM, KEY).unwrap();
    let x = bytes(8, 50_000);
    e.create_unit("/x").unwrap();
    e.write("/x", 0, &x).unwrap();
    e.rotate_root_key(&[0x42; 32]).unwrap();
    assert_eq!(e.read("/x").unwrap(), x, "after the re-key");
    e.recipher(CIPHER_XTS_AES256).unwrap();
    assert_eq!(e.read("/x").unwrap(), x, "after re-cipher to XTS");
    assert!(none_tagged(&content(&e, "/x")));
    e.recipher(CIPHER_AES256_GCM).unwrap();
    assert_eq!(e.read("/x").unwrap(), x, "after re-cipher to GCM");
    assert!(all_tagged(&content(&e, "/x")));
    drop(e);
    let e = Engine::open_with_key(&path, [0x42; 32]).unwrap();
    assert_eq!(e.read("/x").unwrap(), x, "reopened");
}

/// A fragment of suite 1 from an old container: the block is `ciphertext ||
/// tag`, the record's `tag` is empty, and `read` returns the plaintext.  The
/// fixture `v13.sfs` supplies it: `/z` has four fragments of 16 KiB, all
/// sealed by the engine of that time.  The header still names suite 1.
#[test]
fn old_gcm_block_reads_with_tag_in_block() {
    let dir = TempDir::new().unwrap();
    let path = v13_copy(&dir);
    let e = Engine::open_with_key(&path, ROOT_V13).unwrap();
    assert_eq!(e.header().content_cipher, CIPHER_AES256_GCM, "an old header names suite 1");
    let sm = content(&e, "/z");
    assert_eq!(sm.frags.len(), 4);
    for (i, f) in sm.frags.iter().enumerate() {
        assert_eq!(f.suite, CIPHER_AES256_GCM, "fragment {i}");
        assert!(f.tag.is_empty(), "fragment {i}: no tag in the record");
        assert_eq!(f.loc.len as usize, 16 * 1024 + TAG_LEN, "fragment {i}: the block holds ciphertext and tag");
    }
    assert_eq!(e.read("/z").unwrap(), v13_bytes(3, 64 * 1024));
    assert_eq!(e.read_at("/z", 20_000, 30_000).unwrap(), v13_bytes(3, 64 * 1024)[20_000..50_000].to_vec());
    assert_eq!(e.read("/x").unwrap(), b"v13-x");
}

/// `recipher(GCM)` takes every content fragment to suite 4, also the suite-1
/// fragments of a container that already names GCM, and sets the content
/// suite of the header to 4.  The metadata suite stays 1; the signed part of
/// an old record stays byte-identical (maintenance changes the local part
/// only).  A second call changes nothing; the data survives a reopen.
#[test]
fn recipher_moves_suite_1_to_4() {
    let dir = TempDir::new().unwrap();
    let path = v13_copy(&dir);
    let mut e = Engine::open_with_key(&path, ROOT_V13).unwrap();
    let head = |e: &Engine, p: &str| e.read_record_at(e.head_record_addr(p).unwrap()).unwrap();
    let before = head(&e, "/z");
    assert!(content(&e, "/z").frags.iter().all(|f| f.suite == CIPHER_AES256_GCM && f.tag.is_empty()));
    let frags: usize = ["/x", "/y", "/z"].iter().map(|p| content(&e, p).frags.len()).sum();
    let refreshed = e.recipher(CIPHER_AES256_GCM).unwrap();
    assert_eq!(refreshed.len(), frags, "every fragment of suite 1 is re-sealed");
    for p in ["/x", "/y", "/z"] {
        assert!(all_tagged(&content(&e, p)), "{p}");
    }
    assert_eq!(e.header().content_cipher, CIPHER_AES256_GCM_NT);
    assert_eq!(e.header().cipher, CIPHER_AES256_GCM);
    assert_eq!(head(&e, "/z").signed, before.signed, "the signed part of the old record is untouched");
    assert_eq!(e.read("/z").unwrap(), v13_bytes(3, 64 * 1024));
    assert_eq!(e.read("/x").unwrap(), b"v13-x");
    assert!(e.recipher(CIPHER_AES256_GCM).unwrap().is_empty(), "nothing left to re-seal");
    assert!(e.recipher(CIPHER_AES256_GCM_NT).unwrap().is_empty());
    drop(e);
    let e = Engine::open_with_key(&path, ROOT_V13).unwrap();
    assert_eq!(e.header().content_cipher, CIPHER_AES256_GCM_NT);
    assert_eq!(e.read("/z").unwrap(), v13_bytes(3, 64 * 1024));
    assert_eq!(e.read("/y").unwrap(), b"v13-y");
}

/// A re-key re-seals old fragments (suite 1, derived nonce) under suite 4, the
/// superseded versions a commit pins as well; every read stays.
#[test]
fn rekey_moves_old_fragments_to_suite_4() {
    let dir = TempDir::new().unwrap();
    let path = v13_copy(&dir);
    let new_key = [0x43; 32];
    let mut e = Engine::open_with_key(&path, ROOT_V13).unwrap();
    let id = e.commit(&["/y", "/z"], "before", "").unwrap();
    let mut z = v13_bytes(3, 64 * 1024);
    e.write("/z", 0, &[7u8; 100]).unwrap();
    assert!(content(&e, "/z").frags[1..].iter().all(|f| f.suite == CIPHER_AES256_GCM), "not touched by the write");
    e.rotate_root_key(&new_key).unwrap();
    for _ in 0..2 {
        for p in ["/x", "/y", "/z"] {
            assert!(all_tagged(&content(&e, p)), "{p}");
        }
        assert!(tail_blocks(&e).iter().all(|b| b.suite == CIPHER_AES256_GCM_NT), "history");
        assert_eq!(e.read_at_commit(id, "/z").unwrap(), z, "the committed version");
        z[..100].fill(7);
        assert_eq!(e.read("/z").unwrap(), z);
        z = v13_bytes(3, 64 * 1024);
        assert_eq!(e.read("/y").unwrap(), b"v13-y");
        drop(e);
        e = Engine::open_with_key(&path, new_key).unwrap();
    }
}

/// A tag of zero bytes is a tag: under suite 3 it survives encode and decode as
/// a tag of length 16, under suite 4 with its nonce as one of 28.  Whether a tag is there follows from the suite.
#[test]
fn tail_b4_zero_tag_is_a_tag() {
    let ev = |suite: CipherSuiteId, tag: Vec<u8>| EvictedBlock {
        uuid: [4u8; 16],
        frag: 1,
        length: 6,
        old_version: 2,
        commits: vec![[8u8; 16]],
        bytes: vec![3u8; 6],
        timestamp: 11,
        inplace_addr: 0,
        target_commit_seq: 9,
        suite,
        tag,
    };
    let nt = ev(CIPHER_AES256_GCM_NT, vec![0u8; NONCE_TAG_LEN]);
    assert_eq!(EvictedBlock::decode(&nt.encode().unwrap(), 6, gcm_alt()).unwrap(), nt);
    let zero = ev(CIPHER_AES256_GCM_RT, vec![0u8; TAG_LEN]);
    let enc = zero.encode().unwrap();
    assert_eq!(&enc[..8], &EVICT_MAGIC);
    let back = EvictedBlock::decode(&enc, 6, gcm_alt()).unwrap();
    assert_eq!((back.suite, back.tag.len(), back.tag.clone()), (CIPHER_AES256_GCM_RT, TAG_LEN, vec![0u8; TAG_LEN]));
    assert_eq!(back, zero);
    // Suite 1 (tag in the block) and 2 keep no tag in the header: the header is shorter.
    for suite in [CIPHER_AES256_GCM, CIPHER_XTS_AES256, CIPHER_NONE] {
        let e = ev(suite, Vec::new());
        let enc_s = e.encode().unwrap();
        assert_eq!(enc_s.len() + TAG_LEN, enc.len(), "suite {suite}: no tag bytes");
        assert_eq!(EvictedBlock::decode(&enc_s, 6, gcm_alt()).unwrap(), e);
    }
    // A buffer with an unknown head is `Integrity`.
    let mut bad = enc.clone();
    bad[5] = b'9';
    assert!(matches!(EvictedBlock::decode(&bad, 6, gcm_alt()), Err(sfs_core::Error::Integrity(_))));
}

/// A `b4` block that names a suite `record_tag_len` does not know is `Err`.
#[test]
fn tail_b4_unknown_suite_is_an_error() {
    let ev = EvictedBlock {
        uuid: [4u8; 16],
        frag: 0,
        length: 4,
        old_version: 1,
        commits: Vec::new(),
        bytes: vec![1u8; 4],
        timestamp: 0,
        inplace_addr: 0,
        target_commit_seq: 0,
        suite: CIPHER_XTS_AES256,
        tag: Vec::new(),
    };
    let mut enc = ev.encode().unwrap();
    enc[68..70].copy_from_slice(&0x7777u16.to_le_bytes());
    let crc_at = enc.len() - 4;
    let crc = crc32fast::hash(&enc[..crc_at]);
    enc[crc_at..].copy_from_slice(&crc.to_le_bytes());
    assert!(matches!(EvictedBlock::decode(&enc, 4, gcm_alt()), Err(sfs_core::Error::Integrity(_))));
    // An encoder refuses a tag of the wrong length for its suite.
    let wrong = EvictedBlock { suite: CIPHER_AES256_GCM_RT, tag: Vec::new(), ..ev };
    assert!(wrong.encode().is_err());
}
