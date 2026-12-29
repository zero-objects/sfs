//! Integration tests for the crypto cipher layer.
//!
//! Test levels:
//!   - Roundtrip (unit-level, both cipher suites)
//!   - Tamper detection
//!   - Registry wireup
//!   - Determinism of nonce/tweak derivation
//!   - `common_optimum` logic
//!   - E2E: no plaintext in the container file

use sfs_core::crypto::{
    AeadAes256Gcm, BlockCtx, CapSet, CipherRegistry, CipherSuite, XtsAes256,
    CIPHER_AES256_GCM, CIPHER_XTS_AES256,
};
use sfs_core::Engine;

/// Fixed 32-byte test key — never use outside tests.
const TEST_KEY: &[u8; 32] = b"sfs-test-key-32-bytes-xxxxxxxxxx";

fn make_ctx(uuid_byte: u8, frag: u32, version: u64) -> BlockCtx {
    let mut uuid = [0u8; 16];
    uuid[0] = uuid_byte;
    BlockCtx { uuid, frag, version, key_epoch: 0 }
}

// ════════════════════════════════════════════════════════════════
// AES-256-GCM roundtrip
// ════════════════════════════════════════════════════════════════

#[test]
fn gcm_roundtrip_empty() {
    let suite = AeadAes256Gcm;
    let ctx = make_ctx(1, 0, 0);
    let ct = suite.seal(TEST_KEY, &ctx, b"").expect("seal failed");
    let pt = suite.open(TEST_KEY, &ctx, &ct).expect("open failed");
    assert_eq!(pt, b"");
}

#[test]
fn gcm_roundtrip_short() {
    let suite = AeadAes256Gcm;
    let ctx = make_ctx(2, 1, 7);
    let plaintext = b"hello, sfs!";
    let ct = suite.seal(TEST_KEY, &ctx, plaintext).expect("seal failed");
    let pt = suite.open(TEST_KEY, &ctx, &ct).expect("open failed");
    assert_eq!(pt, plaintext);
}

#[test]
fn gcm_roundtrip_multiblock() {
    let suite = AeadAes256Gcm;
    let ctx = make_ctx(3, 0, 42);
    // > one 128-bit block
    let plaintext = vec![0xabu8; 64];
    let ct = suite.seal(TEST_KEY, &ctx, &plaintext).expect("seal failed");
    let pt = suite.open(TEST_KEY, &ctx, &ct).expect("open failed");
    assert_eq!(pt, plaintext);
}

/// GCM accepts sub-16-byte plaintext — no size restriction.
#[test]
fn gcm_roundtrip_sub16_bytes() {
    let suite = AeadAes256Gcm;
    let ctx = make_ctx(2, 0, 5);
    let plaintext = b"short!"; // 6 bytes < 16
    let ct = suite.seal(TEST_KEY, &ctx, plaintext).expect("GCM seal must accept <16B");
    let pt = suite.open(TEST_KEY, &ctx, &ct).expect("open failed");
    assert_eq!(pt.as_slice(), plaintext);
}

#[test]
fn gcm_tamper_returns_err() {
    let suite = AeadAes256Gcm;
    let ctx = make_ctx(4, 0, 0);
    let mut ct = suite.seal(TEST_KEY, &ctx, b"secret").expect("seal failed");
    // flip a byte in the ciphertext body (skip first 12-byte nonce prefix if any, just flip last byte)
    let last = ct.len() - 1;
    ct[last] ^= 0xff;
    assert!(suite.open(TEST_KEY, &ctx, &ct).is_err(), "tampered ciphertext must fail GCM open");
}

#[test]
fn gcm_wrong_ctx_fails() {
    let suite = AeadAes256Gcm;
    let ctx_a = make_ctx(5, 0, 1);
    let ctx_b = make_ctx(5, 0, 2); // different version
    let ct = suite.seal(TEST_KEY, &ctx_a, b"data").expect("seal failed");
    assert!(suite.open(TEST_KEY, &ctx_b, &ct).is_err(), "wrong ctx must fail GCM open");
}

// ════════════════════════════════════════════════════════════════
// AES-256-XTS roundtrip
// ════════════════════════════════════════════════════════════════

#[test]
fn xts_roundtrip_one_sector() {
    let suite = XtsAes256;
    let ctx = make_ctx(10, 0, 0);
    // XTS requires at least 16 bytes (one AES block)
    let plaintext = vec![0x5cu8; 512];
    let ct = suite.seal(TEST_KEY, &ctx, &plaintext).expect("seal failed");
    let pt = suite.open(TEST_KEY, &ctx, &ct).expect("xts open failed");
    assert_eq!(pt, plaintext);
}

#[test]
fn xts_roundtrip_short_block() {
    let suite = XtsAes256;
    let ctx = make_ctx(11, 3, 100);
    // Minimum viable XTS payload: exactly 16 bytes
    let plaintext = vec![0xddu8; 16];
    let ct = suite.seal(TEST_KEY, &ctx, &plaintext).expect("seal failed");
    let pt = suite.open(TEST_KEY, &ctx, &ct).expect("xts open failed");
    assert_eq!(pt, plaintext);
}

/// XTS roundtrip with a non-multiple-of-16 length ≥ 16 (ciphertext stealing).
#[test]
fn xts_roundtrip_non_multiple_of_16() {
    let suite = XtsAes256;
    let ctx = make_ctx(11, 4, 200);
    // 20 bytes — not a multiple of 16, exercises ciphertext stealing
    let plaintext = vec![0xabu8; 20];
    let ct = suite.seal(TEST_KEY, &ctx, &plaintext).expect("seal failed");
    assert_eq!(ct.len(), 20, "XTS ciphertext must be same length as plaintext");
    let pt = suite.open(TEST_KEY, &ctx, &ct).expect("xts open failed");
    assert_eq!(pt, plaintext);
}

/// XTS roundtrip with a large non-multiple-of-16 size (4096 + 7 bytes).
#[test]
fn xts_roundtrip_large_non_multiple_of_16() {
    let suite = XtsAes256;
    let ctx = make_ctx(11, 5, 300);
    let plaintext = vec![0x37u8; 4096 + 7];
    let ct = suite.seal(TEST_KEY, &ctx, &plaintext).expect("seal failed");
    assert_eq!(ct.len(), plaintext.len());
    let pt = suite.open(TEST_KEY, &ctx, &ct).expect("xts open failed");
    assert_eq!(pt, plaintext);
}

/// XTS seal of a sub-16-byte payload must return Err (no panic, release-safe).
#[test]
fn xts_seal_sub16_bytes_returns_err_not_panic() {
    let suite = XtsAes256;
    let ctx = make_ctx(99, 0, 0);
    // 15 bytes — one byte short of the XTS minimum
    let result = suite.seal(TEST_KEY, &ctx, &[0u8; 15]);
    assert!(
        result.is_err(),
        "XTS seal of <16B payload must return Err, got Ok"
    );
    // Also 0 bytes
    let result_empty = suite.seal(TEST_KEY, &ctx, &[]);
    assert!(
        result_empty.is_err(),
        "XTS seal of empty payload must return Err, got Ok"
    );
    // Verify the error message mentions the size restriction
    let err_msg = format!("{}", result.unwrap_err());
    assert!(
        err_msg.contains("16") || err_msg.contains("bytes"),
        "error message should mention size: {err_msg}"
    );
}

#[test]
fn xts_roundtrip_multiblock() {
    let suite = XtsAes256;
    let ctx = make_ctx(12, 7, 999);
    let plaintext = vec![0u8; 128];
    let ct = suite.seal(TEST_KEY, &ctx, &plaintext).expect("seal failed");
    let pt = suite.open(TEST_KEY, &ctx, &ct).expect("open failed");
    assert_eq!(pt, plaintext);
}

#[test]
fn xts_tamper_returns_different_plaintext_no_panic() {
    let suite = XtsAes256;
    let ctx = make_ctx(13, 0, 0);
    let plaintext = vec![0xaau8; 64];
    let mut ct = suite.seal(TEST_KEY, &ctx, &plaintext).expect("seal failed");
    ct[0] ^= 0xff; // flip a bit
    // XTS has no authentication — open must not panic, but result differs from original
    let result = suite.open(TEST_KEY, &ctx, &ct).expect("xts open must not error");
    assert_ne!(result, plaintext, "tampered XTS ciphertext must decrypt to different value");
}

// ════════════════════════════════════════════════════════════════
// GCM: authenticated() flag
// ════════════════════════════════════════════════════════════════

#[test]
fn gcm_is_authenticated() {
    assert!(AeadAes256Gcm.authenticated());
}

#[test]
fn xts_is_not_authenticated() {
    assert!(!XtsAes256.authenticated());
}

// ════════════════════════════════════════════════════════════════
// Deterministic nonce / tweak derivation
// ════════════════════════════════════════════════════════════════

#[test]
fn gcm_same_ctx_same_ciphertext() {
    // Because the nonce is derived deterministically from BlockCtx, two calls with
    // identical ctx and identical plaintext must produce identical ciphertext.
    let suite = AeadAes256Gcm;
    let ctx = make_ctx(20, 0, 1);
    let pt = b"deterministic test";
    let ct1 = suite.seal(TEST_KEY, &ctx, pt).expect("seal failed");
    let ct2 = suite.seal(TEST_KEY, &ctx, pt).expect("seal failed");
    assert_eq!(ct1, ct2, "same ctx must yield same ciphertext (deterministic nonce)");
}

#[test]
fn gcm_different_ctx_different_ciphertext() {
    let suite = AeadAes256Gcm;
    let ctx_a = make_ctx(21, 0, 1);
    let ctx_b = make_ctx(21, 0, 2);
    let pt = b"same plaintext";
    let ct_a = suite.seal(TEST_KEY, &ctx_a, pt).expect("seal failed");
    let ct_b = suite.seal(TEST_KEY, &ctx_b, pt).expect("seal failed");
    assert_ne!(ct_a, ct_b, "different ctx must yield different ciphertext");
}

#[test]
fn xts_same_ctx_same_ciphertext() {
    let suite = XtsAes256;
    let ctx = make_ctx(22, 5, 77);
    let pt = vec![0x11u8; 32];
    let ct1 = suite.seal(TEST_KEY, &ctx, &pt).expect("seal failed");
    let ct2 = suite.seal(TEST_KEY, &ctx, &pt).expect("seal failed");
    assert_eq!(ct1, ct2, "same ctx must yield same xts ciphertext");
}

#[test]
fn xts_different_ctx_different_ciphertext() {
    let suite = XtsAes256;
    let ctx_a = make_ctx(23, 1, 0);
    let ctx_b = make_ctx(23, 2, 0);
    let pt = vec![0x22u8; 32];
    let ct_a = suite.seal(TEST_KEY, &ctx_a, &pt).expect("seal failed");
    let ct_b = suite.seal(TEST_KEY, &ctx_b, &pt).expect("seal failed");
    assert_ne!(ct_a, ct_b, "different frag must yield different xts ciphertext");
}

// ════════════════════════════════════════════════════════════════
// CipherRegistry wireup
// ════════════════════════════════════════════════════════════════

#[test]
fn registry_get_gcm_id() {
    let suite = CipherRegistry::get(CIPHER_AES256_GCM);
    assert!(suite.is_some());
    let suite = suite.unwrap();
    assert_eq!(suite.id(), CIPHER_AES256_GCM);
    assert!(suite.authenticated());
}

#[test]
fn registry_get_xts_id() {
    let suite = CipherRegistry::get(CIPHER_XTS_AES256);
    assert!(suite.is_some());
    let suite = suite.unwrap();
    assert_eq!(suite.id(), CIPHER_XTS_AES256);
    assert!(!suite.authenticated());
}

#[test]
fn registry_unknown_id_returns_none() {
    assert!(CipherRegistry::get(0xFFFF).is_none());
}

#[test]
fn registry_seal_and_open_roundtrip_gcm() {
    let ctx = make_ctx(30, 0, 0);
    let pt = b"registry roundtrip gcm";
    let suite_seal = CipherRegistry::get(CIPHER_AES256_GCM).unwrap();
    let ct = suite_seal.seal(TEST_KEY, &ctx, pt).expect("seal failed");
    let suite_open = CipherRegistry::get(CIPHER_AES256_GCM).unwrap();
    let result = suite_open.open(TEST_KEY, &ctx, &ct).expect("open failed");
    assert_eq!(result, pt);
}

#[test]
fn registry_seal_and_open_roundtrip_xts() {
    let ctx = make_ctx(31, 0, 0);
    let pt = vec![0x77u8; 64];
    let suite_seal = CipherRegistry::get(CIPHER_XTS_AES256).unwrap();
    let ct = suite_seal.seal(TEST_KEY, &ctx, &pt).expect("seal failed");
    let suite_open = CipherRegistry::get(CIPHER_XTS_AES256).unwrap();
    let result = suite_open.open(TEST_KEY, &ctx, &ct).expect("open failed");
    assert_eq!(result, pt);
}

// ════════════════════════════════════════════════════════════════
// common_optimum: strongest common suite / fallback
// ════════════════════════════════════════════════════════════════

#[test]
fn common_optimum_both_support_gcm() {
    // Both CapSets include GCM — optimum should be GCM (stronger / authenticated)
    let caps = vec![
        CapSet(vec![CIPHER_AES256_GCM, CIPHER_XTS_AES256]),
        CapSet(vec![CIPHER_XTS_AES256, CIPHER_AES256_GCM]),
    ];
    assert_eq!(CipherRegistry::common_optimum(&caps), CIPHER_AES256_GCM);
}

#[test]
fn common_optimum_only_xts_common() {
    // One party doesn't support GCM — falls back to XTS
    let caps = vec![
        CapSet(vec![CIPHER_AES256_GCM, CIPHER_XTS_AES256]),
        CapSet(vec![CIPHER_XTS_AES256]),
    ];
    assert_eq!(CipherRegistry::common_optimum(&caps), CIPHER_XTS_AES256);
}

#[test]
fn common_optimum_disjoint_falls_back() {
    // No common suite — use the defined fallback
    let caps = vec![
        CapSet(vec![CIPHER_AES256_GCM]),
        CapSet(vec![0x9999u16]), // unknown / unsupported
    ];
    // The fallback is defined as CIPHER_XTS_AES256 (weakest known suite)
    let result = CipherRegistry::common_optimum(&caps);
    assert_eq!(result, CIPHER_XTS_AES256);
}

#[test]
fn common_optimum_empty_caps_uses_fallback() {
    let caps: Vec<CapSet> = vec![];
    // Trivially: no constraints → return strongest (GCM)
    let result = CipherRegistry::common_optimum(&caps);
    assert_eq!(result, CIPHER_AES256_GCM);
}

#[test]
fn common_optimum_single_capset_gcm_only() {
    let caps = vec![CapSet(vec![CIPHER_AES256_GCM])];
    assert_eq!(CipherRegistry::common_optimum(&caps), CIPHER_AES256_GCM);
}

// ════════════════════════════════════════════════════════════════
// E2E: the container file
// ════════════════════════════════════════════════════════════════

/// Neither content nor names nor metadata stand in the clear in the container
/// file, for both cipher suites: after the first write, a write into the
/// middle, a commit, a rename and a remove (the released blocks included), and
/// after a reopen.  Every state reads back.
#[test]
fn the_container_file_holds_no_plaintext() {
    const SECRET: &[u8] = b"-content-in-the-clear-";
    const NAMES: [&str; 3] = ["name-in-the-clear", "new-name-in-clear", "removed-in-clear"];
    const META: &[u8] = b"-metadata-in-the-clear-";
    for suite in [CIPHER_AES256_GCM, CIPHER_XTS_AES256] {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("c.sfs");
        let check = |step: &str| {
            let bytes = std::fs::read(&file).unwrap();
            for needle in NAMES.iter().map(|n| n.as_bytes()).chain([SECRET, META]) {
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle),
                    "suite {suite}, {step}: {:?} is in the file",
                    String::from_utf8_lossy(needle)
                );
            }
        };
        let [old, new, gone] = NAMES.map(|n| format!("/dir/{n}"));
        let first = SECRET.repeat(3000);
        let mut second = first.clone();
        second[20_000..20_000 + SECRET.len()].copy_from_slice(SECRET);

        let mut e = Engine::create_with_cipher_and_key(&file, suite, *TEST_KEY).unwrap();
        for path in [&old, &gone] {
            e.create_unit_with_meta(path, META).unwrap();
            e.write(path, 0, &first).unwrap();
        }
        check("written");
        let commit = e.commit(&[old.as_str()], "title", "").unwrap();
        e.write(&old, 20_000, SECRET).unwrap();
        e.rename(&old, &new).unwrap();
        e.remove(&gone).unwrap();
        check("changed");
        drop(e);

        let e = Engine::open_with_key(&file, *TEST_KEY).unwrap();
        assert_eq!(e.read(&new).unwrap(), second);
        assert_eq!(e.read_meta(&new).unwrap().as_deref(), Some(META));
        assert_eq!(e.read_at_commit(commit, &old).unwrap(), first);
        assert_eq!(e.list("/dir/").unwrap(), [new]);
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
        drop(e);
        check("reopened");
    }
}
