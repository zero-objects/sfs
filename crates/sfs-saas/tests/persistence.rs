//! Integration tests for `AccountStore` — durable account storage.
//!
//! Tests:
//! - Account values: SRP credentials (insert-only register, update), recovery
//!   credentials, wrapped key, recovery blob, per-account isolation, account-name
//!   validation.
//! - Durable on-disk path: restart survival, crash recovery, single-publish
//!   updates (no stale tail, no lockout window).
//! - Operator-selectable at-rest encryption (aead | none).
//! - An old combined server container (account and data keys in one file)
//!   opens as `AccountStore`; its data keys are ignored and its accounts log in.

use sfs_core::version::store::Engine;
use sfs_saas::account::AccountStore;
use sfs_saas::config::AtRest;
use sfs_saas::net::NetTransport;
use sfs_saas::store::EngineStore;
use sfs_saas::{server, srp, VersionVector};

// ════════════════════════════════════════════════════════════════════════════
// Auth + key-blob tests
// ════════════════════════════════════════════════════════════════════════════

// ── Test 14: register → get_credentials roundtrip ────────────────────────────

#[test]
fn register_get_credentials_roundtrip() {
    let mut store = AccountStore::new_in_memory_tmp();

    let ok = store
        .register("alice@example.com", "salt_hex_abc", "verifier_hex_def")
        .expect("register must succeed");
    assert!(ok, "first register must return true");

    let creds = store
        .get_credentials("alice@example.com")
        .expect("get_credentials must not error");
    let (salt, verifier) = creds.expect("credentials must be present");
    assert_eq!(salt, "salt_hex_abc");
    assert_eq!(verifier, "verifier_hex_def");
}

// ── Test 15: register is insert-only (second register → false, original intact) ─

#[test]
fn register_reject_overwrite() {
    let mut store = AccountStore::new_in_memory_tmp();

    let ok1 = store
        .register("bob", "salt1", "verifier1")
        .expect("first register");
    assert!(ok1, "first register must return true");

    // Second register on the same account must return false.
    let ok2 = store
        .register("bob", "salt2", "verifier2")
        .expect("second register must not error");
    assert!(!ok2, "second register must return false");

    // Original credentials must be intact.
    let (salt, verifier) = store
        .get_credentials("bob")
        .expect("get_credentials")
        .expect("credentials must still be present");
    assert_eq!(salt, "salt1", "salt must not have been overwritten");
    assert_eq!(verifier, "verifier1", "verifier must not have been overwritten");
}

// ── Test 16: update_credentials overwrites existing ──────────────────────────

#[test]
fn update_credentials_overwrites() {
    let mut store = AccountStore::new_in_memory_tmp();

    store
        .register("carol", "old_salt", "old_verifier")
        .expect("register");

    store
        .update_credentials("carol", "new_salt", "new_verifier")
        .expect("update_credentials must succeed");

    let (salt, verifier) = store
        .get_credentials("carol")
        .expect("get_credentials")
        .expect("credentials must be present");
    assert_eq!(salt, "new_salt");
    assert_eq!(verifier, "new_verifier");
}

// ── Test 17: account_exists reflects register state ──────────────────────────

#[test]
fn account_exists_reflects_register() {
    let mut store = AccountStore::new_in_memory_tmp();

    assert!(
        !store.account_exists("dave").expect("account_exists"),
        "account must not exist before register"
    );

    store.register("dave", "s", "v").expect("register");

    assert!(
        store.account_exists("dave").expect("account_exists"),
        "account must exist after register"
    );
}

// ── Test 18: recovery_credentials roundtrip ──────────────────────────────────

#[test]
fn recovery_credentials_roundtrip() {
    let mut store = AccountStore::new_in_memory_tmp();

    store
        .put_recovery_credentials("eve", "rec_salt", "rec_verifier")
        .expect("put_recovery_credentials");

    let (salt, verifier) = store
        .get_recovery_credentials("eve")
        .expect("get_recovery_credentials")
        .expect("recovery credentials must be present");
    assert_eq!(salt, "rec_salt");
    assert_eq!(verifier, "rec_verifier");
}

// ── Test 19: recovery_credentials returns None when not set ──────────────────

#[test]
fn recovery_credentials_none_when_not_set() {
    let store = AccountStore::new_in_memory_tmp();

    let result = store
        .get_recovery_credentials("nobody")
        .expect("get_recovery_credentials must not error");
    assert!(result.is_none(), "must return None for unknown account");
}

// ── Test 20: wrapped_key roundtrip ───────────────────────────────────────────

#[test]
fn wrapped_key_roundtrip() {
    let mut store = AccountStore::new_in_memory_tmp();
    let blob = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x11, 0x22, 0x33];

    store
        .put_wrapped_key("frank", blob.clone())
        .expect("put_wrapped_key");

    let got = store
        .get_wrapped_key("frank")
        .expect("get_wrapped_key")
        .expect("wrapped key must be present");
    assert_eq!(got, blob);
}

// ── Test 21: recovery_blob roundtrip ─────────────────────────────────────────

#[test]
fn recovery_blob_roundtrip() {
    let mut store = AccountStore::new_in_memory_tmp();
    let blob = vec![0xCA, 0xFE, 0xBA, 0xBE];

    store
        .put_recovery_blob("grace", blob.clone())
        .expect("put_recovery_blob");

    let got = store
        .get_recovery_blob("grace")
        .expect("get_recovery_blob")
        .expect("recovery blob must be present");
    assert_eq!(got, blob);
}

// ── Test 22: get_wrapped_key / get_recovery_blob return None when not set ─────

#[test]
fn wrapped_key_and_recovery_blob_none_when_not_set() {
    let store = AccountStore::new_in_memory_tmp();

    assert!(
        store.get_wrapped_key("nobody").expect("get_wrapped_key").is_none(),
        "wrapped key must be None for unknown account"
    );
    assert!(
        store.get_recovery_blob("nobody").expect("get_recovery_blob").is_none(),
        "recovery blob must be None for unknown account"
    );
}

// ── Test 23: put_wrapped_key / put_recovery_blob overwrite ───────────────────

#[test]
fn wrapped_key_and_recovery_blob_overwrite() {
    let mut store = AccountStore::new_in_memory_tmp();

    store.put_wrapped_key("henry", vec![0x01]).expect("put_wrapped_key v1");
    store.put_wrapped_key("henry", vec![0x02, 0x03]).expect("put_wrapped_key v2");
    let got = store.get_wrapped_key("henry").expect("get_wrapped_key").expect("present");
    assert_eq!(got, vec![0x02, 0x03]);

    store.put_recovery_blob("henry", vec![0xAA]).expect("put_recovery_blob v1");
    store.put_recovery_blob("henry", vec![0xBB, 0xCC]).expect("put_recovery_blob v2");
    let got = store.get_recovery_blob("henry").expect("get_recovery_blob").expect("present");
    assert_eq!(got, vec![0xBB, 0xCC]);
}

// ── Test 24: per-account isolation for auth + key blobs ──────────────────────

#[test]
fn auth_and_blob_per_account_isolation() {
    let mut store = AccountStore::new_in_memory_tmp();

    // Account "alpha" registers and stores blobs.
    store.register("alpha", "s_alpha", "v_alpha").expect("register alpha");
    store.put_wrapped_key("alpha", vec![0xA0]).expect("put_wrapped_key alpha");
    store.put_recovery_blob("alpha", vec![0xA1]).expect("put_recovery_blob alpha");
    store.put_recovery_credentials("alpha", "rs_alpha", "rv_alpha").expect("rec creds alpha");

    // Account "beta" must not see any of alpha's data.
    assert!(
        store.get_credentials("beta").expect("get_credentials beta").is_none(),
        "beta must not see alpha's SRP credentials"
    );
    assert!(
        store.get_wrapped_key("beta").expect("get_wrapped_key beta").is_none(),
        "beta must not see alpha's wrapped key"
    );
    assert!(
        store.get_recovery_blob("beta").expect("get_recovery_blob beta").is_none(),
        "beta must not see alpha's recovery blob"
    );
    assert!(
        store.get_recovery_credentials("beta").expect("rec creds beta").is_none(),
        "beta must not see alpha's recovery credentials"
    );

    // Alpha's own data must be intact.
    let (s, v) = store.get_credentials("alpha").expect("get_credentials alpha").unwrap();
    assert_eq!(s, "s_alpha");
    assert_eq!(v, "v_alpha");
}

// ── Test 25: account-name validation ─────────────────────────────────────────

#[test]
fn account_name_validation_rejects_bad_names() {
    let mut store = AccountStore::new_in_memory_tmp();

    // Empty name.
    store.register("", "s", "v").expect_err("empty name must be rejected");

    // Contains forward slash.
    store.register("a/b", "s", "v").expect_err("'/' in name must be rejected");

    // Contains backslash.
    store.register("a\\b", "s", "v").expect_err("'\\\\' in name must be rejected");

    // Contains "..".
    store.register("a/../b", "s", "v").expect_err("'..' in name must be rejected");
    store.register("..", "s", "v").expect_err("'..' alone must be rejected");

    // Contains ASCII control character (NUL).
    store.register("alice\x00bob", "s", "v").expect_err("NUL control char must be rejected");

    // Contains ASCII control character (TAB).
    store.register("alice\x09bob", "s", "v").expect_err("TAB control char must be rejected");

    // Contains DEL (0x7F).
    store.register("alice\x7fbob", "s", "v").expect_err("DEL control char must be rejected");

    // Over-long name (257 bytes).
    let long_name = "a".repeat(257);
    store.register(&long_name, "s", "v").expect_err("over-long name must be rejected");
}

#[test]
fn account_name_validation_accepts_valid_names() {
    let mut store = AccountStore::new_in_memory_tmp();

    // Normal email-style name must be accepted.
    let ok = store
        .register("alice@example.com", "s", "v")
        .expect("email-style name must be accepted");
    assert!(ok, "first register must return true");

    // Name of exactly 256 bytes must be accepted.
    let max_name = "a".repeat(256);
    let ok = store
        .register(&max_name, "s", "v")
        .expect("256-byte name must be accepted");
    assert!(ok, "register for 256-byte name must return true");
}

// ════════════════════════════════════════════════════════════════════════════
// Durable on-disk path — checkpoint + restart-survives +
//         crash-recovery tests
// ════════════════════════════════════════════════════════════════════════════

// ── restart_survives_data ────────────────────────────────────────────────────
//
// Open an `AccountStore` at a real on-disk path (not in-memory), write every
// kind of account value (credentials, recovery credentials, wrapped blob,
// recovery blob, token table), call `checkpoint()`, drop the store, re-open the
// SAME path, and assert that every piece of data reads back correctly.

#[test]
fn restart_survives_data() {
    let dir = tempfile::TempDir::new().expect("TempDir");
    let store_path = dir.path().join("restart-test.sfs");

    // ── write and checkpoint ─────────────────────────────────────────────────

    {
        let mut store = AccountStore::open(&store_path, &AtRest::None).expect("open (create) must succeed");

        // SRP credentials.
        store
            .register("alice@restart.test", "salt-hex-restart", "verifier-hex-restart")
            .expect("register");

        // Recovery SRP credentials.
        store
            .put_recovery_credentials("alice@restart.test", "rec-salt-restart", "rec-verifier-restart")
            .expect("put_recovery_credentials");

        // Wrapped key blob.
        let wrapped = vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
        store
            .put_wrapped_key("alice@restart.test", wrapped.clone())
            .expect("put_wrapped_key");

        // Recovery blob.
        let rec_blob2 = vec![0xCA, 0xFE, 0xBA, 0xBE];
        store
            .put_recovery_blob("alice@restart.test", rec_blob2.clone())
            .expect("put_recovery_blob");

        // Token table (opaque blob).
        store
            .persist_tokens(b"restart-token-table")
            .expect("persist_tokens");

        // Explicit checkpoint before drop — all writes must be in committed head.
        store.checkpoint().expect("checkpoint");
        // Drop runs another best-effort checkpoint (should be no-op).
    }

    // ── re-open and verify ───────────────────────────────────────────────────

    {
        let store = AccountStore::open(&store_path, &AtRest::None).expect("open (reopen) must succeed");

        // SRP credentials.
        let creds = store
            .get_credentials("alice@restart.test")
            .expect("get_credentials after restart")
            .expect("credentials must be present");
        assert_eq!(creds.0, "salt-hex-restart");
        assert_eq!(creds.1, "verifier-hex-restart");

        // Recovery SRP credentials.
        let rec_creds = store
            .get_recovery_credentials("alice@restart.test")
            .expect("get_recovery_credentials after restart")
            .expect("recovery credentials must be present");
        assert_eq!(rec_creds.0, "rec-salt-restart");
        assert_eq!(rec_creds.1, "rec-verifier-restart");

        // Wrapped key.
        let got_wrapped = store
            .get_wrapped_key("alice@restart.test")
            .expect("get_wrapped_key after restart")
            .expect("wrapped key must be present");
        assert_eq!(got_wrapped, vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04]);

        // Recovery blob.
        let got_rec_blob = store
            .get_recovery_blob("alice@restart.test")
            .expect("get_recovery_blob after restart")
            .expect("recovery blob must be present");
        assert_eq!(got_rec_blob, vec![0xCA, 0xFE, 0xBA, 0xBE]);

        // Token table.
        let tokens = store
            .load_tokens()
            .expect("load_tokens after restart")
            .expect("token table must be present");
        assert_eq!(tokens, b"restart-token-table".to_vec());
    }
}

// ── crash_recovery_consistent ────────────────────────────────────────────────
//
// What this test proves:
//
// 1. Reopen-consistent: an `AccountStore` opened at a real path, written to,
//    checkpointed, and then dropped (simulated crash via
//    `simulate_crash_before_publish`) can be re-opened cleanly — no panic,
//    no `Err` on `open`.
//
// 2. Committed data survives: data that was explicitly checkpointed BEFORE
//    the crash is present and readable on re-open.  Because every mutating
//    call issues a synchronous atomic publish, the checkpoint in phase 1
//    guarantees those writes are durable regardless of what happens
//    afterward.
//
// 3. No torn state / no error: the post-crash write (recovery blob) may or may
//    not be present after re-open, but reading it must not error, and if
//    present it is exactly the value written.

#[test]
fn crash_recovery_consistent() {
    let dir = tempfile::TempDir::new().expect("TempDir");
    let store_path = dir.path().join("crash-test.sfs");

    // ── write + checkpoint (these writes MUST survive) ───────────────────────

    {
        let mut store = AccountStore::open(&store_path, &AtRest::None).expect("open (create)");

        store.register("alice@crash.test", "salt-c", "verifier-c").expect("register survive");
        store
            .put_wrapped_key("alice@crash.test", b"wrapped-that-must-survive".to_vec())
            .expect("put_wrapped_key survive");

        // Explicit checkpoint — these writes are committed.
        store.checkpoint().expect("checkpoint");

        // ── post-checkpoint write + crash simulation ──────────────────────────
        //
        // Write additional data after the checkpoint, then simulate a crash
        // (nothing is published after it).

        store
            .put_recovery_blob("alice@crash.test", b"recovery-after-checkpoint".to_vec())
            .expect("put_recovery_blob post-checkpoint");

        // Simulate crash: the committed header is NOT advanced any more.
        store.simulate_crash_before_publish().expect("crash-sim");

        // A normal drop: simulate_crash_before_publish marked the store as
        // crashed, so Drop skips its checkpoint (nothing gets published) but
        // still closes the file handle — releasing the container lock
        // exactly like a dead process.  (std::mem::forget would leak the lock
        // for the whole process lifetime and make the reopen below fail.)
        drop(store);
    }

    // ── reopen and assert consistency ─────────────────────────────────────────

    {
        // Must not panic or error.
        let store = AccountStore::open(&store_path, &AtRest::None).expect("reopen after crash must succeed");

        // Pre-crash checkpointed data MUST be present.
        let creds = store
            .get_credentials("alice@crash.test")
            .expect("get_credentials after crash")
            .expect("checkpointed credentials must survive");
        assert_eq!(creds.0, "salt-c");
        assert_eq!(creds.1, "verifier-c");

        let wrapped = store
            .get_wrapped_key("alice@crash.test")
            .expect("get_wrapped_key after crash")
            .expect("checkpointed wrapped key must survive");
        assert_eq!(wrapped, b"wrapped-that-must-survive".to_vec());

        // The post-crash write may or may not be present, but the read must
        // not error (no torn state) and must never return a partial value.
        match store
            .get_recovery_blob("alice@crash.test")
            .expect("post-crash read must not error")
        {
            None => {}
            Some(blob) => assert_eq!(
                blob,
                b"recovery-after-checkpoint".to_vec(),
                "a recovered post-crash write must be exactly the value written"
            ),
        }
    }
}

// ── Test 26: all state-mutating methods reject invalid account names ──────────

#[test]
fn mutators_reject_invalid_account() {
    let mut store = AccountStore::new_in_memory_tmp();

    // --- register ---
    store
        .register("a/evil", "s", "v")
        .expect_err("register with '/' must be rejected");

    // --- put_wrapped_key ---
    store
        .put_wrapped_key("a/evil", vec![0x01])
        .expect_err("put_wrapped_key with '/' must be rejected");

    // --- update_credentials ---
    store
        .update_credentials("a/..", "s", "v")
        .expect_err("update_credentials with '..' must be rejected");

    // --- put_recovery_blob ---
    store
        .put_recovery_blob("\x01ctrl", vec![0x02])
        .expect_err("put_recovery_blob with control char must be rejected");

    // --- put_recovery_credentials ---
    store
        .put_recovery_credentials("a\\b", "s", "v")
        .expect_err("put_recovery_credentials with '\\\\' must be rejected");

    // A valid account name must succeed for all mutators.
    store
        .register("valid-account", "s", "v")
        .expect("register with valid account must succeed");
    store
        .put_wrapped_key("valid-account", vec![0x01])
        .expect("put_wrapped_key with valid account must succeed");
    store
        .update_credentials("valid-account", "s", "v")
        .expect("update_credentials with valid account must succeed");
    store
        .put_recovery_blob("valid-account", vec![0x02])
        .expect("put_recovery_blob with valid account must succeed");
    store
        .put_recovery_credentials("valid-account", "s", "v")
        .expect("put_recovery_credentials with valid account must succeed");
}

// ════════════════════════════════════════════════════════════════════════════
// Shrink + single-publish atomicity tests
// ════════════════════════════════════════════════════════════════════════════

// ── update_shrink_no_stale_tail ──────────────────────────────────────────────
//
// Verifies that when a mutable key is updated to a SHORTER value via put_value
// (routed through put_wrapped_key, put_recovery_credentials, etc.), the
// get_* accessor returns EXACTLY the new shorter value — no stale tail bytes
// from the previous longer write leak through.
//
// This is the correctness proof for the length-prefix framing strategy:
// even though the engine's write_raw_key is a byte-overlay (old stored bytes
// beyond the new write's extent remain physically on disk), the u32 LE
// total_len prefix governs exactly how many payload bytes get_value returns.

#[test]
fn update_shrink_no_stale_tail() {
    let mut store = AccountStore::new_in_memory_tmp();

    // ── Part A: wrapped_key (raw blob) ────────────────────────────────────────

    // Write a long wrapped-key blob first.
    let long_blob: Vec<u8> = (0u8..64).collect(); // 64 bytes
    store
        .put_wrapped_key("charlie", long_blob.clone())
        .expect("put_wrapped_key long");

    let got = store
        .get_wrapped_key("charlie")
        .expect("get_wrapped_key after long put")
        .expect("must be present");
    assert_eq!(got, long_blob, "initial long blob must be stored correctly");

    // Now overwrite with a shorter blob (8 bytes).
    let short_blob: Vec<u8> = vec![0xAB, 0xCD, 0xEF, 0x01, 0x02, 0x03, 0x04, 0x05];
    store
        .put_wrapped_key("charlie", short_blob.clone())
        .expect("put_wrapped_key short (shrink)");

    let got_short = store
        .get_wrapped_key("charlie")
        .expect("get_wrapped_key after shrink")
        .expect("must still be present after shrink");

    assert_eq!(
        got_short, short_blob,
        "after shrink, get_wrapped_key must return exactly the new shorter value \
         (no stale tail bytes from the previous longer write)"
    );
    assert_eq!(
        got_short.len(),
        8,
        "returned blob length must be exactly 8 (not 64 from prior write)"
    );

    // ── Part B: credentials (structured framing inside the envelope) ──────────

    // Write a long credential pair.
    let long_salt = "a".repeat(48); // 48-char salt
    let long_verifier = "b".repeat(96); // 96-char verifier
    store
        .put_recovery_credentials("charlie", &long_salt, &long_verifier)
        .expect("put_recovery_credentials long");

    let (s, v) = store
        .get_recovery_credentials("charlie")
        .expect("get_recovery_credentials long")
        .expect("must be present");
    assert_eq!(s, long_salt);
    assert_eq!(v, long_verifier);

    // Overwrite with shorter credentials.
    let short_salt = "s1";
    let short_verifier = "v1";
    store
        .put_recovery_credentials("charlie", short_salt, short_verifier)
        .expect("put_recovery_credentials short (shrink)");

    let (s2, v2) = store
        .get_recovery_credentials("charlie")
        .expect("get_recovery_credentials after shrink")
        .expect("must still be present after shrink");

    assert_eq!(
        s2, short_salt,
        "after shrink, salt must be the new shorter value (no stale tail corruption)"
    );
    assert_eq!(
        v2, short_verifier,
        "after shrink, verifier must be the new shorter value"
    );
}

// ── credential_update_is_single_publish ──────────────────────────────────────
//
// Verifies the atomicity contract for credential updates: after a successful
// `update_credentials` call, `get_credentials` returns the new value.
//
// Direct assertion of "never absent mid-update" is impossible from outside the
// store (there is no observable hook between `remove` and `create_unit_raw_key`
// because with the new single-publish path there IS no remove), so we prove
// it functionally:
//
// 1. Register an account with OLD credentials.
// 2. Call `update_credentials` with NEW credentials.
// 3. Assert `get_credentials` returns NEW credentials (update committed).
// 4. Assert `account_exists` still returns `true` (account never vanished).
//
// Crash-atomicity rests on the engine's single-publish double-buffer guarantee:
// `write_raw_key` is a single atomic publish — a crash sees old-or-new, never
// an absent (deleted) intermediate.  The `remove` + `create` dance that was
// present before this fix was the lockout window; it is now eliminated.

#[test]
fn credential_update_is_single_publish() {
    let mut store = AccountStore::new_in_memory_tmp();

    // Register with original credentials.
    let registered = store
        .register("diana", "old_salt_aabbccdd", "old_verifier_eeff0011")
        .expect("register must succeed");
    assert!(registered, "first register must return true");

    // Verify old credentials are readable.
    let (s_old, v_old) = store
        .get_credentials("diana")
        .expect("get_credentials before update")
        .expect("credentials must be present before update");
    assert_eq!(s_old, "old_salt_aabbccdd");
    assert_eq!(v_old, "old_verifier_eeff0011");

    // Account must be considered existing before update.
    assert!(
        store.account_exists("diana").expect("account_exists before update"),
        "account must exist before credential update"
    );

    // Perform the update.
    store
        .update_credentials("diana", "new_salt_11223344", "new_verifier_55667788")
        .expect("update_credentials must succeed");

    // After update: new credentials must be present.
    let (s_new, v_new) = store
        .get_credentials("diana")
        .expect("get_credentials after update")
        .expect("credentials must be present after update");
    assert_eq!(
        s_new, "new_salt_11223344",
        "salt must reflect the new value after update_credentials"
    );
    assert_eq!(
        v_new, "new_verifier_55667788",
        "verifier must reflect the new value after update_credentials"
    );

    // Account must still exist (was never transiently removed).
    assert!(
        store.account_exists("diana").expect("account_exists after update"),
        "account must still exist after credential update (single-publish: never absent)"
    );

    // The update must be durable: a second read returns the same new value.
    let (s2, v2) = store
        .get_credentials("diana")
        .expect("second get_credentials")
        .expect("credentials still present");
    assert_eq!(s2, "new_salt_11223344");
    assert_eq!(v2, "new_verifier_55667788");
}

// ════════════════════════════════════════════════════════════════════════════
// Operator-selectable at-rest encryption (aead | none)
// ════════════════════════════════════════════════════════════════════════════

// ── at_rest_aead_roundtrip ───────────────────────────────────────────────────
//
// Open an AccountStore in Aead mode, write account values, checkpoint, drop,
// re-open with the SAME passphrase → values read back correctly.  Proves
// restart-survives under AEAD at-rest encryption.

#[test]
fn at_rest_aead_roundtrip() {
    let dir = tempfile::TempDir::new().expect("TempDir");
    let store_path = dir.path().join("aead-roundtrip.sfs");

    let at_rest = AtRest::Aead { passphrase: "correct-horse-battery-staple".to_owned() };

    // ── create and write ──────────────────────────────────────────────────────
    {
        let mut store = AccountStore::open(&store_path, &at_rest)
            .expect("Aead open (create) must succeed");

        store
            .register("eve@example.com", "salt-aead", "verifier-aead")
            .expect("register under Aead");
        store
            .put_wrapped_key("eve@example.com", b"aead-wrapped-blob".to_vec())
            .expect("put_wrapped_key under Aead");
        store
            .put_recovery_blob("eve@example.com", b"aead-recovery-blob".to_vec())
            .expect("put_recovery_blob under Aead");

        store.checkpoint().expect("checkpoint under Aead");
    }

    // ── re-open with SAME passphrase and verify ───────────────────────────────
    {
        let store = AccountStore::open(&store_path, &at_rest)
            .expect("Aead re-open with same passphrase must succeed");

        let creds = store
            .get_credentials("eve@example.com")
            .expect("get_credentials after Aead restart")
            .expect("credentials must be present after Aead restart");
        assert_eq!(creds.0, "salt-aead");
        assert_eq!(creds.1, "verifier-aead");

        let wrapped = store
            .get_wrapped_key("eve@example.com")
            .expect("get_wrapped_key after Aead restart")
            .expect("wrapped key must survive Aead restart");
        assert_eq!(wrapped, b"aead-wrapped-blob".to_vec());

        let rec = store
            .get_recovery_blob("eve@example.com")
            .expect("get_recovery_blob after Aead restart")
            .expect("recovery blob must survive Aead restart");
        assert_eq!(rec, b"aead-recovery-blob".to_vec());
    }
}

// ── at_rest_wrong_passphrase_fails ────────────────────────────────────────────
//
// A container created with Aead{pw1} must NOT be openable with Aead{pw2}.
// The wrong key causes AEAD decryption to fail — we get an Err, not garbage.

#[test]
fn at_rest_wrong_passphrase_fails() {
    let dir = tempfile::TempDir::new().expect("TempDir");
    let store_path = dir.path().join("aead-wrong-pw.sfs");

    let at_rest_correct = AtRest::Aead { passphrase: "correct-passphrase".to_owned() };
    let at_rest_wrong   = AtRest::Aead { passphrase: "wrong-passphrase".to_owned() };

    // Create container with the correct passphrase.
    {
        let mut store = AccountStore::open(&store_path, &at_rest_correct)
            .expect("create with correct passphrase must succeed");
        store
            .register("alice", "secret-salt", "secret-verifier")
            .expect("register");
        store.checkpoint().expect("checkpoint");
    }

    // Attempt to reopen with the wrong passphrase — must Err, not silently succeed.
    let result = AccountStore::open(&store_path, &at_rest_wrong);
    assert!(
        result.is_err(),
        "opening an Aead container with the wrong passphrase must return Err, not Ok"
    );
}

// ── at_rest_none_vs_aead_distinct ────────────────────────────────────────────
//
// An Aead-mode container must NOT be openable as None (and vice-versa).
// Mixing modes fails closed — Err, not garbage data.

#[test]
fn at_rest_none_vs_aead_distinct() {
    let dir = tempfile::TempDir::new().expect("TempDir");
    let path_aead = dir.path().join("aead-container.sfs");
    let path_none = dir.path().join("none-container.sfs");

    let aead_mode = AtRest::Aead { passphrase: "server-passphrase-xyz".to_owned() };

    // Create an Aead container.
    {
        let mut store = AccountStore::open(&path_aead, &aead_mode)
            .expect("create Aead container");
        store
            .register("alice", "aead-salt", "aead-verifier")
            .expect("register in Aead container");
        store.checkpoint().expect("checkpoint Aead");
    }

    // Attempt to open the Aead container as None — must Err.
    let result = AccountStore::open(&path_aead, &AtRest::None);
    assert!(
        result.is_err(),
        "opening an Aead container as None must return Err (cannot decrypt)"
    );

    // Create a None container.
    {
        let mut store = AccountStore::open(&path_none, &AtRest::None)
            .expect("create None container");
        store
            .register("alice", "none-salt", "none-verifier")
            .expect("register in None container");
        store.checkpoint().expect("checkpoint None");
    }

    // Attempt to open the None container as Aead — must Err (AEAD decryption on
    // unencrypted data fails the authentication tag check).
    let result = AccountStore::open(&path_none, &aead_mode);
    assert!(
        result.is_err(),
        "opening a None container as Aead must return Err (AEAD tag mismatch on plaintext)"
    );
}

// ── at_rest_aead_encrypts_disk ────────────────────────────────────────────────
//
// Under Aead mode, a recognisable plaintext marker stored via put_wrapped_key
// must NOT appear in the raw on-disk bytes (the engine encrypts every page).
// Under None mode, the verbatim bytes ARE present in the raw file.

#[test]
fn at_rest_aead_encrypts_disk() {
    // A recognisable ASCII marker.  This is "stored" as the wrapped-key blob so
    // it is small, fixed-length, and easy to locate in raw bytes if unencrypted.
    const MARKER: &[u8] = b"AT-REST-AEAD-MARKER-PLAINTEXT-01";

    // ── Part A: Aead mode — marker must NOT appear in raw file bytes ──────────

    let dir_aead = tempfile::TempDir::new().expect("TempDir (aead)");
    let path_aead = dir_aead.path().join("aead-encrypt-test.sfs");

    {
        let mut store = AccountStore::open(
            &path_aead,
            &AtRest::Aead { passphrase: "aead-encrypt-test-pw".to_owned() },
        )
        .expect("create Aead store");

        // Store the marker as a wrapped-key blob for account "test".
        store
            .put_wrapped_key("test", MARKER.to_vec())
            .expect("put_wrapped_key under Aead");
        store.checkpoint().expect("checkpoint Aead");
    }

    // Read the raw on-disk bytes and scan for the marker.
    let raw_aead = std::fs::read(&path_aead).expect("read raw Aead container file");
    let marker_found = raw_aead
        .windows(MARKER.len())
        .any(|w| w == MARKER);
    assert!(
        !marker_found,
        "marker must NOT appear in raw on-disk bytes under Aead at-rest encryption"
    );

    // ── Part B: None mode — marker IS present in raw file bytes ──────────────
    //
    // Under CIPHER_NONE the server stores user-opaque bytes verbatim at the
    // Engine page level, so the raw marker bytes are present on disk.

    let dir_none = tempfile::TempDir::new().expect("TempDir (none)");
    let path_none = dir_none.path().join("none-encrypt-test.sfs");

    {
        let mut store = AccountStore::open(&path_none, &AtRest::None)
            .expect("create None store");
        store
            .put_wrapped_key("test", MARKER.to_vec())
            .expect("put_wrapped_key under None");
        store.checkpoint().expect("checkpoint None");
    }

    let raw_none = std::fs::read(&path_none).expect("read raw None container file");
    let marker_in_none = raw_none
        .windows(MARKER.len())
        .any(|w| w == MARKER);
    assert!(
        marker_in_none,
        "marker MUST appear verbatim in raw on-disk bytes under CIPHER_NONE (no at-rest encryption)"
    );
}

// ════════════════════════════════════════════════════════════════════════════
// Account/data split: an old combined server container opens as AccountStore
// ════════════════════════════════════════════════════════════════════════════

// ── account_store_ignores_old_data_keys ──────────────────────────────────────
//
// Before the split, one server container held both the account keys
// (`acct/<a>/srp|recsrp|wrapped|recblob`, `sys/tokens`) and the data keys
// (`acct/<a>/vv|rec|wset|grant|caps/…`, blocks in the `.blk` sibling).  Build
// such a container on one file — data through `EngineStore`, the account
// through `AccountStore` — then open it as `AccountStore`, serve it, and log
// in as `a`.  Expected: no error, the login succeeds (F-A7: data keys are
// ignored, not migrated).

const OLD_PASSWORD: &str = "old-container-password";
/// Ed25519 seed of the owner of the old container's Writer-Set.
const OLD_OWNER: [u8; 32] = [0x0Au8; 32];

/// The old container's Writer-Set: owner [`OLD_OWNER`], epoch 1.
fn old_writer_set() -> Vec<u8> {
    let (pk, sk) = sfs_core::crypto::keypair_from_seed(&OLD_OWNER);
    sfs_core::version::WriterSet {
        epoch: 1,
        key_epoch: 0,
        owner_pubkey: pk,
        container: sfs_core::crypto::integrity::container_id(&[0x1E; 32]),
        before_v14: false,
        writers: vec![pk],
        removed: Vec::new(),
        removed_at: Vec::new(),
    }
    .seal(&sk)
}

#[test]
fn account_store_ignores_old_data_keys() {
    let dir = tempfile::TempDir::new().expect("TempDir");
    let path = dir.path().join("old-server.sfs");
    let uuid = [0xA1u8; 16];

    // ── the old container's data keys for `a` (EngineStore) ──────────────────
    {
        let mut data = EngineStore::open(&path, &AtRest::None).expect("open as EngineStore");
        let mut vv = VersionVector::new();
        vv.bump(1).unwrap();
        data.put_block("a", uuid, 0, 1, b"old-block-ciphertext".to_vec())
            .expect("put_block");
        data.set_vv("a", uuid, vv.clone()).expect("set_vv");
        data.put_record("a", uuid, vv, b"old-record-projection".to_vec())
            .expect("put_record");
        // A grant needs the Writer-Set of its owner (grant v3).
        data.put_writer_set("a", old_writer_set()).expect("put_writer_set");
        let grant = sfs_core::crypto::key_grant::seal_key_grant_v3(
            &[0x6B; 32],
            0,
            &[0x1E; 32],
            &[0x07u8; 32],
            &sfs_core::crypto::keypair_from_seed(&OLD_OWNER).1,
        );
        data.put_key_grant("a", &[0x07u8; 32], grant).expect("put_key_grant");
        data.put_caps("a", "peer-1", &[]).expect("put_caps");
        data.checkpoint().expect("checkpoint data");
    }

    // ── the old container's account keys for `a` (AccountStore) ──────────────
    let salt_hex = "a1a2a3a4";
    let x = srp::compute_x(salt_hex, "a", OLD_PASSWORD);
    let verifier = srp::compute_verifier(&x);
    {
        let mut accounts =
            AccountStore::open(&path, &AtRest::None).expect("open combined container as AccountStore");
        assert!(accounts.register("a", salt_hex, &verifier).expect("register a"));
        accounts
            .put_wrapped_key("a", b"old-wrapped-blob".to_vec())
            .expect("put_wrapped_key a");
        accounts.checkpoint().expect("checkpoint accounts");
    }

    // ── pin the old layout by literal key, read raw from the engine ───────────
    // `acct/a/srp` holds `total_len u32 LE | salt_len u32 LE | salt |
    // ver_len u32 LE | verifier`; the data key `acct/a/vv/<uuid-hex>` sits in
    // the same container.  A change of either key name or framing breaks
    // compatibility with existing server containers.
    {
        let engine = Engine::open(&path).expect("open the container raw");
        let raw = engine
            .read_raw_key(b"acct/a/srp")
            .expect("literal key acct/a/srp must exist");
        let mut expected_payload = Vec::new();
        expected_payload.extend_from_slice(&(salt_hex.len() as u32).to_le_bytes());
        expected_payload.extend_from_slice(salt_hex.as_bytes());
        expected_payload.extend_from_slice(&(verifier.len() as u32).to_le_bytes());
        expected_payload.extend_from_slice(verifier.as_bytes());
        let mut expected = Vec::new();
        expected.extend_from_slice(&(expected_payload.len() as u32).to_le_bytes());
        expected.extend_from_slice(&expected_payload);
        assert!(
            raw.len() >= expected.len(),
            "acct/a/srp shorter than the framed credential ({} < {})",
            raw.len(),
            expected.len()
        );
        assert_eq!(
            &raw[..expected.len()],
            expected.as_slice(),
            "acct/a/srp must hold the written salt + verifier in the old framing"
        );
        let vv_key = format!("acct/a/vv/{}", hex::encode(uuid));
        assert!(
            engine.read_raw_key(vv_key.as_bytes()).is_ok(),
            "the old data key {vv_key} must sit in the same container"
        );
    }

    // ── open the old container as AccountStore ───────────────────────────────
    let accounts = AccountStore::open(&path, &AtRest::None).expect("reopen as AccountStore");
    assert!(
        accounts.account_exists("a").expect("account_exists a"),
        "account a must be present in the old container"
    );
    let (stored_salt, stored_verifier) = accounts
        .get_credentials("a")
        .expect("get_credentials a")
        .expect("credentials of a");
    assert_eq!(stored_salt, salt_hex);
    assert_eq!(stored_verifier, verifier);

    // ── serve it and log in as `a` ───────────────────────────────────────────
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
        "127.0.0.1".to_string(),
    ])
    .expect("self-signed cert");
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();
    let handle = rt
        .block_on(server::serve_tls(accounts, cert_der.clone(), key_der))
        .expect("serve_tls on the old container");

    let t = NetTransport::login(&handle.base_url, &cert_der, "a", OLD_PASSWORD)
        .expect("login of a must succeed on the old container");
    assert_eq!(
        t.get_wrapped().expect("GET /v1/wrapped for a"),
        b"old-wrapped-blob".to_vec(),
        "a's wrapped key is served from the old container"
    );

    rt.block_on(handle.shutdown());
}
