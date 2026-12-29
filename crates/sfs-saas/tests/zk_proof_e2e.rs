//! **Zero-Knowledge proof over the account container** (D-8/D-9).
//!
//! # Headline guarantee
//!
//! After an account holder registers, logs in, uploads the password-wrapped
//! root key, the recovery-code-wrapped root key and the recovery SRP verifier
//! through the real TLS sfs-saas service, and runs the recovery login, the
//! ENTIRE account container of the server — every unit of every account plus
//! the token table — contains NO plaintext byte of the container root key, the
//! password, the recovery code, or any raw bearer token.  The server holds only
//! SRP verifiers, wrapped blobs and token hashes.
//!
//! The server keeps no sync data (blocks, record projections); its account
//! container is its whole state, so this scan covers everything it stores.
//!
//! # ZK assertion
//!
//! The `test-hooks` `contains_marker` accessor reads every unit of the account
//! container raw (all accounts, the `sys/tokens` table) and the test asserts
//! that none of the known secrets appears anywhere as a subslice.  A positive
//! control asserts that the uploaded opaque blobs and the verifier ARE found,
//! so the scan provably covers the stored values.
//!
//! # Correctness (ZK doesn't break function)
//!
//! The real root key is recovered from the server-held blobs only with the
//! password (wrapped envelope) or the recovery code (recovery blob, fetched with
//! a recovery-scoped token); a wrong password does not unwrap.

#![forbid(unsafe_code)]

use sfs_saas::account::AccountStore;
use sfs_saas::net::NetTransport;
use sfs_saas::recovery::{generate_recovery_code, recover_root_key, wrap_root_key_recovery};
use sfs_saas::server::{self, ServerHandle};
use sfs_saas::srp;

// ── Service helper (mirrors net_e2e.rs) ────────────────────────────────────

struct Service {
    rt: tokio::runtime::Runtime,
    handle: Option<ServerHandle>,
}

impl Service {
    fn start(store: AccountStore) -> Self {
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
            .block_on(server::serve_tls(store, cert_der, key_der))
            .expect("serve_tls");
        Service {
            rt,
            handle: Some(handle),
        }
    }

    fn base_url(&self) -> &str {
        &self.handle.as_ref().unwrap().base_url
    }

    fn cert(&self) -> &[u8] {
        &self.handle.as_ref().unwrap().cert_der
    }

    /// TEST-ONLY: `true` if `marker` appears anywhere in the account container.
    fn contains(&self, marker: &[u8]) -> bool {
        self.handle.as_ref().unwrap().state.contains_marker(marker)
    }

    /// Assert `marker` appears NOWHERE in the account container.
    fn assert_no_marker(&self, marker: &[u8], name: &str) {
        assert!(
            !self.contains(marker),
            "CRITICAL ZK BREACH: marker {:?} ({name}) found in the account container — \
             plaintext leaked to server storage!",
            String::from_utf8_lossy(marker)
        );
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.rt.block_on(handle.shutdown());
        }
    }
}

// ── Account material ─────────────────────────────────────────────────────────

const PASSWORD: &[u8] = b"CorrectHorseBatteryStaple-p5t10!";
const PASSWORD_STR: &str = "CorrectHorseBatteryStaple-p5t10!";
const SALT_HEX: &str = "b1b2b3b4";
const REC_SALT_HEX: &str = "c3c4c5c6";

// ────────────────────────────────────────────────────────────────────────────
// THE ZK PROOF OVER THE ACCOUNT CONTAINER
// ────────────────────────────────────────────────────────────────────────────

#[test]
fn definitive_zero_knowledge_proof() {
    // ── Step 1: start the real in-process TLS service ────────────────────────
    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let account = "zk-proof-user@sfs.test";

    // ── Step 2: register + login ─────────────────────────────────────────────
    let x = srp::compute_x(SALT_HEX, account, PASSWORD_STR);
    let verifier = srp::compute_verifier(&x);
    NetTransport::register(svc.base_url(), svc.cert(), account, SALT_HEX, &verifier, None)
        .expect("register");
    let transport_a =
        NetTransport::login(svc.base_url(), svc.cert(), account, PASSWORD_STR).expect("login");

    // ── Step 3: a RANDOM per-container root key (the ZK key) ─────────────────
    // The server never receives it — only password- and recovery-wrapped blobs.
    let root_key: [u8; 32] = {
        use rand::RngCore;
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        k
    };

    // Password-wrap the root key as a self-describing ENVELOPE (Argon2id KEK +
    // AES-GCM, embedded salt) — the exact blob `sfs-sync` fetches and unwraps.
    let wrapped_key_blob =
        srp::wrap_root_key_envelope(PASSWORD_STR, b"zk-wrap-salt-16b", &root_key)
            .expect("wrap root key envelope");

    // Recovery-code-wrap the root key.
    let recovery_code = generate_recovery_code();
    let rec_code_stripped: String = recovery_code.chars().filter(|&c| c != '-').collect();
    let recovery_blob =
        wrap_root_key_recovery(&recovery_code, &root_key).expect("wrap recovery blob");

    // Recovery SRP verifier derived from the recovery code (not the password).
    let x_rec = srp::compute_x(REC_SALT_HEX, account, &recovery_code);
    let rec_verifier = srp::compute_verifier(&x_rec);

    // ── Step 4: upload all key-wrap and recovery material ────────────────────
    // Credential update keeps the verifier and adds the wrapped key blob.
    transport_a
        .update_credential(SALT_HEX, &verifier, Some(&wrapped_key_blob))
        .expect("POST /v1/credential-update with wrapped key");
    transport_a
        .put_recovery_blob(recovery_blob.clone())
        .expect("PUT /v1/recovery");
    transport_a
        .put_recovery_credential(REC_SALT_HEX, &rec_verifier)
        .expect("PUT /v1/recovery-credential");

    // ── Step 5: recovery login (recovery-scoped token) ───────────────────────
    let transport_rec =
        NetTransport::recovery_login(svc.base_url(), svc.cert(), account, &recovery_code)
            .expect("recovery login with the recovery code");

    // ── Step 6: THE ZK PROOF — scan the whole account container ─────────────

    // 6a. Container root key.
    svc.assert_no_marker(&root_key, "container root key (raw 32-byte key material)");

    // 6b. Password bytes.
    svc.assert_no_marker(PASSWORD, "account password bytes");

    // 6c. Recovery code, formatted and hyphen-stripped.
    svc.assert_no_marker(recovery_code.as_bytes(), "recovery code (formatted with hyphens)");
    svc.assert_no_marker(
        rec_code_stripped.as_bytes(),
        "recovery code (hyphen-stripped, raw entropy)",
    );

    // 6d. Raw bearer tokens (only their SHA-256 hashes are persisted).
    svc.assert_no_marker(transport_a.token().as_bytes(), "raw password-scoped bearer token");
    svc.assert_no_marker(transport_rec.token().as_bytes(), "raw recovery-scoped bearer token");

    // 6e. Positive control: the scan reads the stored values — the opaque
    // blobs and the verifier the server holds ARE found.  Without this, a scan
    // that never looked at anything would pass the absence checks vacuously.
    assert!(
        svc.contains(&wrapped_key_blob),
        "scan must find the stored password-wrapped blob (coverage check)"
    );
    assert!(
        svc.contains(&recovery_blob),
        "scan must find the stored recovery blob (coverage check)"
    );
    assert!(
        svc.contains(verifier.as_bytes()),
        "scan must find the stored SRP verifier (coverage check)"
    );

    // ── Step 7: the real key comes back only with the right secret ──────────

    // 7a. Password: unwrap the server-held envelope.
    let wrapped_from_server = transport_a.get_wrapped().expect("GET /v1/wrapped");
    assert_eq!(wrapped_from_server, wrapped_key_blob, "server echoes the wrapped blob verbatim");
    let unwrapped_real_key =
        srp::unwrap_root_key_envelope(PASSWORD_STR, &wrapped_from_server)
            .expect("password-unwrap of server wrapped blob");
    assert_eq!(
        unwrapped_real_key, root_key,
        "password-unwrap of the server blob must yield the exact real root key"
    );

    // 7b. A wrong password does not unwrap (AEAD fails closed).
    assert!(
        srp::unwrap_root_key_envelope("WRONG-PASSWORD", &wrapped_from_server).is_err(),
        "a wrong password must not unwrap the server-held envelope"
    );

    // 7c. Recovery code: the recovery-scoped token reads the recovery blob, and
    // the code (never sent to the server) unwraps it to the real key.
    let recovery_from_server = transport_rec
        .get_recovery_blob()
        .expect("GET /v1/recovery with recovery-scoped token");
    assert_eq!(recovery_from_server, recovery_blob, "server echoes the recovery blob verbatim");
    let recovered_key = recover_root_key(&recovery_code, &recovery_from_server)
        .expect("recover root key from code");
    assert_eq!(
        recovered_key, root_key,
        "recover-with-code must yield the exact real root key"
    );

    // ── Step 8: re-assert after the reads (no read path writes plaintext) ───
    svc.assert_no_marker(&root_key, "[post-read] container root key absent");
    svc.assert_no_marker(PASSWORD, "[post-read] password bytes absent");
    svc.assert_no_marker(recovery_code.as_bytes(), "[post-read] recovery code absent");
    svc.assert_no_marker(
        rec_code_stripped.as_bytes(),
        "[post-read] stripped recovery code absent",
    );
}
