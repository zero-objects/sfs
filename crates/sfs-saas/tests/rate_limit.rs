//! Rate-limiting integration tests.
//!
//! Verifies:
//!
//! - Auth endpoints return 429 after the per-IP burst is exhausted.
//! - The token bucket refills over time (a brief sleep lets requests through again).
//! - Bearer-authenticated account endpoints rate-limit per account; account A's
//!   exhausted bucket does NOT affect account B.
//! - Requests with a recovery-scoped token are exempt from the per-account
//!   limit.
//!
//! Tests use tiny rate limits (`burst=2, 2/min`) so the bucket drains in two
//! requests and we don't wait minutes for refill tests.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use reqwest::StatusCode;
use sfs_saas::config::RateLimiterConfig;
use sfs_saas::server::{self, ServerHandle};
use sfs_saas::account::AccountStore;
use sfs_saas::srp;

// ── helpers ──────────────────────────────────────────────────────────────────

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sfs-rl-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        Self(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A tokio runtime + a running TLS service with custom rate limits.  Cleans up on drop.
struct RateLimitedService {
    rt: tokio::runtime::Runtime,
    handle: Option<ServerHandle>,
}

impl RateLimitedService {
    fn start(store: AccountStore, rate_cfg: RateLimiterConfig) -> Self {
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
            .block_on(server::serve_tls_with_config(
                store, cert_der, key_der, 3600,
                "127.0.0.1:0".parse().unwrap(),
                rate_cfg,
                sfs_saas::config::RuntimeOptions::default(),
            ))
            .expect("serve_tls_with_config");

        RateLimitedService { rt, handle: Some(handle) }
    }

    fn base_url(&self) -> &str {
        &self.handle.as_ref().unwrap().base_url
    }

    fn cert_der(&self) -> &[u8] {
        &self.handle.as_ref().unwrap().cert_der
    }

    fn reqwest_client(&self) -> reqwest::blocking::Client {
        let cert = reqwest::Certificate::from_der(self.cert_der()).expect("cert");
        reqwest::blocking::Client::builder()
            .add_root_certificate(cert)
            .https_only(true)
            .build()
            .expect("client")
    }
}

impl Drop for RateLimitedService {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.rt.block_on(handle.shutdown());
        }
    }
}

const PASSWORD: &str = "test-rate-limit-password";

/// Register an account (with a wrapped-key blob, so `GET /v1/wrapped` answers
/// 200) and return an authenticated bearer token.
fn register_and_get_token(base_url: &str, cert_der: &[u8], account: &str) -> String {
    let salt_hex = "beef0001";
    let x = srp::compute_x(salt_hex, account, PASSWORD);
    let verifier = srp::compute_verifier(&x);
    let wrapped: &[u8] = b"opaque-wrapped-root-key-blob";
    sfs_saas::net::NetTransport::register(
        base_url,
        cert_der,
        account,
        salt_hex,
        &verifier,
        Some(wrapped),
    )
    .expect("register");
    let t = sfs_saas::net::NetTransport::login(base_url, cert_der, account, PASSWORD)
        .expect("login");
    t.token().to_owned()
}

// ── Test 1: auth endpoints return 429 after burst exhausted ──────────────────

/// Hammer POST /v1/auth/step1 past a burst-2 auth limit; assert we eventually see 429.
///
/// First two calls must succeed (200 or 400/401 — not 429); subsequent calls
/// should return 429 once the bucket drains.
#[test]
fn auth_rate_limit_429() {
    let tmp = TempDir::new("auth-rl");
    let store = AccountStore::open(tmp.path(), &sfs_saas::config::AtRest::None)
        .expect("open store");

    // Very tiny rate limit: 2 tokens/min, burst=2.
    let rate_cfg = RateLimiterConfig {
        auth_per_min: 2.0,
        auth_burst: 2,
        transport_per_min: 600.0,
        transport_burst: 200,
    };
    let svc = RateLimitedService::start(store, rate_cfg);
    let client = svc.reqwest_client();

    let url = format!("{}/v1/auth/step1", svc.base_url());
    // A minimal (but parseable) step1 body; the content doesn't matter since
    // rate-limiting fires before parsing.
    let body = b"\x00\x00\x00\x04test\x00\x00\x00\x04abcd".as_ref();

    let mut saw_429 = false;
    let mut non_429_count = 0u32;

    // Fire 6 requests; the bucket (burst=2) should drain after 2, giving 429 after that.
    for i in 0..6 {
        let resp = client
            .post(&url)
            .body(body.to_vec())
            .send()
            .expect("request");
        let status = resp.status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
        } else {
            non_429_count += 1;
            // The first `burst` requests must NOT be 429.
            if i < 2 {
                assert_ne!(
                    status,
                    StatusCode::TOO_MANY_REQUESTS,
                    "request {i} should not be 429 (burst not exhausted yet)"
                );
            }
        }
    }

    assert!(saw_429, "expected at least one 429 after burst exhausted");
    assert!(
        non_429_count <= 2,
        "expected at most burst=2 non-429 responses, got {non_429_count}"
    );
}

// ── Test 2: bucket refills — after sleep, requests are allowed again ──────────

/// Exhaust the auth bucket (burst=2), sleep 2 seconds, then verify next request
/// is NOT a 429 (the bucket refilled at least 1 token).
///
/// At 2 tokens/min the refill rate is 2/60 ≈ 0.033 tokens/sec.
/// After 2 seconds: 0.067 tokens — less than 1.
/// So we need either a higher rate for this test or set per_min high enough
/// that 2 seconds gives ≥ 1 token: at 60/min = 1/sec, 2 sec → 2 tokens.
#[test]
fn rate_limit_refills() {
    let tmp = TempDir::new("rl-refill");
    let store = AccountStore::open(tmp.path(), &sfs_saas::config::AtRest::None)
        .expect("open store");

    // 60 tokens/min (= 1/sec), burst=2.  After 2 seconds, the bucket refills ~2 tokens.
    let rate_cfg = RateLimiterConfig {
        auth_per_min: 60.0,
        auth_burst: 2,
        transport_per_min: 600.0,
        transport_burst: 200,
    };
    let svc = RateLimitedService::start(store, rate_cfg);
    let client = svc.reqwest_client();

    let url = format!("{}/v1/auth/step1", svc.base_url());
    let body = b"\x00\x00\x00\x04test\x00\x00\x00\x04abcd".as_ref();

    // Drain the bucket (burst=2 → 2 requests allowed, 3rd should be 429).
    for _ in 0..2 {
        let _ = client.post(&url).body(body.to_vec()).send().expect("request");
    }
    // Verify bucket is empty.
    let drained = client.post(&url).body(body.to_vec()).send().expect("request");
    assert_eq!(
        drained.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "bucket should be empty after 2 requests"
    );

    // Wait 2 seconds for ≥ 1 token to refill (at 1/sec).
    std::thread::sleep(Duration::from_secs(2));

    // Now the bucket should have ~2 tokens again; this request must NOT be 429.
    let after_refill = client.post(&url).body(body.to_vec()).send().expect("request");
    assert_ne!(
        after_refill.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "request after refill should not be 429"
    );
}

// ── Test 3: per-account rate limit (accounts don't affect each other) ────────

/// Exhaust the per-account bucket for account A on the account route
/// `GET /v1/wrapped`; verify account B is still allowed.
#[test]
fn transport_rate_limit_per_account() {
    let tmp = TempDir::new("rl-transport");
    let store = AccountStore::open(tmp.path(), &sfs_saas::config::AtRest::None)
        .expect("open store");

    // Tiny transport burst (3) so we can exhaust A quickly.
    // Auth limit is generous so registration/login don't get rate-limited.
    let rate_cfg = RateLimiterConfig {
        auth_per_min: 600.0,
        auth_burst: 200,
        transport_per_min: 3.0,
        transport_burst: 3,
    };
    let svc = RateLimitedService::start(store, rate_cfg);
    let client = svc.reqwest_client();

    // Register and log in two accounts.
    let token_a = register_and_get_token(svc.base_url(), svc.cert_der(), "account_a");
    let token_b = register_and_get_token(svc.base_url(), svc.cert_der(), "account_b");

    // Use the account route GET /v1/wrapped as a cheap authenticated request.
    let wrapped_url = format!("{}/v1/wrapped", svc.base_url());

    let authed_get = |token: &str| {
        client
            .get(&wrapped_url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .expect("request")
    };

    // Exhaust account A's bucket (burst=3).
    for _ in 0..3 {
        let resp = authed_get(&token_a);
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "A should be allowed while bucket has tokens"
        );
    }
    // A's bucket should now be empty.
    let a_over_limit = authed_get(&token_a);
    assert_eq!(
        a_over_limit.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "account A should be rate-limited after burst exhausted"
    );

    // Account B's bucket is separate and still full — must be served.
    let b_allowed = authed_get(&token_b);
    assert_eq!(
        b_allowed.status(),
        StatusCode::OK,
        "account B should NOT be affected by account A's exhausted bucket"
    );
}

// ── Test 3b: recovery-scoped requests are exempt from the per-account limit ──

/// The per-account bucket applies to password-scoped tokens only.  Drain
/// the account's bucket with password-token requests (→ 429); a recovery-scoped
/// token for the same account must still read the recovery blob (200), so a
/// holder of a password token cannot lock the recovery flow out.
#[test]
fn recovery_scope_not_rate_limited() {
    let tmp = TempDir::new("rl-recovery-scope");
    let store = AccountStore::open(tmp.path(), &sfs_saas::config::AtRest::None)
        .expect("open store");

    // Tiny per-account burst (3) with a slow refill (1/min, so no token comes
    // back during the test); auth limit generous so the SRP steps of the
    // password and recovery logins are never rate-limited.
    let rate_cfg = RateLimiterConfig {
        auth_per_min: 600.0,
        auth_burst: 200,
        transport_per_min: 1.0,
        transport_burst: 3,
    };
    let svc = RateLimitedService::start(store, rate_cfg);
    let client = svc.reqwest_client();
    let account = "account_rec";

    // Register + password login.
    let salt_hex = "beef0002";
    let x = srp::compute_x(salt_hex, account, PASSWORD);
    let verifier = srp::compute_verifier(&x);
    let wrapped: &[u8] = b"opaque-wrapped-root-key-blob";
    sfs_saas::net::NetTransport::register(
        svc.base_url(),
        svc.cert_der(),
        account,
        salt_hex,
        &verifier,
        Some(wrapped),
    )
    .expect("register");
    let t = sfs_saas::net::NetTransport::login(svc.base_url(), svc.cert_der(), account, PASSWORD)
        .expect("login");

    // Configure recovery (two password-scoped requests: consume 2 of 3 tokens).
    let recovery_code = sfs_saas::recovery::generate_recovery_code();
    let rec_salt_hex = "beef0003";
    let rec_x = srp::compute_x(rec_salt_hex, account, &recovery_code);
    let rec_verifier = srp::compute_verifier(&rec_x);
    t.put_recovery_credential(rec_salt_hex, &rec_verifier)
        .expect("PUT /v1/recovery-credential");
    let recovery_blob = b"opaque-recovery-blob".to_vec();
    t.put_recovery_blob(recovery_blob.clone())
        .expect("PUT /v1/recovery");

    // Drain the rest of the bucket with password-token requests until 429.
    let wrapped_url = format!("{}/v1/wrapped", svc.base_url());
    let mut saw_429 = false;
    for _ in 0..10 {
        let status = client
            .get(&wrapped_url)
            .bearer_auth(t.token())
            .send()
            .expect("request")
            .status();
        if status == StatusCode::TOO_MANY_REQUESTS {
            saw_429 = true;
            break;
        }
        assert_eq!(status, StatusCode::OK, "password-token request before 429");
    }
    assert!(saw_429, "the account's bucket must be exhausted by password-token requests");

    // Recovery login (per-IP-limited SRP steps only) → recovery-scoped token.
    let t_rec = sfs_saas::net::NetTransport::recovery_login(
        svc.base_url(),
        svc.cert_der(),
        account,
        &recovery_code,
    )
    .expect("recovery login");

    // The recovery-scoped read is exempt from the exhausted per-account bucket.
    let recovery_url = format!("{}/v1/recovery", svc.base_url());
    let resp = client
        .get(&recovery_url)
        .bearer_auth(t_rec.token())
        .send()
        .expect("GET /v1/recovery (recovery token)");
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "a recovery-scoped GET /v1/recovery must not be rate-limited by the account bucket"
    );
    assert_eq!(
        resp.bytes().expect("recovery body").to_vec(),
        recovery_blob,
        "recovery-scoped read returns the stored blob"
    );

    // The same route with the password token is still limited (scope decides).
    let resp = client
        .get(&recovery_url)
        .bearer_auth(t.token())
        .send()
        .expect("GET /v1/recovery (password token)");
    assert_eq!(
        resp.status(),
        StatusCode::TOO_MANY_REQUESTS,
        "a password-scoped GET /v1/recovery stays rate-limited"
    );
}

// ── Test 4: rate-limiter map is bounded (idle-eviction + cap) ────────────────

/// Verify the bounded-map eviction logic directly at small scale.
///
/// We call the exported `test_evict_idle_and_check_cap` helper with a
/// synthetic `HashMap` of `TokenBucket`s, using a cap of 10 so the test
/// runs in microseconds.
///
/// Scenario:
/// 1. Fill the map to exactly `cap` with **idle** (full-capacity) buckets.
/// 2. Check that an "active" (partially drained) bucket for a known client
///    (`"real_client"`) was inserted at position 1 and survives all sweeps.
/// 3. Flood with `cap × 3` additional distinct keys.  The sweep on each new-key
///    call evicts the idle buckets, making room — so the map never exceeds `cap`.
/// 4. Confirm `real_client`'s entry is still present after the flood.
///
/// Additionally, verify the hard-cap / fail-closed path: when all existing
/// entries are ACTIVE (non-idle, tokens < capacity), a new key is rejected
/// (returns `false`) without inserting.
#[test]
fn limiter_map_is_bounded() {
    use std::collections::HashMap;
    use sfs_saas::server::{make_token_bucket, test_evict_idle_and_check_cap};

    const CAP: usize = 10;

    let mut map: HashMap<String, sfs_saas::server::TokenBucket> = HashMap::new();

    // ── Insert `real_client` with an ACTIVE (half-full) bucket ────────────
    // tokens = capacity/2 so it is NOT idle.  Capacity=1, half = 0 (integer),
    // so use capacity=2, tokens=1 to keep it below full.
    map.insert(
        "real_client".to_owned(),
        make_token_bucket(2.0, 60.0, 1.0), // tokens=1 < capacity=2 → not full
    );

    // ── Fill remaining slots with IDLE (full-capacity) buckets ────────────
    for i in 1..CAP {
        map.insert(
            format!("idle_{i}"),
            make_token_bucket(2.0, 60.0, 2.0), // tokens=capacity → full/idle
        );
    }
    assert_eq!(map.len(), CAP, "setup: map must be at cap before flood");

    // ── Flood with new keys (3× cap) ──────────────────────────────────────
    // Each new key triggers a sweep that evicts idle entries, freeing room.
    // The map should never exceed CAP.
    for i in 0..(CAP * 3) {
        let key = format!("flood_{i}");
        let had_room = test_evict_idle_and_check_cap(&mut map, &key, CAP);
        if had_room {
            // Simulate a normal insertion + consume (tokens = capacity - 1).
            map.insert(key, make_token_bucket(2.0, 60.0, 1.0));
        }
        assert!(
            map.len() <= CAP,
            "map size {} exceeded cap {CAP} at flood iteration {i}",
            map.len()
        );
    }

    // ── real_client's active bucket must survive ───────────────────────────
    assert!(
        map.contains_key("real_client"),
        "real_client's active (non-full) bucket was incorrectly evicted during flood"
    );

    // ── Hard-cap / fail-closed path ────────────────────────────────────────
    // Fill map to CAP with ALL ACTIVE (non-idle) entries.
    let mut active_only: HashMap<String, sfs_saas::server::TokenBucket> = HashMap::new();
    for i in 0..CAP {
        active_only.insert(
            format!("active_{i}"),
            make_token_bucket(2.0, 60.0, 1.0), // not full
        );
    }
    assert_eq!(active_only.len(), CAP);
    // A new key must be rejected (fail-closed) because no idle entries to sweep.
    let accepted = test_evict_idle_and_check_cap(&mut active_only, "new_key", CAP);
    assert!(
        !accepted,
        "new key must be rejected (fail-closed) when map is at cap with all active buckets"
    );
    assert_eq!(
        active_only.len(),
        CAP,
        "map size must not have changed after a fail-closed rejection"
    );
}
