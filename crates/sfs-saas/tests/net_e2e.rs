//! Account service end-to-end over **real HTTPS (rustls TLS)**.
//!
//! These tests spin the TLS-mandatory `sfs-saas` HTTPS service in-process on an
//! ephemeral port (with a freshly generated self-signed cert) and exercise the
//! account routes over the blocking [`NetTransport`] client and raw `reqwest` —
//! SRP-6a per-account access, per-account isolation, serde-free framing, HSTS on
//! every response, HTTP/2 via ALPN, the 16 MiB body limit, hostile input — and
//! that the former account-token data routes are gone.
//!
//! Hermetic: each test binds port 0, generates its own cert, and shuts the
//! service down (joining the background task) at the end — no leaked tasks/ports.

#![forbid(unsafe_code)]

use sfs_saas::account::AccountStore;
use sfs_saas::net::{NetError, NetTransport};
use sfs_saas::server::{self, ServerHandle};
use sfs_saas::srp;

// ── service bootstrap ────────────────────────────────────────────────────────

/// A tokio runtime + a running TLS service.  Cleans up on drop.
struct Service {
    rt: tokio::runtime::Runtime,
    handle: Option<ServerHandle>,
}

impl Service {
    /// Start the HTTPS service on an ephemeral port with a generated self-signed
    /// cert.  rcgen lives here in the test (dev-dep), keeping the library clean.
    fn start(store: AccountStore) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        // Generate the self-signed cert + key (DER) for localhost / 127.0.0.1.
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
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.rt.block_on(handle.shutdown());
        }
    }
}

// ── account setup helper (register + login over the wire) ────────────────────

const PASSWORD: &str = "correct horse battery staple";

/// Register `account` (SRP salt+verifier derived from PASSWORD, plus the opaque
/// wrapped-key blob `wrapped`) then log in, returning an authenticated
/// [`NetTransport`].
fn register_and_login(svc: &Service, account: &str, wrapped: &[u8]) -> NetTransport {
    // Derive SRP salt + verifier client-side (server only ever sees the verifier).
    let salt_hex = "a0a0a0a0"; // deterministic salt is fine for a test
    let x = srp::compute_x(salt_hex, account, PASSWORD);
    let verifier = srp::compute_verifier(&x);

    NetTransport::register(
        svc.base_url(),
        svc.cert(),
        account,
        salt_hex,
        &verifier,
        Some(wrapped),
    )
    .expect("register");
    NetTransport::login(svc.base_url(), svc.cert(), account, PASSWORD).expect("login")
}

/// Build a raw reqwest client trusting the service cert (for arbitrary bytes).
fn raw_client(svc: &Service) -> reqwest::blocking::Client {
    let cert = reqwest::Certificate::from_der(svc.cert()).expect("cert");
    reqwest::blocking::Client::builder()
        .add_root_certificate(cert)
        .use_rustls_tls()
        .https_only(true)
        .build()
        .expect("client")
}

// ── Test 1: per_account_isolation_over_wire ──────────────────────────────────

/// A token for bob never reaches alice's account values: the server derives the
/// account from the token, so bob reads only bob's wrapped key and recovery
/// blob, and his writes land under bob.
#[test]
fn per_account_isolation_over_wire() {
    let svc = Service::start(AccountStore::new_in_memory_tmp());

    let t_alice = register_and_login(&svc, "alice", b"alice-wrapped-blob");
    let t_bob = register_and_login(&svc, "bob", b"bob-wrapped-blob");

    // Alice stores a recovery blob.
    t_alice
        .put_recovery_blob(b"alice-recovery-blob".to_vec())
        .expect("alice put_recovery_blob");

    // Bob's token sees bob's wrapped key, not alice's, and no recovery blob.
    assert_eq!(
        t_bob.get_wrapped().expect("bob get_wrapped"),
        b"bob-wrapped-blob".to_vec(),
        "bob must read his own wrapped key"
    );
    assert!(
        t_bob.get_recovery_blob().is_err(),
        "bob must not see alice's recovery blob"
    );

    // Bob writes a recovery blob; it lands under bob, never under alice.
    t_bob
        .put_recovery_blob(b"bob-recovery-blob".to_vec())
        .expect("bob put_recovery_blob");
    assert_eq!(
        t_alice.get_recovery_blob().expect("alice get_recovery_blob"),
        b"alice-recovery-blob".to_vec(),
        "bob's write never appears under alice"
    );
    assert_eq!(
        t_alice.get_wrapped().expect("alice get_wrapped"),
        b"alice-wrapped-blob".to_vec(),
        "alice reads her own wrapped key"
    );
}

// ── Test 2: auth_required ────────────────────────────────────────────────────

#[test]
fn auth_required() {
    let svc = Service::start(AccountStore::new_in_memory_tmp());

    // A raw reqwest client trusting the cert, but with NO bearer token.
    let client = raw_client(&svc);

    // No token → 401.
    let resp = client
        .get(format!("{}/v1/wrapped", svc.base_url()))
        .send()
        .expect("send");
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Bogus token → 401.
    let resp = client
        .get(format!("{}/v1/recovery", svc.base_url()))
        .bearer_auth("deadbeefnotarealtoken")
        .send()
        .expect("send");
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    // Wrong password during login → AuthFailed (not a panic, not a token).
    let salt_hex = "a0a0a0a0";
    let x = srp::compute_x(salt_hex, "carol", PASSWORD);
    let verifier = srp::compute_verifier(&x);
    NetTransport::register(svc.base_url(), svc.cert(), "carol", salt_hex, &verifier, None)
        .expect("register carol");
    let err = NetTransport::login(svc.base_url(), svc.cert(), "carol", "WRONG-PASSWORD")
        .expect_err("wrong password must fail");
    assert!(matches!(err, NetError::AuthFailed | NetError::SrpMismatch));
}

// ── Test 3: hsts_header_present ──────────────────────────────────────────────

#[test]
fn hsts_header_present() {
    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let client = raw_client(&svc);

    // Hit an authenticated endpoint without a token (401) and an auth endpoint;
    // BOTH must carry the HSTS header.
    let resp = client
        .get(format!("{}/v1/wrapped", svc.base_url()))
        .send()
        .expect("send");
    let hsts = resp
        .headers()
        .get("strict-transport-security")
        .expect("HSTS header present on 401")
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(hsts, "max-age=63072000; includeSubDomains");

    // Register (a 200 response) must also carry HSTS.
    let body = sfs_saas::wire::frame_register("dave", "ab", "cd", None);
    let resp = client
        .post(format!("{}/v1/register", svc.base_url()))
        .body(body)
        .send()
        .expect("send");
    assert!(resp.status().is_success());
    assert_eq!(
        resp.headers()
            .get("strict-transport-security")
            .expect("HSTS on 200")
            .to_str()
            .unwrap(),
        "max-age=63072000; includeSubDomains"
    );
}

// ── Test 4: http2_negotiated (ALPN h2) ───────────────────────────────────────

#[test]
fn http2_negotiated() {
    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let account = "alice";
    NetTransport::register(
        svc.base_url(),
        svc.cert(),
        account,
        "a0a0a0a0",
        &srp::compute_verifier(&srp::compute_x("a0a0a0a0", account, PASSWORD)),
        None,
    )
    .expect("register");

    // Use a raw client that prefers h2 (reqwest negotiates h2 by ALPN when the
    // server advertises it, which ours does: ["h2","http/1.1"]).
    let client = raw_client(&svc);

    // An unauthenticated GET returns 401 but still completes an HTTP exchange
    // so we can read the version.
    let resp = client
        .get(format!("{}/v1/wrapped", svc.base_url()))
        .send()
        .expect("send");
    assert_eq!(
        resp.version(),
        reqwest::Version::HTTP_2,
        "ALPN must negotiate HTTP/2 (server advertises h2 first)"
    );
}

// ── Test 5: large_body_roundtrips_over_tls (FIX 1 — body limit) ──────────────

/// A ~5 MiB body must round-trip byte-identically over HTTPS. 5 MiB exceeds
/// axum 0.7's old DEFAULT 2 MiB `Bytes` limit (would 413), but stays under the
/// explicit 16 MiB cap.  Carried by the account route `PUT/GET /v1/recovery`.
#[test]
fn large_body_roundtrips_over_tls() {
    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let t = register_and_login(&svc, "alice", b"alice-wrapped-blob");

    // 5 MiB of non-trivial bytes (> 2 MiB old default, < 16 MiB new cap).
    let payload: Vec<u8> = (0..5 * 1024 * 1024).map(|i| (i % 251) as u8).collect();

    t.put_recovery_blob(payload.clone())
        .expect("PUT ~5 MiB body over TLS (would 413 under old 2 MiB default)");

    let got = t
        .get_recovery_blob()
        .expect("GET ~5 MiB body over TLS");

    assert_eq!(got.len(), payload.len(), "round-tripped body length matches");
    assert_eq!(got, payload, "round-tripped body is byte-identical");
}

// ── Test 6: malformed_input_yields_4xx_without_panic (FIX 2 — adversarial) ────

/// Send hostile bodies to the LIVE account endpoints and assert each yields a
/// clean client-error (4xx) — no panic, no 5xx, no hang — and the server stays
/// responsive (a subsequent valid request still succeeds).
#[test]
fn malformed_input_yields_4xx_without_panic() {
    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let t = register_and_login(&svc, "alice", b"alice-wrapped-blob");
    let token = t.token().to_string();

    let client = raw_client(&svc);
    let base = svc.base_url().to_string();

    // Each case: (method, path, authenticated, body).
    // A: oversized length prefix — u32 = 0xFFFFFFFF but no bytes follow.
    // B: truncated frame — claims 64 bytes, supplies 3.
    // C: trailing garbage after a valid frame.
    let oversized: Vec<u8> = vec![0xFF, 0xFF, 0xFF, 0xFF];
    let truncated: Vec<u8> = vec![64, 0, 0, 0, 1, 2, 3];
    let mut trailing = sfs_saas::wire::frame_salt_verifier("aa", "bb");
    trailing.extend_from_slice(b"junk");
    let cases: Vec<(reqwest::Method, &str, bool, Vec<u8>)> = vec![
        (reqwest::Method::POST, "/v1/register", false, oversized.clone()),
        (reqwest::Method::POST, "/v1/register", false, truncated.clone()),
        (reqwest::Method::POST, "/v1/auth/step1", false, truncated.clone()),
        (reqwest::Method::POST, "/v1/auth/step2", false, oversized.clone()),
        (reqwest::Method::POST, "/v1/recovery-auth/step1", false, oversized.clone()),
        (reqwest::Method::POST, "/v1/credential-update", true, truncated.clone()),
        (reqwest::Method::PUT, "/v1/recovery-credential", true, oversized.clone()),
        (reqwest::Method::PUT, "/v1/recovery-credential", true, trailing),
    ];
    for (method, path, authed, body) in cases {
        let mut req = client
            .request(method.clone(), format!("{base}{path}"))
            .body(body);
        if authed {
            req = req.bearer_auth(&token);
        }
        let resp = req.send().expect("send hostile request");
        assert!(
            resp.status().is_client_error(),
            "{method} {path} with a malformed body must be 4xx, got {}",
            resp.status()
        );
    }

    // The server must still be alive and serving after all the hostile input:
    // a subsequent VALID request succeeds (no panic / DoS).
    assert_eq!(
        t.get_wrapped().expect("server still responsive after malformed input"),
        b"alice-wrapped-blob".to_vec()
    );
}

// ── Test 7: data_routes_are_gone ─────────────────────────────────────────────

/// The former account-token data routes are no longer served: with a VALID
/// account token, every one of them answers 404 (not 401 — the token is fine;
/// the route does not exist).
#[test]
fn data_routes_are_gone() {
    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let t = register_and_login(&svc, "alice", b"alice-wrapped-blob");
    let token = t.token().to_string();

    // Sanity: the token is valid on an account route.
    assert_eq!(
        t.get_wrapped().expect("token is valid on GET /v1/wrapped"),
        b"alice-wrapped-blob".to_vec()
    );

    let client = raw_client(&svc);
    let base = svc.base_url().to_string();
    let uuid_hex = hex::encode([0x42u8; 16]);
    let grantee_hex = hex::encode([0x07u8; 32]);

    // The three routes named by the plan, explicitly.
    let resp = client
        .put(format!("{base}/v1/block/{uuid_hex}/0/1"))
        .bearer_auth(&token)
        .body(b"ciphertext".to_vec())
        .send()
        .expect("PUT /v1/block");
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND, "PUT /v1/block/… must be 404");

    let resp = client
        .get(format!("{base}/v1/units"))
        .bearer_auth(&token)
        .send()
        .expect("GET /v1/units");
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND, "GET /v1/units must be 404");

    let mut vv = sfs_saas::VersionVector::new();
    vv.bump(1).unwrap();
    let resp = client
        .put(format!("{base}/v1/record/{uuid_hex}"))
        .bearer_auth(&token)
        .header(sfs_saas::wire::HEADER_VV, sfs_saas::wire::vv_to_hex(&vv))
        .body(b"record-projection".to_vec())
        .send()
        .expect("PUT /v1/record");
    assert_eq!(resp.status(), reqwest::StatusCode::NOT_FOUND, "PUT /v1/record/… must be 404");

    // Every other former data route.
    let rest: Vec<(reqwest::Method, String)> = vec![
        (reqwest::Method::GET, format!("/v1/block/{uuid_hex}/0/1")),
        (reqwest::Method::POST, "/v1/blocks-put".to_owned()),
        (reqwest::Method::POST, "/v1/blocks-get".to_owned()),
        (reqwest::Method::GET, format!("/v1/records/{uuid_hex}")),
        (reqwest::Method::GET, "/v1/records".to_owned()),
        (reqwest::Method::GET, format!("/v1/have/{uuid_hex}")),
        (reqwest::Method::PUT, format!("/v1/vv/{uuid_hex}")),
        (reqwest::Method::PUT, "/v1/caps".to_owned()),
        (reqwest::Method::GET, "/v1/caps".to_owned()),
        (reqwest::Method::PUT, "/v1/writerset".to_owned()),
        (reqwest::Method::GET, "/v1/writerset".to_owned()),
        (reqwest::Method::PUT, format!("/v1/keygrant/{grantee_hex}")),
        (reqwest::Method::GET, format!("/v1/keygrant/{grantee_hex}")),
    ];
    for (method, path) in rest {
        let resp = client
            .request(method.clone(), format!("{base}{path}"))
            .bearer_auth(&token)
            .body(Vec::new())
            .send()
            .expect("send former data route");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::NOT_FOUND,
            "{method} {path} must be 404"
        );
    }
}
