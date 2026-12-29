//! Logins, tokens and request bodies of the server, end to end:
//!
//! - a login someone else starts for the same account does not replace the one
//!   in progress;
//! - a credential update ends every other session of the account, also across a
//!   restart; a new recovery code ends what the old one opened;
//! - without a valid token a long body is not kept.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use reqwest::{Method, StatusCode};
use sfs_core::crypto::channel::ChannelKeys;
use sfs_saas::account::AccountStore;
use sfs_saas::config::{AtRest, RateLimiterConfig, RuntimeOptions};
use sfs_saas::net::{NetError, NetTransport};
use sfs_saas::relay_client::RelayConnection;
use sfs_saas::server::{self, ServerHandle};
use sfs_saas::srp::{self, SrpClientSession};
use sfs_saas::wire;
use sfs_sync::{RingTransport, SyncError};
use tempfile::TempDir;

const SALT: &str = "beef0042";
const PASSWORD: &str = "first-password";
const RECOVERY_CODE: &str = "first-recovery-code";
const WRAPPED: &[u8] = b"wrapped-root-key";

struct Service {
    rt: tokio::runtime::Runtime,
    handle: Option<ServerHandle>,
}

impl Service {
    /// A server on the account container at `path`, with persisted tokens.
    fn start(path: &Path) -> Self {
        Self::start_with(path, true)
    }

    fn start_with(path: &Path, registration: bool) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime");
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).expect("cert");
        // The container's lock goes with the last request of the server before.
        let accounts = (0..100)
            .find_map(|_| match AccountStore::open(path, &AtRest::None) {
                Ok(store) => Some(store),
                Err(e) if e.to_string().contains("locked by another process") => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    None
                }
                Err(e) => panic!("open: {e}"),
            })
            .expect("container stays locked");
        let rate = RateLimiterConfig { auth_per_min: 6000.0, auth_burst: 2000, ..RateLimiterConfig::default() };
        let ephemeral = SocketAddr::from(([127, 0, 0, 1], 0));
        let runtime = RuntimeOptions { token_persist: true, registration, ..RuntimeOptions::default() };
        let serve = server::serve_tls_with_config(
            accounts,
            cert.cert.der().to_vec(),
            cert.key_pair.serialize_der(),
            3600,
            ephemeral,
            rate,
            runtime,
        );
        let handle = rt.block_on(serve).expect("serve");
        Self { rt, handle: Some(handle) }
    }

    fn base(&self) -> &str {
        &self.handle.as_ref().unwrap().base_url
    }

    fn cert(&self) -> &[u8] {
        &self.handle.as_ref().unwrap().cert_der
    }

    /// Register `account` with [`PASSWORD`] and [`RECOVERY_CODE`].
    fn register(&self, account: &str) -> NetTransport {
        NetTransport::register(self.base(), self.cert(), account, SALT, &verifier(account, PASSWORD), Some(WRAPPED))
            .expect("register");
        let session = self.login(account, PASSWORD).expect("login");
        session.put_recovery_credential(SALT, &verifier(account, RECOVERY_CODE)).expect("recovery credential");
        session
    }

    fn login(&self, account: &str, password: &str) -> Result<NetTransport, NetError> {
        NetTransport::login(self.base(), self.cert(), account, password)
    }

    fn recovery_login(&self, account: &str, code: &str) -> Result<NetTransport, NetError> {
        NetTransport::recovery_login(self.base(), self.cert(), account, code)
    }

    fn send(&self, method: Method, path: &str, token: Option<&str>, body: Vec<u8>) -> (StatusCode, Vec<u8>) {
        let client = reqwest::blocking::Client::builder()
            .add_root_certificate(reqwest::Certificate::from_der(self.cert()).expect("cert"))
            .use_rustls_tls()
            .https_only(true)
            .build()
            .expect("client");
        let mut req = client.request(method, format!("{}{path}", self.base())).body(body);
        if let Some(token) = token {
            req = req.bearer_auth(token);
        }
        let resp = req.send().expect("send");
        (resp.status(), resp.bytes().expect("body").to_vec())
    }

    /// Whether the server takes the password-scoped `token`.
    fn takes(&self, token: &str) -> bool {
        match self.send(Method::GET, "/v1/wrapped", Some(token), Vec::new()).0 {
            StatusCode::OK => true,
            StatusCode::UNAUTHORIZED => false,
            other => panic!("GET /v1/wrapped: {other}"),
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.rt.block_on(handle.shutdown());
        }
    }
}

fn verifier(account: &str, password: &str) -> String {
    srp::compute_verifier(&srp::compute_x(SALT, account, password))
}

/// Step 1 of a login: the session, A, and the server's salt and B.
fn step1(svc: &Service, account: &str) -> (SrpClientSession, String, (String, String)) {
    let session = SrpClientSession::new();
    let a = session.step1();
    let (status, answer) = svc.send(Method::POST, "/v1/auth/step1", None, wire::frame_step1(account, &a));
    assert_eq!(status, StatusCode::OK, "step 1");
    (session, a, wire::parse_step1_resp(&answer).expect("step 1 answer"))
}

fn step2(svc: &Service, account: &str, a: &str, m1: &str) -> StatusCode {
    svc.send(Method::POST, "/v1/auth/step2", None, wire::frame_step2(account, a, m1)).0
}

/// Logins others start for the account leave the one in progress alone; it can
/// be finished once.
#[test]
fn a_login_is_not_replaced_by_another() {
    let dir = TempDir::new().unwrap();
    let svc = Service::start(&dir.path().join("accounts.sfs"));
    svc.register("alice");

    let (session, a, (salt, b)) = step1(&svc, "alice");
    for _ in 0..10 {
        step1(&svc, "alice");
    }
    let (other, other_a, (other_salt, other_b)) = step1(&svc, "alice");
    let (m1, ..) = session.step2(&salt, "alice", PASSWORD, &b).expect("proof");
    assert_eq!(step2(&svc, "alice", &a, &m1), StatusCode::OK);
    assert_eq!(step2(&svc, "alice", &a, &m1), StatusCode::UNAUTHORIZED, "one attempt");

    // A wrong proof ends its own login.
    let (wrong, ..) = other.step2(&other_salt, "alice", "wrong", &other_b).expect("proof");
    assert_eq!(step2(&svc, "alice", &other_a, &wrong), StatusCode::UNAUTHORIZED);
    let (right, ..) = other.step2(&other_salt, "alice", PASSWORD, &other_b).expect("proof");
    assert_eq!(step2(&svc, "alice", &other_a, &right), StatusCode::UNAUTHORIZED, "one attempt");
}

/// A new password ends every other session of the account: tokens, channel
/// tokens, recovery tokens and logins in progress.  The session that set it
/// stays, and so does another account's.  A restart brings nothing back.
#[test]
fn a_new_password_ends_other_sessions() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("accounts.sfs");
    let svc = Service::start(&path);
    let own = svc.register("alice");
    let bob = svc.register("bob");
    let stolen = svc.login("alice", PASSWORD).expect("login");
    let recovery = svc.recovery_login("alice", RECOVERY_CODE).expect("recovery login");
    let keys = Arc::new(ChannelKeys::derive(&[0x21; 32], 0));
    let mut channel = RelayConnection::join(svc.base(), svc.cert(), stolen.token(), keys).expect("join");
    channel.read_from(None, 1, 0).expect("ring read");
    let (session, a, (salt, b)) = step1(&svc, "alice");

    own.update_credential(SALT, &verifier("alice", "second-password"), Some(b"wrapped-again")).expect("update");

    assert!(svc.takes(own.token()), "the session that set it");
    assert!(svc.takes(bob.token()), "another account");
    assert!(!svc.takes(stolen.token()));
    assert!(recovery.get_recovery_blob().is_err());
    let reset = wire::frame_credential_update(SALT, &verifier("alice", "third"), None);
    let (status, _) = svc.send(Method::POST, "/v1/credential-update", Some(recovery.token()), reset);
    assert_eq!(status, StatusCode::UNAUTHORIZED, "recovery token");
    // The channel token is gone, and the account token does not open a new one.
    assert!(matches!(channel.read_from(None, 1, 0), Err(SyncError::Io(_))));
    let (m1, ..) = session.step2(&salt, "alice", PASSWORD, &b).expect("proof");
    assert_eq!(step2(&svc, "alice", &a, &m1), StatusCode::UNAUTHORIZED, "login with the old password in progress");
    assert!(svc.login("alice", PASSWORD).is_err());
    assert!(svc.login("alice", "second-password").is_ok());

    let (own, stolen) = (own.token().to_owned(), stolen.token().to_owned());
    drop(svc);
    let svc = Service::start(&path);
    assert!(svc.takes(&own));
    assert!(!svc.takes(&stolen), "after a restart");
}

/// A reset with the recovery code ends every session, its own included.
#[test]
fn a_reset_ends_every_session() {
    let dir = TempDir::new().unwrap();
    let svc = Service::start(&dir.path().join("accounts.sfs"));
    let session = svc.register("alice");
    let recovery = svc.recovery_login("alice", RECOVERY_CODE).expect("recovery login");
    recovery.update_credential(SALT, &verifier("alice", "second-password"), None).expect("reset");
    assert!(!svc.takes(session.token()));
    assert!(recovery.get_recovery_blob().is_err());
    assert!(svc.login("alice", "second-password").is_ok());
}

/// A new recovery code ends what the old one opened, and nothing else.
#[test]
fn a_new_recovery_code_ends_the_old_one() {
    let dir = TempDir::new().unwrap();
    let svc = Service::start(&dir.path().join("accounts.sfs"));
    let session = svc.register("alice");
    session.put_recovery_blob(b"blob".to_vec()).expect("recovery blob");
    let old = svc.recovery_login("alice", RECOVERY_CODE).expect("recovery login");
    assert_eq!(old.get_recovery_blob().expect("blob"), b"blob");
    session.put_recovery_credential(SALT, &verifier("alice", "second-code")).expect("new code");
    assert!(old.get_recovery_blob().is_err());
    assert!(svc.recovery_login("alice", RECOVERY_CODE).is_err());
    assert_eq!(svc.recovery_login("alice", "second-code").expect("login").get_recovery_blob().expect("blob"), b"blob");
    assert!(svc.takes(session.token()));
}

/// Without a valid token a body over 64 KiB is refused with the answer the
/// route gives anyway; the client gets it after sending.  With a token the
/// limit is the server's.
#[test]
fn a_long_body_needs_a_token() {
    let dir = TempDir::new().unwrap();
    let svc = Service::start(&dir.path().join("accounts.sfs"));
    let session = svc.register("alice");
    let long = vec![0u8; 10 << 20];
    let put = |token: Option<&str>| svc.send(Method::PUT, "/v1/recovery", token, long.clone()).0;
    assert_eq!(put(None), StatusCode::UNAUTHORIZED);
    assert_eq!(put(Some(&"0".repeat(64))), StatusCode::UNAUTHORIZED);
    assert_eq!(put(Some(session.token())), StatusCode::OK);
    for path in ["/v1/register", "/v1/auth/step1", "/v1/recovery-auth/step2"] {
        assert_eq!(svc.send(Method::POST, path, None, long.clone()).0, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
    }
    let over = vec![0u8; (16 << 20) + 1];
    assert_eq!(svc.send(Method::PUT, "/v1/recovery", Some(session.token()), over).0, StatusCode::PAYLOAD_TOO_LARGE);
}

/// With registration off a new account is refused; those there go on.
#[test]
fn registration_can_be_off() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("accounts.sfs");
    drop(Service::start(&path).register("alice"));
    let svc = Service::start_with(&path, false);
    let body = wire::frame_register("bob", SALT, &verifier("bob", PASSWORD), None);
    assert_eq!(svc.send(Method::POST, "/v1/register", None, body).0, StatusCode::FORBIDDEN);
    assert!(svc.login("alice", PASSWORD).is_ok());
    assert!(svc.login("bob", PASSWORD).is_err());
}
