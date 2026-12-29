//! SaaS peering — channel join and ring at the relay, end to end (F-A2..F-A5).
//!
//! Each test starts the TLS service in-process and talks HTTP to it:
//!
//! - join: register the channel secret, challenge, auth → channel token;
//! - wrong response, other account, channel-token binding;
//! - long poll woken by a post;
//! - 413 for kind 1 over `direct_limit` and for any entry over `max_bytes`;
//! - a restart gives a new `ring_id` (410 for the old one);
//! - reading past the head;
//! - the ring routes count on the channel's account rate;
//! - channels per account (LRU), concurrent reads per account;
//! - an invalid ring configuration is refused.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use sfs_core::crypto::channel::{channel_id, channel_response, channel_secret};
use sfs_saas::account::AccountStore;
use sfs_saas::config::{AtRest, RateLimiterConfig, RingConfig, RuntimeOptions};
use sfs_saas::net::NetTransport;
use sfs_saas::server::{self, ServerHandle};
use sfs_saas::srp;
use sfs_sync::ring::{
    decode_entries_response, decode_gap_response, encode_entry, EntryBody, EntryKind, RingEntry,
};
use sfs_sync::{RingRead, VersionVector};

const PASSWORD: &str = "relay-e2e-password";

// ── service ──────────────────────────────────────────────────────────────────

struct Service {
    rt: tokio::runtime::Runtime,
    handle: Option<ServerHandle>,
}

impl Service {
    fn start(store: AccountStore, rate: RateLimiterConfig, ring: RingConfig) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (cert_der, key_der) = gen_cert();
        let runtime = RuntimeOptions {
            ring,
            ..RuntimeOptions::default()
        };
        let handle = rt
            .block_on(server::serve_tls_with_config(
                store,
                cert_der,
                key_der,
                3600,
                "127.0.0.1:0".parse().unwrap(),
                rate,
                runtime,
            ))
            .expect("serve_tls_with_config");
        Service {
            rt,
            handle: Some(handle),
        }
    }

    fn default_in_memory() -> Self {
        Self::start(
            AccountStore::new_in_memory_tmp(),
            RateLimiterConfig::default(),
            RingConfig::default(),
        )
    }

    fn base(&self) -> String {
        self.handle.as_ref().unwrap().base_url.clone()
    }

    fn cert(&self) -> Vec<u8> {
        self.handle.as_ref().unwrap().cert_der.clone()
    }

    fn stop(mut self) {
        if let Some(h) = self.handle.take() {
            self.rt.block_on(h.shutdown());
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.rt.block_on(h.shutdown());
        }
    }
}

fn gen_cert() -> (Vec<u8>, Vec<u8>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("self-signed cert");
    (cert.cert.der().to_vec(), cert.key_pair.serialize_der())
}

struct TempPath(PathBuf);

impl TempPath {
    fn new(label: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sfs-relay-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        Self(p)
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Open the account container at `path`, waiting for the previous boot's lock
/// to drop (in-process restart; see `token_persist.rs`).
fn open_store(path: &std::path::Path) -> AccountStore {
    let mut last_err = None;
    for _ in 0..100 {
        match AccountStore::open(path, &AtRest::None) {
            Ok(s) => return s,
            Err(e) if e.to_string().contains("locked by another process") => {
                last_err = Some(e);
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => panic!("open store: {e:?}"),
        }
    }
    panic!("open store stayed locked: {last_err:?}");
}

// ── HTTP helpers ─────────────────────────────────────────────────────────────

fn client(cert_der: &[u8]) -> reqwest::blocking::Client {
    let cert = reqwest::Certificate::from_der(cert_der).expect("cert");
    reqwest::blocking::Client::builder()
        .add_root_certificate(cert)
        .use_rustls_tls()
        .https_only(true)
        .timeout(Duration::from_secs(60))
        .build()
        .expect("client")
}

/// Register `account` and log in; returns the password-scoped account token.
fn account_token(base: &str, cert: &[u8], account: &str) -> String {
    let salt_hex = "beef0042";
    let x = srp::compute_x(salt_hex, account, PASSWORD);
    let verifier = srp::compute_verifier(&x);
    NetTransport::register(base, cert, account, salt_hex, &verifier, None).expect("register");
    NetTransport::login(base, cert, account, PASSWORD)
        .expect("login")
        .token()
        .to_owned()
}

/// Channel id and secret of a container with root key `[seed; 32]`.
struct Keys {
    id: [u8; 32],
    secret: [u8; 32],
}

fn keys(seed: u8) -> Keys {
    let root = [seed; 32];
    Keys {
        id: channel_id(&root),
        secret: channel_secret(&root),
    }
}

fn ch_url(base: &str, id: &[u8; 32], op: &str) -> String {
    format!("{base}/v1/ch/{}/{op}", hex::encode(id))
}

fn post(
    c: &reqwest::blocking::Client,
    url: &str,
    bearer: &str,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let resp = c
        .post(url)
        .bearer_auth(bearer)
        .body(body)
        .send()
        .expect("send");
    let status = resp.status();
    (status, resp.bytes().expect("body").to_vec())
}

fn get_ring(
    c: &reqwest::blocking::Client,
    base: &str,
    id: &[u8; 32],
    token: &str,
    from: u64,
    wait: u32,
    ring_id: Option<[u8; 16]>,
) -> (StatusCode, Vec<u8>) {
    let mut req = c
        .get(format!(
            "{}?from={from}&wait={wait}",
            ch_url(base, id, "ring")
        ))
        .bearer_auth(token);
    if let Some(rid) = ring_id {
        req = req.header("x-sfs-ring-id", hex::encode(rid));
    }
    let resp = req.send().expect("send");
    let status = resp.status();
    (status, resp.bytes().expect("body").to_vec())
}

/// register (200), challenge, auth → channel token.
fn join(c: &reqwest::blocking::Client, base: &str, acct: &str, k: &Keys) -> String {
    let (st, _) = post(c, &ch_url(base, &k.id, "register"), acct, k.secret.to_vec());
    assert_eq!(st, StatusCode::OK, "register");
    let (st, nonce) = post(c, &ch_url(base, &k.id, "challenge"), acct, Vec::new());
    assert_eq!(st, StatusCode::OK, "challenge");
    let nonce: [u8; 32] = nonce.try_into().expect("32-byte nonce");
    let mut body = nonce.to_vec();
    body.extend_from_slice(&channel_response(&k.secret, &nonce));
    let (st, token) = post(c, &ch_url(base, &k.id, "auth"), acct, body);
    assert_eq!(st, StatusCode::OK, "auth");
    String::from_utf8(token).expect("hex token")
}

/// A decoded 200 answer: ring id, head, `(seq, entry)` list.
type Entries = ([u8; 16], u64, Vec<(u64, Vec<u8>)>);

fn entries(buf: &[u8]) -> Entries {
    match decode_entries_response(buf).expect("200 answer decodes") {
        RingRead::Entries {
            ring_id,
            head,
            entries,
        } => (ring_id, head, entries),
        other => panic!("expected entries, got {other:?}"),
    }
}

fn gap(buf: &[u8]) -> ([u8; 16], u64, u64) {
    match decode_gap_response(buf).expect("410 answer decodes") {
        RingRead::Gap {
            ring_id,
            tail,
            head,
        } => (ring_id, tail, head),
        other => panic!("expected gap, got {other:?}"),
    }
}

fn change(kind: EntryKind, projection: usize, blocks: &[usize]) -> Vec<u8> {
    let mut vv = VersionVector::new();
    vv.bump(1).unwrap();
    encode_entry(&RingEntry {
        kind,
        client_id: [0xC1; 16],
        body: EntryBody::Change {
            uuid: [0x42; 16],
            vv,
            projection: vec![0x50; projection],
            blocks: blocks
                .iter()
                .enumerate()
                .map(|(i, &n)| (i as u32, 1, vec![0xB0; n]))
                .collect(),
        },
    })
}

fn writer_set(len: usize) -> Vec<u8> {
    encode_entry(&RingEntry {
        kind: EntryKind::WriterSet,
        client_id: [0xC2; 16],
        body: EntryBody::WriterSet(vec![0x57; len]),
    })
}

fn seq_of(body: &[u8]) -> u64 {
    u64::from_le_bytes(body.try_into().expect("8-byte sequence number"))
}

// ── tests ────────────────────────────────────────────────────────────────────

/// register, challenge, auth → token; register again with the same secret
/// is 200, with another secret 409; the token reads the (empty) ring.
#[test]
fn join_with_secret() {
    let svc = Service::default_in_memory();
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = account_token(&base, &cert, "alice");
    let k = keys(1);

    let token = join(&c, &base, &acct, &k);
    assert_eq!(token.len(), 64);
    assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));

    let (st, _) = post(
        &c,
        &ch_url(&base, &k.id, "register"),
        &acct,
        k.secret.to_vec(),
    );
    assert_eq!(st, StatusCode::OK, "same secret again");
    let (st, _) = post(&c, &ch_url(&base, &k.id, "register"), &acct, vec![0xEE; 32]);
    assert_eq!(st, StatusCode::CONFLICT, "other secret");
    let (st, _) = post(&c, &ch_url(&base, &k.id, "register"), &acct, vec![0xEE; 31]);
    assert_eq!(st, StatusCode::BAD_REQUEST, "short secret");

    // After the 409 the channel keeps its first secret: auth with it
    // opens, auth with the refused one does not.
    let auth_with = |secret: &[u8; 32]| {
        let (st, nonce) = post(&c, &ch_url(&base, &k.id, "challenge"), &acct, Vec::new());
        assert_eq!(st, StatusCode::OK);
        let nonce: [u8; 32] = nonce.try_into().unwrap();
        let mut body = nonce.to_vec();
        body.extend_from_slice(&channel_response(secret, &nonce));
        post(&c, &ch_url(&base, &k.id, "auth"), &acct, body).0
    };
    assert_eq!(auth_with(&k.secret), StatusCode::OK, "old secret");
    assert_eq!(
        auth_with(&[0xEE; 32]),
        StatusCode::UNAUTHORIZED,
        "refused secret"
    );

    let (st, body) = get_ring(&c, &base, &k.id, &token, 1, 0, None);
    assert_eq!(st, StatusCode::OK);
    let (_, head, list) = entries(&body);
    assert_eq!((head, list.len()), (0, 0));

    // The account token is not a channel token, and vice versa.
    let (st, _) = get_ring(&c, &base, &k.id, &acct, 1, 0, None);
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = post(&c, &ch_url(&base, &k.id, "challenge"), &token, Vec::new());
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    svc.stop();
}

/// A wrong response is 401 and consumes the nonce; challenge and auth on a
/// channel that does not exist are 404; a malformed id is 400.
#[test]
fn wrong_response_is_401() {
    let svc = Service::default_in_memory();
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = account_token(&base, &cert, "alice");
    let k = keys(2);

    let (st, _) = post(&c, &ch_url(&base, &k.id, "challenge"), &acct, Vec::new());
    assert_eq!(st, StatusCode::NOT_FOUND, "challenge without channel");
    let (st, _) = post(&c, &ch_url(&base, &k.id, "auth"), &acct, vec![0; 64]);
    assert_eq!(st, StatusCode::NOT_FOUND, "auth without channel");

    let (st, _) = post(
        &c,
        &ch_url(&base, &k.id, "register"),
        &acct,
        k.secret.to_vec(),
    );
    assert_eq!(st, StatusCode::OK);
    let (_, nonce) = post(&c, &ch_url(&base, &k.id, "challenge"), &acct, Vec::new());
    let nonce: [u8; 32] = nonce.try_into().unwrap();

    // Response under a wrong secret.
    let mut body = nonce.to_vec();
    body.extend_from_slice(&channel_response(&[0xEE; 32], &nonce));
    let (st, _) = post(&c, &ch_url(&base, &k.id, "auth"), &acct, body);
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // The nonce is used up: the right response no longer opens it.
    let mut body = nonce.to_vec();
    body.extend_from_slice(&channel_response(&k.secret, &nonce));
    let (st, _) = post(&c, &ch_url(&base, &k.id, "auth"), &acct, body);
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Wrong body length.
    let (st, _) = post(&c, &ch_url(&base, &k.id, "auth"), &acct, vec![0; 63]);
    assert_eq!(st, StatusCode::BAD_REQUEST);
    // Malformed channel id.
    let (st, _) = post(
        &c,
        &format!("{base}/v1/ch/xyz/challenge"),
        &acct,
        Vec::new(),
    );
    assert_eq!(st, StatusCode::BAD_REQUEST);
    svc.stop();
}

/// Another account does not see alice's channel: challenge and auth are
/// 404 for it.  Registering the same id gives it its own, separate ring.
/// A channel token is valid only for its own id.
#[test]
fn other_account_cannot_join() {
    let svc = Service::default_in_memory();
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let alice = account_token(&base, &cert, "alice");
    let bob = account_token(&base, &cert, "bob");
    let k = keys(3);

    let alice_tok = join(&c, &base, &alice, &k);
    let (st, seq) = post(
        &c,
        &ch_url(&base, &k.id, "ring"),
        &alice_tok,
        writer_set(10),
    );
    assert_eq!((st, seq_of(&seq)), (StatusCode::OK, 1));

    // Bob: no channel under this id.
    let (st, _) = post(&c, &ch_url(&base, &k.id, "challenge"), &bob, Vec::new());
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (_, nonce) = post(&c, &ch_url(&base, &k.id, "challenge"), &alice, Vec::new());
    let nonce: [u8; 32] = nonce.try_into().unwrap();
    let mut body = nonce.to_vec();
    body.extend_from_slice(&channel_response(&k.secret, &nonce));
    let (st, _) = post(&c, &ch_url(&base, &k.id, "auth"), &bob, body);
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "alice's nonce does not let bob in"
    );

    // Bob registers the same id (even with the same secret): his own ring.
    let bob_tok = join(&c, &base, &bob, &k);
    let (st, body) = get_ring(&c, &base, &k.id, &bob_tok, 1, 0, None);
    assert_eq!(st, StatusCode::OK);
    let (bob_ring, head, list) = entries(&body);
    assert_eq!((head, list.len()), (0, 0), "bob does not see alice's entry");
    let (_, body) = get_ring(&c, &base, &k.id, &alice_tok, 1, 0, None);
    let (alice_ring, head, list) = entries(&body);
    assert_eq!((head, list.len()), (1, 1));
    assert_ne!(alice_ring, bob_ring);

    // A channel token works only for its id.
    let other = keys(4);
    let (st, _) = post(
        &c,
        &ch_url(&base, &other.id, "register"),
        &alice,
        other.secret.to_vec(),
    );
    assert_eq!(st, StatusCode::OK);
    let (st, _) = get_ring(&c, &base, &other.id, &alice_tok, 1, 0, None);
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = post(
        &c,
        &ch_url(&base, &other.id, "ring"),
        &alice_tok,
        writer_set(1),
    );
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    svc.stop();
}

/// A reader waits with `wait=10`; a post 200 ms later wakes it, and it gets
/// the entry in less than 2 s (measured from the start of its request).
#[test]
fn long_poll_wakes_on_post() {
    let svc = Service::default_in_memory();
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = account_token(&base, &cert, "alice");
    let k = keys(5);
    let token = join(&c, &base, &acct, &k);
    let entry = change(EntryKind::Change, 64, &[100, 7]);

    let (tx, rx) = std::sync::mpsc::channel();
    let reader = {
        let (base, cert, token, id) = (base.clone(), cert.clone(), token.clone(), k.id);
        std::thread::spawn(move || {
            let c = client(&cert);
            // Warm the connection, so the timed request goes out at once.
            let (st, _) = get_ring(&c, &base, &id, &token, 1, 0, None);
            assert_eq!(st, StatusCode::OK);
            tx.send(()).unwrap();
            let t0 = Instant::now();
            let (st, body) = get_ring(&c, &base, &id, &token, 1, 10, None);
            (st, body, t0.elapsed())
        })
    };
    rx.recv().unwrap();
    std::thread::sleep(Duration::from_millis(200));
    let (st, seq) = post(&c, &ch_url(&base, &k.id, "ring"), &token, entry.clone());
    assert_eq!((st, seq_of(&seq)), (StatusCode::OK, 1));

    let (st, body, elapsed) = reader.join().expect("reader thread");
    assert_eq!(st, StatusCode::OK);
    let (_, head, list) = entries(&body);
    assert_eq!(head, 1);
    assert_eq!(list, vec![(1, entry)]);
    assert!(elapsed < Duration::from_secs(2), "woken after {elapsed:?}");
    svc.stop();
}

/// Ring of 1 MiB, 25 % → `direct_limit` 256 KiB.  Kind 1 over it is 413
/// (body: the limit), exactly at it 200; kind 1 over `max_bytes` names
/// the direct limit too; kind 2 of the same size is accepted; any other
/// entry over 1 MiB is 413 (body: 1 MiB).  A broken header and kind 2 with
/// blocks are 400.
#[test]
fn oversize_change_is_413() {
    let ring = RingConfig {
        max_bytes: 1 << 20,
        ..RingConfig::default()
    };
    let limit = ring.direct_limit();
    assert_eq!(limit, 256 << 10);
    let svc = Service::start(
        AccountStore::new_in_memory_tmp(),
        RateLimiterConfig::default(),
        ring,
    );
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = account_token(&base, &cert, "alice");
    let k = keys(6);
    let token = join(&c, &base, &acct, &k);
    let url = ch_url(&base, &k.id, "ring");

    let big = change(EntryKind::Change, 16, &[300_000]);
    assert!(big.len() as u64 > limit);
    let (st, body) = post(&c, &url, &token, big);
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(seq_of(&body), limit, "413 names the limit");

    let fits = change(EntryKind::Change, 16, &[200_000]);
    assert!(fits.len() as u64 <= limit);
    let (st, seq) = post(&c, &url, &token, fits);
    assert_eq!((st, seq_of(&seq)), (StatusCode::OK, 1));

    // Kind 2 is bounded by the ring size only.
    let direct = change(EntryKind::ChangeDirect, 300_000, &[]);
    let (st, seq) = post(&c, &url, &token, direct);
    assert_eq!((st, seq_of(&seq)), (StatusCode::OK, 2));

    // Exactly `direct_limit` is accepted, one byte more is 413.
    let overhead = change(EntryKind::Change, 16, &[0]).len();
    let exact = change(EntryKind::Change, 16, &[limit as usize - overhead]);
    assert_eq!(exact.len() as u64, limit);
    let (st, seq) = post(&c, &url, &token, exact);
    assert_eq!((st, seq_of(&seq)), (StatusCode::OK, 3));
    let over = change(EntryKind::Change, 16, &[limit as usize - overhead + 1]);
    assert_eq!(over.len() as u64, limit + 1);
    let (st, body) = post(&c, &url, &token, over);
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(seq_of(&body), limit);

    // Kind 1 even over max_bytes names the direct limit.
    let (st, body) = post(&c, &url, &token, change(EntryKind::Change, 16, &[1 << 20]));
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(seq_of(&body), limit);

    // Any kind over max_bytes.
    let huge = writer_set(1 << 20);
    let (st, body) = post(&c, &url, &token, huge);
    assert_eq!(st, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(seq_of(&body), 1 << 20);

    // Broken header, and kind 2 with a block.
    let mut bad = writer_set(4);
    bad[0] = b'X';
    let (st, _) = post(&c, &url, &token, bad);
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = post(&c, &url, &token, change(EntryKind::ChangeDirect, 8, &[8]));
    assert_eq!(st, StatusCode::BAD_REQUEST);
    let (st, _) = post(&c, &url, &token, vec![0; 3]);
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Nothing of the refused entries reached the ring.
    let (_, body) = get_ring(&c, &base, &k.id, &token, 1, 0, None);
    let (_, head, list) = entries(&body);
    assert_eq!((head, list.len()), (3, 3));
    svc.stop();
}

/// After a restart (same account container) the channel is gone, the old
/// channel token is invalid, and the re-registered channel has a new ring id:
/// a read with the old id is 410.
#[test]
fn restart_gives_new_ring_id() {
    let path = TempPath::new("restart");
    let k = keys(7);

    // Boot 1.
    let svc = Service::start(
        open_store(&path.0),
        RateLimiterConfig::default(),
        RingConfig::default(),
    );
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = account_token(&base, &cert, "alice");
    let token1 = join(&c, &base, &acct, &k);
    let (st, _) = post(&c, &ch_url(&base, &k.id, "ring"), &token1, writer_set(5));
    assert_eq!(st, StatusCode::OK);
    let (st, body) = get_ring(&c, &base, &k.id, &token1, 1, 0, None);
    assert_eq!(st, StatusCode::OK);
    let (ring1, head, _) = entries(&body);
    assert_eq!(head, 1);
    svc.stop();

    // Boot 2: the account survives, the channel does not.
    let svc = Service::start(
        open_store(&path.0),
        RateLimiterConfig::default(),
        RingConfig::default(),
    );
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = NetTransport::login(&base, &cert, "alice", PASSWORD)
        .expect("login after restart")
        .token()
        .to_owned();
    let (st, _) = post(&c, &ch_url(&base, &k.id, "challenge"), &acct, Vec::new());
    assert_eq!(
        st,
        StatusCode::NOT_FOUND,
        "the channel did not survive the restart"
    );
    let (st, _) = get_ring(&c, &base, &k.id, &token1, 1, 0, None);
    assert_eq!(
        st,
        StatusCode::UNAUTHORIZED,
        "the old channel token is gone"
    );

    let token2 = join(&c, &base, &acct, &k);
    let (st, body) = get_ring(&c, &base, &k.id, &token2, 2, 0, Some(ring1));
    assert_eq!(st, StatusCode::GONE);
    let (ring2, tail, head) = gap(&body);
    assert_ne!(ring2, ring1, "a restart gives a new ring id");
    assert_eq!((tail, head), (1, 0));

    // Without the header, or with the new id, the read is 200.
    let (st, body) = get_ring(&c, &base, &k.id, &token2, 1, 0, Some(ring2));
    assert_eq!(st, StatusCode::OK);
    assert_eq!(entries(&body).0, ring2);
    let (st, _) = get_ring(&c, &base, &k.id, &token2, 1, 0, None);
    assert_eq!(st, StatusCode::OK);
    svc.stop();
}

/// `from > head` is 200 with no entries and the head, after waiting up
/// to `wait`; `from = u64::MAX` (the head probe of `catch_up`) answers at
/// once with `wait=0`.  `from` below the tail is 410.
#[test]
fn read_past_head_is_empty() {
    let ring = RingConfig {
        max_bytes: 1 << 20,
        max_entries: 16,
        ..RingConfig::default()
    };
    let svc = Service::start(
        AccountStore::new_in_memory_tmp(),
        RateLimiterConfig::default(),
        ring,
    );
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = account_token(&base, &cert, "alice");
    let k = keys(8);
    let token = join(&c, &base, &acct, &k);
    for _ in 0..2 {
        let (st, _) = post(&c, &ch_url(&base, &k.id, "ring"), &token, writer_set(3));
        assert_eq!(st, StatusCode::OK);
    }

    let t0 = Instant::now();
    let (st, body) = get_ring(&c, &base, &k.id, &token, 3, 1, None);
    let waited = t0.elapsed();
    assert_eq!(st, StatusCode::OK);
    let (_, head, list) = entries(&body);
    assert_eq!((head, list.len()), (2, 0));
    assert!(
        waited >= Duration::from_secs(1),
        "answered after {waited:?}, before wait=1"
    );

    let t0 = Instant::now();
    let (st, body) = get_ring(&c, &base, &k.id, &token, u64::MAX, 0, None);
    assert_eq!(st, StatusCode::OK);
    let (_, head, list) = entries(&body);
    assert_eq!((head, list.len()), (2, 0));
    assert!(t0.elapsed() < Duration::from_secs(1));

    // Evict entry 1 and 2 (16 entries at most), then read from 1: 410.
    for _ in 0..16 {
        let (st, _) = post(&c, &ch_url(&base, &k.id, "ring"), &token, writer_set(3));
        assert_eq!(st, StatusCode::OK);
    }
    let (st, body) = get_ring(&c, &base, &k.id, &token, 1, 0, None);
    assert_eq!(st, StatusCode::GONE);
    let (_, tail, head) = gap(&body);
    assert_eq!((tail, head), (3, 18));

    // Malformed query and ring-id header are 400.
    let resp = c
        .get(format!("{}?wait=1", ch_url(&base, &k.id, "ring")))
        .bearer_auth(&token)
        .send()
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let resp = c
        .get(format!("{}?from=1", ch_url(&base, &k.id, "ring")))
        .bearer_auth(&token)
        .header("x-sfs-ring-id", "nothex")
        .send()
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    svc.stop();
}

/// The account-token routes and the ring routes (channel token) draw on the
/// same per-account bucket: with a burst of 5, the sixth request is 429.
#[test]
fn ring_routes_use_account_rate() {
    let rate = RateLimiterConfig {
        transport_burst: 5,
        transport_per_min: 0.001,
        ..RateLimiterConfig::default()
    };
    let svc = Service::start(
        AccountStore::new_in_memory_tmp(),
        rate,
        RingConfig::default(),
    );
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = account_token(&base, &cert, "alice");
    let k = keys(9);
    let token = join(&c, &base, &acct, &k); // 3 requests: register, challenge, auth
    let (st, _) = post(&c, &ch_url(&base, &k.id, "ring"), &token, writer_set(1)); // 4
    assert_eq!(st, StatusCode::OK);
    let (st, _) = get_ring(&c, &base, &k.id, &token, 1, 0, None); // 5
    assert_eq!(st, StatusCode::OK);
    let (st, _) = get_ring(&c, &base, &k.id, &token, 1, 0, None); // 6
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);
    let (st, _) = post(&c, &ch_url(&base, &k.id, "challenge"), &acct, Vec::new());
    assert_eq!(st, StatusCode::TOO_MANY_REQUESTS);

    // Another account has its own bucket.
    let bob = account_token(&base, &cert, "bob");
    let (st, _) = post(
        &c,
        &ch_url(&base, &k.id, "register"),
        &bob,
        k.secret.to_vec(),
    );
    assert_eq!(st, StatusCode::OK);
    svc.stop();
}

/// The 17th channel of an account removes its least recently used one;
/// that channel's token answers 401, and after re-joining the old ring id is
/// a gap (410).
#[test]
fn channel_lru_per_account() {
    let svc = Service::default_in_memory();
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = account_token(&base, &cert, "alice");
    let ks: Vec<Keys> = (101..=117).map(keys).collect();

    let tok1 = join(&c, &base, &acct, &ks[0]);
    let tok2 = join(&c, &base, &acct, &ks[1]);
    let (st, body) = get_ring(&c, &base, &ks[1].id, &tok2, 1, 0, None);
    assert_eq!(st, StatusCode::OK);
    let ring2 = entries(&body).0;
    for k in &ks[2..16] {
        let (st, _) = post(
            &c,
            &ch_url(&base, &k.id, "register"),
            &acct,
            k.secret.to_vec(),
        );
        assert_eq!(st, StatusCode::OK);
    }
    // Use channel 1 again: channel 2 is now the least recently used.
    let (st, _) = get_ring(&c, &base, &ks[0].id, &tok1, 1, 0, None);
    assert_eq!(st, StatusCode::OK);

    // The 17th channel removes channel 2.
    let (st, _) = post(
        &c,
        &ch_url(&base, &ks[16].id, "register"),
        &acct,
        ks[16].secret.to_vec(),
    );
    assert_eq!(st, StatusCode::OK);
    let (st, _) = get_ring(&c, &base, &ks[1].id, &tok2, 1, 0, None);
    assert_eq!(st, StatusCode::UNAUTHORIZED, "token of the removed channel");
    let (st, _) = post(&c, &ch_url(&base, &ks[1].id, "ring"), &tok2, writer_set(1));
    assert_eq!(st, StatusCode::UNAUTHORIZED);
    let (st, _) = post(
        &c,
        &ch_url(&base, &ks[1].id, "challenge"),
        &acct,
        Vec::new(),
    );
    assert_eq!(st, StatusCode::NOT_FOUND);
    let (st, _) = get_ring(&c, &base, &ks[0].id, &tok1, 1, 0, None);
    assert_eq!(st, StatusCode::OK, "channel 1 was used and stays");

    // Re-joined, channel 2 is a new ring: the old id is a gap.
    let tok2b = join(&c, &base, &acct, &ks[1]);
    let (st, body) = get_ring(&c, &base, &ks[1].id, &tok2b, 1, 0, Some(ring2));
    assert_eq!(st, StatusCode::GONE);
    assert_ne!(gap(&body).0, ring2);
    svc.stop();
}

/// At most 16 ring reads of one account run at once; the 17th is 429.
/// A post wakes the 16, after which reads go through again.
#[test]
fn concurrent_reads_capped() {
    let svc = Service::default_in_memory();
    let (base, cert) = (svc.base(), svc.cert());
    let c = client(&cert);
    let acct = account_token(&base, &cert, "alice");
    let k = keys(10);
    let token = join(&c, &base, &acct, &k);

    let readers: Vec<_> = (0..16)
        .map(|_| {
            let (base, cert, token, id) = (base.clone(), cert.clone(), token.clone(), k.id);
            std::thread::spawn(move || {
                let c = client(&cert);
                // The probe below may hold a permit for a moment; retry then.
                loop {
                    let (st, body) = get_ring(&c, &base, &id, &token, 1, 20, None);
                    if st != StatusCode::TOO_MANY_REQUESTS {
                        return (st, body);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
            })
        })
        .collect();

    // Probe until the 16 long polls hold all permits.
    let t0 = Instant::now();
    loop {
        let (st, _) = get_ring(&c, &base, &k.id, &token, 1, 0, None);
        if st == StatusCode::TOO_MANY_REQUESTS {
            break;
        }
        assert_eq!(st, StatusCode::OK);
        assert!(
            t0.elapsed() < Duration::from_secs(10),
            "the 16 readers never held all permits"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    // Another account has its own permits.
    let bob = account_token(&base, &cert, "bob");
    let bob_tok = join(&c, &base, &bob, &k);
    let (st, _) = get_ring(&c, &base, &k.id, &bob_tok, 1, 0, None);
    assert_eq!(st, StatusCode::OK);

    let entry = writer_set(7);
    let (st, seq) = post(&c, &ch_url(&base, &k.id, "ring"), &token, entry.clone());
    assert_eq!((st, seq_of(&seq)), (StatusCode::OK, 1));
    for r in readers {
        let (st, body) = r.join().expect("reader thread");
        assert_eq!(st, StatusCode::OK);
        assert_eq!(entries(&body).2, vec![(1, entry.clone())]);
    }
    let (st, _) = get_ring(&c, &base, &k.id, &token, 1, 0, None);
    assert_eq!(st, StatusCode::OK, "permits are free again");
    svc.stop();
}

/// Both serve paths refuse an invalid ring configuration.
#[test]
fn serve_refuses_invalid_ring_config() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");
    let bad = RuntimeOptions {
        ring: RingConfig {
            total_bytes: 1 << 20,
            ..RingConfig::default()
        },
        ..RuntimeOptions::default()
    };
    let (cert_der, key_der) = gen_cert();
    let tls = rt.block_on(server::serve_tls_with_config(
        AccountStore::new_in_memory_tmp(),
        cert_der,
        key_der,
        3600,
        "127.0.0.1:0".parse().unwrap(),
        RateLimiterConfig::default(),
        bad.clone(),
    ));
    let Err(e) = tls else {
        panic!("serve_tls_with_config accepted an invalid ring config")
    };
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
    assert!(e.to_string().contains("SFS_RING_TOTAL_BYTES"), "{e}");
    let http = rt.block_on(server::serve_http_with_config(
        AccountStore::new_in_memory_tmp(),
        3600,
        "127.0.0.1:0".parse().unwrap(),
        RateLimiterConfig::default(),
        bad,
    ));
    let Err(e) = http else {
        panic!("serve_http_with_config accepted an invalid ring config")
    };
    assert_eq!(e.kind(), std::io::ErrorKind::InvalidInput);
}
