//! SaaS peering — ring clients through the relay, end to end (Aufgabe 6).
//!
//! Each test starts the TLS service in-process (as `relay_e2e.rs` and
//! `reader_e2e.rs`) and joins channels with `RelayConnection`:
//!
//! - two clients exchange changes through the relay, with a long poll;
//! - a re-key moves the remaining member to the new channel; the removed
//!   member does not get in and stays at the old epoch (review focus 4);
//! - with the reading client on, it takes the grants and the Writer-Set of
//!   a re-key; a member moves by the ring, another by F7 against the
//!   reading client;
//! - a sender whose reading client lacks the previous version sends every
//!   block of the current one; one switched on between the sender's
//!   question and its post gets the missing blocks in the next round;
//! - 413, 400, 409, 500 and 401 of the relay and its reader switch map as
//!   `RelayConnection` documents;
//! - a read answer of one entry at the body limit is taken (16 MiB + 40).

#![forbid(unsafe_code)]

use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use sfs_core::crypto::channel::{channel_response, ChannelKeys};
use sfs_core::crypto::{keypair_from_seed, Identity, CIPHER_NONE};
use sfs_core::version::WriterSet;
use sfs_core::Engine;
use sfs_saas::account::AccountStore;
use sfs_saas::config::{
    AtRest, RateLimiterConfig, ReaderConfig, RingConfig, RuntimeOptions, DEFAULT_READER_BYTES, MAX_BODY_BYTES,
};
use sfs_saas::net::{NetError, NetTransport};
use sfs_saas::reader::reader_account_key;
use sfs_saas::relay_client::{RelayConnection, MAX_READ_ANSWER};
use sfs_saas::server::{self, ServerHandle};
use sfs_saas::srp;
use sfs_sync::ring::{decode_entry, encode_entry, EntryBody, EntryKind, RingEntry};
use sfs_sync::ring_client::STORE_ACCOUNT;
use sfs_sync::{
    EngineTransport, PullReport, RingClient, RingRead, RingTransport, SkipReason, Skipped, SyncEngine, SyncError,
    SyncOutcome, Transport, VersionVector,
};
use tempfile::TempDir;

const PASSWORD: &str = "relay-client-e2e-password";

// ── service ──────────────────────────────────────────────────────────────────

struct Service {
    rt: tokio::runtime::Runtime,
    handle: Option<ServerHandle>,
    /// Holds the reading client's container; dropped after the server.
    dir: TempDir,
}

impl Service {
    /// Start the service; with `reader` it gets a reading client
    /// (`SFS_READER_PATH`) in a fresh directory.
    fn start(reader: bool, ring: RingConfig) -> Self {
        let dir = TempDir::new().expect("tempdir");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (cert_der, key_der) = gen_cert();
        let runtime = RuntimeOptions {
            ring,
            reader: reader.then(|| ReaderConfig {
                path: dir.path().join("reader"),
                at_rest: AtRest::None,
                bytes_per_account: DEFAULT_READER_BYTES,
            }),
            ..RuntimeOptions::default()
        };
        let handle = rt
            .block_on(server::serve_tls_with_config(
                AccountStore::new_in_memory_tmp(),
                cert_der,
                key_der,
                3600,
                "127.0.0.1:0".parse().unwrap(),
                RateLimiterConfig::default(),
                runtime,
            ))
            .expect("serve_tls_with_config");
        Service {
            rt,
            handle: Some(handle),
            dir,
        }
    }

    fn base(&self) -> String {
        self.handle.as_ref().unwrap().base_url.clone()
    }

    fn cert(&self) -> Vec<u8> {
        self.handle.as_ref().unwrap().cert_der.clone()
    }

    fn join(&self, account_token: &str, keys: &Arc<ChannelKeys>) -> RelayConnection {
        RelayConnection::join(&self.base(), &self.cert(), account_token, Arc::clone(keys)).expect("join")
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

// ── HTTP helpers ─────────────────────────────────────────────────────────────

/// Register `account` and log in; returns the password-scoped account token.
fn account_token(svc: &Service, account: &str) -> String {
    let salt_hex = "beef0043";
    let x = srp::compute_x(salt_hex, account, PASSWORD);
    let verifier = srp::compute_verifier(&x);
    NetTransport::register(&svc.base(), &svc.cert(), account, salt_hex, &verifier, None)
        .expect("register");
    NetTransport::login(&svc.base(), &svc.cert(), account, PASSWORD)
        .expect("login")
        .token()
        .to_owned()
}

/// One request; `bearer` `None` sends no `Authorization`.
fn send(
    svc: &Service,
    method: reqwest::Method,
    url: &str,
    bearer: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let cert = reqwest::Certificate::from_der(&svc.cert()).expect("cert");
    let c = reqwest::blocking::Client::builder()
        .add_root_certificate(cert)
        .use_rustls_tls()
        .https_only(true)
        .timeout(Duration::from_secs(60))
        .build()
        .expect("client");
    let mut req = c.request(method, url).body(body);
    if let Some(b) = bearer {
        req = req.bearer_auth(b);
    }
    let resp = req.send().expect("send");
    let status = resp.status();
    (status, resp.bytes().expect("body").to_vec())
}

fn ch_url(svc: &Service, id: &[u8; 32], op: &str) -> String {
    format!("{}/v1/ch/{}/{op}", svc.base(), hex::encode(id))
}

fn switch_reader(svc: &Service, account_token: &str, on: bool) {
    let url = format!("{}/v1/reader", svc.base());
    let (status, _) = send(svc, reqwest::Method::PUT, &url, Some(account_token), vec![u8::from(on)]);
    assert_eq!(status, StatusCode::OK, "PUT /v1/reader {on}");
}

/// Every entry the ring holds, decoded, read over the connection.
fn ring_entries(conn: &mut RelayConnection) -> Vec<RingEntry> {
    match conn.read_from(None, 1, 0).expect("ring read") {
        RingRead::Entries { entries, .. } => entries
            .iter()
            .map(|(_, e)| decode_entry(e).expect("ring entry"))
            .collect(),
        RingRead::Gap { .. } => panic!("the ring holds every entry from 1"),
    }
}

/// The channel of a synthetic root key `[seed; 32]`.
fn synthetic(seed: u8) -> Arc<ChannelKeys> {
    Arc::new(ChannelKeys::derive(&[seed; 32], 0))
}

// ── engine helpers ───────────────────────────────────────────────────────────

/// A fresh replica; all replicas made this way share the default root key,
/// hence one channel.
fn replica(dir: &TempDir, name: &str, alias: u16) -> Engine {
    let mut e = Engine::create(&dir.path().join(name)).expect("create engine");
    e.set_local_alias(alias);
    e
}

fn client(dir: &TempDir, name: &str) -> RingClient {
    RingClient::open(&dir.path().join(name)).expect("open ring client")
}

fn data(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed ^ (i as u8).wrapping_mul(29) ^ (i >> 10) as u8).collect()
}

fn write(e: &mut Engine, path: &str, bytes: &[u8]) {
    if e.uuid_for_path(path).is_err() {
        e.create_unit(path).expect("create_unit");
    }
    e.write(path, 0, bytes).expect("write");
}

fn clean(r: &PullReport, what: &str) {
    assert_eq!(r.skipped, Vec::<Skipped>::new(), "{what}: skipped");
    assert!(!r.needs_f7, "{what}: needs F7");
    assert!(!r.channel_changed, "{what}: channel changed");
}

fn limit() -> u64 {
    RingConfig::default().direct_limit()
}

// ── tests ────────────────────────────────────────────────────────────────────

/// A publishes, B pulls; B changes a file, A's long poll brings it; nothing
/// goes back.  A read with nothing new waits for `wait`.
#[test]
fn two_clients_through_relay() {
    let svc = Service::start(false, RingConfig::default());
    let acct = account_token(&svc, "alice");
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let (ka, kb) = (Arc::new(a.channel_keys().unwrap()), Arc::new(b.channel_keys().unwrap()));
    assert_eq!(ka.id, kb.id, "one container, one channel");
    let mut conn_a = svc.join(&acct, &ka);
    let mut conn_b = svc.join(&acct, &kb);
    assert!(conn_a.reader().unwrap().is_none(), "no reading client: 501 is off");
    let (mut ca, mut cb) = (client(&dir, "a.state"), client(&dir, "b.state"));

    let files = [("/x", data(1, 300_000)), ("/y", b"small".to_vec())];
    for (p, d) in &files {
        write(&mut a, p, d);
    }
    let r = ca.publish(&mut a, &mut conn_a, None, limit()).expect("A publishes");
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    assert_eq!((r.posted, r.direct), (2, 0));
    let r = cb.pull(&mut b, &mut conn_b, None, 0, None).expect("B pulls");
    clean(&r, "B pulls");
    assert_eq!(r.applied, 2);
    for (p, d) in &files {
        assert_eq!(&b.read(p).expect("B reads"), d, "{p}");
    }
    assert_eq!(cb.publish(&mut b, &mut conn_b, None, limit()).unwrap().posted, 0, "B echoes nothing");

    b.write("/x", 1_000, &[0xBB; 500]).unwrap();
    assert_eq!(cb.publish(&mut b, &mut conn_b, None, limit()).unwrap().posted, 1);
    let r = ca.pull(&mut a, &mut conn_a, None, 5, None).expect("A pulls");
    clean(&r, "A takes B's change");
    assert_eq!(r.applied, 1);
    assert_eq!(a.read("/x").unwrap(), b.read("/x").unwrap());
    assert_eq!(ca.publish(&mut a, &mut conn_a, None, limit()).unwrap().posted, 0, "A echoes nothing");

    // A is at the head: the read waits up to `wait` and comes back empty.
    let t0 = Instant::now();
    let r = ca.pull(&mut a, &mut conn_a, None, 1, None).expect("long poll");
    clean(&r, "long poll");
    assert_eq!(r.applied, 0);
    assert!(t0.elapsed() >= Duration::from_millis(900), "the read waited: {:?}", t0.elapsed());
    assert_eq!(ca.cursor(), 3);
    assert_eq!(ca.ring_id(), cb.ring_id());
}

const OLD: [u8; 32] = [0xA0; 32];
const NEW: [u8; 32] = [0xB1; 32];
const OWNER: [u8; 32] = [0x11; 32];
const M_SEED: [u8; 32] = [0x22; 32];
const R_SEED: [u8; 32] = [0x33; 32];

/// Review focus 4: the owner removes R and re-keys.  M's grant travels in
/// the old channel, then the Writer-Set.  M's pull applies the re-key, the
/// channel changes, M joins the new one, reads the gap there and catches up
/// over F7; the new ring goes on.  R gets no grant: it stays at the old
/// epoch and in the old channel, and does not get into the new one (no
/// secret: the relay answers 401).
#[test]
fn rekey_moves_members_to_new_channel() {
    let svc = Service::start(false, RingConfig::default());
    // One account for the container's replicas.
    let acct = account_token(&svc, "family");
    let dir = TempDir::new().unwrap();
    let (po, pm, pr) = (dir.path().join("o.sfs"), dir.path().join("m.sfs"), dir.path().join("r.sfs"));
    let (idm, idr) = (Identity::from_seed(&M_SEED), Identity::from_seed(&R_SEED));
    let x_data = data(5, 40_000);
    let (gm, gr);
    {
        let mut o = Engine::create_writerset_with_key(&po, OLD, OWNER).unwrap();
        o.set_local_alias(1);
        o.add_writer(idm.signing_pubkey()).unwrap();
        o.add_writer(idr.signing_pubkey()).unwrap();
        write(&mut o, "/x", &x_data);
        gm = o.grant_read(&idm.x25519_pubkey()).unwrap();
        gr = o.grant_read(&idr.x25519_pubkey()).unwrap();
    }
    std::fs::copy(&po, &pm).unwrap();
    std::fs::copy(&po, &pr).unwrap();
    let mut o = Engine::open_writerset_with_key(&po, OLD, OWNER).unwrap();
    o.set_local_alias(1);
    let mut m = Engine::open_with_grant_and_signing(&pm, &gm, &M_SEED).unwrap();
    m.set_local_alias(2);
    let mut r = Engine::open_with_grant(&pr, &gr, &R_SEED).unwrap();
    r.set_local_alias(3);

    let k_old = Arc::new(o.channel_keys().unwrap());
    let (km, kr) = (Arc::new(m.channel_keys().unwrap()), Arc::new(r.channel_keys().unwrap()));
    assert_eq!((km.id, kr.id), (k_old.id, k_old.id), "one channel at key epoch 0");
    let mut conn_o = svc.join(&acct, &k_old);
    let mut conn_m = svc.join(&acct, &km);
    let mut conn_r = svc.join(&acct, &kr);
    let (mut co, mut cm, mut cr) = (client(&dir, "o.state"), client(&dir, "m.state"), client(&dir, "r.state"));

    // The re-key without R: M's grant, then the Writer-Set, in the old channel.
    let grants = o.revoke(&NEW, &[idm.x25519_pubkey()], &[idr.signing_pubkey()]).unwrap();
    assert_eq!(grants.len(), 1);
    // A change after the re-key goes into the old ring as well (after the
    // Writer-Set): R meets an item of the new key.
    write(&mut o, "/y", b"written after the re-key");
    for (pk, g) in grants {
        co.post_grant(&mut conn_o, pk, g).expect("post grant");
    }
    let rep = co.publish(&mut o, &mut conn_o, None, limit()).expect("owner publishes");
    assert!(rep.skipped.is_empty(), "{:?}", rep.skipped);
    let old_ring = ring_entries(&mut conn_r);
    let grant_at = old_ring
        .iter()
        .position(|e| matches!(&e.body, EntryBody::Grant { grantee, .. } if *grantee == idm.x25519_pubkey()))
        .expect("M's grant in the old channel");
    let ws_at = old_ring
        .iter()
        .position(|e| e.kind == EntryKind::WriterSet)
        .expect("the Writer-Set in the old channel");
    assert!(grant_at < ws_at, "the grant comes first");

    // The owner moves to the new channel.
    let k_new = Arc::new(o.channel_keys().unwrap());
    assert_ne!(k_new.id, k_old.id);
    assert_eq!(k_new.key_epoch, 1);
    let mut conn_o_new = svc.join(&acct, &k_new);

    // M: the re-key is applied, the channel changes, M joins the new one.
    let rep = cm.pull(&mut m, &mut conn_m, None, 0, Some(&idm)).expect("M pulls");
    assert!(rep.channel_changed, "{rep:?}");
    assert_eq!(m.key_epoch(), 1);
    let km_new = Arc::new(m.channel_keys().unwrap());
    assert_eq!(km_new.id, k_new.id, "M derives the owner's new channel");
    let mut conn_m_new = svc.join(&acct, &km_new);

    // R: no grant; the Writer-Set is not taken, the items of the new key
    // are left out.
    let rep = cr.pull(&mut r, &mut conn_r, None, 0, Some(&idr)).expect("R pulls");
    assert!(!rep.channel_changed);
    assert!(rep.needs_f7, "a leading key epoch without grant");
    let y = o.uuid_for_path("/y").unwrap();
    assert!(
        rep.skipped.iter().any(|s| s.uuid == y && s.reason == SkipReason::KeyUnavailable { key_epoch: 1 }),
        "R cannot open the change after the re-key: {:?}",
        rep.skipped
    );
    assert!(
        rep.skipped.iter().all(|s| s.reason == SkipReason::KeyUnavailable { key_epoch: 1 }),
        "{:?}",
        rep.skipped
    );
    assert!(r.read("/y").is_err());
    assert_eq!(r.key_epoch(), 0, "R stays at the old epoch");
    let kr_after = Arc::new(r.channel_keys().unwrap());
    assert_eq!(kr_after.id, k_old.id, "R stays in the old channel");
    assert_eq!(r.read("/x").unwrap(), x_data, "R keeps what it had");

    // R tries the new id with the secret it has: no way in.
    let guess = ChannelKeys {
        id: k_new.id,
        secret: kr_after.secret,
        replica_seed: kr_after.replica_seed,
        key_epoch: 1,
    };
    match RelayConnection::join(&svc.base(), &svc.cert(), &acct, Arc::new(guess)) {
        Err(NetError::ChannelSecretMismatch) => {}
        other => panic!("R joined the new channel: {other:?}"),
    }
    let (status, nonce) = send(&svc, reqwest::Method::POST, &ch_url(&svc, &k_new.id, "challenge"), Some(&acct), Vec::new());
    assert_eq!(status, StatusCode::OK);
    let nonce: [u8; 32] = nonce.try_into().expect("32-byte nonce");
    let mut body = nonce.to_vec();
    body.extend_from_slice(&channel_response(&kr_after.secret, &nonce));
    let (status, _) = send(&svc, reqwest::Method::POST, &ch_url(&svc, &k_new.id, "auth"), Some(&acct), body);
    assert_eq!(status, StatusCode::UNAUTHORIZED, "R's response does not open the new channel");

    // The new channel: the owner writes; M's old cursor reads a gap there,
    // F7 against the owner brings the state, the ring goes on.
    write(&mut o, "/z", b"after the re-key");
    assert_eq!(co.publish(&mut o, &mut conn_o_new, None, limit()).unwrap().posted, 1);
    let rep = cm.pull(&mut m, &mut conn_m_new, None, 0, Some(&idm)).expect("M pulls the new ring");
    assert!(rep.needs_f7, "the new ring answers the old ring id with a gap");
    {
        let mut owner = EngineTransport::new(&mut o, STORE_ACCOUNT).unwrap();
        let rep = cm.catch_up(&mut m, &mut owner, &mut conn_m_new, Some(&idm)).expect("M's F7");
        assert_eq!(rep.outcome, SyncOutcome::Converged);
        assert_eq!(rep.skipped, Vec::<Skipped>::new());
    }
    assert_eq!(m.read("/z").unwrap(), b"after the re-key");
    assert_eq!(m.read("/x").unwrap(), x_data);
    write(&mut o, "/w", b"through the new ring");
    assert_eq!(co.publish(&mut o, &mut conn_o_new, None, limit()).unwrap().posted, 1);
    let rep = cm.pull(&mut m, &mut conn_m_new, None, 0, Some(&idm)).expect("M follows the new ring");
    clean(&rep, "M on the new ring");
    assert_eq!(rep.applied, 1);
    assert_eq!(m.read("/w").unwrap(), b"through the new ring");
    assert!(r.read("/z").is_err(), "R has nothing of the new channel");
}

/// A re-key through the ring with the reading client on.  The
/// owner's first publish puts its Writer-Set into the reading client.  The
/// owner's flow posts the grants of the re-key before the Writer-Set that
/// brings it (`RingClient::post_grant`): the reading client checks each
/// grant against the Writer-Set it holds, the one before the re-key (the
/// owner does not change), and takes it; then it takes the new Writer-Set.
/// The ring holds M's grant before the new Writer-Set.  M applies the re-key
/// from the ring and moves to the owner's new channel; N, which did not
/// pull, finds its grant by F7 against the reading client and moves as well.
#[test]
fn rekey_with_reader_enabled() {
    const N_SEED: [u8; 32] = [0x44; 32];
    let svc = Service::start(true, RingConfig::default());
    let acct = account_token(&svc, "family");
    switch_reader(&svc, &acct, true);
    let dir = TempDir::new().unwrap();
    let (po, pm, pn) = (dir.path().join("o.sfs"), dir.path().join("m.sfs"), dir.path().join("n.sfs"));
    let (idm, idn, idr) = (Identity::from_seed(&M_SEED), Identity::from_seed(&N_SEED), Identity::from_seed(&R_SEED));
    let x_data = data(6, 40_000);
    let (gm, gn);
    {
        let mut o = Engine::create_writerset_with_key(&po, OLD, OWNER).unwrap();
        o.set_local_alias(1);
        for id in [&idm, &idn, &idr] {
            o.add_writer(id.signing_pubkey()).unwrap();
        }
        write(&mut o, "/x", &x_data);
        gm = o.grant_read(&idm.x25519_pubkey()).unwrap();
        gn = o.grant_read(&idn.x25519_pubkey()).unwrap();
    }
    std::fs::copy(&po, &pm).unwrap();
    std::fs::copy(&po, &pn).unwrap();
    let mut o = Engine::open_writerset_with_key(&po, OLD, OWNER).unwrap();
    o.set_local_alias(1);
    let mut m = Engine::open_with_grant_and_signing(&pm, &gm, &M_SEED).unwrap();
    m.set_local_alias(2);
    let mut n = Engine::open_with_grant_and_signing(&pn, &gn, &N_SEED).unwrap();
    n.set_local_alias(4);

    let k_old = Arc::new(o.channel_keys().unwrap());
    let (km, kn) = (Arc::new(m.channel_keys().unwrap()), Arc::new(n.channel_keys().unwrap()));
    assert_eq!((km.id, kn.id), (k_old.id, k_old.id), "one channel at key epoch 0");
    let mut conn_o = svc.join(&acct, &k_old);
    let mut conn_m = svc.join(&acct, &km);
    let mut conn_n = svc.join(&acct, &kn);
    assert!(conn_o.reader().unwrap().is_some());
    let mut store_o = conn_o.store().unwrap();
    let (mut co, mut cm, mut cn) = (client(&dir, "o.state"), client(&dir, "m.state"), client(&dir, "n.state"));

    // The owner's first publish: its Writer-Set and /x reach the ring and
    // the reading client.
    let rep = co.publish(&mut o, &mut conn_o, Some(&mut store_o), limit()).expect("first publish");
    assert!(rep.skipped.is_empty(), "{:?}", rep.skipped);
    assert_eq!(store_o.get_writer_set(STORE_ACCOUNT).unwrap(), o.sealed_writer_set_blob());

    // The re-key without R: the grants, then the Writer-Set, in the old
    // channel.  The reading client takes all of them.
    let grants = o.revoke(&NEW, &[idm.x25519_pubkey(), idn.x25519_pubkey()], &[idr.signing_pubkey()]).unwrap();
    assert_eq!(grants.len(), 2);
    for (pk, g) in &grants {
        co.post_grant(&mut conn_o, *pk, g.clone()).expect("the reading client takes the grant");
    }
    let rep = co.publish(&mut o, &mut conn_o, Some(&mut store_o), limit()).expect("publish the Writer-Set");
    assert!(rep.skipped.is_empty(), "the reading client takes the Writer-Set: {:?}", rep.skipped);
    let ws_new = o.sealed_writer_set_blob().expect("the new Writer-Set");
    assert_eq!(store_o.get_writer_set(STORE_ACCOUNT).unwrap(), Some(ws_new.clone()));
    for (pk, g) in &grants {
        assert_eq!(store_o.get_key_grant(STORE_ACCOUNT, pk).unwrap().as_ref(), Some(g), "the grant is stored");
    }
    let entries = ring_entries(&mut conn_o);
    let grant_at = entries
        .iter()
        .position(|e| matches!(&e.body, EntryBody::Grant { grantee, .. } if *grantee == idm.x25519_pubkey()))
        .expect("M's grant in the ring");
    let ws_at = entries
        .iter()
        .rposition(|e| matches!(&e.body, EntryBody::WriterSet(b) if *b == ws_new))
        .expect("the new Writer-Set in the ring");
    assert!(grant_at < ws_at, "the grant comes before the Writer-Set");
    let k_new = Arc::new(o.channel_keys().unwrap());
    assert_ne!(k_new.id, k_old.id);

    // M: the re-key from the ring, the channel changes.
    let rep = cm.pull(&mut m, &mut conn_m, None, 0, Some(&idm)).expect("M pulls");
    assert!(rep.channel_changed, "{rep:?}");
    assert_eq!(m.key_epoch(), 1);
    assert_eq!(m.channel_keys().unwrap().id, k_new.id, "M moves to the owner's new channel");
    assert_eq!(m.read("/x").unwrap(), x_data);

    // N: F7 against the reading client finds N's grant.
    let mut store_n = conn_n.store().unwrap();
    assert!(store_n.get_key_grant(STORE_ACCOUNT, &idn.x25519_pubkey()).unwrap().is_some());
    let rep = cn.catch_up(&mut n, &mut store_n, &mut conn_n, Some(&idn)).expect("N's F7");
    assert_eq!(rep.outcome, SyncOutcome::RekeyApplied);
    assert_eq!(n.key_epoch(), 1);
    assert_eq!(n.channel_keys().unwrap().id, k_new.id, "N moves to the owner's new channel");
    assert_eq!(n.read("/x").unwrap(), x_data);
}

/// The reading client is switched on after the first version went
/// through the ring.  A changes one fragment: since the reading client does
/// not hold the version the ring carries, A sends every block of the
/// current version, and a fresh client takes the whole unit by F7 against
/// the reading client.  Once it is current, a change sends its block only.
#[test]
fn publish_fills_reader_when_behind() {
    let svc = Service::start(true, RingConfig::default());
    let acct = account_token(&svc, "alice");
    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut c = replica(&dir, "c.sfs", 3);
    let ka = Arc::new(a.channel_keys().unwrap());
    let mut conn_a = svc.join(&acct, &ka);
    let mut ca = client(&dir, "a.state");
    assert!(conn_a.reader().unwrap().is_none(), "off by default");

    write(&mut a, "/x", &data(1, 300_000));
    assert_eq!(ca.publish(&mut a, &mut conn_a, None, limit()).unwrap().posted, 1);
    switch_reader(&svc, &acct, true);
    assert!(conn_a.reader().unwrap().is_some(), "G5");
    let mut store_a = conn_a.store().unwrap();
    let x = a.uuid_for_path("/x").unwrap();
    assert!(matches!(store_a.have(STORE_ACCOUNT, x), Err(SyncError::NotFound)), "the reading client lacks /x");

    a.write("/x", 0, &[0x5A; 100]).unwrap();
    let r = ca.publish(&mut a, &mut conn_a, Some(&mut store_a), limit()).expect("publish");
    assert!(r.skipped.is_empty(), "{:?}", r.skipped);
    assert_eq!((r.posted, r.direct), (1, 0));
    let total = a
        .unit_sync_state(x)
        .unwrap()
        .unwrap()
        .frag_versions
        .iter()
        .filter(|&&v| v != 0)
        .count();
    assert!(total > 1, "/x has {total} fragments");
    let entries = ring_entries(&mut conn_a);
    let EntryBody::Change { blocks, vv, .. } = &entries.last().expect("an entry").body else {
        panic!("a change")
    };
    assert_eq!(blocks.len(), total, "every block of the current version");
    assert_eq!(&store_a.have(STORE_ACCOUNT, x).unwrap(), vv, "the reading client took it");

    let kc = Arc::new(c.channel_keys().unwrap());
    let conn_c = svc.join(&acct, &kc);
    assert!(conn_c.reader().unwrap().is_some(), "G5: asked before F7");
    let mut store_c = conn_c.store().unwrap();
    let rep = SyncEngine::sync(&mut c, &mut store_c, STORE_ACCOUNT).expect("C's F7");
    assert_eq!(rep.skipped, Vec::<Skipped>::new());
    assert_eq!(c.read("/x").unwrap(), a.read("/x").unwrap(), "the whole unit");

    a.write("/x", 0, &[0x6B; 100]).unwrap();
    assert_eq!(ca.publish(&mut a, &mut conn_a, Some(&mut store_a), limit()).unwrap().posted, 1);
    let entries = ring_entries(&mut conn_a);
    let EntryBody::Change { blocks, .. } = &entries.last().expect("an entry").body else {
        panic!("a change")
    };
    assert_eq!(blocks.len(), 1, "the reading client is current: the changed block only");
}

/// The reading client is switched on after A asked for it and before A posts
/// a change of one fragment of `/x`: it records the new version and gets the
/// changed block only (kind 1) or none (kind 2, over the direct limit).
/// A's next round sees it on, runs F7 and posts `/x` again with every block;
/// a fresh client then takes the whole unit by F7.  The same when A's state
/// was not saved after the post (a crash).
#[test]
fn reader_switched_on_during_publish_gets_every_block() {
    for (what, direct_limit, crash) in
        [("kind 1", limit(), false), ("kind 2", 1024, false), ("kind 1, state not saved", limit(), true)]
    {
        let svc = Service::start(true, RingConfig::default());
        let acct = account_token(&svc, "alice");
        let dir = TempDir::new().unwrap();
        let mut a = replica(&dir, "a.sfs", 1);
        let ka = Arc::new(a.channel_keys().unwrap());
        let mut conn_a = svc.join(&acct, &ka);
        let mut ca = client(&dir, "a.state");
        write(&mut a, "/x", &data(1, 300_000));
        assert_eq!(ca.publish(&mut a, &mut conn_a, None, limit()).unwrap().posted, 1, "{what}");

        a.write("/x", 0, &[0x5A; 100]).unwrap();
        let copy = conn_a.reader().unwrap();
        assert_eq!(copy, None, "{what}: off when A asks");
        ca.note_reader(copy).unwrap();
        let (state, saved) = (dir.path().join("a.state"), dir.path().join("a.state.before"));
        std::fs::copy(&state, &saved).unwrap();
        switch_reader(&svc, &acct, true);
        let r = ca.publish(&mut a, &mut conn_a, None, direct_limit).unwrap();
        assert_eq!((r.posted, r.direct), (1, u64::from(direct_limit == 1024)), "{what}: {r:?}");
        if crash {
            std::fs::copy(&saved, &state).unwrap();
        }
        // A restarts: the state comes from the file.
        let mut ca = client(&dir, "a.state");

        let mut store = conn_a.store().unwrap();
        let x = a.uuid_for_path("/x").unwrap();
        let st = a.unit_sync_state(x).unwrap().unwrap();
        assert_eq!(store.have(STORE_ACCOUNT, x).unwrap(), st.vv, "{what}: it records the new version");
        let keys: Vec<_> = (0u32..).zip(&st.frag_versions).filter(|(_, &v)| v != 0).map(|(f, &v)| (x, f, v)).collect();
        assert!(keys.len() > 1);
        let missing = |store: &NetTransport| {
            store.get_blocks(STORE_ACCOUNT, &keys).unwrap().iter().filter(|b| b.is_none()).count()
        };
        let expected = if direct_limit == 1024 { keys.len() } else { keys.len() - 1 };
        assert_eq!(missing(&store), expected, "{what}: blocks it lacks");

        ca.note_reader(conn_a.reader().unwrap()).unwrap();
        assert!(ca.f7_needed(), "{what}: switched on");
        let rep = ca.catch_up(&mut a, &mut store, &mut conn_a, None).unwrap();
        assert_eq!(rep.skipped, Vec::<Skipped>::new(), "{what}");
        assert!(ca.pending().contains(&x), "{what}: /x goes out again");
        let r = ca.publish(&mut a, &mut conn_a, Some(&mut store), limit()).unwrap();
        assert_eq!((r.posted, r.direct), (1, 0), "{what}: {r:?}");
        assert_eq!(missing(&store), 0, "{what}: every block");
        assert_eq!(ca.publish(&mut a, &mut conn_a, Some(&mut store), limit()).unwrap().posted, 0, "{what}: once");

        let mut c = replica(&dir, "c.sfs", 3);
        let kc = Arc::new(c.channel_keys().unwrap());
        let mut store_c = svc.join(&acct, &kc).store().unwrap();
        let rep = SyncEngine::sync(&mut c, &mut store_c, STORE_ACCOUNT).expect("C's F7");
        assert_eq!(rep.skipped, Vec::<Skipped>::new(), "{what}");
        assert_eq!(c.read("/x").unwrap(), a.read("/x").unwrap(), "{what}: the whole unit");
    }
}

fn change_entry(blocks: Vec<(u32, u64, Vec<u8>)>) -> RingEntry {
    let mut vv = VersionVector::new();
    vv.bump(1).unwrap();
    RingEntry {
        kind: EntryKind::Change,
        client_id: [0xC1; 16],
        body: EntryBody::Change {
            uuid: [0x42; 16],
            vv,
            projection: b"projection".to_vec(),
            blocks,
        },
    }
}

fn grant_entry(seed: u8) -> RingEntry {
    RingEntry {
        kind: EntryKind::Grant,
        client_id: [0xC1; 16],
        body: EntryBody::Grant {
            grantee: [seed; 32],
            blob: b"grant".to_vec(),
        },
    }
}

/// The relay's answers as `RelayConnection` maps them:
///
/// - 413 with the limit in 8 bytes is `EntryTooLarge` (kind 1 over the
///   direct limit, any entry over `max_bytes`); any other 413 is `Io`;
/// - With the reading client on, 409 (Writer-Set refused) and 400 (entry
///   does not decode) are `EntryRefused`;
/// - `reader` follows the switch;
/// - A channel removed by the limit per account answers 401; the
///   connection joins again, the new ring answers the old ring id with a
///   gap, and posts go on;
/// - A store taken before the new join authenticates with the new
///   channel token;
/// - 409 on the store route `writerset` is `WriterSetDowngrade`.
#[test]
fn relay_answers_map_to_sync_errors() {
    let cfg = RingConfig {
        max_bytes: 1 << 20,
        direct_pct: 1,
        channels_per_account: 1,
        ..RingConfig::default()
    };
    let svc = Service::start(true, cfg);
    let acct = account_token(&svc, "alice");
    let (k1, k2) = (synthetic(0x41), synthetic(0x42));
    let mut conn = svc.join(&acct, &k1);

    let direct = cfg.direct_limit();
    match conn.post(encode_entry(&change_entry(vec![(0, 1, vec![7u8; direct as usize + 1])]))) {
        Err(SyncError::EntryTooLarge { limit }) => assert_eq!(limit, direct),
        other => panic!("kind 1 over the direct limit: {other:?}"),
    }
    let big_ws = RingEntry {
        kind: EntryKind::WriterSet,
        client_id: [0xC1; 16],
        body: EntryBody::WriterSet(vec![0u8; 1 << 20]),
    };
    match conn.post(encode_entry(&big_ws)) {
        Err(SyncError::EntryTooLarge { limit }) => assert_eq!(limit, cfg.max_bytes),
        other => panic!("kind 3 over max_bytes: {other:?}"),
    }
    match conn.post(vec![0u8; 16 * 1024 * 1024 + 1]) {
        Err(SyncError::Io(_)) => {}
        other => panic!("over the server's body limit: {other:?}"),
    }

    assert!(conn.reader().unwrap().is_none());
    switch_reader(&svc, &acct, true);
    assert!(conn.reader().unwrap().is_some());
    let bad_ws = RingEntry {
        kind: EntryKind::WriterSet,
        client_id: [0xC1; 16],
        body: EntryBody::WriterSet(b"no writer set".to_vec()),
    };
    match conn.post(encode_entry(&bad_ws)) {
        Err(SyncError::EntryRefused { status: 409 }) => {}
        other => panic!("refused Writer-Set: {other:?}"),
    }
    // 409 on the store route `writerset` is `WriterSetDowngrade`.
    match conn.store().expect("store").put_writer_set(STORE_ACCOUNT, b"no writer set".to_vec()) {
        Err(SyncError::WriterSetDowngrade(_)) => {}
        other => panic!("store refused the Writer-Set: {other:?}"),
    }
    let mut broken = encode_entry(&change_entry(Vec::new()));
    broken.pop();
    match conn.post(broken) {
        Err(SyncError::EntryRefused { status: 400 }) => {}
        other => panic!("entry that does not decode: {other:?}"),
    }
    switch_reader(&svc, &acct, false);
    assert!(conn.reader().unwrap().is_none());

    assert_eq!(conn.post(encode_entry(&grant_entry(1))).expect("post"), 1, "refused entries are not in the ring");
    let RingRead::Entries { ring_id: old_ring, head, .. } = conn.read_from(None, 1, 0).expect("read") else {
        panic!("entries from 1")
    };
    assert_eq!(head, 1);
    let old_token = conn.channel_token();
    // A store taken before the new join.
    let store = conn.store().expect("store");
    // A second channel of the account removes the first (one per account).
    let _other = svc.join(&acct, &k2);
    match conn.read_from(Some(old_ring), 2, 0).expect("read after 401") {
        RingRead::Gap { ring_id, .. } => assert_ne!(ring_id, old_ring, "a new ring"),
        other => panic!("the old ring id on the new ring: {other:?}"),
    }
    assert_ne!(conn.channel_token(), old_token, "joined again");
    // The store uses the new token: the relay takes it (the reading
    // client is off: 404, `NotFound`), not 401 for the old one.
    match store.list_units(STORE_ACCOUNT) {
        Err(SyncError::NotFound) => {}
        other => panic!("the store after the new join: {other:?}"),
    }
    assert_eq!(conn.post(encode_entry(&grant_entry(2))).expect("post"), 1, "the new ring numbers from 1");
}

/// A Writer-Set blob of owner `[owner; 32]` at `epoch`.
fn writer_set(owner: u8, epoch: u64) -> Vec<u8> {
    let (pk, sk) = keypair_from_seed(&[owner; 32]);
    WriterSet {
        epoch,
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

/// G7 with 500: the reading client's ingest fails (a stored Writer-Set under
/// its key that does not open, written before the channel's first entry); the
/// post is `EntryRefused { status: 500 }`.
#[test]
fn reader_ingest_failure_is_entry_refused_500() {
    let keys = synthetic(0x71);
    let svc = Service::start(true, RingConfig::default());
    let acct = account_token(&svc, "alice");
    switch_reader(&svc, &acct, true);
    let mut conn = svc.join(&acct, &keys);
    {
        // The value framing of the server's containers: `u32 LE len | payload`.
        let account_key = reader_account_key("alice", &keys.id);
        let id = conn.reader().unwrap().expect("on");
        let dir = svc.dir.path().join("reader").join(hex::encode(id));
        std::fs::create_dir_all(&dir).expect("copy directory");
        let path = dir.join(format!("{account_key}.sfs"));
        let mut engine = Engine::create_with_cipher(&path, CIPHER_NONE).expect("create container");
        let key = format!("acct/{account_key}/wset");
        let payload = b"corrupt stored writer set";
        let mut framed = (payload.len() as u32).to_le_bytes().to_vec();
        framed.extend_from_slice(payload);
        engine.create_unit_raw_key(key.as_bytes()).expect("create key");
        engine.write_raw_key(key.as_bytes(), 0, &framed).expect("write key");
    }
    let entry = RingEntry {
        kind: EntryKind::WriterSet,
        client_id: [0xC1; 16],
        body: EntryBody::WriterSet(writer_set(0x42, 1)),
    };
    match conn.post(encode_entry(&entry)) {
        Err(SyncError::EntryRefused { status: 500 }) => {}
        other => panic!("ingest failure: {other:?}"),
    }
    assert!(ring_entries(&mut conn).is_empty(), "not in the ring");
}

/// One entry at the body limit (16 MiB) comes back alone in an answer
/// of 16 MiB + 40 bytes, which `RelayConnection` takes.
#[test]
fn read_answer_up_to_limit_is_taken() {
    assert_eq!(MAX_READ_ANSWER, MAX_BODY_BYTES + 40);
    let svc = Service::start(false, RingConfig::default());
    let acct = account_token(&svc, "alice");
    let keys = synthetic(0x72);
    let mut conn = svc.join(&acct, &keys);
    // Header 21, grantee 32, length 4: the blob fills the entry to the limit.
    let big = RingEntry {
        kind: EntryKind::Grant,
        client_id: [0xC1; 16],
        body: EntryBody::Grant {
            grantee: [7; 32],
            blob: vec![0x5A; MAX_BODY_BYTES - 21 - 32 - 4],
        },
    };
    let encoded = encode_entry(&big);
    assert_eq!(encoded.len(), MAX_BODY_BYTES);
    assert_eq!(conn.post(encoded.clone()).expect("post at the body limit"), 1);
    conn.post(encode_entry(&grant_entry(3))).expect("a small one after it");
    match conn.read_from(None, 1, 0).expect("read") {
        RingRead::Entries { head, entries, .. } => {
            assert_eq!(head, 2);
            assert_eq!(entries.len(), 1, "an entry over 8 MiB comes alone");
            assert_eq!(entries[0], (1, encoded));
        }
        other => panic!("{other:?}"),
    }
}
