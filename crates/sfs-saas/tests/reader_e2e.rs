//! SaaS peering — the relay's reading client, end to end.
//!
//! Each test starts the TLS service in-process and talks HTTP to it:
//!
//! - entries posted while the reading client is on land in its store and are
//!   served by the store routes; a second client syncs from there;
//! - the store routes take only the channel token of their channel;
//! - with the reading client off (or without `SFS_READER_PATH`) the store
//!   routes answer 404, and `PUT /v1/reader` answers 501 without the path;
//! - a Writer-Set the store's downgrade guard refuses is 409 and stays out
//!   of the ring; any other ingest failure is 500 and stays out too;
//! - a key grant not signed by the owner of the stored Writer-Set (or
//!   without one stored) is 409 over kind 4 and over the store route, is not
//!   stored and stays out of the ring (grant v3);
//! - two accounts with the same channel id share nothing;
//! - the VV the reading client sets lets a client holding an older version
//!   pull the newer one over F7;
//! - a reading client switched on late is filled by F7 (review focus 5).

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use reqwest::StatusCode;
use sfs_core::crypto::channel::{channel_response, ChannelKeys};
use sfs_core::crypto::key_grant::seal_key_grant_v3;
use sfs_core::crypto::{keypair_from_seed, CIPHER_NONE};
use sfs_core::version::WriterSet;
use sfs_core::Engine;
use sfs_saas::account::AccountStore;
use sfs_saas::config::{
    AtRest, RateLimiterConfig, ReaderConfig, RingConfig, RuntimeOptions, DEFAULT_READER_BYTES, MIN_READER_BYTES,
};
use sfs_saas::net::NetTransport;
use sfs_saas::reader::reader_account_key;
use sfs_saas::server::{self, ServerHandle};
use sfs_saas::srp;
use sfs_sync::ring::{decode_entries_response, decode_entry, encode_entry, EntryBody, EntryKind, RingEntry};
use sfs_sync::{LocalTransport, RingRead, SyncEngine, SyncError, Transport, VersionVector};
use tempfile::TempDir;

const PASSWORD: &str = "reader-e2e-password";
/// Account argument of the transports; the network transports ignore it
/// (the bearer token decides).
const ACCOUNT: &str = "alice";

// ── service ──────────────────────────────────────────────────────────────────

struct Service {
    rt: tokio::runtime::Runtime,
    handle: Option<ServerHandle>,
    /// Holds the reading client's directory; dropped after the server.
    dir: TempDir,
}

impl Service {
    /// Start the service; with `reader` it gets a reading client
    /// (`SFS_READER_PATH`) in a fresh directory.
    fn start(reader: bool, ring: RingConfig) -> Self {
        Self::start_in(TempDir::new().expect("tempdir"), reader, ring, DEFAULT_READER_BYTES)
    }

    /// [`start`](Self::start) with the reading client at [`reader_path`] in
    /// `dir` (which may hold one already).
    fn start_in(dir: TempDir, reader: bool, ring: RingConfig, bytes_per_account: u64) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (cert_der, key_der) = gen_cert();
        let runtime = RuntimeOptions {
            ring,
            reader: reader.then(|| ReaderConfig {
                path: reader_path(&dir),
                at_rest: AtRest::None,
                bytes_per_account,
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

    fn with_reader() -> Self {
        Self::start(true, RingConfig::default())
    }

    fn without_reader() -> Self {
        Self::start(false, RingConfig::default())
    }

    fn base(&self) -> String {
        self.handle.as_ref().unwrap().base_url.clone()
    }

    fn cert(&self) -> Vec<u8> {
        self.handle.as_ref().unwrap().cert_der.clone()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(h) = self.handle.take() {
            self.rt.block_on(h.shutdown());
        }
    }
}

/// The reading client's directory in `dir`.
fn reader_path(dir: &TempDir) -> PathBuf {
    dir.path().join("reader")
}

fn gen_cert() -> (Vec<u8>, Vec<u8>) {
    let cert =
        rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
            .expect("self-signed cert");
    (cert.cert.der().to_vec(), cert.key_pair.serialize_der())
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
fn account_token(svc: &Service, account: &str) -> String {
    let salt_hex = "beef0042";
    let x = srp::compute_x(salt_hex, account, PASSWORD);
    let verifier = srp::compute_verifier(&x);
    NetTransport::register(&svc.base(), &svc.cert(), account, salt_hex, &verifier, None)
        .expect("register");
    NetTransport::login(&svc.base(), &svc.cert(), account, PASSWORD)
        .expect("login")
        .token()
        .to_owned()
}

fn ch_url(svc: &Service, id: &[u8; 32], op: &str) -> String {
    format!("{}/v1/ch/{}/{op}", svc.base(), hex::encode(id))
}

/// One request; `bearer` `None` sends no `Authorization`.
fn send(
    svc: &Service,
    method: reqwest::Method,
    url: &str,
    bearer: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let c = client(&svc.cert());
    let mut req = c.request(method, url).body(body);
    if let Some(b) = bearer {
        req = req.bearer_auth(b);
    }
    let resp = req.send().expect("send");
    let status = resp.status();
    (status, resp.bytes().expect("body").to_vec())
}

/// Join `keys`' channel for the account of `account_token` (register,
/// challenge, auth) and return the channel token.  Aufgabe 6 may replace
/// this with `RelayConnection::join`.
fn join_channel(svc: &Service, account_token: &str, keys: &ChannelKeys) -> String {
    let (status, _) = send(
        svc,
        reqwest::Method::POST,
        &ch_url(svc, &keys.id, "register"),
        Some(account_token),
        keys.secret.to_vec(),
    );
    assert_eq!(status, StatusCode::OK, "register");
    let (status, nonce) = send(
        svc,
        reqwest::Method::POST,
        &ch_url(svc, &keys.id, "challenge"),
        Some(account_token),
        Vec::new(),
    );
    assert_eq!(status, StatusCode::OK, "challenge");
    let nonce: [u8; 32] = nonce.try_into().expect("32-byte nonce");
    let mut body = nonce.to_vec();
    body.extend_from_slice(&channel_response(&keys.secret, &nonce));
    let (status, token) = send(
        svc,
        reqwest::Method::POST,
        &ch_url(svc, &keys.id, "auth"),
        Some(account_token),
        body,
    );
    assert_eq!(status, StatusCode::OK, "auth");
    String::from_utf8(token).expect("hex channel token")
}

/// The channel of a synthetic root key `[seed; 32]`.
fn synthetic(seed: u8) -> ChannelKeys {
    ChannelKeys::derive(&[seed; 32], 0)
}

/// `PUT /v1/reader` with `body`; returns the status.
fn put_reader(svc: &Service, account_token: Option<&str>, body: Vec<u8>) -> StatusCode {
    let url = format!("{}/v1/reader", svc.base());
    send(svc, reqwest::Method::PUT, &url, account_token, body).0
}

/// `GET /v1/reader`.
fn get_reader(svc: &Service, account_token: Option<&str>) -> (StatusCode, Vec<u8>) {
    let url = format!("{}/v1/reader", svc.base());
    send(svc, reqwest::Method::GET, &url, account_token, Vec::new())
}

/// The id of the copy the reading client keeps; `None` while it is off.
fn reader_id(svc: &Service, account_token: &str) -> Option<[u8; 16]> {
    let (status, body) = get_reader(svc, Some(account_token));
    assert_eq!(status, StatusCode::OK);
    match body.as_slice() {
        [0] => None,
        [1, id @ ..] => Some(id.try_into().expect("16-byte id")),
        other => panic!("GET /v1/reader: {other:?}"),
    }
}

/// The directory of that copy.
fn copy_dir(svc: &Service, id: &[u8; 16]) -> PathBuf {
    reader_path(&svc.dir).join(hex::encode(id))
}

fn switch_reader(svc: &Service, account_token: &str, on: bool) {
    assert_eq!(
        put_reader(svc, Some(account_token), vec![u8::from(on)]),
        StatusCode::OK,
        "PUT /v1/reader {on}"
    );
}

fn post_entry(svc: &Service, channel_token: &str, id: &[u8; 32], entry: &RingEntry) -> StatusCode {
    send(
        svc,
        reqwest::Method::POST,
        &ch_url(svc, id, "ring"),
        Some(channel_token),
        encode_entry(entry),
    )
    .0
}

/// All entries the ring of `id` holds, decoded.
fn ring_entries(svc: &Service, channel_token: &str, id: &[u8; 32]) -> Vec<RingEntry> {
    let (status, body) = send(
        svc,
        reqwest::Method::GET,
        &format!("{}?from=1", ch_url(svc, id, "ring")),
        Some(channel_token),
        Vec::new(),
    );
    assert_eq!(status, StatusCode::OK, "ring read");
    let RingRead::Entries { entries, .. } = decode_entries_response(&body).expect("ring answer")
    else {
        panic!("a 200 read carries entries")
    };
    entries
        .iter()
        .map(|(_, e)| decode_entry(e).expect("ring entry"))
        .collect()
}

fn store(svc: &Service, channel_token: &str, id: &[u8; 32]) -> NetTransport {
    NetTransport::channel_store(&svc.base(), &svc.cert(), channel_token, id)
        .expect("channel_store")
}

// ── engine helpers ───────────────────────────────────────────────────────────

/// A fresh container replica at `dir/<name>` with host alias `alias`.  All
/// replicas created this way share the default root key, hence one channel.
fn replica(dir: &TempDir, name: &str, alias: u16) -> Engine {
    let mut e = Engine::create(&dir.path().join(name)).expect("create engine");
    e.set_local_alias(alias);
    e
}

/// Write the test files into `e`; returns them as `(path, content)`.
fn write_files(e: &mut Engine) -> Vec<(&'static str, Vec<u8>)> {
    let files: Vec<(&'static str, Vec<u8>)> = vec![
        ("/x", (0..300_000u32).map(|i| (i % 251) as u8).collect()),
        ("/y", b"small file y".to_vec()),
    ];
    for (path, data) in &files {
        e.create_unit(path).expect("create_unit");
        e.write(path, 0, data).expect("write");
    }
    files
}

/// Kind-1 entries of the units of `e` a sync push sends, with the record
/// projection and the framed blocks it sends, keyed by the unit's path.
fn change_entries(e: &mut Engine) -> Vec<(Vec<u8>, RingEntry)> {
    let mut mem = LocalTransport::new();
    SyncEngine::sync(e, &mut mem, ACCOUNT).expect("sync into memory");
    e.sync_manifest()
        .expect("manifest")
        .into_iter()
        .filter_map(|unit| {
            let mut records = mem.get_records(ACCOUNT, unit.uuid).expect("records");
            if records.is_empty() {
                // Not pushed (nothing the transport lacks).
                return None;
            }
            assert_eq!(records.len(), 1, "one record per unit");
            let keys: Vec<_> = unit
                .frag_versions
                .iter()
                .enumerate()
                .filter(|(_, &v)| v != 0)
                .map(|(f, &v)| (unit.uuid, f as u32, v))
                .collect();
            let blocks = mem
                .get_blocks(ACCOUNT, &keys)
                .expect("blocks")
                .into_iter()
                .zip(&keys)
                .map(|(b, &(_, f, v))| (f, v, b.expect("pushed block")))
                .collect();
            let entry = RingEntry {
                kind: EntryKind::Change,
                client_id: [0xA1; 16],
                body: EntryBody::Change {
                    uuid: unit.uuid,
                    vv: unit.vv,
                    projection: records.remove(0),
                    blocks,
                },
            };
            Some((unit.key, entry))
        })
        .collect()
}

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

fn writer_set_entry(blob: Vec<u8>) -> RingEntry {
    RingEntry {
        kind: EntryKind::WriterSet,
        client_id: [0xB2; 16],
        body: EntryBody::WriterSet(blob),
    }
}

/// A grant v3 for `grantee` signed by the owner of `writer_set(owner, ..)`
/// (its signing key `keypair_from_seed(&[owner; 32])`).
fn owner_grant(owner: u8, grantee: &[u8; 32]) -> Vec<u8> {
    seal_key_grant_v3(&[0x6B; 32], 0, &[0x1E; 32], grantee, &keypair_from_seed(&[owner; 32]).1)
}

/// A grant v3 for `grantee` signed by a key that owns nothing here.
fn foreign_grant(grantee: &[u8; 32]) -> Vec<u8> {
    owner_grant(0x5E, grantee)
}

fn grant_entry(grantee: [u8; 32], blob: &[u8]) -> RingEntry {
    RingEntry {
        kind: EntryKind::Grant,
        client_id: [0xB3; 16],
        body: EntryBody::Grant {
            grantee,
            blob: blob.to_vec(),
        },
    }
}

// ── tests ────────────────────────────────────────────────────────────────────

/// Every kind posted with the reading client on lands in its store: kind 1
/// with record, blocks and VV, kind 2 with record and VV (blocks over the
/// store routes), kind 3 and 4 as blobs.  The ring holds the entries too, and
/// a second replica syncs the whole content from the store.
#[test]
fn reader_ingests_entries() {
    let svc = Service::with_reader();
    let acct = account_token(&svc, "alice");
    switch_reader(&svc, &acct, true);

    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let files = write_files(&mut a);
    let keys = a.channel_keys().expect("channel keys");
    assert_eq!(keys.id, b.channel_keys().unwrap().id, "one container, one channel");
    let tok_a = join_channel(&svc, &acct, &keys);
    let tok_b = join_channel(&svc, &acct, &keys);
    let mut store_a = store(&svc, &tok_a, &keys.id);

    // `/y` goes direct: its blocks over the store routes first, then kind 2.
    let keyed = change_entries(&mut a);
    for (path, _) in &files {
        assert!(keyed.iter().any(|(key, _)| key == path.as_bytes()), "{path} has an entry");
    }
    let mut posted = Vec::new();
    for (key, mut entry) in keyed {
        if key == b"/y" {
            entry.kind = EntryKind::ChangeDirect;
            let EntryBody::Change { uuid, blocks, .. } = &mut entry.body else {
                unreachable!()
            };
            let direct: Vec<_> = blocks.drain(..).map(|(f, v, b)| (*uuid, f, v, b)).collect();
            assert!(!direct.is_empty(), "/y has a block");
            store_a.put_blocks(ACCOUNT, direct).expect("put_blocks");
        }
        assert_eq!(post_entry(&svc, &tok_a, &keys.id, &entry), StatusCode::OK);
        posted.push(entry);
    }
    assert!(posted.iter().any(|e| e.kind == EntryKind::ChangeDirect));

    for entry in &posted {
        let EntryBody::Change { uuid, vv, projection, blocks } = &entry.body else {
            unreachable!()
        };
        assert_eq!(store_a.get_records(ACCOUNT, *uuid).unwrap(), vec![projection.clone()]);
        assert_eq!(&store_a.have(ACCOUNT, *uuid).unwrap(), vv, "the VV is set");
        for (frag, version, framed) in blocks {
            assert_eq!(&store_a.get_block(ACCOUNT, *uuid, *frag, *version).unwrap(), framed);
        }
    }
    assert_eq!(ring_entries(&svc, &tok_a, &keys.id), posted, "the ring holds them too");

    // A second replica takes the whole content from the store.
    let mut store_b = store(&svc, &tok_b, &keys.id);
    let report = SyncEngine::sync(&mut b, &mut store_b, ACCOUNT).expect("B syncs");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    for (path, data) in &files {
        assert_eq!(&b.read(path).expect("B reads"), data, "{path}");
    }

    // Kinds 3 and 4, on a channel of their own.
    let other = synthetic(0x33);
    let tok = join_channel(&svc, &acct, &other);
    let ws = writer_set(0x42, 1);
    let grantee = [0x77; 32];
    let grant = owner_grant(0x42, &grantee);
    assert_eq!(post_entry(&svc, &tok, &other.id, &writer_set_entry(ws.clone())), StatusCode::OK);
    assert_eq!(post_entry(&svc, &tok, &other.id, &grant_entry(grantee, &grant)), StatusCode::OK);
    let s = store(&svc, &tok, &other.id);
    assert_eq!(s.get_writer_set(ACCOUNT).unwrap(), Some(ws));
    assert_eq!(s.get_key_grant(ACCOUNT, &grantee).unwrap(), Some(grant));
    assert_eq!(s.get_key_grant(ACCOUNT, &[0x78; 32]).unwrap(), None);
    // The channels' data do not mix.
    assert!(s.list_records(ACCOUNT).unwrap().is_empty());
    assert_eq!(store_a.get_writer_set(ACCOUNT).unwrap(), None);
}

/// The store routes take only a channel token of their own channel, of a
/// channel that still exists.
#[test]
fn store_routes_need_channel_token() {
    let svc = Service::start(
        true,
        RingConfig {
            channels_per_account: 2,
            ..RingConfig::default()
        },
    );
    let acct = account_token(&svc, "alice");
    switch_reader(&svc, &acct, true);
    let (k1, k2) = (synthetic(0x51), synthetic(0x52));
    let tok1 = join_channel(&svc, &acct, &k1);
    let tok2 = join_channel(&svc, &acct, &k2);
    let records1 = ch_url(&svc, &k1.id, "store/records");
    let records2 = ch_url(&svc, &k2.id, "store/records");
    let get = |url: &str, bearer: Option<&str>| send(&svc, reqwest::Method::GET, url, bearer, Vec::new()).0;

    assert_eq!(get(&records2, Some(&tok2)), StatusCode::OK);
    assert_eq!(get(&records1, None), StatusCode::UNAUTHORIZED, "no token");
    assert_eq!(get(&records1, Some(&acct)), StatusCode::UNAUTHORIZED, "account token");
    assert_eq!(get(&records1, Some(&tok2)), StatusCode::UNAUTHORIZED, "token of another channel");
    assert_eq!(get(&records1, Some(&"0".repeat(64))), StatusCode::UNAUTHORIZED, "unknown token");
    assert_eq!(get(&records1, Some(&tok1)), StatusCode::OK);
    // A write needs the token as well.
    let (status, _) = send(
        &svc,
        reqwest::Method::PUT,
        &ch_url(&svc, &k1.id, &format!("store/block/{}/0/1", hex::encode([1u8; 16]))),
        Some(&tok2),
        b"block".to_vec(),
    );
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Over the transport: the wrong token is an error, not an empty store.
    let wrong = store(&svc, &tok2, &k1.id);
    assert!(matches!(wrong.list_records(ACCOUNT), Err(SyncError::Io(_))));
    assert_eq!(store(&svc, &tok1, &k1.id).list_records(ACCOUNT).unwrap(), Vec::<[u8; 16]>::new());

    // A third channel pushes out the least recently used one (k2); its
    // token opens nothing any more.
    let k3 = synthetic(0x53);
    join_channel(&svc, &acct, &k3);
    assert_eq!(get(&records2, Some(&tok2)), StatusCode::UNAUTHORIZED, "channel removed");
    assert_eq!(get(&records1, Some(&tok1)), StatusCode::OK);
}

/// With the reading client off the store routes answer 404 and the ring
/// takes entries without it; switched on, it takes only what comes after.
/// Without `SFS_READER_PATH` the store routes answer 404 as well.
#[test]
fn reader_off_store_routes_404() {
    let svc = Service::with_reader();
    let acct = account_token(&svc, "alice");
    let keys = synthetic(0x61);
    let tok = join_channel(&svc, &acct, &keys);
    let records = ch_url(&svc, &keys.id, "store/records");

    assert_eq!(get_reader(&svc, Some(&acct)), (StatusCode::OK, vec![0]), "off by default");
    assert_eq!(send(&svc, reqwest::Method::GET, &records, Some(&tok), Vec::new()).0, StatusCode::NOT_FOUND);
    assert!(matches!(store(&svc, &tok, &keys.id).list_records(ACCOUNT), Err(SyncError::NotFound)));
    let before = grant_entry([0x01; 32], b"before");
    assert_eq!(post_entry(&svc, &tok, &keys.id, &before), StatusCode::OK);

    switch_reader(&svc, &acct, true);
    let first = reader_id(&svc, &acct).expect("on");
    let s = store(&svc, &tok, &keys.id);
    assert_eq!(s.get_key_grant(ACCOUNT, &[0x01; 32]).unwrap(), None, "posted while off");
    // The Writer-Set first: the reading client takes only a grant its owner
    // signed.
    let ws = writer_set_entry(writer_set(0x42, 1));
    assert_eq!(post_entry(&svc, &tok, &keys.id, &ws), StatusCode::OK);
    let after_blob = owner_grant(0x42, &[0x02; 32]);
    let after = grant_entry([0x02; 32], &after_blob);
    assert_eq!(post_entry(&svc, &tok, &keys.id, &after), StatusCode::OK);
    assert_eq!(s.get_key_grant(ACCOUNT, &[0x02; 32]).unwrap(), Some(after_blob));
    assert_eq!(ring_entries(&svc, &tok, &keys.id), vec![before, ws, after]);

    // Off again: the copy is gone, 404, the ring goes on.
    assert!(copy_dir(&svc, &first).read_dir().unwrap().next().is_some());
    switch_reader(&svc, &acct, false);
    assert!(!copy_dir(&svc, &first).exists(), "deleted with the switch");
    assert_eq!(send(&svc, reqwest::Method::GET, &records, Some(&tok), Vec::new()).0, StatusCode::NOT_FOUND);
    assert_eq!(post_entry(&svc, &tok, &keys.id, &grant_entry([0x03; 32], b"off")), StatusCode::OK);
    // On once more: another copy, empty.
    switch_reader(&svc, &acct, true);
    assert_ne!(reader_id(&svc, &acct).expect("on"), first);
    assert_eq!(s.get_key_grant(ACCOUNT, &[0x02; 32]).unwrap(), None);
    assert_eq!(s.get_writer_set(ACCOUNT).unwrap(), None);

    // Without SFS_READER_PATH.
    let plain = Service::without_reader();
    let acct = account_token(&plain, "alice");
    let tok = join_channel(&plain, &acct, &keys);
    let records = ch_url(&plain, &keys.id, "store/records");
    assert_eq!(send(&plain, reqwest::Method::GET, &records, Some(&tok), Vec::new()).0, StatusCode::NOT_FOUND);
    assert_eq!(post_entry(&plain, &tok, &keys.id, &grant_entry([0x04; 32], b"x")), StatusCode::OK);
}

/// `PUT /v1/reader` / `GET /v1/reader`: 501 without `SFS_READER_PATH`
/// (after the token check); with it, the body is one byte 0 or 1, and the
/// answer 0, or 1 and the id of the copy, which stays while it is on.
#[test]
fn reader_route_501_without_path() {
    let plain = Service::without_reader();
    let acct = account_token(&plain, "alice");
    assert_eq!(put_reader(&plain, Some(&acct), vec![1]), StatusCode::NOT_IMPLEMENTED);
    assert_eq!(get_reader(&plain, Some(&acct)).0, StatusCode::NOT_IMPLEMENTED);
    assert_eq!(put_reader(&plain, None, vec![1]), StatusCode::UNAUTHORIZED);
    assert_eq!(get_reader(&plain, None).0, StatusCode::UNAUTHORIZED);

    let svc = Service::with_reader();
    let acct = account_token(&svc, "alice");
    assert_eq!(put_reader(&svc, None, vec![1]), StatusCode::UNAUTHORIZED);
    assert_eq!(put_reader(&svc, Some(&"0".repeat(64)), vec![1]), StatusCode::UNAUTHORIZED);
    for bad in [vec![], vec![2], vec![1, 0], b"1".to_vec()] {
        assert_eq!(put_reader(&svc, Some(&acct), bad.clone()), StatusCode::BAD_REQUEST, "{bad:?}");
    }
    assert_eq!(get_reader(&svc, Some(&acct)), (StatusCode::OK, vec![0]));
    assert_eq!(put_reader(&svc, Some(&acct), vec![1]), StatusCode::OK);
    let id = reader_id(&svc, &acct).expect("on");
    assert_eq!(put_reader(&svc, Some(&acct), vec![1]), StatusCode::OK);
    assert_eq!(reader_id(&svc, &acct), Some(id), "still on");
    // Per account.
    let bob = account_token(&svc, "bob");
    assert_eq!(get_reader(&svc, Some(&bob)), (StatusCode::OK, vec![0]));
    assert_eq!(put_reader(&svc, Some(&acct), vec![0]), StatusCode::OK);
    assert_eq!(get_reader(&svc, Some(&acct)), (StatusCode::OK, vec![0]));
}

/// A Writer-Set the reading client's downgrade guard refuses answers 409
/// and does not go into the ring; with the reading client off, the relay
/// alone does not look at it.
#[test]
fn rejected_writer_set_is_409_and_not_in_ring() {
    let svc = Service::with_reader();
    let acct = account_token(&svc, "alice");
    switch_reader(&svc, &acct, true);
    let keys = synthetic(0x44);
    let tok = join_channel(&svc, &acct, &keys);

    let current = writer_set_entry(writer_set(0x42, 2));
    assert_eq!(post_entry(&svc, &tok, &keys.id, &current), StatusCode::OK);
    let older = writer_set_entry(writer_set(0x42, 1));
    assert_eq!(post_entry(&svc, &tok, &keys.id, &older), StatusCode::CONFLICT, "downgrade");
    assert_eq!(
        post_entry(&svc, &tok, &keys.id, &writer_set_entry(writer_set(0x43, 9))),
        StatusCode::CONFLICT,
        "other owner"
    );
    assert_eq!(
        post_entry(&svc, &tok, &keys.id, &writer_set_entry(b"no writer set".to_vec())),
        StatusCode::CONFLICT,
        "unsigned blob"
    );
    assert_eq!(ring_entries(&svc, &tok, &keys.id), vec![current.clone()]);
    let EntryBody::WriterSet(blob) = &current.body else { unreachable!() };
    assert_eq!(store(&svc, &tok, &keys.id).get_writer_set(ACCOUNT).unwrap(), Some(blob.clone()));

    // Reading client off: the relay takes the older set into the ring.
    switch_reader(&svc, &acct, false);
    assert_eq!(post_entry(&svc, &tok, &keys.id, &older), StatusCode::OK);
    assert_eq!(ring_entries(&svc, &tok, &keys.id), vec![current, older]);
}

/// Review focus 5: client A writes, the ring runs, the reading client is
/// off.  Then the reading client is switched on, A runs F7 against it, and
/// B runs F7 against it: B reads the same content as A.
#[test]
fn late_reader_is_filled_by_f7() {
    let svc = Service::with_reader();
    let acct = account_token(&svc, "alice");

    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let files = write_files(&mut a);
    let keys = a.channel_keys().expect("channel keys");
    let tok_a = join_channel(&svc, &acct, &keys);
    let tok_b = join_channel(&svc, &acct, &b.channel_keys().expect("channel keys"));

    // The ring runs while the reading client is off.
    let keyed = change_entries(&mut a);
    let file_uuids: Vec<[u8; 16]> = keyed
        .iter()
        .filter(|(key, _)| files.iter().any(|(path, _)| path.as_bytes() == key.as_slice()))
        .map(|(_, e)| match &e.body {
            EntryBody::Change { uuid, .. } => *uuid,
            _ => unreachable!(),
        })
        .collect();
    assert_eq!(file_uuids.len(), files.len());
    let entries: Vec<RingEntry> = keyed.into_iter().map(|(_, e)| e).collect();
    for entry in &entries {
        assert_eq!(post_entry(&svc, &tok_a, &keys.id, entry), StatusCode::OK);
    }
    assert_eq!(ring_entries(&svc, &tok_b, &keys.id), entries);
    let mut store_a = store(&svc, &tok_a, &keys.id);
    assert!(matches!(store_a.list_records(ACCOUNT), Err(SyncError::NotFound)), "off: 404");

    // Switched on late, the reading client holds nothing of the ring.
    switch_reader(&svc, &acct, true);
    let mut store_b = store(&svc, &tok_b, &keys.id);
    assert!(store_b.list_records(ACCOUNT).unwrap().is_empty());

    // Before A's F7 the ring goes on; the kind-1 entry of one file,
    // with all its blocks, is taken in now.
    let file_entry = entries
        .iter()
        .find(|e| matches!(&e.body, EntryBody::Change { uuid, .. } if *uuid == file_uuids[0]))
        .expect("entry of a file")
        .clone();
    assert_eq!(file_entry.kind, EntryKind::Change);
    assert_eq!(post_entry(&svc, &tok_a, &keys.id, &file_entry), StatusCode::OK);
    assert_eq!(store_b.list_records(ACCOUNT).unwrap(), vec![file_uuids[0]]);

    // F7 of A fills it; F7 of B takes the whole content.
    let report = SyncEngine::sync(&mut a, &mut store_a, ACCOUNT).expect("A: F7");
    assert!(report.skipped.is_empty(), "A: {:?}", report.skipped);
    let listed = store_b.list_records(ACCOUNT).unwrap();
    for uuid in &file_uuids {
        assert!(listed.contains(uuid), "A's F7 put {uuid:02x?} into the reading client");
    }
    let report = SyncEngine::sync(&mut b, &mut store_b, ACCOUNT).expect("B: F7");
    assert!(report.skipped.is_empty(), "B: {:?}", report.skipped);
    for (path, data) in &files {
        assert_eq!(&a.read(path).expect("A reads"), data, "{path}");
        assert_eq!(b.read(path).expect("B reads"), a.read(path).unwrap(), "{path}");
    }
}

/// Two accounts register the same channel id, each with its own
/// secret, and switch their reading clients on.  What A posts is not seen
/// over B's store routes, and B's own Writer-Set does not stop A's.
#[test]
fn same_id_two_accounts_isolated() {
    let svc = Service::with_reader();
    let alice = account_token(&svc, "alice");
    let bob = account_token(&svc, "bob");
    switch_reader(&svc, &alice, true);
    switch_reader(&svc, &bob, true);
    let ka = synthetic(0x81);
    let kb = ChannelKeys {
        id: ka.id,
        secret: [0x99; 32],
        replica_seed: [0; 32],
        key_epoch: 0,
    };
    assert_ne!(ka.secret, kb.secret);
    let tok_a = join_channel(&svc, &alice, &ka);
    let tok_b = join_channel(&svc, &bob, &kb);

    let uuid = [0x11; 16];
    let mut vv = VersionVector::new();
    vv.bump(1).unwrap();
    let change = RingEntry {
        kind: EntryKind::Change,
        client_id: [0xA1; 16],
        body: EntryBody::Change {
            uuid,
            vv: vv.clone(),
            projection: b"alice projection".to_vec(),
            blocks: vec![(0, 1, b"alice block".to_vec())],
        },
    };
    assert_eq!(post_entry(&svc, &tok_a, &ka.id, &change), StatusCode::OK);
    let ws_a1 = writer_set(0x42, 1);
    assert_eq!(post_entry(&svc, &tok_a, &ka.id, &writer_set_entry(ws_a1.clone())), StatusCode::OK);

    let store_a = store(&svc, &tok_a, &ka.id);
    let mut store_b = store(&svc, &tok_b, &kb.id);
    assert_eq!(store_a.list_records(ACCOUNT).unwrap(), vec![uuid]);
    assert_eq!(store_a.get_writer_set(ACCOUNT).unwrap(), Some(ws_a1));

    // B sees no unit and no Writer-Set of A.
    assert!(store_b.list_records(ACCOUNT).unwrap().is_empty());
    assert!(store_b.list_units(ACCOUNT).unwrap().is_empty());
    assert!(store_b.get_records(ACCOUNT, uuid).unwrap().is_empty());
    assert!(matches!(store_b.have(ACCOUNT, uuid), Err(SyncError::NotFound)));
    assert!(matches!(store_b.get_block(ACCOUNT, uuid, 0, 1), Err(SyncError::NotFound)));
    assert_eq!(store_b.get_writer_set(ACCOUNT).unwrap(), None);

    // B keeps a Writer-Set of another owner; A goes on with its own.
    let ws_b = writer_set(0x55, 0);
    store_b.put_writer_set(ACCOUNT, ws_b.clone()).expect("B's own Writer-Set");
    let ws_a2 = writer_set(0x42, 2);
    assert_eq!(post_entry(&svc, &tok_a, &ka.id, &writer_set_entry(ws_a2.clone())), StatusCode::OK);
    assert_eq!(store_a.get_writer_set(ACCOUNT).unwrap(), Some(ws_a2));
    assert_eq!(store_b.get_writer_set(ACCOUNT).unwrap(), Some(ws_b));
    // B's ring holds nothing of A's either.
    assert!(ring_entries(&svc, &tok_b, &kb.id).is_empty());
}

/// B holds a unit in an older version; the reading client takes in
/// a newer one (kind 1 with all blocks); B's F7 against the reading client
/// brings the newer version.  Without the VV of the ingest, `have` would
/// answer 404 and B's older VV would dominate it: no pull.
#[test]
fn reader_vv_lets_older_client_pull_newer() {
    let svc = Service::with_reader();
    let acct = account_token(&svc, "alice");
    switch_reader(&svc, &acct, true);

    let dir = TempDir::new().unwrap();
    let mut a = replica(&dir, "a.sfs", 1);
    let mut b = replica(&dir, "b.sfs", 2);
    let old: Vec<u8> = (0..200_000u32).map(|i| (i % 241) as u8).collect();
    a.create_unit("/x").unwrap();
    a.write("/x", 0, &old).unwrap();
    // B gets the older version outside the relay.
    let mut side = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut side, ACCOUNT).expect("A to side");
    SyncEngine::sync(&mut b, &mut side, ACCOUNT).expect("B from side");
    assert_eq!(b.read("/x").unwrap(), old);

    // A writes a newer version; its kind-1 entry goes through the ring.
    a.write("/x", 100_000, &[0xEE; 5_000]).unwrap();
    let new = a.read("/x").unwrap();
    assert_ne!(new, old);
    let keys = a.channel_keys().expect("channel keys");
    let tok_a = join_channel(&svc, &acct, &keys);
    let tok_b = join_channel(&svc, &acct, &b.channel_keys().expect("channel keys"));
    let (_, entry) = change_entries(&mut a)
        .into_iter()
        .find(|(key, _)| key == b"/x")
        .expect("entry of /x");
    assert_eq!(post_entry(&svc, &tok_a, &keys.id, &entry), StatusCode::OK);
    let EntryBody::Change { uuid, vv, .. } = &entry.body else { unreachable!() };
    let mut store_b = store(&svc, &tok_b, &keys.id);
    assert_eq!(&store_b.have(ACCOUNT, *uuid).unwrap(), vv, "the ingest set the VV");

    let report = SyncEngine::sync(&mut b, &mut store_b, ACCOUNT).expect("B: F7");
    assert!(report.skipped.is_empty(), "{:?}", report.skipped);
    assert_eq!(b.read("/x").unwrap(), new);
}

/// An ingest failure other than a refused Writer-Set is 500, and the
/// entry does not go into the ring.  The trigger is a stored Writer-Set
/// under the reading client's key that does not open (written into the
/// channel's store before its first entry).
#[test]
fn ingest_failure_is_500_and_not_in_ring() {
    let keys = synthetic(0x71);
    let svc = Service::with_reader();
    let acct = account_token(&svc, "alice");
    switch_reader(&svc, &acct, true);
    {
        // The value framing of the server's containers: `u32 LE len | payload`.
        let account_key = reader_account_key("alice", &keys.id);
        let dir = copy_dir(&svc, &reader_id(&svc, &acct).expect("on"));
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
    let tok = join_channel(&svc, &acct, &keys);

    let entry = writer_set_entry(writer_set(0x42, 1));
    assert_eq!(post_entry(&svc, &tok, &keys.id, &entry), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(ring_entries(&svc, &tok, &keys.id).is_empty(), "nothing in the ring");
    // Other kinds still go through (a change; a grant is checked against the
    // stored Writer-Set and fails with it).
    let mut vv = VersionVector::new();
    vv.bump(7).unwrap();
    let direct = RingEntry {
        kind: EntryKind::ChangeDirect,
        client_id: [0xA1; 16],
        body: EntryBody::Change { uuid: [0x42; 16], vv, projection: b"projection".to_vec(), blocks: Vec::new() },
    };
    assert_eq!(post_entry(&svc, &tok, &keys.id, &direct), StatusCode::OK);
    assert_eq!(ring_entries(&svc, &tok, &keys.id), vec![direct.clone()]);
    assert_eq!(
        post_entry(&svc, &tok, &keys.id, &grant_entry([0x05; 32], &owner_grant(0x42, &[0x05; 32]))),
        StatusCode::INTERNAL_SERVER_ERROR,
        "a grant needs the stored Writer-Set"
    );
    assert_eq!(ring_entries(&svc, &tok, &keys.id), vec![direct], "the refused grant is not in the ring");
}

/// Grant v3: the reading client takes a key grant only when the
/// owner of the stored Writer-Set signed it for the grantee it is posted
/// for, over kind 4 and over the store route `PUT …/store/keygrant/<hex>`.
/// Without a stored Writer-Set, and with another signer, another owner, a
/// grant re-addressed to another grantee, or bytes that are no grant v3, the
/// answer is 409: nothing is stored, and a refused kind 4 is not in the
/// ring.  The owner's grant is taken both ways.
#[test]
fn reader_refuses_unsigned_grant() {
    let svc = Service::with_reader();
    let acct = account_token(&svc, "alice");
    switch_reader(&svc, &acct, true);
    let keys = synthetic(0x46);
    let tok = join_channel(&svc, &acct, &keys);
    let (g1, g2) = ([0x21u8; 32], [0x22u8; 32]);
    let route = |grantee: &[u8; 32], blob: Vec<u8>| {
        let url = ch_url(&svc, &keys.id, &format!("store/keygrant/{}", hex::encode(grantee)));
        send(&svc, reqwest::Method::PUT, &url, Some(&tok), blob).0
    };
    let s = store(&svc, &tok, &keys.id);
    let owner_g1 = owner_grant(0x42, &g1);

    // No Writer-Set stored: even the owner's grant is refused.
    assert_eq!(
        post_entry(&svc, &tok, &keys.id, &grant_entry(g1, &owner_g1)),
        StatusCode::CONFLICT,
        "kind 4 without Writer-Set"
    );
    assert_eq!(route(&g1, owner_g1.clone()), StatusCode::CONFLICT, "store route without Writer-Set");
    assert_eq!(s.get_key_grant(ACCOUNT, &g1).unwrap(), None);
    assert!(ring_entries(&svc, &tok, &keys.id).is_empty());

    let ws = writer_set_entry(writer_set(0x42, 1));
    assert_eq!(post_entry(&svc, &tok, &keys.id, &ws), StatusCode::OK);
    for (what, blob) in [
        ("another signer", foreign_grant(&g1)),
        ("another owner", owner_grant(0x43, &g1)),
        ("re-addressed", owner_grant(0x42, &g2)),
        ("no grant v3", b"grant blob".to_vec()),
    ] {
        assert_eq!(
            post_entry(&svc, &tok, &keys.id, &grant_entry(g1, &blob)),
            StatusCode::CONFLICT,
            "kind 4, {what}"
        );
        assert_eq!(route(&g1, blob), StatusCode::CONFLICT, "store route, {what}");
    }
    assert_eq!(s.get_key_grant(ACCOUNT, &g1).unwrap(), None, "nothing stored");
    assert_eq!(ring_entries(&svc, &tok, &keys.id), vec![ws.clone()], "no refused grant in the ring");

    // The owner's grants: kind 4 for g1, the store route for g2.
    let kind4 = grant_entry(g1, &owner_g1);
    assert_eq!(post_entry(&svc, &tok, &keys.id, &kind4), StatusCode::OK);
    let owner_g2 = owner_grant(0x42, &g2);
    assert_eq!(route(&g2, owner_g2.clone()), StatusCode::OK);
    assert_eq!(s.get_key_grant(ACCOUNT, &g1).unwrap(), Some(owner_g1));
    assert_eq!(s.get_key_grant(ACCOUNT, &g2).unwrap(), Some(owner_g2));
    assert_eq!(ring_entries(&svc, &tok, &keys.id), vec![ws, kind4]);
}

/// An account that used up `SFS_READER_BYTES`: a post is 507 and stays out of
/// the ring, so is a block over the store route; what is stored can be read.
/// Off and on again there is room, and another account never lacked it.
#[test]
fn full_copy_is_507_and_not_in_ring() {
    let dir = TempDir::new().expect("tempdir");
    let svc = Service::start_in(dir, true, RingConfig::default(), MIN_READER_BYTES);
    let acct = account_token(&svc, "alice");
    switch_reader(&svc, &acct, true);
    let keys = synthetic(0x73);
    let tok = join_channel(&svc, &acct, &keys);
    let put = |tok: &str, frag: u64| {
        let url = ch_url(&svc, &keys.id, &format!("store/block/{}/{frag}/1", hex::encode([1u8; 16])));
        send(&svc, reqwest::Method::PUT, &url, Some(tok), vec![0xAB; 15 << 20]).0
    };
    let taken = (0..10).take_while(|&frag| put(&tok, frag) == StatusCode::OK).count();
    assert!((3..=4).contains(&taken), "{taken} blocks of 15 MiB in 64 MiB");
    assert_eq!(put(&tok, 9), StatusCode::INSUFFICIENT_STORAGE);

    let mut vv = VersionVector::new();
    vv.bump(7).unwrap();
    let entry = RingEntry {
        kind: EntryKind::Change,
        client_id: [0xA1; 16],
        body: EntryBody::Change {
            uuid: [0x42; 16],
            vv,
            projection: b"projection".to_vec(),
            blocks: vec![(0, 1, vec![0xCD; 15 << 20])],
        },
    };
    assert_eq!(post_entry(&svc, &tok, &keys.id, &entry), StatusCode::INSUFFICIENT_STORAGE);
    assert!(ring_entries(&svc, &tok, &keys.id).is_empty(), "not in the ring");
    let s = store(&svc, &tok, &keys.id);
    assert_eq!(s.get_blocks(ACCOUNT, &[([1; 16], 0, 1)]).unwrap()[0].as_deref(), Some(&[0xAB; 15 << 20][..]));

    let bob = account_token(&svc, "bob");
    switch_reader(&svc, &bob, true);
    assert_eq!(put(&join_channel(&svc, &bob, &keys), 0), StatusCode::OK, "another account");

    switch_reader(&svc, &acct, false);
    switch_reader(&svc, &acct, true);
    assert_eq!(post_entry(&svc, &tok, &keys.id, &entry), StatusCode::OK);
}
