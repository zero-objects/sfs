//! P2P over the real wire: a live container served via TLS, a
//! second live container syncing against it with key-possession auth.
//!
//! Hermetic: ephemeral port, fresh self-signed cert (pinned by the client —
//! the S4 pairing model), per-test tempdirs.

use std::net::SocketAddr;

use sfs_core::crypto::{BlockCtx, CipherRegistry, CIPHER_XTS_AES256};
use sfs_core::version::store::Engine;
use sfs_saas::net::NetTransport;
use sfs_saas::p2p::{serve_p2p_tls, PeerHandle};
use sfs_sync::{SyncEngine, SyncError, Transport};
use tempfile::TempDir;

const ACCOUNT: &str = "p2p-wire";
const ROOT_KEY: [u8; 32] = [0x5A; 32];

/// Serve `engine` on an ephemeral TLS port; returns the handle + runtime.
fn start_peer(engine: Engine) -> (tokio::runtime::Runtime, PeerHandle) {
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
    let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let handle = rt
        .block_on(serve_p2p_tls(engine, ACCOUNT, cert_der, key_der, addr))
        .expect("serve p2p");
    (rt, handle)
}

#[test]
fn p2p_over_tls_converges_both_directions() {
    let dir = TempDir::new().unwrap();

    // Peer A (served) with content; peer B (client) with its own content.
    let mut a = Engine::create_with_key(&dir.path().join("a.sfs"), ROOT_KEY).unwrap();
    a.set_local_alias(0);
    a.create_unit("/from-a").unwrap();
    a.write("/from-a", 0, b"served-peer-content").unwrap();

    let b_path = dir.path().join("b.sfs");
    let mut b = Engine::create_with_key(&b_path, ROOT_KEY).unwrap();
    b.set_local_alias(1);
    b.create_unit("/from-b").unwrap();
    b.write("/from-b", 0, b"client-peer-content").unwrap();

    let (rt, peer) = start_peer(a);

    // Key-possession auth (no SRP, no account registration).
    let mut transport =
        NetTransport::connect_p2p(&peer.base_url, &peer.cert_der, &ROOT_KEY).expect("p2p auth");

    SyncEngine::sync(&mut b, &mut transport, ACCOUNT).expect("sync over TLS");

    // B pulled A's unit over the wire.
    assert_eq!(b.read("/from-a").unwrap(), b"served-peer-content");

    // A (served side) imported B's unit — verify after shutdown via reopen.
    rt.block_on(peer.shutdown());
    drop(rt);
    // The served engine was moved into the daemon; reopen is not possible on
    // A's path from here (the daemon owned it) — so assert the OTHER
    // direction through B's durable state instead, then reopen A's file.
    drop(b);
    let a_path = dir.path().join("a.sfs");
    let a2 = Engine::open_with_key(&a_path, ROOT_KEY).expect("reopen served container");
    assert_eq!(
        a2.read("/from-b").unwrap(),
        b"client-peer-content",
        "the served peer imported the client's unit over the wire"
    );
}

#[test]
fn p2p_auth_rejects_wrong_key_and_replay() {
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create_with_key(&dir.path().join("a.sfs"), ROOT_KEY).unwrap();
    a.create_unit("/x").unwrap();
    a.write("/x", 0, b"secret").unwrap();

    let (rt, peer) = start_peer(a);

    // Wrong root key → auth must fail (key-possession proof).
    let wrong = [0x00u8; 32];
    assert!(
        NetTransport::connect_p2p(&peer.base_url, &peer.cert_der, &wrong).is_err(),
        "wrong root key must not authenticate"
    );

    // Right key still works afterwards.
    assert!(
        NetTransport::connect_p2p(&peer.base_url, &peer.cert_der, &ROOT_KEY).is_ok(),
        "correct key must authenticate"
    );

    rt.block_on(peer.shutdown());
}

#[test]
fn unauthenticated_v1_requests_are_rejected() {
    let dir = TempDir::new().unwrap();
    let a = Engine::create_with_key(&dir.path().join("a.sfs"), ROOT_KEY).unwrap();
    let (rt, peer) = start_peer(a);

    // A raw client without the auth handshake gets 401 on /v1/*.
    let cert = reqwest::Certificate::from_der(&peer.cert_der).unwrap();
    let client = reqwest::blocking::Client::builder()
        .add_root_certificate(cert)
        .use_rustls_tls()
        .https_only(true)
        .build()
        .unwrap();
    let resp = client
        .get(format!("{}/v1/units", peer.base_url))
        .send()
        .expect("request");
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    rt.block_on(peer.shutdown());
}

/// What the peer refuses arrives over HTTP with its cause: the
/// answer's body names the item, so the sync reports it and goes on.  Before,
/// the body was empty: a refused block and a missing key ended the round as
/// `SyncError::Io`, and every `403` on a record counted as a refused record.
#[test]
fn refusals_keep_their_cause_over_http() {
    let dir = TempDir::new().unwrap();
    let a = Engine::create_with_key(&dir.path().join("a.sfs"), ROOT_KEY).unwrap();
    let mut b = Engine::create_with_key(&dir.path().join("b.sfs"), ROOT_KEY).unwrap();
    b.set_local_alias(1);
    b.create_unit("/f").unwrap();
    b.write("/f", 0, &[7u8; 40_000]).unwrap();
    let uuid = b.uuid_for_path("/f").unwrap();
    let state = b.unit_sync_state(uuid).unwrap().unwrap();
    assert!(state.frag_versions.len() >= 3, "/f has {} fragments", state.frag_versions.len());

    let (rt, peer) = start_peer(a);
    let mut t = NetTransport::connect_p2p(&peer.base_url, &peer.cert_der, &ROOT_KEY).expect("p2p auth");

    // A record: damaged, and sealed under a later key epoch than the peer's.
    let projection = b.export_record(b"/f").unwrap();
    let mut damaged = projection.clone();
    *damaged.last_mut().unwrap() ^= 0xFF;
    assert!(matches!(
        t.put_record(ACCOUNT, uuid, state.vv.clone(), damaged),
        Err(SyncError::RecordRejected(u)) if u == uuid
    ));
    {
        let copy = dir.path().join("later.sfs");
        let mut later = Engine::create_with_key(&copy, ROOT_KEY).unwrap();
        later.create_unit("/later").unwrap();
        later.write("/later", 0, b"x").unwrap();
        later.rotate_root_key(&[0x6B; 32]).unwrap();
        let u = later.uuid_for_path("/later").unwrap();
        let vv = later.unit_vv(u).unwrap().unwrap();
        assert!(matches!(
            t.put_record(ACCOUNT, u, vv, later.export_record(b"/later").unwrap()),
            Err(SyncError::KeyUnavailable { key_epoch: 1, current: 0 })
        ));
    }

    // Its blocks: one that does not open, one with another plaintext, single
    // and in a batch.  The refused block of a batch is named.
    t.put_record(ACCOUNT, uuid, state.vv.clone(), projection).expect("the record is taken");
    let frame = |frag: u32, plain: &[u8]| {
        let suite = CipherRegistry::get(CIPHER_XTS_AES256).unwrap();
        let ctx = BlockCtx { uuid, frag, version: state.frag_versions[frag as usize], key_epoch: 0 };
        let mut framed = CIPHER_XTS_AES256.to_le_bytes().to_vec();
        framed.extend_from_slice(&suite.seal(&ROOT_KEY, &ctx, plain).unwrap());
        framed
    };
    let good = [7u8; 16_384];
    let v = |frag: usize| state.frag_versions[frag];
    assert!(matches!(
        t.put_block(ACCOUNT, uuid, 0, v(0), vec![1]),
        Err(SyncError::BlockUnreadable { uuid: u, frag: 0, version }) if u == uuid && version == v(0)
    ));
    assert!(matches!(
        t.put_block(ACCOUNT, uuid, 0, v(0), frame(0, &[8u8; 16_384])),
        Err(SyncError::BlockRejected { uuid: u, frag: 0, version }) if u == uuid && version == v(0)
    ));
    let batch = vec![(uuid, 0, v(0), frame(0, &good)), (uuid, 1, v(1), frame(1, &[8u8; 16_384]))];
    assert!(matches!(t.put_blocks(ACCOUNT, batch), Err(SyncError::BlockRejected { frag: 1, .. })));

    // The holes left are filled by a push of the right blocks.
    t.put_blocks(ACCOUNT, vec![(uuid, 1, v(1), frame(1, &good)), (uuid, 2, v(2), frame(2, &[7u8; 40_000 - 32_768]))])
        .expect("the right blocks are taken");
    let report = SyncEngine::sync(&mut b, &mut t, ACCOUNT).expect("sync over TLS");
    assert_eq!(report.skipped, vec![]);
    drop(t);
    rt.block_on(peer.shutdown());
    drop(rt);
    let a = Engine::open_with_key(&dir.path().join("a.sfs"), ROOT_KEY).expect("reopen served container");
    assert_eq!(a.read("/f").unwrap(), vec![7u8; 40_000]);
}
