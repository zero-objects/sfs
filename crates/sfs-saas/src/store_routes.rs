//! Data-route handlers over an [`EngineStore`]: blocks, record frontiers, VVs,
//! units, caps, Writer-Set and key grants.
//!
//! These are the handlers the account-token data routes of the server used
//! before the account/data split, unchanged in behaviour.  [`dispatch_store`]
//! does no authentication and no rate limiting: the caller authenticates the
//! request, resolves the storage key (`account_key`), applies the per-account
//! rate limit, and passes the path from `/v1/…` on.
//!
//! The relay serves them for its reading client under
//! `/v1/ch/<hex64>/store/…` with the storage key derived from the account
//! and the channel id (F-A6, see [`crate::reader::reader_account_key`]).

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode};
use sfs_sync::{SyncError, VersionVector};

use crate::server::{
    apply_block_puts, bin_ok, collect_block_gets, empty_ok, parse_block_path, parse_uuid_path,
    plain_err, sync_err, vv_from_headers, MAX_BODY_BYTES,
};
use crate::store::EngineStore;
use crate::wire;

/// Whether the request changes the store.
pub(crate) fn writes(method: &Method, path: &str) -> bool {
    *method == Method::PUT || path == "/v1/blocks-put"
}

/// Serve one data request against `store` under the storage key `account_key`.
///
/// `path` is the request path from `/v1/…` on (e.g. `/v1/block/<uuid>/0/1`).
/// Returns `(status, headers, body)` like [`crate::server::dispatch`]; an
/// unknown method/path answers 404.
pub(crate) fn dispatch_store(
    store: &mut EngineStore,
    account_key: &str,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    match (method, path) {
        // ── Transport (block, record, vv, units, have) ────────────────────

        // PUT /v1/block/:uuid/:frag/:version
        (&Method::PUT, p) if p.starts_with("/v1/block/") => {
            let Some((uuid, frag, version)) = parse_block_path(p) else {
                return plain_err(StatusCode::BAD_REQUEST, "bad path");
            };
            if body.len() > MAX_BODY_BYTES {
                return plain_err(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
            }
            // `x-sfs-overwrite: 1` selects the SOLE sanctioned same-version
            // overwrite (re-cipher backend refresh); absent → insert-if-absent.
            let overwrite = headers
                .get("x-sfs-overwrite")
                .map(|v| v.as_bytes() == b"1")
                .unwrap_or(false);
            let res = if overwrite {
                store.overwrite_block(account_key, uuid, frag, version, body.to_vec())
            } else {
                store.put_block(account_key, uuid, frag, version, body.to_vec())
            };
            match res {
                Ok(()) => empty_ok(),
                Err(e) => sync_err(e),
            }
        }

        // GET /v1/block/:uuid/:frag/:version
        (&Method::GET, p) if p.starts_with("/v1/block/") => {
            let Some((uuid, frag, version)) = parse_block_path(p) else {
                return plain_err(StatusCode::BAD_REQUEST, "bad path");
            };
            match store.get_block(account_key, uuid, frag, version) {
                Ok(ct) => bin_ok(ct),
                Err(e) => sync_err(e),
            }
        }

        // POST /v1/blocks-put — batched insert-if-absent of many blocks in one
        // request (Transport::put_blocks).  Body: wire::frame_block_puts.
        (&Method::POST, "/v1/blocks-put") => {
            if body.len() > MAX_BODY_BYTES {
                return plain_err(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
            }
            let Some(blocks) = wire::parse_block_puts(&body) else {
                return plain_err(StatusCode::BAD_REQUEST, "bad block batch");
            };
            match apply_block_puts(blocks, |uuid, frag, version, ct| {
                store.put_block(account_key, uuid, frag, version, ct)
            }) {
                Ok(()) => empty_ok(),
                Err(e) => sync_err(e),
            }
        }

        // POST /v1/blocks-get — batched fetch of many blocks in one request
        // (Transport::get_blocks).  Body: wire::frame_block_keys.  Response:
        // wire::frame_blobs, one blob per key in order, EMPTY for a missing
        // block (a framed block always carries a ≥2-byte suite prefix, so an
        // empty blob is an unambiguous "absent" sentinel).
        (&Method::POST, "/v1/blocks-get") => {
            if body.len() > MAX_BODY_BYTES {
                return plain_err(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
            }
            let Some(keys) = wire::parse_block_keys(&body) else {
                return plain_err(StatusCode::BAD_REQUEST, "bad block batch");
            };
            match collect_block_gets(keys, |uuid, frag, version| {
                match store.get_block(account_key, uuid, frag, version) {
                    Ok(ct) => Ok(Some(ct)),
                    Err(SyncError::NotFound) => Ok(None),
                    Err(e) => Err(e),
                }
            }) {
                Ok(blobs) => bin_ok(wire::frame_blobs(&blobs)),
                Err(e) => sync_err(e),
            }
        }

        // PUT /v1/record/:uuid
        (&Method::PUT, p) if p.starts_with("/v1/record/") => {
            let Some(uuid) = parse_uuid_path(p, "/v1/record/") else {
                return plain_err(StatusCode::BAD_REQUEST, "bad uuid");
            };
            let Some(vv) = vv_from_headers(headers) else {
                return plain_err(StatusCode::BAD_REQUEST, "missing/invalid X-Sfs-VV header");
            };
            if body.len() > MAX_BODY_BYTES {
                return plain_err(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
            }

            // The body is an opaque blob; the server does no parsing.
            match store.put_record(account_key, uuid, vv, body.to_vec()) {
                Ok(()) => empty_ok(),
                Err(e) => sync_err(e),
            }
        }

        // GET /v1/records/:uuid
        (&Method::GET, p) if p.starts_with("/v1/records/") => {
            let Some(uuid) = parse_uuid_path(p, "/v1/records/") else {
                return plain_err(StatusCode::BAD_REQUEST, "bad uuid");
            };
            match store.get_records(account_key, uuid) {
                Ok(blobs) => bin_ok(wire::frame_blobs(&blobs)),
                Err(e) => sync_err(e),
            }
        }

        // GET /v1/records  (list)
        (&Method::GET, "/v1/records") => {
            match store.list_records(account_key) {
                Ok(uuids) => bin_ok(wire::frame_uuids(&uuids)),
                Err(e) => sync_err(e),
            }
        }

        // GET /v1/have/:uuid
        (&Method::GET, p) if p.starts_with("/v1/have/") => {
            let Some(uuid) = parse_uuid_path(p, "/v1/have/") else {
                return plain_err(StatusCode::BAD_REQUEST, "bad uuid");
            };
            match store.have(account_key, uuid) {
                Ok(vv) => bin_ok(vv.to_bytes()),
                Err(e) => sync_err(e),
            }
        }

        // PUT /v1/vv/:uuid
        (&Method::PUT, p) if p.starts_with("/v1/vv/") => {
            let Some(uuid) = parse_uuid_path(p, "/v1/vv/") else {
                return plain_err(StatusCode::BAD_REQUEST, "bad uuid");
            };
            let Ok(vv) = VersionVector::from_bytes(&body) else {
                return plain_err(StatusCode::BAD_REQUEST, "bad vv body");
            };
            match store.set_vv(account_key, uuid, vv) {
                Ok(()) => empty_ok(),
                Err(e) => sync_err(e),
            }
        }

        // GET /v1/units
        (&Method::GET, "/v1/units") => {
            match store.list_units(account_key) {
                Ok(units) => bin_ok(wire::frame_units(&units)),
                Err(e) => sync_err(e),
            }
        }

        // ── Capability exchange ───────────────────────────────────────────

        // PUT /v1/caps — publish this peer's ranked CapSet for the account.
        // Body: peer_id (length-prefixed) + ranked-capset framing.
        // The storage key comes from the caller; NEVER from the body.
        (&Method::PUT, "/v1/caps") => {
            let Some(req) = wire::parse_put_caps(&body) else {
                return plain_err(StatusCode::BAD_REQUEST, "malformed caps body");
            };
            match store.put_caps(account_key, &req.peer_id, &req.caps) {
                Ok(()) => empty_ok(),
                Err(e) => sync_err(e),
            }
        }

        // GET /v1/caps — fetch all peers' ranked CapSets for the account.
        // Returns framed list of (peer_id, ranked_caps).
        (&Method::GET, "/v1/caps") => {
            match store.get_caps(account_key) {
                Ok(entries) => bin_ok(wire::frame_caps_list(&entries)),
                Err(e) => sync_err(e),
            }
        }

        // PUT /v1/writerset — store sealed Writer-Set blob for the account.
        (&Method::PUT, "/v1/writerset") => {
            if body.len() > MAX_BODY_BYTES {
                return plain_err(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
            }
            match store.put_writer_set(account_key, body.to_vec()) {
                Ok(()) => empty_ok(),
                Err(e) => sync_err(e),
            }
        }

        // GET /v1/writerset — retrieve sealed Writer-Set blob for the account.
        (&Method::GET, "/v1/writerset") => {
            match store.get_writer_set(account_key) {
                Ok(Some(blob)) => bin_ok(blob),
                Ok(None) => plain_err(StatusCode::NOT_FOUND, ""),
                Err(e) => sync_err(e),
            }
        }

        // PUT /v1/sealed-epoch — u64 LE: no item of the account is sealed
        // under an earlier key epoch.
        (&Method::PUT, "/v1/sealed-epoch") => {
            let Ok(bytes) = <[u8; 8]>::try_from(&body[..]) else {
                return plain_err(StatusCode::BAD_REQUEST, "sealed epoch: 8 bytes expected");
            };
            match store.set_sealed_epoch(account_key, u64::from_le_bytes(bytes)) {
                Ok(()) => empty_ok(),
                Err(e) => sync_err(e),
            }
        }

        // GET /v1/sealed-epoch — u64 LE, 0 when nothing was re-sealed.
        (&Method::GET, "/v1/sealed-epoch") => {
            match store.sealed_epoch(account_key) {
                Ok(e) => bin_ok(e.to_le_bytes().to_vec()),
                Err(e) => sync_err(e),
            }
        }

        // PUT /v1/keygrant/<grantee-hex> — store a sealed key-grant blob
        // addressed to the 32-byte X25519 public key encoded as 64 hex chars.
        (&Method::PUT, p) if p.starts_with("/v1/keygrant/") => {
            let Some(grantee_pub) = parse_grantee_hex(p) else {
                return plain_err(
                    StatusCode::BAD_REQUEST,
                    "bad grantee hex (need 64 hex chars = 32 bytes)",
                );
            };
            if body.len() > MAX_BODY_BYTES {
                return plain_err(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
            }
            match store.put_key_grant(account_key, &grantee_pub, body.to_vec()) {
                Ok(()) => empty_ok(),
                Err(e) => sync_err(e),
            }
        }

        // GET /v1/keygrant/<grantee-hex> — retrieve sealed key-grant blob or 404.
        (&Method::GET, p) if p.starts_with("/v1/keygrant/") => {
            let Some(grantee_pub) = parse_grantee_hex(p) else {
                return plain_err(
                    StatusCode::BAD_REQUEST,
                    "bad grantee hex (need 64 hex chars = 32 bytes)",
                );
            };
            match store.get_key_grant(account_key, &grantee_pub) {
                Ok(Some(blob)) => bin_ok(blob),
                Ok(None) => plain_err(StatusCode::NOT_FOUND, ""),
                Err(e) => sync_err(e),
            }
        }

        _ => plain_err(StatusCode::NOT_FOUND, ""),
    }
}

/// Parse a 32-byte X25519 public key from a `/v1/keygrant/<grantee-hex>` path.
///
/// The `<grantee-hex>` segment must be exactly 64 lowercase hex characters
/// (= 32 bytes).  Any other length or invalid hex character → `None` (→ 400).
///
/// Bounds-checked and panic-free: an invalid or truncated hex string returns
/// `None` rather than panicking or producing a wrong-length array.
fn parse_grantee_hex(path: &str) -> Option<[u8; 32]> {
    let rest = path.strip_prefix("/v1/keygrant/")?;
    // Take only the first path segment (no sub-paths allowed).
    let hex_str = rest.split('/').next()?;
    // Must be exactly 64 hex chars = 32 bytes.
    if hex_str.len() != 64 {
        return None;
    }
    let bytes = hex::decode(hex_str).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Some(out)
}

// ── Tests: the data routes under a channel storage key ──────────────────

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use axum::http::HeaderValue;
    use sfs_core::crypto::key_grant::seal_key_grant_v3;
    use sfs_core::crypto::keypair_from_seed;
    use sfs_core::version::WriterSet;
    use sfs_sync::Uuid;

    use crate::reader::reader_account_key;
    use crate::server::{LockRecover, BLOCKS_GET_RESPONSE_BUDGET};
    use crate::wire::HEADER_VV;

    type Store = Mutex<EngineStore>;

    const U: Uuid = [0x5A; 16];
    const MIB: usize = 1 << 20;

    fn store() -> Store {
        Mutex::new(EngineStore::new_in_memory_tmp())
    }

    /// The storage key of alice's channel with id `[b; 32]`.
    fn ch(b: u8) -> String {
        reader_account_key("alice", &[b; 32])
    }

    fn call(
        store: &Store,
        key: &str,
        method: Method,
        path: &str,
        headers: HeaderMap,
        body: Vec<u8>,
    ) -> (StatusCode, Vec<u8>) {
        let (status, _, body) =
            dispatch_store(&mut store.lock_recover(), key, &method, path, &headers, Bytes::from(body));
        (status, body)
    }

    fn get(store: &Store, key: &str, path: &str) -> (StatusCode, Vec<u8>) {
        call(store, key, Method::GET, path, HeaderMap::new(), Vec::new())
    }

    fn put(store: &Store, key: &str, path: &str, body: Vec<u8>) -> StatusCode {
        call(store, key, Method::PUT, path, HeaderMap::new(), body).0
    }

    fn hdr(name: &'static str, value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(name, HeaderValue::from_str(value).expect("header value"));
        h
    }

    /// A VV with `n` writes of each `(alias, n)`.
    fn vv(entries: &[(u16, u64)]) -> VersionVector {
        let one = |&(alias, n): &(u16, u64)| {
            let mut vv = VersionVector::new();
            for _ in 0..n {
                vv.bump(alias).unwrap();
            }
            vv
        };
        entries.iter().map(one).fold(VersionVector::new(), |a, b| a.join(&b))
    }

    fn uuid_path(prefix: &str, uuid: &Uuid) -> String {
        format!("{prefix}{}", wire::uuid_to_hex(uuid))
    }

    fn put_record(store: &Store, key: &str, uuid: &Uuid, v: &VersionVector, blob: &[u8]) -> StatusCode {
        call(
            store,
            key,
            Method::PUT,
            &uuid_path("/v1/record/", uuid),
            hdr(HEADER_VV, &wire::vv_to_hex(v)),
            blob.to_vec(),
        )
        .0
    }

    /// The frontier blobs of `uuid`, sorted.
    fn records(store: &Store, key: &str, uuid: &Uuid) -> Vec<Vec<u8>> {
        let (status, body) = get(store, key, &uuid_path("/v1/records/", uuid));
        assert_eq!(status, StatusCode::OK);
        let mut blobs = wire::parse_blobs(&body).expect("framed blobs");
        blobs.sort();
        blobs
    }

    fn block_path(uuid: &Uuid, frag: u32, version: u64) -> String {
        format!("/v1/block/{}/{frag}/{version}", wire::uuid_to_hex(uuid))
    }

    fn blocks_get(store: &Store, key: &str, keys: &[(Uuid, u32, u64)]) -> Vec<Vec<u8>> {
        let (status, body) = call(
            store,
            key,
            Method::POST,
            "/v1/blocks-get",
            HeaderMap::new(),
            wire::frame_block_keys(keys),
        );
        assert_eq!(status, StatusCode::OK);
        wire::parse_blobs(&body).expect("framed blobs")
    }

    /// A Writer-Set of the owner with seed `[owner; 32]`, sealed.
    fn writer_set(owner: u8, epoch: u64, key_epoch: u64) -> Vec<u8> {
        let (pk, sk) = keypair_from_seed(&[owner; 32]);
        WriterSet {
            epoch,
            key_epoch,
            owner_pubkey: pk,
            container: sfs_core::crypto::integrity::container_id(&[0x1E; 32]),
            before_v14: false,
            writers: vec![pk],
            removed: Vec::new(),
            removed_at: Vec::new(),
        }
        .seal(&sk)
    }

    /// Frontier: a dominating record replaces, a dominated one is ignored,
    /// a concurrent one is added, the same VV replaces the blob.
    #[test]
    fn ch_frontier_rules() {
        let s = store();
        let k = ch(1);
        assert_eq!(put_record(&s, &k, &U, &vv(&[(1, 1)]), b"r1"), StatusCode::OK);
        assert_eq!(records(&s, &k, &U), vec![b"r1".to_vec()]);
        assert_eq!(put_record(&s, &k, &U, &vv(&[(1, 2)]), b"r2"), StatusCode::OK);
        assert_eq!(records(&s, &k, &U), vec![b"r2".to_vec()]);
        // Dominated: accepted on the wire, ignored by the frontier.
        assert_eq!(put_record(&s, &k, &U, &vv(&[(1, 1)]), b"stale"), StatusCode::OK);
        assert_eq!(records(&s, &k, &U), vec![b"r2".to_vec()]);
        // Concurrent: both stay.
        assert_eq!(put_record(&s, &k, &U, &vv(&[(2, 1)]), b"r3"), StatusCode::OK);
        assert_eq!(records(&s, &k, &U), vec![b"r2".to_vec(), b"r3".to_vec()]);
        // Same VV: the blob is replaced.
        assert_eq!(put_record(&s, &k, &U, &vv(&[(1, 2)]), b"r2b"), StatusCode::OK);
        assert_eq!(records(&s, &k, &U), vec![b"r2b".to_vec(), b"r3".to_vec()]);
        // Dominating both: one entry left.
        assert_eq!(
            put_record(&s, &k, &U, &vv(&[(1, 2), (2, 1)]), b"r4"),
            StatusCode::OK
        );
        assert_eq!(records(&s, &k, &U), vec![b"r4".to_vec()]);
        let (status, body) = get(&s, &k, "/v1/records");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(wire::parse_uuids(&body), Some(vec![U]));
        // The record bytes count for billing (D-11), as a Result.
        assert_eq!(s.lock_recover().account_bytes(&k).expect("account_bytes"), 2);
    }

    /// Blocks are write-once; only `x-sfs-overwrite: 1` replaces one.
    #[test]
    fn ch_block_write_once_vs_overwrite() {
        let s = store();
        let k = ch(1);
        let path = block_path(&U, 0, 1);
        assert_eq!(put(&s, &k, &path, b"first".to_vec()), StatusCode::OK);
        assert_eq!(put(&s, &k, &path, b"second".to_vec()), StatusCode::OK);
        assert_eq!(get(&s, &k, &path), (StatusCode::OK, b"first".to_vec()));
        // Any other header value is no overwrite.
        let (status, _) = call(&s, &k, Method::PUT, &path, hdr("x-sfs-overwrite", "0"), b"zero".to_vec());
        assert_eq!(status, StatusCode::OK);
        assert_eq!(get(&s, &k, &path), (StatusCode::OK, b"first".to_vec()));
        let (status, _) = call(&s, &k, Method::PUT, &path, hdr("x-sfs-overwrite", "1"), b"refresh".to_vec());
        assert_eq!(status, StatusCode::OK);
        assert_eq!(get(&s, &k, &path), (StatusCode::OK, b"refresh".to_vec()));
        // The batch put is write-once as well.
        let batch = wire::frame_block_puts(&[
            (U, 0, 1, b"batch-old".to_vec()),
            (U, 1, 1, b"batch-new".to_vec()),
        ]);
        let (status, _) = call(&s, &k, Method::POST, "/v1/blocks-put", HeaderMap::new(), batch);
        assert_eq!(status, StatusCode::OK);
        assert_eq!(get(&s, &k, &path), (StatusCode::OK, b"refresh".to_vec()));
        assert_eq!(
            get(&s, &k, &block_path(&U, 1, 1)),
            (StatusCode::OK, b"batch-new".to_vec())
        );
        assert_eq!(get(&s, &k, &block_path(&U, 0, 2)).0, StatusCode::NOT_FOUND);
    }

    /// `PUT /v1/vv` joins; `have` and `units` answer the join.
    #[test]
    fn ch_vv_join() {
        let s = store();
        let k = ch(1);
        let path = uuid_path("/v1/vv/", &U);
        assert_eq!(get(&s, &k, &uuid_path("/v1/have/", &U)).0, StatusCode::NOT_FOUND);
        assert_eq!(put(&s, &k, &path, vv(&[(1, 3)]).to_bytes()), StatusCode::OK);
        assert_eq!(put(&s, &k, &path, vv(&[(2, 5)]).to_bytes()), StatusCode::OK);
        // An older VV changes nothing.
        assert_eq!(put(&s, &k, &path, vv(&[(1, 1)]).to_bytes()), StatusCode::OK);
        let joined = vv(&[(1, 3), (2, 5)]);
        assert_eq!(
            get(&s, &k, &uuid_path("/v1/have/", &U)),
            (StatusCode::OK, joined.to_bytes())
        );
        let (status, body) = get(&s, &k, "/v1/units");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(wire::parse_units(&body), Some(vec![(U, joined)]));
    }

    /// The VV lies in the container sealed: its bytes do not appear there,
    /// while bytes stored in the clear (a grant blob) do.
    #[test]
    fn ch_vv_at_rest_is_ciphertext() {
        let s = store();
        let k = ch(1);
        let v = vv(&[(0x7A5C, 300), (0x1234, 77)]);
        let marker = v.to_bytes();
        assert_eq!(put(&s, &k, &uuid_path("/v1/vv/", &U), marker.clone()), StatusCode::OK);
        assert!(
            !s.lock_recover().contains_bytes(&marker),
            "the VV must be stored sealed"
        );
        assert_eq!(
            get(&s, &k, &uuid_path("/v1/have/", &U)),
            (StatusCode::OK, marker.clone())
        );
        // The probe finds bytes that are stored as given: a grant v3 the
        // owner of the stored Writer-Set signed.
        let grantee = [7u8; 32];
        assert_eq!(put(&s, &k, "/v1/writerset", writer_set(0x42, 1, 0)), StatusCode::OK);
        let grant = seal_key_grant_v3(&[0x6B; 32], 0, &[0x1E; 32], &grantee, &keypair_from_seed(&[0x42; 32]).1);
        assert!(!s.lock_recover().contains_bytes(&grant));
        assert_eq!(
            put(&s, &k, &format!("/v1/keygrant/{}", hex::encode(grantee)), grant.clone()),
            StatusCode::OK
        );
        assert!(s.lock_recover().contains_bytes(&grant));
    }

    /// What the owner signed for another of its containers, or before the last
    /// re-key, is 409 and changes nothing; the store holds no key to tell.
    #[test]
    fn ch_foreign_and_replayed_grants_are_refused() {
        const K: [u8; 32] = [0x1E; 32];
        let (s, k) = (store(), ch(1));
        let sk = keypair_from_seed(&[0x42; 32]).1;
        let grantee = [7u8; 32];
        let path = |g: &[u8; 32]| format!("/v1/keygrant/{}", hex::encode(g));
        let grant = |key_epoch, k_int: &[u8; 32], to: &[u8; 32]| seal_key_grant_v3(&[0x6B; 32], key_epoch, k_int, to, &sk);
        assert_eq!(put(&s, &k, "/v1/writerset", writer_set(0x42, 1, 0)), StatusCode::OK);

        assert_eq!(put(&s, &k, &path(&grantee), grant(0, &[0x2F; 32], &grantee)), StatusCode::CONFLICT, "another container");
        let old = grant(0, &K, &grantee);
        assert_eq!(put(&s, &k, &path(&grantee), old.clone()), StatusCode::OK);
        // A re-key: the grant goes first, then the set.
        let new = grant(1, &K, &grantee);
        assert_eq!(put(&s, &k, &path(&grantee), new.clone()), StatusCode::OK);
        assert_eq!(put(&s, &k, &path(&grantee), old), StatusCode::CONFLICT, "played back");
        assert_eq!(put(&s, &k, "/v1/writerset", writer_set(0x42, 2, 1)), StatusCode::OK);
        let late = [8u8; 32];
        assert_eq!(put(&s, &k, &path(&late), grant(0, &K, &late)), StatusCode::CONFLICT, "before the re-key");
        assert_eq!(get(&s, &k, &path(&grantee)), (StatusCode::OK, new));
        assert_eq!(get(&s, &k, &path(&late)).0, StatusCode::NOT_FOUND);

        // The set of another container of the owner, however high its epochs.
        let mut foreign = WriterSet::open(&writer_set(0x42, 9, 9)).unwrap();
        foreign.container[0] ^= 1;
        assert_eq!(put(&s, &k, "/v1/writerset", foreign.seal(&sk)), StatusCode::CONFLICT);
        assert_eq!(get(&s, &k, "/v1/writerset"), (StatusCode::OK, writer_set(0x42, 2, 1)));
    }

    /// Two channels share the store and see nothing of each other: another
    /// id of the same account, and the same id of another account.
    #[test]
    fn ch_two_channels_are_isolated() {
        let s = store();
        let (a, b) = (ch(1), ch(2));
        let bob_same_id = reader_account_key("bob", &[1; 32]);
        assert_ne!(a, bob_same_id);
        let grantee = hex::encode([7u8; 32]);
        assert_eq!(put_record(&s, &a, &U, &vv(&[(1, 1)]), b"rec-a"), StatusCode::OK);
        assert_eq!(put(&s, &a, &block_path(&U, 0, 1), b"blk-a".to_vec()), StatusCode::OK);
        assert_eq!(put(&s, &a, &uuid_path("/v1/vv/", &U), vv(&[(1, 1)]).to_bytes()), StatusCode::OK);
        assert_eq!(put(&s, &a, "/v1/writerset", writer_set(0x42, 1, 0)), StatusCode::OK);
        let grant = seal_key_grant_v3(&[0x6B; 32], 0, &[0x1E; 32], &[7u8; 32], &keypair_from_seed(&[0x42; 32]).1);
        assert_eq!(put(&s, &a, &format!("/v1/keygrant/{grantee}"), grant), StatusCode::OK);
        let caps = wire::frame_put_caps("peer-1", &[sfs_core::crypto::bench::RankedCap { suite: 1, rank: 0 }]);
        assert_eq!(put(&s, &a, "/v1/caps", caps), StatusCode::OK);

        for other in [&b, &bob_same_id] {
            assert!(records(&s, other, &U).is_empty());
            assert_eq!(wire::parse_uuids(&get(&s, other, "/v1/records").1), Some(vec![]));
            assert_eq!(wire::parse_units(&get(&s, other, "/v1/units").1), Some(vec![]));
            assert_eq!(get(&s, other, &uuid_path("/v1/have/", &U)).0, StatusCode::NOT_FOUND);
            assert_eq!(get(&s, other, &block_path(&U, 0, 1)).0, StatusCode::NOT_FOUND);
            assert_eq!(get(&s, other, "/v1/writerset").0, StatusCode::NOT_FOUND);
            assert_eq!(get(&s, other, &format!("/v1/keygrant/{grantee}")).0, StatusCode::NOT_FOUND);
            assert_eq!(wire::parse_caps_list(&get(&s, other, "/v1/caps").1), Some(vec![]));
            assert_eq!(s.lock_recover().account_bytes(other).expect("account_bytes"), 0);
        }
        // Another owner's Writer-Set under the same id of another account.
        assert_eq!(put(&s, &bob_same_id, "/v1/writerset", writer_set(0x55, 0, 0)), StatusCode::OK);

        // Writes under b leave a untouched.
        assert_eq!(put(&s, &b, &block_path(&U, 0, 1), b"blk-b".to_vec()), StatusCode::OK);
        assert_eq!(put_record(&s, &b, &U, &vv(&[(9, 9)]), b"rec-b"), StatusCode::OK);
        assert_eq!(get(&s, &a, &block_path(&U, 0, 1)), (StatusCode::OK, b"blk-a".to_vec()));
        assert_eq!(records(&s, &a, &U), vec![b"rec-a".to_vec()]);
        assert_eq!(s.lock_recover().account_bytes(&a).expect("account_bytes"), 5 + 5);
    }

    /// The downgrade guard of `put_writer_set` holds under a channel key.
    #[test]
    fn ch_writer_set_downgrade_guard() {
        let s = store();
        let k = ch(1);
        let current = writer_set(0x42, 1, 0);
        assert_eq!(put(&s, &k, "/v1/writerset", current.clone()), StatusCode::OK);
        assert_eq!(get(&s, &k, "/v1/writerset"), (StatusCode::OK, current.clone()));
        // Lower epoch at the same key epoch.
        assert_eq!(put(&s, &k, "/v1/writerset", writer_set(0x42, 0, 0)), StatusCode::CONFLICT);
        // The same set again is idempotent.
        assert_eq!(put(&s, &k, "/v1/writerset", current.clone()), StatusCode::OK);
        // Another owner, a broken blob.
        assert_eq!(put(&s, &k, "/v1/writerset", writer_set(0x43, 9, 9)), StatusCode::CONFLICT);
        assert_eq!(put(&s, &k, "/v1/writerset", b"not a writer set".to_vec()), StatusCode::CONFLICT);
        assert_eq!(get(&s, &k, "/v1/writerset"), (StatusCode::OK, current));
        // A higher key epoch goes forward, even with a lower epoch ...
        let rekeyed = writer_set(0x42, 0, 1);
        assert_eq!(put(&s, &k, "/v1/writerset", rekeyed.clone()), StatusCode::OK);
        // ... and the old key epoch is refused from then on.
        assert_eq!(put(&s, &k, "/v1/writerset", writer_set(0x42, 5, 0)), StatusCode::CONFLICT);
        assert_eq!(get(&s, &k, "/v1/writerset"), (StatusCode::OK, rekeyed));
        // The guard is per channel: another channel starts from nothing.
        assert_eq!(put(&s, &ch(2), "/v1/writerset", writer_set(0x42, 0, 0)), StatusCode::OK);
    }

    /// The epoch the store's items are re-sealed for: 0 at first, only
    /// upwards, per channel, exactly 8 bytes.
    #[test]
    fn ch_sealed_epoch() {
        let s = store();
        let (k, path) = (ch(1), "/v1/sealed-epoch");
        let body = |e: u64| e.to_le_bytes().to_vec();
        assert_eq!(get(&s, &k, path), (StatusCode::OK, body(0)));
        assert_eq!(put(&s, &k, path, body(3)), StatusCode::OK);
        assert_eq!(put(&s, &k, path, body(2)), StatusCode::OK);
        assert_eq!(get(&s, &k, path), (StatusCode::OK, body(3)));
        for bad in [Vec::new(), vec![1; 7], vec![1; 9]] {
            assert_eq!(put(&s, &k, path, bad), StatusCode::BAD_REQUEST);
        }
        assert_eq!(get(&s, &k, path), (StatusCode::OK, body(3)));
        assert_eq!(get(&s, &ch(2), path), (StatusCode::OK, body(0)));
    }

    /// Parser cases of `PUT /v1/vv` and of the `x-sfs-vv` header.
    #[test]
    fn ch_parser_cases() {
        let s = store();
        let k = ch(1);
        let vv_path = uuid_path("/v1/vv/", &U);
        // PUT /v1/vv: uuid, body.
        assert_eq!(put(&s, &k, "/v1/vv/zz", vv(&[(1, 1)]).to_bytes()), StatusCode::BAD_REQUEST);
        assert_eq!(put(&s, &k, "/v1/vv/5a5a", vv(&[(1, 1)]).to_bytes()), StatusCode::BAD_REQUEST);
        assert_eq!(put(&s, &k, &vv_path, Vec::new()), StatusCode::BAD_REQUEST);
        assert_eq!(put(&s, &k, &vv_path, vec![1]), StatusCode::BAD_REQUEST);
        // Count 1 without its entry; an entry with counter 0.
        assert_eq!(put(&s, &k, &vv_path, vec![1, 0]), StatusCode::BAD_REQUEST);
        let mut zero = vec![1, 0, 3, 0];
        zero.extend_from_slice(&0u64.to_le_bytes());
        assert_eq!(put(&s, &k, &vv_path, zero), StatusCode::BAD_REQUEST);
        assert_eq!(get(&s, &k, &uuid_path("/v1/have/", &U)).0, StatusCode::NOT_FOUND);
        // The empty VV is well-formed.
        assert_eq!(put(&s, &k, &vv_path, vec![0, 0]), StatusCode::OK);

        // PUT /v1/record: x-sfs-vv missing, not hex, not a VV.
        let rec = uuid_path("/v1/record/", &U);
        let put_rec = |h: HeaderMap| call(&s, &k, Method::PUT, &rec, h, b"blob".to_vec()).0;
        assert_eq!(put_rec(HeaderMap::new()), StatusCode::BAD_REQUEST);
        assert_eq!(put_rec(hdr(HEADER_VV, "zz")), StatusCode::BAD_REQUEST);
        assert_eq!(put_rec(hdr(HEADER_VV, "0100")), StatusCode::BAD_REQUEST);
        assert_eq!(put_rec(hdr(HEADER_VV, "")), StatusCode::BAD_REQUEST);
        assert!(records(&s, &k, &U).is_empty());
        assert_eq!(put_rec(hdr(HEADER_VV, &wire::vv_to_hex(&vv(&[(1, 1)])))), StatusCode::OK);
        assert_eq!(records(&s, &k, &U), vec![b"blob".to_vec()]);
        // Bad uuid, bad block path, bad grantee, unknown route.
        let (status, _) = call(&s, &k, Method::PUT, "/v1/record/5a", hdr(HEADER_VV, "0000"), Vec::new());
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(get(&s, &k, &format!("/v1/block/{}/x/1", wire::uuid_to_hex(&U))).0, StatusCode::BAD_REQUEST);
        assert_eq!(get(&s, &k, &format!("/v1/keygrant/{}", "a".repeat(63))).0, StatusCode::BAD_REQUEST);
        assert_eq!(get(&s, &k, "/v1/nothing").0, StatusCode::NOT_FOUND);
        assert_eq!(get(&s, &k, "/v1/wrapped").0, StatusCode::NOT_FOUND);
    }

    /// `blocks-get` answers an in-order prefix within its byte budget, at
    /// least one block, and an empty blob for a missing block.
    #[test]
    fn ch_blocks_get_byte_budget() {
        assert_eq!(BLOCKS_GET_RESPONSE_BUDGET, 8 * MIB);
        let s = store();
        let k = ch(1);
        let five = vec![0x05; 5 * MIB];
        let nine = vec![0x09; 9 * MIB];
        assert_eq!(put(&s, &k, &block_path(&U, 0, 1), five.clone()), StatusCode::OK);
        assert_eq!(put(&s, &k, &block_path(&U, 1, 1), five.clone()), StatusCode::OK);
        assert_eq!(put(&s, &k, &block_path(&U, 2, 1), nine.clone()), StatusCode::OK);

        // 5 + 5 MiB exceed 8 MiB: the second block waits for the next request.
        assert_eq!(blocks_get(&s, &k, &[(U, 0, 1), (U, 1, 1)]), vec![five.clone()]);
        // A first block over the budget still goes out, alone.
        assert_eq!(blocks_get(&s, &k, &[(U, 2, 1), (U, 0, 1)]), vec![nine]);
        // A missing block is an empty blob and costs nothing.
        assert_eq!(
            blocks_get(&s, &k, &[(U, 7, 1), (U, 0, 1), (U, 1, 1)]),
            vec![Vec::new(), five]
        );
        let (status, _) = call(&s, &k, Method::POST, "/v1/blocks-get", HeaderMap::new(), vec![1, 2, 3]);
        assert_eq!(status, StatusCode::BAD_REQUEST);
        // The block bytes count for billing without the at-rest seal (D-11).
        assert_eq!(
            s.lock_recover().account_bytes(&k).expect("account_bytes"),
            (5 + 5 + 9) as u64 * MIB as u64
        );
    }
}
