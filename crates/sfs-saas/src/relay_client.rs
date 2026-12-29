//! SaaS peering — the client's connection to a channel at the relay (F-A2,
//! F-A5).
//!
//! [`RelayConnection::join`] joins the channel of a container's
//! [`ChannelKeys`] for an account: register (an account registers a channel
//! id with its secret once, TOFU; the same secret again is 200), challenge,
//! auth (see [`crate::relay`]).  The connection implements
//! [`RingTransport`] over the channel's ring routes for
//! `sfs_sync::RingClient`.  It is blocking, like [`NetTransport`], over the
//! same TLS client (the relay's certificate as trusted root).
//!
//! - **401** on a ring route (the channel token expired, or the relay
//!   removed the channel): one new join, then the request once more.  A
//!   channel the relay removed comes back as a new one with a new ring; the
//!   old ring id then reads 410 and the ring client catches up over F7.
//! - **413** on a post: [`SyncError::EntryTooLarge`] with the limit from a
//!   body of exactly 8 bytes (u64 LE).  Any other 413 (the server's
//!   body limit, a proxy) is [`SyncError::Io`].
//! - **400, 409, 500** on a post (the relay's reading client refused the
//!   entry): [`SyncError::EntryRefused`].  **507** (it has no room left for the
//!   account) is [`SyncError::Io`]: no further entry would be taken.
//! - A read answer is taken up to [`MAX_READ_ANSWER`] bytes: one entry up to
//!   the body limit with the answer's framing.
//! - [`RelayConnection::reader`] asks the account route
//!   `GET /v1/reader` whether the reading client is on, and which copy it
//!   keeps: before F7 against it, since its store routes answer 404 while it is off, the
//!   same as for a missing item.  [`RelayConnection::store`] is the
//!   transport over those routes; it uses the connection's current channel
//!   token, also after a new join.
//!
//! The connection shares the channel keys and does not copy the secret (a new
//! join needs it).  The register request carries it as its body.  A clone is
//! the same connection for another thread, with the same channel token.

use std::io::Read;
use std::sync::Arc;

use reqwest::blocking::{Client, RequestBuilder, Response};
use reqwest::StatusCode;
use sfs_core::crypto::channel::{channel_response, ChannelKeys};
use sfs_sync::ring::{decode_entries_response, decode_gap_response, GAP_RESPONSE_LEN};
use sfs_sync::{RingRead, RingTransport, Standing, SyncError};

use crate::config::MAX_BODY_BYTES;
use crate::mediation::{decode_replicas, ClientId};
use crate::net::{copy_full, LiveToken, NetError, NetTransport};
use crate::peers::{Peers, Questions, Relay};
use crate::wire::HEADER_RING_ID;

/// Largest read answer taken: one entry up to the body limit
/// ([`MAX_BODY_BYTES`]) with the answer's framing (ring id 16, head 8,
/// count 4, number 8, length 4).
pub const MAX_READ_ANSWER: usize = MAX_BODY_BYTES + 40;

/// Largest list of replicas taken; the relay names 64 at most.
const MAX_REPLICAS_ANSWER: usize = 64 * 1024;

/// A joined channel at the relay: its ring routes ([`RingTransport`]) and
/// its reading client's store.
#[derive(Clone)]
pub struct RelayConnection {
    base_url: String,
    account_token: String,
    keys: Arc<ChannelKeys>,
    /// The channel token, shared with the transports of [`Self::store`]: a
    /// new join replaces it for them as well.
    channel_token: LiveToken,
    client: Client,
    /// How often another replica came or stood elsewhere, as the last
    /// [`Self::replicas`] had it.  The next read that waits names it, and ends at
    /// once when there was another since.
    pub(crate) calls: Option<u64>,
}

impl std::fmt::Debug for RelayConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayConnection")
            .field("base_url", &self.base_url)
            .field("channel", &self.keys)
            .finish_non_exhaustive()
    }
}

impl RelayConnection {
    /// Join the channel of `keys` for the account of `account_token` (a
    /// password-scoped token): register, challenge, auth.  Trusts
    /// `cert_der`.
    ///
    /// [`NetError::AuthFailed`] when the account token is refused or the
    /// relay does not accept the response (401);
    /// [`NetError::ChannelSecretMismatch`] when the account registered the
    /// channel id with another secret (409: this replica does not hold the
    /// channel's secret).
    pub fn join(
        base_url: &str,
        cert_der: &[u8],
        account_token: &str,
        keys: Arc<ChannelKeys>,
    ) -> Result<RelayConnection, NetError> {
        let client = NetTransport::client_trusting(cert_der)?;
        let channel_token = channel_token(&client, base_url, account_token, &keys)?;
        Ok(RelayConnection {
            base_url: base_url.to_owned(),
            account_token: account_token.to_owned(),
            keys,
            channel_token: Arc::new(std::sync::Mutex::new(channel_token)),
            client,
            calls: None,
        })
    }

    /// The channel id.
    pub fn id(&self) -> [u8; 32] {
        self.keys.id
    }

    /// The current channel token (it changes with a new join after 401).
    pub fn channel_token(&self) -> String {
        self.current_token()
    }

    fn current_token(&self) -> String {
        // A poisoned lock still holds a whole token (it is replaced, never
        // edited in place).
        self.channel_token.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// The id of the copy the relay's reading client keeps for the account
    /// (`GET /v1/reader` with the account token); `None` while it is off, also
    /// when the relay keeps none (501).  Another id than before: the reading
    /// client was switched off and on, and its copy started anew.
    pub fn reader(&self) -> Result<Option<[u8; 16]>, NetError> {
        let resp = self
            .client
            .get(format!("{}/v1/reader", self.base_url))
            .bearer_auth(&self.account_token)
            .send()
            .map_err(|e| NetError::Io(e.to_string()))?;
        match resp.status() {
            StatusCode::OK => match read_capped(resp, 17).map_err(NetError::Io)?.as_slice() {
                [0] => Ok(None),
                [1, id @ ..] => id.try_into().map(Some).map_err(|_| NetError::Malformed),
                _ => Err(NetError::Malformed),
            },
            StatusCode::NOT_IMPLEMENTED => Ok(None),
            StatusCode::UNAUTHORIZED => Err(NetError::AuthFailed),
            s => Err(NetError::Io(format!("reader: {s}"))),
        }
    }

    /// The transport over the data routes of the relay's reading client for
    /// this channel (`NetTransport::channel_store`).  It authenticates every
    /// call with the connection's current channel token, so a new join of
    /// the connection after a 401 on a ring route reaches it too.  A
    /// 401 on a store route itself (the token expired between two calls) is
    /// an error of that call; the connection does not join again for it.
    pub fn store(&self) -> Result<NetTransport, NetError> {
        Ok(NetTransport::channel_store_live(
            &self.base_url,
            self.client.clone(),
            Arc::clone(&self.channel_token),
            &self.keys.id,
        ))
    }

    /// The replicas of the channel that are there and answer others, each with
    /// where it stands at the ring (`GET /v1/ch/<hex64>/replicas`).  None at a
    /// relay before 1.0.0-rc.3 (404), and at one behind a proxy, which gets no
    /// QUIC connection.  A replica whose standing this version cannot read is left
    /// out.
    pub fn replicas(&mut self) -> Result<Vec<(ClientId, Standing)>, SyncError> {
        let url = format!("{}/v1/ch/{}/replicas", self.base_url, hex::encode(self.keys.id));
        let resp = self.send_ring(|c, token| c.get(&url).bearer_auth(token))?;
        match resp.status() {
            StatusCode::OK => {
                let body = read_capped(resp, MAX_REPLICAS_ANSWER).map_err(SyncError::Io)?;
                let (calls, there) =
                    decode_replicas(&body).ok_or_else(|| SyncError::Io("replicas: malformed answer".into()))?;
                self.calls = Some(calls);
                Ok(there.into_iter().filter_map(|(id, note)| Some((id, Standing::decode(&note).ok()?))).collect())
            }
            StatusCode::NOT_FOUND => Ok(Vec::new()),
            s => Err(SyncError::Io(format!("replicas: {s}"))),
        }
    }

    /// The connections to these replicas, for the ring client `client_id`; with
    /// `questions` it is one of them.
    pub(crate) fn peers(
        &self,
        cert_der: &[u8],
        client_id: ClientId,
        standing: &Standing,
        questions: Option<Questions>,
    ) -> Result<Peers, String> {
        let relay = Relay {
            base_url: &self.base_url,
            cert_der,
            token: Arc::clone(&self.channel_token),
            keys: Arc::clone(&self.keys),
            client_id,
        };
        Peers::new(relay, standing, questions)
    }

    fn ring_url(&self) -> String {
        format!("{}/v1/ch/{}/ring", self.base_url, hex::encode(self.keys.id))
    }

    /// Send a ring request built by `build` (client, channel token); on 401
    /// join once more and send it again.
    fn send_ring(&mut self, build: impl Fn(&Client, &str) -> RequestBuilder) -> Result<Response, SyncError> {
        let resp = build(&self.client, &self.current_token()).send().map_err(|e| SyncError::Io(e.to_string()))?;
        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }
        let token = channel_token(&self.client, &self.base_url, &self.account_token, &self.keys)
            .map_err(|e| SyncError::Io(format!("channel join after 401: {e}")))?;
        *self.channel_token.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = token.clone();
        build(&self.client, &token).send().map_err(|e| SyncError::Io(e.to_string()))
    }
}

impl RingTransport for RelayConnection {
    fn post(&mut self, entry: Vec<u8>) -> Result<u64, SyncError> {
        let url = self.ring_url();
        // Shared, so a second send after a new join does not copy it.
        let entry = bytes::Bytes::from(entry);
        let resp = self.send_ring(|c, token| c.post(&url).bearer_auth(token).body(entry.clone()))?;
        let status = resp.status();
        match status {
            StatusCode::OK => {
                let body = read_capped(resp, 8).map_err(SyncError::Io)?;
                let seq: [u8; 8] = body
                    .as_slice()
                    .try_into()
                    .map_err(|_| SyncError::Io(format!("ring post: answer of {} bytes, not 8", body.len())))?;
                Ok(u64::from_le_bytes(seq))
            }
            // The relay names its limit in exactly 8 bytes.
            StatusCode::PAYLOAD_TOO_LARGE => match read_capped(resp, 8).map(<[u8; 8]>::try_from) {
                Ok(Ok(limit)) => Err(SyncError::EntryTooLarge { limit: u64::from_le_bytes(limit) }),
                Ok(Err(body)) => Err(SyncError::Io(format!("ring post: 413 with a body of {} bytes", body.len()))),
                Err(e) => Err(SyncError::Io(format!("ring post: 413 ({e})"))),
            },
            StatusCode::BAD_REQUEST | StatusCode::CONFLICT | StatusCode::INTERNAL_SERVER_ERROR => {
                Err(SyncError::EntryRefused { status: status.as_u16() })
            }
            StatusCode::INSUFFICIENT_STORAGE => Err(copy_full()),
            s => Err(SyncError::Io(format!("ring post: {s}"))),
        }
    }

    fn read_from(&mut self, ring_id: Option<[u8; 16]>, from: u64, wait_secs: u32) -> Result<RingRead, SyncError> {
        let mut url = format!("{}?from={from}&wait={wait_secs}", self.ring_url());
        if wait_secs > 0 {
            if let Some(calls) = self.calls.take() {
                url.push_str(&format!("&calls={calls}"));
            }
        }
        let ring_id = ring_id.map(hex::encode);
        let resp = self.send_ring(|c, token| {
            let rb = c.get(&url).bearer_auth(token);
            match &ring_id {
                Some(id) => rb.header(HEADER_RING_ID, id.as_str()),
                None => rb,
            }
        })?;
        match resp.status() {
            StatusCode::OK => decode_entries_response(&read_capped(resp, MAX_READ_ANSWER).map_err(SyncError::Io)?),
            StatusCode::GONE => decode_gap_response(&read_capped(resp, GAP_RESPONSE_LEN).map_err(SyncError::Io)?),
            s => Err(SyncError::Io(format!("ring read: {s}"))),
        }
    }
}

/// Register, challenge, auth: the channel token for `keys`.
fn channel_token(
    client: &Client,
    base_url: &str,
    account_token: &str,
    keys: &ChannelKeys,
) -> Result<String, NetError> {
    let url = |op: &str| format!("{base_url}/v1/ch/{}/{op}", hex::encode(keys.id));
    let send = |rb: RequestBuilder, what: &str| -> Result<Response, NetError> {
        let resp = rb.bearer_auth(account_token).send().map_err(|e| NetError::Io(e.to_string()))?;
        match resp.status() {
            s if s.is_success() => Ok(resp),
            // 409 on register: the account holds the id with another secret.
            StatusCode::CONFLICT => Err(NetError::ChannelSecretMismatch),
            StatusCode::UNAUTHORIZED => Err(NetError::AuthFailed),
            s => Err(NetError::Io(format!("channel {what}: {s}"))),
        }
    };
    send(client.post(url("register")).body(keys.secret.to_vec()), "register")?;
    let nonce = read_capped(send(client.post(url("challenge")), "challenge")?, 32).map_err(NetError::Io)?;
    let nonce: [u8; 32] = nonce.as_slice().try_into().map_err(|_| NetError::Malformed)?;
    let mut body = Vec::with_capacity(64);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&channel_response(&keys.secret, &nonce));
    let token = read_capped(send(client.post(url("auth")).body(body), "auth")?, 128).map_err(NetError::Io)?;
    let token = String::from_utf8(token).map_err(|_| NetError::Malformed)?;
    if token.is_empty() {
        return Err(NetError::Malformed);
    }
    Ok(token)
}

/// The body of `resp`, at most `cap` bytes; a longer one is an error.
pub(crate) fn read_capped(resp: Response, cap: usize) -> Result<Vec<u8>, String> {
    if let Some(n) = resp.content_length().filter(|&n| n > cap as u64) {
        return Err(format!("answer of {n} bytes, over {cap}"));
    }
    let mut body = Vec::new();
    resp.take(cap as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|e| format!("reading the answer: {e}"))?;
    if body.len() > cap {
        return Err(format!("answer over {cap} bytes"));
    }
    Ok(body)
}
