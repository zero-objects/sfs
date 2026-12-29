//! HTTP/HTTPS service (axum + tokio, optionally rustls) wrapping [`AccountStore`].
//!
//! This module is only compiled when the `server` feature is enabled (which is
//! part of the default feature set). The CLI depends on `sfs-saas` with
//! `default-features = false`, so it never links the axum/tokio/quinn stack.
//!
//! # Deploy modes
//!
//! Two deploy modes are supported, selected by the `SFS_DEPLOY_MODE` environment
//! variable (see [`crate::config::DeployMode`]):
//!
//! - **`behind-proxy`** (default / recommended for public self-hosting):
//!   The sfs-saas binary binds a **plain HTTP** listener on the configured address.
//!   A trusted reverse proxy (nginx, Caddy, Cloudflare Tunnel, …) terminates TLS
//!   before traffic reaches this listener. Auth, client-side confidentiality boundaries, and token-account
//!   isolation are enforced identically to the in-server-TLS path; only the
//!   transport hop between proxy and server is plaintext (trusted network segment).
//!   The HSTS header is still added to every response — the operator's proxy may
//!   rely on it, and it is harmless on the plain-HTTP hop.
//!   **HTTP/3 (QUIC) is direct-mode only** and is NOT available in this mode.
//!
//! - **`in-server-tls`**: The binary terminates TLS directly with rustls.  Binds
//!   both a TCP/TLS listener (h1/h2 via ALPN) and a UDP/QUIC listener (h3).
//!   Requires `SFS_TLS_CERT_PATH` and `SFS_TLS_KEY_PATH` to be set.
//!
//! # Transport security
//!
//! `in-server-tls` responses carry the HSTS header
//! `Strict-Transport-Security: max-age=63072000; includeSubDomains`.
//! `behind-proxy` responses also carry HSTS (the upstream proxy may rely on it).
//!
//! # HTTP/3 (QUIC) — direct mode only
//!
//! [`serve_direct`] starts a QUIC/UDP listener using quinn +
//! h3 + h3-quinn with **ALPN = ["h3"]** next to the TCP one, on the same port.
//! This is available **only** in the `in-server-tls` deploy mode.  The `behind-proxy` mode does not bind a QUIC
//! endpoint — h3/QUIC requires in-process TLS termination.
//!
//! # Alt-Svc advertising
//!
//! h2 responses carry `Alt-Svc: h3=":<port>"; ma=86400` when the server also
//! listens on QUIC, so browsers / clients can upgrade to HTTP/3 on subsequent
//! requests.
//!
//! # Shared dispatch
//!
//! All request-handling logic lives in one async `dispatch` function that is
//! called by the axum (h1/h2 over TCP) layer and the h3 (QUIC/UDP) loop.
//! This ensures byte-identical behaviour across protocol versions and deploy modes.
//!
//! # Routes
//!
//! The service serves the account routes (register, SRP login, recovery login,
//! credential update, wrapped key, recovery blob) over an [`AccountStore`].  It
//! holds no sync data: the former account-token data routes (`/v1/block`,
//! `/v1/record(s)`, `/v1/units`, …) answer 404.
//!
//! The relay routes under `/v1/ch/<hex64>/…` (channel join and ring, SaaS
//! peering) are served by [`crate::relay`]; their state lives in RAM only.
//!
//! With `SFS_READER_PATH` the server keeps the relay's reading client
//! ([`crate::reader`], F-A6).  `PUT /v1/reader` (body one byte, 0 or 1)
//! switches it on or off for the token's account, `GET /v1/reader` answers the
//! byte 0, or the byte 1 and the 16-byte id of the account's copy; both answer
//! 501 without `SFS_READER_PATH`.  Switching off deletes the copy.  The reading
//! client's data routes lie under `/v1/ch/<hex64>/store/…` (channel token).
//!
//! # Client-side encryption & isolation
//!
//! Authenticated endpoints require `Authorization: Bearer <token>`; the account
//! is derived **from the token**, never from the client-supplied path/body, so a
//! token for account A can never touch account B's data over the wire.  This
//! holds for the reading client's data routes too: the account comes from the
//! channel token's binding, and the storage key is derived from that account
//! and the channel id (`reader::reader_account_key`), so two accounts
//! with the same channel id share nothing.  Blobs are stored verbatim — the
//! server never decrypts anything.
//!
//! # Sessions
//!
//! A credential update (`POST /v1/credential-update`) ends every other session
//! of the account: its bearer tokens, its channel tokens and open logins.  The
//! token that made the update stays when it is password-scoped.
//!
//! # Limits
//!
//! Handlers run on blocking threads, `MAX_HANDLERS` at once and
//! `MAX_ACCOUNT_HANDLERS` per account; further ones wait.  Request bodies and
//! responses in memory are bounded by `MAX_BODIES` and `MAX_RESPONSES`
//! (503 beyond); a body or a receiver that stops is given up
//! (`crate::transfer`).  Without a valid token a body is kept up to
//! `MAX_ANONYMOUS_BODY`.
//!
//! # Wire format
//!
//! All bodies/headers use the serde-free framing in [`crate::wire`].  No JSON.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ── Rate-limiter map size cap ─────────────────────────────────────────────────

/// Hard cap on the number of keys tracked by each rate-limiter map (`rate_ip`
/// and `rate_account`).
///
/// ## Bounding strategy
///
/// On every `check_*` call we opportunistically sweep "idle" entries — buckets
/// that have refilled to capacity (i.e. the key hasn't made a request for long
/// enough that its bucket is full again).  Evicting an idle, full bucket is
/// **behavior-neutral**: a fresh insertion starts at full capacity anyway.
///
/// If the map is at or above `MAX_RATE_KEYS` even after sweeping idles, the
/// NEW key is treated as if its bucket were empty and the request is rejected
/// with 429 (fail-closed).  This means a flood of never-seen source IPs drives
/// no memory growth beyond the cap while self-limiting: the attacker's own
/// requests all return 429.  A legitimate active key — whose bucket is NOT full
/// and is therefore NOT swept — is never evicted by this mechanism.
const MAX_RATE_KEYS: usize = 100_000;

use axum::{
    body::Bytes,
    extract::{DefaultBodyLimit, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    response::Response,
    Router,
};
use tokio::sync::Semaphore;

use crate::account::AccountStore;
use crate::config::{RateLimiterConfig, RuntimeOptions};
use crate::reader::{AccountCopy, Gate, Reader, ReaderId};
use crate::relay::ChannelRegistry;
use crate::srp::SrpServerSession;
use crate::transfer::{BodyCollector, Budget};
use crate::wire::{self, HEADER_VV, HSTS_VALUE};
use sfs_sync::{SyncError, VersionVector};

/// Lock a server-state `Mutex`, recovering from poisoning instead of panicking.
///
/// A panic in one request handler while it holds a state mutex would otherwise
/// poison the lock and make **every** subsequent `.lock().expect(...)` panic too
/// — a single failed request cascading into a dead server. The server's
/// persistent state is transactional (the stores publish atomically),
/// and the in-memory maps are only mutated by non-panicking String ops, so
/// recovering the guard (`PoisonError::into_inner`) and carrying on is the safe,
/// available choice; the original panic is still logged.
pub(crate) trait LockRecover<T> {
    fn lock_recover(&self) -> std::sync::MutexGuard<'_, T>;
}

impl<T> LockRecover<T> for std::sync::Mutex<T> {
    fn lock_recover(&self) -> std::sync::MutexGuard<'_, T> {
        self.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

// ── Observability metrics (DH-2) ─────────────────────────────────────────────

/// Aggregate-only service metrics.
///
/// **Privacy posture:** every counter is a service-wide aggregate — no per-account,
/// per-IP, or per-key value is ever exposed.  The blind server must not surface
/// anything an operator (or an attacker who scrapes `/metrics`) could use to
/// correlate individual accounts.
pub struct Metrics {
    /// Total non-observability requests dispatched.
    requests_total: AtomicU64,
    /// Requests rejected with 401/403 (auth failure / wrong scope / bad proof).
    auth_failures_total: AtomicU64,
    /// Requests rejected with 429 (rate limit).
    rate_limited_total: AtomicU64,
    /// Process start, for `sfs_uptime_seconds`.
    start: std::time::Instant,
}

impl Metrics {
    fn new() -> Self {
        Self {
            requests_total: AtomicU64::new(0),
            auth_failures_total: AtomicU64::new(0),
            rate_limited_total: AtomicU64::new(0),
            start: std::time::Instant::now(),
        }
    }
}

impl Default for Metrics {
    fn default() -> Self {
        Self::new()
    }
}

// ── Token bucket rate limiter ─────────────────────────────────────────────────

/// A single token-bucket rate-limit slot for one key (IP or account string).
pub struct TokenBucket {
    tokens: f64,
    capacity: f64,
    /// Tokens added per second.
    refill_rate: f64,
    last_refill: std::time::Instant,
}

impl TokenBucket {
    fn new(capacity: f64, per_min: f64) -> Self {
        Self {
            tokens: capacity,
            capacity,
            refill_rate: per_min / 60.0,
            last_refill: std::time::Instant::now(),
        }
    }

    /// Returns `true` if the bucket would be at full capacity **right now**
    /// (i.e. enough time has elapsed since the last refill that tokens ≥
    /// capacity).  Used to identify idle/evictable entries without modifying
    /// the bucket state.
    fn is_full_now(&self) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        (self.tokens + elapsed * self.refill_rate) >= self.capacity
    }

    /// Returns `true` and consumes one token when the request is allowed.
    /// Returns `false` (without consuming) when the bucket is empty.
    fn check_and_consume(&mut self) -> bool {
        let now = std::time::Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.capacity);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

// ── Rate-limiter map eviction helpers ────────────────────────────────────────

/// Sweep `map` of idle (full-capacity) entries, then check whether inserting a
/// new key would exceed `cap`.
///
/// Returns `true` when there is room to insert (or the key already exists).
/// Returns `false` when the map is still at or above the cap after sweeping —
/// the caller should treat the new key as rate-limited (fail-closed).
///
/// This is a free function (not a method) so it can be called on a
/// `MutexGuard<HashMap<…>>` without borrow-checker friction.
///
/// Production callers pass [`MAX_RATE_KEYS`].  Test code may pass a smaller
/// value to verify the bounding logic without allocating 100 k buckets.
fn evict_idle_and_check_cap(map: &mut HashMap<String, TokenBucket>, key: &str, cap: usize) -> bool {
    if map.contains_key(key) {
        // Key already tracked — no cap concern; no eviction needed now.
        return true;
    }
    if map.len() < cap {
        // Still below the cap — no eviction needed.
        return true;
    }
    // At or above the cap.  Sweep idle (full-capacity) entries to reclaim space.
    map.retain(|_, bucket| !bucket.is_full_now());
    // After sweeping, check if there is now room.
    map.len() < cap
}

/// TEST-ONLY: call `evict_idle_and_check_cap` with an arbitrary cap, operating
/// on a plain `HashMap` (no mutex, no server).  Used by `limiter_map_is_bounded`
/// to verify the bounding + idle-eviction logic at small scale without a full
/// TLS server.
#[cfg(any(test, feature = "test-hooks"))]
pub fn test_evict_idle_and_check_cap(
    map: &mut HashMap<String, TokenBucket>,
    key: &str,
    cap: usize,
) -> bool {
    evict_idle_and_check_cap(map, key, cap)
}

/// TEST-ONLY: construct a `TokenBucket` for white-box testing of the eviction
/// helpers.  The bucket starts with `tokens` pre-set so callers can create
/// full (idle) or partially-drained (active) buckets without going through
/// `check_and_consume`.
#[cfg(any(test, feature = "test-hooks"))]
pub fn make_token_bucket(capacity: f64, per_min: f64, tokens: f64) -> TokenBucket {
    TokenBucket {
        tokens,
        capacity,
        refill_rate: per_min / 60.0,
        last_refill: std::time::Instant::now(),
    }
}

// ── Shared application state ─────────────────────────────────────────────────

/// The shared service state behind an [`Arc`].
///
/// * `accounts` — the durable [`AccountStore`] (credentials, wrapped keys,
///   recovery material, token table) behind a `Mutex`.
/// * `tokens` — opaque bearer-token → account map (populated on successful auth).
///   Changed only with `accounts` locked, so the persisted table and the one in
///   memory go through the same states.
/// * `handshakes` — SRP server sessions (each holds its secret `b`) between
///   `/v1/auth/step1` and `/v1/auth/step2`.
///
/// Locks are taken in this order: the switch of an account's reading client,
/// `accounts`, then any other.
pub struct AppState {
    accounts: Mutex<AccountStore>,
    tokens: Mutex<HashMap<String, TokenInfo>>,
    handshakes: Mutex<Handshakes>,
    /// The same for the **recovery** handshake.
    recovery_handshakes: Mutex<Handshakes>,
    /// Handlers running at once, all accounts together ([`MAX_HANDLERS`]).
    handlers: Arc<Semaphore>,
    /// Handlers running at once per account ([`MAX_ACCOUNT_HANDLERS`]).
    account_handlers: Mutex<HashMap<String, Arc<Semaphore>>>,
    /// Memory for request bodies ([`MAX_BODIES`]).
    pub(crate) bodies: Budget,
    /// Memory for responses on their way out ([`MAX_RESPONSES`]).
    pub(crate) responses: Budget,
    /// Bearer token time-to-live (seconds).  Set when minting tokens.
    token_ttl_secs: u64,
    /// Per-IP token buckets for auth endpoints.
    rate_ip: Mutex<HashMap<String, TokenBucket>>,
    /// Per-account token buckets for bearer-authenticated endpoints.
    rate_account: Mutex<HashMap<String, TokenBucket>>,
    /// Rate-limit configuration (capacities + refill rates).
    rate_cfg: RateLimiterConfig,
    /// Aggregate service metrics (DH-2).
    metrics: Metrics,
    /// When `false`, `GET /metrics` returns 404 (`SFS_METRICS=off`).  `/healthz`
    /// and `/readyz` are always served (orchestrators need them; both are
    /// content-free).  Default `true`.
    metrics_enabled: bool,
    /// Whether `/v1/register` takes new accounts.
    registration: bool,
    /// Peers (by CIDR) whose `X-Forwarded-For` header is trusted for real-client
    /// IP extraction (DH-4).  Empty ⇒ always use the direct peer IP.
    trusted_proxies: Vec<crate::config::Cidr>,
    /// Persist the (hashed) token table to the account store for restart
    /// survival and durable revocation (DH-3).  `false` ⇒ in-memory only.
    token_persist: bool,
    /// Relay channels and their rings (SaaS peering); RAM only.
    pub(crate) channels: ChannelRegistry,
    /// The relay's reading client; `None` without `SFS_READER_PATH`.
    pub(crate) reader: Option<Reader>,
    /// The replicas that are there, for each other (SaaS peering); RAM only.
    pub(crate) mediator: crate::mediator::Mediator,
}

/// The scope a bearer token was issued under.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TokenScope {
    /// Issued by the password SRP handshake (`/v1/auth/step2`).  Full access.
    Password,
    /// Issued by the recovery-code SRP handshake (`/v1/recovery-auth/step2`).
    /// Sufficient to read the recovery blob and update credentials, but nothing
    /// else.
    Recovery,
}

/// A bearer token's bound account + scope.
///
/// The token map is keyed by `SHA-256(raw token)` (hex), never the raw token —
/// so the persisted table (DH-3) and the in-memory map hold only hashes.
/// `expires_at` is a wall-clock [`SystemTime`](std::time::SystemTime) so it can
/// be persisted as an absolute unix timestamp and survive a restart.
#[derive(Clone, Debug)]
struct TokenInfo {
    account: String,
    scope: TokenScope,
    /// When this token expires.  Tokens past their expiry are treated as absent
    /// (rejected with 401 and evicted from the map).
    expires_at: std::time::SystemTime,
}

/// How long a client has between the two steps of an SRP handshake.
const HANDSHAKE_TTL: Duration = Duration::from_secs(60);
/// Open handshakes per account; one more replaces the oldest.
const MAX_ACCOUNT_HANDSHAKES: usize = 32;
/// Open handshakes of the server; one more is refused (503).
const MAX_HANDSHAKES: usize = 4096;

/// An SRP handshake between its two steps.
struct Handshake {
    /// Hash of the client's public key A, which both steps carry.
    a: String,
    started: Instant,
    /// The credentials the session was made from.
    salt: String,
    verifier: String,
    session: SrpServerSession,
}

/// The open SRP handshakes, by account and the client's A.
///
/// Anyone can start a handshake for any account name.  Kept by A, it does not
/// replace the one the account's owner has open.
#[derive(Default)]
struct Handshakes {
    by_account: HashMap<String, VecDeque<Handshake>>,
    open: usize,
}

impl Handshakes {
    /// Drop the handshakes past [`HANDSHAKE_TTL`].
    fn expire(&mut self) {
        self.by_account.retain(|_, open| {
            open.retain(|h| h.started.elapsed() < HANDSHAKE_TTL);
            !open.is_empty()
        });
        self.open = self.by_account.values().map(VecDeque::len).sum();
    }

    /// Keep `handshake` for step 2; `false` when the server holds too many.
    fn start(&mut self, account: &str, handshake: Handshake) -> bool {
        if self.open >= MAX_HANDSHAKES {
            self.expire();
            if self.open >= MAX_HANDSHAKES {
                return false;
            }
        }
        let open = self.by_account.entry(account.to_owned()).or_default();
        let before = open.len();
        open.retain(|h| h.a != handshake.a && h.started.elapsed() < HANDSHAKE_TTL);
        if open.len() >= MAX_ACCOUNT_HANDSHAKES {
            open.pop_front();
        }
        open.push_back(handshake);
        self.open = self.open - before + open.len();
        true
    }

    /// Take out the handshake of `account` for the client key hash `a`: a
    /// handshake has one attempt.
    fn take(&mut self, account: &str, a: &str) -> Option<Handshake> {
        let open = self.by_account.get_mut(account)?;
        let at = open.iter().position(|h| h.a == a)?;
        let found = open.remove(at)?;
        if open.is_empty() {
            self.by_account.remove(account);
        }
        self.open -= 1;
        (found.started.elapsed() < HANDSHAKE_TTL).then_some(found)
    }

    fn forget(&mut self, account: &str) {
        if let Some(open) = self.by_account.remove(account) {
            self.open -= open.len();
        }
    }
}

/// Handlers running at once.  They block on the stores' files, so they run on
/// threads of their own; one more waits.
const MAX_HANDLERS: usize = 32;

/// Handlers of one account running at once: requests for one channel wait for
/// each other, and must not take the threads from the other accounts.
const MAX_ACCOUNT_HANDLERS: usize = 8;

/// Memory the bodies of all requests take together; one more is refused (503).
const MAX_BODIES: usize = 256 * 1024 * 1024;

/// Memory the responses being sent take together; one more is refused (503).
const MAX_RESPONSES: usize = 256 * 1024 * 1024;

/// Longest request body without a valid token: the account routes need less.
const MAX_ANONYMOUS_BODY: usize = 64 * 1024;

impl AppState {
    fn new_with_rate_cfg(
        accounts: AccountStore,
        token_ttl_secs: u64,
        rate_cfg: RateLimiterConfig,
    ) -> Self {
        Self {
            accounts: Mutex::new(accounts),
            tokens: Mutex::new(HashMap::new()),
            handshakes: Mutex::new(Handshakes::default()),
            recovery_handshakes: Mutex::new(Handshakes::default()),
            handlers: Arc::new(Semaphore::new(MAX_HANDLERS)),
            account_handlers: Mutex::new(HashMap::new()),
            bodies: Budget::new(MAX_BODIES),
            responses: Budget::new(MAX_RESPONSES),
            token_ttl_secs,
            rate_ip: Mutex::new(HashMap::new()),
            rate_account: Mutex::new(HashMap::new()),
            rate_cfg,
            metrics: Metrics::new(),
            metrics_enabled: true,
            registration: true,
            trusted_proxies: Vec::new(),
            token_persist: true,
            channels: ChannelRegistry::default(),
            reader: None,
            mediator: Default::default(),
        }
    }

    /// Resolve the effective client IP for rate-limiting/attribution (DH-4).
    ///
    /// When `trusted_proxies` is non-empty AND the direct `peer_ip` is one of
    /// them, the rightmost-untrusted entry of `X-Forwarded-For` is used (the
    /// real client, skipping trusted proxy hops).  Otherwise — untrusted peer,
    /// no header, or malformed header — the direct `peer_ip` is used
    /// (fail-closed: a spoofed XFF from an untrusted peer is ignored).
    fn effective_ip(&self, peer_ip: IpAddr, headers: &HeaderMap) -> IpAddr {
        if self.trusted_proxies.is_empty()
            || !self.trusted_proxies.iter().any(|c| c.contains(&peer_ip))
        {
            return peer_ip;
        }
        let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) else {
            return peer_ip;
        };
        // Walk right-to-left, skipping trusted hops; first untrusted, parseable
        // address is the real client.
        for part in xff.split(',').rev() {
            let Ok(ip) = part.trim().parse::<IpAddr>() else {
                // Unparseable hop → stop and fall back (fail-closed).
                return peer_ip;
            };
            if !self.trusted_proxies.iter().any(|c| c.contains(&ip)) {
                return ip;
            }
        }
        peer_ip
    }

    /// Insert a freshly minted token (keyed by its hash) and, if persistence is
    /// enabled, write the updated table to the account store (DH-3).  A write
    /// error is logged but not fatal: the token holds until a restart.
    fn insert_token(&self, accounts: &mut AccountStore, raw_token: &str, info: TokenInfo) {
        let blob = {
            let now = std::time::SystemTime::now();
            let mut map = self.tokens.lock_recover();
            map.retain(|_, held| held.expires_at > now);
            map.insert(hash_token(raw_token), info);
            serialize_tokens(&map)
        };
        if self.token_persist {
            if let Err(e) = accounts.persist_tokens(&blob) {
                tracing::warn!(error = %e, "failed to persist token table");
            }
        }
    }

    /// Revoke every token `gone(hash, info)` names.  Persisted before it takes
    /// effect: on `Err` nothing is revoked, and no token comes back with a
    /// restart after `Ok`.
    fn revoke_tokens(
        &self,
        accounts: &mut AccountStore,
        gone: impl Fn(&str, &TokenInfo) -> bool,
    ) -> crate::Result<()> {
        let mut left = self.tokens.lock_recover().clone();
        left.retain(|hash, info| !gone(hash, info));
        if self.token_persist {
            accounts.persist_tokens(&serialize_tokens(&left))?;
        }
        *self.tokens.lock_recover() = left;
        Ok(())
    }

    /// Resolve the account a request belongs to, by its account or channel
    /// token; `None` without a valid one.
    fn caller(&self, headers: &HeaderMap) -> Option<String> {
        if let Some(info) = authed_token(self, headers) {
            return Some(info.account);
        }
        Some(self.channels.token(bearer(headers)?)?.account().to_owned())
    }

    /// Start collecting the body of a request to `path`.  Without a valid token
    /// only a short one is kept; a longer one is read and dropped, and the
    /// answer is the one the route gives without a token.
    fn collect_body(&self, path: &str, headers: &HeaderMap) -> BodyCollector<'_> {
        if self.caller(headers).is_some() {
            return BodyCollector::new(&self.bodies, MAX_BODY_BYTES, StatusCode::PAYLOAD_TOO_LARGE);
        }
        let open = path == "/v1/register" || path.starts_with("/v1/auth/") || path.starts_with("/v1/recovery-auth/");
        let refusal = if open { StatusCode::PAYLOAD_TOO_LARGE } else { StatusCode::UNAUTHORIZED };
        BodyCollector::new(&self.bodies, MAX_ANONYMOUS_BODY, refusal)
    }

    /// The handler permits of `account`.
    fn handlers_of(&self, account: &str) -> Arc<Semaphore> {
        let mut held = self.account_handlers.lock_recover();
        if let Some(permits) = held.get(account) {
            return Arc::clone(permits);
        }
        if held.len() >= 1024 {
            // Only those a request holds are in use.
            held.retain(|_, permits| Arc::strong_count(permits) > 1);
        }
        let permits = Arc::new(Semaphore::new(MAX_ACCOUNT_HANDLERS));
        held.insert(account.to_owned(), Arc::clone(&permits));
        permits
    }

    /// Restore the token table from the account store on startup (DH-3).
    /// Expired entries are dropped during parse.  No-op when `token_persist` is
    /// off or no table was ever written.
    fn restore_tokens(&self) {
        if !self.token_persist {
            return;
        }
        let blob = {
            let accounts = self.accounts.lock_recover();
            match accounts.load_tokens() {
                Ok(Some(b)) => b,
                Ok(None) => return,
                Err(e) => {
                    tracing::warn!(error = %e, "failed to load persisted token table");
                    return;
                }
            }
        };
        let restored = deserialize_tokens(&blob);
        let mut map = self.tokens.lock_recover();
        *map = restored;
    }

    /// Check and consume one token from the per-IP auth bucket.
    ///
    /// Returns `true` if the request is within the rate limit (allowed),
    /// `false` if the bucket is empty (should be rejected with 429).
    ///
    /// Before inserting a new key the map is opportunistically swept of idle
    /// (full-capacity) buckets.  If the map is still at [`MAX_RATE_KEYS`] after
    /// sweeping, the new IP is rejected with 429 (fail-closed; see module-level
    /// constant for the detailed rationale).
    fn check_ip_rate(&self, ip: IpAddr) -> bool {
        let key = ip.to_string();
        let mut map = self.rate_ip.lock_recover();
        if !evict_idle_and_check_cap(&mut map, &key, MAX_RATE_KEYS) {
            // Map is at the hard cap even after idle-sweep; treat as rate-limited.
            return false;
        }
        let bucket = map.entry(key).or_insert_with(|| {
            TokenBucket::new(
                self.rate_cfg.auth_burst as f64,
                self.rate_cfg.auth_per_min,
            )
        });
        bucket.check_and_consume()
    }

    /// Check and consume one token from the per-account bucket (applied to
    /// requests carrying a password-scoped bearer token; see
    /// [`check_token_rate`](Self::check_token_rate)).
    ///
    /// Returns `true` if the request is within the rate limit (allowed),
    /// `false` if the bucket is empty (should be rejected with 429).
    ///
    /// Before inserting a new key the map is opportunistically swept of idle
    /// (full-capacity) buckets.  If the map is still at [`MAX_RATE_KEYS`] after
    /// sweeping, the new account is rejected with 429 (fail-closed).
    pub(crate) fn check_account_rate(&self, account: &str) -> bool {
        let mut map = self.rate_account.lock_recover();
        if !evict_idle_and_check_cap(&mut map, account, MAX_RATE_KEYS) {
            return false;
        }
        let bucket = map.entry(account.to_owned()).or_insert_with(|| {
            TokenBucket::new(
                self.rate_cfg.transport_burst as f64,
                self.rate_cfg.transport_per_min,
            )
        });
        bucket.check_and_consume()
    }

    /// Per-account rate limit by token scope.
    ///
    /// A password-scoped token consumes from the account's bucket
    /// ([`check_account_rate`](Self::check_account_rate)).  A recovery-scoped
    /// token is exempt: otherwise anyone holding a password-scoped token could
    /// drain the bucket and lock the recovery flow out with 429.  The recovery
    /// path stays bounded by the per-IP limit on its SRP steps.
    ///
    /// Returns `true` if the request is allowed.
    fn check_token_rate(&self, info: &TokenInfo) -> bool {
        match info.scope {
            TokenScope::Password => self.check_account_rate(&info.account),
            TokenScope::Recovery => true,
        }
    }

    /// Run `f` with the copy the reading client keeps for `account`: `None`
    /// when the server has no reading client or the account switched it off.
    /// The switch stays as it is until `f` returns.  A read error of the switch
    /// is `Err`, never taken as "off".
    pub(crate) fn with_reader<R>(
        &self,
        account: &str,
        f: impl FnOnce(Option<AccountCopy<'_>>) -> R,
    ) -> crate::Result<R> {
        let Some(reader) = &self.reader else {
            return Ok(f(None));
        };
        let gate = reader.gate(account);
        reader.with_copy(&gate, || self.accounts.lock_recover().reader_id(account), f)
    }

    /// Switch the reading client of `account` on or off.
    fn switch_reader(&self, reader: &Reader, account: &str, on: bool) -> crate::Result<Option<ReaderId>> {
        let gate: Arc<Gate> = reader.gate(account);
        let stored = || self.accounts.lock_recover().reader_id(account);
        // A value that does not decode names no copy; switching replaces it.
        let load = || {
            Ok(stored().unwrap_or_else(|e| {
                tracing::error!(error = %e, "reading client: switch unreadable, replaced");
                None
            }))
        };
        let store = || self.accounts.lock_recover().set_reader(account, on);
        reader.switch(account, &gate, load, store, on)
    }

    /// Flush and checkpoint the account store and the reading client's store.
    ///
    /// Called on graceful shutdown after all request handling has stopped.
    /// Holds each store's mutex for the duration of its checkpoint.  The two
    /// checkpoints run independently: a failure of one does not skip the
    /// other.  Every failure is returned, together in one
    /// [`SyncError::Io`].
    pub fn checkpoint(&self) -> crate::Result<()> {
        let accounts = self.accounts.lock_recover().checkpoint();
        let reader = match &self.reader {
            Some(reader) => reader.checkpoint(),
            None => Ok(()),
        };
        let failures: Vec<String> = [("account store", accounts), ("reading client", reader)]
            .into_iter()
            .filter_map(|(what, result)| result.err().map(|e| format!("{what}: {e}")))
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(SyncError::Io(format!("checkpoint failed: {}", failures.join("; "))))
        }
    }

    /// TEST-ONLY: scan every stored byte of the account container across ALL
    /// accounts (crosses the per-account isolation boundary on purpose) to
    /// assert no plaintext marker leaked into it.  Never part of the production
    /// request surface.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn contains_marker(&self, marker: &[u8]) -> bool {
        let accounts = self.accounts.lock_recover();
        accounts.contains_bytes(marker)
    }

    /// TEST-ONLY: return `true` if the given bearer token is still present in
    /// the token map (i.e. has NOT been evicted).  Used to verify that the
    /// TTL-expiry eviction path actually removed the token from the map.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn token_is_present(&self, token: &str) -> bool {
        self.tokens
            .lock_recover()
            .contains_key(&hash_token(token))
    }

    /// TEST-ONLY: return the current number of entries in the per-IP rate-limiter
    /// map.  Used to assert that the map stays bounded under IP-flood load.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn rate_ip_map_len(&self) -> usize {
        self.rate_ip.lock_recover().len()
    }

    /// TEST-ONLY: return `true` if the per-IP rate-limiter map contains `ip`.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn rate_ip_has_key(&self, ip: &str) -> bool {
        self.rate_ip.lock_recover().contains_key(ip)
    }

    /// TEST-ONLY: expose [`MAX_RATE_KEYS`] so test code can derive flood sizes
    /// without duplicating the constant.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn max_rate_keys() -> usize {
        MAX_RATE_KEYS
    }

    /// TEST-ONLY: call `check_ip_rate` from outside the crate (e.g. integration
    /// tests) so the bounded-map test can drive the limiter without going
    /// through the HTTP stack.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn test_check_ip_rate(&self, ip: IpAddr) -> bool {
        self.check_ip_rate(ip)
    }
}

/// Shared application state: `Arc<AppState>`.
pub type Shared = Arc<AppState>;

// ── Constants ────────────────────────────────────────────────────────────────

// Maximum accepted request-body size (16 MiB); defined in `config` next to
// the ring limits it also caps.
pub(crate) use crate::config::MAX_BODY_BYTES;

// ── Shared request dispatch ──────────────────────────────────────────────────

/// Central request dispatcher — called by BOTH the axum (h2/h1) layer and the
/// raw h3 accept loop.
///
/// Returns `(status_code, response_headers, body_bytes)`.  The caller is
/// responsible for stitching these into the appropriate protocol response.
///
/// **Note:** `path` is the URL path only (e.g. `/v1/wrapped`); `query` is the
/// raw query string (without the `?`), if any.
///
/// A ring read waits here, without a thread.  Every other request works on
/// files and runs on a blocking thread, at most `MAX_HANDLERS` at once and
/// `MAX_ACCOUNT_HANDLERS` per account; the others wait their turn.
pub async fn dispatch(
    method: &Method,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
    body: Bytes,
    state: &Shared,
    peer_ip: IpAddr,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    // ── Observability (DH-2): no auth, no rate-limit, aggregate-only ─────────
    // These bypass the counters below so health-check / scrape traffic does not
    // inflate request metrics.
    match (method, path) {
        (&Method::GET, "/healthz") => return plain_text_ok("ok\n"),
        (&Method::GET, "/readyz") => {
            let state = Arc::clone(state);
            return on_a_thread(move || readiness(&state)).await;
        }
        (&Method::GET, "/metrics") => {
            return if state.metrics_enabled {
                metrics_text(state)
            } else {
                plain_err(StatusCode::NOT_FOUND, "")
            };
        }
        _ => {}
    }

    let (status, resp_headers, body) = if crate::relay::is_ring_read(method, path) {
        crate::relay::read_ring(path, query, headers, state).await
    } else {
        let account_permit = match state.caller(headers) {
            Some(account) => state.handlers_of(&account).acquire_owned().await.ok(),
            None => None,
        };
        let permit = Arc::clone(&state.handlers).acquire_owned().await.ok();
        let (method, path, headers) = (method.clone(), path.to_owned(), headers.clone());
        let state = Arc::clone(state);
        on_a_thread(move || {
            let _permits = (account_permit, permit);
            dispatch_blocking(&method, &path, &headers, body, &state, peer_ip)
        })
        .await
    };

    // Centralized aggregate counters (no per-account/per-IP data).
    state.metrics.requests_total.fetch_add(1, Ordering::Relaxed);
    match status {
        StatusCode::TOO_MANY_REQUESTS => {
            state.metrics.rate_limited_total.fetch_add(1, Ordering::Relaxed);
        }
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            state.metrics.auth_failures_total.fetch_add(1, Ordering::Relaxed);
        }
        _ => {}
    }

    (status, resp_headers, body)
}

/// Run a handler on a blocking thread.  One that panics answers 500.
async fn on_a_thread<F>(handler: F) -> (StatusCode, HeaderMap, Vec<u8>)
where
    F: FnOnce() -> (StatusCode, HeaderMap, Vec<u8>) + Send + 'static,
{
    tokio::task::spawn_blocking(handler).await.unwrap_or_else(|e| {
        tracing::error!(error = %e, "request handler failed");
        plain_err(StatusCode::INTERNAL_SERVER_ERROR, "")
    })
}

/// Plain-text 200 OK (for `/healthz`).
fn plain_text_ok(body: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut h = HeaderMap::new();
    h.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    (StatusCode::OK, h, body.as_bytes().to_vec())
}

/// Readiness probe: exercise the account-store read path cheaply.  `200` when
/// the store answers, `503` otherwise.  Uses a lookup for a reserved
/// never-registered account so it neither mutates state nor reveals any real
/// account.
fn readiness(state: &AppState) -> (StatusCode, HeaderMap, Vec<u8>) {
    let accounts = state.accounts.lock_recover();
    match accounts.get_credentials("\u{0}readyz-probe") {
        Ok(_) => plain_text_ok("ready\n"),
        Err(_) => plain_err(StatusCode::SERVICE_UNAVAILABLE, ""),
    }
}

/// Render `/metrics` in Prometheus text exposition format (v0.0.4).
///
/// Aggregate-only; hand-rolled (no serde), matching the crate's serde-free wire
/// convention.  `sfs_tokens_active` is a gauge read from the live token map
/// length (a count, not any token value).
fn metrics_text(state: &AppState) -> (StatusCode, HeaderMap, Vec<u8>) {
    let m = &state.metrics;
    let requests = m.requests_total.load(Ordering::Relaxed);
    let auth_failures = m.auth_failures_total.load(Ordering::Relaxed);
    let rate_limited = m.rate_limited_total.load(Ordering::Relaxed);
    let uptime = m.start.elapsed().as_secs();
    let tokens_active = state.tokens.lock_recover().len();

    let mut out = String::with_capacity(1024);
    out.push_str("# HELP sfs_requests_total Total non-observability requests dispatched.\n");
    out.push_str("# TYPE sfs_requests_total counter\n");
    out.push_str(&format!("sfs_requests_total {requests}\n"));
    out.push_str("# HELP sfs_auth_failures_total Requests rejected with 401/403.\n");
    out.push_str("# TYPE sfs_auth_failures_total counter\n");
    out.push_str(&format!("sfs_auth_failures_total {auth_failures}\n"));
    out.push_str("# HELP sfs_rate_limited_total Requests rejected with 429.\n");
    out.push_str("# TYPE sfs_rate_limited_total counter\n");
    out.push_str(&format!("sfs_rate_limited_total {rate_limited}\n"));
    out.push_str("# HELP sfs_tokens_active Currently held bearer tokens (count only).\n");
    out.push_str("# TYPE sfs_tokens_active gauge\n");
    out.push_str(&format!("sfs_tokens_active {tokens_active}\n"));
    out.push_str("# HELP sfs_uptime_seconds Seconds since process start.\n");
    out.push_str("# TYPE sfs_uptime_seconds gauge\n");
    out.push_str(&format!("sfs_uptime_seconds {uptime}\n"));
    out.push_str("# HELP sfs_build_info Build metadata (constant 1).\n");
    out.push_str("# TYPE sfs_build_info gauge\n");
    out.push_str(&format!(
        "sfs_build_info{{version=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION")
    ));

    let mut h = HeaderMap::new();
    h.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    (StatusCode::OK, h, out.into_bytes())
}

/// Serve every request but ring reads.
fn dispatch_blocking(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
    state: &AppState,
    peer_ip: IpAddr,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    // Resolve the effective client IP once (honours trusted-proxy XFF, DH-4);
    // every rate-limit check below uses it.
    let peer_ip = state.effective_ip(peer_ip, headers);
    // Route based on method + path.  Path params are extracted inline.
    match (method, path) {
        // ── Auth ──────────────────────────────────────────────────────────
        (&Method::POST, "/v1/register") => {
            if !state.check_ip_rate(peer_ip) {
                return plain_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
            }
            if !state.registration {
                return plain_err(StatusCode::FORBIDDEN, "registration is off");
            }
            let Some(req) = wire::parse_register(&body) else {
                return plain_err(StatusCode::BAD_REQUEST, "malformed register body");
            };
            let mut accounts = state.accounts.lock_recover();
            // Insert-only: refuse to overwrite an existing account.  An
            // unauthenticated register that clobbered an existing verifier would
            // be an account-takeover vector.  Existing accounts must change
            // credentials via the authenticated `/v1/credential-update` path.
            // (First-time signup of a *fresh* account stays open — normal.)
            let registered = match accounts.register(&req.account, &req.salt, &req.verifier) {
                Ok(r) => r,
                Err(_) => return plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error"),
            };
            if !registered {
                return plain_err(StatusCode::CONFLICT, "account already exists");
            }
            if let Some(wrapped) = req.wrapped {
                if accounts.put_wrapped_key(&req.account, wrapped).is_err() {
                    return plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error");
                }
            }
            empty_ok()
        }

        (&Method::POST, "/v1/auth/step1") => start_handshake(state, TokenScope::Password, &body, peer_ip),
        (&Method::POST, "/v1/auth/step2") => finish_handshake(state, TokenScope::Password, &body, peer_ip),

        // ── Recovery-scoped auth (code-authenticated, never the password) ────
        (&Method::POST, "/v1/recovery-auth/step1") => start_handshake(state, TokenScope::Recovery, &body, peer_ip),
        (&Method::POST, "/v1/recovery-auth/step2") => finish_handshake(state, TokenScope::Recovery, &body, peer_ip),

        // ── Recovery credential upload (authenticated; sets the recovery
        //    verifier derived from the recovery code) ──────────────────────────
        (&Method::PUT, "/v1/recovery-credential") => {
            // Setting the recovery credential requires a full (password-scoped)
            // token — only the legitimate account holder configures recovery.
            let Some(account) = authed_account(state, headers) else {
                return plain_err(StatusCode::UNAUTHORIZED, "");
            };
            if !state.check_account_rate(&account) {
                return plain_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
            }
            let Some((salt, verifier)) = wire::parse_salt_verifier(&body) else {
                return plain_err(StatusCode::BAD_REQUEST, "malformed recovery-credential body");
            };
            let mut accounts = state.accounts.lock_recover();
            if accounts.put_recovery_credentials(&account, &salt, &verifier).is_err() {
                return plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error");
            }
            // What the replaced code opened ends with it.
            state.recovery_handshakes.lock_recover().forget(&account);
            let of_old_code = |_: &str, t: &TokenInfo| t.account == account && t.scope == TokenScope::Recovery;
            match state.revoke_tokens(&mut accounts, of_old_code) {
                Ok(()) => empty_ok(),
                Err(e) => {
                    tracing::error!(error = %e, "recovery credential replaced, tokens not revoked");
                    plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error")
                }
            }
        }

        // ── Credential update (authenticated; replaces the password SRP
        //    verifier, optionally the wrapped key) ─────────────────────────────
        (&Method::POST, "/v1/credential-update") => {
            // Accept EITHER a password-scoped token (normal password change) or a
            // recovery-scoped token (proof of the recovery code authorises the
            // lost-password reset).
            let Some(token_info) = authed_token(state, headers) else {
                return plain_err(StatusCode::UNAUTHORIZED, "");
            };
            // Password scope only; a recovery-scoped reset is exempt.
            if !state.check_token_rate(&token_info) {
                return plain_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
            }
            let Some(req) = wire::parse_credential_update(&body) else {
                return plain_err(StatusCode::BAD_REQUEST, "malformed credential-update body");
            };
            let account = &token_info.account;
            let mut accounts = state.accounts.lock_recover();
            // The account must already exist (update, not create).
            match accounts.account_exists(account) {
                Ok(true) => {}
                Ok(false) => return plain_err(StatusCode::NOT_FOUND, ""),
                Err(_) => return plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error"),
            }
            if accounts.update_credentials(account, &req.salt, &req.verifier).is_err() {
                return plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error");
            }
            let wrapped = match req.wrapped {
                Some(wrapped) => accounts.put_wrapped_key(account, wrapped),
                None => Ok(()),
            };
            // Whoever logged in with the replaced password is out: every token
            // of the account, its channel tokens and open handshakes.  Only the
            // password-scoped token of this request stays; a recovery-scoped
            // one is good for a single reset.
            state.handshakes.lock_recover().forget(account);
            state.recovery_handshakes.lock_recover().forget(account);
            let own = bearer(headers).map(hash_token);
            let revoked = state.revoke_tokens(&mut accounts, |hash, t| {
                t.account == *account && !(t.scope == TokenScope::Password && own.as_deref() == Some(hash))
            });
            state.channels.revoke_tokens(account);
            state.mediator.close(account);
            match wrapped.and(revoked) {
                Ok(()) => empty_ok(),
                Err(e) => {
                    tracing::error!(error = %e, "credential update incomplete");
                    plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error")
                }
            }
        }

        (&Method::GET, "/v1/wrapped") => {
            let Some(account) = authed_account(state, headers) else {
                return plain_err(StatusCode::UNAUTHORIZED, "");
            };
            if !state.check_account_rate(&account) {
                return plain_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
            }
            let accounts = state.accounts.lock_recover();
            match accounts.get_wrapped_key(&account) {
                Ok(Some(blob)) => bin_ok(blob),
                Ok(None) => plain_err(StatusCode::NOT_FOUND, ""),
                Err(_) => plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error"),
            }
        }

        // ── Recovery blob: PUT/GET /v1/recovery ──────────────────────────

        (&Method::PUT, "/v1/recovery") => {
            let Some(account) = authed_account(state, headers) else {
                return plain_err(StatusCode::UNAUTHORIZED, "");
            };
            if !state.check_account_rate(&account) {
                return plain_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
            }
            if body.len() > MAX_BODY_BYTES {
                return plain_err(StatusCode::PAYLOAD_TOO_LARGE, "body too large");
            }
            let mut accounts = state.accounts.lock_recover();
            if accounts.put_recovery_blob(&account, body.to_vec()).is_err() {
                return plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error");
            }
            empty_ok()
        }

        (&Method::GET, "/v1/recovery") => {
            // A recovery-scoped token (the whole point of recovery) OR a
            // password-scoped token may read the recovery blob.
            let Some(token_info) = authed_token(state, headers) else {
                return plain_err(StatusCode::UNAUTHORIZED, "");
            };
            // Password scope only; a recovery-scoped read is exempt.
            if !state.check_token_rate(&token_info) {
                return plain_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
            }
            let accounts = state.accounts.lock_recover();
            match accounts.get_recovery_blob(&token_info.account) {
                Ok(Some(blob)) => bin_ok(blob),
                Ok(None) => plain_err(StatusCode::NOT_FOUND, ""),
                Err(_) => plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error"),
            }
        }

        // ── Reading client switch ──────────────────────────────────
        (&Method::PUT, "/v1/reader") | (&Method::GET, "/v1/reader") => {
            reader_switch(method, headers, &body, state)
        }

        // ── Relay: channel join, ring and the reading client's data routes
        //    (SaaS peering, F-A2..F-A6) ──────────────────────────────────────
        (_, p) if p.starts_with("/v1/ch/") => {
            crate::relay::dispatch_channel(method, p, headers, body, state)
        }

        _ => plain_err(StatusCode::NOT_FOUND, ""),
    }
}

/// The account's stored salt and verifier for `scope`.
fn credentials(
    accounts: &AccountStore,
    scope: TokenScope,
    account: &str,
) -> crate::Result<Option<(String, String)>> {
    match scope {
        TokenScope::Password => accounts.get_credentials(account),
        TokenScope::Recovery => accounts.get_recovery_credentials(account),
    }
}

impl AppState {
    fn handshakes(&self, scope: TokenScope) -> &Mutex<Handshakes> {
        match scope {
            TokenScope::Password => &self.handshakes,
            TokenScope::Recovery => &self.recovery_handshakes,
        }
    }
}

/// `POST /v1/auth/step1` and `/v1/recovery-auth/step1`: answer salt and B.
fn start_handshake(
    state: &AppState,
    scope: TokenScope,
    body: &[u8],
    peer_ip: IpAddr,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    if !state.check_ip_rate(peer_ip) {
        return plain_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    let Some((account, a_hex)) = wire::parse_step1(body) else {
        return plain_err(StatusCode::BAD_REQUEST, "malformed step1 body");
    };
    let found = credentials(&state.accounts.lock_recover(), scope, &account);
    let (salt, verifier) = match found {
        Ok(Some(found)) => found,
        Ok(None) => return plain_err(StatusCode::UNAUTHORIZED, ""),
        Err(_) => return plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error"),
    };
    let Ok(session) = SrpServerSession::new(&salt, &verifier) else {
        return plain_err(StatusCode::INTERNAL_SERVER_ERROR, "srp error");
    };
    let answer = wire::frame_step1_resp(&salt, &session.step1());
    let handshake = Handshake { a: hash_token(&a_hex), started: Instant::now(), salt, verifier, session };
    if !state.handshakes(scope).lock_recover().start(&account, handshake) {
        return plain_err(StatusCode::SERVICE_UNAVAILABLE, "too many open handshakes");
    }
    bin_ok(answer)
}

/// `POST /v1/auth/step2` and `/v1/recovery-auth/step2`: check the client's
/// proof, answer the server's and a token.
fn finish_handshake(
    state: &AppState,
    scope: TokenScope,
    body: &[u8],
    peer_ip: IpAddr,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    if !state.check_ip_rate(peer_ip) {
        return plain_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    let Some((account, a_hex, m1)) = wire::parse_step2(body) else {
        return plain_err(StatusCode::BAD_REQUEST, "malformed step2 body");
    };
    let Some(open) = state.handshakes(scope).lock_recover().take(&account, &hash_token(&a_hex)) else {
        return plain_err(StatusCode::UNAUTHORIZED, "");
    };
    let Ok(m2) = open.session.step2(&a_hex, &m1) else {
        return plain_err(StatusCode::UNAUTHORIZED, "");
    };
    // The proof is one for the credentials of step 1.  Replaced since, they
    // open nothing; the lock keeps them until the token is in the table.
    let mut accounts = state.accounts.lock_recover();
    match credentials(&accounts, scope, &account) {
        Ok(Some((salt, verifier))) if salt == open.salt && verifier == open.verifier => {}
        Ok(_) => return plain_err(StatusCode::UNAUTHORIZED, ""),
        Err(_) => return plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error"),
    }
    let token = mint_token();
    let info = TokenInfo { account, scope, expires_at: token_expiry(state.token_ttl_secs) };
    state.insert_token(&mut accounts, &token, info);
    bin_ok(wire::frame_step2_resp(&m2, &token))
}

/// `PUT /v1/reader` (body one byte: 1 on, 0 off) and `GET /v1/reader`
/// (answer the byte 0, or the byte 1 and the copy's 16-byte id) for the
/// token's account.
///
/// Switching off deletes the account's copy before the answer.
///
/// Password-scoped token (401), then the account's rate (429, via
/// [`AppState::check_token_rate`]), then 501 when the server runs without
/// `SFS_READER_PATH`.  A body other than one byte 0 or 1 is 400.
fn reader_switch(
    method: &Method,
    headers: &HeaderMap,
    body: &[u8],
    state: &AppState,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let Some(token_info) = authed_token(state, headers) else {
        return plain_err(StatusCode::UNAUTHORIZED, "");
    };
    if token_info.scope != TokenScope::Password {
        return plain_err(StatusCode::UNAUTHORIZED, "");
    }
    if !state.check_token_rate(&token_info) {
        return plain_err(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
    }
    let Some(reader) = &state.reader else {
        return plain_err(StatusCode::NOT_IMPLEMENTED, "no reading client (SFS_READER_PATH)");
    };
    let account = &token_info.account;
    let result = if *method == Method::PUT {
        let on = match body {
            [0] => false,
            [1] => true,
            _ => return plain_err(StatusCode::BAD_REQUEST, "reader body must be one byte, 0 or 1"),
        };
        state.switch_reader(reader, account, on).map(|_| Vec::new())
    } else {
        state.with_reader(account, |copy| match copy {
            Some(copy) => [&[1][..], &copy.id()].concat(),
            None => vec![0],
        })
    };
    match result {
        Ok(answer) if answer.is_empty() => empty_ok(),
        Ok(answer) => bin_ok(answer),
        Err(e) => {
            tracing::error!(error = %e, "reading client: switch failed");
            plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error")
        }
    }
}

// ── Path parsing helpers ─────────────────────────────────────────────────────

pub(crate) fn parse_block_path(path: &str) -> Option<(sfs_sync::Uuid, u32, u64)> {
    // /v1/block/<uuid_hex>/<frag>/<version>
    let rest = path.strip_prefix("/v1/block/")?;
    let mut parts = rest.splitn(3, '/');
    let uuid_hex = parts.next()?;
    let frag_str = parts.next()?;
    let version_str = parts.next()?;
    let uuid = wire::uuid_from_hex(uuid_hex)?;
    let frag: u32 = frag_str.parse().ok()?;
    let version: u64 = version_str.parse().ok()?;
    Some((uuid, frag, version))
}

pub(crate) fn parse_uuid_path(path: &str, prefix: &str) -> Option<sfs_sync::Uuid> {
    let rest = path.strip_prefix(prefix)?;
    // Strip any trailing components (there should be none, but be defensive).
    let uuid_hex = rest.split('/').next()?;
    wire::uuid_from_hex(uuid_hex)
}

// ── Response builder helpers (protocol-neutral) ──────────────────────────────

/// Status-only 200 OK with no body.
pub(crate) fn empty_ok() -> (StatusCode, HeaderMap, Vec<u8>) {
    (StatusCode::OK, HeaderMap::new(), Vec::new())
}

/// Binary 200 OK with `application/octet-stream` body.
pub(crate) fn bin_ok(body: Vec<u8>) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut h = HeaderMap::new();
    h.insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    (StatusCode::OK, h, body)
}

/// Plain-text error with no body (body is used only for 4xx/5xx logging).
pub(crate) fn plain_err(status: StatusCode, _msg: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
    (status, HeaderMap::new(), Vec::new())
}

// ── Batched block transfer: shared handler bodies (store server + p2p) ───────

/// Byte budget for one `/v1/blocks-get` response.  The server returns an
/// in-order prefix of the requested blocks that fits under this budget (always
/// at least one, so the client makes progress); the client re-requests the tail.
/// Bounds both server and client memory well under `MAX_BODY_BYTES`.
pub(crate) const BLOCKS_GET_RESPONSE_BUDGET: usize = 8 * 1024 * 1024;

/// Apply a batch of block puts (insert-if-absent), stopping at the first error.
/// Retrying the whole batch is safe (each `put` is an idempotent no-op on an
/// existing key).
pub(crate) fn apply_block_puts<F>(
    blocks: Vec<(sfs_sync::Uuid, u32, u64, Vec<u8>)>,
    mut put: F,
) -> Result<(), SyncError>
where
    F: FnMut(sfs_sync::Uuid, u32, u64, Vec<u8>) -> Result<(), SyncError>,
{
    for (uuid, frag, version, ct) in blocks {
        put(uuid, frag, version, ct)?;
    }
    Ok(())
}

/// Collect a batch of block gets in order, stopping BEFORE the accumulated
/// response would exceed [`BLOCKS_GET_RESPONSE_BUDGET`] — but always returning
/// at least one block so the client always progresses.  An absent block becomes
/// an empty blob (the "absent" sentinel; a real block always carries a ≥2-byte
/// suite prefix).  Returns fewer than `keys.len()` blobs when the budget is hit.
pub(crate) fn collect_block_gets<F>(
    keys: Vec<(sfs_sync::Uuid, u32, u64)>,
    mut get: F,
) -> Result<Vec<Vec<u8>>, SyncError>
where
    F: FnMut(sfs_sync::Uuid, u32, u64) -> Result<Option<Vec<u8>>, SyncError>,
{
    let mut out: Vec<Vec<u8>> = Vec::with_capacity(keys.len());
    let mut bytes = 0usize;
    for (uuid, frag, version) in keys {
        let blob = get(uuid, frag, version)?.unwrap_or_default();
        if !out.is_empty() && bytes + blob.len() > BLOCKS_GET_RESPONSE_BUDGET {
            break;
        }
        bytes += blob.len();
        out.push(blob);
    }
    Ok(out)
}

/// The answer for a [`SyncError`] of a data route.  A refusal of a pushed
/// record or block carries its cause in the body ([`wire::frame_refusal`]);
/// the other bodies are empty, but for the limit of an entry too large.
pub(crate) fn sync_err(e: SyncError) -> (StatusCode, HeaderMap, Vec<u8>) {
    let status = match &e {
        SyncError::NotFound => StatusCode::NOT_FOUND,
        SyncError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        SyncError::WriterSetDowngrade(_)
        | SyncError::PathConflict(_)
        | SyncError::KeyUnavailable { .. }
        | SyncError::GrantV1 { .. }
        | SyncError::GrantUnreadable(_)
        | SyncError::GrantRefused(_) => StatusCode::CONFLICT,
        SyncError::RecordRejected(_) | SyncError::BlockRejected { .. } | SyncError::BlockUnreadable { .. } => {
            StatusCode::FORBIDDEN
        }
        // The body names the limit, so the client can report it.
        SyncError::EntryTooLarge { limit } => {
            return (StatusCode::PAYLOAD_TOO_LARGE, HeaderMap::new(), limit.to_le_bytes().to_vec())
        }
        // A refusal the ring client received; the server answers with the
        // status it names.
        SyncError::EntryRefused { status } => {
            StatusCode::from_u16(*status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
        }
    };
    (status, HeaderMap::new(), wire::frame_refusal(&e).unwrap_or_default())
}

// ── Common request helpers ───────────────────────────────────────────────────

/// The raw token in `Authorization: Bearer …`.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers.get("authorization")?.to_str().ok()?.strip_prefix("Bearer ")
}

/// Resolve the bearer token in `Authorization` to its `TokenInfo` (account +
/// scope), or `None` when absent/invalid/expired.
fn authed_token(state: &AppState, headers: &HeaderMap) -> Option<TokenInfo> {
    let key = hash_token(bearer(headers)?);
    let mut map = state.tokens.lock_recover();
    let info = map.get(&key).cloned()?;
    if std::time::SystemTime::now() > info.expires_at {
        // Expired: evict and treat as absent.  In-memory only — no persist on
        // the read path; expired entries are also dropped on load.
        map.remove(&key);
        return None;
    }
    Some(info)
}

/// Resolve the bearer token to its account, requiring a **password-scoped**
/// token.  Recovery-scoped tokens are rejected here — they may only touch the
/// recovery-read and credential-update endpoints.  Returns `None` (→ 401) when
/// absent/invalid/wrong-scope.
pub(crate) fn authed_account(state: &AppState, headers: &HeaderMap) -> Option<String> {
    let info = authed_token(state, headers)?;
    if info.scope == TokenScope::Password {
        Some(info.account)
    } else {
        None
    }
}

pub(crate) fn vv_from_headers(headers: &HeaderMap) -> Option<VersionVector> {
    let raw = headers.get(HEADER_VV)?.to_str().ok()?;
    wire::vv_from_hex(raw)
}

fn mint_token() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    hex::encode(buf)
}

/// SHA-256 hex of a raw bearer token — the key under which it is stored in the
/// (in-memory and persisted) token table.  The raw token is never stored.
fn hash_token(raw: &str) -> String {
    crate::srp::h(&[raw])
}

fn token_expiry(ttl_secs: u64) -> std::time::SystemTime {
    std::time::SystemTime::now() + std::time::Duration::from_secs(ttl_secs)
}

// ── Token-table persistence (DH-3) ────────────────────────────────────────────
//
// Blob layout (serde-free, LE framing):
//   count: u32
//   repeat count times:
//     hash_len: u16 | hash bytes (SHA-256 hex, 64 ASCII)
//     scope:    u8  (0 = Password, 1 = Recovery)
//     expiry:   u64 (unix seconds)
//     acct_len: u16 | account bytes

/// Serialize the non-expired entries of the token map to the persistence blob.
fn serialize_tokens(map: &HashMap<String, TokenInfo>) -> Vec<u8> {
    let now = std::time::SystemTime::now();
    let live: Vec<(&String, &TokenInfo)> =
        map.iter().filter(|(_, i)| i.expires_at > now).collect();
    let mut out = Vec::with_capacity(4 + live.len() * 96);
    out.extend_from_slice(&(live.len() as u32).to_le_bytes());
    for (hash_hex, info) in live {
        let hb = hash_hex.as_bytes();
        out.extend_from_slice(&(hb.len() as u16).to_le_bytes());
        out.extend_from_slice(hb);
        out.push(match info.scope {
            TokenScope::Password => 0,
            TokenScope::Recovery => 1,
        });
        let secs = info
            .expires_at
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        out.extend_from_slice(&secs.to_le_bytes());
        let ab = info.account.as_bytes();
        out.extend_from_slice(&(ab.len() as u16).to_le_bytes());
        out.extend_from_slice(ab);
    }
    out
}

/// Parse the persistence blob into a token map, dropping already-expired
/// entries.  A malformed/truncated blob yields an empty map (fail-safe: worst
/// case all sessions must re-authenticate).
fn deserialize_tokens(blob: &[u8]) -> HashMap<String, TokenInfo> {
    let mut map = HashMap::new();
    let now = std::time::SystemTime::now();
    let rd_u16 = |b: &[u8], p: &mut usize| -> Option<usize> {
        if *p + 2 > b.len() {
            return None;
        }
        let v = u16::from_le_bytes([b[*p], b[*p + 1]]) as usize;
        *p += 2;
        Some(v)
    };
    if blob.len() < 4 {
        return map;
    }
    let count = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]) as usize;
    let mut p = 4usize;
    for _ in 0..count {
        let Some(hlen) = rd_u16(blob, &mut p) else { break };
        if p + hlen > blob.len() {
            break;
        }
        let Ok(hash_hex) = std::str::from_utf8(&blob[p..p + hlen]) else { break };
        let hash_hex = hash_hex.to_owned();
        p += hlen;
        if p + 1 + 8 > blob.len() {
            break;
        }
        let scope = match blob[p] {
            0 => TokenScope::Password,
            1 => TokenScope::Recovery,
            _ => break,
        };
        p += 1;
        let secs = u64::from_le_bytes(blob[p..p + 8].try_into().expect("8 bytes"));
        p += 8;
        let Some(alen) = rd_u16(blob, &mut p) else { break };
        if p + alen > blob.len() {
            break;
        }
        let Ok(account) = std::str::from_utf8(&blob[p..p + alen]) else { break };
        let account = account.to_owned();
        p += alen;

        let expires_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs);
        if expires_at > now {
            map.insert(hash_hex, TokenInfo { account, scope, expires_at });
        }
    }
    map
}

// ── axum router (thin wrapper over dispatch) ─────────────────────────────────

/// Build the axum [`Router`] over the shared state, with the HSTS (and
/// optionally Alt-Svc) layers applied to every response.
///
/// The `port` parameter is used to populate the `Alt-Svc` header so h2 clients
/// learn that h3 is available on the same UDP port.
///
/// `advertise_h3` controls whether the `Alt-Svc: h3=":<port>"; ma=86400`
/// header is added:
/// - `true` in `in-server-tls` mode, where a QUIC/UDP listener is actually
///   running on `port`.
/// - `false` in `behind-proxy` mode, where there is no QUIC listener and
///   advertising h3 would mislead clients into attempting QUIC and failing.
///
/// HSTS is always added regardless of `advertise_h3`.
pub fn build_router(state: Shared, port: u16, advertise_h3: bool) -> Router {
    Router::new()
        // A single catch-all that delegates to the shared `dispatch` fn.
        .fallback(axum::routing::any(h2_catchall))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .layer(axum::middleware::from_fn(move |req, next| {
            hsts_altsvc_layer(req, next, port, advertise_h3)
        }))
        .with_state(state)
}

/// Middleware that stamps HSTS onto every response and, when `advertise_h3` is
/// `true`, also adds `Alt-Svc: h3=":<port>"; ma=86400`.
///
/// Alt-Svc is only emitted in `in-server-tls` mode where the QUIC listener is
/// actually running.  In `behind-proxy` mode `advertise_h3` is `false` so the
/// header is omitted — there is no QUIC endpoint to advertise.
async fn hsts_altsvc_layer(
    req: axum::extract::Request,
    next: axum::middleware::Next,
    port: u16,
    advertise_h3: bool,
) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut().insert(
        "strict-transport-security",
        HeaderValue::from_static(HSTS_VALUE),
    );
    // Only advertise HTTP/3 when the QUIC listener is actually running
    // (in-server-tls mode).  Behind-proxy mode has no QUIC endpoint.
    if advertise_h3 {
        let altsvc = format!("h3=\":{port}\"; ma=86400");
        if let Ok(v) = HeaderValue::from_str(&altsvc) {
            resp.headers_mut().insert("alt-svc", v);
        }
    }
    resp
}

/// Axum catch-all handler: builds args and calls the shared `dispatch`.
async fn h2_catchall(
    State(state): State<Shared>,
    axum::extract::ConnectInfo(peer_addr): axum::extract::ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
) -> Response {
    let peer_ip = peer_addr.ip();
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let query = req.uri().query().map(str::to_owned);
    let headers = req.headers().clone();
    let collector = state.collect_body(&path, &headers);
    let (status, resp_headers, body) = match crate::transfer::read_body(req.into_body(), collector).await {
        Ok(body) => dispatch(&method, &path, query.as_deref(), &headers, body, &state, peer_ip).await,
        Err(status) => plain_err(status, ""),
    };
    let mut resp = crate::transfer::respond(&state.responses, status, body);
    resp.headers_mut().extend(resp_headers);
    resp
}

// ── TLS server bootstrap ─────────────────────────────────────────────────────

/// A handle to a running in-process TLS service used by tests.
///
/// Dropping or calling [`ServerHandle::shutdown`] stops the service and joins the
/// background task so no tokio tasks leak between tests.
pub struct ServerHandle {
    /// The bound `https://host:port` base URL.
    pub base_url: String,
    /// The socket address the service is listening on.
    pub addr: SocketAddr,
    /// The DER-encoded self-signed certificate the client must trust.
    pub cert_der: Vec<u8>,
    /// Shared state (exposes the TEST-ONLY plaintext-absence inspection hook).
    pub state: Shared,
    handle: axum_server::Handle,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl ServerHandle {
    /// Gracefully stop the service and join its background task.
    pub async fn shutdown(mut self) {
        self.handle.shutdown();
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
    }

    /// Checkpoint the store without shutting down.
    ///
    /// Typically called after [`ServerHandle::shutdown`] — once requests have
    /// drained — to flush WAL state before the process exits.
    pub fn checkpoint(&self) -> crate::Result<()> {
        self.state.checkpoint()
    }
}

/// Start the HTTPS service on an **ephemeral** port (`127.0.0.1:0`), for tests.
///
/// `cert_der` / `key_der` are the DER-encoded self-signed certificate and its
/// PKCS#8 private key (generated by the caller — e.g. via `rcgen` in tests, which
/// keeps that dependency dev-only).  Returns a [`ServerHandle`] carrying the base
/// URL, the DER cert (for the client to trust), and the shared state.
///
/// ALPN advertises `["h2", "http/1.1"]`; there is no plaintext listener.
pub async fn serve_tls(
    accounts: AccountStore,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
) -> std::io::Result<ServerHandle> {
    let ephemeral = SocketAddr::from(([127, 0, 0, 1], 0));
    serve_tls_with_ttl(accounts, cert_der, key_der, 3600, ephemeral).await
}

/// [`serve_tls`] with a token TTL and a bind address.
pub async fn serve_tls_with_ttl(
    accounts: AccountStore,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    token_ttl_secs: u64,
    bind_addr: SocketAddr,
) -> std::io::Result<ServerHandle> {
    let (rate_cfg, runtime) = (RateLimiterConfig::default(), RuntimeOptions::default());
    serve_tls_with_config(accounts, cert_der, key_der, token_ttl_secs, bind_addr, rate_cfg, runtime).await
}

/// Start the HTTPS service over TCP only (h2 and h1), with rate limits and
/// runtime options.
///
/// For tests and embedders that need no HTTP/3; the server binary uses
/// [`serve_direct`].  Without a QUIC listener no response carries `Alt-Svc`.
#[allow(clippy::too_many_arguments)]
pub async fn serve_tls_with_config(
    accounts: AccountStore,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    token_ttl_secs: u64,
    bind_addr: SocketAddr,
    rate_cfg: RateLimiterConfig,
    runtime: RuntimeOptions,
) -> std::io::Result<ServerHandle> {
    let state = shared_state(accounts, token_ttl_secs, rate_cfg, runtime)?;
    let tls = tls_config(std::slice::from_ref(&cert_der), &key_der, &[b"h2", b"http/1.1"])?;
    let listener = std::net::TcpListener::bind(bind_addr)?;
    let addr = listener.local_addr()?;
    let router = build_router(state.clone(), addr.port(), false);
    let (handle, join) = spawn_h2(listener, tls, router).await?;
    Ok(ServerHandle {
        base_url: format!("https://{addr}"),
        addr,
        cert_der,
        state,
        handle,
        join: Some(join),
    })
}

/// The state all listeners of a server share.  Refuses invalid limits and a
/// reading client that does not open before anything is bound.
fn shared_state(
    accounts: AccountStore,
    token_ttl_secs: u64,
    rate_cfg: RateLimiterConfig,
    runtime: RuntimeOptions,
) -> std::io::Result<Shared> {
    let channels = ring_registry(&runtime)?;
    let reader = open_reader(&runtime)?;
    if let Some(reader) = &reader {
        reader
            .finish_removals(|account| accounts.reader_id(account))
            .map_err(|e| std::io::Error::other(format!("reading client: {e}")))?;
    }
    let mut state = AppState::new_with_rate_cfg(accounts, token_ttl_secs, rate_cfg);
    state.metrics_enabled = runtime.metrics_enabled;
    state.registration = runtime.registration;
    state.trusted_proxies = runtime.trusted_proxies;
    state.token_persist = runtime.token_persist;
    state.channels = channels;
    state.reader = reader;
    // Restore any persisted bearer tokens (DH-3) before serving.
    state.restore_tokens();
    Ok(Arc::new(state))
}

/// A TLS configuration for `chain` (the server's certificate first) and its
/// PKCS#8 key.
fn tls_config(chain: &[Vec<u8>], key_der: &[u8], alpn: &[&[u8]]) -> std::io::Result<rustls::ServerConfig> {
    let invalid = |e: String| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("TLS certificate or key: {e}"));
    crate::tls::install_provider();
    let certs = chain.iter().map(|cert| rustls::pki_types::CertificateDer::from(cert.clone())).collect();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key_der.to_vec()).map_err(|e| invalid(e.to_owned()))?;
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| invalid(e.to_string()))?;
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(config)
}

/// Serve `router` over TLS on `listener` until the handle is shut down.
async fn spawn_h2(
    listener: std::net::TcpListener,
    tls: rustls::ServerConfig,
    router: Router,
) -> std::io::Result<(axum_server::Handle, tokio::task::JoinHandle<()>)> {
    listener.set_nonblocking(true)?;
    let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls));
    let handle = axum_server::Handle::new();
    let server_handle = handle.clone();
    let join = tokio::spawn(async move {
        let served = axum_server::from_tcp_rustls(listener, tls)
            .handle(server_handle)
            .serve(router.into_make_service_with_connect_info::<SocketAddr>())
            .await;
        if let Err(e) = served {
            tracing::error!(error = %e, "TLS listener ended");
        }
    });
    let _ = handle.listening().await;
    Ok((handle, join))
}

/// The relay's channel registry for `runtime.ring`, after
/// [`RingConfig::validate`](crate::config::RingConfig::validate); an invalid
/// configuration is an [`std::io::ErrorKind::InvalidInput`] error.
fn ring_registry(runtime: &RuntimeOptions) -> std::io::Result<ChannelRegistry> {
    ChannelRegistry::new(runtime.ring)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))
}

/// The reading client of `runtime.reader`, opened in its at-rest
/// mode; `None` when not configured.  A failed open is an error: the server
/// does not start without the reading client it was configured with.
fn open_reader(runtime: &RuntimeOptions) -> std::io::Result<Option<Reader>> {
    let Some(cfg) = &runtime.reader else {
        return Ok(None);
    };
    Reader::open(cfg)
        .map(Some)
        .map_err(|e| std::io::Error::other(format!("reading client at {}: {e}", cfg.path.display())))
}

// ── Plain-HTTP server (behind-proxy mode) ────────────────────────────────────

/// A handle to a running in-process plain-HTTP service (behind-proxy mode).
///
/// Dropping or calling [`HttpHandle::shutdown`] stops the service and joins the
/// background task so no tokio tasks leak between tests.
pub struct HttpHandle {
    /// The bound `http://host:port` base URL.
    pub base_url: String,
    /// The socket address the service is listening on.
    pub addr: SocketAddr,
    /// Shared state (exposes the TEST-ONLY plaintext-absence inspection hook).
    pub state: Shared,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<tokio::task::JoinHandle<()>>,
}

impl HttpHandle {
    /// Gracefully stop the service and join its background task.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.await;
        }
    }

    /// Checkpoint the store without shutting down.
    pub fn checkpoint(&self) -> crate::Result<()> {
        self.state.checkpoint()
    }
}

/// Start a plain-HTTP (no TLS) listener on `bind_addr`, sharing the same
/// router/dispatch/auth/HSTS stack as the TLS path.
///
/// This is the **behind-proxy** deploy mode: TLS is terminated by an upstream
/// reverse proxy; the sfs-saas binary sees only plain HTTP on a trusted network
/// hop. Auth, client-side confidentiality boundaries, and token-account isolation are identical to the
/// `in-server-tls` path.
///
/// HTTP/3 (QUIC) is **not** available in this mode — h3 requires in-process TLS
/// termination (see [`serve_direct`]).
///
/// The HSTS header is still added to every response (the upstream proxy may rely
/// on it; it is harmless on the plain-HTTP hop).
pub async fn serve_http_with_ttl(
    accounts: AccountStore,
    token_ttl_secs: u64,
    bind_addr: SocketAddr,
) -> std::io::Result<HttpHandle> {
    serve_http_with_config(
        accounts,
        token_ttl_secs,
        bind_addr,
        RateLimiterConfig::default(),
        RuntimeOptions::default(),
    )
    .await
}

/// Start a plain-HTTP listener with a fully custom [`RateLimiterConfig`].
///
/// Used by the production binary (via `cfg.rate`) and integration tests that
/// need custom rate limits in behind-proxy / plain-HTTP mode.
pub async fn serve_http_with_config(
    accounts: AccountStore,
    token_ttl_secs: u64,
    bind_addr: SocketAddr,
    rate_cfg: RateLimiterConfig,
    runtime: RuntimeOptions,
) -> std::io::Result<HttpHandle> {
    let state = shared_state(accounts, token_ttl_secs, rate_cfg, runtime)?;

    // Bind the caller-supplied address (tests use 127.0.0.1:0 for ephemeral ports).
    let tcp_listener = std::net::TcpListener::bind(bind_addr)?;
    tcp_listener.set_nonblocking(true)?;
    let addr = tcp_listener.local_addr()?;
    let port = addr.port();

    // behind-proxy: no QUIC listener — do NOT advertise h3 via Alt-Svc.
    let router = build_router(state.clone(), port, false);

    // Use a tokio TcpListener (plain, no TLS) via axum's serve.
    let tokio_listener = tokio::net::TcpListener::from_std(tcp_listener)?;

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let join = tokio::spawn(async move {
        let server = axum::serve(
            tokio_listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        );
        let _ = server
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    Ok(HttpHandle {
        base_url: format!("http://{addr}"),
        addr,
        state,
        shutdown_tx: Some(shutdown_tx),
        join: Some(join),
    })
}

// ── QUIC/HTTP3 server ────────────────────────────────────────────────────────

/// A handle to a running in-process combined (h2 + h3) service.
///
/// Call [`CombinedHandle::shutdown`] (or drop) to stop both listeners.
pub struct CombinedHandle {
    /// The bound `https://host:port` base URL (for h2/reqwest clients).
    pub base_url: String,
    /// The socket address both listeners are bound to.
    pub addr: SocketAddr,
    /// The DER-encoded self-signed certificate the client must trust.
    pub cert_der: Vec<u8>,
    /// Shared state (exposes the TEST-ONLY plaintext-absence inspection hook).
    pub state: Shared,
    h2_handle: axum_server::Handle,
    h2_join: Option<tokio::task::JoinHandle<()>>,
    h3_shutdown: tokio::sync::oneshot::Sender<()>,
    h3_join: Option<tokio::task::JoinHandle<()>>,
}

impl CombinedHandle {
    /// Checkpoint the store without shutting down.
    pub fn checkpoint(&self) -> crate::Result<()> {
        self.state.checkpoint()
    }

    /// Gracefully stop both listeners and join their background tasks.
    pub async fn shutdown(mut self) {
        self.h2_handle.shutdown();
        let _ = self.h3_shutdown.send(());
        if let Some(j) = self.h2_join.take() {
            let _ = j.await;
        }
        if let Some(j) = self.h3_join.take() {
            let _ = j.await;
        }
    }
}

/// [`serve_direct`] with one certificate and the default limits, for tests.
pub async fn serve(
    accounts: AccountStore,
    cert_der: Vec<u8>,
    key_der: Vec<u8>,
    bind_addr: SocketAddr,
) -> std::io::Result<CombinedHandle> {
    let (rate_cfg, runtime) = (RateLimiterConfig::default(), RuntimeOptions::default());
    serve_direct(accounts, vec![cert_der], key_der, 3600, bind_addr, rate_cfg, runtime).await
}

/// Start the `in-server-tls` mode: a TCP/TLS (h2, h1) and a UDP/QUIC (h3)
/// listener on the same `bind_addr`, sharing one [`AppState`].
///
/// `chain` is the DER-encoded certificate chain, the server's own certificate
/// first, and `key_der` its PKCS#8 key; both listeners use them.  The h3
/// listener uses **ALPN = ["h3"]**, and `sfs-mediation/1` for the connections of
/// replicas ([`crate::mediation`]).  A listener that cannot be started is an
/// error, so the `Alt-Svc` header names one that runs.
///
/// Pass `"127.0.0.1:0".parse().unwrap()` from tests to get an OS-assigned
/// ephemeral port.
#[allow(clippy::too_many_arguments)]
pub async fn serve_direct(
    accounts: AccountStore,
    chain: Vec<Vec<u8>>,
    key_der: Vec<u8>,
    token_ttl_secs: u64,
    bind_addr: SocketAddr,
    rate_cfg: RateLimiterConfig,
    runtime: RuntimeOptions,
) -> std::io::Result<CombinedHandle> {
    let state = shared_state(accounts, token_ttl_secs, rate_cfg, runtime)?;
    let h2_tls = tls_config(&chain, &key_der, &[b"h2", b"http/1.1"])?;
    let h3_tls = tls_config(&chain, &key_der, &[b"h3", crate::mediation::ALPN])?;
    let (udp_socket, tcp_listener) = bind_pair(bind_addr)?;
    let addr = tcp_listener.local_addr()?;

    let endpoint = quic_endpoint(udp_socket, h3_tls)?;
    let (h3_shutdown, h3_shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let h3_join = tokio::spawn(run_quic_server(endpoint, state.clone(), h3_shutdown_rx));

    let router = build_router(state.clone(), addr.port(), true);
    let (h2_handle, h2_join) = spawn_h2(tcp_listener, h2_tls, router).await?;

    Ok(CombinedHandle {
        base_url: format!("https://{addr}"),
        addr,
        cert_der: chain.into_iter().next().unwrap_or_default(),
        state,
        h2_handle,
        h2_join: Some(h2_join),
        h3_shutdown,
        h3_join: Some(h3_join),
    })
}

/// Bind UDP (QUIC) and TCP (h2) on the SAME port.
///
/// Alt-Svc advertises h3 on the h2 port, so both sockets must share the
/// port number. The UDP socket is bound FIRST: with an ephemeral request
/// the OS-chosen TCP port can lie in a UDP excluded-port range (Windows
/// Hyper-V reservations → WSAEACCES 10013) and the h3 endpoint would
/// never come up. Letting the OS pick a UDP-bindable port and
/// then taking the same TCP port avoids that; a few retries cover a
/// taken TCP side. The socket is handed to quinn (no rebind race).
fn bind_pair(bind_addr: SocketAddr) -> std::io::Result<(std::net::UdpSocket, std::net::TcpListener)> {
    // Fixed port: the pair either binds or the caller must know.
    let attempts = if bind_addr.port() == 0 { 8 } else { 1 };
    let mut last_err = std::io::Error::other("bind not attempted");
    for _ in 0..attempts {
        let udp = std::net::UdpSocket::bind(bind_addr)?;
        match std::net::TcpListener::bind(udp.local_addr()?) {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

/// The QUIC endpoint on the pre-bound `udp_socket`.
fn quic_endpoint(udp_socket: std::net::UdpSocket, tls: rustls::ServerConfig) -> std::io::Result<quinn::Endpoint> {
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("QUIC TLS: {e}")))?;
    let runtime = quinn::default_runtime().ok_or_else(|| std::io::Error::other("QUIC: no async runtime"))?;
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    quinn::Endpoint::new(quinn::EndpointConfig::default(), Some(config), udp_socket, runtime)
}

/// Run the QUIC/h3 accept loop until `shutdown_rx` fires.
async fn run_quic_server(
    endpoint: quinn::Endpoint,
    state: Shared,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) {
    loop {
        tokio::select! {
            _ = &mut shutdown_rx => {
                endpoint.close(quinn::VarInt::from_u32(0), b"server shutdown");
                break;
            }
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else { break };
                tokio::spawn(handle_quic_connection(incoming, state.clone()));
            }
        }
    }
}

/// Handle a single QUIC connection: one of a replica goes to
/// [`crate::mediator::attend`]; on the others accept h3 request streams, call
/// `dispatch`, write back the response.
///
/// Every request runs in a task of its own, like the streams of an h2
/// connection: a ring read that waits holds up no other request.  QUIC bounds
/// the streams a client has open at once.
async fn handle_quic_connection(
    incoming: quinn::Incoming,
    state: Shared,
) {
    // Capture the remote address before awaiting the connection so we always
    // have the peer IP available for rate-limiting even before h3 handshake.
    let peer_ip = incoming.remote_address().ip();
    let quinn_conn = match incoming.await {
        Ok(c) => c,
        Err(_) => return,
    };

    if alpn_of(&quinn_conn).as_deref() == Some(crate::mediation::ALPN) {
        return crate::mediator::attend(quinn_conn, state).await;
    }

    let h3_conn_res = h3::server::builder()
        .build::<_, bytes::Bytes>(h3_quinn::Connection::new(quinn_conn))
        .await;
    let mut h3_conn = match h3_conn_res {
        Ok(c) => c,
        Err(_) => return,
    };

    while let Ok(Some(resolver)) = h3_conn.accept().await {
        let state = state.clone();
        tokio::spawn(async move {
            // A request that does not resolve ends its own stream only.
            if let Ok((req, stream)) = resolver.resolve_request().await {
                serve_h3_request(req, stream, &state, peer_ip).await;
            }
        });
    }
}

/// The protocol the client chose.
fn alpn_of(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()?.downcast::<quinn::crypto::rustls::HandshakeData>().ok()?.protocol
}

/// Answer one h3 request.  A client that stops sending or reading is given up:
/// dropping the stream resets it.
async fn serve_h3_request<S>(
    req: axum::http::Request<()>,
    mut stream: h3::server::RequestStream<S, Bytes>,
    state: &Shared,
    peer_ip: IpAddr,
) where
    S: h3::quic::BidiStream<Bytes>,
{
    use bytes::Buf as _;

    let (parts, ()) = req.into_parts();
    let path = parts.uri.path();
    let mut collector = state.collect_body(path, &parts.headers);
    let body = loop {
        match tokio::time::timeout(crate::transfer::BODY_IDLE, stream.recv_data()).await {
            Err(_) => break Err(StatusCode::REQUEST_TIMEOUT),
            Ok(Err(_)) => return,
            Ok(Ok(None)) => break collector.finish(),
            Ok(Ok(Some(mut part))) => {
                let mut more = true;
                while more && part.has_remaining() {
                    let len = part.chunk().len();
                    more = collector.push(part.chunk());
                    part.advance(len);
                }
                if !more {
                    break collector.finish();
                }
            }
        }
    };
    let (mut status, headers, mut body) = match body {
        Ok(body) => dispatch(&parts.method, path, parts.uri.query(), &parts.headers, body, state, peer_ip).await,
        Err(status) => plain_err(status, ""),
    };
    // Held until the last part is taken over by the connection.
    let held = state.responses.take(body.len());
    if held.is_none() {
        (status, body) = (StatusCode::SERVICE_UNAVAILABLE, Vec::new());
    }
    let mut resp = axum::http::Response::new(());
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    // Always add HSTS on h3 responses too.
    resp.headers_mut().insert("strict-transport-security", HeaderValue::from_static(HSTS_VALUE));

    let sent = async {
        stream.send_response(resp).await.ok()?;
        for part in body.chunks(crate::transfer::CHUNK) {
            let part = stream.send_data(Bytes::copy_from_slice(part));
            tokio::time::timeout(crate::transfer::SEND_IDLE, part).await.ok()?.ok()?;
        }
        stream.finish().await.ok()
    };
    let _ = sent.await;
}

// ── DH-2 / DH-4 unit tests ────────────────────────────────────────────────────

#[cfg(test)]
mod hardening_tests {
    use super::*;
    use crate::account::AccountStore;
    use crate::config::{Cidr, RateLimiterConfig};

    fn state_with_proxies(cidrs: &[&str]) -> AppState {
        let mut st = AppState::new_with_rate_cfg(
            AccountStore::new_in_memory_tmp(),
            3600,
            RateLimiterConfig::default(),
        );
        st.trusted_proxies = cidrs.iter().filter_map(|s| Cidr::parse(s)).collect();
        st
    }

    fn xff(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_str(value).unwrap());
        h
    }

    #[test]
    fn effective_ip_no_trusted_proxies_uses_peer() {
        let st = state_with_proxies(&[]);
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        // Even with a spoofed XFF, no trusted proxies ⇒ peer wins.
        assert_eq!(st.effective_ip(peer, &xff("1.2.3.4")), peer);
    }

    #[test]
    fn effective_ip_untrusted_peer_ignores_xff() {
        // peer is NOT in the trusted set ⇒ XFF is ignored (anti-spoof).
        let st = state_with_proxies(&["10.0.0.0/8"]);
        let peer: IpAddr = "203.0.113.9".parse().unwrap();
        assert_eq!(st.effective_ip(peer, &xff("1.2.3.4")), peer);
    }

    #[test]
    fn effective_ip_trusted_peer_uses_rightmost_untrusted() {
        // peer is the trusted proxy; XFF = "client, trusted-hop".
        let st = state_with_proxies(&["10.0.0.0/8"]);
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        // Rightmost is 10.0.0.2 (trusted, skip) → 198.51.100.7 (untrusted client).
        let got = st.effective_ip(peer, &xff("198.51.100.7, 10.0.0.2"));
        assert_eq!(got, "198.51.100.7".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn effective_ip_trusted_peer_no_header_falls_back() {
        let st = state_with_proxies(&["10.0.0.0/8"]);
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(st.effective_ip(peer, &HeaderMap::new()), peer);
    }

    #[test]
    fn effective_ip_malformed_xff_fails_closed_to_peer() {
        let st = state_with_proxies(&["10.0.0.0/8"]);
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        // A non-IP rightmost hop → fail closed to the direct peer.
        assert_eq!(st.effective_ip(peer, &xff("junk")), peer);
    }

    #[test]
    fn metrics_text_is_aggregate_and_well_formed() {
        let st = state_with_proxies(&[]);
        st.metrics.requests_total.store(5, Ordering::Relaxed);
        st.metrics.auth_failures_total.store(2, Ordering::Relaxed);
        st.metrics.rate_limited_total.store(1, Ordering::Relaxed);
        let (status, headers, body) = metrics_text(&st);
        assert_eq!(status, StatusCode::OK);
        assert!(headers
            .get("content-type")
            .unwrap()
            .to_str()
            .unwrap()
            .contains("0.0.4"));
        let text = String::from_utf8(body).unwrap();
        assert!(text.contains("sfs_requests_total 5"));
        assert!(text.contains("sfs_auth_failures_total 2"));
        assert!(text.contains("sfs_rate_limited_total 1"));
        assert!(text.contains("sfs_tokens_active 0"));
        assert!(text.contains("# TYPE sfs_uptime_seconds gauge"));
        // Privacy posture: no account/IP identifiers must appear in the output.
        assert!(!text.contains("account"));
    }
}
