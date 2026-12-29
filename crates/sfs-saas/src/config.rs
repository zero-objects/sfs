//! Operator-selectable at-rest encryption for the server's containers (`AccountStore`,
//! `EngineStore`).
//!
//! # Overview
//!
//! This module provides [`AtRest`], the enum that controls whether the server's own
//! on-disk container is encrypted at rest.  Two modes are supported:
//!
//! - `None` — no at-rest encryption; the container stores data in its native format
//!   (CIPHER_NONE).  This is appropriate for development environments or deployments
//!   where OS-level encryption (e.g. LUKS, FileVault) is used instead.
//!
//! - `Aead { passphrase }` — AES-256-GCM at-rest encryption.  The server derives a
//!   32-byte key from the passphrase using Argon2id (with a fixed, non-secret server
//!   salt) and opens/creates the container with that key.  The engine then encrypts
//!   every page with AES-256-GCM so disk-at-rest data is opaque to anyone without
//!   the passphrase.
//!
//! # Client-side confidentiality boundary
//!
//! At-rest encryption is orthogonal to client-side content encryption: the server never has user
//! plaintext keys.  Enabling `Aead` protects the server's disk (e.g. stolen drive,
//! cloud snapshot leak) without weakening that boundary. User data stored in
//! the container is still user-encrypted opaque blobs; the server's at-rest key
//! adds a second layer of encryption at the storage engine level. Metadata such
//! as account identity, object sizes, timing, and access patterns remains visible.
//!
//! # Passphrase source
//!
//! The passphrase **MUST** come from an environment variable or a secrets-management
//! system (e.g. `SFS_AT_REST_PASSPHRASE`).  It **MUST NEVER** be passed on the
//! command line (argv), because command-line arguments are visible in `ps`, `/proc`,
//! system logs, and shell history.
//!
//! # Debug redaction
//!
//! [`AtRest`] implements [`std::fmt::Debug`] manually so that the passphrase is
//! always redacted in log output:
//!
//! ```
//! use sfs_saas::config::AtRest;
//!
//! let cfg = AtRest::Aead { passphrase: "my-secret".to_owned() };
//! let dbg = format!("{cfg:?}");
//! assert!(dbg.contains("[REDACTED]"), "passphrase must be redacted in Debug output");
//! assert!(!dbg.contains("my-secret"), "passphrase must not appear in Debug output");
//! ```

#![forbid(unsafe_code)]

/// Operator-selectable at-rest encryption mode for the server's containers
/// (`AccountStore`, `EngineStore`).
///
/// See the [module documentation](self) for details on security guarantees and
/// passphrase sourcing requirements.
///
/// `Clone` lets the reading client ([`ReaderConfig`]) open its container in
/// the server's mode.
#[derive(Clone)]
pub enum AtRest {
    /// AES-256-GCM at-rest encryption.
    ///
    /// The server derives a 32-byte key from `passphrase` using Argon2id
    /// (see [`crate::store::FIXED_SERVER_SALT`]) and opens/creates the Engine
    /// container with that key so every page is AEAD-encrypted on disk.
    ///
    /// # Passphrase source
    ///
    /// Supply via environment variable (e.g. `SFS_AT_REST_PASSPHRASE`).
    /// **NEVER** pass on the command line.
    Aead { passphrase: String },

    /// No at-rest encryption.
    ///
    /// The container is opened/created with `CIPHER_NONE`.  Appropriate when
    /// OS-level encryption (LUKS, FileVault, etc.) protects the underlying disk,
    /// or for development environments.
    None,
}

// ── RateLimiterConfig ─────────────────────────────────────────────────────────

/// Rate-limit configuration for auth and transport endpoints.
///
/// This is pure data — no server feature needed.  The actual in-memory bucket
/// maps live in `server.rs` behind the `server` feature.
///
/// The per-IP and per-account maps are bounded by a hard cap (`MAX_RATE_KEYS =
/// 100_000`).  On each request, idle buckets (those that have refilled to full
/// capacity) are opportunistically evicted.  If the map is still at the cap
/// after eviction, the new key is rejected with 429 (fail-closed), preventing
/// unbounded memory growth under IP-rotation attacks.
///
/// # Environment variables
///
/// | Var | Default | Notes |
/// |-----|---------|-------|
/// | `SFS_RATE_AUTH_PER_MIN` | 10 | Tokens/min for auth endpoints (per IP) |
/// | `SFS_RATE_AUTH_BURST` | 20 | Burst capacity for auth endpoints |
/// | `SFS_RATE_TXN_PER_MIN` | 6000 | Tokens/min for transport endpoints (per account) |
/// | `SFS_RATE_TXN_BURST` | 2000 | Burst capacity for transport endpoints |
#[derive(Debug, Clone)]
pub struct RateLimiterConfig {
    /// Tokens per minute for auth endpoints (per-IP). Default: 10.
    pub auth_per_min: f64,
    /// Burst capacity for auth endpoints. Default: 20.
    pub auth_burst: u32,
    /// Tokens per minute for transport endpoints (per-account). Default: 6000.
    pub transport_per_min: f64,
    /// Burst capacity for transport endpoints. Default: 2000.
    pub transport_burst: u32,
}

impl Default for RateLimiterConfig {
    fn default() -> Self {
        Self {
            auth_per_min: 10.0,
            auth_burst: 20,
            transport_per_min: 6000.0,
            transport_burst: 2000,
        }
    }
}

impl RateLimiterConfig {
    /// Read from env vars: `SFS_RATE_AUTH_PER_MIN`, `SFS_RATE_TXN_PER_MIN`,
    /// `SFS_RATE_AUTH_BURST`, `SFS_RATE_TXN_BURST`.
    ///
    /// Any var that is absent or unparseable falls back to the [`Default`] value.
    pub fn from_env() -> Self {
        let defaults = Self::default();
        let auth_per_min = std::env::var("SFS_RATE_AUTH_PER_MIN")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(defaults.auth_per_min);
        let auth_burst = std::env::var("SFS_RATE_AUTH_BURST")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(defaults.auth_burst);
        let transport_per_min = std::env::var("SFS_RATE_TXN_PER_MIN")
            .ok()
            .and_then(|s| s.parse::<f64>().ok())
            .unwrap_or(defaults.transport_per_min);
        let transport_burst = std::env::var("SFS_RATE_TXN_BURST")
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(defaults.transport_burst);
        Self { auth_per_min, auth_burst, transport_per_min, transport_burst }
    }
}

// ── CIDR (trusted-proxy matching, DH-4) ──────────────────────────────────────

/// A minimal CIDR block (IPv4 or IPv6) with a containment test.
///
/// Hand-rolled to avoid pulling in an extra dependency (keeps the supply-chain
/// surface — and the `cargo deny` allow-list — small; DH-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    base: std::net::IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parse `"10.0.0.0/8"` / `"2001:db8::/32"` / a bare address (host route:
    /// `/32` for v4, `/128` for v6).  Returns `None` on malformed input.
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        let (addr_str, prefix) = match s.split_once('/') {
            Some((a, p)) => (a, p.parse::<u8>().ok()?),
            None => (s, u8::MAX), // bare addr → host route, clamped below
        };
        let base: std::net::IpAddr = addr_str.parse().ok()?;
        let max = if base.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.min(max);
        Some(Self { base, prefix })
    }

    /// Does this block contain `ip`?  A v4 block never contains a v6 address
    /// and vice versa.
    pub fn contains(&self, ip: &std::net::IpAddr) -> bool {
        match (self.base, ip) {
            (std::net::IpAddr::V4(b), std::net::IpAddr::V4(x)) => {
                masked_eq(&b.octets(), &x.octets(), self.prefix)
            }
            (std::net::IpAddr::V6(b), std::net::IpAddr::V6(x)) => {
                masked_eq(&b.octets(), &x.octets(), self.prefix)
            }
            _ => false,
        }
    }
}

/// Compare the leading `prefix` bits of two equal-length big-endian byte arrays.
fn masked_eq(a: &[u8], b: &[u8], prefix: u8) -> bool {
    let full = (prefix / 8) as usize;
    if a[..full] != b[..full] {
        return false;
    }
    let rem = prefix % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xFFu8 << (8 - rem);
    (a[full] & mask) == (b[full] & mask)
}

/// Parse a comma-separated CIDR list; unparseable entries are skipped.
pub fn parse_cidr_list(s: &str) -> Vec<Cidr> {
    s.split(',').filter_map(Cidr::parse).collect()
}

// ── RuntimeOptions (production-only runtime knobs) ────────────────────────────

/// Runtime knobs that are not part of TLS/rate config but shape request
/// handling.  Threaded into the serve functions once; extended additively.
///
/// | Var | Default | Notes |
/// |-----|---------|-------|
/// | `SFS_METRICS` | on | `off` disables `GET /metrics` (404); healthz/readyz always on |
/// | `SFS_TRUSTED_PROXIES` | (empty) | CIDR list; enables `X-Forwarded-For` real-IP only from these peers |
/// | `SFS_TOKEN_PERSIST` | on | `off` keeps tokens in-memory only (no restart survival / durable revocation) |
/// | `SFS_REGISTRATION` | on | `off` refuses new accounts (403) |
/// | `SFS_RING_*` | see [`RingConfig`] | Ring limits of the relay |
/// | `SFS_READER_PATH`, `SFS_READER_BYTES` | (unset), 64 GiB | Reading client; set by [`ServerConfig::from_env`], see [`ReaderConfig`] |
#[derive(Debug, Clone)]
pub struct RuntimeOptions {
    /// Serve `GET /metrics` (DH-2).  `false` ⇒ 404.
    pub metrics_enabled: bool,
    /// Take new accounts at `/v1/register`.  `false` ⇒ 403.
    pub registration: bool,
    /// Peers (by CIDR) whose `X-Forwarded-For` header is trusted for real-IP
    /// extraction (DH-4).  Empty ⇒ always use the direct peer IP.
    pub trusted_proxies: Vec<Cidr>,
    /// Persist bearer tokens (hashed) to the store for restart survival and
    /// durable revocation (DH-3).  `false` ⇒ in-memory only.
    pub token_persist: bool,
    /// Ring limits of the relay.
    pub ring: RingConfig,
    /// The relay's reading client; `None` ⇒ not available
    /// (`PUT /v1/reader` answers 501).
    pub reader: Option<ReaderConfig>,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            metrics_enabled: true,
            registration: true,
            trusted_proxies: Vec::new(),
            token_persist: true,
            ring: RingConfig::default(),
            reader: None,
        }
    }
}

impl RuntimeOptions {
    /// Read `SFS_METRICS`, `SFS_REGISTRATION`, `SFS_TRUSTED_PROXIES`,
    /// `SFS_TOKEN_PERSIST` and the ring limits (`SFS_RING_*`, see [`RingConfig::from_env`]) from env.
    ///
    /// `reader` stays `None`: the reading client takes the server's at-rest
    /// mode, which [`ServerConfig::from_env`] reads; it sets `reader` from
    /// `SFS_READER_PATH`.
    ///
    /// Fails when a ring limit is unparseable or out of range, and when
    /// `SFS_REGISTRATION` is neither `on` nor `off`: a typo must not leave the
    /// server open.
    pub fn from_env() -> std::result::Result<Self, String> {
        let metrics_enabled = std::env::var("SFS_METRICS")
            .map(|s| !s.eq_ignore_ascii_case("off") && s != "0")
            .unwrap_or(true);
        let registration = match std::env::var("SFS_REGISTRATION") {
            Err(std::env::VarError::NotPresent) => true,
            Ok(s) if s.eq_ignore_ascii_case("on") || s == "1" => true,
            Ok(s) if s.eq_ignore_ascii_case("off") || s == "0" => false,
            _ => return Err("SFS_REGISTRATION must be on or off".to_owned()),
        };
        let trusted_proxies = std::env::var("SFS_TRUSTED_PROXIES")
            .ok()
            .map(|s| parse_cidr_list(&s))
            .unwrap_or_default();
        let token_persist = std::env::var("SFS_TOKEN_PERSIST")
            .map(|s| !s.eq_ignore_ascii_case("off") && s != "0")
            .unwrap_or(true);
        let ring = RingConfig::from_env()?;
        Ok(Self { metrics_enabled, registration, trusted_proxies, token_persist, ring, reader: None })
    }
}

// ── ReaderConfig (reading client of the relay, F-A6) ─────────────────────────

/// Smallest accepted `SFS_READER_BYTES`: room for a few entries of the
/// largest size.
pub const MIN_READER_BYTES: u64 = 64 * 1024 * 1024;

/// The number in the environment variable `name`; `None` when unset, an error
/// that names the variable when it is no number.
fn var<T: std::str::FromStr>(name: &str) -> std::result::Result<Option<T>, String>
where
    T::Err: std::fmt::Display,
{
    match std::env::var(name) {
        Ok(s) => s
            .trim()
            .parse::<T>()
            .map(Some)
            .map_err(|e| format!("{name} is not a valid number ({s:?}): {e}")),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{name} is not valid Unicode"))
        }
    }
}

/// `SFS_READER_BYTES`, [`DEFAULT_READER_BYTES`] when unset.
fn reader_bytes_from_env() -> Result<u64, String> {
    let bytes = var::<u64>("SFS_READER_BYTES")?.unwrap_or(DEFAULT_READER_BYTES);
    if bytes < MIN_READER_BYTES {
        return Err(format!("SFS_READER_BYTES must be at least {MIN_READER_BYTES}, got {bytes}"));
    }
    Ok(bytes)
}

/// Default of `SFS_READER_BYTES` (64 GiB).
pub const DEFAULT_READER_BYTES: u64 = 64 * 1024 * 1024 * 1024;

/// The stores of the relay's reading client.
///
/// The reading client keeps the entries of the rings of every account that
/// switched it on (`PUT /v1/reader`) under the directory `path`, one
/// `EngineStore` per channel ([`crate::reader`]).  They are encrypted at rest
/// like the account container (`SFS_AT_REST_*`).
///
/// Set from `SFS_READER_PATH` and `SFS_READER_BYTES` by
/// [`ServerConfig::from_env`].  `Debug` redacts the passphrase ([`AtRest`]).
#[derive(Debug, Clone)]
pub struct ReaderConfig {
    /// Directory of the stores (created if absent).
    pub path: std::path::PathBuf,
    /// At-rest encryption of the stores: the server's mode.
    pub at_rest: AtRest,
    /// Disk space the stores of one account take at most.
    pub bytes_per_account: u64,
}

// ── RingConfig (relay ring limits, F-A4) ──────────────────────────────────────

/// Maximum accepted request-body size (16 MiB).
///
/// 4 MiB max fragment (sfs-core `MAX_FRAGSIZE_EXP=22`) × headroom for the AEAD
/// tag, length-prefix framing, and future fragment-size growth.  It also caps
/// the size of a kind-1 ring entry ([`RingConfig::direct_limit`]).
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;

/// Ring limits of the relay.
///
/// Every channel holds one ring in RAM.  The byte limits count every entry
/// as its length plus 64 bytes of bookkeeping (`relay::ENTRY_OVERHEAD`); the
/// 413 checks compare the bare length.  When an entry is appended, entries
/// are evicted, oldest first, until all limits hold:
///
/// - `max_entries` per ring (that ring's oldest entry goes);
/// - `max_bytes` for all rings of one account together (the oldest entry of
///   the account's largest ring goes, whichever channel posts);
/// - `total_bytes` for all rings of the relay (the account holding the most
///   bytes gives way in the same manner; nothing is refused).
///
/// Registering one channel more than `channels_per_account` removes the
/// account's least recently used channel; past `max_channels` channels in
/// all, the least recently used one of the account with the most channels.
/// A channel nobody used for `idle_secs` is removed.  A client whose channel
/// was removed joins it again.  At most `readers_per_account` ring reads of
/// one account run at once; one more answers 429.
///
/// | Var | Default | Range |
/// |-----|---------|-------|
/// | `SFS_RING_BYTES` | 268435456 (256 MiB) | ≥ 1 MiB |
/// | `SFS_RING_ENTRIES` | 65536 | ≥ 16 |
/// | `SFS_RING_DIRECT_PCT` | 25 | 1..=100 |
/// | `SFS_RING_CHANNELS_PER_ACCOUNT` | 16 | 1..=1024 |
/// | `SFS_RING_TOTAL_BYTES` | 4294967296 (4 GiB) | ≥ `SFS_RING_BYTES` |
/// | `SFS_RING_TOTAL_CHANNELS` | 1000000 | ≥ 1 |
/// | `SFS_RING_READERS_PER_ACCOUNT` | 16 | 1..=`usize::MAX >> 3` (tokio's permit limit) |
/// | `SFS_RING_IDLE_SECS` | 2592000 (30 days) | ≥ 3600 (the life of a channel token) |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RingConfig {
    /// Maximum bytes of entries the rings of one account hold together.
    pub max_bytes: u64,
    /// Maximum number of entries one ring holds.
    pub max_entries: usize,
    /// Share (percent of `max_bytes`) one entry with blocks (kind 1) may take.
    pub direct_pct: u8,
    /// Maximum channels of one account.
    pub channels_per_account: usize,
    /// Maximum bytes of entries all rings of the relay hold together.
    pub total_bytes: u64,
    /// Maximum channels of the relay.
    pub max_channels: usize,
    /// Maximum concurrent ring reads of one account.
    pub readers_per_account: usize,
    /// Seconds after which a channel nobody used is removed.
    pub idle_secs: u64,
}

impl Default for RingConfig {
    fn default() -> Self {
        Self {
            max_bytes: 256 << 20,
            max_entries: 65536,
            direct_pct: 25,
            channels_per_account: 16,
            total_bytes: 4 << 30,
            max_channels: 1_000_000,
            readers_per_account: 16,
            idle_secs: 30 * 24 * 60 * 60,
        }
    }
}

impl RingConfig {
    /// Smallest accepted `max_bytes` (1 MiB).
    pub const MIN_BYTES: u64 = 1 << 20;
    /// Smallest accepted `max_entries`.
    pub const MIN_ENTRIES: usize = 16;
    /// Smallest accepted `idle_secs`: the life of a channel token.
    pub const MIN_IDLE_SECS: u64 = 3600;
    /// Largest accepted `channels_per_account` (G-N3): bounds the scan for an
    /// account's least recently used channel under the registry lock.
    pub const MAX_CHANNELS_PER_ACCOUNT: usize = 1024;
    /// Largest accepted `readers_per_account`: tokio's `Semaphore::MAX_PERMITS`
    /// (the relay asserts the two are equal at compile time).
    pub const MAX_READERS_PER_ACCOUNT: usize = usize::MAX >> 3;

    /// Largest kind-1 entry (with blocks) the relay accepts:
    /// `min(max_bytes * direct_pct / 100, MAX_BODY_BYTES)`.
    pub fn direct_limit(&self) -> u64 {
        let pct = (u128::from(self.max_bytes) * u128::from(self.direct_pct) / 100) as u64;
        pct.min(MAX_BODY_BYTES as u64)
    }

    /// Check the ranges (see the table on [`RingConfig`]).
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !(1..=100).contains(&self.direct_pct) {
            return Err(format!(
                "SFS_RING_DIRECT_PCT must be in 1..=100, got {}",
                self.direct_pct
            ));
        }
        if self.max_bytes < Self::MIN_BYTES {
            return Err(format!(
                "SFS_RING_BYTES must be at least {} (1 MiB), got {}",
                Self::MIN_BYTES,
                self.max_bytes
            ));
        }
        if self.max_entries < Self::MIN_ENTRIES {
            return Err(format!(
                "SFS_RING_ENTRIES must be at least {}, got {}",
                Self::MIN_ENTRIES,
                self.max_entries
            ));
        }
        if !(1..=Self::MAX_CHANNELS_PER_ACCOUNT).contains(&self.channels_per_account) {
            return Err(format!(
                "SFS_RING_CHANNELS_PER_ACCOUNT must be in 1..={}, got {}",
                Self::MAX_CHANNELS_PER_ACCOUNT,
                self.channels_per_account
            ));
        }
        if self.total_bytes < self.max_bytes {
            return Err(format!(
                "SFS_RING_TOTAL_BYTES must be at least SFS_RING_BYTES ({}), got {}",
                self.max_bytes, self.total_bytes
            ));
        }
        if self.max_channels < 1 {
            return Err("SFS_RING_TOTAL_CHANNELS must be at least 1, got 0".to_owned());
        }
        if !(1..=Self::MAX_READERS_PER_ACCOUNT).contains(&self.readers_per_account) {
            return Err(format!(
                "SFS_RING_READERS_PER_ACCOUNT must be in 1..={}, got {}",
                Self::MAX_READERS_PER_ACCOUNT,
                self.readers_per_account
            ));
        }
        if self.idle_secs < Self::MIN_IDLE_SECS {
            return Err(format!(
                "SFS_RING_IDLE_SECS must be at least {}, got {}",
                Self::MIN_IDLE_SECS,
                self.idle_secs
            ));
        }
        Ok(())
    }

    /// Read the `SFS_RING_*` variables of the table on [`RingConfig`].
    ///
    /// An absent variable keeps its default.  An unparseable value or a
    /// value out of range (see [`validate`](Self::validate)) is an error.
    pub fn from_env() -> std::result::Result<Self, String> {
        let d = Self::default();
        let cfg = Self {
            max_bytes: var::<u64>("SFS_RING_BYTES")?.unwrap_or(d.max_bytes),
            max_entries: var::<usize>("SFS_RING_ENTRIES")?.unwrap_or(d.max_entries),
            direct_pct: var::<u8>("SFS_RING_DIRECT_PCT")?.unwrap_or(d.direct_pct),
            channels_per_account: var::<usize>("SFS_RING_CHANNELS_PER_ACCOUNT")?
                .unwrap_or(d.channels_per_account),
            total_bytes: var::<u64>("SFS_RING_TOTAL_BYTES")?.unwrap_or(d.total_bytes),
            max_channels: var::<usize>("SFS_RING_TOTAL_CHANNELS")?.unwrap_or(d.max_channels),
            readers_per_account: var::<usize>("SFS_RING_READERS_PER_ACCOUNT")?
                .unwrap_or(d.readers_per_account),
            idle_secs: var::<u64>("SFS_RING_IDLE_SECS")?.unwrap_or(d.idle_secs),
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

// ── ServerConfig (server feature only) ───────────────────────────────────────

/// How the server is deployed: influences TLS termination strategy.
///
/// `BehindProxy` — a reverse proxy (nginx, Caddy, Cloudflare Tunnel, etc.)
/// terminates TLS; the sfs-saas binary binds a plain TCP socket.  The binary
/// still enforces auth, client-side confidentiality boundaries, and rate limits — it just does not
/// terminate TLS itself.  This is the **default**.
///
/// `InServerTls` — the binary terminates TLS directly using rustls.  Requires
/// `SFS_TLS_CERT_PATH` and `SFS_TLS_KEY_PATH` to be set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeployMode {
    /// Reverse proxy terminates TLS (default).
    BehindProxy,
    /// In-process rustls TLS (cert + key required).
    InServerTls,
}

/// Runtime configuration for the `sfs-saas` server binary.
///
/// All fields are loaded from environment variables via [`ServerConfig::from_env`].
/// **Secrets** (the at-rest passphrase) come from env only; never from argv or
/// config files that may be world-readable.
///
/// # Environment variables
///
/// | Var | Required | Default | Notes |
/// |-----|----------|---------|-------|
/// | `SFS_BIND_ADDR` | Yes | — | `SocketAddr`, e.g. `0.0.0.0:8443` |
/// | `SFS_CONTAINER_PATH` | Yes | — | Path to the account container file (`AccountStore`) |
/// | `SFS_AT_REST_MODE` | Yes | — | `"none"` or `"aead"` |
/// | `SFS_AT_REST_PASSPHRASE` | If mode=aead | — | Secret; from env only |
/// | `SFS_DEPLOY_MODE` | No | `behind-proxy` | `"behind-proxy"` or `"in-server-tls"` |
/// | `SFS_TLS_CERT_PATH` | If in-server-tls | — | Path to PEM cert |
/// | `SFS_TLS_KEY_PATH` | If in-server-tls | — | Path to PEM private key |
/// | `SFS_TOKEN_TTL_SECS` | No | `3600` | Bearer token lifetime in seconds |
/// | `SFS_RING_BYTES` | No | `268435456` | Ring bytes per account, ≥ 1 MiB ([`RingConfig`]) |
/// | `SFS_RING_ENTRIES` | No | `65536` | Ring entries per channel, ≥ 16 |
/// | `SFS_RING_DIRECT_PCT` | No | `25` | Share of the ring bytes one kind-1 entry may take, 1..=100 |
/// | `SFS_RING_CHANNELS_PER_ACCOUNT` | No | `16` | Channels per account (LRU beyond), 1..=1024 |
/// | `SFS_RING_TOTAL_BYTES` | No | `4294967296` | Ring bytes of the relay, ≥ `SFS_RING_BYTES` |
/// | `SFS_RING_TOTAL_CHANNELS` | No | `1000000` | Channels of the relay (beyond, the least needed one goes), ≥ 1 |
/// | `SFS_RING_IDLE_SECS` | No | `2592000` | Seconds after which an unused channel is removed, ≥ 3600 |
/// | `SFS_RING_READERS_PER_ACCOUNT` | No | `16` | Concurrent ring reads per account (429 beyond), ≥ 1 |
/// | `SFS_READER_PATH` | No | — | Directory of the reading client's stores, at rest like `SFS_CONTAINER_PATH`; unset ⇒ no reading client |
/// | `SFS_READER_BYTES` | No | `68719476736` | Disk space the reading client takes per account (507 beyond), ≥ 67108864 |
#[derive(Debug)]
pub struct ServerConfig {
    /// The TCP address and port the server binds to.
    pub bind_addr: std::net::SocketAddr,
    /// TLS termination strategy (see [`DeployMode`]).
    pub deploy_mode: DeployMode,
    /// Path to the PEM TLS certificate (required when `deploy_mode = InServerTls`).
    pub tls_cert_path: Option<std::path::PathBuf>,
    /// Path to the PEM TLS private key (required when `deploy_mode = InServerTls`).
    pub tls_key_path: Option<std::path::PathBuf>,
    /// Path to the account container file (`AccountStore`; created if absent).
    pub container_path: std::path::PathBuf,
    /// At-rest encryption configuration (passphrase is redacted in `Debug`).
    pub at_rest: AtRest,
    /// Bearer token time-to-live in seconds (default: 3600).
    pub token_ttl_secs: u64,
    /// Rate-limit configuration for auth and transport endpoints.
    pub rate: RateLimiterConfig,
    /// Non-TLS/non-rate runtime knobs (metrics, trusted proxies, token
    /// persistence, ring limits, reading client).
    pub runtime: RuntimeOptions,
}

impl ServerConfig {
    /// Load `ServerConfig` from environment variables.
    ///
    /// Returns a descriptive error string naming the missing/invalid variable.
    /// Secrets (passphrase) are read from env only; this function deliberately
    /// has no `path: &str` parameter so the passphrase cannot be passed via argv.
    pub fn from_env() -> std::result::Result<Self, String> {
        // ── Required fields ───────────────────────────────────────────────────

        let bind_addr = std::env::var("SFS_BIND_ADDR")
            .map_err(|_| "SFS_BIND_ADDR is required (e.g. '0.0.0.0:8443')".to_owned())?
            .parse::<std::net::SocketAddr>()
            .map_err(|e| format!("SFS_BIND_ADDR is not a valid SocketAddr: {e}"))?;

        let container_path = std::env::var("SFS_CONTAINER_PATH")
            .map_err(|_| "SFS_CONTAINER_PATH is required".to_owned())
            .map(std::path::PathBuf::from)?;

        let at_rest_mode = std::env::var("SFS_AT_REST_MODE")
            .map_err(|_| "SFS_AT_REST_MODE is required ('none' or 'aead')".to_owned())?;
        let at_rest = match at_rest_mode.to_lowercase().as_str() {
            "none" => AtRest::None,
            "aead" => {
                let passphrase = std::env::var("SFS_AT_REST_PASSPHRASE").map_err(|_| {
                    "SFS_AT_REST_PASSPHRASE is required when SFS_AT_REST_MODE=aead".to_owned()
                })?;
                if passphrase.is_empty() {
                    return Err("SFS_AT_REST_PASSPHRASE must not be empty".to_owned());
                }
                AtRest::Aead { passphrase }
            }
            other => {
                return Err(format!(
                    "SFS_AT_REST_MODE must be 'none' or 'aead', got '{other}'"
                ))
            }
        };

        // ── Optional fields ───────────────────────────────────────────────────

        let deploy_mode_raw = std::env::var("SFS_DEPLOY_MODE")
            .unwrap_or_else(|_| String::new());
        let deploy_mode = if deploy_mode_raw.is_empty() {
            // Absent or empty → default
            DeployMode::BehindProxy
        } else {
            match deploy_mode_raw.to_lowercase().as_str() {
                "behind-proxy" | "behind_proxy" => DeployMode::BehindProxy,
                "in-server-tls" | "in_server_tls" => DeployMode::InServerTls,
                other => {
                    return Err(format!(
                        "SFS_DEPLOY_MODE must be 'behind-proxy' or 'in-server-tls', got '{other}'"
                    ))
                }
            }
        };

        let tls_cert_path = std::env::var("SFS_TLS_CERT_PATH")
            .ok()
            .map(std::path::PathBuf::from);
        let tls_key_path = std::env::var("SFS_TLS_KEY_PATH")
            .ok()
            .map(std::path::PathBuf::from);

        if deploy_mode == DeployMode::InServerTls
            && (tls_cert_path.is_none() || tls_key_path.is_none())
        {
            return Err(
                "SFS_TLS_CERT_PATH and SFS_TLS_KEY_PATH are required when \
                 SFS_DEPLOY_MODE=in-server-tls"
                    .to_owned(),
            );
        }

        let token_ttl_secs = std::env::var("SFS_TOKEN_TTL_SECS")
            .ok()
            .map(|s| {
                s.parse::<u64>()
                    .map_err(|e| format!("SFS_TOKEN_TTL_SECS must be a positive integer: {e}"))
            })
            .transpose()?
            .unwrap_or(3600);

        let rate = RateLimiterConfig::from_env();

        // The cleartext writer-signature trailer is gone: the payload
        // leaves the client only encrypted. A leftover setting is an error, not
        // a silent no-op.
        if std::env::var_os("SFS_ENFORCE_WRITER_SIGNATURES").is_some() {
            return Err(
                "SFS_ENFORCE_WRITER_SIGNATURES was removed (writer signatures are verified by the clients); unset it"
                    .to_owned(),
            );
        }

        let mut runtime = RuntimeOptions::from_env()?;
        runtime.reader = match std::env::var_os("SFS_READER_PATH") {
            None => None,
            Some(p) if p.is_empty() => {
                return Err("SFS_READER_PATH must not be empty (unset it for no reading client)".to_owned())
            }
            Some(p) => Some(ReaderConfig {
                path: std::path::PathBuf::from(p),
                at_rest: at_rest.clone(),
                bytes_per_account: reader_bytes_from_env()?,
            }),
        };

        Ok(Self {
            bind_addr,
            deploy_mode,
            tls_cert_path,
            tls_key_path,
            container_path,
            at_rest,
            token_ttl_secs,
            rate,
            runtime,
        })
    }
}

/// Manual `Debug` implementation that redacts the passphrase.
///
/// The passphrase is a secret; printing it in log/trace output would be a
/// confidentiality leak.  Any variant carrying a passphrase prints `[REDACTED]`
/// in place of the actual value.
impl std::fmt::Debug for AtRest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AtRest::Aead { .. } => f
                .debug_struct("Aead")
                .field("passphrase", &"[REDACTED]")
                .finish(),
            AtRest::None => write!(f, "None"),
        }
    }
}

#[cfg(test)]
mod config_tests {
    use super::*;

    // Env-var tests mutate process-global state; serialize them with a mutex so
    // they cannot race each other when `cargo test` runs threads in parallel.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn from_env_minimal_none_mode() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Set up required env vars for AtRest::None, behind-proxy mode.
        std::env::set_var("SFS_CONTAINER_PATH", "/tmp/test-container.sfs");
        std::env::set_var("SFS_AT_REST_MODE", "none");
        std::env::set_var("SFS_BIND_ADDR", "127.0.0.1:8443");
        // Unset optional vars to test defaults.
        std::env::remove_var("SFS_DEPLOY_MODE");
        std::env::remove_var("SFS_AT_REST_PASSPHRASE");
        std::env::remove_var("SFS_TLS_CERT_PATH");
        std::env::remove_var("SFS_TLS_KEY_PATH");
        std::env::remove_var("SFS_TOKEN_TTL_SECS");

        let cfg = ServerConfig::from_env().expect("from_env should succeed");
        assert_eq!(cfg.bind_addr.port(), 8443);
        assert!(matches!(cfg.at_rest, AtRest::None));
        assert_eq!(cfg.token_ttl_secs, 3600); // default
        // deploy_mode defaults to BehindProxy
        assert!(matches!(cfg.deploy_mode, DeployMode::BehindProxy));
    }

    #[test]
    fn from_env_missing_container_path_errors() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        // Set all required vars except SFS_CONTAINER_PATH so the error is
        // specifically about the missing container path.
        std::env::set_var("SFS_BIND_ADDR", "127.0.0.1:8443");
        std::env::set_var("SFS_AT_REST_MODE", "none");
        std::env::remove_var("SFS_CONTAINER_PATH");
        let result = ServerConfig::from_env();
        assert!(result.is_err());
        assert!(
            result.unwrap_err().contains("SFS_CONTAINER_PATH"),
            "error must mention SFS_CONTAINER_PATH"
        );
    }

    #[test]
    fn from_env_aead_requires_passphrase() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SFS_CONTAINER_PATH", "/tmp/c.sfs");
        std::env::set_var("SFS_BIND_ADDR", "127.0.0.1:8443");
        std::env::set_var("SFS_AT_REST_MODE", "aead");
        std::env::remove_var("SFS_AT_REST_PASSPHRASE");
        let result = ServerConfig::from_env();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("SFS_AT_REST_PASSPHRASE"));
    }

    #[test]
    fn deploy_mode_debug_does_not_show_passphrase() {
        // AtRest already redacts; verify DeployMode Debug is safe.
        let s = format!("{:?}", DeployMode::InServerTls);
        assert!(!s.contains("passphrase"));
    }

    /// MINOR fix: an unrecognised SFS_DEPLOY_MODE must return a clear Err,
    /// not silently default to BehindProxy.
    #[test]
    fn from_env_unknown_deploy_mode_errors() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SFS_CONTAINER_PATH", "/tmp/c.sfs");
        std::env::set_var("SFS_BIND_ADDR", "127.0.0.1:8443");
        std::env::set_var("SFS_AT_REST_MODE", "none");
        std::env::remove_var("SFS_AT_REST_PASSPHRASE");
        std::env::set_var("SFS_DEPLOY_MODE", "totally-wrong-value");
        let result = ServerConfig::from_env();
        assert!(result.is_err(), "unrecognised SFS_DEPLOY_MODE must be an error");
        let msg = result.unwrap_err();
        assert!(
            msg.contains("SFS_DEPLOY_MODE"),
            "error must mention SFS_DEPLOY_MODE, got: {msg}"
        );
        assert!(
            msg.contains("totally-wrong-value"),
            "error must echo the bad value, got: {msg}"
        );
        // Clean up.
        std::env::remove_var("SFS_DEPLOY_MODE");
    }

    #[test]
    fn enforce_var_is_refused() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SFS_CONTAINER_PATH", "/tmp/c.sfs");
        std::env::set_var("SFS_BIND_ADDR", "127.0.0.1:8443");
        std::env::set_var("SFS_AT_REST_MODE", "none");
        std::env::remove_var("SFS_AT_REST_PASSPHRASE");
        std::env::remove_var("SFS_DEPLOY_MODE");
        std::env::set_var("SFS_ENFORCE_WRITER_SIGNATURES", "1");
        let result = ServerConfig::from_env();
        // Clean up before asserting so a failure does not leak the variable.
        std::env::remove_var("SFS_ENFORCE_WRITER_SIGNATURES");
        let msg = result.expect_err("a set SFS_ENFORCE_WRITER_SIGNATURES must be refused");
        assert!(msg.contains("SFS_ENFORCE_WRITER_SIGNATURES"), "got: {msg}");
        assert!(msg.contains("removed"), "got: {msg}");
    }

    /// F-A6: `SFS_READER_PATH` sets the reading client with the server's
    /// at-rest mode; unset means none, empty is refused.
    #[test]
    fn from_env_reader_path() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("SFS_CONTAINER_PATH", "/tmp/c.sfs");
        std::env::set_var("SFS_BIND_ADDR", "127.0.0.1:8443");
        std::env::set_var("SFS_AT_REST_MODE", "aead");
        std::env::set_var("SFS_AT_REST_PASSPHRASE", "reader-test-passphrase");
        std::env::remove_var("SFS_DEPLOY_MODE");

        std::env::remove_var("SFS_READER_PATH");
        let unset = ServerConfig::from_env();

        std::env::set_var("SFS_READER_PATH", "/tmp/reader");
        let set = ServerConfig::from_env();
        let mut limits = Vec::new();
        for bytes in ["67108864", "67108863", "x"] {
            std::env::set_var("SFS_READER_BYTES", bytes);
            limits.push(ServerConfig::from_env());
        }

        std::env::set_var("SFS_READER_PATH", "");
        let empty = ServerConfig::from_env();

        // Clean up before asserting so a failure does not leak the variables.
        std::env::remove_var("SFS_READER_PATH");
        std::env::remove_var("SFS_READER_BYTES");
        std::env::remove_var("SFS_AT_REST_PASSPHRASE");
        std::env::set_var("SFS_AT_REST_MODE", "none");

        assert!(unset.expect("from_env without reader").runtime.reader.is_none());
        let reader = set
            .expect("from_env with reader")
            .runtime
            .reader
            .expect("SFS_READER_PATH sets the reading client");
        assert_eq!(reader.path, std::path::PathBuf::from("/tmp/reader"));
        assert_eq!(reader.bytes_per_account, DEFAULT_READER_BYTES);
        let mut limits = limits.into_iter();
        let least = limits.next().unwrap().expect("the least limit");
        assert_eq!(least.runtime.reader.map(|r| r.bytes_per_account), Some(MIN_READER_BYTES));
        for refused in limits {
            let msg = refused.expect_err("too small, and no number");
            assert!(msg.contains("SFS_READER_BYTES"), "got: {msg}");
        }
        match &reader.at_rest {
            AtRest::Aead { passphrase } => assert_eq!(passphrase, "reader-test-passphrase"),
            AtRest::None => panic!("the reading client must take the server's at-rest mode"),
        }
        assert!(!format!("{reader:?}").contains("reader-test-passphrase"));
        let msg = empty.expect_err("an empty SFS_READER_PATH must be refused");
        assert!(msg.contains("SFS_READER_PATH"), "got: {msg}");
    }

    /// `SFS_REGISTRATION`: on unless switched off; a typo fails the start.
    #[test]
    fn from_env_registration() {
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut got = Vec::new();
        for value in [None, Some("on"), Some("OFF"), Some("0"), Some("offf"), Some("")] {
            match value {
                Some(v) => std::env::set_var("SFS_REGISTRATION", v),
                None => std::env::remove_var("SFS_REGISTRATION"),
            }
            got.push(RuntimeOptions::from_env().map(|o| o.registration).ok());
        }
        std::env::remove_var("SFS_REGISTRATION");
        assert_eq!(got, [Some(true), Some(true), Some(false), Some(false), None, None]);
    }

    // ── RingConfig ────────────────────────────────────────────────────

    #[test]
    fn ring_config_validate_ranges() {
        let ok = RingConfig::default();
        assert!(ok.validate().is_ok());
        assert_eq!(
            ok,
            RingConfig {
                max_bytes: 256 << 20,
                max_entries: 65536,
                direct_pct: 25,
                channels_per_account: 16,
                total_bytes: 4 << 30,
                max_channels: 1_000_000,
                readers_per_account: 16,
                idle_secs: 30 * 86_400,
            }
        );
        // Lower bounds are inclusive.
        let edge = RingConfig {
            max_bytes: 1 << 20,
            max_entries: 16,
            direct_pct: 1,
            channels_per_account: 1,
            total_bytes: 1 << 20,
            max_channels: 1,
            readers_per_account: 1,
            idle_secs: RingConfig::MIN_IDLE_SECS,
        };
        assert!(edge.validate().is_ok());
        assert!(RingConfig { direct_pct: 100, ..ok }.validate().is_ok());
        assert!(RingConfig {
            channels_per_account: RingConfig::MAX_CHANNELS_PER_ACCOUNT,
            ..ok
        }
        .validate()
        .is_ok());
        assert!(RingConfig {
            readers_per_account: RingConfig::MAX_READERS_PER_ACCOUNT,
            ..ok
        }
        .validate()
        .is_ok());
        // Out of range.
        for bad in [
            RingConfig { direct_pct: 0, ..ok },
            RingConfig { direct_pct: 101, ..ok },
            RingConfig { max_bytes: (1 << 20) - 1, ..ok },
            RingConfig { max_entries: 15, ..ok },
            RingConfig { channels_per_account: 0, ..ok },
            RingConfig { channels_per_account: 1025, ..ok },
            RingConfig { total_bytes: ok.max_bytes - 1, ..ok },
            RingConfig { max_channels: 0, ..ok },
            RingConfig { readers_per_account: 0, ..ok },
            RingConfig {
                readers_per_account: RingConfig::MAX_READERS_PER_ACCOUNT + 1,
                ..ok
            },
            RingConfig { idle_secs: RingConfig::MIN_IDLE_SECS - 1, ..ok },
        ] {
            assert!(bad.validate().is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn ring_config_from_env() {
        const VARS: [&str; 8] = [
            "SFS_RING_BYTES",
            "SFS_RING_ENTRIES",
            "SFS_RING_DIRECT_PCT",
            "SFS_RING_CHANNELS_PER_ACCOUNT",
            "SFS_RING_TOTAL_BYTES",
            "SFS_RING_TOTAL_CHANNELS",
            "SFS_RING_READERS_PER_ACCOUNT",
            "SFS_RING_IDLE_SECS",
        ];
        let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let clear = || {
            for v in VARS {
                std::env::remove_var(v);
            }
        };
        clear();
        assert_eq!(RingConfig::from_env().unwrap(), RingConfig::default());

        for (name, value) in VARS.iter().zip([
            "8388608", "100", "50", "4", "16777216", "1000", "8", "7200",
        ]) {
            std::env::set_var(name, value);
        }
        let got = RingConfig::from_env();
        clear();
        assert_eq!(
            got.unwrap(),
            RingConfig {
                max_bytes: 8 << 20,
                max_entries: 100,
                direct_pct: 50,
                channels_per_account: 4,
                total_bytes: 16 << 20,
                max_channels: 1000,
                readers_per_account: 8,
                idle_secs: 7200,
            }
        );

        for (name, value) in [
            ("SFS_RING_DIRECT_PCT", "0"),
            ("SFS_RING_DIRECT_PCT", "101"),
            ("SFS_RING_DIRECT_PCT", "abc"),
            ("SFS_RING_BYTES", "1048575"),
            ("SFS_RING_BYTES", "-1"),
            ("SFS_RING_ENTRIES", "15"),
            ("SFS_RING_CHANNELS_PER_ACCOUNT", "0"),
            ("SFS_RING_CHANNELS_PER_ACCOUNT", "1025"),
            ("SFS_RING_TOTAL_BYTES", "268435455"),
            ("SFS_RING_TOTAL_CHANNELS", "0"),
            ("SFS_RING_READERS_PER_ACCOUNT", "0"),
            ("SFS_RING_READERS_PER_ACCOUNT", "x"),
            ("SFS_RING_IDLE_SECS", "3599"),
            ("SFS_RING_IDLE_SECS", "x"),
        ] {
            std::env::set_var(name, value);
            let got = RingConfig::from_env();
            clear();
            let msg = got.expect_err("out-of-range or unparseable value must be refused");
            assert!(msg.contains(name), "{name}={value}: {msg}");
        }
    }

    // ── CIDR (DH-4) ──────────────────────────────────────────────────────────

    #[test]
    fn cidr_v4_containment() {
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains(&"10.1.2.3".parse().unwrap()));
        assert!(c.contains(&"10.255.255.255".parse().unwrap()));
        assert!(!c.contains(&"11.0.0.1".parse().unwrap()));
        // v4 block never matches a v6 address.
        assert!(!c.contains(&"::1".parse().unwrap()));
    }

    #[test]
    fn cidr_v4_nonbyte_prefix() {
        let c = Cidr::parse("192.168.1.0/23").unwrap();
        assert!(c.contains(&"192.168.0.5".parse().unwrap()));
        assert!(c.contains(&"192.168.1.5".parse().unwrap()));
        assert!(!c.contains(&"192.168.2.5".parse().unwrap()));
    }

    #[test]
    fn cidr_bare_and_v6_and_malformed() {
        // Bare address → host route.
        let host = Cidr::parse("127.0.0.1").unwrap();
        assert!(host.contains(&"127.0.0.1".parse().unwrap()));
        assert!(!host.contains(&"127.0.0.2".parse().unwrap()));
        // v6 prefix.
        let v6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(v6.contains(&"2001:db8:1234::1".parse().unwrap()));
        assert!(!v6.contains(&"2001:db9::1".parse().unwrap()));
        // Malformed → None.
        assert!(Cidr::parse("not-an-ip").is_none());
        // Prefix that doesn't fit a u8 is rejected outright.
        assert!(Cidr::parse("10.0.0.0/999").is_none());
        // A prefix larger than the family width is clamped (v4: /40 → /32), i.e.
        // a host route matching only the exact base address.
        let clamped = Cidr::parse("10.0.0.0/40").unwrap();
        assert!(clamped.contains(&"10.0.0.0".parse().unwrap()));
        assert!(!clamped.contains(&"10.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("").is_none());
    }

    #[test]
    fn cidr_list_skips_bad_entries() {
        let list = parse_cidr_list("10.0.0.0/8, garbage, 127.0.0.1");
        assert_eq!(list.len(), 2);
    }
}
