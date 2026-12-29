//! sfs-saas — client-side-encrypted SaaS service (server-side; transport-agnostic).
//!
//! # Overview
//!
//! The server keeps accounts and relays changes between the peers of a
//! container (SaaS peering):
//!
//! - [`account::AccountStore`] — accounts: SRP verifiers (password and recovery
//!   code), the password- and recovery-wrapped root-key blobs, the hashed
//!   bearer-token table and the reading-client switch.  It is the only state
//!   the server keeps per account.
//! - [`relay`] — channels and rings in RAM (`/v1/ch/<hex64>/…`).
//! - [`mediation`] — the relay brings two replicas of a channel together over
//!   QUIC, or passes their stream on (Part B).
//! - [`store::EngineStore`] — used only by the optional reading client
//!   ([`reader`], `SFS_READER_PATH`): opaque ciphertext blocks, version
//!   vectors, record-projection frontiers, Writer-Set and key grants, keyed
//!   by a hash of account and channel id.
//!
//! ## Client-side confidentiality boundary
//!
//! The stores **never decrypt anything** the client encrypted.  Blocks, record
//! projections, wrapped keys and recovery blobs are `Vec<u8>` — completely
//! opaque byte strings.  SRP verifiers are public values derived from the
//! password or recovery code; neither secret is ever stored.  Account identity,
//! object identifiers, version vectors, sizes, timing, and access patterns
//! remain visible; this crate therefore does not claim cryptographic zero
//! knowledge.
//!
//! ## Per-account isolation
//!
//! Every per-account method takes `account: &str`.  All keys are prefixed with
//! `acct/<account>/`, and a lookup always uses the caller-supplied account, so
//! no operation on account A can read or modify account B's data.  The reading
//! client passes a storage key derived from account and channel id instead
//! of the account name ([`reader::reader_account_key`]).
//!
//! ## Billing visibility (D-11)
//!
//! With the reading client on, block sizes and record blob sizes are visible to
//! the server ([`store::EngineStore::account_bytes`]); blob contents are not.

#![forbid(unsafe_code)]

// Re-export the types we use from sfs-sync so callers don't need two imports.
pub use sfs_sync::{StoredRecord, SyncError, Uuid, VersionVector};

/// Convenience `Result` alias for this crate (same error as sfs-sync).
pub type Result<T> = std::result::Result<T, SyncError>;

// ── Operator-selectable at-rest encryption config ────────────────────────────
pub mod config;

// ── AccountStore: durable account storage over sfs Engine ────────────────────
pub mod account;

// ── EngineStore: durable sync-data storage over sfs Engine ───────────────────
pub mod store;

// ── BlobStore: flat append-only log for immutable ciphertext blocks ──────────
pub(crate) mod blobstore;

// ── SRP-6a module ─────────────────────────────────────────────────────────────
pub mod srp;

// ── Client-side key recovery module ──────────────────────────────────────────
pub mod recovery;

// ── Network service + client modules ────────────────────────────────────────
pub mod net;
// The crypto provider of client and server.
mod tls;
// SaaS peering: the client's connection to a channel at the relay
// (join, ring routes, store); blocking like `net`, no server feature.
pub mod relay_client;
// How the relay brings two replicas together, and the replica's side of it.
pub mod mediation;
mod peers;
// Sync rounds through the relay, shared by `sfs-sync` and `sfsd`.
pub mod rounds;
#[cfg(feature = "server")]
pub mod server;
// Data-route handlers over an `EngineStore`; server-feature-gated like
// `server` (axum types).
#[cfg(feature = "server")]
mod store_routes;
// P2P transport: uses axum/tokio, so it is server-feature-gated like
// `server` — without the gate, `default-features = false` consumers
// (e.g. sfs-tools' binaries) failed to compile p2p's axum imports.
#[cfg(feature = "server")]
pub mod p2p;
// SaaS peering relay: channels and rings (F-A2..F-A5); server-feature-gated
// like `server` (axum/tokio types).
#[cfg(feature = "server")]
pub mod relay;
// The relay's side of `mediation`; server-feature-gated like `relay`.
#[cfg(feature = "server")]
mod mediator;
// Request bodies and responses within the server's memory;
// server-feature-gated like `relay`.
#[cfg(feature = "server")]
mod transfer;
// The relay's reading client; server-feature-gated like `relay`.
#[cfg(feature = "server")]
pub mod reader;

// The limit on open files of the server process.
#[cfg(feature = "server")]
pub mod files;
pub mod wire;
