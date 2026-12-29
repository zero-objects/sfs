//! `AccountStore` — durable account storage (SRP credentials, wrapped keys,
//! recovery material, bearer-token table) over an sfs Engine.
//!
//! # Overview
//!
//! The account store is the only state the server keeps on behalf of an account
//! holder outside the sync data: the SRP verifier for the password and for the
//! recovery code, the password- and recovery-wrapped root-key blobs, and the
//! server-global table of (hashed) bearer tokens.  It lives in its own sfs
//! container — there is no `.blk` block log — separate from the sync-data
//! [`crate::store::EngineStore`].
//!
//! # Key encoding (ASCII)
//!
//! - SRP credential:          `acct/<account>/srp`
//! - Recovery SRP credential: `acct/<account>/recsrp`
//! - Wrapped root key:        `acct/<account>/wrapped`
//! - Recovery blob:           `acct/<account>/recblob`
//! - Reading-client switch:   `acct/<account>/reader` (one byte, 0 or 1; F-A6)
//! - Token table:             `sys/tokens`
//!
//! These are the keys the combined server container used before the account
//! and data stores were split, so an existing server container opens as an
//! `AccountStore` unchanged.  Its data keys (`acct/<account>/vv|rec|wset|grant|caps/…`)
//! and its `.blk` sibling are never read here.
//!
//! # At rest
//!
//! The container is encrypted at rest exactly like `EngineStore`'s: [`AtRest`]
//! selects `CIPHER_NONE` or AES-256-GCM under
//! Argon2id(passphrase, [`crate::store::FIXED_SERVER_SALT`]).
//!
//! # Error type
//!
//! Methods return `crate::Result<T>` (alias for `std::result::Result<T,
//! SyncError>`).

#![forbid(unsafe_code)]

use std::path::Path;

use crate::config::AtRest;
use crate::store::{validate_account, ContainerKv, StoreKey};
use crate::{Result, SyncError};

// ── AccountStore ──────────────────────────────────────────────────────────────

/// Durable account store backed by its own sfs container.
///
/// # Per-account isolation
///
/// Every account key starts with `acct/<account>/…`; a lookup always uses the
/// caller-supplied account, so account A can never read account B's values.
/// The token table under `sys/tokens` is server-global (it maps token hashes to
/// accounts).
///
/// # Thread safety
///
/// `AccountStore` is **not** `Sync` (the underlying `Engine` is not).  Use a
/// `Mutex` or similar guard when sharing across threads.
pub struct AccountStore {
    kv: ContainerKv,
}

// ── Credential (de)framing ────────────────────────────────────────────────────
//
// On-disk format for an SRP credential pair (salt + verifier):
//
//   u32 salt_len    (little-endian)
//   salt_bytes      (salt_len bytes, UTF-8 hex string)
//   u32 ver_len     (little-endian)
//   ver_bytes       (ver_len bytes, UTF-8 hex string)
//
// This is the INNER payload format; the outer put_value/get_value envelope
// (`total_len: u32 LE | payload`) trims the slice to exactly payload bytes
// before passing it to decode_credentials.  Trailing stale-tail bytes from
// a previous longer write are therefore invisible to this decoder.
//
// serde-FREE by design (sfs-core wire types are hand-rolled).

fn encode_credentials(salt: &str, verifier: &str) -> Vec<u8> {
    let salt_b = salt.as_bytes();
    let ver_b = verifier.as_bytes();
    let mut buf = Vec::with_capacity(4 + salt_b.len() + 4 + ver_b.len());
    buf.extend_from_slice(&(salt_b.len() as u32).to_le_bytes());
    buf.extend_from_slice(salt_b);
    buf.extend_from_slice(&(ver_b.len() as u32).to_le_bytes());
    buf.extend_from_slice(ver_b);
    buf
}

fn decode_credentials(buf: &[u8]) -> Result<(String, String)> {
    let e = |msg: &str| SyncError::Io(format!("credential decode error: {msg}"));

    if buf.len() < 4 {
        return Err(e("buffer too short for salt_len"));
    }
    let salt_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let pos = 4;
    if pos + salt_len > buf.len() {
        return Err(e("buffer too short for salt bytes"));
    }
    let salt = std::str::from_utf8(&buf[pos..pos + salt_len])
        .map_err(|_| e("salt is not valid UTF-8"))?
        .to_owned();

    let pos2 = pos + salt_len;
    if pos2 + 4 > buf.len() {
        return Err(e("buffer too short for ver_len"));
    }
    let ver_len =
        u32::from_le_bytes([buf[pos2], buf[pos2 + 1], buf[pos2 + 2], buf[pos2 + 3]]) as usize;
    let pos3 = pos2 + 4;
    if pos3 + ver_len > buf.len() {
        return Err(e("buffer too short for verifier bytes"));
    }
    let verifier = std::str::from_utf8(&buf[pos3..pos3 + ver_len])
        .map_err(|_| e("verifier is not valid UTF-8"))?
        .to_owned();

    let end = pos3 + ver_len;
    if end != buf.len() {
        return Err(e("trailing bytes"));
    }

    Ok((salt, verifier))
}

// ── Key helpers ───────────────────────────────────────────────────────────────

/// SRP credential key: `acct/<account>/srp`
fn srp_key(account: &str) -> String {
    format!("acct/{account}/srp")
}

/// Recovery SRP credential key: `acct/<account>/recsrp`
fn recsrp_key(account: &str) -> String {
    format!("acct/{account}/recsrp")
}

/// Wrapped-key blob key: `acct/<account>/wrapped`
fn wrapped_key_key(account: &str) -> String {
    format!("acct/{account}/wrapped")
}

/// Recovery blob key: `acct/<account>/recblob`
fn recblob_key(account: &str) -> String {
    format!("acct/{account}/recblob")
}

/// Names one copy the relay's reading client keeps for an account: from
/// switching it on to switching it off.
pub type ReaderId = [u8; 16];

/// Reading-client switch key: `acct/<account>/reader`
fn reader_key(account: &str) -> String {
    format!("acct/{account}/reader")
}

/// Reserved server-global key for the persisted token table.
const TOKENS_KEY: &str = "sys/tokens";

// ── AccountStore impl ─────────────────────────────────────────────────────────

impl AccountStore {
    /// Create an `AccountStore` backed by a temporary directory container.
    ///
    /// The container uses `CIPHER_NONE` (no confidentiality — suitable for
    /// tests only).  The backing directory is cleaned up when the returned
    /// `AccountStore` is dropped.
    pub fn new_in_memory_tmp() -> Self {
        let (kv, _path) = ContainerKv::new_in_memory_tmp();
        Self { kv }
    }

    /// Open (or create) a durable on-disk `AccountStore` at `path`.
    ///
    /// The `at_rest` argument selects the container encryption mode:
    ///
    /// - [`AtRest::None`] — `CIPHER_NONE`; no at-rest encryption.
    /// - [`AtRest::Aead { passphrase }`] — AES-256-GCM; the server derives a
    ///   32-byte key via Argon2id(passphrase,
    ///   [`FIXED_SERVER_SALT`](crate::store::FIXED_SERVER_SALT)) and opens or
    ///   creates the container under that key.  A container created in `Aead`
    ///   mode cannot be opened in `None` mode (and vice-versa).
    ///
    /// No `.blk` block log is opened or created.  An existing server container
    /// from before the account/data split opens as-is; its data keys are
    /// ignored.
    ///
    /// # Durability contract
    ///
    /// Every mutating call that returns `Ok` is **synchronously durable**: the
    /// engine performs an fsync and a double-buffered header commit on each
    /// `write_raw_key` publish.  The container has no write-ahead log.
    ///
    /// # Atomic single-publish updates
    ///
    /// Mutable keys (credentials, wrapped-key blobs, recovery blobs, token
    /// table) are updated with a **single** `write_raw_key` publish — a crash
    /// sees either the old value or the new value, never an absent
    /// intermediate (no lockout window on a credential update).
    ///
    /// # Checkpoint
    ///
    /// [`checkpoint`](Self::checkpoint) and the drop-time checkpoint are a
    /// no-op safety net; durability does not depend on them.  Dropping the
    /// store never deletes the on-disk container.
    pub fn open(path: &Path, at_rest: &AtRest) -> Result<Self> {
        Ok(Self {
            kv: ContainerKv::open(path, &StoreKey::derive(at_rest)?)?,
        })
    }

    /// Convenience wrapper: open or create a `CIPHER_NONE` (unencrypted) store.
    ///
    /// Equivalent to `AccountStore::open(path, &AtRest::None)`.
    pub fn open_none(path: &Path) -> Result<Self> {
        Self::open(path, &AtRest::None)
    }

    /// Checkpoint: drain any pending WAL state into the committed head.
    ///
    /// A **no-op safety net** — every write is already synchronously durable.
    /// Call on graceful shutdown when error reporting is desired; dropping the
    /// store also checkpoints best-effort.
    pub fn checkpoint(&mut self) -> Result<()> {
        self.kv.checkpoint()
    }

    // ── Token persistence (DH-3) ──────────────────────────────────────────────
    //
    // Bearer tokens are persisted server-globally (not per-account) as an opaque
    // blob under the reserved `sys/tokens` key.  The blob holds only SHA-256
    // hashes of tokens (never the raw token) plus their bound account/scope/
    // expiry, so a stolen container yields no usable tokens.  With at-rest AEAD
    // enabled the blob is additionally encrypted.  Single-publish atomic upsert
    // (same contract as every other mutable value here).

    /// Persist the opaque token blob (single-publish atomic upsert).
    pub fn persist_tokens(&mut self, blob: &[u8]) -> Result<()> {
        self.kv.put_value(TOKENS_KEY, blob)
    }

    /// Load the persisted token blob, or `None` if never written.
    pub fn load_tokens(&self) -> Result<Option<Vec<u8>>> {
        self.kv.get_value(TOKENS_KEY)
    }

    // ── SRP credential management ─────────────────────────────────────────────

    /// Register a **new** account by storing its SRP `salt` and `verifier`.
    ///
    /// **Insert-only** — if the account already exists (an `srp` key is present)
    /// this returns `Ok(false)` and leaves the stored verifier untouched.
    /// Returns `Ok(true)` when the account was freshly created.  An
    /// unauthenticated register that overwrote an existing verifier would be an
    /// account-takeover vector; existing accounts change credentials via
    /// [`update_credentials`](Self::update_credentials).
    ///
    /// # Account-name safety
    ///
    /// The account name is validated first.  Names containing `'/'`, `'\\'`,
    /// `".."`, ASCII control chars, or names longer than 256 bytes are rejected
    /// with `Err(SyncError::Io(…))`.
    pub fn register(&mut self, account: &str, salt: &str, verifier: &str) -> Result<bool> {
        validate_account(account)?;

        // Insert-only: do NOT overwrite an existing account.
        let key = srp_key(account);
        if self.kv.get_value(&key)?.is_some() {
            return Ok(false);
        }

        let encoded = encode_credentials(salt, verifier);
        self.kv.put_value(&key, &encoded)?;
        Ok(true)
    }

    /// Returns `true` if `account` already has SRP credentials registered.
    pub fn account_exists(&self, account: &str) -> Result<bool> {
        let key = srp_key(account);
        Ok(self.kv.get_value(&key)?.is_some())
    }

    /// Replace an existing account's SRP `salt` + `verifier` (upsert).
    ///
    /// Unlike [`register`](Self::register) this overwrites any existing value.
    /// The network layer is responsible for guarding this behind a valid
    /// bearer token (password-scoped or recovery-scoped).
    ///
    /// Uses a single atomic `write_raw_key` publish on update — a crash
    /// between the old and new credential cannot leave the account locked out.
    pub fn update_credentials(&mut self, account: &str, salt: &str, verifier: &str) -> Result<()> {
        validate_account(account)?;
        let key = srp_key(account);
        let encoded = encode_credentials(salt, verifier);
        self.kv.put_value(&key, &encoded)
    }

    /// Return `(salt_hex, verifier_hex)` for `account`, or `None` if not registered.
    pub fn get_credentials(&self, account: &str) -> Result<Option<(String, String)>> {
        let key = srp_key(account);
        match self.kv.get_value(&key)? {
            None => Ok(None),
            Some(bytes) => Ok(Some(decode_credentials(&bytes)?)),
        }
    }

    // ── Recovery SRP credential management ───────────────────────────────────

    /// Store the **recovery** SRP credential (`rec_salt`, `rec_verifier`) for
    /// `account` (upsert).  The verifier is derived client-side from the
    /// account's recovery code — the server never sees the code itself.
    ///
    /// Uses a single atomic `write_raw_key` publish on update.
    pub fn put_recovery_credentials(
        &mut self,
        account: &str,
        salt: &str,
        verifier: &str,
    ) -> Result<()> {
        validate_account(account)?;
        let key = recsrp_key(account);
        let encoded = encode_credentials(salt, verifier);
        self.kv.put_value(&key, &encoded)
    }

    /// Return the recovery `(salt_hex, verifier_hex)` for `account`, or `None`.
    pub fn get_recovery_credentials(&self, account: &str) -> Result<Option<(String, String)>> {
        let key = recsrp_key(account);
        match self.kv.get_value(&key)? {
            None => Ok(None),
            Some(bytes) => Ok(Some(decode_credentials(&bytes)?)),
        }
    }

    // ── Wrapped key blob storage ──────────────────────────────────────────────

    /// Store an Argon2id-wrapped root key blob for `account` (upsert).
    ///
    /// The blob is opaque to the server — it is the AES-256-GCM ciphertext of
    /// the root key, keyed by a KEK derived from the user's password.
    ///
    /// Uses a single atomic `write_raw_key` publish on update.
    pub fn put_wrapped_key(&mut self, account: &str, blob: Vec<u8>) -> Result<()> {
        validate_account(account)?;
        let key = wrapped_key_key(account);
        self.kv.put_value(&key, &blob)
    }

    /// Retrieve the wrapped root key blob for `account`, or `None` if not set.
    pub fn get_wrapped_key(&self, account: &str) -> Result<Option<Vec<u8>>> {
        self.kv.get_value(&wrapped_key_key(account))
    }

    // ── Recovery blob storage ─────────────────────────────────────────────────

    /// Store a recovery-code-wrapped root key blob for `account` (upsert).
    ///
    /// Opaque to the server — it is the AES-256-GCM ciphertext of the root key,
    /// keyed by a KEK derived from the user's recovery code.
    ///
    /// Uses a single atomic `write_raw_key` publish on update.
    pub fn put_recovery_blob(&mut self, account: &str, blob: Vec<u8>) -> Result<()> {
        validate_account(account)?;
        let key = recblob_key(account);
        self.kv.put_value(&key, &blob)
    }

    /// Retrieve the recovery blob for `account`, or `None` if not set.
    pub fn get_recovery_blob(&self, account: &str) -> Result<Option<Vec<u8>>> {
        self.kv.get_value(&recblob_key(account))
    }

    // ── Reading-client switch ──────────────────────────────────────────

    /// Switch the relay's reading client on or off for `account`; returns its
    /// id while it is on.
    ///
    /// Switching it on draws a new random id: the copy the reading client
    /// keeps from now on is another one than any before, and a client that
    /// filled an earlier one sees by the id that it has to fill this one.
    /// Switching on what is on keeps the id.
    pub fn set_reader(&mut self, account: &str, on: bool) -> Result<Option<ReaderId>> {
        validate_account(account)?;
        if !on {
            self.kv.put_value(&reader_key(account), &[0])?;
            return Ok(None);
        }
        // A value that does not decode is replaced, like an absent one.
        if let Ok(Some(id)) = self.reader_id(account) {
            return Ok(Some(id));
        }
        let mut id = [0u8; 16];
        getrandom::fill(&mut id).map_err(|e| SyncError::Io(format!("reading client id: OS entropy unavailable: {e}")))?;
        let mut value = vec![1];
        value.extend_from_slice(&id);
        self.kv.put_value(&reader_key(account), &value)?;
        Ok(Some(id))
    }

    /// The id of the reading client of `account`; `None` while it is off and
    /// when the switch was never set.
    ///
    /// A stored value other than the byte 0, or the byte 1 and an id, is
    /// `Err(SyncError::Io(…))` (corruption), never read as either state.
    pub fn reader_id(&self, account: &str) -> Result<Option<ReaderId>> {
        let value = self.kv.get_value(&reader_key(account))?;
        match value.as_deref() {
            None | Some([0]) => Ok(None),
            Some([1, id @ ..]) if id.len() == 16 => Ok(Some(id.try_into().expect("16 bytes"))),
            Some(other) => Err(SyncError::Io(format!(
                "reading-client switch: corrupt value ({} bytes)",
                other.len()
            ))),
        }
    }
}

// ── Test helpers (test-hooks feature) ─────────────────────────────────────────

#[cfg(any(test, feature = "test-hooks"))]
impl AccountStore {
    /// TEST-ONLY: scan every stored byte in the account container (raw Engine
    /// read of all units, across all accounts and the token table) for
    /// `marker`.
    ///
    /// This deliberately crosses the per-account isolation boundary — it backs
    /// the plaintext-absence e2e regression only.  A list/read error fails
    /// loudly instead of passing with incomplete coverage.
    ///
    /// Returns `true` if `marker` appears as a contiguous subslice anywhere.
    pub fn contains_bytes(&self, marker: &[u8]) -> bool {
        self.kv.contains_bytes(marker)
    }
}

#[cfg(feature = "test-hooks")]
impl AccountStore {
    /// Simulate a crash during a checkpoint: it runs up to (but not including)
    /// the header publish, and dropping the store afterwards publishes nothing
    /// either (the store drops like a dead process).  Every write published
    /// itself before.
    ///
    /// **NEVER call this in production code.**  Enabled only when the
    /// `test-hooks` Cargo feature is active.
    pub fn simulate_crash_before_publish(&mut self) -> Result<()> {
        self.kv.simulate_crash_before_publish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F-A6: the switch is off until set, per account, and survives a reopen.
    /// Every switching on has an id of its own.
    #[test]
    fn reader_switch_roundtrip() {
        let dir = tempfile::TempDir::new().expect("tempdir");
        let path = dir.path().join("accounts.sfs");
        let alice;
        {
            let mut store = AccountStore::open_none(&path).expect("open");
            assert_eq!(store.reader_id("alice").expect("read"), None);
            alice = store.set_reader("alice", true).expect("on");
            assert!(alice.is_some());
            assert_eq!(store.reader_id("alice").expect("read"), alice);
            assert_eq!(store.set_reader("alice", true).expect("on again"), alice, "the same copy");
            assert_eq!(store.reader_id("bob").expect("read"), None, "per account");
            let bob = store.set_reader("bob", true).expect("on");
            assert_ne!(bob, alice);
            assert_eq!(store.set_reader("bob", false).expect("off"), None);
            assert_eq!(store.reader_id("bob").expect("read"), None);
            assert_ne!(store.set_reader("bob", true).expect("on"), bob, "another copy");
            store.set_reader("bob", false).expect("off");
            assert!(store.set_reader("a/b", true).is_err(), "account name is validated");
        }
        let store = AccountStore::open_none(&path).expect("reopen");
        assert_eq!(store.reader_id("alice").expect("read after reopen"), alice);
        assert_eq!(store.reader_id("bob").expect("read after reopen"), None);
    }

    /// A stored value that is neither state is an error, not a state;
    /// switching replaces it.
    #[test]
    fn reader_switch_corrupt_value_is_error() {
        let mut store = AccountStore::new_in_memory_tmp();
        for bad in [&[2][..], &[1], &[1, 1], &[0, 0], &[], &[1; 18]] {
            store.kv.put_value(&reader_key("alice"), bad).expect("put");
            assert!(store.reader_id("alice").is_err(), "{bad:?}");
        }
        assert!(store.set_reader("alice", true).expect("on").is_some());
        assert!(store.reader_id("alice").expect("read").is_some());
    }
}
