//! sfs-sync — client sync engine for the client-side-encrypted sfs SaaS.
//!
//! # Architecture
//!
//! All sync intelligence (delta computation, merge, crypto, conflict /
//! strain-split) lives here in the **client**.  The server / transport only
//! moves and stores sealed bytes (the relay's ring, the reading client's
//! store) and never sees plaintext or keys.
//!
//! ## Key types
//!
//! - [`Transport`] — the trait abstracting over any backend that holds sealed
//!   records and blocks (in-memory, an engine peer, the relay's reading client).
//! - [`RingClient`] — publishes to and pulls from the ring of a container's
//!   channel at the relay (SaaS peering).
//! - [`LocalTransport`] — a pure in-memory `HashMap` implementation used for
//!   unit-testing the sync algorithm without a network.
//! - [`SyncError`] — the error type for this crate.
//! - [`Account`] — a `String` newtype alias for an account identifier.

#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

pub use sfs_core::block::BlockVersion;
pub use sfs_core::crypto::bench::RankedCap;
pub use sfs_core::crypto::{negotiate::negotiate, CipherSuiteId};
pub use sfs_core::unit::Uuid;
pub use sfs_core::version::vector::VersionVector;
pub use sfs_core::UnitSyncState;

mod peer;
pub use peer::EngineTransport;

mod round;

pub mod replica;
pub use replica::{AskReplica, Standing};

pub mod ring;
pub use ring::{EntryBody, EntryKind, RingEntry, RingRead, RingTransport};

pub mod ring_client;
pub use ring_client::{EngineAccess, PublishReport, PublishSkipReason, PublishSkipped, PullReport, RingClient};

// ── StoredRecord ──────────────────────────────────────────────────────────────

/// One opaque `RecordProjection` blob stored on the transport, paired with its
/// version vector for server-side dominance computation.
///
/// The `blob` is always opaque ciphertext — the transport never decrypts it.
/// The `vv` is sync metadata that the spec explicitly allows the server to see
/// (encrypted blocks and version vectors only); it carries no plaintext.
#[derive(Debug, Clone)]
pub struct StoredRecord {
    /// Version vector from the record's projection header.
    pub vv: VersionVector,
    /// Opaque encrypted `RecordProjection` blob (never decrypted by the transport).
    pub blob: Vec<u8>,
}

// ── Account ───────────────────────────────────────────────────────────────────

/// An account identifier (opaque string; e.g. a username or UUID string).
pub type Account = String;

// ── SyncError ─────────────────────────────────────────────────────────────────

/// Errors that the sync layer can produce.
#[derive(Debug)]
pub enum SyncError {
    /// A requested block or unit was not found in the transport store.
    NotFound,
    /// A generic I/O or transport-level error with a human-readable description.
    Io(String),
    /// A Writer-Set PUT was rejected because it is a downgrade, an owner-pubkey
    /// mismatch, or the incoming blob is malformed / unverifiable (fail-closed).
    ///
    /// The server maps this error to **409 Conflict**.
    ///
    /// Also the pull side (SaaS peering): a pulled Writer-Set with a leading
    /// key epoch and a matching grant that has another owner than this
    /// container, or is not a valid successor of the local set
    /// (`reconcile_writer_set`, before `adopt_rekey`).  The ring client then
    /// asks for F7.
    WriterSetDowngrade(String),
    /// A pushed record was refused because its path is bound to another unit
    /// on the receiving replica.  Since the name binding (Arc
    /// 23) an [`EngineTransport`] peer imports such a record without
    /// the name and lists it in its own conflict list; the error stays for
    /// transports that refuse.
    PathConflict(String),
    /// A pushed record or block was refused because the receiving replica (an
    /// [`EngineTransport`] peer) holds no key for its key epoch: the peer has
    /// not applied the re-key yet.  The sync skips the unit and
    /// reports it in [`SyncReport::skipped`].
    KeyUnavailable {
        /// The epoch the item is sealed under.
        key_epoch: u64,
        /// The peer's key epoch.
        current: u64,
    },
    /// A pushed record was refused by the receiving side as the sender's
    /// fault: an [`EngineTransport`] peer (SaaS peering),
    /// also over HTTP (`403` whose body names the cause).
    /// The causes: no writer it accepts signed the record, or
    /// the record does not open (decrypt or decode), carries a signature
    /// against the sign mode (or none where it needs one), names another
    /// uuid in its signed part, or its metadata disagree with the signed
    /// stream or MAC.  The sync skips the unit and reports it in
    /// [`SyncReport::skipped`].
    RecordRejected(Uuid),
    /// A pushed block was refused because its plaintext does not match the
    /// MAC in the record the receiving replica (an [`EngineTransport`] peer)
    /// holds for it (format consolidation v14): sealed by a key
    /// holder without an accepted signature, or damaged.  The sync reports
    /// it in [`SyncReport::skipped`] and pushes the unit's other blocks.
    BlockRejected {
        /// The unit.
        uuid: Uuid,
        /// The fragment.
        frag: u32,
        /// The fragment version the block was offered for.
        version: u64,
    },
    /// A pushed block was refused because it does not open on the receiving
    /// replica (an [`EngineTransport`] peer): its suite, tag or length
    /// (SaaS peering; `sfs_core::Error::BlockUnreadable`).  The sync reports
    /// it in [`SyncReport::skipped`] and pushes the unit's other blocks.
    BlockUnreadable {
        /// The unit.
        uuid: Uuid,
        /// The fragment.
        frag: u32,
        /// The fragment version the block was offered for.
        version: u64,
    },
    /// The store holds a grant v1 (written before v14) for this replica for
    /// exactly the key epoch of the pulled Writer-Set: it would take over the
    /// re-key, but carries no integrity key and is not accepted (format
    /// consolidation v14).  The replica stays at its key epoch; the message
    /// names the remedy (the owner issues a grant v3).  A grant v1 for an
    /// earlier epoch is stale and gives [`SyncOutcome::RekeyPending`].
    GrantV1 {
        /// The key epoch of the grant and of the pulled Writer-Set.
        key_epoch: u64,
    },
    /// The store holds a key grant for this replica that does not open: its
    /// bytes are damaged or tampered, it was not sealed for this identity
    /// (format consolidation v14), or it is not signed by the owner of the
    /// local Writer-Set (grant v3).  Before, the round
    /// reported [`SyncOutcome::RekeyPending`] as if there were no grant.  The
    /// replica stays at its key epoch; the text names the cause.
    GrantUnreadable(String),
    /// A store refused a key grant ([`check_grant`]): it holds no Writer-Set to
    /// check the grant against, or the grant is no grant v3, is not signed by
    /// that set's owner, is for another container, or is of an earlier key
    /// epoch than the set or the stored grant.  Nothing is stored.  The relay's
    /// reading client and its store routes answer **409 Conflict**.
    GrantRefused(String),
    /// A ring entry was refused because it exceeds the relay's limit for its
    /// kind (SaaS peering, F-A4): a kind-1 entry over the direct limit, or
    /// any entry over the ring size.  The relay answers **413** with the
    /// limit as `u64` LE in the body.
    EntryTooLarge {
        /// The limit in bytes the entry exceeded.
        limit: u64,
    },
    /// A ring entry was refused by the relay's reading client (SaaS
    /// peering): **400** (the entry does not decode), **409**
    /// (its store refused the Writer-Set: downgrade, other owner, no valid
    /// signature; or the key grant: no Writer-Set stored, not signed by its
    /// owner) or **500** (the ingest failed).  The entry is not in the
    /// ring.  [`RingClient::publish`] reports it in
    /// [`PublishReport::skipped`] and goes on.
    EntryRefused {
        /// The HTTP status of the refusal.
        status: u16,
    },
}

impl fmt::Display for SyncError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SyncError::NotFound => write!(f, "not found"),
            SyncError::Io(msg) => write!(f, "I/O error: {msg}"),
            SyncError::WriterSetDowngrade(msg) => {
                write!(f, "writer-set downgrade rejected: {msg}")
            }
            SyncError::PathConflict(path) => {
                write!(f, "path {path:?} is bound to another unit on the peer")
            }
            SyncError::RecordRejected(uuid) => {
                write!(
                    f,
                    "the peer refused the record of unit {uuid:02x?}: no writer it accepts signed it, or it does not \
                     open (decrypt or decode), or its signature, uuid or metadata disagree with its signed part"
                )
            }
            SyncError::BlockRejected { uuid, frag, version } => write!(
                f,
                "block {frag} of unit {uuid:02x?} at version {version} does not match the MAC in the peer's record"
            ),
            SyncError::BlockUnreadable { uuid, frag, version } => write!(
                f,
                "block {frag} of unit {uuid:02x?} at version {version} does not open on the peer (suite, tag or length)"
            ),
            SyncError::KeyUnavailable { key_epoch, current } => {
                write!(f, "the peer holds no key for key epoch {key_epoch} (it is at key epoch {current})")
            }
            SyncError::GrantV1 { key_epoch } => write!(
                f,
                "the key grant for key epoch {key_epoch} is a grant v1 and carries no integrity key: {}",
                sfs_core::crypto::key_grant::NEED_GRANT_V3
            ),
            SyncError::GrantUnreadable(msg) => {
                write!(f, "the key grant for this replica does not open: {msg}")
            }
            SyncError::GrantRefused(msg) => write!(f, "key grant refused: {msg}"),
            SyncError::EntryTooLarge { limit } => {
                write!(f, "the ring entry exceeds the relay's limit of {limit} bytes")
            }
            SyncError::EntryRefused { status } => {
                write!(f, "the relay's reading client refused the ring entry (HTTP {status})")
            }
        }
    }
}

/// Convenience `Result` alias for this crate.
pub type Result<T> = std::result::Result<T, SyncError>;

// ── SyncOutcome ───────────────────────────────────────────────────────────────

/// The re-key reconciliation result of a [`SyncEngine::sync_with_identity`] round.
///
/// This is a **non-fatal signal** returned in the `Ok` variant — a peer that
/// cannot advance past a leading remote `key_epoch` is NOT an error and is NEVER
/// bricked; it simply reports back that it is awaiting a grant (or has been
/// revoked) so the caller can react (retry later, re-bootstrap, surface a UX).
/// Exceptions, where waiting does not help and the round ends with an error;
/// the peer stays at its epoch as with `RekeyPending`:
/// - the grant for this peer is a grant v1 (written before v14) for exactly
///   the pulled Writer-Set's key epoch.  It carries no integrity key and is
///   not accepted: [`SyncError::GrantV1`], which names the remedy (the owner
///   issues a grant v3);
/// - the grant for this peer does not open, or is not signed by the owner of
///   the local Writer-Set: [`SyncError::GrantUnreadable`];
/// - the grant (v3) carries an integrity key that differs from the peer's:
///   [`SyncError::Io`] with the engine's `Error::Integrity`;
/// - the pulled Writer-Set has another owner, or does not follow the local
///   one: [`SyncError::WriterSetDowngrade`] (before, [`SyncError::Io`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    /// No re-key was pending (remote `key_epoch <= local`): a normal same-epoch
    /// sync ran to completion. The default, non-re-key outcome.
    Converged,
    /// A leading remote re-key was pending and this peer held a matching
    /// epoch-tagged grant: it performed a crash-safe local `adopt_rekey`,
    /// converged to the new epoch, and the rest of the sync ran under the new key.
    RekeyApplied,
    /// A leading remote re-key was pending but this peer could NOT advance (no
    /// grant present yet, or only a stale grant whose epoch does not match the
    /// pulled Writer-Set). The peer stayed at its old epoch (no adopt, no brick);
    /// a subsequent sync retries once the matching grant + Writer-Set are both
    /// present. The WS/record/block reconciliation for the leading epoch is
    /// skipped this round.
    RekeyPending,
    /// A leading remote re-key was pending and the peer has been revoked (a
    /// definite lockout, distinguishable from `RekeyPending`). Semantically
    /// identical handling — no adopt, no brick — but signals a permanent state
    /// rather than a transient wait. (Currently reserved: the reconciliation
    /// cannot always distinguish a revoked peer from one merely awaiting a grant,
    /// so it conservatively reports [`SyncOutcome::RekeyPending`] unless a caller
    /// supplies out-of-band revocation knowledge.)
    Revoked,
}

/// An item a sync round left out.
///
/// One entry per unit, record or block the round did not transfer; the round
/// goes on with the others.  See [`SkipReason`] for the causes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The unit.
    pub uuid: Uuid,
    /// The fragment for a block, `None` for the unit's record.
    pub frag: Option<u32>,
    /// The version the block was offered for; `None` where the cause does
    /// not name one.
    pub version: Option<u64>,
    /// Why the item was left out.
    pub reason: SkipReason,
    /// `false`: this replica left the item out (the pull, or the store
    /// refresh).  `true`: the receiving side refused this replica's item
    /// (the push to an [`EngineTransport`], or a record a store that checks
    /// signatures refused).
    pub refused_by_peer: bool,
}

impl Skipped {
    /// The item and the cause in one line.  `own` and `peer` name the two
    /// sides, for example "this replica" and "the mirror".
    pub fn describe(&self, own: &str, peer: &str) -> String {
        let side = if self.refused_by_peer { peer } else { own };
        let unit = || format!("unit {}", self.uuid.iter().map(|b| format!("{b:02x}")).collect::<String>());
        match &self.reason {
            SkipReason::PathBound { path } => format!("{path} (path bound to another unit in {side})"),
            SkipReason::KeyUnavailable { key_epoch } => {
                format!("{} (no key for key epoch {key_epoch} in {side})", unit())
            }
            SkipReason::BlockRejected => format!("{} (block does not match its signed MAC, in {side})", unit()),
            SkipReason::RecordRejected => format!(
                "{} (record refused: no accepted signer, or it does not open or agree with its signed part; in {side})",
                unit()
            ),
            SkipReason::BlockUnavailable { frag, version } => {
                format!("{} (block {frag} at version {version} is not in {peer})", unit())
            }
            SkipReason::BlockUnreadable => format!("{} (block does not open, in {side})", unit()),
            SkipReason::WriterSetRejected if self.refused_by_peer => format!(
                "the Writer-Set of {own}, refused by {peer} (a lower epoch than its own, another owner, or a signature it does not verify)"
            ),
            SkipReason::WriterSetRejected => {
                "a Writer-Set that does not open, has another owner or is for another container".into()
            }
            SkipReason::GrantRejected => "a key grant that is not signed by this container's owner, does not open for this replica or carries another container's integrity key".into(),
            SkipReason::BlocksDirectUnavailable => match (self.frag, self.version) {
                (Some(frag), Some(version)) => format!(
                    "{} (block {frag} at version {version} of a change sent direct is not at the relay's reading client; F7 is needed)",
                    unit()
                ),
                _ => format!(
                    "{} (a change sent direct, and the relay's reading client, which has its blocks, is off; F7 is needed)",
                    unit()
                ),
            },
            SkipReason::EntryUndecodable => "a ring entry that does not decode; F7 is needed".into(),
        }
    }
}

/// Why a sync round left an item out, see [`Skipped`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// The unit's name is held by another unit on the replica that received
    /// it.  Since the name binding rename and remove are
    /// replicated; a name two different units ask for is a conflict for the
    /// app: the receiving replica keeps its own unit under the
    /// name, imports the other one without it and lists it in
    /// `Engine::name_conflicts`.  Before, the record import failed
    /// and ended every later round.
    PathBound {
        /// The path of the unit that was not transferred.
        path: String,
    },
    /// The item is sealed under a key epoch the receiving replica holds no
    /// key for.  After a re-key a store or a peer can still
    /// hold records and blocks sealed under an earlier key.  A replica opens
    /// them with its key ring (the keys it held itself); one that joined
    /// later, or one that has not applied the re-key yet, cannot.  The
    /// replica that re-keyed re-seals the store's items in its next round,
    /// so the item usually arrives in a later round.
    KeyUnavailable {
        /// The epoch the item is sealed under.
        key_epoch: u64,
    },
    /// The block's plaintext does not match the MAC in its signed record:
    /// a key holder without an accepted signature
    /// sealed it, or it is damaged.  The fragment stays a hole; a later round
    /// fetches it again.  The writer's block is not on the transport any
    /// more when the block there was replaced.  A pushed block an engine
    /// peer refused (`refused_by_peer`) leaves the peer's fragment a hole;
    /// the unit's other blocks are pushed.  A block that does not open is
    /// [`SkipReason::BlockUnreadable`].
    BlockRejected,
    /// The record's signer is not a writer the importing replica accepts:
    /// not a current member of the Writer-Set, and not a
    /// removed one that signed under a Writer-Set key epoch before its
    /// removal.  Also a record whose projection does not open or decode,
    /// carries a signature against the sign mode (or none where it needs
    /// one), or disagrees with its signed part (another uuid, other
    /// metadata): sfs-core refuses those as the sender's (SaaS peering, rule
    /// 5; before, the round ended there).
    RecordRejected,
    /// The block is available nowhere the pull looked: the
    /// transport's `get_blocks` answered `None` for a block a record names,
    /// or, for a ring entry ([`RingClient::pull`]), neither the entry, this
    /// replica nor the store holds it.  The fragment stays a hole; a later
    /// round (for the ring client: F7) fetches it again.  Before, a missing
    /// block of the primary strain ended the round, one of a concurrent
    /// strain was passed over without a word.
    BlockUnavailable {
        /// The fragment.
        frag: u32,
        /// The fragment version the record names.
        version: u64,
    },
    /// A kind-3 ring entry whose Writer-Set blob does not open (malformed,
    /// or its owner signature does not verify), or whose owner is not this
    /// container's owner ([`RingClient::pull`]).  The entry names no unit:
    /// `uuid` is the nil UUID (`[0; 16]`).  The pull goes on with the next
    /// entry; F7 does not help with it.
    ///
    /// With `refused_by_peer` (a sync round): the partner refused
    /// this replica's Writer-Set ([`SyncError::WriterSetDowngrade`]; over
    /// HTTP 409): a lower `(key_epoch, epoch)` than the one it holds, another
    /// owner, or a blob whose owner signature does not verify.  The round
    /// goes on; the partner keeps its own set.
    WriterSetRejected,
    /// A kind-4 ring entry for this replica's identity whose grant does not
    /// belong to this replica ([`RingClient::pull`]): it is not signed by
    /// the owner of the local Writer-Set (grant v3; a
    /// removed member's own root key, a grant of another owner), or it does
    /// not open for it (damaged, tampered, a grant v1, not sealed for this
    /// identity), or it opens but carries another container's integrity key
    /// (a grant of the same owner for another container; or this
    /// replica knows none to compare with), or the container is in mode
    /// Unsigned (no owner key).  It is not kept; a valid grant kept
    /// before stays.  `uuid` is the nil UUID (`[0; 16]`).
    GrantRejected,
    /// A block that does not open (SaaS peering,
    /// `sfs_core::Error::BlockUnreadable`): its ciphertext fails its suite
    /// (the GCM tag, a wrong length), its suite is unknown, it is shorter
    /// than its tag, or its frame is too short.  Distinct from
    /// [`SkipReason::BlockRejected`] (a block that opens but whose MAC
    /// differs).  Reported for a block from the transport, a ring entry or
    /// the store, and for a pushed block an engine peer refused
    /// (`refused_by_peer`); a block of this replica that does not open ends
    /// the round.  The fragment stays a hole.
    BlockUnreadable,
    /// A kind-2 ring entry (the change went without its blocks; they went to
    /// the relay's reading client) this replica could not complete
    /// ([`RingClient::pull`]):
    /// - without a store (the reading client is off): the record is not
    ///   imported; `frag` and `version` are `None`;
    /// - the store lacks one of the change's blocks: the record is imported,
    ///   the fragment stays a hole; `frag` and `version` name the block.
    ///
    /// The pull asks for F7 ([`PullReport::needs_f7`]) and goes on.
    BlocksDirectUnavailable,
    /// A ring entry that does not decode ([`RingClient::pull`]): its body
    /// does not follow the `SFr1` layout of its kind.  The entry names no
    /// unit: `uuid` is the nil UUID (`[0; 16]`).  The pull passes it over,
    /// asks for F7 ([`PullReport::needs_f7`]), which brings what the entry
    /// may have carried, and goes on.
    EntryUndecodable,
}

impl Skipped {
    /// Whether the entry is a path conflict (`SkipReason::PathBound`).
    fn is_path_bound(&self) -> bool {
        matches!(self.reason, SkipReason::PathBound { .. })
    }

    /// Block `frag` of `uuid` at `version` the pull found nowhere
    /// (`SkipReason::BlockUnavailable`).
    pub(crate) fn block_unavailable(uuid: Uuid, frag: u32, version: u64) -> Self {
        Skipped {
            uuid,
            frag: Some(frag),
            version: Some(version),
            reason: SkipReason::BlockUnavailable { frag, version },
            refused_by_peer: false,
        }
    }
}

/// The result of a sync round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    /// The re-key reconciliation result.
    pub outcome: SyncOutcome,
    /// Everything the round left out, see [`Skipped`].  Empty when every
    /// record and block was transferred.
    pub skipped: Vec<Skipped>,
    /// What the round's imports did with names: diverging
    /// names, revived and removed units, new entries of the local conflict
    /// list (`Engine::name_conflicts`).
    pub name_events: Vec<sfs_core::version::store::BindingEvent>,
}

impl SyncReport {
    fn early(outcome: SyncOutcome) -> Self {
        SyncReport { outcome, skipped: Vec::new(), name_events: Vec::new() }
    }
}

// ── Transport ─────────────────────────────────────────────────────────────────

/// Abstracts over a backend that holds sealed records and blocks and is used
/// to synchronise sfs containers.
///
/// The server-side store **only ever holds opaque ciphertext** — it never
/// decrypts a block and never possesses a key.  All crypto lives in the engine.
///
/// ## Key parameters
///
/// - `account` — identifies the account/tenant; the store MUST enforce
///   per-account isolation.
/// - `uuid` — unit UUID (`[u8; 16]`).
/// - `frag` — fragment index within the unit's content stream.
/// - `version` — monotone fragment version counter (the `BlockVersion` `u64`).
/// - `ciphertext` — the raw ciphertext bytes as stored on disk by the engine.
pub trait Transport {
    /// Returns the [`VersionVector`] the remote currently has for `uuid`.
    ///
    /// Returns [`SyncError::NotFound`] when the account/unit does not exist in
    /// the store yet (i.e. it has never been pushed).
    fn have(&self, account: &str, uuid: Uuid) -> Result<VersionVector>;

    /// Returns all `(uuid, VersionVector)` pairs the transport holds for
    /// `account`.  A sync round sends a unit that is not among them; an
    /// answer for some of the units only makes it send the others again.
    fn list_units(&self, account: &str) -> Result<Vec<(Uuid, VersionVector)>>;

    /// Retrieves the raw ciphertext for block `(account, uuid, frag, version)`.
    ///
    /// Returns [`SyncError::NotFound`] when the exact `(uuid, frag, version)`
    /// triple does not exist in the store.
    fn get_block(&self, account: &str, uuid: Uuid, frag: u32, version: u64) -> Result<Vec<u8>>;

    /// Stores a raw ciphertext block keyed by `(account, uuid, frag, version)`,
    /// **insert-if-absent (write-once)**: a block at a given `(uuid, frag,
    /// version)` is content-immutable, so a re-upload at an existing key is a
    /// no-op. This enforces the invariant that the ONLY sanctioned same-version
    /// overwrite is a re-cipher backend refresh via [`Transport::overwrite_block`].
    fn put_block(
        &mut self,
        account: &str,
        uuid: Uuid,
        frag: u32,
        version: u64,
        ciphertext: Vec<u8>,
    ) -> Result<()>;

    /// Overwrite an existing block at `(account, uuid, frag, version)`.
    ///
    /// The SOLE sanctioned same-version overwrite in the whole sync protocol:
    /// used ONLY by the re-cipher backend refresh (a fragment re-sealed under a
    /// new suite at the same version). Every other push uses [`Transport::put_block`]
    /// (insert-if-absent), so a stale/old-suite block can never silently clobber a
    /// refreshed one.
    fn overwrite_block(
        &mut self,
        account: &str,
        uuid: Uuid,
        frag: u32,
        version: u64,
        ciphertext: Vec<u8>,
    ) -> Result<()>;

    /// Updates (or inserts) the [`VersionVector`] the transport records for
    /// `(account, uuid)`.
    fn set_vv(&mut self, account: &str, uuid: Uuid, vv: VersionVector) -> Result<()>;

    /// Batch variant of [`get_block`](Self::get_block): fetch many blocks in one
    /// round-trip.  Returns one entry per requested `(uuid, frag, version)` key,
    /// in order, with `None` for a block the transport does not hold.
    ///
    /// The default implementation loops over [`get_block`](Self::get_block); a
    /// network transport SHOULD override it with a single batched request — a
    /// large unit fans out into one fragment per key, so per-request overhead
    /// (TLS, auth, HTTP) would otherwise dominate the transfer.
    fn get_blocks(
        &self,
        account: &str,
        keys: &[(Uuid, u32, u64)],
    ) -> Result<Vec<Option<Vec<u8>>>> {
        keys.iter()
            .map(|&(uuid, frag, version)| {
                match self.get_block(account, uuid, frag, version) {
                    Ok(ct) => Ok(Some(ct)),
                    Err(SyncError::NotFound) => Ok(None),
                    Err(e) => Err(e),
                }
            })
            .collect()
    }

    /// Batch variant of [`put_block`](Self::put_block): store many blocks in one
    /// round-trip.  Insert-if-absent (write-once), same as `put_block`.
    ///
    /// When the receiving side refuses one block, the call returns that
    /// refusal; which of the other blocks it stored is not specified.  The
    /// sync then sends the unit's blocks one by one.
    ///
    /// The default implementation loops over [`put_block`](Self::put_block); a
    /// network transport SHOULD override it with a single batched request.
    fn put_blocks(
        &mut self,
        account: &str,
        blocks: Vec<(Uuid, u32, u64, Vec<u8>)>,
    ) -> Result<()> {
        for (uuid, frag, version, ciphertext) in blocks {
            self.put_block(account, uuid, frag, version, ciphertext)?;
        }
        Ok(())
    }

    // ── Concurrent-frontier record storage ───────────────────────────────────

    /// Store an opaque encrypted `RecordProjection` blob for `(account, uuid)`,
    /// pairing it with the `vv` from the projection so the transport can maintain
    /// the **concurrent frontier** server-side without decrypting anything.
    ///
    /// The `vv` is permitted sync metadata (the spec allows the server to hold
    /// version vectors); the `projection` blob remains opaque ciphertext.
    ///
    /// # Frontier maintenance rule
    ///
    /// - If `vv` is **dominated** by any stored record's VV → `vv` is stale;
    ///   ignore (do not insert).
    /// - Drop every stored record whose VV is **dominated** by `vv` (superseded).
    /// - If a stored record has the **exact same VV** → replace its blob (idempotent
    ///   re-push or content update at the same causal point).
    /// - Otherwise add `(vv, projection)` to the frontier (concurrent record).
    ///
    /// After the call, the frontier contains exactly the set of records whose VVs
    /// are pairwise concurrent (or equal to `vv` when replacing).
    fn put_record(
        &mut self,
        account: &str,
        uuid: Uuid,
        vv: VersionVector,
        projection: Vec<u8>,
    ) -> Result<()>;

    /// Retrieve **all** frontier `RecordProjection` blobs for `(account, uuid)`.
    ///
    /// Returns the full concurrent frontier: a `Vec` of opaque blobs, one per
    /// concurrent record.  Normally this has exactly one entry (no conflict); it
    /// has two or more when replicas diverged concurrently on the same unit.
    ///
    /// Returns an empty `Vec` (not [`SyncError::NotFound`]) if no projection has
    /// been stored for this account+uuid combination.
    fn get_records(&self, account: &str, uuid: Uuid) -> Result<Vec<Vec<u8>>>;

    /// Convenience wrapper: retrieve the single frontier blob when only one exists.
    ///
    /// Returns [`SyncError::NotFound`] if no projection has been stored.
    /// When multiple concurrent blobs exist, returns the first one (callers that
    /// need the full frontier should use [`Transport::get_records`]).
    fn get_record(&self, account: &str, uuid: Uuid) -> Result<Vec<u8>> {
        let mut blobs = self.get_records(account, uuid)?;
        if blobs.is_empty() {
            Err(SyncError::NotFound)
        } else {
            Ok(blobs.swap_remove(0))
        }
    }

    /// List all unit UUIDs for which a record projection exists under `account`.
    fn list_records(&self, account: &str) -> Result<Vec<Uuid>>;

    /// `true` when the transport keeps the sealed records and blocks as they
    /// were pushed (a store).  After a re-key the sync re-seals the store's
    /// items of earlier key epochs.  An engine peer
    /// ([`EngineTransport`]) re-seals every item under its own key on import
    /// and returns `false`: there is nothing to re-seal.
    fn keeps_sealed_items(&self) -> bool {
        true
    }

    /// The key epoch up to which a replica has re-sealed every item of
    /// `account` ([`Self::set_sealed_epoch`]): `Some(0)` when none has, `None`
    /// when the transport does not keep it.
    fn sealed_epoch(&self, _account: &str) -> Result<Option<u64>> {
        Ok(None)
    }

    /// Record that no item of `account` is sealed under a key epoch below
    /// `key_epoch`.  A lower value than the recorded one changes nothing.
    fn set_sealed_epoch(&mut self, _account: &str, _key_epoch: u64) -> Result<()> {
        Ok(())
    }

    // ── capability exchange (open-crypto negotiation) ─────────────────────────

    /// Publish this peer's ranked capability set under `(account, peer_id)`.
    ///
    /// The ranked caps are non-secret sync metadata (suite ids + ranks only); the
    /// server stores them opaque alongside VVs and ciphertext.  Lifted into the
    /// trait (default no-op) so [`SyncEngine::sync`] can run the negotiate→recipher
    /// flow generically: transports that do not support caps (e.g.
    /// [`LocalTransport`]) keep the historical single-peer behaviour unchanged.
    fn publish_caps(&mut self, _account: &str, _peer_id: &str, _ranked: &[RankedCap]) -> Result<()> {
        Ok(())
    }

    /// Fetch every peer's ranked capability set for `account`.
    ///
    /// Returns `Vec<(peer_id, ranked_caps)>`.  Default no-op returns an empty
    /// vec, so `negotiate` sees only the local peer → the target equals the
    /// current suite → no recipher → existing sync behaviour is byte-unchanged.
    fn fetch_caps(&self, _account: &str) -> Result<Vec<(String, Vec<RankedCap>)>> {
        Ok(Vec::new())
    }

    /// Push the local sealed Writer-Set blob to the transport for `account`.
    ///
    /// Default no-op: transports that do not support WriterSet sync (e.g.
    /// [`LocalTransport`]) leave the blob unsynced.
    fn put_writer_set(&mut self, _account: &str, _blob: Vec<u8>) -> Result<()> {
        Ok(())
    }

    /// Fetch the remote sealed Writer-Set blob for `account`, if any.
    ///
    /// Default no-op: returns `Ok(None)`, so `SyncEngine::sync` never calls
    /// `adopt_writer_set` on transports that do not support this.
    fn get_writer_set(&self, _account: &str) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }

    // ── key-grant blob sync (opaque, per-grantee) ────────────────────────────

    /// Store an opaque sealed key-grant blob addressed to `grantee_x25519_pub`
    /// under `account`.
    ///
    /// The blob is the output of `Engine::grant_read` — an ephemeral-ECDH sealed
    /// box of the container's root key; the server never decrypts it.
    ///
    /// Default no-op: transports that do not support key-grant sync (e.g.
    /// [`LocalTransport`]) leave the blob unsynced.
    fn put_key_grant(
        &mut self,
        _account: &str,
        _grantee_x25519_pub: &[u8; 32],
        _blob: Vec<u8>,
    ) -> Result<()> {
        Ok(())
    }

    /// Fetch the sealed key-grant blob addressed to `grantee_x25519_pub` under
    /// `account`, if any.
    ///
    /// Default no-op: returns `Ok(None)` so callers that do not support grant
    /// sync compile without changes.
    fn get_key_grant(
        &self,
        _account: &str,
        _grantee_x25519_pub: &[u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        Ok(None)
    }
}

// ── LocalTransport ────────────────────────────────────────────────────────────

/// In-memory store of sealed records and blocks implementing [`Transport`].
///
/// Used by tests to run the full sync algorithm without any I/O.  Two
/// `Engine`s sharing one `LocalTransport` instance simulate a pair of replicas
/// syncing through an in-process "server".
///
/// # Internal layout
///
/// - `blocks`:  `HashMap<(account, uuid, frag, version), ciphertext>`
/// - `vvs`:     `HashMap<(account, uuid), VersionVector>`
/// - `records`: `HashMap<(account, uuid), Vec<StoredRecord>>` — the concurrent
///   **frontier** of opaque `RecordProjection` blobs; normally size 1, but 2+
///   when replicas diverged concurrently.  The transport never decrypts blobs.
///
/// No persistence; data lives only for the lifetime of the struct.
#[derive(Debug, Default)]
pub struct LocalTransport {
    /// Ciphertext store keyed by `(account, uuid, frag_index, block_version)`.
    blocks: HashMap<(String, Uuid, u32, u64), Vec<u8>>,
    /// Version vector store keyed by `(account, uuid)`.
    vvs: HashMap<(String, Uuid), VersionVector>,
    /// Concurrent-frontier of opaque `RecordProjection` blobs keyed by `(account, uuid)`.
    ///
    /// Each entry in the `Vec` is a [`StoredRecord`] holding a `(vv, blob)` pair.
    /// The frontier invariant is maintained by [`Transport::put_record`]:
    /// pairwise-concurrent VVs only; dominated entries are evicted on each put.
    records: HashMap<(String, Uuid), Vec<StoredRecord>>,
    /// Per-account ranked CapSets keyed by `peer_id` — an in-memory caps relay so
    /// multi-peer open-crypto negotiation (and the resulting re-cipher) can run
    /// fully in-process, without the HTTPS service. Mirrors the SaaS `/v1/caps`.
    caps: HashMap<String, HashMap<String, Vec<RankedCap>>>,
    /// Sealed Writer-Set blobs keyed by `account`.
    writer_sets: HashMap<String, Vec<u8>>,
    /// Sealed key-grant blobs keyed by `(account, grantee_x25519_pub)`.
    key_grants: HashMap<(String, [u8; 32]), Vec<u8>>,
    /// [`Transport::sealed_epoch`] keyed by `account`.
    sealed_epochs: HashMap<String, u64>,
}

impl LocalTransport {
    /// Create an empty `LocalTransport`.
    pub fn new() -> Self {
        Self::default()
    }
}

impl Transport for LocalTransport {
    fn sealed_epoch(&self, account: &str) -> Result<Option<u64>> {
        Ok(Some(self.sealed_epochs.get(account).copied().unwrap_or(0)))
    }

    fn set_sealed_epoch(&mut self, account: &str, key_epoch: u64) -> Result<()> {
        let e = self.sealed_epochs.entry(account.to_string()).or_default();
        *e = key_epoch.max(*e);
        Ok(())
    }

    fn have(&self, account: &str, uuid: Uuid) -> Result<VersionVector> {
        self.vvs
            .get(&(account.to_owned(), uuid))
            .cloned()
            .ok_or(SyncError::NotFound)
    }

    fn list_units(&self, account: &str) -> Result<Vec<(Uuid, VersionVector)>> {
        let units = self
            .vvs
            .iter()
            .filter(|((acc, _), _)| acc == account)
            .map(|((_, uuid), vv)| (*uuid, vv.clone()))
            .collect();
        Ok(units)
    }

    fn get_block(&self, account: &str, uuid: Uuid, frag: u32, version: u64) -> Result<Vec<u8>> {
        self.blocks
            .get(&(account.to_owned(), uuid, frag, version))
            .cloned()
            .ok_or(SyncError::NotFound)
    }

    fn put_block(
        &mut self,
        account: &str,
        uuid: Uuid,
        frag: u32,
        version: u64,
        ciphertext: Vec<u8>,
    ) -> Result<()> {
        // Insert-if-absent (write-once): keep an existing block at this key.
        self.blocks
            .entry((account.to_owned(), uuid, frag, version))
            .or_insert(ciphertext);
        Ok(())
    }

    fn overwrite_block(
        &mut self,
        account: &str,
        uuid: Uuid,
        frag: u32,
        version: u64,
        ciphertext: Vec<u8>,
    ) -> Result<()> {
        // The sole sanctioned same-version overwrite (re-cipher backend refresh).
        self.blocks
            .insert((account.to_owned(), uuid, frag, version), ciphertext);
        Ok(())
    }

    fn publish_caps(&mut self, account: &str, peer_id: &str, ranked: &[RankedCap]) -> Result<()> {
        self.caps
            .entry(account.to_owned())
            .or_default()
            .insert(peer_id.to_owned(), ranked.to_vec());
        Ok(())
    }

    fn fetch_caps(&self, account: &str) -> Result<Vec<(String, Vec<RankedCap>)>> {
        Ok(self
            .caps
            .get(account)
            .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default())
    }

    fn put_writer_set(&mut self, account: &str, blob: Vec<u8>) -> Result<()> {
        self.writer_sets.insert(account.to_owned(), blob);
        Ok(())
    }

    fn get_writer_set(&self, account: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.writer_sets.get(account).cloned())
    }

    fn put_key_grant(
        &mut self,
        account: &str,
        grantee_x25519_pub: &[u8; 32],
        blob: Vec<u8>,
    ) -> Result<()> {
        self.key_grants
            .insert((account.to_owned(), *grantee_x25519_pub), blob);
        Ok(())
    }

    fn get_key_grant(
        &self,
        account: &str,
        grantee_x25519_pub: &[u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        Ok(self
            .key_grants
            .get(&(account.to_owned(), *grantee_x25519_pub))
            .cloned())
    }

    fn set_vv(&mut self, account: &str, uuid: Uuid, vv: VersionVector) -> Result<()> {
        // Accumulate the pointwise-max (JOIN) of all pushed VVs so that
        // `have()` returns the causal frontier upper bound.  This means a
        // puller whose local VV dominates the join knows it is ahead of ALL
        // concurrent pushers and can safely skip the pull.
        let key = (account.to_owned(), uuid);
        let joined = match self.vvs.get(&key) {
            Some(existing) => existing.join(&vv),
            None => vv,
        };
        self.vvs.insert(key, joined);
        Ok(())
    }

    fn put_record(
        &mut self,
        account: &str,
        uuid: Uuid,
        vv: VersionVector,
        blob: Vec<u8>,
    ) -> Result<()> {
        let key = (account.to_owned(), uuid);
        let frontier = self.records.entry(key).or_default();

        // Check whether `vv` is dominated by any existing frontier entry.
        // If so, the incoming record is stale — ignore it entirely.
        for stored in frontier.iter() {
            if stored.vv.dominates(&vv) && stored.vv != vv {
                // The stored VV strictly dominates the incoming VV → incoming is stale.
                return Ok(());
            }
        }

        // Remove every stored entry whose VV is dominated by `vv` (superseded).
        // Also remove an exact-VV match so we can replace its blob.
        frontier.retain(|stored| !vv.dominates(&stored.vv));

        // Insert the new (vv, blob) pair into the frontier.
        frontier.push(StoredRecord { vv, blob });
        Ok(())
    }

    fn get_records(&self, account: &str, uuid: Uuid) -> Result<Vec<Vec<u8>>> {
        let blobs = self
            .records
            .get(&(account.to_owned(), uuid))
            .map(|frontier| frontier.iter().map(|s| s.blob.clone()).collect())
            .unwrap_or_default();
        Ok(blobs)
    }

    fn list_records(&self, account: &str) -> Result<Vec<Uuid>> {
        let uuids = self
            .records
            .keys()
            .filter(|(acc, _)| acc == account)
            .map(|(_, uuid)| *uuid)
            .collect();
        Ok(uuids)
    }
}

// ── Diff types ────────────────────────────────────────────────────────────────

/// Per-unit sync state: the version vector + the per-fragment version map (`B`).
///
/// `frag_versions[i]` is the current version counter of fragment `i`
/// (mirrors the engine's `StreamMeta::versions()`). An empty vec = no fragments.
///
/// The `vv` field is carried here to detect concurrent versions. [`SyncEngine::diff`] does **not** read `vv`.
#[derive(Debug, Clone)]
pub struct UnitState {
    pub uuid: Uuid,
    pub vv: VersionVector,
    pub frag_versions: Vec<BlockVersion>,
}

/// A reference to one fragment block.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlockRef {
    pub uuid: Uuid,
    pub frag: u32,
    pub version: BlockVersion,
}

/// Result of a have/want diff.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Diff {
    /// Blocks the LOCAL side has that the remote lacks or has an older version of.
    pub to_push: Vec<BlockRef>,
    /// Blocks the REMOTE side has that the local side lacks or has an older version of.
    pub to_pull: Vec<BlockRef>,
}

// ── `[suite:u16 LE | ciphertext]` block framing ─────────────────────────────
//
// The cipher-suite id is non-secret (already exposed via caps), so it may ride
// inside the opaque block payload the server stores.  Framing it HERE — at the
// sfs-sync push/pull boundary — keeps the `Transport` trait, `LocalTransport`,
// `NetTransport`, the SaaS server, and `EngineStore` byte-opaque and UNCHANGED:
// they still see an opaque `Vec<u8>`.
//
// The frame also names the key epoch the block is sealed
// under, `[(suite | 0x8000):u16 LE | key_epoch:u64 LE | ciphertext]`.  A
// replica opens a block of an earlier epoch with its key ring and re-seals it
// under its current key.  A frame without the flag (written before) carries
// no epoch and is read as the reader's current epoch.

/// Bit 15 of the suite field: the key epoch follows.
const FRAME_EPOCH_FLAG: u16 = 0x8000;

/// Frame `ciphertext` with its source suite and key epoch.
fn frame_block(suite: CipherSuiteId, key_epoch: u64, ciphertext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + 8 + ciphertext.len());
    out.extend_from_slice(&(suite | FRAME_EPOCH_FLAG).to_le_bytes());
    out.extend_from_slice(&key_epoch.to_le_bytes());
    out.extend_from_slice(ciphertext);
    out
}

/// Split a framed block into `(suite, key_epoch, ciphertext_body)`; the key
/// epoch is `None` for a frame written before rc.3.
///
/// Returns [`SyncError::Io`] for a short blob, which would indicate a corrupt
/// or unframed payload.
fn unframe_block(framed: &[u8]) -> Result<(CipherSuiteId, Option<u64>, &[u8])> {
    if framed.len() < 2 {
        return Err(SyncError::Io(format!(
            "framed block too short: {} bytes (need ≥2 for the suite prefix)",
            framed.len()
        )));
    }
    let field = u16::from_le_bytes([framed[0], framed[1]]);
    if field & FRAME_EPOCH_FLAG == 0 {
        return Ok((field, None, &framed[2..]));
    }
    if framed.len() < 10 {
        return Err(SyncError::Io(format!(
            "framed block too short: {} bytes (need ≥10 for suite and key epoch)",
            framed.len()
        )));
    }
    let key_epoch = u64::from_le_bytes(framed[2..10].try_into().expect("slice is 8 bytes"));
    Ok((field & !FRAME_EPOCH_FLAG, Some(key_epoch), &framed[10..]))
}

// ── Steps shared by the sync round and the ring client ──────────────────────
//
// A round (`round::run`) and `RingClient` (SaaS peering) reconcile the
// Writer-Set and import records and blocks the same way.  These helpers hold
// the one copy of that logic; the round keeps its batching (all records,
// then all blocks in one request), the ring client calls them per entry or
// per read.

/// The content a round holds in memory at once, and stages in one header
/// commit: blocks are fetched, sent and imported in parts of about this size.
/// Before, one request answered with every missing block, so the first sync of
/// a container needed memory for all of its content.
const PART_BYTES: u64 = 64 << 20;

/// Record projections imported in one header commit.
const PART_RECORDS: usize = 256;

/// The end of the part of `n` items that starts at `from`: at least one item,
/// then as many as fit `most` bytes.
fn part_end(from: usize, n: usize, most: u64, len: impl Fn(usize) -> u64) -> usize {
    let mut end = from;
    let mut bytes = 0u64;
    while end < n {
        bytes += len(end);
        if end > from && bytes > most {
            break;
        }
        end += 1;
    }
    end
}

/// Run `f` as one write batch of `engine`: one header commit for all its
/// imports.  Before, every record and every block was a header commit with its
/// own flushes.  Each import is complete or undone on its own, so an error of
/// `f` keeps those before it, as without the batch.  In a batch or transaction
/// of the caller, `f` is part of it.
pub(crate) fn batched<R>(
    engine: &mut sfs_core::Engine,
    f: impl FnOnce(&mut sfs_core::Engine) -> Result<R>,
) -> Result<R> {
    if engine.batch_active() {
        return f(engine);
    }
    engine.begin_batch();
    let done = f(engine);
    let committed = engine.commit_batch().map_err(|e| SyncError::Io(e.to_string()));
    let done = done?;
    committed?;
    Ok(done)
}

/// A block for a push: `(uuid, frag, version, framed block)`.
pub(crate) type FramedBlock = (Uuid, u32, u64, Vec<u8>);

/// The framed blocks (`[suite | key epoch | ct]`, framed with `key_epoch`)
/// of `unit` for every fragment `f` in `frags` with version `v` where
/// `keep(f, v)`: every such fragment with a version and a block here, in
/// fragment order.
pub(crate) fn unit_blocks_where(
    engine: &sfs_core::Engine,
    unit: &UnitSyncState,
    key_epoch: u64,
    frags: std::ops::Range<usize>,
    keep: impl Fn(u32, u64) -> bool,
) -> Result<Vec<FramedBlock>> {
    let mut blocks: Vec<FramedBlock> = Vec::new();
    for (f, &ver) in unit.frag_versions.iter().enumerate().take(frags.end).skip(frags.start) {
        if ver == 0 || !keep(f as u32, ver) {
            // Version 0 is the hole sentinel — no block to push.
            continue;
        }
        let (ct, suite) = match engine.export_block(unit.uuid, f as u32, ver) {
            Ok(pair) => pair,
            // No block of this version here (a hole, or not yet synced).
            Err(sfs_core::Error::NotFound(_)) => continue,
            Err(e) => return Err(SyncError::Io(e.to_string())),
        };
        // Frame the block as `[suite:u16 LE | ciphertext]` so the
        // source suite travels with the opaque blob.  The Transport trait /
        // wire / EngineStore stay byte-opaque and UNCHANGED — the sync
        // layer owns this additive framing.
        blocks.push((unit.uuid, f as u32, ver, frame_block(suite, key_epoch, &ct)));
    }
    Ok(blocks)
}

/// Open a Writer-Set blob a peer sent (fail-closed on a malformed blob).
fn open_remote_writer_set(blob: &[u8]) -> Result<sfs_core::version::writerset::WriterSet> {
    sfs_core::version::writerset::WriterSet::open(blob)
        .map_err(|e| SyncError::Io(format!("malformed remote writer-set: {e}")))
}

/// The key epoch the Writer-Set blob `blob` is bound to; fails for a blob
/// that does not open.
pub(crate) fn writer_set_key_epoch(blob: &[u8]) -> Result<u64> {
    open_remote_writer_set(blob).map(|ws| ws.key_epoch)
}

/// Whether a store takes the key grant `blob` for `grantee`; it needs no key.
/// The signature is `owner`'s, the grant is for `container` (`None`: the store
/// does not know which one it holds), and its key epoch is neither below
/// `key_epoch`, the one the store is at, nor below that of `stored`, the grant
/// it has for `grantee`.  Without the last two an operator or a client could
/// play back an older grant, or one of another container of the owner, and the
/// grantee stayed at its key epoch.
///
/// # Errors
///
/// [`SyncError::GrantRefused`] names what does not hold.
pub fn check_grant(
    blob: &[u8],
    grantee: &[u8; 32],
    owner: &[u8; 32],
    container: Option<&sfs_core::crypto::integrity::ContainerId>,
    key_epoch: u64,
    stored: Option<&[u8]>,
) -> Result<()> {
    use sfs_core::crypto::key_grant::verify_key_grant;
    let head = verify_key_grant(blob, grantee, owner).map_err(|e| SyncError::GrantRefused(e.to_string()))?;
    if container.is_some_and(|c| *c != head.container) {
        return Err(SyncError::GrantRefused("the grant is for another container".into()));
    }
    // A stored grant that does not verify is replaced.
    let stored = stored.and_then(|s| verify_key_grant(s, grantee, owner).ok()).map_or(0, |h| h.key_epoch);
    let least = key_epoch.max(stored);
    if head.key_epoch < least {
        return Err(SyncError::GrantRefused(format!(
            "the grant is of key epoch {}, this side is at {least}",
            head.key_epoch
        )));
    }
    Ok(())
}

/// Reconcile the local Writer-Set with a remote one (a round; a
/// kind-3 ring entry).  A WriterSet container opened without its set loads
/// it first (`Engine::ensure_writer_set_loaded`): the checks compare with it.
///
/// - Remote `key_epoch` not ahead of ours: same-epoch add-only membership
///   change, or this peer is ahead.  `adopt_writer_set` enforces
///   valid-successor + monotonicity fail-closed.  [`SyncOutcome::Converged`].
/// - Remote `key_epoch` ahead (a post-revoke re-key this peer has not
///   applied), without `identity`: this peer CANNOT apply a re-key.  The
///   raw `adopt_writer_set` would advance `writer_set_epoch` without
///   `key_epoch` and BRICK the container on reopen, so nothing is adopted:
///   [`SyncOutcome::RekeyPending`].  A WriterSet reader must pass its
///   identity to converge a re-key.
/// - Ahead, with `identity` and `grant` (this peer's key grant): the grant
///   counts only when it is signed by the owner of the local Writer-Set
///   (grant v3; the local set, since `is_successor` admits
///   no change of owner).  A grant for EXACTLY the remote set's epoch brings
///   the new root key (and the integrity key, to a replica that
///   lacks it; one that has it compares the two and does not adopt when they
///   differ); the
///   peer performs a crash-safe local `adopt_rekey` that re-keys its own
///   content AND adopts the new Writer-Set atomically:
///   [`SyncOutcome::RekeyApplied`].  No grant, or one for another epoch
///   (stale, or momentarily leading the remote set): no adopt, the old
///   epoch stays (no brick): [`SyncOutcome::RekeyPending`].
/// - A grant v1 (before v14) carries no integrity key and is refused.  It is
///   opened (alt path) only to read its key epoch, in every format:
///   one for exactly this re-key is [`SyncError::GrantV1`], which names the
///   remedy (the owner issues a grant v3), a stale one is
///   [`SyncOutcome::RekeyPending`].
/// - A grant that does not open (damaged, tampered, not sealed for this
///   identity, or not signed by the owner) is [`SyncError::GrantUnreadable`];
///   waiting does not help.
/// - A Writer-Set with a leading key epoch and a matching grant, but of
///   another owner or container or not a valid successor of the local set, is
///   [`SyncError::WriterSetDowngrade`] (before, `adopt_rekey` refused it as
///   [`SyncError::Io`]).
///
/// The caller fetches `grant` only for a leading key epoch
/// ([`writer_set_key_epoch`]); with `RekeyPending` it does not go on with
/// items of the leading epoch.
pub(crate) fn reconcile_writer_set(
    engine: &mut sfs_core::Engine,
    remote_blob: Vec<u8>,
    grant: Option<Vec<u8>>,
    identity: Option<&sfs_core::crypto::Identity>,
) -> std::result::Result<SyncOutcome, SyncError> {
    // The local set is the base of every check below; a WriterSet container
    // opened without it loads it now (a no-op otherwise).
    engine.ensure_writer_set_loaded().map_err(|e| SyncError::Io(e.to_string()))?;
    let remote_ws = open_remote_writer_set(&remote_blob)?;
    if remote_ws.key_epoch <= engine.header().key_epoch {
        engine
            .adopt_writer_set(remote_blob)
            .map_err(|e| SyncError::Io(e.to_string()))?;
        return Ok(SyncOutcome::Converged);
    }
    let (Some(id), Some(grant)) = (identity, grant) else {
        return Ok(SyncOutcome::RekeyPending);
    };
    // The owner key of the local Writer-Set (loaded above): only a grant it
    // signed brings a root key.
    let owner = engine.grant_signer_pubkey().map_err(|e| SyncError::Io(e.to_string()))?;
    match sfs_core::crypto::key_grant::open_key_grant_full(&grant, id, &owner) {
        Ok(g) if g.key_epoch == remote_ws.key_epoch => {
            // `adopt_rekey` refuses a Writer-Set of another owner, or one
            // that does not follow the local set, as `Integrity`.  Checked
            // here first, so the refusal names the remote set as the cause
            // (`WriterSetDowngrade`) and is not mistaken for an error of
            // this replica.  `adopt_rekey` keeps its own checks.
            let foreign_owner = remote_ws.owner_pubkey != engine.header().owner_pubkey;
            // A replica without an integrity key takes the grant's below.
            let own = engine
                .container_id()
                .map_err(|e| SyncError::Io(e.to_string()))?
                .unwrap_or_else(|| sfs_core::crypto::integrity::container_id(&g.integrity_key));
            let foreign_container = remote_ws.container != own;
            // Loaded above (`ensure_writer_set_loaded`).
            let no_successor =
                engine.current_writer_set().is_some_and(|local| !remote_ws.is_valid_successor_of(local));
            if foreign_owner || foreign_container || no_successor {
                return Err(SyncError::WriterSetDowngrade(format!(
                    "the remote Writer-Set (key epoch {}) {}",
                    remote_ws.key_epoch,
                    if foreign_owner {
                        "has another owner than this container"
                    } else if foreign_container {
                        "is not for this container (one written before v14 names none; its owner's next sync does)"
                    } else {
                        "is not a valid successor of the local one"
                    }
                )));
            }
            engine
                .provide_integrity_key(g.integrity_key)
                .map_err(|e| SyncError::Io(e.to_string()))?;
            engine
                .adopt_rekey(&g.root_key, g.key_epoch, &remote_blob)
                .map_err(|e| SyncError::Io(e.to_string()))?;
            Ok(SyncOutcome::RekeyApplied)
        }
        Ok(_) => Ok(SyncOutcome::RekeyPending),
        Err(_) if sfs_core::alt::key::is_grant_v1(&grant) => {
            match sfs_core::alt::key::grant_v1_key_epoch(&grant, id) {
                Ok(e) if e == remote_ws.key_epoch => Err(SyncError::GrantV1 { key_epoch: remote_ws.key_epoch }),
                Ok(_) => Ok(SyncOutcome::RekeyPending),
                Err(e) => Err(SyncError::GrantUnreadable(e.to_string())),
            }
        }
        Err(e) => Err(SyncError::GrantUnreadable(e.to_string())),
    }
}

/// The state of a unit before the imports, for the block diff (step 4): a
/// fragment without a block here (a hole) counts as version 0, so the diff
/// fetches it again even when the recorded version is non-zero (FIX 1,
/// self-healing pull: recovers from a partial import where `import_record`
/// succeeded but the `import_block` calls after it were interrupted).  A unit
/// unknown here (`pre` is `None`) has no fragments.
///
/// `removed`: the unit is a tombstone after the imports.  Then a hole is what
/// `Engine::gc` left, and nothing is fetched again for it.
pub(crate) fn pre_import_state(uuid: Uuid, pre: Option<&UnitSyncState>, removed: bool) -> UnitState {
    match pre {
        Some(u) => UnitState {
            uuid,
            vv: u.vv.clone(),
            frag_versions: u
                .frag_versions
                .iter()
                .enumerate()
                .map(|(f, &ver)| if removed || u.present.get(f).copied().unwrap_or(false) { ver } else { 0 })
                .collect(),
        },
        None => UnitState { uuid, vv: VersionVector::new(), frag_versions: Vec::new() },
    }
}

/// Report the record of `uuid` as left out for want of an accepted signer
/// (`RecordRejected`), once per unit.
pub(crate) fn push_record_rejected(skipped: &mut Vec<Skipped>, uuid: Uuid) {
    if !skipped
        .iter()
        .any(|r| r.uuid == uuid && !r.refused_by_peer && r.reason == SkipReason::RecordRejected)
    {
        skipped.push(Skipped {
            uuid,
            frag: None,
            version: None,
            reason: SkipReason::RecordRejected,
            refused_by_peer: false,
        });
    }
}

/// Import one pulled record projection of unit `uuid` (a round; a
/// change entry of the ring client).  Returns whether it was imported.
///
/// [`import_record_carrying_into`] with the imported uuid and the record's
/// version vector dropped.
pub(crate) fn import_record_into(
    engine: &mut sfs_core::Engine,
    uuid: Uuid,
    projection: &[u8],
    skipped: &mut Vec<Skipped>,
) -> Result<bool> {
    import_record_carrying_into(engine, uuid, projection, skipped).map(|r| r.is_some())
}

/// Import one pulled record projection of unit `uuid`.  `Some((imported,
/// vv))` when it was imported: the uuid the record names (sfs-core checks it
/// against its signed part) and the version vector the record carries
/// (`Engine::import_record_carrying`).  `uuid` names the unit for the
/// reports; a caller that has it from outside the record (a ring entry)
/// compares it with `imported`.
///
/// Left out and reported in `skipped`, the round goes on:
/// - sealed under a key epoch this replica holds no key for
///   (`KeyUnavailable`);
/// - signed by no accepted writer (`RecordRejected`, once per unit).
///   Before, the round ended here.  Also a projection that does not open,
///   does not decode or disagrees with its signed part (sfs-core reports it
///   as `RecordRejected`, SaaS peering).
///
/// A record whose name is held here by another unit is imported without the
/// name; [`take_name_events`] reports it.
///
/// Every other error ends the round.
pub(crate) fn import_record_carrying_into(
    engine: &mut sfs_core::Engine,
    uuid: Uuid,
    projection: &[u8],
    skipped: &mut Vec<Skipped>,
) -> Result<Option<(Uuid, VersionVector)>> {
    match engine.import_record_carrying(projection) {
        Ok(imported) => Ok(Some(imported)),
        Err(sfs_core::Error::KeyUnavailable { key_epoch, .. }) => {
            skipped.push(Skipped {
                uuid,
                frag: None,
                version: None,
                reason: SkipReason::KeyUnavailable { key_epoch },
                refused_by_peer: false,
            });
            Ok(None)
        }
        Err(sfs_core::Error::RecordRejected { uuid }) => {
            push_record_rejected(skipped, uuid);
            Ok(None)
        }
        Err(e) => Err(SyncError::Io(e.to_string())),
    }
}

/// Geometry of the head or strain that names a pulled block, for the
/// block's logical length (`frag_len` of `import_block_at_epoch`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct FragGeometry {
    frags: usize,
    last_frag_length: u32,
    fragsize_exp: u8,
}

impl FragGeometry {
    pub(crate) fn of_state(u: &UnitSyncState) -> Self {
        Self { frags: u.frag_versions.len(), last_frag_length: u.last_frag_length, fragsize_exp: u.fragsize_exp }
    }

    fn of_strain(s: &sfs_core::version::store::StrainInfo) -> Self {
        Self { frags: s.frag_versions.len(), last_frag_length: s.last_frag_length, fragsize_exp: s.fragsize_exp }
    }

    /// The logical length of fragment `frag`: the last one's recorded
    /// length, every other one the fragment size.
    fn frag_len(&self, frag: u32) -> u32 {
        if self.frags > 0 && frag as usize == self.frags - 1 {
            self.last_frag_length
        } else {
            1u32 << self.fragsize_exp
        }
    }
}

/// Import one pulled framed block (step 5 of a round; the ring client).
/// `geometry` is that of the head or strain that names the block; without
/// it the logical length is the ciphertext length.  Returns the block's key
/// epoch when it was imported, `None` when it was left out.
///
/// Left out and reported in `skipped`, the fragment stays a hole and the
/// round goes on:
/// - no key for the block's epoch (`KeyUnavailable`); a later round
///   fetches it again;
/// - not the block the record's author signed (`BlockRejected`);
/// - a block that does not open (`BlockUnreadable`: its suite, tag or
///   length, or a frame too short), when it comes from another replica (the
///   transport, a ring entry, the store).  A block of this replica
///   (`own`: exported from its own container by the ring client) that does
///   not open is damage here and ends the round.
///
/// Every other error ends the round.
#[allow(clippy::too_many_arguments)]
pub(crate) fn import_block_into(
    engine: &mut sfs_core::Engine,
    uuid: Uuid,
    frag: u32,
    version: u64,
    framed: &[u8],
    geometry: Option<FragGeometry>,
    key_epoch: u64,
    own: bool,
    skipped: &mut Vec<Skipped>,
) -> Result<Option<u64>> {
    let left_out = |skipped: &mut Vec<Skipped>, reason: SkipReason| {
        skipped.push(Skipped { uuid, frag: Some(frag), version: Some(version), reason, refused_by_peer: false });
    };
    // Split off the suite prefix (and since rc.3 the key epoch);
    // the rest is ciphertext.
    let (suite, block_epoch, ct) = match unframe_block(framed) {
        Ok(parts) => parts,
        Err(e) if own => return Err(e),
        Err(_) => {
            left_out(skipped, SkipReason::BlockUnreadable);
            return Ok(None);
        }
    };
    let block_epoch = block_epoch.unwrap_or(key_epoch);
    let frag_len = geometry.map_or(ct.len() as u32, |g| g.frag_len(frag));
    match engine.import_block_at_epoch(uuid, frag, version, ct, frag_len, suite, block_epoch) {
        Ok(()) => Ok(Some(block_epoch)),
        Err(sfs_core::Error::KeyUnavailable { key_epoch, .. }) => {
            skipped.push(Skipped {
                uuid,
                frag: Some(frag),
                version: None,
                reason: SkipReason::KeyUnavailable { key_epoch },
                refused_by_peer: false,
            });
            Ok(None)
        }
        Err(sfs_core::Error::BlockRejected { uuid, frag, version }) => {
            skipped.push(Skipped {
                uuid,
                frag: Some(frag),
                version: Some(version),
                reason: SkipReason::BlockRejected,
                refused_by_peer: false,
            });
            Ok(None)
        }
        Err(e @ sfs_core::Error::BlockUnreadable { .. }) if own => Err(SyncError::Io(format!(
            "a block of this replica does not open: {e}"
        ))),
        Err(sfs_core::Error::BlockUnreadable { .. }) => {
            left_out(skipped, SkipReason::BlockUnreadable);
            Ok(None)
        }
        Err(e) => Err(SyncError::Io(e.to_string())),
    }
}

/// A block a round fetches (step 5).
struct BlockWant {
    uuid: Uuid,
    frag: u32,
    version: u64,
    geometry: Option<FragGeometry>,
    /// Not reported when the transport does not hold it.
    may_miss: bool,
}

/// Fetch and import `wants` in parts of [`PART_BYTES`], each one request and
/// one header commit.  A block the transport does not hold (the pusher has not
/// pushed this version yet): the fragment stays a hole, reported, and the next
/// round fetches it again.  Units with a block of an earlier key epoch join
/// `stale_units`.
fn pull_blocks(
    engine: &mut sfs_core::Engine,
    transport: &dyn Transport,
    account: &str,
    wants: &[BlockWant],
    key_epoch: u64,
    skipped: &mut Vec<Skipped>,
    stale_units: &mut BTreeSet<Uuid>,
) -> Result<()> {
    let mut from = 0;
    while from < wants.len() {
        // Without geometry the largest usual fragment size is assumed.
        let end = part_end(from, wants.len(), PART_BYTES, |i| wants[i].geometry.map_or(1 << 22, |g| g.frag_len(wants[i].frag)).into());
        let part = &wants[from..end];
        from = end;
        let keys: Vec<(Uuid, u32, u64)> = part.iter().map(|w| (w.uuid, w.frag, w.version)).collect();
        let fetched = transport.get_blocks(account, &keys)?;
        batched(engine, |engine| {
            for (w, framed) in part.iter().zip(fetched) {
                let Some(framed) = framed else {
                    if !w.may_miss {
                        skipped.push(Skipped::block_unavailable(w.uuid, w.frag, w.version));
                    }
                    continue;
                };
                let imported =
                    import_block_into(engine, w.uuid, w.frag, w.version, &framed, w.geometry, key_epoch, false, skipped)?;
                if imported.is_some_and(|block_epoch| block_epoch < key_epoch) {
                    stale_units.insert(w.uuid);
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// A block a concurrent strain lacks.
pub(crate) struct StrainWant {
    pub(crate) frag: u32,
    pub(crate) version: u64,
    pub(crate) geometry: FragGeometry,
}

/// The blocks the concurrent strains (index ≥ 1) of the unit `uuid` lack,
/// one list per strain that lacks any (step 5b; the ring client).
///
/// A strain split leaves the strain's fragments as holes (the peer's blocks
/// are not local), and `sync_manifest` names the primary strain only, so the
/// primary's diff does not cover them: every fragment of a strain with a
/// version but no block here is wanted.
pub(crate) fn strain_wants(engine: &sfs_core::Engine, uuid: Uuid) -> Result<Vec<Vec<StrainWant>>> {
    let strains = engine.unit_strains_of(uuid).map_err(|e| SyncError::Io(e.to_string()))?.unwrap_or_default();
    let mut out = Vec::new();
    // Single strain = no conflict: nothing to fetch.
    for strain in strains.iter().skip(1) {
        let geometry = FragGeometry::of_strain(strain);
        let want: Vec<StrainWant> = strain
            .frag_versions
            .iter()
            .enumerate()
            .filter(|&(f, &version)| version != 0 && !strain.present.get(f).copied().unwrap_or(false))
            .map(|(f, &version)| StrainWant { frag: f as u32, version, geometry })
            .collect();
        if !want.is_empty() {
            out.push(want);
        }
    }
    Ok(out)
}

/// The report entry for a refusal by the receiving side (rule 5 of the
/// format consolidation v14): `e` is what the transport returned for the
/// record of `uuid` (`frag` is `None`) or for its fragment `frag`.  `Err(e)`
/// for an error that is no refusal of the item; it ends the round.
fn refused_by_peer(e: SyncError, uuid: Uuid, frag: Option<u32>) -> Result<Skipped> {
    let (uuid, frag, version, reason) = match e {
        SyncError::PathConflict(path) => (uuid, None, None, SkipReason::PathBound { path }),
        // The peer has not applied the re-key.
        SyncError::KeyUnavailable { key_epoch, .. } => (uuid, frag, None, SkipReason::KeyUnavailable { key_epoch }),
        // The peer accepts no writer for the record's signature, or
        // the record does not open there.
        SyncError::RecordRejected(uuid) => (uuid, None, None, SkipReason::RecordRejected),
        // The peer's record names another MAC for the block.
        SyncError::BlockRejected { uuid, frag, version } => (uuid, Some(frag), Some(version), SkipReason::BlockRejected),
        SyncError::BlockUnreadable { uuid, frag, version } => {
            (uuid, Some(frag), Some(version), SkipReason::BlockUnreadable)
        }
        e => return Err(e),
    };
    Ok(Skipped { uuid, frag, version, reason, refused_by_peer: true })
}

/// Take the engine's name events of the imports so far.  A name held here
/// by another unit is also a path conflict (the unit stays without that
/// name), reported in `skipped` once per unit.
pub(crate) fn take_name_events(
    engine: &mut sfs_core::Engine,
    skipped: &mut Vec<Skipped>,
) -> Vec<sfs_core::version::store::BindingEvent> {
    let name_events = engine.take_binding_events();
    for ev in &name_events {
        if let sfs_core::version::store::BindingEvent::Conflict(c) = ev {
            if c.kind == sfs_core::version::store::NameConflictKind::NameTaken
                && !skipped.iter().any(|p| p.uuid == c.uuid && !p.refused_by_peer && p.is_path_bound())
            {
                skipped.push(Skipped {
                    uuid: c.uuid,
                    frag: None,
                    version: None,
                    reason: SkipReason::PathBound { path: c.path.clone() },
                    refused_by_peer: false,
                });
            }
        }
    }
    name_events
}

/// The client sync orchestrator (it has no state).
#[derive(Debug, Default)]
pub struct SyncEngine;

impl SyncEngine {
    /// Full bidirectional convergence sync round.
    ///
    /// Runs a push/pull/apply cycle through `transport` for the given `account`
    /// so that, after two engines have each called `sync`, both sides hold
    /// identical content for every non-conflicting unit.
    ///
    /// # Algorithm
    ///
    /// 1. **Push:** for each local unit, push its `RecordProjection` (metadata)
    ///    and every content block up to the transport, then update the stored VV.
    ///
    /// 2. **Pull records:** for every UUID the transport knows about that the local
    ///    engine does not have (or whose remote VV is not dominated by the local VV),
    ///    fetch the `RecordProjection` and `import_record` into the engine.
    ///
    /// 3. **Pull content:** rebuild the local manifest (now includes freshly
    ///    imported units) and use `SyncEngine::diff` to find blocks the local side
    ///    is missing; fetch and `import_block` each one.
    ///
    /// # Convergence ordering
    ///
    /// Two-pass convergence for disjoint writes:
    /// 1. `A.sync(transport)` — A pushes its units; A pulls (nothing yet from B).
    /// 2. `B.sync(transport)` — B pushes its units; B pulls A's units (now present).
    /// 3. `A.sync(transport)` — A pulls B's units (now present from step 2).
    ///
    /// Both sides converge after the third call; no additional passes needed for
    /// disjoint unit sets.
    ///
    /// # Errors
    ///
    /// Propagates any transport or engine error encountered during the round.
    /// What the partner refuses as this replica's item does not end the round
    /// (rule 5): it is in [`SyncReport::skipped`] with `refused_by_peer`, also
    /// this replica's Writer-Set ([`SyncError::WriterSetDowngrade`] from
    /// `put_writer_set`, over HTTP 409: [`SkipReason::WriterSetRejected`]).
    pub fn sync(
        engine: &mut sfs_core::Engine,
        transport: &mut dyn Transport,
        account: &str,
    ) -> std::result::Result<SyncReport, SyncError> {
        round::run(engine, transport, account, None)
    }

    /// Full bidirectional convergence sync round that additionally performs
    /// **incremental re-key reconciliation** using the peer's read `identity`.
    ///
    /// Identical to [`SyncEngine::sync`] except that, in WriterSet mode,
    /// when the remote Writer-Set's `key_epoch` LEADS this peer's own, the peer
    /// pulls its epoch-tagged key-grant, recovers the new `root_key`, and performs
    /// a crash-safe local [`sfs_core::Engine::adopt_rekey`] (re-keying its own
    /// at-rest content and adopting the new Writer-Set in one atomic commit) so it
    /// converges to the new epoch WITHOUT a full-container copy and WITHOUT
    /// bricking on reopen.
    ///
    /// The returned [`SyncOutcome`] is a **non-fatal signal**:
    /// - [`SyncOutcome::Converged`] — no re-key pending; a normal same-epoch sync ran.
    /// - [`SyncOutcome::RekeyApplied`] — the peer adopted the leading re-key and the
    ///   remainder of the round ran under the new key.
    /// - [`SyncOutcome::RekeyPending`] / [`SyncOutcome::Revoked`] — the peer could
    ///   NOT advance (no matching grant); it stayed at its old epoch (no adopt, no
    ///   brick) and the round returned EARLY after the WS step. A later sync retries
    ///   once the matching grant arrives.
    ///
    /// `sync` does NOT perform this reconciliation (it is for owners and
    /// no-re-key / single-writer flows).
    pub fn sync_with_identity(
        engine: &mut sfs_core::Engine,
        transport: &mut dyn Transport,
        account: &str,
        identity: &sfs_core::crypto::Identity,
    ) -> std::result::Result<SyncReport, SyncError> {
        round::run(engine, transport, account, Some(identity))
    }

    /// Block-granular have/want diff. Pure: no I/O.
    ///
    /// For every uuid present in `local` and/or `remote_have`, and for every
    /// fragment index `f` up to `max(local_frags.len(), remote_frags.len())`,
    /// emits into [`Diff::to_push`] or [`Diff::to_pull`] based on **dot
    /// identity** rather than numeric comparison.
    ///
    /// Each `frag_versions[f]` is a packed causal dot
    /// `B = (sync_id << 16) | host_alias`.  Two blocks carrying the same dot
    /// are identical; different dots mean different content regardless of which
    /// is numerically larger.
    ///
    /// # Dot semantics
    ///
    /// - `l == r`            → same dot, in sync; emit nothing.
    /// - `l == 0, r != 0`    → local has a sparse hole, remote has content; pull.
    /// - `l != 0, r == 0`    → local has content, remote has a hole; push.
    /// - `l != 0, r != 0, l != r` → both have content but **different dots**
    ///   (concurrent write on same fragment from different replicas).
    ///   Push local AND pull remote, so that both sides end up with both
    ///   versions; the import keeps the second one as a strain.
    ///
    /// This function does **not** read the `vv` field.
    pub fn diff(local: &[UnitState], remote_have: &[UnitState]) -> Diff {
        // Index both sides by uuid for O(1) lookup.
        let local_map: HashMap<Uuid, &UnitState> =
            local.iter().map(|u| (u.uuid, u)).collect();
        let remote_map: HashMap<Uuid, &UnitState> =
            remote_have.iter().map(|u| (u.uuid, u)).collect();

        // Collect all uuids from either side.
        let mut all_uuids: Vec<Uuid> = local_map.keys().copied().collect();
        for uuid in remote_map.keys() {
            if !local_map.contains_key(uuid) {
                all_uuids.push(*uuid);
            }
        }

        let mut diff = Diff::default();

        for uuid in all_uuids {
            let local_frags = local_map.get(&uuid).map(|u| u.frag_versions.as_slice()).unwrap_or(&[]);
            let remote_frags = remote_map.get(&uuid).map(|u| u.frag_versions.as_slice()).unwrap_or(&[]);

            let max_len = local_frags.len().max(remote_frags.len());
            for f in 0..max_len {
                let lv = local_frags.get(f).copied();
                let rv = remote_frags.get(f).copied();
                match (lv, rv) {
                    (Some(l), Some(r)) => {
                        if l == r {
                            // Same dot → in sync.
                        } else if l == 0 {
                            // Local has a sparse hole, remote has content → pull.
                            diff.to_pull.push(BlockRef { uuid, frag: f as u32, version: r });
                        } else if r == 0 {
                            // Remote has a hole, local has content → push.
                            diff.to_push.push(BlockRef { uuid, frag: f as u32, version: l });
                        } else {
                            // Both have content but different dots.
                            // Push local AND pull remote: both sides obtain
                            // both versions, the import keeps a strain.
                            diff.to_push.push(BlockRef { uuid, frag: f as u32, version: l });
                            diff.to_pull.push(BlockRef { uuid, frag: f as u32, version: r });
                        }
                    }
                    (Some(l), None) => {
                        // Remote has no entry for this fragment → push local.
                        if l != 0 {
                            diff.to_push.push(BlockRef { uuid, frag: f as u32, version: l });
                        }
                    }
                    (None, Some(r)) => {
                        // Local has no entry for this fragment → pull remote.
                        if r != 0 {
                            diff.to_pull.push(BlockRef { uuid, frag: f as u32, version: r });
                        }
                    }
                    (None, None) => {}
                }
            }
        }

        diff
    }
}

#[cfg(test)]
mod frame_tests {
    use super::*;

    #[test]
    fn frame_carries_suite_and_key_epoch() {
        let f = frame_block(2, 7, b"ct");
        assert_eq!(f.len(), 2 + 8 + 2);
        let (suite, ep, ct) = unframe_block(&f).unwrap();
        assert_eq!((suite, ep, ct), (2, Some(7), &b"ct"[..]));
    }

    #[test]
    fn frame_without_epoch_is_read() {
        let mut f = 1u16.to_le_bytes().to_vec();
        f.extend_from_slice(b"old");
        assert_eq!(unframe_block(&f).unwrap(), (1, None, &b"old"[..]));
        assert!(unframe_block(&[1]).is_err());
        assert!(unframe_block(&[1, 0x80, 0, 0]).is_err(), "flag without epoch");
    }
}
