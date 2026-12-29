//! sfs-core — identity+version-addressed versioning container engine.
//!
//! This crate is the core of the sfs filesystem: the container, its catalogs,
//! the cipher layer, versions and commits, recovery and repair.  The entry
//! point is [`Engine`].

#![forbid(unsafe_code)]

pub mod alt;
pub mod api;
pub mod archive;
pub mod block;
pub mod commit_profile;
pub mod stats;
pub mod catalog;
pub mod commit;
pub mod container;
pub mod crypto;
pub mod fsck;
pub mod inspect;
pub mod pio;
pub mod recovery;
pub mod retention;
pub mod unit;
pub mod version;
pub mod wal;

// Re-export the Engine and UnitSyncState so sync crates can use them directly.
pub use container::header::{peek_container_salt, peek_container_salt_bytes};
pub use commit::CommitEntry;
pub use version::store::Engine;
pub use version::store::UnitSyncState;

/// All errors that sfs-core can produce.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A requested block or object was not found.
    #[error("not found: {0}")]
    NotFound(String),

    /// The data on disk failed an integrity check.
    #[error("integrity error: {0}")]
    Integrity(String),

    /// A cryptographic operation failed.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// Generic I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// An operation was called on an unsupported version or format.
    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u32),

    /// The content of a unit would be longer than
    /// [`crate::version::store::MAX_UNIT_SIZE`].
    #[error("{size} bytes are more than a file can have ({max})")]
    TooLarge {
        /// The size asked for.
        size: u64,
        /// The largest size.
        max: u64,
    },

    /// An item (a synced record or block) is sealed under a key epoch this
    /// replica holds no key for: a later epoch (the re-key has not reached
    /// this replica) or an earlier one it never held.
    #[error("no key for key epoch {key_epoch} (this replica is at key epoch {current})")]
    KeyUnavailable {
        /// The epoch the item is sealed under.
        key_epoch: u64,
        /// This replica's key epoch.
        current: u64,
    },

    /// A synced block whose plaintext does not match the MAC its record's
    /// author signed: sealed by a key holder without
    /// an accepted signature, or damaged.  The fragment stays a hole.
    #[error("block {frag} of unit {uuid:02x?} at version {version} does not match the MAC in the signed record")]
    BlockRejected {
        /// The unit.
        uuid: [u8; 16],
        /// The fragment.
        frag: u32,
        /// The fragment version the block was offered for.
        version: u64,
    },

    /// A synced block that does not open: its ciphertext fails its suite
    /// (the GCM tag, a wrong length), its suite is unknown here, or it is
    /// shorter than its tag (SaaS peering).  Distinct from
    /// [`Error::BlockRejected`] (a block that opens but whose MAC differs):
    /// from another replica both are its fault; for a block of this
    /// replica's own container this one is damage here.  The fragment stays
    /// a hole.
    #[error("block {frag} of unit {uuid:02x?} at version {version} does not open (suite, tag or length)")]
    BlockUnreadable {
        /// The unit.
        uuid: [u8; 16],
        /// The fragment.
        frag: u32,
        /// The fragment version the block was offered for.
        version: u64,
    },

    /// A synced record signed by no writer this replica accepts.  WriterSet:
    /// no member that may have written it, i.e. not a
    /// current writer, and not a removed one signing under a Writer-Set key
    /// epoch before its removal.  Signed (format consolidation v14): the
    /// signature does not verify under the container's writer key.  Also a
    /// synced record whose projection does not open or decode, carries a
    /// signature the sign mode has none for (or none where it needs one), or
    /// does not agree with its signed part (another uuid, metadata that
    /// differs from the signed stream or MAC; SaaS peering, rule 5).  The
    /// record is left out.
    #[error("record of unit {uuid:02x?} is refused: no accepted writer signed it, or it does not open or does not agree with its signed part")]
    RecordRejected {
        /// The unit.
        uuid: [u8; 16],
    },
}

/// Convenience `Result` alias for this crate.
pub type Result<T> = std::result::Result<T, Error>;
