#![forbid(unsafe_code)]

//! OS-agnostic FS-operation adapter of the mount.
//!
//! # Inode numbers and paths
//!
//! FUSE operates on inode numbers (`u64`); the sfs Engine is PATH-based
//! (`uuid_for_path`, `list_dir`, `read_at`, …).  The adapter bridges the two:
//!
//! ```text
//!    ino  ←→  uuid     (stable identity, survives rename — InodeTable)
//!    ino  ←→  path     (current path, updated on rename)
//! ```
//!
//! Both live in one table (`Names`).  An operation resolves its path while it
//! holds the engine lock, and an operation that changes a path changes the
//! table under the same lock: a rename cannot come between the two.
//!
//! ## Root handling
//!
//! `ROOT_INO = 1` always maps to path `"/"`.  The root has no name and so no
//! unit at that path; its attributes, extended attributes and times are those
//! of the unit [`ROOT_DIR_KEY`], which the first change creates.  Until then
//! it is a directory of the mounting user with mode 0755.
//!
//! ## Rename
//!
//! `rename(parent, name, newparent, newname)` calls `engine.rename(old, new)`
//! and gives the renamed inode its new path.  The uuid is stable, so the inode
//! is too.  An entry that has the new name is replaced in the same commit, as
//! rename(2) does.
//!
//! ## Open files
//!
//! FUSE issues many small `write(offset, data)` calls, and one `engine.write`
//! per call would be too expensive.  An open file has one [`WbCache`] that
//! buffers the writes in RAM; `flush` (every close), `fsync`, 64 MiB of
//! buffered data (`DIRTY_MAX`) or 30 s (`DIRTY_EXPIRE`) hand them to the
//! engine.  All handles of a file share the cache, so each sees at once what
//! another one wrote, and `getattr` answers with the size and the time of the
//! buffered writes.  Read-ahead is per handle.
//!
//! The engine stores whole fragments, up to 4 MiB.  An `fsync` of a few
//! kilobytes in a large file (a database, a log) puts them into the
//! write-ahead log of the container instead ([`Engine::write_async_extents`]).
//! What is there goes to the files after `LOG_WINDOW`, or when the log is
//! full, each fragment once.  After a crash the next open finds it.
//!
//! A file that loses its last name while it is open stays readable and
//! writable until its last handle is closed: the engine keeps the record of a
//! removed unit under `.sfs/removed/<uuid>`, and the inode gets that path.
//!
//! ### Locking order
//!
//! 1. the read state of one handle
//! 2. the cache of one open file
//! 3. `engine`
//! 4. `names`
//! 5. `open` (table of open files; never held during I/O)
//!
//! A lock may be skipped, never taken after a later one.
//!
//! ## Meta-stream
//!
//! The adapter writes an initial meta stream on `create` and updates it on `setattr`.
//! The meta stream bytes are the output of `encode_meta(attr, symlink_target)`.
//! `getattr` decodes them via `attr_for_path`.  A write to a file sets `mtime`
//! and `ctime`; a new entry in a directory does not change the times of the
//! directory.
//!
//! ## readdir `.`/`..` convention
//!
//! `readdir` does NOT include `.` or `..` entries.  The FUSE binding is
//! responsible for prepending them if the OS expects them.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use sfs_core::catalog::trie::Uuid;
use sfs_core::unit::{StreamKind, UnitRecord};
use sfs_core::version::store::{removed_key, Engine, RoomOptions, NODE, REMOVED_PREFIX, ROOT_DIR_KEY};

use crate::acl::{self, Acl};
use crate::attr::{
    FileKind, FsAttr, MAX_XATTR_TOTAL, attr_from_unit, attr_from_unit_kind, blocks_for_size,
    decode_meta_xattrs, encode_meta_xattrs,
};
use crate::inode::InodeTable;
use crate::sync::{Mutex, RwLock};
use crate::wbcache::WbCache;

// ── ROOT_INO ─────────────────────────────────────────────────────────────────

/// FUSE root inode number (1 by POSIX/FUSE convention).
///
/// Published here so tests and FUSE bindings can reference it without importing
/// `InodeTable` directly.
pub const ROOT_INO: u64 = InodeTable::ROOT_INO;

// ── FsError ───────────────────────────────────────────────────────────────────

/// Errors produced by [`FsAdapter`] operations.
///
/// Maps sfs-core [`sfs_core::Error`] variants to a small OS-agnostic set that
/// FUSE / WinFsp bindings translate to OS errno / NTSTATUS codes.
#[derive(Debug)]
pub enum FsError {
    /// The requested path or inode was not found.
    NotFound,
    /// The directory is not empty (POSIX ENOTEMPTY).
    ///
    /// Returned by `rmdir` when the target directory still has children.
    /// (Renaming a non-empty directory works, via
    /// `Engine::rename_prefix`.)
    NotEmpty,
    /// The target path already exists (POSIX EEXIST) — e.g. `create`/`mkdir`/
    /// `symlink` on an existing name.
    Exists,
    /// The target is a directory where a non-directory was required (EISDIR).
    IsDir,
    /// The target is not a directory where one was required (ENOTDIR).
    NotDir,
    /// The named extended attribute does not exist (ENODATA / ENOATTR).
    NoXattr,
    /// The operation is not supported — e.g. an xattr outside the wired
    /// `user.`, `security.`, `trusted.`, and POSIX-ACL namespaces, reported as
    /// EOPNOTSUPP.
    Unsupported,
    /// A value exceeds an enforced limit (E2BIG) — e.g. the total xattr size
    /// ceiling ([`crate::attr::MAX_XATTR_TOTAL`]).
    TooBig,
    /// A file would be longer than
    /// [`sfs_core::version::store::MAX_UNIT_SIZE`] (EFBIG).
    FileTooLarge,
    /// The container is full, and there is nothing left to release (ENOSPC).
    NoSpace,
    /// An integrity or I/O error in the underlying storage.
    Io(String),
}

impl std::fmt::Display for FsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FsError::NotFound => write!(f, "not found"),
            FsError::NotEmpty => write!(f, "directory not empty"),
            FsError::Exists => write!(f, "already exists"),
            FsError::IsDir => write!(f, "is a directory"),
            FsError::NotDir => write!(f, "not a directory"),
            FsError::NoXattr => write!(f, "no such extended attribute"),
            FsError::Unsupported => write!(f, "operation not supported"),
            FsError::TooBig => write!(f, "value too large"),
            FsError::FileTooLarge => write!(f, "file too large"),
            FsError::NoSpace => write!(f, "no space left"),
            FsError::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for FsError {}

impl From<sfs_core::Error> for FsError {
    fn from(e: sfs_core::Error) -> Self {
        match e {
            sfs_core::Error::NotFound(_) => FsError::NotFound,
            sfs_core::Error::TooLarge { .. } => FsError::FileTooLarge,
            sfs_core::Error::Io(e)
                if matches!(e.kind(), std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded) =>
            {
                FsError::NoSpace
            }
            other => FsError::Io(other.to_string()),
        }
    }
}

/// Per-field-optional `(seconds, nanoseconds)` pair for `setattr` times:
/// `None` = leave unchanged; `Some((secs, nsec))` = set.
pub type TimesArg = Option<(Option<(i64, u32)>, Option<(i64, u32)>)>;

// ── Reply types ───────────────────────────────────────────────────────────────

/// Result of a successful `lookup` call.
#[derive(Debug)]
pub struct LookupReply {
    /// The resolved inode number.
    pub ino: u64,
    /// File attributes for the resolved entry.
    pub attr: FsAttr,
}

/// Filesystem statistics returned by [`FsAdapter::statfs`].
///
/// OS-agnostic subset consumed by the FUSE `statfs` reply and the WinFsp
/// volume-info callback.  Inode counts are intentionally absent: counting
/// paths is an O(n) catalog scan and `statfs` is called on every `df`.
#[derive(Debug, Clone, Copy)]
pub struct FsStatvfs {
    /// Allocation block size in bytes (container BASE_BLOCK).
    pub block_size: u32,
    /// The container and the space it can grow by, in `block_size` units.
    pub blocks: u64,
    /// Free blocks: in the container and, unless its size is fixed, in the
    /// file system the container file lies in, where it can grow.
    pub blocks_free: u64,
    /// Free blocks available to unprivileged callers (same as `blocks_free`).
    pub blocks_avail: u64,
    /// Maximum filename (path component) length.
    pub namelen: u32,
}

/// One entry returned by `readdir`.
#[derive(Debug)]
pub struct DirItem {
    /// The entry name (no path separators).
    pub name: String,
    /// The inode number assigned to this entry.
    pub ino: u64,
    /// File kind.
    pub kind: FileKind,
}

// ── Open files ────────────────────────────────────────────────────────────────

/// What all handles of one open file share.
struct OpenFile {
    /// Inode of the file.
    ino: u64,
    /// Buffered writes and the logical size.
    cache: RwLock<WbCache>,
}

/// One open handle.
#[derive(Clone)]
struct Handle {
    file: Arc<OpenFile>,
    read: Arc<Mutex<ReadState>>,
}

/// Open handles and the files they belong to.
#[derive(Default)]
struct OpenTable {
    /// File-handle ID → handle.
    handles: HashMap<u64, Handle>,
    /// Inode → file and the number of its handles.
    files: HashMap<u64, (Arc<OpenFile>, usize)>,
}

/// Read position and read-ahead of one handle.
#[derive(Default)]
struct ReadState {
    /// Read-ahead window of committed base bytes (all cipher suites).
    /// Filled on a base miss with a window much larger than the FUSE request so
    /// (a) subsequent sequential reads are served from memory and (b) the one
    /// big `engine.read_at` spans many fragments, which decrypt in parallel.
    /// Validated against the adapter's `write_gen` — any engine mutation
    /// invalidates every handle's buffer, so a stale committed base can never
    /// be served (dirty bytes are always overlaid by `WbCache` regardless).
    readahead: Option<ReadAhead>,
    /// Next file offset a sequential read would continue from (end of the last
    /// served read).  A base miss whose offset equals this prefetches a large
    /// window; a miss elsewhere is a random jump and reads only what was asked.
    seq_next: u64,
}

/// Inode ↔ unit ↔ path.
struct Names {
    /// Bidirectional inode ↔ UUID table.
    inodes: InodeTable,
    /// Inode → current path.  `ROOT_INO` always maps to `"/"`; a removed file
    /// that is still open has its key under `.sfs/removed/`.
    paths: HashMap<u64, String>,
    /// Whether an inode that is not a directory is a symlink; the kind of a
    /// unit does not change.
    symlinks: HashMap<u64, bool>,
}

impl Names {
    /// The inode of `uuid`, which has the path `path` now.
    fn assign(&mut self, uuid: Uuid, path: String) -> u64 {
        let ino = self.inodes.get_or_assign(uuid);
        self.paths.insert(ino, path);
        ino
    }

    fn forget(&mut self, ino: u64) {
        self.inodes.forget(ino);
        self.paths.remove(&ino);
        self.symlinks.remove(&ino);
    }
}

/// One handle's cached window of committed base bytes.
struct ReadAhead {
    /// Adapter write generation at fill time (validity token).
    gen: u64,
    /// Byte offset of `data[0]` in the file.
    start: u64,
    /// The cached committed bytes.
    data: Vec<u8>,
}

// ── FsAdapter ─────────────────────────────────────────────────────────────────

/// OS-agnostic filesystem adapter.
///
/// Bridges the inode-based FUSE API to the path-based sfs-core Engine.
/// All methods take `&self` (interior mutability via locks).
///
/// See the module documentation for open files and the locking order.
pub struct FsAdapter {
    /// The sfs-core storage engine.
    engine: RwLock<Engine>,
    /// Inode ↔ unit ↔ path.
    names: Mutex<Names>,
    /// Open files.  Held only to look up, add or remove an entry, never during
    /// file I/O, so a slow read of one file does not block the others.
    open: Mutex<OpenTable>,
    /// Default uid (from mount options).
    uid: u32,
    /// Default gid (from mount options).
    gid: u32,
    /// Monotonically increasing counter for allocating collision-free inodes for
    /// pure intermediate directories (those with no Engine-registered UUID).
    next_dir_ino: AtomicU64,
    /// Monotonically increasing counter for allocating file-handle IDs.
    next_fh: AtomicU64,
    /// Bumped on every engine mutation (`note_write`).  Read-ahead buffers are
    /// only served while their stored generation matches, so any write
    /// invalidates every handle's cached committed base.
    write_gen: AtomicU64,
    /// Whether sequential read-ahead is enabled.  Random reads fetch only the
    /// requested bytes, so all cipher suites can safely share this path.
    use_readahead: bool,
    /// Read-path micro-accounting (SFS_READ_STATS=1): request count/bytes,
    /// read-ahead hits/misses, and nanoseconds spent per stage.  Zero-cost when
    /// the env var is unset (one relaxed bool load per read).
    stats_on: bool,
    st_reads: AtomicU64,
    st_bytes: AtomicU64,
    st_ra_hit: AtomicU64,
    st_ra_miss: AtomicU64,
    st_ns_total: AtomicU64,
    st_ns_engine: AtomicU64,
    st_ns_lock: AtomicU64,
    /// Write-coalescing commit window (close-batching / option A).
    /// Mutating ops stage into an open engine batch; it commits when the window
    /// (op count or elapsed time) is reached, on `fsync`, or on drop.
    batch: Mutex<BatchWindow>,
    /// A failed commit in the background, reported by the next `fsync`.
    lost: Mutex<Option<String>>,
    /// The room in the container ([`Self::room_for`]).
    room: Mutex<Room>,
    /// When old versions were dropped last.
    thinned: Mutex<Thinned>,
    /// What the write-ahead log holds.  Never held while another lock is taken.
    logged: Mutex<Logged>,
    /// Fragments whose old content opens, with their size ([`Self::opens`]).
    opened: Mutex<HashSet<(Uuid, u8, u64)>>,
}

/// What `fsync` put into the write-ahead log since the last [`FsAdapter::settle_log`].
#[derive(Clone, Default)]
struct Logged {
    /// When the first of it came.
    since: Option<Instant>,
    /// The time of the last write to each unit, which its metadata do not show
    /// yet.
    times: HashMap<Uuid, (i64, u32)>,
    /// The content that is stored again when it goes to the files, at most, and
    /// the same for what stays as an old version.
    bytes: u64,
    /// The fragments that count in it: each is stored once.
    fragments: HashSet<(Uuid, u64)>,
}

/// What a write could not store: the old content beside it does not open.
struct Unwritten {
    why: FsError,
    extents: Vec<(u64, Vec<u8>)>,
}

/// `data`, which goes to `offset`, cut where fragments of `1 << exp` bytes begin.
fn pieces(offset: u64, data: &[u8], exp: u8) -> impl Iterator<Item = (u64, &[u8])> {
    let size = 1usize << exp;
    let (first, rest) = data.split_at(data.len().min(size - (offset % size as u64) as usize));
    let behind = offset + first.len() as u64;
    let rest = rest.chunks(size).enumerate().map(move |(i, piece)| (behind + (i * size) as u64, piece));
    std::iter::once((offset, first)).chain(rest)
}

/// What is known about the room in the container.
#[derive(Default)]
struct Room {
    /// Bytes the next changes can take before it is looked at again.
    credit: u64,
    /// A file was removed since the last look: its content can be released.
    removed: bool,
    /// When there was nothing left to release.
    nothing_left: Option<Instant>,
    /// The number of units, and when they were counted.
    units: Option<(u64, Instant)>,
}

/// The last look at the old versions ([`FsAdapter::thin_out`]).
#[derive(Clone, Copy, Default)]
struct Thinned {
    at: Option<Instant>,
    /// Bytes they took when some were dropped last.
    held: u64,
    /// Many had come before it.
    grown: bool,
}

/// See [`FsAdapter::fits`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fits {
    Nothing,
    /// The new content, but not the old one beside it.
    Content,
    All,
}

/// Kept free for the nodes a commit writes and for whoever removes files to
/// get room, as in the kernel driver: a removed unit stays as a tombstone, with
/// a key that is longer than its name.  Without it the commit of a full
/// container failed, and everything since the last one was lost.
const ROOM_RESERVE: u64 = 1 << 20;
/// ... and this much per unit.
const UNIT_RESERVE: u64 = 512;
/// What a change takes besides content, at most about: records, metadata and
/// the catalog nodes on the way.
const CHANGE_COST: u64 = 128 * 1024;
/// How often a mount looks whether old versions can go.
const THIN_OUT: Duration = Duration::from_secs(3600);
/// It does so when they take this much more than after the last time, and an
/// eighth more.
const THIN_OUT_FROM: u64 = 64 << 20;
/// How long a run that found nothing to release counts.
const ROOM_PAUSE: Duration = Duration::from_secs(5);

/// Accounting for the open write batch.
#[derive(Default)]
struct BatchWindow {
    /// Mutating ops staged since the last commit.
    ops: usize,
    /// When the current batch opened (`None` = no batch open).
    since: Option<Instant>,
}

/// Commit the batch after this many staged ops (bounds the crash-loss window
/// by count and keeps a single batch from growing unboundedly).
const COMMIT_MAX_OPS: usize = 512;
/// …or after this much wall-clock time, whichever comes first (bounds the
/// crash-loss window by time — the ext4-style periodic-commit interval).
const COMMIT_WINDOW: Duration = Duration::from_millis(1000);
/// Buffered writes of one file go to the engine when they reach this size.
/// From here on the engine uses its largest fragment size, so writing a file
/// in such pieces gives the fragments that writing it at once gives.  Before,
/// a file was held in RAM completely until it was closed.
const DIRTY_MAX: u64 = 64 << 20;
/// …or when they are this old (as ext4, `dirty_expire_centisecs`).
const DIRTY_EXPIRE: Duration = Duration::from_secs(30);
/// The write-ahead log goes to the files when it is this old.  What is in it is
/// durable; the longer it waits, the more writes share a fragment.
const LOG_WINDOW: Duration = Duration::from_secs(30);
/// An `fsync` takes the log for at most this much…
const LOG_MAX: u64 = 1 << 20;
/// …when storing it at once stores this many times as much, …
const LOG_GAIN: u64 = 16;
/// …and at least this much.
const LOG_MIN_STORED: u64 = 256 << 10;
/// The most pieces of one `fsync` in the log.
const LOG_PIECES: usize = 4096;
/// The region of the log in the container, with what enabling it commits.
const LOG_ROOM: u64 = 9 << 20;
const BLOCK: u64 = sfs_core::container::backend::BASE_BLOCK as u64;
/// The largest fragment of a file.
const MAX_FRAGMENT: u64 = 4 << 20;
/// Extents are joined until they are this long together: a chain of them over
/// many fragments does not take memory without bound.
const JOIN_MAX: usize = 16 << 20;

impl FsAdapter {
    // ── Constructors ──────────────────────────────────────────────────────────

    /// Open an existing sfs container at `container` and wrap it in an adapter.
    ///
    /// Returns `Err` if the container does not exist or fails to open.
    pub fn open(container: &Path, uid: u32, gid: u32) -> Result<Self, FsError> {
        let engine = Engine::open(container).map_err(FsError::from)?;
        Ok(Self::from_engine(engine, uid, gid))
    }

    /// Open an existing sfs container under a caller-supplied 32-byte root key.
    ///
    /// This is the key-management entry point used by the `sfs-mount` binary:
    /// the raw key comes from `--key-file`, an Argon2id-derived passphrase, or
    /// the explicit `--insecure-test-key` opt-in.  A container created under a
    /// different key fails to open (catalog decryption / GCM tag mismatch).
    pub fn open_with_key(
        container: &Path,
        uid: u32,
        gid: u32,
        root_key: [u8; 32],
    ) -> Result<Self, FsError> {
        let engine = Engine::open_with_key(container, root_key).map_err(FsError::from)?;
        Ok(Self::from_engine(engine, uid, gid))
    }

    /// Create a fresh sfs container at `container` and wrap it in an adapter.
    ///
    /// Returns `Err` if the path is not writable or the container already exists
    /// and cannot be opened.
    pub fn create(container: &Path, uid: u32, gid: u32) -> Result<Self, FsError> {
        let engine = Engine::create(container).map_err(FsError::from)?;
        Ok(Self::from_engine(engine, uid, gid))
    }

    /// Create a fresh sfs container with an explicit content cipher.
    ///
    /// `cipher` is one of `"none"`, `"gcm"`, `"xts"` (case-insensitive).  The
    /// benchmark harness uses this to compare the plaintext, authenticated, and
    /// sector-encryption paths against ext4 / LUKS.
    ///
    /// XTS is content-only (the engine rejects it as a *metadata* cipher),
    /// so the XTS path creates the container under GCM metadata and then
    /// `recipher`s the freshly-empty content stream to XTS — the sanctioned way
    /// to reach an XTS content container.
    pub fn create_with_cipher(
        container: &Path,
        uid: u32,
        gid: u32,
        cipher: &str,
    ) -> Result<Self, FsError> {
        Self::create_with_cipher_and_key(
            container,
            uid,
            gid,
            cipher,
            sfs_core::version::store::PHASE1_KEY,
        )
    }

    /// Create a fresh sfs container with an explicit content cipher AND a
    /// caller-supplied 32-byte root key.
    ///
    /// This is the keyed create path used by the `sfs-mount` binary.  See
    /// [`FsAdapter::create_with_cipher`] for the cipher semantics; the only
    /// difference is that all AEAD operations are keyed under `root_key` instead
    /// of the Phase-1 test constant.
    pub fn create_with_cipher_and_key(
        container: &Path,
        uid: u32,
        gid: u32,
        cipher: &str,
        root_key: [u8; 32],
    ) -> Result<Self, FsError> {
        Self::create_with_cipher_key_and_salt(container, uid, gid, cipher, root_key, [0u8; 16])
    }

    /// Create a fresh keyed sfs container, additionally stamping the Argon2id
    /// password-KDF `salt` into the header (v12, D8c).
    ///
    /// The `--password` create path derived `root_key = Argon2id(password,
    /// salt)` and hands the salt in so the container is self-contained (no
    /// `.salt` sidecar); the open path reads it back via
    /// [`sfs_core::peek_container_salt`].  Raw-key creators use
    /// [`FsAdapter::create_with_cipher_and_key`] (salt stays all-zero / inert).
    pub fn create_with_cipher_key_and_salt(
        container: &Path,
        uid: u32,
        gid: u32,
        cipher: &str,
        root_key: [u8; 32],
        salt: [u8; 16],
    ) -> Result<Self, FsError> {
        use sfs_core::crypto::{CIPHER_AES256_GCM, CIPHER_NONE, CIPHER_XTS_AES256};
        let engine = match cipher.to_ascii_lowercase().as_str() {
            "none" => {
                Engine::create_with_cipher_key_and_salt(container, CIPHER_NONE, root_key, salt)
                    .map_err(FsError::from)?
            }
            "gcm" => Engine::create_with_cipher_key_and_salt(
                container,
                CIPHER_AES256_GCM,
                root_key,
                salt,
            )
            .map_err(FsError::from)?,
            "xts" => {
                let mut engine = Engine::create_with_cipher_key_and_salt(
                    container,
                    CIPHER_AES256_GCM,
                    root_key,
                    salt,
                )
                .map_err(FsError::from)?;
                engine
                    .recipher(CIPHER_XTS_AES256)
                    .map_err(FsError::from)?;
                engine
            }
            other => {
                return Err(FsError::from(sfs_core::Error::Integrity(format!(
                    "unknown cipher {other:?}: expected one of none|gcm|xts"
                ))))
            }
        };
        Ok(Self::from_engine(engine, uid, gid))
    }

    /// Open a container for mounting, honouring its **sign mode** (D-12
    /// multi-user).
    ///
    /// Plain [`open_with_key`](FsAdapter::open_with_key) leaves a WriterSet
    /// container's Writer-Set unloaded, so every record read fails fail-closed —
    /// a WriterSet container cannot be mounted at all, not even read-only.  This
    /// entry point fixes that:
    ///
    /// - **Unsigned** container → opened as before (`sign_seed` ignored).
    /// - **WriterSet** container:
    ///   - with an authorized `sign_seed` → opened read-write via
    ///     [`Engine::open_writerset_with_key`] (writes are signed; the engine
    ///     still rejects a non-member signer fail-closed at write time).
    ///   - without a `sign_seed` → opened **read-only**: the Writer-Set is loaded
    ///     ([`Engine::ensure_writer_set_loaded`]) so reads verify record
    ///     signatures, but no signing key is installed so writes fail (G4).
    /// - **Signed** container: with `sign_seed` → read-write via
    ///   [`Engine::open_signed_with_key`]; without → read-only (reads verify
    ///   against the header writer pubkey).
    ///
    /// `sign_seed` is the caller's 32-byte Ed25519 identity seed (e.g. from a
    /// `--sign-key-file`).  A wrong seed for a Signed container, or a seed that
    /// is not a current Writer-Set member attempting to write, is rejected.
    pub fn open_with_key_and_sign(
        container: &Path,
        uid: u32,
        gid: u32,
        root_key: [u8; 32],
        sign_seed: Option<[u8; 32]>,
    ) -> Result<Self, FsError> {
        use sfs_core::container::header::SignMode;

        // Peek the sign mode via a plain keyed open.
        let engine = Engine::open_with_key(container, root_key).map_err(FsError::from)?;
        let mode = engine.header().sign_mode;

        let engine = match (mode, sign_seed) {
            (SignMode::Unsigned, _) => engine,

            // WriterSet, read-write: reopen via the WriterSet path so a signing
            // key is installed.  Drop first to release the exclusive file lock.
            (SignMode::WriterSet, Some(seed)) => {
                drop(engine);
                Engine::open_writerset_with_key(container, root_key, seed).map_err(FsError::from)?
            }
            // WriterSet, read-only: load the Writer-Set so reads verify; no key.
            (SignMode::WriterSet, None) => {
                let mut e = engine;
                e.ensure_writer_set_loaded().map_err(FsError::from)?;
                e
            }

            // Signed, read-write: reopen with the signing key.
            (SignMode::Signed, Some(seed)) => {
                drop(engine);
                Engine::open_signed_with_key(container, root_key, seed).map_err(FsError::from)?
            }
            // Signed, read-only: reads verify against header.writer_pubkey.
            (SignMode::Signed, None) => engine,
        };

        Ok(Self::from_engine(engine, uid, gid))
    }

    /// Wrap an already-opened or created [`Engine`] (public since 1.0.0-rc.3, so a
    /// process that owns the container can mount it without a second open).
    pub fn from_engine(engine: Engine, uid: u32, gid: u32) -> Self {
        let names = Names {
            inodes: InodeTable::new(),
            // ROOT_INO always maps to "/".
            paths: HashMap::from([(InodeTable::ROOT_INO, "/".to_string())]),
            symlinks: HashMap::new(),
        };
        // Read-ahead is used for ALL ciphers, but only fires on SEQUENTIAL access
        // (see read_through's seq_next gate): a big prefetch amortises the
        // per-request engine cost on streaming reads (plaintext included — 334→
        // 1183 MB/s measured), while a random jump reads only what was asked, so
        // scattered small reads never drag in a 4-MiB window.
        let use_readahead = true;
        FsAdapter {
            engine: RwLock::new(engine),
            names: Mutex::new(names),
            open: Mutex::new(OpenTable::default()),
            uid,
            gid,
            // Start far from InodeTable's counter (which begins at 2) so
            // pure-intermediate-dir inodes never collide with UUID-backed ones.
            next_dir_ino: AtomicU64::new(u64::MAX / 2),
            // File handle counter starts at 1 (0 is reserved / invalid).
            next_fh: AtomicU64::new(1),
            write_gen: AtomicU64::new(0),
            use_readahead,
            stats_on: std::env::var("SFS_READ_STATS").is_ok(),
            st_reads: AtomicU64::new(0),
            st_bytes: AtomicU64::new(0),
            st_ra_hit: AtomicU64::new(0),
            st_ra_miss: AtomicU64::new(0),
            st_ns_total: AtomicU64::new(0),
            st_ns_engine: AtomicU64::new(0),
            st_ns_lock: AtomicU64::new(0),
            batch: Mutex::new(BatchWindow::default()),
            lost: Mutex::new(None),
            room: Mutex::new(Room::default()),
            thinned: Mutex::default(),
            logged: Mutex::new(Logged::default()),
            opened: Mutex::default(),
        }
    }

    // ── Room in a full container ──────────────────────────────────────────────

    /// `(used, free, held)` in bytes: what new data can take, with the space
    /// the container file can grow by, and what only old versions can take
    /// before room is made.
    fn space(engine: &Engine) -> Result<(u64, u64, u64), FsError> {
        let s = sfs_core::inspect::space_stats(engine);
        let held = s.reusable_tail_bytes;
        let inside = engine.room(BLOCK);
        let used = s.container_len.saturating_sub(inside + held);
        let free = match engine.backend().path() {
            Some(path) if !engine.backend().is_fixed_device() => {
                let io = |e: std::io::Error| FsError::Io(e.to_string());
                // The free range of the file can be a hole: it takes space on
                // the disk only when it is written.
                #[cfg(unix)]
                let allocated = std::os::unix::fs::MetadataExt::blocks(&std::fs::metadata(path).map_err(io)?) * 512;
                #[cfg(not(unix))]
                let allocated = s.container_len;
                fs4::available_space(path).map_err(io)? + allocated.saturating_sub(used + held).min(inside)
            }
            // A container in RAM grows as well.
            None if !engine.backend().is_fixed_device() => u64::MAX / 4,
            _ => inside,
        };
        Ok((used, free, held))
    }

    /// How much of the `free` bytes of [`Self::space`] the container file cannot
    /// grow by.  Its end moves up with it, the old versions and the log: each
    /// time it needs room for a copy of them, and grows by that much at least.
    fn no_growth(engine: &Engine, free: u64) -> u64 {
        let end = sfs_core::inspect::space_stats(engine).evicted_bytes;
        if end == 0 || engine.backend().is_fixed_device() {
            return 0;
        }
        let growth = free.saturating_sub(engine.room(BLOCK));
        // The old place of the log is not free before the next commit.
        let copies = growth.saturating_sub(if engine.wal_mode_active() { end } else { 0 });
        growth - copies / end * end
    }

    /// Commits the batch and frees blocks until about `gain` bytes more are
    /// there ([`Engine::make_room`]).  What an open file holds stays, also when
    /// the file is removed.
    fn make_room(&self, engine: &mut Engine, gain: u64, options: RoomOptions) -> Result<(), FsError> {
        self.commit(engine)?;
        // With the region of the log at its end nothing in the container can be
        // moved.  Without room for what is in it, it stays.
        match self.settle_log(engine).and_then(|()| engine.disable_wal().map_err(FsError::from)) {
            Ok(()) | Err(FsError::NoSpace) => {}
            Err(e) => return Err(e),
        }
        let in_use = {
            let names = self.names.lock();
            let removed = names.paths.iter().filter(|(_, path)| path.starts_with(REMOVED_PREFIX));
            removed.filter_map(|(&ino, _)| names.inodes.uuid_of(ino)).collect()
        };
        self.write_gen.fetch_add(1, Ordering::Relaxed);
        let made = engine.make_room(Self::now().0, gain, &RoomOptions { in_use, ..options });
        made.map(|_| ()).map_err(FsError::from)
    }

    /// What there is room for: a change with `bytes` of content, and at most
    /// `old` bytes of what it replaces as an old version.  Makes some if that
    /// is too much.  Called before the change starts: a batch that does not fit
    /// is lost as a whole.  `reserve`: leave what those need who remove files.
    fn fits(&self, engine: &mut Engine, bytes: u64, old: u64, reserve: bool) -> Result<Fits, FsError> {
        let need = bytes + CHANGE_COST;
        let ample = need + old;
        {
            let mut room = self.room.lock();
            if room.credit >= ample {
                room.credit -= ample;
                return Ok(Fits::All);
            }
        }
        // A commit fails without room for its catalog nodes: gaps too small for
        // one do not count.
        let usable = |e: &Engine| {
            // What is in the log needs its room too.
            let promised = 2 * self.logged.lock().bytes;
            let small = e.room(BLOCK) - e.room(NODE);
            Self::space(e).map(|(used, free, _)| (used, free.saturating_sub(small + promised + Self::no_growth(e, free))))
        };
        let (used, mut free) = usable(engine)?;
        let reserve = match reserve {
            false => 0,
            // A unit has a record of 4 KiB at least.
            true if free > ample + ROOM_RESERVE + used / 8 => ROOM_RESERVE + used / 8,
            true => ROOM_RESERVE + UNIT_RESERVE * self.unit_count(engine)?,
        };
        if free < ample + reserve {
            // What the batch replaced is free once it is committed.
            self.commit(engine)?;
            free = usable(engine)?.1;
            // The log gives its region back, whatever the last attempt found.
            let paused = !engine.wal_mode_active() && self.room.lock().nothing_left.is_some_and(|t| t.elapsed() < ROOM_PAUSE);
            if free < ample + reserve && !paused {
                // Some more, so that not every change comes here.
                let (before, gain) = (free, ample + reserve - free + used / 16);
                self.make_room(engine, gain, RoomOptions { old_versions: true, ..RoomOptions::default() })?;
                free = usable(engine)?.1;
                self.room.lock().nothing_left = (free <= before).then(Instant::now);
            }
        }
        let free = free.saturating_sub(reserve);
        self.room.lock().credit = (free / 2).saturating_sub(ample);
        Ok(match free {
            _ if free >= ample => Fits::All,
            _ if free >= need => Fits::Content,
            _ => Fits::Nothing,
        })
    }

    /// The number of units, at most a few too many: counting reads the catalog.
    fn unit_count(&self, engine: &Engine) -> Result<u64, FsError> {
        let mut room = self.room.lock();
        let n = match room.units {
            Some((n, counted)) if counted.elapsed() < ROOM_PAUSE => (n + 1, counted),
            _ => (engine.unit_count().map_err(FsError::from)?, Instant::now()),
        };
        room.units = Some(n);
        Ok(n.0)
    }

    /// Room for a change that adds something and replaces no content.
    fn room_for(&self, engine: &mut Engine, bytes: u64) -> Result<(), FsError> {
        match self.fits(engine, bytes, 0, true)? {
            Fits::Nothing => Err(FsError::NoSpace),
            _ => Ok(()),
        }
    }

    /// Before a change that may give room: it takes some itself, and is tried
    /// in any case.
    fn room_to_remove(&self, engine: &mut Engine) -> Result<(), FsError> {
        match self.fits(engine, 0, 0, false) {
            Ok(_) | Err(FsError::NoSpace) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// Runs `change`, which stores or replaces `bytes` of content at most, and
    /// without keeping what it replaces where that does not fit: what
    /// [`Self::fits`] counts can lie in gaps, and those take new data only.
    fn replace<R>(&self, engine: &mut Engine, fits: Fits, bytes: u64, change: impl Fn(&mut Engine) -> Result<R, FsError>) -> Result<R, FsError> {
        if fits == Fits::All {
            match change(engine) {
                Err(FsError::NoSpace) => {}
                done => return done,
            }
        }
        match engine.without_old_versions(&change) {
            // A commit names it, or the gaps are too small.
            Err(FsError::NoSpace) => {}
            done => return done,
        }
        self.make_room(engine, 0, RoomOptions { in_one_piece: bytes, ..RoomOptions::default() })?;
        engine.without_old_versions(change)
    }

    /// Exponent of the fragment size of the file at `path`, which is `stored`
    /// long: now (0 for an empty file) and once it is `len` long.  A file that
    /// was cut keeps its size of fragments.
    fn fragment_exp(engine: &Engine, path: &str, stored: u64, len: u64) -> Result<(u8, u8), FsError> {
        let now = if stored > 0 { engine.content_fragsize_exp(path).map_err(FsError::from)? } else { 0 };
        Ok((now, now.max(sfs_core::block::derive_fragsize_exp(len, 12, MAX_FRAGMENT.ilog2() as u8))))
    }

    /// The fragments of `1 << exp` bytes that `extents` reach.
    fn fragments<'a>(extents: &'a [(u64, &[u8])], exp: u8) -> impl Iterator<Item = u64> + 'a {
        let some = extents.iter().filter(|(_, data)| !data.is_empty());
        some.flat_map(move |(offset, data)| offset >> exp..=(offset + data.len() as u64 - 1) >> exp)
    }

    /// The content a write of `extents` stores again, in a file that is `len`
    /// long after it: whole fragments, and all of them once the file has
    /// outgrown their size (`exp`: [`Self::fragment_exp`]).
    fn written_again(extents: &[(u64, Vec<u8>)], (now, exp): (u8, u8), len: u64) -> u64 {
        if now > 0 && now != exp {
            return len;
        }
        let (mut bytes, mut next) = (0, 0);
        for (offset, data) in extents.iter().filter(|(_, data)| !data.is_empty()) {
            let (first, end) = (offset >> exp, ((offset + data.len() as u64 - 1) >> exp) + 1);
            bytes += (end - first.max(next).min(end)) << exp;
            next = end;
        }
        bytes
    }

    /// Once files are removed and less than an eighth is free, releases the
    /// content of removed files until it is a quarter: `df`, and programs that
    /// look before they write, see the room the removal made.  Old versions
    /// go only when a change needs the room.
    fn release_removed(&self) -> Result<(), FsError> {
        if !self.room.lock().removed {
            return Ok(());
        }
        let mut engine = self.engine.write();
        self.room.lock().removed = false;
        let (used, free, held) = Self::space(&engine)?;
        let (total, free) = (used + free + held, free + held);
        if free < total / 8 {
            self.commit_behind(&mut engine)?;
            self.make_room(&mut engine, total / 4 - free, RoomOptions::default())?;
        }
        Ok(())
    }

    /// Bytes old versions take.
    fn old_versions(engine: &Engine) -> u64 {
        let s = sfs_core::inspect::space_stats(engine);
        s.evicted_bytes.saturating_sub(s.reusable_tail_bytes)
    }

    /// Drops the old versions the retention strategy keeps no longer at `now`,
    /// once this mount has changed something and then every hour, when many came
    /// since the last time: the next ones take their place.  Before, a container
    /// grew with every write for as long as it was mounted, until the disk was
    /// full.  The strategy may keep all of the last hour, so one more look
    /// follows when no more come.
    fn thin_out(&self, now: i64) -> Result<(), FsError> {
        let last = *self.thinned.lock();
        if last.at.is_some_and(|at| at.elapsed() < THIN_OUT) || self.write_gen.load(Ordering::Relaxed) == 0 {
            return Ok(());
        }
        let mut engine = self.engine.write();
        let grown = Self::old_versions(&engine) >= last.held + (last.held / 8).max(THIN_OUT_FROM);
        // Also after an error: not again at once.
        *self.thinned.lock() = Thinned { at: Some(Instant::now()), grown, ..last };
        if grown || last.grown {
            self.commit_behind(&mut engine)?;
            self.settle_log(&mut engine)?;
            engine.evict(now).map_err(FsError::from)?;
            self.thinned.lock().held = Self::old_versions(&engine);
        }
        Ok(())
    }

    /// Test hook: the next look at the old versions, as if it were `hours`
    /// later.
    #[doc(hidden)]
    pub fn debug_thin_out(&self, hours: i64) -> Result<(), FsError> {
        self.thinned.lock().at = None;
        self.thin_out(Self::now().0 + hours * 3600)
    }

    /// Gives back the space nothing needs any more ([`Engine::gc`] with its
    /// defaults).  Holds the engine for the whole run: call it before the
    /// adapter is mounted.
    pub fn gc(&self) -> Result<sfs_core::version::store::GcReport, FsError> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        self.engine.write().gc(now, &Default::default()).map_err(FsError::from)
    }

    /// Creates the directories that containers from before v14 only have as
    /// part of a path ([`Engine::ensure_parent_dirs`]).  For a mount that may
    /// write; a read-only one shows them without creating them.
    ///
    /// Stores what a mount that crashed left in the write-ahead log first; the
    /// files it belongs to were changed now, as far as anybody can tell.
    pub fn ensure_parent_dirs(&self) -> Result<(), FsError> {
        let mut engine = self.engine.write();
        if engine.wal_mode_active() {
            let times = engine.pending_async_units().into_iter().map(|uuid| (uuid, Self::now())).collect();
            *self.logged.lock() = Logged { since: Some(Instant::now()), times, ..Logged::default() };
            match self.settle_log(&mut engine).and_then(|()| engine.disable_wal().map_err(FsError::from)) {
                // It stays in the log, where every read finds it, until there is
                // room.
                Ok(()) | Err(FsError::NoSpace) => {}
                Err(e) => {
                    return Err(FsError::Io(format!(
                        "the write-ahead log of the last mount cannot be stored in the files: {e}; \
                         a read-only mount shows what is in it, and `sfs salvage` copies what reads"
                    )))
                }
            }
        }
        engine.ensure_parent_dirs().map(|_| ()).map_err(FsError::from)
    }

    // ── Write-coalescing ──────────────────────────────────────────────────────

    /// Account one staged mutating op against the commit window and commit the
    /// open batch if the window (op count or elapsed time) is reached.  Call
    /// while holding the `engine` lock, AFTER the mutation staged successfully.
    fn note_write(&self, engine: &mut Engine) -> Result<(), FsError> {
        // Any engine mutation invalidates every handle's read-ahead buffer.
        self.write_gen.fetch_add(1, Ordering::Relaxed);
        let commit_now = {
            let mut b = self.batch.lock();
            b.ops += 1;
            let opened = *b.since.get_or_insert_with(Instant::now);
            let due = b.ops >= COMMIT_MAX_OPS || opened.elapsed() >= COMMIT_WINDOW;
            if due {
                b.ops = 0;
                b.since = None;
            }
            due
        };
        if commit_now {
            engine.commit_batch().map_err(FsError::from)?;
        }
        Ok(())
    }

    /// Force-commit the open batch NOW (durability point: `fsync`, unmount).
    fn commit_now(&self) -> Result<(), FsError> {
        self.commit(&mut self.engine.write())
    }

    fn commit(&self, engine: &mut Engine) -> Result<(), FsError> {
        engine.commit_batch().map_err(FsError::from)?;
        *self.batch.lock() = BatchWindow::default();
        Ok(())
    }

    /// [`Self::commit`] in the background: the next `fsync` reports a failure.
    fn commit_behind(&self, engine: &mut Engine) -> Result<(), FsError> {
        self.commit(engine).inspect_err(|e| {
            eprintln!("sfs: commit failed, changes since the last commit are lost: {e}");
            *self.lost.lock() = Some(e.to_string());
        })
    }

    /// Puts the buffered writes of `file` into the write-ahead log, where
    /// storing them would store much more.  Durable when it returns `true`; with
    /// `false` everything is as before.
    fn log_out(&self, file: &OpenFile) -> Result<bool, FsError> {
        let small = |cache: &WbCache| cache.is_dirty() && cache.dirty_bytes() <= LOG_MAX;
        if !small(&file.cache.read()) || self.is_removed(file.ino) {
            return Ok(false);
        }
        let mut cache = file.cache.write();
        let mut engine = self.engine.write();
        if !small(&cache) || engine.backend().path().is_none() {
            return Ok(false);
        }
        let path = self.path_of(file.ino)?;
        let stored = engine.unit_summary(&path).map_err(FsError::from)?.size;
        let len = cache.len().max(stored);
        let exp = Self::fragment_exp(&engine, &path, stored, len)?;
        let extents = cache.take_dirty_ranges().unwrap_or_default();
        let bytes = Self::written_again(&extents, exp, len);
        let logged = (|| {
            let dirty: u64 = extents.iter().map(|(_, data)| data.len() as u64).sum();
            if extents.len() > LOG_PIECES || bytes < LOG_MIN_STORED.max(LOG_GAIN * dirty) {
                return Ok(false);
            }
            // The file, or its name, may be in the open batch.
            self.commit(&mut engine)?;
            let uuid = engine.uuid_for_path(&path).map_err(FsError::from)?;
            let borrowed: Vec<(u64, &[u8])> = extents.iter().map(|(offset, data)| (*offset, data.as_slice())).collect();
            // Larger fragments need all of the old content, and that once.
            if exp.0 > 0 && exp.0 != exp.1 || !self.opens(&engine, &path, uuid, &borrowed, exp.1, stored) {
                return Ok(false);
            }
            let region = if engine.wal_mode_active() { 0 } else { LOG_ROOM };
            if self.fits(&mut engine, bytes + region, bytes, true)? != Fits::All {
                return Ok(false);
            }
            self.date_content(&mut engine, &path)?;
            engine.enable_wal().map_err(FsError::from)?;
            // Before the engine empties a full log itself: with the times.
            if engine.async_room() < dirty + extents.len() as u64 * Engine::ASYNC_WRITE_COST {
                self.settle_log(&mut engine)?;
            }
            if let Err(e) = engine.write_async_extents(&path, &borrowed) {
                // What could not be taken back from the log would come back
                // over later changes with the next open.  An empty log has
                // nothing of it.
                self.logged.lock().since.get_or_insert_with(Instant::now);
                self.settle_log(&mut engine).map_err(|_| FsError::from(e))?;
                return Ok(false);
            }
            let mut logged = self.logged.lock();
            logged.since.get_or_insert_with(Instant::now);
            logged.times.extend(cache.written().map(|at| (uuid, at)));
            let new = Self::fragments(&borrowed, exp.1).filter(|&f| logged.fragments.insert((uuid, f)));
            logged.bytes += (new.count() as u64) << exp.1;
            Ok(true)
        })();
        match logged {
            Ok(true) => {
                cache.set_written(None);
                self.write_gen.fetch_add(1, Ordering::Relaxed);
            }
            _ => extents.iter().for_each(|(offset, data)| cache.write(*offset, data)),
        }
        match logged {
            // Without the log then, which also needs less room.
            Err(FsError::NoSpace) => Ok(false),
            logged => logged,
        }
    }

    /// Whether the old content opens in the fragments of `1 << exp` bytes that
    /// `extents` reach, and in the last one, which changes with the length: what
    /// is in the log could not go to the file otherwise, nor could anything after
    /// it.  Looks at each fragment once.
    fn opens(&self, engine: &Engine, path: &str, uuid: Uuid, extents: &[(u64, &[u8])], exp: u8, stored: u64) -> bool {
        let mut opened = self.opened.lock();
        let last = stored.checked_sub(1).map(|at| at >> exp);
        Self::fragments(extents, exp).filter(|f| f << exp < stored).chain(last).all(|f| {
            let yes = opened.contains(&(uuid, exp, f)) || engine.read_at(path, f << exp, 1).is_ok();
            if yes {
                opened.insert((uuid, exp, f));
            }
            yes
        })
    }

    /// Test hook: what is in the write-ahead log is older by `by`.
    #[doc(hidden)]
    pub fn debug_age_log(&self, by: Duration) {
        let mut logged = self.logged.lock();
        logged.since = logged.since.map(|since| since.checked_sub(by).expect("the clock reaches back that far"));
    }

    /// Stores what is in the write-ahead log in the files, with the times of the
    /// writes.  After an error it is still there.
    fn settle_log(&self, engine: &mut Engine) -> Result<(), FsError> {
        let logged = self.logged.lock().clone();
        if logged.since.is_none() {
            return Ok(());
        }
        for uuid in logged.times.keys() {
            // Another change of the metadata may have stored the time; a file
            // without a name has nobody who asks for it.
            if let Some(path) = engine.path_of_unit(uuid).map_err(FsError::from)? {
                engine.begin_batch();
                self.change_attr(engine, &path, false, |_, _| ())?;
            }
        }
        self.commit(engine)?;
        engine.checkpoint().map_err(FsError::from)?;
        self.write_gen.fetch_add(1, Ordering::Relaxed);
        *self.logged.lock() = Logged::default();
        Ok(())
    }

    /// Hands buffered writes that are older than `DIRTY_EXPIRE` to the
    /// engine and commits a batch older than its window.  [`WriteBack`] calls
    /// this every second.  Before, only the next change committed the batch,
    /// so the last changes before a pause stayed unsaved however long it was.
    pub fn write_back(&self) {
        let files: Vec<_> = self.open.lock().files.values().map(|(f, _)| Arc::clone(f)).collect();
        let old = |t: Option<Instant>, max| t.is_some_and(|t| t.elapsed() >= max);
        for file in files {
            if old(file.cache.read().dirty_since(), DIRTY_EXPIRE) {
                if let Err(e) = self.write_out(&file) {
                    // The data stay buffered; the next flush reports the error.
                    eprintln!("sfs: writing back inode {}: {e}", file.ino);
                }
            }
        }
        let since = self.batch.lock().since;
        if old(since, COMMIT_WINDOW) {
            // Reported there.
            let _ = self.commit_behind(&mut self.engine.write());
        }
        let since = self.logged.lock().since;
        if old(since, LOG_WINDOW) {
            if let Err(e) = self.settle_log(&mut self.engine.write()) {
                // It stays in the log, and is tried again in a second.
                eprintln!("sfs: the write-ahead log does not go to the files: {e}");
            }
        }
        if let Err(e) = self.release_removed() {
            eprintln!("sfs: the content of removed files cannot be released: {e}");
        }
        if let Err(e) = self.thin_out(Self::now().0) {
            eprintln!("sfs: old versions cannot be thinned out: {e}");
        }
    }

    /// How long [`Self::write_back`] can wait: until the open batch is due.
    fn until_commit(&self) -> Duration {
        let age = self.batch.lock().since.map(|t| t.elapsed());
        // One that is overdue could not be committed: not again at once.
        age.and_then(|age| COMMIT_WINDOW.checked_sub(age)).unwrap_or(COMMIT_WINDOW)
    }

    // ── Path helpers ──────────────────────────────────────────────────────────

    /// The current path of `ino`, `NotFound` for an unknown inode.  Valid while
    /// the caller holds the engine lock.
    fn path_of(&self, ino: u64) -> Result<String, FsError> {
        self.names.lock().paths.get(&ino).cloned().ok_or(FsError::NotFound)
    }

    fn handle(&self, fh: u64) -> Result<Handle, FsError> {
        self.open.lock().handles.get(&fh).cloned().ok_or(FsError::NotFound)
    }

    fn open_file(&self, ino: u64) -> Option<Arc<OpenFile>> {
        self.open.lock().files.get(&ino).map(|(f, _)| Arc::clone(f))
    }

    /// Whether the last name of `ino` is removed.
    fn is_removed(&self, ino: u64) -> bool {
        self.path_of(ino).is_ok_and(|p| p.starts_with(REMOVED_PREFIX))
    }

    /// `uuid` lost a name: its inode gets another path, the tombstone key
    /// while the file is open, or goes.  The caller holds the engine for
    /// writing.  Before, the inode went with the path that was used last: an
    /// open file could no longer be read, nor one with another name.
    fn name_removed(&self, engine: &Engine, uuid: &Uuid) -> Result<(), FsError> {
        let left = engine.path_of_unit(uuid).map_err(FsError::from)?;
        let mut names = self.names.lock();
        let Some(ino) = names.inodes.ino_of(uuid) else {
            return Ok(());
        };
        match left {
            Some(path) => {
                names.paths.insert(ino, path);
            }
            None if self.open.lock().files.contains_key(&ino) => {
                names.paths.insert(ino, removed_key(uuid));
            }
            None => names.forget(ino),
        }
        let mut room = self.room.lock();
        (room.removed, room.nothing_left) = (true, None);
        Ok(())
    }

    /// Whether there are entries below `path`.
    fn has_entries(engine: &Engine, path: &str) -> Result<bool, FsError> {
        Ok(!engine.list_dir(&Self::to_dir_prefix(path)).map_err(FsError::from)?.is_empty())
    }

    /// Build the child path from a parent path and a child name.
    ///
    /// - Parent `/`  + name `foo` → `/foo`
    /// - Parent `/a` + name `b`   → `/a/b`
    pub fn join_path(parent: &str, name: &str) -> String {
        if parent == "/" {
            format!("/{name}")
        } else {
            format!("{parent}/{name}")
        }
    }

    /// Normalise a path to a `list_dir` prefix (trailing `/`).
    ///
    /// The Engine's `list_dir` requires a trailing `/` to bound the prefix scan.
    /// Root is already `"/"`.  Other paths get a `/` appended.
    pub fn to_dir_prefix(path: &str) -> String {
        if path == "/" {
            "/".to_string()
        } else {
            format!("{path}/")
        }
    }

    // ── Unit-record helpers ───────────────────────────────────────────────────

    /// Read the `UnitRecord` for `path` using the Engine's cipher-aware decryption.
    ///
    /// Uses `Engine::read_record_at` so that v3 GCM-encrypted records are
    /// transparently decrypted.  Do NOT use raw backend reads at `addr + 4`
    /// for unit records — that breaks for any cipher other than CIPHER_NONE.
    fn read_unit_record_for_path(
        engine: &Engine,
        path: &str,
    ) -> Result<UnitRecord, FsError> {
        let addr = engine.head_record_addr(path)?;
        engine.read_record_at(addr).map_err(|e| FsError::Io(e.to_string()))
    }

    /// The key of the unit that holds the metadata of `path`.
    fn unit_key(path: &str) -> &str {
        if path == "/" { ROOT_DIR_KEY } else { path }
    }

    /// Starts a batch that adds or removes names in the directories `parents`.
    /// The unit of the root is created with the first change below it.
    fn begin_names(engine: &mut Engine, parents: &[&str]) -> Result<(), FsError> {
        engine.begin_batch();
        if parents.contains(&"/") {
            engine.ensure_root_dir().map_err(FsError::from)?;
        }
        Ok(())
    }

    /// Before this mount changes `path` for the first time: its last change so far
    /// says how old the content is, which retention wants to know.
    fn date_content(&self, engine: &mut Engine, path: &str) -> Result<(), FsError> {
        let key = Self::unit_key(path);
        if engine.content_dated(key).map_err(FsError::from)? {
            return Ok(());
        }
        let changed = self.attr_for_path(engine, path)?.ctime;
        engine.date_content(key, Some(changed).filter(|&at| at > 0)).map_err(FsError::from)
    }

    /// Starts a batch that changes the metadata of `path`; `Unsupported` for
    /// the root when this replica cannot create its unit (it cannot sign).
    fn begin_meta(&self, engine: &mut Engine, path: &str) -> Result<(), FsError> {
        engine.begin_batch();
        self.date_content(engine, path)?;
        match path == "/" && !engine.ensure_root_dir().map_err(FsError::from)? {
            true => Err(FsError::Unsupported),
            false => Ok(()),
        }
    }

    /// `attr`, for a directory with the time of the last change of its entries
    /// if that is newer than its last change of metadata.
    fn with_entry_times(engine: &Engine, path: &str, rec: &UnitRecord, mut attr: FsAttr) -> FsAttr {
        let changed = engine.entries_changed(Self::unit_key(path), rec);
        if let (FileKind::Dir, Some(at)) = (attr.kind, changed.filter(|&at| at > (attr.ctime, attr.ctime_nsec))) {
            (attr.mtime, attr.mtime_nsec) = at;
            (attr.ctime, attr.ctime_nsec) = at;
        }
        attr
    }

    /// Build an `FsAttr` for `path`.  The root of a container without
    /// [`ROOT_DIR_KEY`] and directories without metadata belong to the default
    /// user.
    fn attr_for_path(&self, engine: &Engine, path: &str) -> Result<FsAttr, FsError> {
        let key = Self::unit_key(path);
        let rec = match Self::read_unit_record_for_path(engine, key) {
            Err(FsError::NotFound) if path == "/" => return Ok(attr_from_unit(None, 0, self.uid, self.gid)),
            rec => rec?,
        };

        // Determine kind from stream presence (not content_size).
        let has_content = rec.streams[StreamKind::Content as usize].is_some();

        // Compute content size from Content stream geometry.
        let content_size = if let Some(sm) = &rec.streams[StreamKind::Content as usize] {
            let n = sm.frags.len();
            if n == 0 {
                0u64
            } else {
                let fragsize = 1u64 << sm.fragsize_exp;
                (n as u64 - 1) * fragsize + sm.last_frag_length as u64
            }
        } else {
            0u64
        };
        // …and of what waits in the write-ahead log.
        let content_size = engine.len_with_async(&rec.uuid, content_size);

        // Read the Meta stream bytes, if present.
        let attr = if let Some(meta_sm) = &rec.streams[StreamKind::Meta as usize] {
            if meta_sm.frags.is_empty() {
                attr_from_unit_kind(has_content, None, content_size, self.uid, self.gid)
            } else {
                // Read via Engine::read_meta — the ONLY supported meta read path
                // (sealed containers store nonce‖ct‖tag, not raw bytes).
                match engine.read_meta(key).map_err(|e| FsError::Io(e.to_string()))? {
                    Some(meta_buf) => {
                        attr_from_unit(Some(&meta_buf), content_size, self.uid, self.gid)
                    }
                    None => attr_from_unit_kind(has_content, None, content_size, self.uid, self.gid),
                }
            }
        } else {
            // No Meta stream → synthesise defaults, kind from stream presence.
            attr_from_unit_kind(has_content, None, content_size, self.uid, self.gid)
        };
        // The record knows its names, so hard links are counted.  The
        // subdirectories of a directory are not: 1 says so (as btrfs does),
        // while 2 told programs that there are none.
        let nlink = match &rec.binding {
            _ if attr.kind == FileKind::Dir => 1,
            Some(b) => b.names.len() as u32,
            None => attr.nlink,
        };
        let mut attr = FsAttr { nlink, ..attr };
        if let Some(&at) = self.logged.lock().times.get(&rec.uuid) {
            (attr.mtime, attr.mtime_nsec) = at;
            (attr.ctime, attr.ctime_nsec) = at;
        }
        Ok(Self::with_entry_times(engine, path, &rec, attr))
    }

    /// Changes the metadata of `path` by `f`; symlink target and extended
    /// attributes stay.  Before, every chmod, chown and utimes removed the
    /// extended attributes and with them the ACLs.  Bytes that are no
    /// attributes (another program stored them) are replaced if `replace`,
    /// else they stay.
    fn change_attr(
        &self,
        engine: &mut Engine,
        path: &str,
        replace: bool,
        f: impl FnOnce(&mut FsAttr, &mut BTreeMap<String, Vec<u8>>),
    ) -> Result<(), FsError> {
        let key = Self::unit_key(path);
        let stored = engine.read_meta(key).map_err(FsError::from)?.unwrap_or_default();
        let (symlink, mut xattrs) = match decode_meta_xattrs(&stored) {
            Ok((_, symlink, xattrs)) => (symlink, xattrs),
            Err(_) if replace || stored.is_empty() => Default::default(),
            Err(_) => return Ok(()),
        };
        let mut attr = self.attr_for_path(engine, path)?;
        f(&mut attr, &mut xattrs);
        engine.write_meta(key, &encode_meta_xattrs(&attr, symlink.as_deref(), &xattrs)).map_err(FsError::from)?;
        // The time of a write in the log is among them now.
        if self.logged.lock().since.is_some() {
            let uuid = engine.uuid_for_path(key).map_err(FsError::from)?;
            self.logged.lock().times.remove(&uuid);
        }
        Ok(())
    }

    /// The current time as Unix seconds and nanoseconds (0 before 1970).
    fn now() -> (i64, u32) {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| (d.as_secs() as i64, d.subsec_nanos()))
            .unwrap_or_default()
    }

    /// The inode of a directory that is only part of a path (containers from
    /// before v14).
    fn ino_without_unit(&self, path: String) -> u64 {
        let mut names = self.names.lock();
        let known = names.paths.iter().find(|(_, p)| **p == path).map(|(ino, _)| *ino);
        known.unwrap_or_else(|| {
            let ino = self.next_dir_ino.fetch_add(1, Ordering::Relaxed);
            names.paths.insert(ino, path);
            ino
        })
    }

    // ── Public FS operations ──────────────────────────────────────────────────

    /// Resolve `(parent_ino, name)` to an `(ino, FsAttr)` pair.
    pub fn lookup(&self, parent_ino: u64, name: &str) -> Result<LookupReply, FsError> {
        let ino = {
            let engine = self.engine.read();
            let path = Self::join_path(&self.path_of(parent_ino)?, name);
            match engine.uuid_for_path(&path) {
                Ok(uuid) => self.names.lock().assign(uuid, path),
                Err(sfs_core::Error::NotFound(_)) if Self::has_entries(&engine, &path)? => {
                    self.ino_without_unit(path)
                }
                Err(e) => return Err(e.into()),
            }
        };
        Ok(LookupReply { ino, attr: self.getattr(ino)? })
    }

    /// Return the attributes for `ino`.
    ///
    /// Size and
    /// `mtime` of an open file include the writes that are still buffered.
    /// Before, they did not: a `utimes` between write and close (`cp -a`)
    /// reported size 0, and for the second the kernel keeps that, the file
    /// read as empty.
    pub fn getattr(&self, ino: u64) -> Result<FsAttr, FsError> {
        let file = self.open_file(ino);
        let cache = file.as_ref().map(|f| f.cache.read());
        let engine = self.engine.read();
        let path = self.path_of(ino)?;
        let mut attr = match self.attr_for_path(&engine, &path) {
            Err(FsError::NotFound) if Self::has_entries(&engine, &path)? => {
                attr_from_unit(None, 0, self.uid, self.gid)
            }
            attr => attr?,
        };
        if let Some(cache) = cache.filter(|c| c.is_dirty()) {
            attr.size = cache.len();
            attr.blocks = blocks_for_size(attr.size);
            if let Some((secs, nsec)) = cache.written() {
                (attr.mtime, attr.mtime_nsec) = (secs, nsec);
                (attr.ctime, attr.ctime_nsec) = (secs, nsec);
            }
        }
        Ok(attr)
    }

    /// The value of the synthetic `user.sfs.conflict` xattr for `ino`, or `None`
    /// when the unit has no unresolved concurrent strains (§5).
    ///
    /// A strain-split (two replicas concurrently editing the same fragment) is
    /// otherwise **invisible** in the mount — the user reads only the primary
    /// strain with no hint that a conflict exists.  This surfaces it: the FUSE
    /// `getxattr`/`listxattr` handlers expose `user.sfs.conflict` on exactly the
    /// units where [`Engine::has_conflict`] is true, and its value is a
    /// human-readable summary of the strains (count + per-strain size).  When the
    /// core later attaches a `message` to each strain, it is appended here.
    pub fn conflict_marker(&self, ino: u64) -> Result<Option<Vec<u8>>, FsError> {
        use std::fmt::Write as _;
        if ino == InodeTable::ROOT_INO {
            return Ok(None);
        }
        let engine = self.engine.read();
        let path = self.path_of(ino)?;
        let key = path.as_bytes();
        // Directories / units with no content stream, and unregistered paths,
        // are never "conflicted": treat any such signal as "no marker".
        if !engine.has_conflict(key).unwrap_or(false) {
            return Ok(None);
        }
        let strains = engine.unit_strains(key).map_err(FsError::from)?;
        let mut msg = format!(
            "unresolved concurrent conflict: {} strains (primary is served; \
             resolve with the conflict API)\n",
            strains.len()
        );
        for (i, s) in strains.iter().enumerate() {
            let role = if i == 0 { "primary" } else { "concurrent" };
            let _ = writeln!(msg, "  strain[{i}] {role}: {} bytes", s.size);
        }
        Ok(Some(msg.into_bytes()))
    }

    // ── D3: user extended attributes ──────────────────────────────────────────
    //
    // xattrs live in the v3 ATTR record inside the unit's Meta stream (see
    // `crate::attr`).  Each mutating op reads the current meta, decodes the
    // (attr, symlink, xattr-map), applies the change, re-encodes (v3 when any
    // xattr remains, else byte-identical v2), and writes it back through the
    // engine's meta path.  The `user.`, `security.` and `trusted.` namespaces
    // are stored opaquely and round-trip; the two POSIX ACLs of `system.` are
    // tied to the permission bits (see `crate::acl`).

    /// Read a unit's current `(FsAttr, symlink_target, xattr-map)` from its Meta
    /// stream.  A unit with no readable meta yields synthesised attrs and an
    /// empty xattr map, so a first `set_xattr` on a bare unit still works.
    #[allow(clippy::type_complexity)]
    fn load_meta_xattrs(
        &self,
        engine: &Engine,
        path: &str,
    ) -> Result<(FsAttr, Option<String>, BTreeMap<String, Vec<u8>>), FsError> {
        let attr = self.attr_for_path(engine, path)?;
        let stored = match engine.read_meta(Self::unit_key(path)) {
            Err(sfs_core::Error::NotFound(_)) if path == "/" => None,
            stored => stored.map_err(|e| FsError::Io(e.to_string()))?,
        };
        match stored {
            Some(buf) if !buf.is_empty() => {
                let (_, symlink, xattrs) = decode_meta_xattrs(&buf).map_err(FsError::from)?;
                Ok((attr, symlink, xattrs))
            }
            // No metadata: no symlink target and no extended attributes.
            _ => Ok((attr, None, BTreeMap::new())),
        }
    }

    /// Re-encode `(attr, symlink, xattrs)` and persist it as the unit's Meta
    /// stream, staged in the open write batch.
    fn store_meta_xattrs(
        &self,
        engine: &mut Engine,
        path: &str,
        attr: &FsAttr,
        symlink: Option<&str>,
        xattrs: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(), FsError> {
        let meta_bytes = encode_meta_xattrs(attr, symlink, xattrs);
        self.room_for(engine, meta_bytes.len() as u64)?;
        self.begin_meta(engine, path)?;
        engine.write_meta(Self::unit_key(path), &meta_bytes).map_err(FsError::from)?;
        self.note_write(engine)
    }

    /// Validate an xattr name for a mutating op.
    ///
    /// `user.`, `security.` and `trusted.` are stored opaquely (the FS is not
    /// the interpreter — LSMs / capabilities own their semantics; VFS enforces
    /// the access checks, e.g. CAP_SYS_ADMIN for `trusted.`, before this).
    /// Of `system.` there are the two POSIX ACLs only (see [`crate::acl`]).
    fn check_xattr_name(name: &str) -> Result<(), FsError> {
        if name.starts_with("user.")
            || name.starts_with("security.")
            || name.starts_with("trusted.")
            // The value the sfs kernel driver stores and reads as well.
            || name == acl::ACCESS
            || name == acl::DEFAULT
        {
            Ok(())
        } else {
            Err(FsError::Unsupported)
        }
    }

    /// Get the value of extended attribute `name` on `ino`.
    ///
    /// Returns `Err(NoXattr)` if the attribute is not set.  The synthetic
    /// `user.sfs.conflict` attribute is served separately by the FUSE layer via
    /// [`conflict_marker`](Self::conflict_marker); this reads only stored xattrs.
    pub fn get_xattr(&self, ino: u64, name: &str) -> Result<Vec<u8>, FsError> {
        let engine = self.engine.read();
        let path = self.path_of(ino)?;
        let (_attr, _symlink, xattrs) = self.load_meta_xattrs(&engine, &path)?;
        xattrs.get(name).cloned().ok_or(FsError::NoXattr)
    }

    /// List the names of all stored extended attributes on `ino` (sorted).
    pub fn list_xattrs(&self, ino: u64) -> Result<Vec<String>, FsError> {
        let engine = self.engine.read();
        let path = self.path_of(ino)?;
        let (_attr, _symlink, xattrs) = self.load_meta_xattrs(&engine, &path)?;
        Ok(xattrs.into_keys().collect())
    }

    /// Set (create or replace) extended attribute `name` = `value` on `ino`.
    ///
    /// Rejects a non-`user.` namespace (`Unsupported`) and enforces the total
    /// xattr-size ceiling ([`MAX_XATTR_TOTAL`]) → `TooBig`.
    ///
    /// An access ACL sets the permission bits as well; one that says no more
    /// than these is not stored.  A value that is no ACL is `Unsupported`.
    pub fn set_xattr(&self, ino: u64, name: &str, value: &[u8]) -> Result<(), FsError> {
        self.set_xattr_as(ino, name, value, |_| true)
    }

    /// [`Self::set_xattr`] by a caller that may give files setgid for the
    /// groups `may_setgid` accepts: as with chmod, an access ACL set by
    /// another one takes the bit from the file.
    pub fn set_xattr_as(
        &self,
        ino: u64,
        name: &str,
        value: &[u8],
        may_setgid: impl FnOnce(u32) -> bool,
    ) -> Result<(), FsError> {
        Self::check_xattr_name(name)?;
        let mut engine = self.engine.write();
        let path = self.path_of(ino)?;
        let (mut attr, symlink, mut xattrs) = self.load_meta_xattrs(&engine, &path)?;
        xattrs.insert(name.to_string(), value.to_vec());
        (attr.ctime, attr.ctime_nsec) = Self::now();
        if name == acl::ACCESS || name == acl::DEFAULT {
            let acl = Acl::parse(value).ok_or(FsError::Unsupported)?;
            if name == acl::ACCESS {
                attr.mode = acl.mode(attr.mode);
                if attr.mode & 0o2000 != 0 && !may_setgid(attr.gid) {
                    attr.mode &= !0o2000;
                }
                if acl.is_minimal() {
                    xattrs.remove(name);
                }
            }
        }

        // Enforce the total on-disk xattr size ceiling (sum of name+value bytes).
        let total: usize = xattrs.iter().map(|(n, v)| n.len() + v.len()).sum();
        if total > MAX_XATTR_TOTAL {
            return Err(FsError::TooBig);
        }

        self.store_meta_xattrs(&mut engine, &path, &attr, symlink.as_deref(), &xattrs)
    }

    /// Remove extended attribute `name` from `ino`.  `Err(NoXattr)` if absent.
    pub fn remove_xattr(&self, ino: u64, name: &str) -> Result<(), FsError> {
        Self::check_xattr_name(name)?;
        let mut engine = self.engine.write();
        let path = self.path_of(ino)?;
        let (mut attr, symlink, mut xattrs) = self.load_meta_xattrs(&engine, &path)?;
        if xattrs.remove(name).is_none() {
            return Err(FsError::NoXattr);
        }
        (attr.ctime, attr.ctime_nsec) = Self::now();
        self.store_meta_xattrs(&mut engine, &path, &attr, symlink.as_deref(), &xattrs)
    }

    /// List the immediate children of `ino`.
    pub fn readdir(&self, ino: u64) -> Result<Vec<DirItem>, FsError> {
        let engine = self.engine.read();
        let path = self.path_of(ino)?;
        let entries = engine.list_dir(&Self::to_dir_prefix(&path)).map_err(FsError::from)?;

        let mut items = Vec::with_capacity(entries.len());
        for entry in entries {
            let child_path = Self::join_path(&path, &entry.name);
            let child_ino = match entry.uuid {
                Some(uuid) => self.names.lock().assign(uuid, child_path.clone()),
                None => self.ino_without_unit(child_path.clone()),
            };
            let kind = if entry.is_dir {
                FileKind::Dir
            } else {
                // Before, a symlink was listed as a file: `find -type l` and
                // every tool that trusts the listing did not see it.
                let known = self.names.lock().symlinks.get(&child_ino).copied();
                let symlink = known.unwrap_or_else(|| {
                    let symlink = matches!(
                        self.attr_for_path(&engine, &child_path),
                        Ok(FsAttr { kind: FileKind::Symlink, .. })
                    );
                    self.names.lock().symlinks.insert(child_ino, symlink);
                    symlink
                });
                if symlink { FileKind::Symlink } else { FileKind::File }
            };
            items.push(DirItem { name: entry.name, ino: child_ino, kind });
        }
        Ok(items)
    }

    /// Open `ino` for reading/writing.
    ///
    /// Returns a file-handle ID (`fh`).  Content is not read here;
    /// `read_through` fetches it when needed.
    ///
    /// Named `open_fh` to avoid collision with `FsAdapter::open(container, …)`.
    pub fn open_fh(&self, ino: u64, _read: bool, _write: bool) -> Result<u64, FsError> {
        let fh = self.next_fh.fetch_add(1, Ordering::Relaxed);
        // `name_removed` needs the engine for writing: the file keeps its path
        // until the handle is in the table.
        let engine = self.engine.read();
        let path = self.path_of(ino)?;
        let size = self.attr_for_path(&engine, &path)?.size;
        let names = self.names.lock();
        if !names.paths.contains_key(&ino) {
            return Err(FsError::NotFound); // the last handle of a removed file just closed
        }
        let mut open = self.open.lock();
        let entry = open.files.entry(ino).or_insert_with(|| {
            (Arc::new(OpenFile { ino, cache: RwLock::new(WbCache::new(size)) }), 0)
        });
        entry.1 += 1;
        let file = Arc::clone(&entry.0);
        open.handles.insert(fh, Handle { file, read: Arc::default() });
        Ok(fh)
    }

    /// Buffer a write at `(fh, offset, data)`; the engine gets it with the next
    /// flush, or now when `DIRTY_MAX` is reached.
    ///
    /// Returns the number of bytes written (always `data.len()` on success).
    pub fn write(&self, fh: u64, offset: u64, data: &[u8]) -> Result<u32, FsError> {
        // Here and not when the cache is written out: nobody hears of it then.
        if offset.saturating_add(data.len() as u64) > sfs_core::version::store::MAX_UNIT_SIZE {
            return Err(FsError::FileTooLarge);
        }
        let file = self.handle(fh)?.file;
        let full = {
            let mut cache = file.cache.write();
            cache.write(offset, data);
            cache.set_written(Some(Self::now()));
            cache.dirty_bytes() >= DIRTY_MAX
        };
        if full {
            self.write_out(&file)?;
        }
        Ok(data.len() as u32)
    }

    /// Read up to `size` bytes from the merged (dirty ↔ engine) view of the
    /// open handle, WITHOUT flushing to the engine.
    ///
    /// Dirty ranges are served from the write-back cache.  Gaps (bytes not yet
    /// written) are fetched lazily from the engine.  This satisfies
    /// read-after-write consistency within a single open handle.
    pub fn read_through(&self, fh: u64, offset: u64, size: u32) -> Result<Vec<u8>, FsError> {
        let t0 = if self.stats_on { Some(Instant::now()) } else { None };
        // Only this handle is serialized during the read; others go on.
        let handle = self.handle(fh)?;

        // On a sequential committed-base miss, fetch a large window in ONE
        // engine.read_at so the next FUSE reads are served from memory.  Random
        // access fetches only the requested range.
        const READAHEAD: u64 = 4 << 20; // 4 MiB

        let cur_gen = self.write_gen.load(Ordering::Relaxed);
        let use_ra = self.use_readahead;
        let mut state = handle.read.lock();
        let ReadState { readahead, seq_next } = &mut *state;
        let seq_prev = *seq_next;   // copy: the closure borrows `readahead`, not this
        let cache = handle.file.cache.read();
        let engine = self.engine.read();
        let path = self.path_of(handle.file.ino)?;
        if let Some(t0) = t0 {
            self.st_ns_lock
                .fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
        let result = cache.read_through(offset, size, |base_off, base_len| -> Result<Vec<u8>, FsError> {
            if !use_ra {
                let te = if self.stats_on { Some(Instant::now()) } else { None };
                let r = engine
                    .read_at(&path, base_off, base_len)
                    .map_err(FsError::from)?;
                if let Some(te) = te {
                    self.st_ns_engine
                        .fetch_add(te.elapsed().as_nanos() as u64, Ordering::Relaxed);
                }
                return Ok(r);
            }
            // Serve from the buffer when still valid and covering the window.
            if let Some(ra) = readahead.as_ref() {
                let end = base_off + base_len as u64;
                if ra.gen == cur_gen
                    && base_off >= ra.start
                    && end <= ra.start + ra.data.len() as u64
                {
                    let s = (base_off - ra.start) as usize;
                    self.st_ra_hit.fetch_add(1, Ordering::Relaxed);
                    return Ok(ra.data[s..s + base_len].to_vec());
                }
            }
            // Miss: prefetch a big window ONLY on sequential continuation
            // (base_off == seq_prev, the end of the last served read).  A random
            // jump reads just what was asked, so scattered small reads never drag
            // in a 4-MiB window per access (which thrashes / OOMs).
            self.st_ra_miss.fetch_add(1, Ordering::Relaxed);
            let seq = base_off == seq_prev;
            let want = if seq { (base_len as u64).max(READAHEAD) as usize } else { base_len };
            let te = if self.stats_on { Some(Instant::now()) } else { None };
            // What nobody asked for yet may not open.
            let big = engine
                .read_at(&path, base_off, want)
                .or_else(|_| engine.read_at(&path, base_off, base_len))
                .map_err(FsError::from)?;
            if let Some(te) = te {
                self.st_ns_engine
                    .fetch_add(te.elapsed().as_nanos() as u64, Ordering::Relaxed);
            }
            let take = base_len.min(big.len());
            let out = big[..take].to_vec();
            // Buffer the surplus only when we actually prefetched one.
            *readahead = if seq && big.len() > base_len {
                Some(ReadAhead { gen: cur_gen, start: base_off, data: big })
            } else {
                None
            };
            Ok(out)
        })?;
        // Advance the sequential cursor to the end of what we just served.
        *seq_next = offset + result.len() as u64;
        if let Some(t0) = t0 {
            self.st_ns_total
                .fetch_add(t0.elapsed().as_nanos() as u64, Ordering::Relaxed);
            self.st_bytes.fetch_add(result.len() as u64, Ordering::Relaxed);
            let n = self.st_reads.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_multiple_of(2048) {
                let ns_t = self.st_ns_total.load(Ordering::Relaxed);
                let ns_e = self.st_ns_engine.load(Ordering::Relaxed);
                let ns_l = self.st_ns_lock.load(Ordering::Relaxed);
                let by = self.st_bytes.load(Ordering::Relaxed);
                eprintln!(
                    "SFS-READ-STATS reads={n} bytes={by} avg_req={} ra_hit={} ra_miss={}                      ms_total={} ms_engine={} ms_lockpath={} ms_serve_assemble={}",
                    by / n,
                    self.st_ra_hit.load(Ordering::Relaxed),
                    self.st_ra_miss.load(Ordering::Relaxed),
                    ns_t / 1_000_000,
                    ns_e / 1_000_000,
                    ns_l / 1_000_000,
                    (ns_t.saturating_sub(ns_e).saturating_sub(ns_l)) / 1_000_000,
                );
            }
        }
        Ok(result)
    }

    /// Hands the buffered writes of the file to the engine (close).
    ///
    /// Only the modified byte ranges are written.  A removed file keeps them
    /// in RAM: it is gone with its last handle.
    pub fn flush(&self, fh: u64) -> Result<(), FsError> {
        let file = self.handle(fh)?.file;
        if self.is_removed(file.ino) {
            return Ok(());
        }
        self.write_out(&file)
    }

    /// Writes the buffered data of `file` to the engine and sets `mtime`.  On
    /// an error they stay buffered, for the next attempt; where the old content
    /// of a fragment does not open, only what was written to that one.
    fn write_out(&self, file: &OpenFile) -> Result<(), FsError> {
        if !file.cache.read().is_dirty() {
            return Ok(());
        }
        let mut cache = file.cache.write();
        let mut engine = self.engine.write();
        let path = self.path_of(file.ino)?;
        let extents = cache.take_dirty_ranges().unwrap_or_default();
        let written = cache.written();
        let stored = engine.unit_summary(&path).map_err(FsError::from)?.size;
        let len = cache.len().max(stored);
        let res = Self::fragment_exp(&engine, &path, stored, len).and_then(|exp| {
            let bytes = Self::written_again(&extents, exp, len);
            let old = bytes.min(stored.next_multiple_of(MAX_FRAGMENT));
            match self.fits(&mut engine, bytes, old, true)? {
                Fits::Nothing => Err(FsError::NoSpace),
                fits => self.replace(&mut engine, fits, bytes, |e| self.write_extents(e, &path, &extents, exp.1, written)),
            }
        });
        let (again, res) = match res {
            Ok(None) => {
                cache.set_written(None);
                return Ok(());
            }
            Ok(Some(rest)) => (rest.extents, rest.why),
            Err(e) => (extents, e),
        };
        again.iter().for_each(|(offset, data)| cache.write(*offset, data));
        Err(res)
    }

    fn write_extents(
        &self,
        engine: &mut Engine,
        path: &str,
        extents: &[(u64, Vec<u8>)],
        exp: u8,
        written: Option<(i64, u32)>,
    ) -> Result<Option<Unwritten>, FsError> {
        // Stage into the open write batch: flush = close, which under
        // option-A is NOT a durability point — the batch commits on the
        // window / fsync / unmount.  begin_batch is idempotent.
        engine.begin_batch();
        self.date_content(engine, path)?;

        // The extents come sorted by offset and do not overlap (WbCache
        // keeps them in a BTreeMap, coalesced).  An extent that starts past
        // the current size (a seek-write that leaves a gap) needs `extend`
        // to its offset first: `Engine::write` refuses gap writes.  Only a
        // real gap pays for it — `extend` seals the new last fragment under
        // a fresh version, so extending to the end of every flush
        // would write one fragment that the next write replaces at once.
        //
        // The engine stores whole fragments.  Extents that meet in one go to
        // it as one, with what the file holds between them: before, 200 writes
        // of 4 KiB all over a file of 64 MiB stored 850 MiB, its 16 fragments
        // again for each of them.
        let mut size = engine.unit_summary(path).map_err(FsError::from)?.size;
        let mut rest = extents.iter().filter(|(_, data)| !data.is_empty()).peekable();
        let mut unwritten = None;
        while let Some((offset, data)) = rest.next() {
            let mut data = Cow::Borrowed(data.as_slice());
            while let Some((next, more)) = rest.peek() {
                let end = offset + data.len() as u64;
                if (end - 1) >> exp != next >> exp || data.len() >= JOIN_MAX {
                    break;
                }
                let gap = (next - end) as usize;
                let between = if end < size { engine.read_at(path, end, gap) } else { Ok(Vec::new()) };
                // If it does not open, the write below reports that.
                let Ok(mut between) = between else { break };
                between.resize(gap, 0);
                data.to_mut().extend_from_slice(&between);
                data.to_mut().extend_from_slice(more);
                rest.next();
            }
            let room = if *offset > size { engine.extend(path, *offset) } else { Ok(()) };
            match room.and_then(|()| engine.write(path, *offset, &data)).map_err(FsError::from) {
                Ok(()) => size = size.max(offset + data.len() as u64),
                Err(why @ FsError::Io(_)) => {
                    let unwritten = unwritten.get_or_insert(Unwritten { why, extents: Vec::new() });
                    let cut = engine.content_fragsize_exp(path).unwrap_or(exp);
                    for (at, piece) in pieces(*offset, &data, cut) {
                        match engine.write(path, at, piece).map_err(FsError::from) {
                            Ok(()) => size = size.max(at + piece.len() as u64),
                            Err(FsError::NoSpace) => return Err(FsError::NoSpace),
                            Err(_) => unwritten.extents.push((at, piece.to_vec())),
                        }
                    }
                }
                Err(e) => return Err(e),
            }
        }
        // Before, a write left `mtime` as it was: make, rsync and backups
        // did not see the change.
        if let Some((secs, nsec)) = written {
            self.change_attr(engine, path, false, |attr, _| {
                (attr.mtime, attr.mtime_nsec) = (secs, nsec);
                (attr.ctime, attr.ctime_nsec) = (secs, nsec);
            })?;
        }
        self.note_write(engine)?;
        Ok(unwritten)
    }

    /// Return the current logical file size for `fh` from the write-back cache.
    ///
    /// This allows callers (e.g. WinFsp write callback) to obtain the post-write
    /// size without flushing to the engine — the cache tracks `len` after each
    /// `write(offset, data)` call.
    pub fn fh_size(&self, fh: u64) -> Result<u64, FsError> {
        let file = self.handle(fh)?.file;
        let len = file.cache.read().len();
        Ok(len)
    }

    /// FUSE `fsync` → **the** durability point.
    ///
    /// Under option-A close-batching, `flush`/`close` only STAGE into the open
    /// write batch; `fsync` is the explicit POSIX durability request, so it
    /// stages this handle's data and then force-commits the whole open batch:
    /// ONE `sync_all` + header commit makes everything durable.  A little data
    /// in a large file goes to the write-ahead log instead (`log_out`).  After
    /// `fsync` returns, the data survives a crash (`fsync_is_durable_without_release`);
    /// writes since the last commit that were NEVER fsync'd may be lost on a
    /// crash — POSIX-legal, and the price of build-tree speed (2000 files/s vs
    /// 20).  Container integrity is never at risk either way.
    pub fn fsync(&self, fh: u64) -> Result<(), FsError> {
        let file = self.handle(fh)?.file;
        if !self.log_out(&file)? {
            let written = self.write_out(&file);
            self.commit_now()?;
            written?;
        }
        match self.lost.lock().take() {
            Some(e) => Err(FsError::Io(format!("an earlier commit failed: {e}"))),
            None => Ok(()),
        }
    }

    /// TEST/DIAGNOSTIC: the content stream's fragment-size exponent for `path`.
    pub fn debug_content_fragsize_exp(&self, path: &str) -> Result<u8, FsError> {
        let engine = self.engine.read();
        engine.content_fragsize_exp(path).map_err(FsError::from)
    }

    /// Flush and drop the open handle, also when the flush fails.
    ///
    /// After `release`, the `fh` is invalid; further `write`/`read_through`
    /// calls with it will return `FsError::NotFound`.
    pub fn release(&self, fh: u64) -> Result<(), FsError> {
        let flushed = self.flush(fh);
        let mut names = self.names.lock();
        let mut open = self.open.lock();
        let ino = open.handles.remove(&fh).ok_or(FsError::NotFound)?.file.ino;
        if let Some((_, handles)) = open.files.get_mut(&ino) {
            *handles -= 1;
            if *handles == 0 {
                open.files.remove(&ino);
                if names.paths.get(&ino).is_some_and(|p| p.starts_with(REMOVED_PREFIX)) {
                    names.forget(ino);
                    let mut room = self.room.lock();
                    (room.removed, room.nothing_left) = (true, None);
                }
            }
        }
        flushed
    }

    /// Read up to `size` bytes from `ino` starting at `offset`.
    ///
    /// Reads from the committed engine content (not the WbCache).
    /// Use `read_through` for read-after-write within an open handle.
    pub fn read(&self, ino: u64, offset: u64, size: u32) -> Result<Vec<u8>, FsError> {
        let engine = self.engine.read();
        let path = self.path_of(ino)?;
        engine
            .read_at(&path, offset, size as usize)
            .map_err(FsError::from)
    }

    // ── Write operations ──────────────────────────────────────────────────────

    /// Creates the entry `(parent_ino, name)` with `content` and the owner
    /// `owner` (user, group).
    ///
    /// As on other Linux file systems, a directory with setgid passes its
    /// group on (and to directories setgid too), and one with a default ACL
    /// passes that on; `umask` counts only without a default ACL.
    fn create_entry(
        &self,
        parent_ino: u64,
        name: &str,
        (kind, mode, umask): (FileKind, u32, u32),
        content: &[u8],
        (uid, gid): (u32, u32),
    ) -> Result<LookupReply, FsError> {
        let (now, nsec) = Self::now();
        let mut attr = FsAttr {
            size: content.len() as u64,
            blocks: 0,
            mode,
            uid,
            gid,
            atime: now,
            mtime: now,
            ctime: now,
            kind,
            nlink: 1,
            atime_nsec: nsec,
            mtime_nsec: nsec,
            ctime_nsec: nsec,
        };
        let ino = {
            let mut engine = self.engine.write();
            let parent = self.path_of(parent_ino)?;
            let path = Self::join_path(&parent, name);
            if engine.uuid_for_path(&path).is_ok() {
                return Err(FsError::Exists);
            }
            self.room_for(&mut engine, content.len() as u64)?;
            // A directory that only the paths of its entries name has no
            // attributes.
            let mut inherited = BTreeMap::new();
            if engine.uuid_for_path(Self::unit_key(&parent)).is_ok() {
                let (dir, _, xattrs) = self.load_meta_xattrs(&engine, &parent)?;
                if dir.mode & 0o2000 != 0 {
                    attr.gid = dir.gid;
                    if kind == FileKind::Dir {
                        attr.mode |= 0o2000;
                    }
                }
                inherited = xattrs;
            }
            let mut xattrs = BTreeMap::new();
            if kind != FileKind::Symlink {
                match inherited.remove(acl::DEFAULT) {
                    Some(value) => {
                        let mut acl = Acl::parse(&value)
                            .ok_or_else(|| FsError::Io(format!("{parent}: invalid default ACL")))?;
                        attr.mode = acl.inherit(attr.mode);
                        if !acl.is_minimal() {
                            xattrs.insert(acl::ACCESS.to_string(), acl.encode());
                        }
                        if kind == FileKind::Dir {
                            xattrs.insert(acl::DEFAULT.to_string(), value);
                        }
                    }
                    None => attr.mode &= !(umask & 0o777),
                }
            }
            let meta = encode_meta_xattrs(&attr, None, &xattrs);
            Self::begin_names(&mut engine, &[&parent])?;
            let uuid = match kind {
                FileKind::Dir => engine.mkdir_with_meta(&path, &meta),
                _ => engine.create_unit_with_meta(&path, &meta),
            }
            .map_err(FsError::from)?;
            if !content.is_empty() {
                engine.write(&path, 0, content).map_err(FsError::from)?;
            }
            self.note_write(&mut engine)?;
            self.names.lock().assign(uuid, path)
        };
        Ok(LookupReply { ino, attr: self.getattr(ino)? })
    }

    /// Create a regular file at `(parent_ino, name)` with `mode`, owned by the
    /// default user.
    ///
    /// Named `create_file` (not `create`) to avoid collision with the static
    /// constructor `FsAdapter::create(container, uid, gid)`.
    pub fn create_file(&self, parent_ino: u64, name: &str, mode: u32) -> Result<LookupReply, FsError> {
        self.create_file_as(parent_ino, name, (mode, 0), (self.uid, self.gid))
    }

    /// [`Self::create_file`] with a umask, owned by `owner` (user, group).
    pub fn create_file_as(
        &self,
        parent_ino: u64,
        name: &str,
        (mode, umask): (u32, u32),
        owner: (u32, u32),
    ) -> Result<LookupReply, FsError> {
        let mode = 0o100_000 | (mode & 0o7777);
        self.create_entry(parent_ino, name, (FileKind::File, mode, umask), b"", owner)
    }

    /// Create a directory at `(parent_ino, name)` with `mode`, owned by the
    /// default user.
    pub fn mkdir(&self, parent_ino: u64, name: &str, mode: u32) -> Result<LookupReply, FsError> {
        self.mkdir_as(parent_ino, name, (mode, 0), (self.uid, self.gid))
    }

    /// [`Self::mkdir`] with a umask, owned by `owner` (user, group).
    pub fn mkdir_as(
        &self,
        parent_ino: u64,
        name: &str,
        (mode, umask): (u32, u32),
        owner: (u32, u32),
    ) -> Result<LookupReply, FsError> {
        let mode = 0o040_000 | (mode & 0o7777);
        self.create_entry(parent_ino, name, (FileKind::Dir, mode, umask), b"", owner)
    }

    /// Create a symbolic link at `(parent_ino, name)` pointing at `target`,
    /// owned by the default user.
    pub fn symlink(&self, parent_ino: u64, name: &str, target: &str) -> Result<LookupReply, FsError> {
        self.symlink_as(parent_ino, name, target, (self.uid, self.gid))
    }

    /// [`Self::symlink`] owned by `owner` (user, group).
    ///
    /// The target is stored as the unit's CONTENT — a symlink's content IS its
    /// target (POSIX), which makes `size` come out equal to the target length
    /// via the normal content-geometry computation and lets `readlink` read it
    /// back through the ordinary (cipher-aware) read path.  The metadata only
    /// marks the kind.  `target` is stored verbatim (not resolved).
    pub fn symlink_as(
        &self,
        parent_ino: u64,
        name: &str,
        target: &str,
        owner: (u32, u32),
    ) -> Result<LookupReply, FsError> {
        // S_IFLNK | rwxrwxrwx (symlink perms are ignored)
        self.create_entry(parent_ino, name, (FileKind::Symlink, 0o120_777, 0), target.as_bytes(), owner)
    }

    /// Create a **hardlink** to the unit at `source_ino` under
    /// `(newparent_ino, newname)` (D-13 aliases).
    ///
    /// Returns the SAME inode as the source (POSIX: one inode, two names) —
    /// the uuid↔ino table guarantees this for free, because both paths
    /// resolve to one uuid.
    pub fn link(
        &self,
        source_ino: u64,
        newparent_ino: u64,
        newname: &str,
    ) -> Result<LookupReply, FsError> {
        let ino = {
            let mut engine = self.engine.write();
            let source_path = self.path_of(source_ino)?;
            let parent = self.path_of(newparent_ino)?;
            let new_path = Self::join_path(&parent, newname);
            if source_path.starts_with(REMOVED_PREFIX) {
                return Err(FsError::NotFound); // link(2): ENOENT without a name left
            }
            if engine.uuid_for_path(&new_path).is_ok() {
                return Err(FsError::Exists);
            }
            self.room_for(&mut engine, 0)?;
            Self::begin_names(&mut engine, &[&parent])?;
            engine.link(&source_path, &new_path).map_err(FsError::from)?;
            let uuid = engine.uuid_for_path(&new_path).map_err(FsError::from)?;
            self.note_write(&mut engine)?;
            self.names.lock().assign(uuid, new_path)
        };
        debug_assert_eq!(ino, source_ino, "hardlink must share the source inode");
        Ok(LookupReply { ino, attr: self.getattr(ino)? })
    }

    /// Read the target of the symbolic link at `ino`.
    ///
    /// Returns `FsError::Io` (mapped to EINVAL/EIO by the binding) if the inode
    /// is not a symlink or its target is not valid UTF-8.
    pub fn readlink(&self, ino: u64) -> Result<String, FsError> {
        let engine = self.engine.read();
        let path = self.path_of(ino)?;
        let attr = self.attr_for_path(&engine, &path)?;
        if attr.kind != FileKind::Symlink {
            return Err(FsError::Io("readlink: not a symlink".into()));
        }
        let bytes = engine.read(&path).map_err(FsError::from)?;
        String::from_utf8(bytes).map_err(|_| FsError::Io("readlink: target not UTF-8".into()))
    }

    /// Remove the file at `(parent_ino, name)`.  One that is still open can be
    /// used until its last handle is closed.
    pub fn unlink(&self, parent_ino: u64, name: &str) -> Result<(), FsError> {
        let mut engine = self.engine.write();
        self.remove_entry(&mut engine, &self.path_of(parent_ino)?, name)
    }

    /// Remove the directory at `(parent_ino, name)`; `NotEmpty` (POSIX
    /// `ENOTEMPTY`) when it has entries.
    pub fn rmdir(&self, parent_ino: u64, name: &str) -> Result<(), FsError> {
        let mut engine = self.engine.write();
        let parent = self.path_of(parent_ino)?;
        if Self::has_entries(&engine, &Self::join_path(&parent, name))? {
            return Err(FsError::NotEmpty);
        }
        self.remove_entry(&mut engine, &parent, name)
    }

    fn remove_entry(&self, engine: &mut Engine, parent: &str, name: &str) -> Result<(), FsError> {
        let path = Self::join_path(parent, name);
        let uuid = engine.uuid_for_path(&path).map_err(FsError::from)?;
        self.room_to_remove(engine)?;
        Self::begin_names(engine, &[parent])?;
        engine.remove(&path).map_err(FsError::from)?;
        self.name_removed(engine, &uuid)?;
        self.note_write(engine)
    }

    /// Rename `(parent_ino, name)` → `(newparent_ino, newname)`.
    ///
    /// A directory moves with its entries (`Engine::rename_prefix`).  Units and
    /// inodes stay the same, only paths change.
    ///
    /// An entry at the new path is replaced as rename(2) does, removal and
    /// rename under one header commit: a file by a file, an empty directory
    /// by a directory.  Two names of one unit (hardlinks) both stay.  Before,
    /// every rename onto an existing name failed with an I/O error, and with
    /// it `git init` and every program that saves through a temporary file.
    ///
    /// # Errors
    ///
    /// `IsDir` (a file onto a directory), `NotDir` (a directory onto a file),
    /// `NotEmpty` (onto a directory with entries).
    pub fn rename(
        &self,
        parent_ino: u64,
        name: &str,
        newparent_ino: u64,
        newname: &str,
    ) -> Result<(), FsError> {
        self.rename_entry(parent_ino, name, newparent_ino, newname, true)
    }

    /// [`Self::rename`] that fails with `Exists` when the new name is taken
    /// (`RENAME_NOREPLACE`).
    pub fn rename_noreplace(
        &self,
        parent_ino: u64,
        name: &str,
        newparent_ino: u64,
        newname: &str,
    ) -> Result<(), FsError> {
        self.rename_entry(parent_ino, name, newparent_ino, newname, false)
    }

    fn rename_entry(
        &self,
        parent_ino: u64,
        name: &str,
        newparent_ino: u64,
        newname: &str,
        replace: bool,
    ) -> Result<(), FsError> {
        let mut engine = self.engine.write();
        let (old_parent, new_parent) = (self.path_of(parent_ino)?, self.path_of(newparent_ino)?);
        let old_path = Self::join_path(&old_parent, name);
        let new_path = Self::join_path(&new_parent, newname);
        // `None`: a directory that is only part of a path (before v14).
        let unit_at = |path: &str| match engine.uuid_for_path(path) {
            Ok(uuid) => Ok(Some(uuid)),
            Err(sfs_core::Error::NotFound(_)) => Ok(None),
            Err(e) => Err(FsError::from(e)),
        };
        let uuid = unit_at(&old_path)?;
        let replaced = unit_at(&new_path)?;
        let has_children = Self::has_entries(&engine, &old_path)?;
        if uuid.is_none() && !has_children {
            return Err(FsError::NotFound);
        }
        let target_has_children = Self::has_entries(&engine, &new_path)?;
        if replaced.is_some() || target_has_children {
            if !replace {
                return Err(FsError::Exists);
            }
            if replaced == uuid {
                return Ok(()); // two names of one file
            }
            let is_dir = |uuid: Option<Uuid>, path: &str| match uuid {
                Some(_) => Ok(self.attr_for_path(&engine, path)?.kind == FileKind::Dir),
                None => Ok::<_, FsError>(true),
            };
            match (is_dir(uuid, &old_path)?, is_dir(replaced, &new_path)?) {
                (false, true) => return Err(FsError::IsDir),
                (true, false) => return Err(FsError::NotDir),
                _ if target_has_children => return Err(FsError::NotEmpty),
                _ => {}
            }
        }

        // Also without the reserve: a file is replaced by a rename.
        self.room_to_remove(&mut engine)?;
        Self::begin_names(&mut engine, &[&old_parent, &new_parent])?;
        engine
            .transaction(|e| {
                if replaced.is_some() {
                    e.remove(&new_path)?;
                }
                if has_children {
                    e.rename_prefix(&old_path, &new_path).map(|_| ())
                } else {
                    e.rename(&old_path, &new_path)
                }
            })
            .map_err(FsError::from)?;
        if let Some(gone) = &replaced {
            self.name_removed(&engine, gone)?;
        }

        // The renamed entry and, for a directory, every known path below it.
        {
            let mut names = self.names.lock();
            if let Some(ino) = uuid.and_then(|u| names.inodes.ino_of(&u)) {
                names.paths.insert(ino, new_path.clone());
            }
            if has_children {
                let old_child_prefix = format!("{old_path}/");
                for p in names.paths.values_mut() {
                    if *p == old_path {
                        *p = new_path.clone();
                    } else if let Some(rest) = p.strip_prefix(&old_child_prefix) {
                        *p = format!("{new_path}/{rest}");
                    }
                }
            }
        }
        self.note_write(&mut engine)
    }

    /// Space of the container for `statfs(2)`.
    ///
    /// The container file grows when it is full, so the free space of the file
    /// system it lies in counts.  Before, only the gap inside the container
    /// was reported, and programs that look before they write (Finder,
    /// Explorer, installers) refused files the mount had room for.
    pub fn statfs(&self) -> Result<FsStatvfs, FsError> {
        let engine = self.engine.read();
        let (used, free, held) = Self::space(&engine)?;
        let bs = BLOCK;
        let free = free + held;
        Ok(FsStatvfs {
            block_size: bs as u32,
            blocks: (used + free) / bs,
            blocks_free: free / bs,
            blocks_avail: free / bs,
            namelen: 255,
        })
    }

    /// Set attributes on `ino`.
    ///
    /// Each parameter is optional; `None` means "leave unchanged".
    ///
    /// - `chmod`   — new permission bits (without file-type bits).
    /// - `chown`   — new `(uid, gid)`.
    /// - `times`   — new `(atime_secs, mtime_secs)`.
    /// - `size`    — truncate/extend to this byte size.
    ///
    /// Reads the current meta stream, applies changes, writes the updated meta
    /// stream back (one engine commit), then returns the new attributes.
    ///
    /// The `getattr` round-trip works because `attr_for_path` decodes the meta
    /// stream on every call.
    pub fn setattr(
        &self,
        ino: u64,
        chmod: Option<u32>,
        chown: Option<(Option<u32>, Option<u32>)>,
        times: TimesArg,
        size: Option<u64>,
    ) -> Result<FsAttr, FsError> {
        let file = self.open_file(ino);
        let mut cache = file.as_ref().map(|f| f.cache.write());
        let mut engine = self.engine.write();
        let path = self.path_of(ino)?;
        let mut resized = false;
        if let Some(new_size) = size {
            // The size in the engine; an open file can have another one in its
            // cache.  Neither call reads or decrypts content.
            let stored = engine.unit_summary(&path).map_err(FsError::from)?.size;
            resized = new_size != cache.as_ref().filter(|c| c.is_dirty()).map_or(stored, |c| c.len());
            // The last fragment is sealed again.
            let last = MAX_FRAGMENT.min(new_size.next_multiple_of(4096));
            if new_size < stored {
                // Who runs out of room empties files as well: what is cut off
                // stays as an old version only where there is room for it.
                let old = stored - new_size + last;
                let fits = match self.fits(&mut engine, last, old, false) {
                    Err(FsError::NoSpace) => Fits::Nothing,
                    fits => fits?,
                };
                self.replace(&mut engine, fits, old, |e| {
                    self.begin_meta(e, &path)?;
                    e.truncate(&path, new_size).map_err(FsError::from)
                })?;
            } else if new_size > stored {
                // Sparse: hole markers, only the new last fragment is sealed
                // (at most one fragment of zeros).
                self.room_for(&mut engine, last)?;
                self.begin_meta(&mut engine, &path)?;
                engine.extend(&path, new_size).map_err(FsError::from)?;
            }
            // Without this, buffered writes past the new size would bring the
            // dropped end back with the next flush.
            if let Some(cache) = &mut cache {
                cache.truncate(new_size);
            }
        }

        self.room_to_remove(&mut engine)?;
        self.begin_meta(&mut engine, &path)?;
        let now = Self::now();
        let (atime, mtime) = times.unwrap_or_default();
        // A time that is set replaces the one of the writes before it.
        let mtime = mtime.or(resized.then_some(now));
        if let (Some(_), Some(cache)) = (mtime, &mut cache) {
            cache.set_written(None);
        }
        self.change_attr(&mut engine, &path, true, |attr, xattrs| {
            if let Some(perm) = chmod {
                // Keep the file-type bits.
                attr.mode = (attr.mode & !0o7777) | (perm & 0o7777);
                if let Some(mut acl) = xattrs.get(acl::ACCESS).and_then(|v| Acl::parse(v)) {
                    acl.chmod(perm);
                    xattrs.insert(acl::ACCESS.into(), acl.encode());
                }
            }
            let (uid, gid) = chown.unwrap_or_default();
            attr.uid = uid.unwrap_or(attr.uid);
            attr.gid = gid.unwrap_or(attr.gid);
            (attr.atime, attr.atime_nsec) = atime.unwrap_or((attr.atime, attr.atime_nsec));
            (attr.mtime, attr.mtime_nsec) = mtime.unwrap_or((attr.mtime, attr.mtime_nsec));
            (attr.ctime, attr.ctime_nsec) = now;
        })?;
        // Also makes every read-ahead buffer stale: after a truncate it could
        // hold bytes that are a hole now.
        self.note_write(&mut engine)?;
        drop(engine);
        drop(cache);
        self.getattr(ino)
    }
}

// ── Write-back in the background ──────────────────────────────────────────────

/// Calls [`FsAdapter::write_back`] every second, and when the open batch gets
/// that old, until it is dropped.
///
/// Dropping waits for the thread, so the adapter can be dropped afterwards
/// (its last commit) on the thread that ends the mount.
pub struct WriteBack {
    stop: Option<mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl WriteBack {
    /// Starts the thread for `adapter`.
    pub fn start(adapter: &Arc<FsAdapter>) -> std::io::Result<Self> {
        let adapter = Arc::clone(adapter);
        let (stop, stopped) = mpsc::channel::<()>();
        let thread = std::thread::Builder::new().name("sfs-write-back".into()).spawn(move || {
            while stopped.recv_timeout(adapter.until_commit()) == Err(mpsc::RecvTimeoutError::Timeout) {
                adapter.write_back();
            }
        })?;
        Ok(WriteBack { stop: Some(stop), thread: Some(thread) })
    }
}

impl Drop for WriteBack {
    fn drop(&mut self) {
        self.stop.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

// ── Drop: commit the open write batch on unmount ──────────────────────────────

impl Drop for FsAdapter {
    /// A clean unmount commits whatever is still staged in the open batch, so
    /// an orderly shutdown never loses data.  (A crash — process death without
    /// Drop — leaves the last un-fsync'd window uncommitted; POSIX-legal, and
    /// the container stays integrity-consistent.)
    fn drop(&mut self) {
        // After a panic in a change the engine is half changed and commits nothing.
        if self.engine.get_mut().is_none() {
            eprintln!("sfs: an operation panicked, the un-fsync'd writes are not committed");
            return;
        }
        let mut engine = self.engine.write();
        // Drop cannot propagate a Result — but a clean-unmount commit
        // failure must not be SILENT: it would lose staged (un-fsync'd)
        // writes without any signal.  Data that was fsync'd is already durable;
        // only the open batch is at risk here.
        if let Err(e) = engine.commit_batch() {
            eprintln!("sfs: clean-unmount commit failed — staged un-fsync'd writes may be lost: {e}");
        }
        // Only a mount that wrote has something there.
        if self.logged.lock().since.is_some() || engine.wal_mode_active() && !engine.is_read_only() {
            if let Err(e) = self.settle_log(&mut engine).and_then(|()| engine.disable_wal().map_err(FsError::from)) {
                eprintln!("sfs: the write-ahead log stays in the container, for the next mount: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_path_from_root() {
        assert_eq!(FsAdapter::join_path("/", "foo"), "/foo");
        assert_eq!(FsAdapter::join_path("/", "bar"), "/bar");
    }

    #[test]
    fn join_path_from_subdir() {
        assert_eq!(FsAdapter::join_path("/a", "b"), "/a/b");
        assert_eq!(FsAdapter::join_path("/a/b", "c"), "/a/b/c");
    }

    #[test]
    fn to_dir_prefix_root() {
        assert_eq!(FsAdapter::to_dir_prefix("/"), "/");
    }

    #[test]
    fn to_dir_prefix_subdir() {
        assert_eq!(FsAdapter::to_dir_prefix("/a"), "/a/");
        assert_eq!(FsAdapter::to_dir_prefix("/a/b"), "/a/b/");
    }

    #[test]
    fn fserror_from_not_found() {
        let e = sfs_core::Error::NotFound("x".into());
        assert!(matches!(FsError::from(e), FsError::NotFound));
    }

    #[test]
    fn fserror_from_integrity_becomes_io() {
        let e = sfs_core::Error::Integrity("bad".into());
        assert!(matches!(FsError::from(e), FsError::Io(_)));
    }

    #[test]
    fn root_ino_constant() {
        assert_eq!(ROOT_INO, 1);
        assert_eq!(ROOT_INO, InodeTable::ROOT_INO);
    }

    #[test]
    fn setattr_size_change_invalidates_readahead() {
        // Regression: setattr (truncate/extend) must bump write_gen so every
        // handle's read-ahead buffer is treated as stale.  Without it, a read
        // inside a region that became a hole after truncate+extend served stale
        // pre-truncate bytes out of the read-ahead buffer instead of zero.
        let dir = tempfile::tempdir().unwrap();
        let mut engine = Engine::create(&dir.path().join("a.sfs")).unwrap();
        engine.create_unit("/f").unwrap();
        engine.write("/f", 0, &vec![b'A'; 8 << 20]).unwrap(); // 8 MiB of 'A'
        let adapter = FsAdapter::from_engine(engine, 0, 0);

        let ino = adapter.lookup(InodeTable::ROOT_INO, "f").unwrap().ino;
        let fh = adapter.open_fh(ino, true, false).unwrap();

        // Seed the read-ahead: a sequential read at offset 0 prefetches a 4 MiB
        // window of 'A's into the handle's read-ahead buffer.
        assert_eq!(adapter.read_through(fh, 0, 4096).unwrap(), vec![b'A'; 4096]);

        // Truncate to 1 MiB, then extend back to 8 MiB: [1 MiB .. 8 MiB) is now a
        // hole and must read as zero.
        adapter.setattr(ino, None, None, None, Some(1 << 20)).unwrap();
        adapter.setattr(ino, None, None, None, Some(8 << 20)).unwrap();

        // A read at 2 MiB (inside the hole) must be zero, not the stale 'A's the
        // read-ahead buffer still holds from the seed read above.
        let hole = adapter.read_through(fh, 2 << 20, 4096).unwrap();
        assert_eq!(
            hole,
            vec![0u8; 4096],
            "read-ahead served stale pre-truncate bytes inside the hole"
        );
    }

    // ── §5: strain conflicts are surfaced via the user.sfs.conflict xattr ─────

    /// Build an engine holding a genuine strain-split on `/conflicted` (two
    /// replicas concurrently overwrote the same fragment) and a clean
    /// `/clean` unit.
    fn engine_with_strain(dir: &std::path::Path) -> Engine {
        let mut a = Engine::create(&dir.join("a.sfs")).unwrap();
        a.set_local_alias(1);
        a.create_unit("/conflicted").unwrap();
        a.write("/conflicted", 0, b"base-content").unwrap();
        a.create_unit("/clean").unwrap();
        a.write("/clean", 0, b"no conflict here").unwrap();

        let uuid = a.uuid_for_path("/conflicted").unwrap();
        let sa = a.unit_summary("/conflicted").unwrap();
        let opaque = a.export_record(b"/conflicted").unwrap();
        let (ct, suite) = a.export_block(uuid, 0, sa.version).unwrap();

        // B fast-forwards the base, then both overwrite fragment 0 concurrently.
        let mut b = Engine::create(&dir.join("b.sfs")).unwrap();
        b.set_local_alias(2);
        b.import_record(&opaque).unwrap();
        b.import_block(uuid, 0, sa.version, &ct, b"base-content".len() as u32, suite).unwrap();

        a.write("/conflicted", 0, b"AAAA-from-A").unwrap();
        b.write("/conflicted", 0, b"BBBB-from-B").unwrap();

        // Import B's concurrent projection into A → strain-split on A.
        let ob = b.export_record(b"/conflicted").unwrap();
        a.import_record(&ob).unwrap();
        assert!(a.has_conflict(b"/conflicted").unwrap(), "precondition: A must be conflicted");
        a
    }

    #[test]
    fn conflict_marker_present_only_on_conflicted_unit() {
        let dir = tempfile::tempdir().unwrap();
        let engine = engine_with_strain(dir.path());
        let adapter = FsAdapter::from_engine(engine, 0, 0);

        // The conflicted unit exposes the marker.
        let cino = adapter.lookup(InodeTable::ROOT_INO, "conflicted").unwrap().ino;
        let marker = adapter.conflict_marker(cino).unwrap();
        let bytes = marker.expect("conflicted unit must expose user.sfs.conflict");
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("strains"), "marker text: {text}");
        assert!(text.contains("strain[1]"), "marker must list the concurrent strain: {text}");

        // A clean unit exposes nothing.
        let clean_ino = adapter.lookup(InodeTable::ROOT_INO, "clean").unwrap().ino;
        assert_eq!(adapter.conflict_marker(clean_ino).unwrap(), None);

        // Root exposes nothing.
        assert_eq!(adapter.conflict_marker(InodeTable::ROOT_INO).unwrap(), None);
    }

    /// The root keeps mode, owner, extended attributes and ACLs like every
    /// directory, also over a remount; before the first change it belongs to
    /// the mounting user.  They were refused as unsupported.
    #[test]
    fn the_root_has_attributes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.sfs");
        let adapter = FsAdapter::from_engine(Engine::create(&path).unwrap(), 1000, 1001);

        let root = adapter.getattr(ROOT_INO).unwrap();
        assert_eq!((root.uid, root.gid, root.mode, root.nlink), (1000, 1001, 0o040_755, 1));
        for name in ["system.posix_acl_access", "system.posix_acl_default", "user.x"] {
            // "Not set" and no failure: the kernel asks for the ACL of the root
            // before anyone but its owner may enter the mount.
            assert!(matches!(adapter.get_xattr(ROOT_INO, name), Err(FsError::NoXattr)));
            assert!(matches!(adapter.remove_xattr(ROOT_INO, name), Err(FsError::NoXattr)));
        }
        assert!(adapter.list_xattrs(ROOT_INO).unwrap().is_empty());

        adapter.set_xattr(ROOT_INO, "user.x", b"v").unwrap();
        let set = adapter.setattr(ROOT_INO, Some(0o2770), Some((None, Some(7))), None, None).unwrap();
        assert_eq!((set.uid, set.gid, set.mode), (1000, 7, 0o042_770));
        // An entry inherits from the root as from any directory.
        assert_eq!(adapter.create_file(ROOT_INO, "f", 0o644).unwrap().attr.gid, 7);
        drop(adapter);

        // Another user mounts the container.
        let adapter = FsAdapter::open(&path, 5, 5).unwrap();
        let root = adapter.getattr(ROOT_INO).unwrap();
        assert_eq!((root.uid, root.gid, root.mode), (1000, 7, 0o042_770));
        assert_eq!(adapter.get_xattr(ROOT_INO, "user.x").unwrap(), b"v");
        let names: Vec<String> = adapter.readdir(ROOT_INO).unwrap().into_iter().map(|d| d.name).collect();
        assert_eq!(names, ["f"], "the unit of the root is no entry");
    }

    /// mtime and ctime of a directory are the time its entries changed, by
    /// create, link, rename and unlink, also over a remount.  A time that is
    /// set afterwards (`cp -a`, `rsync -t`) stays, and `chmod` does not bring
    /// an old one back.
    #[test]
    fn a_directory_has_the_time_of_its_last_entry_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.sfs");
        let adapter = FsAdapter::from_engine(Engine::create(&path).unwrap(), 0, 0);
        let mtime = |a: &FsAdapter, ino| {
            let attr = a.getattr(ino).unwrap();
            assert!((attr.ctime, attr.ctime_nsec) >= (attr.mtime, attr.mtime_nsec));
            (attr.mtime, attr.mtime_nsec)
        };
        let old = (1_000_000_000, 5);
        let d = adapter.mkdir(ROOT_INO, "d", 0o755).unwrap().ino;
        let reset = |a: &FsAdapter, ino| {
            a.setattr(ino, None, None, Some((None, Some(old))), None).unwrap();
            assert_eq!(mtime(a, ino), old, "a time that is set stays");
        };
        type Change<'a> = (&'a str, &'a dyn Fn(u64));
        let changes: [Change<'_>; 5] = [
            ("create", &|p| assert!(adapter.create_file(p, "a", 0o644).is_ok())),
            ("link", &|p| assert!(adapter.link(adapter.lookup(p, "a").unwrap().ino, p, "b").is_ok())),
            ("rename", &|p| adapter.rename(p, "b", p, "c").unwrap()),
            ("unlink", &|p| adapter.unlink(p, "c").unwrap()),
            ("mkdir", &|p| assert!(adapter.mkdir(p, "sub", 0o755).is_ok())),
        ];
        for ino in [d, ROOT_INO] {
            for (what, change) in &changes {
                reset(&adapter, ino);
                let before = FsAdapter::now();
                change(ino);
                assert!(mtime(&adapter, ino) >= before, "{what} in {ino}");
            }
        }
        // A move changes both directories; a write into a file none.
        let e = adapter.mkdir(ROOT_INO, "e", 0o755).unwrap().ino;
        reset(&adapter, d);
        reset(&adapter, e);
        adapter.rename(d, "a", e, "a").unwrap();
        assert!(mtime(&adapter, d) > old && mtime(&adapter, e) > old, "a move");
        reset(&adapter, e);
        let f = adapter.lookup(e, "a").unwrap().ino;
        let fh = adapter.open_fh(f, true, true).unwrap();
        adapter.write(fh, 0, b"x").unwrap();
        adapter.release(fh).unwrap();
        assert_eq!(mtime(&adapter, e), old, "a write is no change of the directory");

        let changed = mtime(&adapter, d);
        adapter.setattr(d, Some(0o700), None, None, None).unwrap();
        assert_eq!(mtime(&adapter, d), changed, "chmod leaves mtime");
        let root = mtime(&adapter, ROOT_INO);
        drop(adapter);
        let adapter = FsAdapter::open(&path, 0, 0).unwrap();
        let d = adapter.lookup(ROOT_INO, "d").unwrap().ino;
        assert_eq!((mtime(&adapter, d), mtime(&adapter, ROOT_INO)), (changed, root), "after a remount");
    }

    /// An access ACL set by a caller outside the group of the file takes
    /// setgid from it, as chmod does.
    #[test]
    fn an_acl_keeps_setgid_only_for_its_group() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::create(&dir.path().join("x.sfs")).unwrap();
        let adapter = FsAdapter::from_engine(engine, 0, 0);
        let ino = adapter.create_file_as(ROOT_INO, "f", (0o2750, 0), (1, 7)).unwrap().ino;
        // user::rwx group::r-x other::---
        let acl: Vec<u8> = [2u32.to_le_bytes().to_vec()]
            .into_iter()
            .chain([(1u16, 7u16), (4, 5), (32, 0)].map(|(tag, perm)| {
                [&tag.to_le_bytes()[..], &perm.to_le_bytes()[..], &u32::MAX.to_le_bytes()[..]].concat()
            }))
            .flatten()
            .collect();
        for (member, mode) in [(true, 0o102_750), (false, 0o100_750)] {
            let may = |gid: u32| {
                assert_eq!(gid, 7);
                member
            };
            adapter.set_xattr_as(ino, acl::ACCESS, &acl, may).unwrap();
            assert_eq!(adapter.getattr(ino).unwrap().mode, mode);
        }
    }

    // ── D3: user extended attributes ──────────────────────────────────────────

    /// set → get → list → remove round-trip on a real file, persisting through
    /// the meta stream (survives a re-read from the engine).
    #[test]
    fn xattr_set_get_list_remove_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::create(&dir.path().join("x.sfs")).unwrap();
        let adapter = FsAdapter::from_engine(engine, 0, 0);

        let ino = adapter.create_file(ROOT_INO, "f.txt", 0o644).unwrap().ino;

        // Initially: no user xattrs.
        assert_eq!(adapter.list_xattrs(ino).unwrap(), Vec::<String>::new());
        assert!(matches!(
            adapter.get_xattr(ino, "user.comment"),
            Err(FsError::NoXattr)
        ));

        // Set two.
        adapter.set_xattr(ino, "user.comment", b"hello").unwrap();
        adapter.set_xattr(ino, "user.author", b"sandra").unwrap();

        // Get them back (bytes exact, incl. an empty value).
        assert_eq!(adapter.get_xattr(ino, "user.comment").unwrap(), b"hello");
        assert_eq!(adapter.get_xattr(ino, "user.author").unwrap(), b"sandra");

        // List returns both, sorted.
        assert_eq!(
            adapter.list_xattrs(ino).unwrap(),
            vec!["user.author".to_string(), "user.comment".to_string()]
        );

        // Overwrite one.
        adapter.set_xattr(ino, "user.comment", b"changed").unwrap();
        assert_eq!(adapter.get_xattr(ino, "user.comment").unwrap(), b"changed");

        // Remove one → gone, other remains.
        adapter.remove_xattr(ino, "user.author").unwrap();
        assert!(matches!(
            adapter.get_xattr(ino, "user.author"),
            Err(FsError::NoXattr)
        ));
        assert_eq!(adapter.list_xattrs(ino).unwrap(), vec!["user.comment".to_string()]);

        // Removing a missing xattr → NoXattr.
        assert!(matches!(
            adapter.remove_xattr(ino, "user.nope"),
            Err(FsError::NoXattr)
        ));
    }

    /// getattr still works after xattrs are set (the v3 meta stream decodes as
    /// a valid attr; mode/uid survive).
    #[test]
    fn xattr_does_not_disturb_getattr() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::create(&dir.path().join("x.sfs")).unwrap();
        let adapter = FsAdapter::from_engine(engine, 0, 0);

        let ino = adapter.create_file(ROOT_INO, "f.txt", 0o600).unwrap().ino;
        adapter.set_xattr(ino, "user.k", b"v").unwrap();

        let attr = adapter.getattr(ino).unwrap();
        assert_eq!(attr.mode & 0o7777, 0o600);
        assert_eq!(attr.kind, FileKind::File);
    }

    /// `user.`, `security.` and `trusted.` are all stored (opaque); coexisting
    /// namespaces round-trip and list together, sorted.
    #[test]
    fn xattr_supported_namespaces_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::create(&dir.path().join("x.sfs")).unwrap();
        let adapter = FsAdapter::from_engine(engine, 0, 0);

        let ino = adapter.create_file(ROOT_INO, "f.txt", 0o644).unwrap().ino;
        adapter.set_xattr(ino, "user.comment", b"hi").unwrap();
        adapter.set_xattr(ino, "security.selinux", b"unconfined_u:...").unwrap();
        adapter.set_xattr(ino, "trusted.foo", b"\x00\x01\x02").unwrap();

        assert_eq!(adapter.get_xattr(ino, "security.selinux").unwrap(), b"unconfined_u:...");
        assert_eq!(adapter.get_xattr(ino, "trusted.foo").unwrap(), b"\x00\x01\x02");
        assert_eq!(
            adapter.list_xattrs(ino).unwrap(),
            vec![
                "security.selinux".to_string(),
                "trusted.foo".to_string(),
                "user.comment".to_string(),
            ]
        );
        adapter.remove_xattr(ino, "security.selinux").unwrap();
        assert!(matches!(adapter.get_xattr(ino, "security.selinux"), Err(FsError::NoXattr)));
    }

    /// An ACL value of `(tag, permissions, id)` entries.
    fn acl_value(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut value = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            value.extend([tag.to_le_bytes(), perm.to_le_bytes()].concat());
            value.extend(id.to_le_bytes());
        }
        value
    }

    /// Owner `u`, user 1234 rwx, owning group `g`, mask `m`, other `o`.
    fn named_acl(u: u16, g: u16, m: u16, o: u16) -> Vec<u8> {
        let none = u32::MAX;
        acl_value(&[(1, u, none), (2, 7, 1234), (4, g, none), (16, m, none), (32, o, none)])
    }

    /// The access ACL and the permission bits follow each other: `cp -a` of
    /// coreutils before 9 sets the permissions through the ACL only, and its
    /// files kept the mode 0600 of their creation.
    #[test]
    fn the_access_acl_and_the_mode_follow_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::create(&dir.path().join("x.sfs")).unwrap();
        let adapter = FsAdapter::from_engine(engine, 0, 0);
        let ino = adapter.create_file(ROOT_INO, "f", 0o600).unwrap().ino;
        let mode = || adapter.getattr(ino).unwrap().mode;

        // Says no more than the mode: sets it and is not stored.
        let none = u32::MAX;
        let minimal = acl_value(&[(1, 6, none), (4, 4, none), (32, 4, none)]);
        adapter.set_xattr(ino, acl::ACCESS, &minimal).unwrap();
        assert_eq!(mode(), 0o100_644);
        assert!(matches!(adapter.get_xattr(ino, acl::ACCESS), Err(FsError::NoXattr)));

        // The group bits are the mask.
        adapter.set_xattr(ino, acl::ACCESS, &named_acl(6, 4, 7, 0)).unwrap();
        assert_eq!(mode(), 0o100_670);
        adapter.setattr(ino, Some(0o751), None, None, None).unwrap();
        assert_eq!(mode(), 0o100_751);
        assert_eq!(adapter.get_xattr(ino, acl::ACCESS).unwrap(), named_acl(7, 4, 5, 1));

        assert!(matches!(adapter.set_xattr(ino, acl::ACCESS, b"x"), Err(FsError::Unsupported)));
        assert_eq!(mode(), 0o100_751);
        // Any other system.* name stays unsupported.
        assert!(matches!(adapter.set_xattr(ino, "system.x", b"x"), Err(FsError::Unsupported)));
    }

    /// New entries take over the default ACL (without the umask) and the group
    /// of a directory with setgid; without a default ACL the umask counts.
    #[test]
    fn new_entries_inherit_from_their_directory() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::create(&dir.path().join("x.sfs")).unwrap();
        let adapter = FsAdapter::from_engine(engine, 0, 0);
        let (user, umask) = ((1000, 1000), 0o077);
        let xattrs = |ino| adapter.list_xattrs(ino).unwrap();

        let plain = adapter.mkdir_as(ROOT_INO, "plain", (0o777, umask), user).unwrap();
        assert_eq!(plain.attr.mode, 0o040_700);
        let f = adapter.create_file_as(plain.ino, "f", (0o666, umask), user).unwrap();
        assert_eq!((f.attr.mode, xattrs(f.ino).len()), (0o100_600, 0));

        let shared = adapter.mkdir_as(ROOT_INO, "shared", (0o777, 0), user).unwrap().ino;
        adapter.setattr(shared, Some(0o2775), Some((None, Some(50))), None, None).unwrap();
        adapter.set_xattr(shared, acl::DEFAULT, &named_acl(7, 5, 7, 5)).unwrap();
        assert_eq!(adapter.getattr(shared).unwrap().mode, 0o042_775);

        let f = adapter.create_file_as(shared, "f", (0o666, umask), user).unwrap();
        assert_eq!((f.attr.mode, f.attr.uid, f.attr.gid), (0o100_664, 1000, 50));
        assert_eq!(xattrs(f.ino), [acl::ACCESS]);
        assert_eq!(adapter.get_xattr(f.ino, acl::ACCESS).unwrap(), named_acl(6, 5, 6, 4));

        let d = adapter.mkdir_as(shared, "d", (0o777, umask), user).unwrap();
        assert_eq!((d.attr.mode, d.attr.gid), (0o042_775, 50));
        assert_eq!(xattrs(d.ino), [acl::ACCESS, acl::DEFAULT]);
        assert_eq!(adapter.get_xattr(d.ino, acl::DEFAULT).unwrap(), named_acl(7, 5, 7, 5));

        let l = adapter.symlink_as(shared, "l", "f", user).unwrap();
        assert_eq!((l.attr.mode, l.attr.gid, xattrs(l.ino).len()), (0o120_777, 50, 0));
    }

    /// Exceeding the total-size ceiling fails closed with E2BIG-class error.
    #[test]
    fn xattr_total_size_cap_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let engine = Engine::create(&dir.path().join("x.sfs")).unwrap();
        let adapter = FsAdapter::from_engine(engine, 0, 0);

        let ino = adapter.create_file(ROOT_INO, "f.txt", 0o644).unwrap().ino;
        let big = vec![0u8; crate::attr::MAX_XATTR_TOTAL + 1];
        assert!(matches!(
            adapter.set_xattr(ino, "user.big", &big),
            Err(FsError::TooBig)
        ));
    }
}
