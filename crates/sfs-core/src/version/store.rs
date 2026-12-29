//! Persistence-Store (MVCC) + the integrated write path (D-16, D-17, D-20).
//!
//! This module turns the storage stack (backend, header, allocator, catalogs,
//! crypto, unit records) into a working **write path** and a thin **MVCC
//! resolver** over the unit-record chain.
//!
//! # Persistence-Store = MVCC over the unit-record chain (D-16)
//!
//! The Persistence-Store is the versioning system: it answers
//! `(uuid, frag, version) → BlockLoc` by walking the unit-record chain
//! backwards via [`UnitRecord::parent`].  Each `UnitRecord` is one MVCC node;
//! `StreamMeta.frags[frag].version` is fragment *frag*'s version counter at
//! that node and `StreamMeta.frags[frag].loc` is where those bytes live.  A
//! state of the unit is one record of the chain, named by its version
//! ([`StreamMeta::state_version`]) or by the pins of a commit
//! ([`StreamMeta::unchanged_since`]); [`PersistenceStore::resolve_exact_version`]
//! finds the block of a fragment version it names.  The current one is
//! `head.frags[frag].loc`.
//!
//! # Write path & crash-atomicity (D-17, D-20)
//!
//! A write re-chunks from the first changed position and touches **only changed
//! fragments**.  For each changed fragment the ordering is:
//!
//! 1. Encrypt the new bytes (header cipher suite, `BlockCtx{uuid, frag,
//!    new_version}`), allocate a fresh `LiveMid` block, `write_at` the
//!    ciphertext — the Live-Head stays a contiguous run of current blocks.
//! 2. Copy the **old** block (if any) out to the `EvictionTail` as a
//!    self-describing evicted block (`EVICT_MAGIC | uuid | frag | length |
//!    old_version | bytes | CRC`, D-17) — superseded versions live outside the
//!    Live-Head, never interleaved.
//! 3. Bump that fragment's `BlockVersion` in `unit_map`, set `locations[frag]`,
//!    bump the stream version vector.
//!
//! Then the new `UnitRecord` is written (append-only, `parent = old record
//! addr`), the catalogs are updated (`IdCatalog: uuid → new addr`,
//! `KeyCatalog: raw path bytes → full uuid`), and finally:
//!
//! 4. **ONE** `backend.flush()` barrier, **THEN** `ContainerHeader::commit`.
//!
//! ## Why this is crash-atomic
//!
//! The container header is the single **publish point** (D-20, double-buffered
//! atomic commit).  `load` returns the slot with the highest CRC-valid
//! `commit_seq`.  Until the header commit succeeds, the active header still
//! points at the previous catalog roots.
//!
//! Crucially the catalogs are **copy-on-write** (see [`crate::catalog::trie`]):
//! `IdCatalog::put_uuid` / `KeyCatalog::put_path` / `remove_path` allocate fresh node blocks for
//! the whole modified spine and yield NEW `id_root`/`key_root`, never mutating a
//! node reachable from the old roots.  So the new data block, the new unit
//! record, AND the new catalog nodes are all **unreachable** from the active
//! (old-roots) header — orphaned bytes in otherwise-free space.  A crash *before*
//! the header commit therefore reads back exactly the pre-write state; a crash
//! *after* it reads back the new state.  The single `flush()` barrier guarantees
//! every new block + record + catalog node is durable before the header's own
//! fsync publishes the batch, so the published header never references a block
//! that did not reach disk.
//!
//! The `crash_before_commit_*` tests check this.
//!
//! There is no fsync per data block or record: one barrier before the publish
//! is sufficient.
//!
//! # Allocator reconstruction on open
//!
//! The allocator's freelist is in-memory only.  On [`Engine::open`] we rebuild
//! the live set: scan the `IdCatalog` for every unit record, decode each, and
//! mark its current `locations` (plus the record blocks and the catalog trie
//! nodes) as allocated, so fresh allocations never overwrite live data.
//! Orphaned blocks from an un-published (crashed) write are *not* reachable
//! from any committed record, so they are correctly treated as free and may be
//! reused — exactly the behaviour the crash-before-commit test relies on.
//!
//! ## Mid-session catalog reclamation inside transactions
//!
//! Outside a transaction the orphaned CoW spine of every catalog `put` accumulates
//! until the next reopen (above) reclaims it — which is why a *tiny* record still
//! costs a full spine (~933 KB) and a bulk load runs the container away.  Inside a
//! transaction, [`Engine::transaction`] opens an allocator **reclaim scope**:
//! because no header commit happens between the transaction's start and its single
//! final commit, every catalog node allocated *after* the start is provably
//! unreferenced by any committed root, so the CoW trie frees and reuses it in place
//! (guarded by `addr >= floor`, `floor = live_hwm` at start).  Container growth for
//! a batched bulk load is thus bounded by the final live-trie size, not the
//! mutation count.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

// The bump! macro is always defined (its body is cfg-gated).  Importing it
// here makes `bump!(...)` calls below work unconditionally; the macro itself
// is a no-op when the `stats` feature is off.
#[allow(unused_imports)]
use crate::bump;
#[allow(unused_imports)]
use crate::{phase, prof_add};

use crate::block::{
    derive_fragsize_exp, frag_index, last_frag_length, pack_dot, BlockVersion, FragIndex,
    FRAGSIZE_FLOOR_EXP,
};
use crate::catalog::trie::{IdCatalog, KeyCatalog, Uuid};
use crate::commit::{Chain, Commit, CommitRecord, Links};
use crate::container::alloc::{round_up_to_block, Allocator, Part};
use crate::container::defrag::DefragReport;
use crate::container::backend::{Backend, BASE_BLOCK};
use crate::container::header::{
    BlockAddr, CatalogRoots, ContainerHeader, ContainerParams, FORMAT_VERSION, MAGIC,
};
use crate::container::segment::{BlockLoc, Region};
use crate::crypto::integrity::{ContainerId, NO_CONTAINER};
use crate::crypto::{
    record_tag_len, write_suite, BlockCtx, CipherRegistry, CipherSuiteId, CIPHER_AES256_GCM, CIPHER_AES256_GCM_NT,
    CIPHER_NONE,
};
use crate::retention::{
    apply_strategy, apply_strategy_ignoring_pins, scan_eviction_tail, EvictReport,
    EvictionStrategy,
};
use crate::unit::{
    signed_message, AltSuites, CommitBitmap, FragEntry, Signed, StreamKind, StreamMeta, UnitRecord, Written,
    bitmap_clear_bit, bitmap_get_bit, bitmap_set_bit,
};
use crate::version::vector::VersionVector;
use crate::{Error, Result};

mod binding;
mod commits;
mod conflicts;
mod defrag;
mod evict;
mod evicted;
mod fragments;
mod gc;
mod history;
mod import;
mod inspect;
mod keys;
mod lift;
mod members;
mod meta;
mod names;
mod open;
mod peers;
mod pool;
mod raw_key;
mod read;
mod rebuild;
mod records;
mod rekey;
mod room;
pub(crate) mod salvage;
mod seal;
mod sync;
mod txn;
mod wal;
mod write;

pub use gc::{GcOptions, GcReport, KEEP_REMOVED_DEFAULT};
pub use room::{RoomOptions, RoomReport, NODE};
pub use binding::{
    implicit_dir_uuid, removed_key, BindingEvent, NameConflict, NameConflictKind, NameResolution,
    LOCAL_PREFIX, MERGED_PREFIX, REMOVED_PREFIX, ROOT_DIR_KEY,
};
use binding::BindingImport;
pub use evicted::{evict_encoded_len, evict_header_size, is_evict_magic, EvictedBlock, EVICT_HEADER_SIZE, EVICT_MAGIC};
pub use records::{alt_suites, PersistenceStore};
pub use sync::{projection_key_epoch, RecordReseal};
pub(crate) use history::COMMIT_HEAD_KEY;
pub(crate) use keys::{
    load_key_ring, lost_header_key_ring, recovery_key_ring, recovery_writer_set, sealed_epoch, store_key_ring, write_undone,
};
pub(crate) use lift::take_commit_head_unit;
pub(crate) use records::unit_record_raw_size;
use evicted::*;
use fragments::*;
use history::*;
use keys::*;
use meta::*;
use names::*;
use records::*;
use wal::*;

// ── DirEntry ──────────────────────────────────────────────────────────────────

/// One immediate child returned by [`Engine::list_dir`].
///
/// # `uuid` field
///
/// - `Some(uuid)` — the child's path is a registered unit in the `KeyCatalog`
///   (i.e. it was created via [`Engine::create_unit`] or [`Engine::mkdir`]).
/// - `None` — the child is a **pure intermediate directory**: a path segment
///   that appears as a prefix in one or more deeper paths but has no unit of
///   its own registered at this path.  Pure intermediate directories cannot
///   be read/written; they exist solely as path structure.
///
/// # `is_dir` field
///
/// `true` in two cases:
/// 1. The child has deeper registered descendants (intermediate directory).
/// 2. The child is a **meta-only unit** (created via `mkdir`): its
///    `UnitRecord` has a Meta stream but no Content stream (D-13).
///
/// `false` means the child is a leaf file unit (has a Content stream and no
/// deeper descendants in the keyspace).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DirEntry {
    /// The entry's name: the bare path segment (no leading `/`, no trailing `/`).
    pub name: String,
    /// Whether this entry should be presented as a directory.
    pub is_dir: bool,
    /// UUID of the registered unit at this path, if any.
    pub uuid: Option<Uuid>,
}

/// Per-unit summary returned by [`Engine::unit_summary`].
///
/// Contains everything needed to populate a [`crate::inspect::UnitInfo`]
/// without decoding the unit record more than once.
#[derive(Debug, Clone)]
pub struct UnitSummary {
    /// 128-bit UUID of the unit.
    pub uuid: Uuid,
    /// `true` if this is a meta-only unit (directory); `false` for files.
    pub is_dir: bool,
    /// Logical byte length of the content stream (0 for directories).
    pub size: u64,
    /// Number of fragments in the content stream (0 for directories).
    pub fragment_count: u64,
    /// Current version counter: maximum `unit_map` entry in the content stream
    /// (or meta stream for directories), `0` when the stream is empty.
    pub version: u64,
}

/// Cleartext per-unit sync state returned by [`Engine::sync_manifest`].
///
/// Contains everything the sync layer needs to compute a block-granular diff
/// without decrypting any content.  No plaintext bytes are exposed here.
#[derive(Debug, Clone)]
pub struct UnitSyncState {
    /// 128-bit UUID of the unit (the stable sync identity).
    pub uuid: Uuid,
    /// The raw key (path bytes) by which this unit is registered in the
    /// `KeyCatalog`.  Needed by the sync layer to call `export_record(key)`.
    pub key: Vec<u8>,
    /// The content stream's version vector.
    pub vv: VersionVector,
    /// Per-fragment version counters ([`StreamMeta::versions`]).
    pub frag_versions: Vec<BlockVersion>,
    /// Per-fragment presence flags (parallel to `frag_versions`).
    ///
    /// `present[f] == false` iff fragment `f`'s location is a hole sentinel
    /// (`BlockLoc { addr: 0, len: 0 }`), meaning the fragment's ciphertext is
    /// not stored locally.  The sync layer uses this to trigger a re-pull for
    /// fragments that were imported via `import_record` but whose blocks were
    /// never fetched (e.g. after a crash between record import and block
    /// download).
    pub present: Vec<bool>,
    /// Whether the unit is removed (a tombstone).  Its fragments need no
    /// block: [`Engine::gc`] releases them after a while.
    pub removed: bool,
    /// Byte length of the last fragment (needed to supply `frag_len` to
    /// `import_block` for the last fragment).
    pub last_frag_length: u32,
    /// Fragment-size exponent: `fragsize = 1 << fragsize_exp`.
    /// Used to compute the logical byte length for non-last fragments.
    pub fragsize_exp: u8,
}

/// Summary of a single strain of a unit ([`Engine::unit_strains`]).
///
/// "Primary" is always index 0; concurrent strains follow in registration order.
/// When there is no conflict, `unit_strains` returns a single-element vec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrainInfo {
    /// Human-readable conflict marker + message (§5 "Marker + Message").
    ///
    /// A short, UI-surfaceable description of this strain: whether it is the
    /// primary or a concurrent (diverged) strain, its logical size, and its
    /// version-vector position.  The spec requires a strain-split to carry a
    /// "Marker + Message"; this field is the message a surface (FUSE marker,
    /// CLI, SDK) renders so a user can tell the strains apart.
    pub message: String,
    /// Version vector of this strain's content stream.
    pub vv: crate::version::vector::VersionVector,
    /// Logical byte size of this strain's content.
    pub size: u64,
    /// Per-fragment version counters for this strain's content stream.
    ///
    /// Parallel to `locations`; used by the sync layer to compute block-pull
    /// lists for secondary (concurrent) strains whose blocks are stored as
    /// holes locally and must be fetched from the transport.
    pub frag_versions: Vec<crate::block::BlockVersion>,
    /// Per-fragment presence flags (parallel to `frag_versions`).
    ///
    /// `true` iff the fragment's local storage location is NOT a hole sentinel.
    pub present: Vec<bool>,
    /// Byte length of the last fragment (for `import_block`'s `frag_len` arg).
    pub last_frag_length: u32,
    /// Fragment-size exponent: `fragsize = 1 << fragsize_exp`.
    pub fragsize_exp: u8,
}

/// Resolution choice for [`Engine::resolve_conflict`].
pub enum Resolution {
    /// Keep strain `i`'s content verbatim (0 = primary).
    ChooseStrain(usize),
    /// Use caller-supplied merged bytes.
    MergedContent(Vec<u8>),
}

/// The Phase-1 constant: the public root key of a container made without a key.
///
/// It gives no confidentiality.  Whoever wants that passes a root key
/// ([`Engine::create_with_key`], [`Engine::open_with_key`]).
///
/// `pub(crate)` so that the keyless constructors (`Engine::create`,
/// `Engine::create_with_cipher`, `Engine::open`) can delegate to the keyed
/// variants while passing the Phase-1 constant as the root key.
pub const PHASE1_KEY: [u8; 32] = [0x42u8; 32];

/// Maximum-fragment-size exponent stored in the container header / used as the
/// `max_exp` clamp for [`derive_fragsize_exp`].  `2^22 = 4 MiB`.
const MAX_FRAGSIZE_EXP: u8 = 22;

/// The largest content of a unit: 1 TiB.  Every write writes the record with
/// all its fragments anew, and a sync carries its signed part in one body of
/// at most 16 MiB; at this size it has 262 144 fragments, about 18 MiB, and a
/// signed part of 10 MiB.  Before, there was no limit, and `truncate -s 1E`
/// on a file ended the process out of memory.
pub const MAX_UNIT_SIZE: u64 = 1 << 40;

/// An empty buffer with room for `len` bytes of content, or an error when the
/// memory has none: a sparse file can be far longer than the memory, and
/// `Vec::with_capacity` ends the process there.
fn content_buffer(len: u64) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    grow_buffer(&mut out, len)?;
    Ok(out)
}

/// Room for `len` bytes in all in `out`, or an error ([`content_buffer`]).
fn grow_buffer(out: &mut Vec<u8>, len: u64) -> Result<()> {
    let more = usize::try_from(len).map(|len| out.try_reserve_exact(len.saturating_sub(out.len())));
    if !matches!(more, Ok(Ok(()))) {
        return Err(Error::Io(std::io::Error::new(
            std::io::ErrorKind::OutOfMemory,
            format!("a content of {len} bytes does not fit into the memory; read it in parts (read_at)"),
        )));
    }
    Ok(())
}

fn check_unit_size(size: u64) -> Result<()> {
    if size > MAX_UNIT_SIZE {
        return Err(Error::TooLarge { size, max: MAX_UNIT_SIZE });
    }
    Ok(())
}

/// Maximum number of entries kept in the path→uuid resolve cache before it is
/// cleared wholesale (simple clear-on-full policy).  4 096 entries cover a
/// typical working set (1 000-unit container fits comfortably); once the limit
/// is reached the cache is emptied so no unbounded growth occurs.
const RESOLVE_CACHE_CAP: usize = 4096;

/// The integrated write-path engine for a single container.
///
/// Owns the backend, the active container header, the allocator, and the two
/// catalogs.  The mount, the sync layer, the tools and the FFI all work on it.
pub struct Engine {
    backend: Backend,
    header: ContainerHeader,
    alloc: Allocator,
    key_catalog: KeyCatalog,
    id_catalog: IdCatalog,
    /// Units and paths changed since the last commit (format v13).
    /// Fed from the catalogs' touched sets on every publish; read and reset
    /// by [`Self::commit_scope`] and [`Self::commit`].
    changes: crate::version::changes::ChangeSet,
    /// Crash-simulation seam (tests only): when `true`, [`Self::publish`] runs
    /// the full write path up to and *including* the single flush barrier, but
    /// **skips the final [`ContainerHeader::commit`]** — modelling a crash in the
    /// window between "everything durable" and "new roots published".  The new
    /// blocks, record, and CoW catalog nodes are on disk but unreachable from the
    /// still-active old header.  Off by default.
    suppress_commit: bool,
    /// Observable seam: counts the number of times the head `UnitRecord` has
    /// been decoded inside [`Self::read_at`].  Incremented once per `read_at`
    /// call (after the single `read_unit_record` that materialises the head
    /// record).  A `Cell<u64>` is used so the counter is interior-mutable
    /// through the `&self` read-path signature without requiring `&mut self`.
    ///
    /// Always present (not `#[cfg(test)]`) so the field layout is identical in
    /// all profiles; the cost is a single `u64` increment per `read_at` call.
    unit_record_decode_count: AtomicU64,
    /// Observable seam (v11 O(1) mount): counts unit-record decodes performed by
    /// [`Self::rebuild_allocator`] during the last open.  Under the in-place model
    /// this equals the number of LIVE units (head-only walk); the old parent-chain
    /// walk would make it O(total history).  The O(1)-mount test asserts it stays
    /// at the live-unit count no matter how deep the version history is.
    mount_head_decodes: AtomicU64,
    /// Injectable clock for eviction-block timestamping.
    ///
    /// When `Some(ts)`, newly-written fragments are recorded in
    /// `fragment_write_timestamps` with `ts` as their creation time.  When a
    /// fragment is later evicted (on the next overwrite), the stored timestamp
    /// is used to stamp the evicted block.  `None` means the system clock is
    /// used instead.
    eviction_clock: Mutex<Option<i64>>,
    /// In-memory per-fragment write timestamps.
    ///
    /// Maps `(uuid, frag)` → the UTC timestamp (seconds) at which that
    /// fragment was last written.  Populated by `write_with_timestamp` (for
    /// deterministic tests) and by the system-clock path (for production).
    /// When a fragment is evicted to the tail, its creation timestamp is read
    /// from this map so the evicted block carries the age of the original
    /// content, not the age of the eviction event.
    fragment_write_timestamps: HashMap<(Uuid, FragIndex), i64>,
    /// Per unit when the content that map does not know was written at the
    /// latest ([`Engine::date_content`]).
    content_dates: HashMap<Uuid, i64>,
    /// The same for the units that one does not know: before this session.
    session_date: i64,
    /// v11 (D-17): fragments already given an in-place undo image in the current
    /// (uncommitted) transaction, so a repeat overwrite of the same fragment in a
    /// batch does not write a second undo image pointing at an uncommitted value.
    /// Keeps exactly one undo image per fragment per transaction (the pre-batch
    /// committed value).  Cleared by [`Self::publish`] on a real commit.
    inplace_undo_journaled: std::collections::HashSet<(Uuid, FragIndex)>,
    /// Directories whose entries changed since the last publish, and when
    /// ([`Engine::entries_changed`]).
    dir_times: HashMap<Uuid, (i64, u32)>,
    /// `commit_seq` of the header this engine opened, or wrote the list of free
    /// extents for: a list that is still there is written anew only after a commit.
    opened_seq: u64,
    /// Whether the allocator knows every free block below the frontier
    /// ([`Self::free_unreachable`] ran in this session).
    gaps_found: bool,
    /// See [`Self::without_old_versions`].
    drop_replaced: bool,
    /// Crash-simulation seam (tests only): when `true`, [`Self::stage_write`]
    /// aborts with an error the moment ALL of a write's in-place undo copies are
    /// written and made durable by the single batched barrier, but BEFORE the
    /// first live slot is overwritten — the precise "after tail copy, before
    /// in-place apply" crash window (D-17).  On reopen the still-active old header
    /// names the pre-overwrite version and the undo copies are harmless (no live
    /// slot was touched).  Off by default; kept always-compiled so the field
    /// layout is identical in all profiles.
    crash_after_tail_copy: bool,
    /// Crash-simulation seam (tests only): when `Some(k)`, [`Self::stage_write`]
    /// aborts AFTER applying `k` of the batch's deferred in-place slot overwrites
    /// but BEFORE the header commit — the "mid in-place apply batch" window.  The
    /// undo copies for EVERY fragment are already durable (the batched barrier ran
    /// before any apply), so on reopen the D-17 undo rolls ALL touched fragments —
    /// the `k` already-applied slots and the untouched rest — back to the
    /// pre-overwrite version.  This proves the coalesced barrier preserves the
    /// per-fragment crash-safety guarantee.  Off by default.
    crash_after_n_inplace: Option<usize>,
    /// Bounded in-memory path→uuid resolve cache.
    ///
    /// Caches the result of `KeyCatalog::get_path` (the trie walk) so that
    /// repeated `uuid_for_path` calls on the same path take ~O(1) instead of
    /// O(depth) trie reads via `pread`.
    ///
    /// # Correctness / invalidation
    ///
    /// Every mutation that can change the path→uuid mapping MUST invalidate
    /// the affected key(s):
    /// - `create_unit_inner(path)` → inserts a new mapping; we remove `path`
    ///   from the cache so the next lookup re-reads from the trie (which now
    ///   has the new uuid).  This also handles the recreate-after-remove case.
    /// - `rename(old, new)` → removes both `old` and `new` from the cache.
    /// - `remove(path)` → removes `path` from the cache.
    ///
    /// Using per-key invalidation (rather than a full clear) is sufficient and
    /// still correct: unaffected paths are never stale.
    ///
    /// # Bound
    ///
    /// The cache is capped at `RESOLVE_CACHE_CAP` entries.  When it is full
    /// the entire cache is cleared before the new entry is inserted (simple
    /// clear-on-full; avoids unbounded memory growth in long-lived sessions
    /// with many distinct paths).
    ///
    /// # Thread safety
    ///
    /// `Engine` does not implement `Sync` (the `RefCell` and `Cell` fields
    /// prevent it), so single-threaded use (the common case) needs only a
    /// `RefCell`.  If `Engine` ever needs to be shared across threads these
    /// would become `Mutex`/`RwLock`; for now `RefCell` is the right choice.
    resolve_cache: Mutex<HashMap<String, Uuid>>,
    /// LRU cache of decoded head records (see [`RecordCache`]).  Turns the
    /// per-read-op record re-decode into a one-time cost.  `RefCell` so the read
    /// path (`&self`) can populate it.
    record_cache: Mutex<RecordCache>,

    /// Fragments a read opened and took a part of.
    open_fragments: Mutex<read::OpenFragments>,
    /// WAL region metadata (`Some` when WAL mode is active).
    wal: Option<WalState>,
    /// Whether this session asked for WAL mode ([`Engine::enable_wal`]).  One
    /// that found the region an earlier session left did not.
    wal_asked_for: bool,
    /// In-memory write overlay: uuid → sorted (offset → plaintext) map.
    /// Populated by `write_async`; consumed by `checkpoint`.
    /// Uses `RefCell` so the read path (`&self`) can consult it.
    wal_overlay: Mutex<WalOverlay>,
    /// When `Some(seq)`: the next `publish()` sets `header.wal_applied_seq = seq`.
    /// Cleared by `publish()` after use.
    pending_wal_applied_seq: Option<u64>,
    /// Local host alias used to identify this replica in the unit version vector
    /// and in fragment-version dots.  Defaults to `0` (a container with a
    /// single writer).  Set via [`Self::set_local_alias`] for multi-replica usage.
    local_alias: crate::version::vector::HostAlias,
    /// Name events of the imports since the last `take_binding_events`.
    binding_events: Vec<BindingEvent>,
    /// Incoming removals of directories that still had entries, checked
    /// again by `finish_import_round`.
    pending_dir_removals: Vec<(Uuid, crate::unit::Binding)>,
    /// The name conflicts ([`Self::name_conflicts`]), read on first use and
    /// written by the next publish after a change
    /// ([`Self::stage_conflicts`]).
    conflicts: Mutex<Option<binding::ConflictList>>,
    /// The links of the commits read so far (`None`: a unit without a path
    /// that is no commit).  A commit does not change.
    commit_links: Mutex<HashMap<Uuid, Option<Links>>>,
    /// `commit_seq` of the header at which [`Self::settle_commits`] last found
    /// every commit in its place.
    commits_settled: Option<u64>,
    /// Per-container root key.  All AEAD operations (block encryption, catalog
    /// encryption, unit records) are keyed under this value.  Set to
    /// [`PHASE1_KEY`] by the keyless constructors; callers that need
    /// per-container keys use `create_with_key` / `open_with_key`.
    root_key: [u8; 32],
    /// Ed25519 signing key for this engine instance, present when the container
    /// was created/opened in Signed mode with the signing seed.
    ///
    /// NEVER log or debug-print this field.
    signing_key: Option<crate::crypto::sign::SigningKeyHandle>,
    /// Optional override for this peer's ranked capability set.
    ///
    /// When `None` (the default), [`Self::ranked_caps`] runs the real
    /// `rank_capabilities` benchmark over the registered suite set.  When
    /// `Some(...)`, the override is returned verbatim — a deterministic test seam
    /// that lets a test force a specific negotiated suite without depending on the
    /// host's benchmark timings.  Production code never sets this.
    ranked_caps_override: Option<Vec<crate::crypto::bench::RankedCap>>,
    /// Current verified Writer-Set.
    ///
    /// Present when the container is in `SignMode::WriterSet` mode and the
    /// sealed Writer-Set blob has been loaded and owner-signature-verified.
    /// `None` for `Unsigned`/`Signed` containers.
    writer_set: Option<crate::version::writerset::WriterSet>,
    /// The key ring the header names (v14: version 3 with
    /// the integrity key): the root keys of earlier key epochs.  A container
    /// before v14 may hold a ring of version 1 or 2, or none (empty).
    key_ring: crate::crypto::key_ring::Ring,
    /// The integrity key a grant v3 carried.  Counts only for a
    /// container before v14 whose ring has none, see `integrity_key`.
    grant_integrity_key: Option<[u8; 32]>,
    /// `true` when the engine must not change its container: opened with
    /// [`Self::open_read_only`] / [`Self::open_read_only_section`], or a sealed
    /// archive (whatever the backend).  The backend refuses every write in
    /// that case as well; this flag makes [`Self::publish`] refuse up front.
    read_only: bool,
    /// The path index of a **sealed archive** ([`crate::archive`]), which
    /// replaces both catalog tries; `None` for every other container.  When
    /// present, all catalog lookups go through it (see `cat_*`).
    sealed: Option<crate::archive::SealedIndex>,
    /// Nesting depth of guarded public operations (see `guarded`).
    op_depth: u32,
    /// A write does not change the fragment size (see `guarded_cut`).
    keep_cut: bool,
    /// Tail copies and fragment stamps of the running guarded operation, and
    /// of the operations before it inside an open savepoint.
    op_journal: Vec<OpEntry>,
    /// Open savepoints of inner transactions ([`Engine::transaction`]).
    savepoints: u32,
    /// Seed and counter of the UUIDs a test fixed ([`Engine::debug_seed_uuids`]).
    #[cfg(any(test, feature = "test-hooks"))]
    uuid_seed: Option<(u64, u64)>,
}

/// The staged state inside a batch or transaction that a failed operation or
/// inner transaction returns to ([`Engine::undo_failed_op`]).
struct Savepoint {
    header: ContainerHeader,
    key_root: BlockAddr,
    id_root: BlockAddr,
}

/// What a guarded operation did that its failure must take back.
#[derive(Debug, Clone)]
enum OpEntry {
    /// A copy of `version` of fragment `frag` written to the tail at `loc`;
    /// `inplace_addr != 0` marks the undo image of an in-place overwrite.
    /// `shift` is [`Allocator::tail_moved`] when the copy was placed.
    TailCopy { uuid: Uuid, frag: FragIndex, version: BlockVersion, loc: BlockLoc, inplace_addr: u64, shift: u64 },
    /// `fragment_write_timestamps[(uuid, frag)]` before the operation set it.
    Stamp { uuid: Uuid, frag: FragIndex, prev: Option<i64> },
    /// `(uuid, frag)` entered `inplace_undo_journaled` in this operation.
    Journaled { uuid: Uuid, frag: FragIndex },
    /// `dir_times[dir]` before the operation set it.
    DirTime { dir: Uuid, prev: Option<(i64, u32)> },
    /// The entry `at` of the conflict list before the operation changed it,
    /// and whether the list was the stored one.
    Conflict { at: u64, prev: Option<Box<NameConflict>>, stored: bool },
    /// A checkpoint inside a batch applied the pending asynchronous writes
    /// to the staged head and cleared the overlay; `overlay` and `pending`
    /// (`pending_wal_applied_seq`) are the values before it.  Going back to
    /// the savepoint drops the applied writes, so the overlay must return
    /// (a failed `commit` inside a batch lost them in the session,
    /// and the batch commit published `wal_applied_seq` past them).
    WalCheckpoint { overlay: WalOverlay, pending: Option<u64> },
}

impl Engine {

    // ── Catalog lookups: sealed index or tries ───────────────────────────────

    fn cat_get_path(&self, path: &[u8]) -> Result<Option<Uuid>> {
        match &self.sealed {
            Some(index) => Ok(index.get_path(path)),
            None => self.key_catalog.get_path(&self.backend, path),
        }
    }

    fn cat_scan_paths(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Uuid)>> {
        match &self.sealed {
            Some(index) => Ok(index.scan_paths(prefix)),
            None => self.key_catalog.scan_paths(&self.backend, prefix),
        }
    }

    /// Every catalog key bound to `uuid`, sorted.
    fn cat_paths_of(&self, uuid: &Uuid) -> Result<Vec<Vec<u8>>> {
        match &self.sealed {
            Some(index) => {
                Ok(index.scan_paths(&[]).into_iter().filter(|(_, u)| u == uuid).map(|(k, _)| k).collect())
            }
            None => self.key_catalog.paths_of(&self.backend, uuid),
        }
    }

    fn cat_get_uuid(&self, uuid: &Uuid) -> Result<Option<u64>> {
        match &self.sealed {
            Some(index) => Ok(index.get_uuid(uuid)),
            None => self.id_catalog.get_uuid(&self.backend, uuid),
        }
    }

    fn cat_scan_all(&self) -> Result<Vec<(Uuid, u64)>> {
        match &self.sealed {
            Some(index) => Ok(index.scan_all()),
            None => self.id_catalog.scan_all(&self.backend),
        }
    }

    /// The UUID of a new unit or commit: random, or the next one of the
    /// sequence a test fixed.
    fn fresh_uuid(&mut self) -> Uuid {
        #[cfg(any(test, feature = "test-hooks"))]
        if let Some((seed, n)) = &mut self.uuid_seed {
            let mut input = [0u8; 16];
            input[..8].copy_from_slice(&seed.to_le_bytes());
            input[8..].copy_from_slice(&n.to_le_bytes());
            *n += 1;
            return crate::catalog::trie::hash128(&input);
        }
        crate::catalog::trie::new_uuid()
    }
}

#[cfg(test)]
mod buffer_tests {
    use super::*;

    /// More than the memory has is an error, and what is there stays.
    #[test]
    fn a_buffer_that_does_not_fit_is_an_error() {
        for len in [1u64 << 62, u64::MAX] {
            assert!(matches!(content_buffer(len), Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::OutOfMemory), "{len}");
        }
        let mut b = content_buffer(5).unwrap();
        b.extend_from_slice(b"abcde");
        assert!(grow_buffer(&mut b, 1 << 62).is_err());
        assert_eq!(b, b"abcde");
        grow_buffer(&mut b, 100).unwrap();
        assert!(b.capacity() >= 100 && b == b"abcde");
        grow_buffer(&mut b, 3).unwrap();
        assert_eq!(b, b"abcde");
    }
}

#[cfg(test)]
mod maintenance_tests {
    use super::*;

    const LEN: usize = 60_000;

    fn content(n: u8) -> Vec<u8> {
        (0..LEN).map(|i| (i as u8).wrapping_mul(31).wrapping_add(n)).collect()
    }

    /// The addresses of the content of `path`.
    fn blocks(e: &Engine, path: &str) -> Vec<u64> {
        let uuid = e.uuid_for_path(path).unwrap();
        let head = e.cat_get_uuid(&uuid).unwrap().unwrap();
        let rec = e.read_head_record(head).unwrap();
        rec.streams[StreamKind::Content as usize].iter().flat_map(|sm| &sm.frags).map(|f| f.loc.addr).collect()
    }

    /// Units one behind the other, the first of them emptied: each moves into
    /// what the one before it left.  Before, a debug build took that for a
    /// block assigned twice and panicked.
    #[test]
    fn defrag_moves_units_into_the_blocks_it_freed() {
        let mut e = Engine::create_in_memory_with_key([7u8; 32]).unwrap();
        let paths: Vec<String> = (0..6).map(|n| format!("/u{n}")).collect();
        e.transaction(|e| {
            for (n, p) in paths.iter().enumerate() {
                e.create_unit(p)?;
                e.write(p, 0, &content(n as u8))?;
            }
            Ok(())
        })
        .unwrap();
        // `defrag` only moves units without older records; `gc` drops those.
        e.gc(4_000_000_000, &GcOptions::default()).unwrap();
        let first = (0..paths.len()).min_by_key(|&n| blocks(&e, &paths[n])[0]).unwrap();
        let before: Vec<Vec<u64>> = paths.iter().map(|p| blocks(&e, p)).collect();
        e.truncate(&paths[first], 0).unwrap();
        let want = |n: usize| if n == first { Vec::new() } else { content(n as u8) };
        let report = e.defrag().unwrap();
        let after: Vec<Vec<u64>> = paths.iter().map(|p| blocks(&e, p)).collect();
        let reused = (0..paths.len())
            .filter(|&n| n != first)
            .flat_map(|n| after[n].iter().map(move |a| (n, a)))
            .filter(|&(n, a)| (0..paths.len()).any(|m| m != n && m != first && before[m].contains(a)))
            .count();
        assert!(reused > 0, "no unit moved into a block another one left: {before:x?} -> {after:x?}");
        assert!(report.blocks_moved >= reused as u64);
        let reopened = Engine::open_in_memory_with_key(e.snapshot().unwrap(), [7u8; 32]).unwrap();
        for e in [&e, &reopened] {
            for (n, p) in paths.iter().enumerate() {
                assert_eq!(e.read(p).unwrap(), want(n), "{p}");
            }
            assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
        }
    }

    /// An engine with `/a` in two versions, the first of them in the tail and
    /// named by no commit, and `/b`; returns the first version of `/a`.
    fn with_history() -> (Engine, BlockVersion) {
        let mut e = Engine::create_in_memory_with_key([7u8; 32]).unwrap();
        for p in ["/a", "/b"] {
            e.create_unit(p).unwrap();
            e.write(p, 0, &content(1)).unwrap();
        }
        let first = e.history("/a").unwrap()[0];
        e.write("/a", 0, &content(2)).unwrap();
        assert_eq!(e.checkout("/a", first).unwrap(), content(1));
        (e, first)
    }

    /// `evict`, `defrag` and `gc` free what the committed state names once
    /// their own commit is durable, so they do not run inside a batch.
    /// Before, `evict` and `defrag` did: the next write of the batch took the
    /// blocks, and a crash or a rollback came back to overwritten content.
    #[test]
    fn maintenance_is_refused_inside_a_batch() {
        let (mut e, first) = with_history();
        let now = 4_000_000_000;
        let refused = |e: &mut Engine| {
            let drop_all = EvictionStrategy::Horizon { keep: 0 };
            let results = [
                e.evict_with_strategy(now, drop_all).map(|_| ()),
                e.defrag().map(|_| ()),
                e.gc(now, &GcOptions::default()).map(|_| ()),
            ];
            for r in results {
                assert!(matches!(&r, Err(Error::Integrity(m)) if m.contains("write batch")), "{r:?}");
            }
        };
        let rolled_back: Result<()> = e.transaction(|e| {
            refused(e);
            e.write("/b", 0, &content(3))?;
            Err(Error::NotFound("the end of the transaction".into()))
        });
        assert!(rolled_back.is_err());
        assert_eq!(e.checkout("/a", first).unwrap(), content(1));
        assert_eq!(e.read("/b").unwrap(), content(1));

        e.begin_batch();
        refused(&mut e);
        e.write("/b", 0, &content(4)).unwrap();
        // A crash inside the batch, then its commit.
        let crashed = Engine::open_in_memory_with_key(e.snapshot().unwrap(), [7u8; 32]).unwrap();
        assert_eq!(crashed.checkout("/a", first).unwrap(), content(1));
        assert_eq!(crashed.read("/b").unwrap(), content(1));
        e.commit_batch().unwrap();
        assert_eq!(e.checkout("/a", first).unwrap(), content(1));

        let report = e.evict_with_strategy(now, EvictionStrategy::Horizon { keep: 0 }).unwrap();
        assert!(report.dropped > 0 && report.dropped == report.scanned, "{report:?}");
        e.defrag().unwrap();
        e.gc(now, &GcOptions::default()).unwrap();
        assert_eq!((e.read("/a").unwrap(), e.read("/b").unwrap()), (content(2), content(4)));
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
    }

    /// An `evict` whose commit fails has dropped nothing: the versions stay
    /// readable, and later writes do not take their blocks.  Before, they were
    /// free from then on although the container still named them.
    #[test]
    fn a_failed_evict_keeps_the_versions() {
        let (mut e, first) = with_history();
        e.read_only = true;
        let r = e.guarded(|e| e.evict_unguarded(4_000_000_000, EvictionStrategy::Horizon { keep: 0 }, &HashSet::new(), 0));
        e.read_only = false;
        assert!(r.is_err());
        for n in 3..6 {
            e.write("/b", 0, &content(n)).unwrap();
        }
        let reopened = Engine::open_in_memory_with_key(e.snapshot().unwrap(), [7u8; 32]).unwrap();
        for e in [&e, &reopened] {
            assert_eq!(e.checkout("/a", first).unwrap(), content(1));
            assert_eq!(e.read("/b").unwrap(), content(5));
            assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
        }
    }
}
