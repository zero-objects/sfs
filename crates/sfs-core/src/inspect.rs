//! Read-only introspection of an sfs container.
//!
//! Each function takes `&Engine` and returns a plain data struct (public
//! fields).  No serialization here — the CLI layer (`sfs-tools`) renders.
#![forbid(unsafe_code)]

use crate::crypto::{CIPHER_AES256_GCM, CIPHER_AES256_GCM_NT, CIPHER_AES256_GCM_RT, CIPHER_NONE, CIPHER_XTS_AES256};
use crate::version::store::Engine;

/// Summary of key container properties, filled by [`container_info`].
///
/// All fields are plain primitives; the CLI layer renders them as needed.
#[derive(Debug, Clone)]
pub struct ContainerInfo {
    /// Human-readable **content** cipher name (`header.content_cipher`).
    ///
    /// `"none"` (id 0), `"aead-gcm"` (AES-256-GCM, tag in the block, id 1),
    /// `"aead-gcm-rt"` (AES-256-GCM, tag in the record, id 3), `"xts"`
    /// (AES-256-XTS, id 2), or `"unknown-<id>"` for any unrecognised suite.  The metadata
    /// cipher (`header.cipher`) is always GCM in v10 (Security-Fix #5) and is
    /// therefore not surfaced here.
    pub cipher: String,

    /// On-disk format version from the container header.
    pub format_version: u32,

    /// Monotonically increasing commit sequence counter (header).
    pub commit_seq: u64,

    /// Total container file length in bytes.
    pub container_len: u64,

    /// Allocator live high-water-mark (head side), in bytes.
    pub live_hwm: u64,

    /// Allocator eviction-tail low address, in bytes.
    pub tail_low: u64,

    /// Number of live units (entries reachable from the catalog root); `None`
    /// when the key catalog does not read.
    pub unit_count: Option<u64>,

    /// Signing mode: `"unsigned"`, `"signed"`, or `"writer-set"`.
    pub sign_mode: String,

    /// Human-verifiable fingerprint of this container's own signing identity
    /// (`header.writer_pubkey`), when signing is active and the key is set.
    pub signer_fingerprint: Option<String>,

    /// Fingerprint of the Writer-Set owner identity (writer-set mode only).
    pub owner_fingerprint: Option<String>,

    /// Fingerprints of every current authorized writer (writer-set mode).
    pub writer_fingerprints: Vec<String>,
}

/// Map a raw [`CipherSuiteId`] to a human-readable string.
fn cipher_name(id: u16) -> String {
    match id {
        CIPHER_NONE => "none".to_string(),
        CIPHER_AES256_GCM => "aead-gcm".to_string(),
        CIPHER_AES256_GCM_RT => "aead-gcm-rt".to_string(),
        CIPHER_AES256_GCM_NT => "aead-gcm-nt".to_string(),
        CIPHER_XTS_AES256 => "xts".to_string(),
        other => format!("unknown-{other}"),
    }
}

/// Allocator space statistics returned by [`space_stats`].
///
/// The container is partitioned into three contiguous regions that together
/// cover every byte from `0` to `container_len`:
///
/// ```text
/// ┌─────────────────┬──────────────────┬──────────────────┐
/// │   head region   │   free gap       │   tail region    │
/// │  [0, live_hwm)  │ (gap, see below) │ [tail_low, end)  │
/// └─────────────────┴──────────────────┴──────────────────┘
/// ```
///
/// Partition invariant (always holds):
/// `container_len == live_bytes + free_bytes + evicted_bytes`
///
/// **Note on `live_bytes`:** this is an *absolute* byte address from offset 0,
/// so it includes the header and reserved regions before the data start, as
/// well as all allocated catalog and live-mid blocks up to the live frontier.
#[derive(Debug, Clone)]
pub struct SpaceStats {
    /// Total container file length in bytes.
    pub container_len: u64,
    /// Head-side live frontier in bytes (absolute from offset 0; includes
    /// header/catalog region up to the live high-water-mark).
    pub live_bytes: u64,
    /// Tail-side eviction region in bytes (`container_len - tail_low`).
    pub evicted_bytes: u64,
    /// Gap between the live frontier and the eviction tail, in bytes
    /// (`tail_low - live_hwm`, clamped to 0 if they overlap).
    pub free_bytes: u64,
    /// Bytes in blocks freed in this session, inside the two regions: the next
    /// writes take them first.
    pub reusable_bytes: u64,
    /// The part of `reusable_bytes` in the eviction tail.  Old versions take
    /// it, new data only after `Engine::make_room` or `Engine::gc`.
    pub reusable_tail_bytes: u64,
    /// Minimum allocation granularity (fragsize floor), in bytes.
    /// Equal to `1 << FRAGSIZE_FLOOR_EXP` (currently 4096).
    pub block_size: u64,
    /// `(start, end)` byte range of the head/live region: `(data_start, live_hwm)`.
    pub head_region: (u64, u64),
    /// `(start, end)` byte range of the eviction/tail region: `(tail_low, container_len)`.
    pub tail_region: (u64, u64),
}

/// Return allocator space statistics for the container.
///
/// This is a pure read — no writes, no locks, no side effects.
pub fn space_stats(engine: &Engine) -> SpaceStats {
    let container_len = engine.container_len();
    let live_bytes = engine.alloc_live_hwm();
    let tail_low = engine.alloc_tail_low();
    // saturating: a corrupt container may have tail_low > container_len
    // (fsck::check reports that as an allocator issue); inspect must not panic.
    let evicted_bytes = container_len.saturating_sub(tail_low);
    let free_bytes = tail_low.saturating_sub(live_bytes);
    let block_size = 1u64 << crate::block::FRAGSIZE_FLOOR_EXP;
    let data_start = engine.alloc_data_start();
    SpaceStats {
        container_len,
        live_bytes,
        evicted_bytes,
        free_bytes,
        reusable_bytes: engine.alloc_freed_bytes(),
        reusable_tail_bytes: engine.alloc_freed_tail_bytes(),
        block_size,
        head_region: (data_start, live_bytes),
        tail_region: (tail_low, container_len),
    }
}

/// Return a snapshot of the container's header and allocation state.
///
/// This is a pure read — no writes, no locks, no side effects.
pub fn container_info(engine: &Engine) -> ContainerInfo {
    use crate::container::header::SignMode;
    use crate::crypto::fingerprint::fingerprint;

    let h = engine.header();
    let unit_count = engine.list("/").map(|v| v.len() as u64).ok();

    let (sign_mode, signer_fingerprint) = match h.sign_mode {
        SignMode::Unsigned => ("unsigned".to_string(), None),
        SignMode::Signed => (
            "signed".to_string(),
            (h.writer_pubkey != [0u8; 32]).then(|| fingerprint(&h.writer_pubkey)),
        ),
        SignMode::WriterSet => (
            "writer-set".to_string(),
            (h.writer_pubkey != [0u8; 32]).then(|| fingerprint(&h.writer_pubkey)),
        ),
    };
    let (owner_fingerprint, writer_fingerprints) = match engine.current_writer_set() {
        Some(ws) => (
            Some(fingerprint(&ws.owner_pubkey)),
            ws.writers.iter().map(fingerprint).collect(),
        ),
        None => (None, Vec::new()),
    };

    ContainerInfo {
        // Security-Fix #5: the metadata cipher (`h.cipher`) is ALWAYS GCM in
        // v10, so it carries no information.  Report the CONTENT cipher — the
        // suite that actually distinguishes a NONE / XTS / GCM container.
        cipher: cipher_name(h.content_cipher),
        format_version: h.format_version as u32,
        commit_seq: h.commit_seq,
        container_len: engine.container_len(),
        live_hwm: engine.alloc_live_hwm(),
        tail_low: engine.alloc_tail_low(),
        unit_count,
        sign_mode,
        signer_fingerprint,
        owner_fingerprint,
        writer_fingerprints,
    }
}

// ── Conflict listing ──────────────────────────────────────────────────────────

/// A unit that currently has concurrent strains (an unresolved conflict).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictInfo {
    /// Absolute path of the conflicted unit.
    pub path: String,
    /// Total number of strains (primary + concurrent), at least 2; 0 when one
    /// of them does not read.
    pub strain_count: usize,
}

/// Enumerate every unit in the container that has an unresolved conflict
/// (`concurrent_strains` non-empty).  Pure read.
///
/// Scans all registered paths (empty prefix) and keeps those where
/// [`Engine::has_conflict`] is true.
///
/// # Errors
///
/// A unit that does not read ends the listing: before, a damaged container had
/// no conflicts.
pub fn conflicts(engine: &Engine) -> crate::Result<Vec<ConflictInfo>> {
    let mut out = Vec::new();
    for path in engine.list("")? {
        if engine.has_conflict(path.as_bytes())? {
            // A strain that does not read is no reason to hide the conflict.
            let strain_count = engine.unit_strains(path.as_bytes()).map_or(0, |v| v.len());
            out.push(ConflictInfo { path, strain_count });
        }
    }
    Ok(out)
}

/// What reads, and what does not: a damaged entry is named, not left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing<T> {
    pub items: Vec<T>,
    pub unreadable: Vec<Unreadable>,
}

/// An entry of a [`Listing`] that does not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// The path of a unit, the id of a commit.
    pub name: String,
    pub error: String,
}

// ── Unit listing ─────────────────────────────────────────────────────────────

/// Per-unit summary returned by [`unit_list`] and [`unit_stat`].
///
/// All fields are plain primitives; the CLI layer renders them as needed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitInfo {
    /// Absolute path of the unit in the container keyspace.
    pub path: String,
    /// Lower-hex encoding of the unit's 128-bit UUID (32 hex characters).
    pub uuid: String,
    /// `true` for directories (meta-only units), `false` for files.
    pub is_dir: bool,
    /// Logical byte length of the content stream; `0` for directories.
    pub size: u64,
    /// Number of content-stream fragments; `0` for directories.
    pub fragment_count: u64,
    /// Current version counter (maximum `unit_map` entry in the content or
    /// meta stream, `0` when the stream is empty).
    pub version: u64,
}

/// Return a [`UnitInfo`] for every registered unit, sorted ascending by path,
/// and the units whose record does not read; before, those were missing from
/// the list without a word.
///
/// This is a pure read — no writes, no locks, no side effects.
///
/// # Errors
///
/// The key catalog does not read.
pub fn unit_list(engine: &Engine) -> crate::Result<Listing<UnitInfo>> {
    let mut list = Listing { items: Vec::new(), unreadable: Vec::new() };
    let mut paths = engine.list("/")?;
    paths.sort();
    for path in paths {
        match engine.unit_summary(&path) {
            Ok(summary) => list.items.push(unit_info(path, &summary)),
            Err(e) => list.unreadable.push(Unreadable { name: path, error: e.to_string() }),
        }
    }
    Ok(list)
}

/// Return a [`UnitInfo`] for the unit at `path`, or `None` if the path does
/// not exist.
///
/// This is a pure read — no writes, no locks, no side effects.
///
/// # Errors
///
/// The record of the unit does not read; before, that was `None` as well.
pub fn unit_stat(engine: &Engine, path: &str) -> crate::Result<Option<UnitInfo>> {
    match engine.unit_summary(path) {
        Ok(summary) => Ok(Some(unit_info(path.to_string(), &summary))),
        // A path that has a unit without a record is damage.
        Err(crate::Error::NotFound(_)) if matches!(engine.uuid_for_path(path), Err(crate::Error::NotFound(_))) => Ok(None),
        Err(e) => Err(e),
    }
}

fn unit_info(path: String, summary: &crate::version::store::UnitSummary) -> UnitInfo {
    UnitInfo {
        path,
        uuid: uuid_to_hex(&summary.uuid),
        is_dir: summary.is_dir,
        size: summary.size,
        fragment_count: summary.fragment_count,
        version: summary.version,
    }
}

// ── History + Commits ────────────────────────────────────────────────────────

/// Per-version summary returned by [`history`].
///
/// `version` is the monotonically-increasing `BlockVersion` counter stored in
/// the content-stream `unit_map`.  `commitish` is `Some` when a commit that
/// includes this exact `(unit, version)` pair has been found; `None` otherwise.
#[derive(Debug, Clone)]
pub struct VersionInfo {
    /// The raw `BlockVersion` (`u64`) from the content-stream `unit_map`.
    pub version: u64,
    /// Lower-hex commitish of the commit that pins this version, if any.
    pub commitish: Option<String>,
}

/// Per-commit summary returned by [`commits`].
///
/// All fields are plain primitives; the CLI layer renders them as needed.
#[derive(Debug, Clone)]
pub struct CommitInfo {
    /// Lower-hex encoding of the commit's 128-bit UUID (32 hex chars).
    pub commitish: String,
    /// Short single-line summary from the commit record.
    pub title: String,
    /// Full descriptive message from the commit record (may be empty).
    pub message: String,
    /// Lower-hex commitish strings of parent commits.
    pub parents: Vec<String>,
}

/// Convert a raw 16-byte UUID slice to a lower-hex string (32 chars).
fn uuid_to_hex(uuid: &crate::unit::Uuid) -> String {
    uuid.iter().fold(String::with_capacity(32), |mut s, b| {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Return a [`CommitInfo`] for every commit the container holds, each once,
/// sorted ascending by commitish: the commits reachable from HEAD over parent
/// links (commit units have no path since rc.3) and the commits stored under
/// `.sfs/commits/` (written before rc.3).  Those that do not read or decode
/// are named beside; their parents are then reached only through another
/// commit.  A parent that is not in this container (not synced) is left out.
///
/// This is a pure read — no writes, no locks, no side effects.
///
/// # Errors
///
/// The key catalog or the commit HEAD points to does not read.
pub fn commits(engine: &Engine) -> crate::Result<Listing<CommitInfo>> {
    let mut seen: std::collections::HashSet<crate::unit::Uuid> = std::collections::HashSet::new();
    let mut found = Vec::new();
    let mut unreadable = Vec::new();
    let mut stack: Vec<crate::unit::Uuid> = Vec::new();
    for path in engine.list(".sfs/commits/")? {
        match engine.read(&path).and_then(|b| crate::commit::Commit::decode(&b)) {
            Ok(commit) if seen.insert(commit.commitish) => {
                stack.extend(commit.parents.iter().copied());
                found.push(commit);
            }
            Ok(_) => {}
            Err(e) => unreadable.push(Unreadable { name: path, error: e.to_string() }),
        }
    }
    stack.extend(engine.commit_heads()?);
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match engine.commit_record(id).map(|record| record.commit) {
            Ok(commit) => {
                stack.extend(commit.parents.iter().copied());
                found.push(commit);
            }
            Err(crate::Error::NotFound(_)) => {}
            Err(e) => unreadable.push(Unreadable { name: uuid_to_hex(&id), error: e.to_string() }),
        }
    }
    let mut items: Vec<CommitInfo> = found
        .into_iter()
        .map(|commit| CommitInfo {
            commitish: uuid_to_hex(&commit.commitish),
            title: commit.title,
            message: commit.message,
            parents: commit.parents.iter().map(uuid_to_hex).collect(),
        })
        .collect();
    items.sort_by(|a, b| a.commitish.cmp(&b.commitish));
    Ok(Listing { items, unreadable })
}

/// Return the content-version history for `path`, newest first, each version
/// with a commit that holds it ([`Engine::history_with_commits`]); empty if
/// `path` does not exist or has no content stream.
///
/// This is a pure read — no writes, no locks, no side effects.
///
/// # Errors
///
/// A record of the history does not read; before, the history was empty then.
pub fn history(engine: &Engine, path: &str) -> crate::Result<Vec<VersionInfo>> {
    let states = match engine.history_with_commits(path) {
        Err(crate::Error::NotFound(_)) => return Ok(Vec::new()),
        states => states?,
    };
    let info = |(version, commits): (u64, Vec<[u8; 16]>)| VersionInfo {
        version,
        commitish: commits.first().map(uuid_to_hex),
    };
    Ok(states.into_iter().map(info).collect())
}
