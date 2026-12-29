//! Commit records: version-addressed snapshots that link a set of units to a
//! content-version pair for each, with lazy CoW pinning (D-19).
//!
//! # On-disk format of `Commit`
//!
//! ```text
//! COMMIT_MAGIC  [u8; 8]   — b"sfsc\x00c1\x00"
//! commitish     [u8; 16]
//! title_len     u32 LE
//! title         title_len bytes (UTF-8)
//! msg_len       u32 LE
//! message       msg_len bytes (UTF-8)
//! parents_len   u32 LE    — number of parent UUIDs
//! parents       parents_len × 16 bytes
//! entries_len   u32 LE    — number of (uuid, content_ver, meta_ver) tuples
//! entries       entries_len × (uuid[16] + content_ver:u64 LE + meta_ver:u64 LE)
//! CRC32         u32 LE    — over all preceding bytes
//! ```
//!
//! Format `c2` (magic `b"sfsc\x00c2\x00"`, since 1.0.0-rc.3) inserts the unit
//! paths after `entries`, one per entry and in the same order:
//!
//! ```text
//! paths_len     u32 LE    — equals entries_len
//! paths         paths_len × (path_len u32 LE + path bytes, UTF-8)
//! ```
//!
//! A commit records the path each unit had when it was committed, so reads at a
//! commit ([`crate::Engine::read_at_commit`]) keep working after `rename` or
//! `remove`.
//!
//! Format `c3` (magic `b"sfsc\x00c3\x00"`, since 1.0.0-rc.3) has the
//! `c2` layout (paths required, one per entry) followed by:
//!
//! ```text
//! scope_flag    u8        — 1: the commit covers every unit under `scope`
//!                           (Engine::commit_scope); 0: an explicit path list
//! scope_len     u32 LE    — number of prefixes (0 when scope_flag = 0)
//! scope         scope_len × (len u32 LE + prefix bytes, UTF-8)
//! pinned_by     entries_len × 16 bytes — commitish whose pin bitmap in the
//!               unit's record protects the entry's version; all-zero = none
//!               (the unit had no content)
//! ```
//!
//! A unit unchanged since an earlier commit is not pinned again: its entry
//! names the commit that pinned that version.
//!
//! Format `c4` (magic `b"sfsc\x00c4\x00"`, since 1.0.0-rc.3) is `c3` followed by
//!
//! ```text
//! states        entries_len × 8 bytes — content state of each entry
//!               (`StreamMeta::state_id`); all-zero = no content, or unknown
//! ```
//!
//! A version alone does not name a state: a replica that merged a change of
//! another one can hold a later state with the same highest version.  With the
//! state id a replica that receives the commit knows whether it has the state.
//!
//! [`Commit::encode`] writes `c4` when `states` is non-empty, `c3` when `scope`
//! is set or `pinned_by` is non-empty, `c2` when only `paths` is set, and `c1`
//! otherwise (byte-identical to earlier versions); [`Commit::decode`] reads all
//! four.
//!
//! Format `c5` (magic `b"sfsc\x00c5\x00"`, since 1.0.0-rc.3) lists only what
//! differs from the list of the first parent.  Its layout is that of `c4` with
//! `entries`, `paths`, `pinned_by` and `states` of the paths that are new or
//! whose entry changed, followed by
//!
//! ```text
//! depth         u8        — 1 more than that of the first parent (0 when its
//!                           form is another one); never 0
//! removed_len   u32 LE    — number of paths the parent lists and this one not
//! removed       removed_len × (path_len u32 LE + path bytes, UTF-8)
//! ```
//!
//! A full list costs about 60 bytes and the path for every unit; with it in
//! each commit, a history grew by units × commits.  [`CommitRecord`] is a
//! commit in the form its unit holds, [`crate::Engine::load_commit`] the whole
//! list.  `CommitRecord::new` says when a commit has which form.
//!
//! Byte index 3 of the magic is `b'c'`, distinct from the container-header
//! magic (`b'\x00'`), the unit-record magic (`b'u'`), and the evicted-block
//! magic (`b'e'`).

use crate::block::BlockVersion;
use crate::unit::Uuid;
use crate::{Error, Result};
use std::collections::{BTreeMap, HashSet};

// ── Magic ─────────────────────────────────────────────────────────────────────

/// 8-byte magic that identifies the start of a serialized [`Commit`].
///
/// Byte 3 is `b'c'`, distinct from the container-header magic (`b'\x00'`),
/// the unit-record magic (`b'u'`), and the evicted-block magic (`b'e'`).
pub const COMMIT_MAGIC: [u8; 8] = *b"sfsc\x00c1\x00";

/// Magic of the `c2` format: as [`COMMIT_MAGIC`], followed by unit paths.
pub const COMMIT_MAGIC_C2: [u8; 8] = *b"sfsc\x00c2\x00";

/// Magic of the `c3` format: as `c2`, followed by scope and `pinned_by`.
pub const COMMIT_MAGIC_C3: [u8; 8] = *b"sfsc\x00c3\x00";

/// Magic of the `c4` format: as `c3`, followed by the content states.
pub const COMMIT_MAGIC_C4: [u8; 8] = *b"sfsc\x00c4\x00";

/// Magic of the `c5` format: as `c4`, but only what differs from the list of the
/// first parent.
pub const COMMIT_MAGIC_C5: [u8; 8] = *b"sfsc\x00c5\x00";

/// Names the content state of a unit: the versions of its fragments, their
/// size and the length of the last one.
pub type StateId = [u8; 8];

// ── Commit ───────────────────────────────────────────────────────────────────

/// A commit record: a named, UUID-addressed snapshot of a set of units.
///
/// Each entry records the content-stream version (`content_ver`) and the
/// meta-stream version (`meta_ver`) of the unit at the time of the commit.
/// Both are `0` if the corresponding stream was absent.
///
/// The magic and CRC are part of the **encoded form** only (see [`Commit::encode`] /
/// [`Commit::decode`]); they are not stored as struct fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    /// Short single-line summary.
    pub title: String,
    /// Full descriptive message (may be empty).
    pub message: String,
    /// UUID that identifies this commit (randomly generated at commit time).
    pub commitish: Uuid,
    /// Parent commit UUIDs (empty for the first commit in a chain).
    pub parents: Vec<Uuid>,
    /// Per-unit entries: `(unit_uuid, content_version, meta_version)`.
    pub entries: Vec<(Uuid, BlockVersion, BlockVersion)>,
    /// Path of each entry's unit at commit time, same order as `entries`.
    /// Empty for commits written before 1.0.0-rc.3 (format `c1`).
    pub paths: Vec<String>,
    /// Path prefixes the commit covers (`Engine::commit_scope`); `None` for an
    /// explicit path list and for `c1`/`c2` commits.
    pub scope: Option<Vec<String>>,
    /// Per entry, the commit whose pin protects the entry's version (`[0; 16]`:
    /// none).  Empty for `c1`/`c2` commits, which pinned every entry
    /// themselves.
    pub pinned_by: Vec<Uuid>,
    /// Per entry, the content state of the unit (`[0; 8]`: no content, or not
    /// known).  Empty for `c1`–`c3` commits.
    pub states: Vec<StateId>,
}

/// One unit pinned by a commit, with the path it had at commit time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitEntry {
    /// `None` for commits in format `c1`, which do not record paths.
    pub path: Option<String>,
    pub uuid: Uuid,
    pub content_ver: BlockVersion,
    pub meta_ver: BlockVersion,
    /// The commit whose pin protects this version (format `c3`): the commit
    /// itself, or an earlier one when the unit did not change since.  `None`
    /// for `c1`/`c2` entries (pinned by their own commit) and for units without
    /// content.
    pub pinned_by: Option<Uuid>,
    /// The content state (format `c4`); `None` when the commit does not name it.
    pub state: Option<StateId>,
}

// ── Encoding helpers (local, mirrors unit.rs style) ───────────────────────────

#[inline]
fn push_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

#[inline]
fn push_u64_le(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    let bytes = buf.get(off..off + 4).ok_or_else(|| {
        Error::Integrity(format!(
            "Commit decode: buffer too short at offset {off} (need u32)"
        ))
    })?;
    Ok(u32::from_le_bytes(bytes.try_into().expect("4 bytes")))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    let bytes = buf.get(off..off + 8).ok_or_else(|| {
        Error::Integrity(format!(
            "Commit decode: buffer too short at offset {off} (need u64)"
        ))
    })?;
    Ok(u64::from_le_bytes(bytes.try_into().expect("8 bytes")))
}

fn read_uuid(buf: &[u8], off: usize) -> Result<Uuid> {
    let slice = buf.get(off..off + 16).ok_or_else(|| {
        Error::Integrity(format!(
            "Commit decode: buffer too short at offset {off} (need 16 bytes for UUID)"
        ))
    })?;
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(slice);
    Ok(uuid)
}

/// A string with its length in front, at `off` and up to `end`; moves `off`
/// behind it.
fn read_string(buf: &[u8], off: &mut usize, end: usize, what: &str) -> Result<String> {
    let len = read_u32_le(buf, *off)? as usize;
    *off += 4;
    let to = off.saturating_add(len);
    let bytes = buf.get(*off..to).filter(|_| to <= end).ok_or_else(|| {
        Error::Integrity(format!("Commit decode: buffer too short at offset {off} for {what} ({len} bytes)"))
    })?;
    *off = to;
    String::from_utf8(bytes.to_vec()).map_err(|e| Error::Integrity(format!("Commit decode: {what} is not valid UTF-8: {e}")))
}

// ── Commit impl ───────────────────────────────────────────────────────────────

impl Commit {
    /// Encode `self` to a self-describing byte buffer.
    ///
    /// See the module doc for the exact wire format.  The CRC32 is computed
    /// over all preceding bytes (from `COMMIT_MAGIC` up to but not including
    /// the CRC field itself).
    pub fn encode(&self) -> Vec<u8> {
        // c1 without paths (unchanged bytes), c2 with paths, c3 with a scope or
        // pinned_by (paths then required, one per entry), c4 with the states on
        // top.
        let magic = if !self.states.is_empty() {
            COMMIT_MAGIC_C4
        } else if self.scope.is_some() || !self.pinned_by.is_empty() {
            COMMIT_MAGIC_C3
        } else if !self.paths.is_empty() {
            COMMIT_MAGIC_C2
        } else {
            COMMIT_MAGIC
        };
        seal(self.body(magic))
    }

    /// The encoded form up to what only `c5` has, without the checksum.
    fn body(&self, magic: [u8; 8]) -> Vec<u8> {
        let mut buf: Vec<u8> = Vec::new();
        let c4 = magic == COMMIT_MAGIC_C4 || magic == COMMIT_MAGIC_C5;
        let c3 = c4 || magic == COMMIT_MAGIC_C3;
        let with_paths = c3 || magic == COMMIT_MAGIC_C2;
        debug_assert!(!with_paths || self.paths.len() == self.entries.len());
        debug_assert!(self.pinned_by.is_empty() || self.pinned_by.len() == self.entries.len());
        debug_assert!(!c4 || self.states.len() == self.entries.len());
        buf.extend_from_slice(&magic);
        // commitish
        buf.extend_from_slice(&self.commitish);
        // title
        let title_bytes = self.title.as_bytes();
        push_u32_le(&mut buf, title_bytes.len() as u32);
        buf.extend_from_slice(title_bytes);
        // message
        let msg_bytes = self.message.as_bytes();
        push_u32_le(&mut buf, msg_bytes.len() as u32);
        buf.extend_from_slice(msg_bytes);
        // parents
        push_u32_le(&mut buf, self.parents.len() as u32);
        for p in &self.parents {
            buf.extend_from_slice(p);
        }
        // entries
        push_u32_le(&mut buf, self.entries.len() as u32);
        for (uuid, content_ver, meta_ver) in &self.entries {
            buf.extend_from_slice(uuid);
            push_u64_le(&mut buf, *content_ver);
            push_u64_le(&mut buf, *meta_ver);
        }
        // paths (c2, c3)
        if with_paths {
            push_u32_le(&mut buf, self.paths.len() as u32);
            for path in &self.paths {
                let bytes = path.as_bytes();
                push_u32_le(&mut buf, bytes.len() as u32);
                buf.extend_from_slice(bytes);
            }
        }
        // scope + pinned_by (c3)
        if c3 {
            match &self.scope {
                Some(prefixes) => {
                    buf.push(1);
                    push_u32_le(&mut buf, prefixes.len() as u32);
                    for p in prefixes {
                        push_u32_le(&mut buf, p.len() as u32);
                        buf.extend_from_slice(p.as_bytes());
                    }
                }
                None => {
                    buf.push(0);
                    push_u32_le(&mut buf, 0);
                }
            }
            for i in 0..self.entries.len() {
                buf.extend_from_slice(self.pinned_by.get(i).unwrap_or(&[0u8; 16]));
            }
        }
        // states (c4)
        for state in &self.states {
            buf.extend_from_slice(state);
        }
        buf
    }

    /// The commitish and the links of the commit that `start` begins, a
    /// part of the encoded form without its checksum; `None` when `start` is no
    /// commit or ends before them.
    pub(crate) fn links(start: &[u8]) -> Option<(Uuid, Links)> {
        if !Self::starts(start) {
            return None;
        }
        let commitish = read_uuid(start, 8).ok()?;
        let mut off = 24usize;
        for _ in 0..2 {
            // The title, then the message.
            off = off.checked_add(4)?.checked_add(read_u32_le(start, off).ok()? as usize)?;
        }
        let n = read_u32_le(start, off).ok()? as usize;
        off += 4;
        if n > start.len().saturating_sub(off) / 16 {
            return None;
        }
        let parents = start[off..off + n * 16].chunks_exact(16).map(|p| p.try_into().expect("16 bytes")).collect();
        Some((commitish, Links { parents, relative: start.starts_with(&COMMIT_MAGIC_C5) }))
    }

    /// Whether `buf` starts as an encoded commit.
    pub(crate) fn starts(buf: &[u8]) -> bool {
        [COMMIT_MAGIC, COMMIT_MAGIC_C2, COMMIT_MAGIC_C3, COMMIT_MAGIC_C4, COMMIT_MAGIC_C5].iter().any(|m| buf.starts_with(m))
    }

    /// Deserialize a `Commit` from `buf`.
    ///
    /// Validates:
    /// 1. The first 8 bytes are the magic of a known format.
    /// 2. Trailing CRC32 matches.
    /// 3. All length-prefixed fields are within the buffer.
    ///
    /// A commit of format `c5` does not hold its whole list and is an error
    /// here; [`CommitRecord::decode`] reads every format.
    ///
    /// Never panics on malformed input.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        let record = CommitRecord::decode(buf)?;
        if record.depth > 0 {
            return Err(Error::Integrity("Commit decode: the list is relative to that of the first parent".into()));
        }
        Ok(record.commit)
    }

    /// The bytes the entries take in the encoded form.
    fn list_len(&self) -> u64 {
        (self.entries.len() * (32 + 4 + 16 + 8) + self.paths.iter().map(String::len).sum::<usize>()) as u64
    }

    /// Whether each entry has all a list relative to this one needs.
    fn is_complete(&self) -> bool {
        let n = self.entries.len();
        self.paths.len() == n && self.pinned_by.len() == n && self.states.len() == n
    }

    /// The entries by path, of a list that [`Self::is_complete`].
    fn list(&self) -> impl Iterator<Item = (&str, ListEntry)> {
        let rest = self.entries.iter().zip(&self.pinned_by).zip(&self.states);
        self.paths.iter().map(String::as_str).zip(rest.map(|((&e, &pinned_by), &state)| (e, pinned_by, state)))
    }

    /// This commit with the entries of `list` instead of its own.
    fn with_list(&self, list: impl Iterator<Item = (String, ListEntry)>) -> Self {
        let mut out = Commit {
            title: self.title.clone(),
            message: self.message.clone(),
            commitish: self.commitish,
            parents: self.parents.clone(),
            entries: Vec::new(),
            paths: Vec::new(),
            scope: self.scope.clone(),
            pinned_by: Vec::new(),
            states: Vec::new(),
        };
        for (path, (entry, pinned_by, state)) in list {
            out.paths.push(path);
            out.entries.push(entry);
            out.pinned_by.push(pinned_by);
            out.states.push(state);
        }
        out
    }
}

/// The parents of a commit, and whether its list is relative to that of the
/// first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Links {
    pub(crate) parents: Vec<Uuid>,
    pub(crate) relative: bool,
}

/// An entry without its path: uuid and versions, `pinned_by`, state.
type ListEntry = ((Uuid, BlockVersion, BlockVersion), Uuid, StateId);

/// Appends the checksum over `buf`.
fn seal(mut buf: Vec<u8>) -> Vec<u8> {
    let crc = crc32fast::hash(&buf);
    push_u32_le(&mut buf, crc);
    buf
}

/// What reading one more commit of a chain costs beside its list, and what one
/// more commit takes in the container at least: its record.
const RECORD_COST: u64 = 4096;

/// What the lists between a commit and the next full one before it take.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct Chain {
    depth: u8,
    cost: u64,
}

/// A commit as its unit holds it: with its whole list, or with what differs from
/// the list of the first parent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRecord {
    /// The commit.  With a `depth` other than 0, its entries are those the list
    /// of the first parent does not have or has otherwise.
    pub commit: Commit,
    /// How many commits before this one are needed for its list.
    pub depth: u8,
    /// The paths that the first parent lists and this commit does not.
    pub removed: Vec<String>,
}

impl CommitRecord {
    /// The record for `commit`, whose first parent is `parent`.
    ///
    /// It holds the difference to the list of `parent` when both cover the same
    /// scope, and as long as the records back to the last full list take less
    /// than a full list of now does.  A list is so read with at most twice the
    /// effort, and a commit costs at most twice what changed, beside its record.
    pub(crate) fn new(commit: Commit, parent: Option<(&Commit, Chain)>) -> Self {
        let full = |commit| CommitRecord { commit, depth: 0, removed: Vec::new() };
        let Some((parent, chain)) = parent else { return full(commit) };
        if commit.scope.is_none() || commit.scope != parent.scope || !parent.is_complete() || !commit.is_complete() {
            return full(commit);
        }
        let Some(depth) = chain.depth.checked_add(1) else { return full(commit) };
        let before: BTreeMap<&str, ListEntry> = parent.list().collect();
        let now: HashSet<&str> = commit.paths.iter().map(String::as_str).collect();
        let removed = before.keys().filter(|p| !now.contains(*p)).map(|p| p.to_string()).collect();
        let changed = commit.list().filter(|(path, entry)| before.get(path) != Some(entry));
        let changed = commit.with_list(changed.map(|(path, entry)| (path.to_string(), entry)));
        let record = CommitRecord { commit: changed, depth, removed };
        if chain.cost + record.cost() < commit.list_len() {
            record
        } else {
            full(commit)
        }
    }

    /// What this record adds to a chain.
    fn cost(&self) -> u64 {
        self.commit.list_len() + self.removed.iter().map(|p| 4 + p.len() as u64).sum::<u64>() + RECORD_COST
    }

    /// The commit whose list this one is relative to.
    pub(crate) fn base(&self) -> Option<Uuid> {
        self.commit.parents.first().copied().filter(|_| self.depth > 0)
    }

    /// The whole commit from its records, this one first, then each the
    /// [`Self::base`] of the one before; the last holds a full list.
    pub(crate) fn resolve(mut records: Vec<CommitRecord>) -> Result<(Commit, Chain)> {
        let broken = |what: &str| Error::Integrity(format!("commit list: {what}"));
        let last = records.pop().ok_or_else(|| broken("no record"))?;
        if last.depth != 0 {
            return Err(broken("the full list is missing"));
        }
        if records.is_empty() {
            return Ok((last.commit, Chain::default()));
        }
        if !last.commit.is_complete() {
            return Err(broken("the commit it is relative to has no paths or states"));
        }
        let mut list: BTreeMap<&str, ListEntry> = last.commit.list().collect();
        for record in records.iter().rev() {
            for path in &record.removed {
                list.remove(path.as_str());
            }
            list.extend(record.commit.list());
        }
        let chain = Chain { depth: records[0].depth, cost: records.iter().map(Self::cost).sum() };
        Ok((records[0].commit.with_list(list.into_iter().map(|(path, entry)| (path.to_string(), entry))), chain))
    }

    /// The encoded form; see the module doc.
    pub fn encode(&self) -> Vec<u8> {
        if self.depth == 0 {
            return self.commit.encode();
        }
        let mut buf = self.commit.body(COMMIT_MAGIC_C5);
        buf.push(self.depth);
        push_u32_le(&mut buf, self.removed.len() as u32);
        for path in &self.removed {
            push_u32_le(&mut buf, path.len() as u32);
            buf.extend_from_slice(path.as_bytes());
        }
        seal(buf)
    }

    /// Reads a commit record of any format; never panics on malformed input.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        // Minimum: magic(8) + commitish(16) + title_len(4) + msg_len(4) +
        //          parents_len(4) + entries_len(4) + crc(4) = 44
        if buf.len() < 44 {
            return Err(Error::Integrity(format!(
                "Commit decode: buffer too short ({} bytes, need ≥44)",
                buf.len()
            )));
        }

        // Validate magic
        let c5 = buf[..8] == COMMIT_MAGIC_C5;
        let c4 = c5 || buf[..8] == COMMIT_MAGIC_C4;
        let c3 = c4 || buf[..8] == COMMIT_MAGIC_C3;
        let with_paths = c3 || buf[..8] == COMMIT_MAGIC_C2;
        if buf[..8] != COMMIT_MAGIC && !with_paths {
            return Err(Error::Integrity(format!(
                "Commit decode: bad magic {:02x?}, expected {:02x?}",
                &buf[..8],
                COMMIT_MAGIC
            )));
        }

        // CRC check: everything except the last 4 bytes
        let body_end = buf.len() - 4;
        let stored_crc = read_u32_le(buf, body_end)?;
        let computed_crc = crc32fast::hash(&buf[..body_end]);
        if stored_crc != computed_crc {
            return Err(Error::Integrity(format!(
                "Commit decode: CRC mismatch (stored {stored_crc:#010x}, \
                 computed {computed_crc:#010x})"
            )));
        }

        let mut off = 8usize;

        // commitish
        let commitish = read_uuid(buf, off)?;
        off += 16;

        // title
        let title_len = read_u32_le(buf, off)? as usize;
        off += 4;
        let title_bytes = buf.get(off..off + title_len).ok_or_else(|| {
            Error::Integrity(format!(
                "Commit decode: buffer too short at offset {off} for title ({title_len} bytes)"
            ))
        })?;
        let title = String::from_utf8(title_bytes.to_vec()).map_err(|e| {
            Error::Integrity(format!("Commit decode: title is not valid UTF-8: {e}"))
        })?;
        off += title_len;

        // message
        let msg_len = read_u32_le(buf, off)? as usize;
        off += 4;
        let msg_bytes = buf.get(off..off + msg_len).ok_or_else(|| {
            Error::Integrity(format!(
                "Commit decode: buffer too short at offset {off} for message ({msg_len} bytes)"
            ))
        })?;
        let message = String::from_utf8(msg_bytes.to_vec()).map_err(|e| {
            Error::Integrity(format!("Commit decode: message is not valid UTF-8: {e}"))
        })?;
        off += msg_len;

        // parents — bound check before allocating
        let parents_len = read_u32_le(buf, off)? as usize;
        off += 4;
        let remaining = buf.len().saturating_sub(off);
        if parents_len > remaining / 16 {
            return Err(Error::Integrity(
                "Commit decode: parents_len exceeds buffer".into(),
            ));
        }
        let mut parents = Vec::with_capacity(parents_len);
        for _ in 0..parents_len {
            parents.push(read_uuid(buf, off)?);
            off += 16;
        }

        // entries — bound check before allocating (each entry = 16 + 8 + 8 = 32 bytes)
        let entries_len = read_u32_le(buf, off)? as usize;
        off += 4;
        let remaining = buf.len().saturating_sub(off);
        if entries_len > remaining / 32 {
            return Err(Error::Integrity(
                "Commit decode: entries_len exceeds buffer".into(),
            ));
        }
        let mut entries = Vec::with_capacity(entries_len);
        for _ in 0..entries_len {
            let uuid = read_uuid(buf, off)?;
            off += 16;
            let content_ver = read_u64_le(buf, off)?;
            off += 8;
            let meta_ver = read_u64_le(buf, off)?;
            off += 8;
            entries.push((uuid, content_ver, meta_ver));
        }

        // paths (c2 only) — one per entry, bound check before allocating
        let mut paths = Vec::new();
        if with_paths {
            let paths_len = read_u32_le(buf, off)? as usize;
            off += 4;
            if paths_len != entries_len {
                return Err(Error::Integrity(format!(
                    "Commit decode: paths_len {paths_len} != entries_len {entries_len}"
                )));
            }
            let remaining = body_end.saturating_sub(off);
            if paths_len > remaining / 4 {
                return Err(Error::Integrity(
                    "Commit decode: paths_len exceeds buffer".into(),
                ));
            }
            paths.reserve(paths_len);
            for _ in 0..paths_len {
                paths.push(read_string(buf, &mut off, body_end, "path")?);
            }
        }

        // scope + pinned_by (c3), states (c4)
        let mut scope = None;
        let mut pinned_by = Vec::new();
        let mut states = Vec::new();
        let (mut depth, mut removed) = (0u8, Vec::new());
        if c3 {
            let flag = *buf.get(off).filter(|_| off < body_end).ok_or_else(|| {
                Error::Integrity(format!("Commit decode: buffer too short at offset {off} for scope"))
            })?;
            off += 1;
            let scope_len = read_u32_le(buf, off)? as usize;
            off += 4;
            if scope_len > body_end.saturating_sub(off) / 4 {
                return Err(Error::Integrity("Commit decode: scope_len exceeds buffer".into()));
            }
            let mut prefixes = Vec::with_capacity(scope_len);
            for _ in 0..scope_len {
                prefixes.push(read_string(buf, &mut off, body_end, "scope")?);
            }
            match flag {
                0 if prefixes.is_empty() => {}
                1 => scope = Some(prefixes),
                _ => {
                    return Err(Error::Integrity(format!(
                        "Commit decode: bad scope flag {flag} ({} prefixes)",
                        prefixes.len()
                    )))
                }
            }
            if entries_len > body_end.saturating_sub(off) / 16 {
                return Err(Error::Integrity("Commit decode: pinned_by exceeds buffer".into()));
            }
            pinned_by.reserve(entries_len);
            for _ in 0..entries_len {
                pinned_by.push(read_uuid(buf, off)?);
                off += 16;
            }
            if c4 {
                let part = buf.get(off..off.saturating_add(entries_len.saturating_mul(8))).ok_or_else(|| {
                    Error::Integrity("Commit decode: states exceed buffer".into())
                })?;
                states = part.chunks_exact(8).map(|s| s.try_into().expect("8 bytes")).collect();
                off += part.len();
            }
            if c5 {
                depth = buf[off.min(body_end)];
                off += 1;
                if off > body_end || depth == 0 || parents.is_empty() {
                    return Err(Error::Integrity("Commit decode: a relative list without what it is relative to".into()));
                }
                let n = read_u32_le(buf, off)? as usize;
                off += 4;
                if n > body_end.saturating_sub(off) / 4 {
                    return Err(Error::Integrity("Commit decode: removed_len exceeds buffer".into()));
                }
                removed.reserve(n);
                for _ in 0..n {
                    removed.push(read_string(buf, &mut off, body_end, "removed path")?);
                }
            }
            if off != body_end {
                return Err(Error::Integrity(format!(
                    "Commit decode: {} trailing bytes",
                    body_end.abs_diff(off)
                )));
            }
        }

        let commit = Commit {
            title,
            message,
            commitish,
            parents,
            entries,
            paths,
            scope,
            pinned_by,
            states,
        };
        Ok(CommitRecord { commit, depth, removed })
    }
}

impl Commit {
    /// Entries joined with their paths (`path` is `None` for `c1` commits).
    pub fn entries_with_paths(&self) -> Vec<CommitEntry> {
        self.entries
            .iter()
            .enumerate()
            .map(|(i, &(uuid, content_ver, meta_ver))| CommitEntry {
                path: self.paths.get(i).cloned(),
                uuid,
                content_ver,
                meta_ver,
                pinned_by: self.pinned_by.get(i).copied().filter(|p| *p != [0u8; 16]),
                state: self.states.get(i).copied().filter(|s| *s != [0u8; 8]),
            })
            .collect()
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn make_uuid(seed: u8) -> Uuid {
        [seed; 16]
    }

    #[test]
    fn commit_magic_distinct_from_unit_and_evict_magic() {
        use crate::unit::RECORD_MAGIC;
        use crate::version::store::EVICT_MAGIC;
        assert_ne!(COMMIT_MAGIC, RECORD_MAGIC);
        assert!(!crate::alt::record::has_magic(&COMMIT_MAGIC), "record magic before v14");
        assert_ne!(COMMIT_MAGIC, EVICT_MAGIC);
        assert_eq!(COMMIT_MAGIC[3], b'c');
    }

    #[test]
    fn commit_encode_decode_roundtrip_empty() {
        let c = Commit {
            title: String::new(),
            message: String::new(),
            commitish: make_uuid(1),
            parents: vec![],
            entries: vec![],
            paths: vec![],
            scope: None,
            pinned_by: vec![],
            states: vec![],
        };
        let encoded = c.encode();
        let decoded = Commit::decode(&encoded).expect("decode");
        assert_eq!(c, decoded);
    }

    #[test]
    fn commit_encode_decode_roundtrip_full() {
        let c = Commit {
            title: "Initial commit".to_string(),
            message: "This is a longer commit message\nwith multiple lines.".to_string(),
            commitish: make_uuid(0xAB),
            parents: vec![make_uuid(0xCC), make_uuid(0xDD)],
            entries: vec![
                (make_uuid(0x01), 5, 0),
                (make_uuid(0x02), 3, 2),
                (make_uuid(0x03), 0, 7),
            ],
            paths: vec![],
            scope: None,
            pinned_by: vec![],
            states: vec![],
        };
        let encoded = c.encode();
        assert_eq!(&encoded[..8], &COMMIT_MAGIC);
        let decoded = Commit::decode(&encoded).expect("decode");
        assert_eq!(c, decoded);
    }

    #[test]
    fn commit_crc_mismatch_returns_err() {
        let c = Commit {
            title: "test".to_string(),
            message: String::new(),
            commitish: make_uuid(2),
            parents: vec![],
            entries: vec![(make_uuid(5), 1, 0)],
            paths: vec![],
            scope: None,
            pinned_by: vec![],
            states: vec![],
        };
        let mut encoded = c.encode();
        // Flip a byte in the body (not the CRC)
        encoded[10] ^= 0xFF;
        assert!(Commit::decode(&encoded).is_err());
    }

    #[test]
    fn commit_wrong_magic_returns_err() {
        let c = Commit {
            title: "x".to_string(),
            message: String::new(),
            commitish: make_uuid(3),
            parents: vec![],
            entries: vec![],
            paths: vec![],
            scope: None,
            pinned_by: vec![],
            states: vec![],
        };
        let mut encoded = c.encode();
        encoded[0] = b'X';
        assert!(Commit::decode(&encoded).is_err());
    }

    #[test]
    fn commit_truncated_returns_err_not_panic() {
        let c = Commit {
            title: "truncation test".to_string(),
            message: "some message".to_string(),
            commitish: make_uuid(4),
            parents: vec![make_uuid(0x10)],
            entries: vec![(make_uuid(0x20), 7, 3)],
            paths: vec![],
            scope: None,
            pinned_by: vec![],
            states: vec![],
        };
        let encoded = c.encode();
        for len in 0..encoded.len() {
            let _ = Commit::decode(&encoded[..len]);
        }
    }

    #[test]
    fn commit_c2_roundtrip_with_paths() {
        let c = Commit {
            title: "paths".to_string(),
            message: String::new(),
            commitish: make_uuid(6),
            parents: vec![make_uuid(0x30)],
            entries: vec![(make_uuid(0x01), 5, 2), (make_uuid(0x02), 3, 0)],
            paths: vec!["/packs/a/x.glb".to_string(), "/packs/a/Ümlaut (1).png".to_string()],
            scope: None,
            pinned_by: vec![],
            states: vec![],
        };
        let encoded = c.encode();
        assert_eq!(&encoded[..8], &COMMIT_MAGIC_C2);
        let decoded = Commit::decode(&encoded).expect("decode");
        assert_eq!(c, decoded);
        let e = decoded.entries_with_paths();
        assert_eq!(e[1].path.as_deref(), Some("/packs/a/Ümlaut (1).png"));
        assert_eq!(e[0].content_ver, 5);
    }

    #[test]
    fn commit_without_paths_stays_c1() {
        let c = Commit {
            title: "old".to_string(),
            message: String::new(),
            commitish: make_uuid(7),
            parents: vec![],
            entries: vec![(make_uuid(0x01), 1, 1)],
            paths: vec![],
            scope: None,
            pinned_by: vec![],
            states: vec![],
        };
        let encoded = c.encode();
        assert_eq!(&encoded[..8], &COMMIT_MAGIC);
        assert_eq!(Commit::decode(&encoded).unwrap().entries_with_paths()[0].path, None);
    }

    #[test]
    fn commit_c2_truncated_returns_err_not_panic() {
        let c = Commit {
            title: "t".to_string(),
            message: "m".to_string(),
            commitish: make_uuid(8),
            parents: vec![],
            entries: vec![(make_uuid(0x01), 1, 1), (make_uuid(0x02), 2, 2)],
            paths: vec!["/a".to_string(), "/bb".to_string()],
            scope: None,
            pinned_by: vec![],
            states: vec![],
        };
        let encoded = c.encode();
        for len in 0..encoded.len() {
            let _ = Commit::decode(&encoded[..len]);
        }
    }

    fn c3_sample() -> Commit {
        Commit {
            title: "scope".to_string(),
            message: "m".to_string(),
            commitish: make_uuid(9),
            parents: vec![make_uuid(0x40)],
            entries: vec![(make_uuid(0x01), 4, 1), (make_uuid(0x02), 0, 3)],
            paths: vec!["/packs/a".to_string(), "/addons/b".to_string()],
            scope: Some(vec!["/packs/".to_string(), "/addons/".to_string()]),
            pinned_by: vec![make_uuid(0x40), [0u8; 16]],
            states: vec![],
        }
    }

    #[test]
    fn commit_c3_roundtrip_scope_and_pinned_by() {
        let c = c3_sample();
        let encoded = c.encode();
        assert_eq!(&encoded[..8], &COMMIT_MAGIC_C3);
        let decoded = Commit::decode(&encoded).expect("decode");
        assert_eq!(c, decoded);
        let e = decoded.entries_with_paths();
        assert_eq!(e[0].pinned_by, Some(make_uuid(0x40)));
        assert_eq!(e[1].pinned_by, None, "all-zero pinned_by reads as none");
        assert_eq!(e[1].path.as_deref(), Some("/addons/b"));
    }

    #[test]
    fn commit_c4_roundtrip_with_states() {
        let c = Commit { states: vec![[7; 8], [0; 8]], ..c3_sample() };
        let encoded = c.encode();
        assert_eq!(&encoded[..8], &COMMIT_MAGIC_C4);
        assert_eq!(encoded.len(), c3_sample().encode().len() + 16);
        let decoded = Commit::decode(&encoded).expect("decode");
        assert_eq!(c, decoded);
        let e = decoded.entries_with_paths();
        assert_eq!((e[0].state, e[1].state), (Some([7; 8]), None));
        for len in 0..encoded.len() {
            assert!(Commit::decode(&encoded[..len]).is_err());
        }
        // A state too few or too many, with a valid checksum.
        for cut in [8, 1] {
            let mut body = encoded[..encoded.len() - 4 - cut].to_vec();
            let crc = crc32fast::hash(&body);
            body.extend_from_slice(&crc.to_le_bytes());
            assert!(Commit::decode(&body).is_err(), "cut {cut}");
        }
    }

    #[test]
    fn commit_links_read_from_the_start() {
        let c = Commit { states: vec![[7; 8], [0; 8]], parents: vec![make_uuid(1), make_uuid(2)], ..c3_sample() };
        for c in [c.clone(), c3_sample(), Commit { paths: vec![], scope: None, pinned_by: vec![], states: vec![], ..c }] {
            let encoded = c.encode();
            let links = Links { parents: c.parents.clone(), relative: false };
            assert_eq!(Commit::links(&encoded), Some((c.commitish, links.clone())));
            // Up to the parents it takes; without them there is no answer.
            let need = 8 + 16 + 4 + c.title.len() + 4 + c.message.len() + 4 + 16 * c.parents.len();
            assert_eq!(Commit::links(&encoded[..need]), Some((c.commitish, links)));
            for len in 0..need {
                assert_eq!(Commit::links(&encoded[..len]), None, "{len}");
            }
        }
        assert_eq!(Commit::links(&[0xff; 64]), None);
    }

    /// Commit `id` over `/`: `(path, version)` each.
    fn listing(id: u8, parent: u8, units: &[(String, u64)]) -> Commit {
        Commit {
            title: format!("commit {id}"),
            message: String::new(),
            commitish: make_uuid(id),
            parents: vec![make_uuid(parent)],
            entries: units.iter().map(|(p, v)| (uuid_of(p), *v, 0)).collect(),
            paths: units.iter().map(|(p, _)| p.clone()).collect(),
            scope: Some(vec!["/".into()]),
            pinned_by: units.iter().map(|(_, v)| make_uuid(*v as u8)).collect(),
            states: units.iter().map(|(_, v)| v.to_le_bytes()).collect(),
        }
    }

    fn uuid_of(path: &str) -> Uuid {
        let mut uuid = [0; 16];
        uuid[..4].copy_from_slice(&crc32fast::hash(path.as_bytes()).to_le_bytes());
        uuid
    }

    fn units(n: usize) -> Vec<(String, u64)> {
        (0..n).map(|i| (format!("/dir/file{i:05}"), 1)).collect()
    }

    #[test]
    fn a_relative_list_holds_what_changed() {
        let mut now = units(300);
        let first = listing(1, 0, &now);
        now[7].1 = 2;
        now.remove(20);
        now.push(("/new".into(), 2));
        let second = listing(2, 1, &now);

        let full = CommitRecord::new(first.clone(), None);
        assert_eq!((full.depth, full.base()), (0, None));
        assert_eq!(full.encode(), first.encode(), "a full list stays in the form it had");
        let record = CommitRecord::new(second.clone(), Some((&first, Chain::default())));
        assert_eq!((record.depth, record.base()), (1, Some(make_uuid(1))));
        assert_eq!(record.commit.paths, ["/dir/file00007", "/new"]);
        assert_eq!(record.removed, ["/dir/file00020"]);

        let encoded = record.encode();
        assert_eq!(&encoded[..8], &COMMIT_MAGIC_C5);
        assert!(encoded.len() < 400, "{} bytes", encoded.len());
        assert_eq!(CommitRecord::decode(&encoded).unwrap(), record);
        assert!(Commit::decode(&encoded).is_err(), "not a whole commit");
        assert!(Commit::starts(&encoded));
        let links = Links { parents: vec![make_uuid(1)], relative: true };
        assert_eq!(Commit::links(&encoded), Some((make_uuid(2), links)));

        let (whole, chain) = CommitRecord::resolve(vec![record.clone(), full.clone()]).unwrap();
        assert_eq!(whole, second);
        assert_eq!(chain, Chain { depth: 1, cost: record.cost() });
        assert!(CommitRecord::resolve(vec![record]).is_err(), "without the list it is relative to");
        let other = CommitRecord::new(Commit { states: vec![], ..first }, None);
        let relative = CommitRecord::new(second, Some((&listing(1, 0, &units(300)), Chain::default())));
        assert!(CommitRecord::resolve(vec![relative, other]).is_err(), "relative to a list without states");
    }

    #[test]
    fn a_relative_list_that_is_cut_or_wrong_is_an_error() {
        let now = units(300);
        let mut next = now.clone();
        next[3].1 = 2;
        next.remove(9);
        let record = CommitRecord::new(listing(2, 1, &next), Some((&listing(1, 0, &now), Chain::default())));
        assert_eq!(record.depth, 1);
        let encoded = record.encode();
        for len in 0..encoded.len() {
            assert!(CommitRecord::decode(&encoded[..len]).is_err(), "{len}");
        }
        let body = &encoded[..encoded.len() - 4];
        for len in 8..body.len() {
            assert!(CommitRecord::decode(&seal(body[..len].to_vec())).is_err(), "{len}, with a checksum");
        }
        assert!(CommitRecord::decode(&seal([body, &[0]].concat())).is_err(), "a byte too many");
        for wrong in [
            CommitRecord { commit: Commit { parents: vec![], ..record.commit.clone() }, ..record.clone() },
            // As in `encode`, but with a depth of 0.
            CommitRecord { depth: 1, ..record.clone() },
        ] {
            let mut bytes = wrong.encode();
            if !wrong.commit.parents.is_empty() {
                bytes.truncate(bytes.len() - 4);
                let at = bytes.len() - 4 - 4 - "/dir/file00009".len() - 1;
                assert_eq!(bytes[at], 1);
                bytes[at] = 0;
                bytes = seal(bytes);
            }
            assert!(CommitRecord::decode(&bytes).is_err());
        }
    }

    /// The records back to a full list never take more than that list, and one
    /// that changed little is much smaller than the list.
    #[test]
    fn a_full_list_comes_again_in_time() {
        let mut now = units(4000);
        let mut parent = listing(0, 0, &now);
        let full = parent.encode().len() as u64;
        let mut records = vec![CommitRecord::new(parent.clone(), None)];
        let mut chain = Chain::default();
        let (mut stored, mut fulls) = (0u64, 0);
        for i in 1..=600u64 {
            now[(i as usize * 37) % 4000].1 = i;
            let commit = listing((i % 250) as u8 + 1, 0, &now);
            let record = CommitRecord::new(commit.clone(), Some((&parent, chain)));
            stored += record.encode().len() as u64;
            if record.depth == 0 {
                records.clear();
                fulls += 1;
            }
            records.insert(0, record);
            let (whole, c) = CommitRecord::resolve(records.clone()).unwrap();
            assert_eq!(whole, commit, "commit {i}");
            assert!(c.cost < full + 1000, "commit {i}: {} of {full} bytes", c.cost);
            (parent, chain) = (whole, c);
        }
        assert!((5..=12).contains(&fulls), "{fulls} full lists");
        assert!(stored < 600 * full / 40, "{stored} bytes for 600 commits, one list has {full}");
        // A short list costs less than one record more to read.
        let short = units(20);
        assert_eq!(CommitRecord::new(listing(2, 1, &short), Some((&listing(1, 0, &short), Chain::default()))).depth, 0);
        // Another scope, an explicit list, the greatest depth.
        let base = listing(1, 0, &units(300));
        for (commit, chain) in [
            (Commit { scope: Some(vec!["/dir".into()]), ..listing(2, 1, &units(300)) }, Chain::default()),
            (Commit { scope: None, ..listing(2, 1, &units(300)) }, Chain::default()),
            (listing(2, 1, &units(300)), Chain { depth: u8::MAX, cost: 0 }),
        ] {
            assert_eq!(CommitRecord::new(commit, Some((&base, chain))).depth, 0);
        }
    }

    #[test]
    fn commit_c3_explicit_list_without_scope() {
        let mut c = c3_sample();
        c.scope = None;
        let encoded = c.encode();
        assert_eq!(&encoded[..8], &COMMIT_MAGIC_C3);
        assert_eq!(Commit::decode(&encoded).unwrap(), c);
        // An empty scope list is a scope (covers nothing), distinct from None.
        c.scope = Some(vec![]);
        assert_eq!(Commit::decode(&c.encode()).unwrap(), c);
    }

    #[test]
    fn commit_c3_truncated_or_padded_returns_err_not_panic() {
        let encoded = c3_sample().encode();
        for len in 0..encoded.len() {
            assert!(Commit::decode(&encoded[..len]).is_err() || len == encoded.len());
        }
        // A trailing byte before the CRC is rejected (CRC recomputed).
        let mut body = encoded[..encoded.len() - 4].to_vec();
        body.push(0);
        let crc = crc32fast::hash(&body);
        body.extend_from_slice(&crc.to_le_bytes());
        assert!(Commit::decode(&body).is_err());
    }
}
