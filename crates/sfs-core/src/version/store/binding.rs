//! Name binding: the names of a unit in the directory hierarchy.
//!
//! Every record carries its names as `(parent uuid, name)` pairs with a
//! version vector of the name list ([`Binding`]).  The key catalog stays the
//! flat path index and is derived from the bindings: the path of a name is
//! the path of its parent directory plus the name.  A removal empties the name
//! list; the record stays as a tombstone so that the removal syncs, and keeps
//! the catalog key `.sfs/removed/<uuid hex>` so the sync finds it.
//!
//! Records without a binding (written before it existed, or by the kernel
//! driver) get one derived from the key catalog with an empty
//! version vector.  Parent directories missing for a path are created as
//! meta-only units without metadata; such a directory gets a uuid
//! derived from its path ([`implicit_dir_uuid`]), so replicas that create it
//! independently create the same unit.  It keeps that uuid when it is renamed;
//! the next directory of the path gets another one.
//!
//! Structural conflicts the sync cannot decide go to a local conflict list
//! that survives a restart and is not synced (`.sfs/local/conflicts`); the
//! app resolves them ([`Engine::resolve_name_conflict`]).  A replica that
//! cannot sign a record cannot store that list: it works it out from the
//! records it holds ([`Engine::name_conflicts`]).

use super::*;
use crate::unit::{split_key, Binding, NameEntry, Written, FLAT_PARENT, ROOT_PARENT};

/// Prefix of keys that stay on this replica: the sync skips them.
pub const LOCAL_PREFIX: &str = ".sfs/local/";
/// Prefix of the catalog keys that keep tombstones reachable for the sync.
pub const REMOVED_PREFIX: &str = ".sfs/removed/";
/// Prefix of the catalog keys of directories that are one with the directory
/// at their path (`Engine::same_directory`): replicas made both, and here
/// they are one place.  Whatever changes the name or the metadata of the
/// directory at that path changes theirs as well.
pub const MERGED_PREFIX: &str = ".sfs/merged/";
/// The local conflict list.
const NAME_CONFLICTS_KEY: &str = ".sfs/local/conflicts";
/// Prefix of the keys a recovery gives units without a path.
pub(super) const LOST_FOUND_PREFIX: &str = ".sfs/lost+found/";
/// Marker: the missing parent directories were created once.
const BINDINGS_MARKER_KEY: &str = ".sfs/local/bindings";
/// The unit that holds the attributes of the root directory: `/` has no name
/// and so no unit of its own ([`Engine::ensure_root_dir`]).
pub const ROOT_DIR_KEY: &str = ".sfs/root";
/// Upper bound on directory depth while resolving a path (cycle guard).
const MAX_DEPTH: usize = 4096;

const CONFLICTS_MAGIC: &[u8; 4] = b"SFNC";
const CONFLICTS_VERSION: u8 = 1;

/// The uuid of a directory sfs creates for the path `path`: derived
/// from the path, so two replicas that create it create the same unit.
pub fn implicit_dir_uuid(path: &[u8]) -> Uuid {
    implicit_dir_uuid_nth(path, 0)
}

/// The `n`-th uuid of a directory sfs creates for `path`: the next one is
/// used while the directory with the one before has another name now
/// ([`Engine::implicit_dir_slot`]).
fn implicit_dir_uuid_nth(path: &[u8], n: u32) -> Uuid {
    let mut input = b"sfs-implicit-dir-v1\0".to_vec();
    input.extend_from_slice(path);
    if n > 0 {
        input.push(0);
        input.extend_from_slice(&n.to_le_bytes());
    }
    crate::catalog::trie::hash128(&input)
}

/// The tombstone key of `uuid`.
pub fn removed_key(uuid: &Uuid) -> String {
    format!("{REMOVED_PREFIX}{}", Hex(uuid))
}

/// The key of `uuid` while it is one with another directory.
fn merged_key(uuid: &Uuid) -> String {
    format!("{MERGED_PREFIX}{}", Hex(uuid))
}

/// Whether `key` is none of a path: the unit has no name of its own here.
pub(super) fn is_bookkeeping(key: &[u8]) -> bool {
    key.starts_with(REMOVED_PREFIX.as_bytes()) || key.starts_with(MERGED_PREFIX.as_bytes())
}

/// Kind of a name conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NameConflictKind {
    /// The name is held here by another unit: two files, a file and a
    /// directory, or two directories with different metadata.
    NameTaken = 1,
    /// The incoming names would put a directory inside itself.
    Cycle = 2,
    /// The parent directory of the incoming name, or one above it, is removed
    /// here.  The unit takes its place when the directory is brought back.
    ParentRemoved = 3,
    /// The incoming removal of a directory that here still has entries.
    RemoveNonEmptyDir = 4,
    /// The parent directory, or one above it, has not arrived yet; resolved
    /// when it does.
    AwaitingParent = 5,
}

impl NameConflictKind {
    fn from_u8(v: u8) -> Result<Self> {
        Ok(match v {
            1 => Self::NameTaken,
            2 => Self::Cycle,
            3 => Self::ParentRemoved,
            4 => Self::RemoveNonEmptyDir,
            5 => Self::AwaitingParent,
            _ => return Err(Error::Integrity(format!("name conflicts: unknown kind {v}"))),
        })
    }
}

/// The kinds that say why a name of a unit has no place here.
const UNPLACED: [NameConflictKind; 3] =
    [NameConflictKind::NameTaken, NameConflictKind::ParentRemoved, NameConflictKind::AwaitingParent];

/// One entry of the local conflict list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameConflict {
    /// The unit the conflict is about (the incoming one).
    pub uuid: Uuid,
    /// What kind of conflict.
    pub kind: NameConflictKind,
    /// The name it asks for (for `RemoveNonEmptyDir`: its current name here).
    pub name: NameEntry,
    /// The path of that name here, empty when the parent does not resolve.
    pub path: String,
    /// The unit that holds the name here (`NameTaken`).
    pub bound_to: Option<Uuid>,
    /// The incoming binding's version vector; an entry is not added twice for
    /// the same unit, kind and vector.
    pub binding_vv: VersionVector,
}

/// A uuid in hex, as the messages about names show it.
struct Hex<'a>(&'a Uuid);

impl std::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().try_for_each(|b| write!(f, "{b:02x}"))
    }
}

impl std::fmt::Display for NameConflict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (unit, name) = (Hex(&self.uuid), String::from_utf8_lossy(&self.name.name));
        match (self.kind, &self.bound_to) {
            (NameConflictKind::NameTaken, Some(other)) => {
                write!(f, "unit {unit} has no name here: {:?} is the name of unit {}", self.path, Hex(other))
            }
            (NameConflictKind::NameTaken, None) => write!(f, "unit {unit} has no name here: {:?} is taken", self.path),
            (NameConflictKind::Cycle, _) => {
                write!(f, "directory {unit} keeps its place: as {name:?} it would be inside itself")
            }
            (NameConflictKind::ParentRemoved, _) => {
                write!(f, "unit {unit} ({name:?}) has no place here: its directory is removed")
            }
            (NameConflictKind::RemoveNonEmptyDir, _) => {
                write!(f, "directory {:?} ({unit}) is removed on another replica and has entries here", self.path)
            }
            (NameConflictKind::AwaitingParent, _) => {
                write!(f, "unit {unit} ({name:?}) has no place here yet: its directory has not arrived")
            }
        }
    }
}

/// What the app decided for a [`NameConflictKind::NameTaken`] conflict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameResolution {
    /// The own unit keeps the name.  The other one stays here without a name
    /// and is not removed; nothing of this decision is synced.
    KeepMine,
    /// The own unit is removed (the removal syncs), the other one takes the
    /// name.
    TakeTheirs,
    /// The other unit gets this path (the rename syncs).
    RenameTheirs(String),
}

/// What an import did with the names, for the sync report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindingEvent {
    /// Concurrent name lists: the incoming one, which arrived later, was
    /// taken here.  Other replicas can show other names until the next change.
    /// Also when a name from before v14 goes: those names carry no order, so
    /// the incoming ones can be a rename of them or a concurrent one.
    NamesDiverged {
        /// The unit.
        uuid: Uuid,
    },
    /// The unit was removed here; a concurrent change brought it back.
    Revived {
        /// The unit.
        uuid: Uuid,
    },
    /// The incoming removal was applied here although this replica had
    /// changed the unit concurrently.
    RemovedDespiteChange {
        /// The unit.
        uuid: Uuid,
    },
    /// An entry was added to the conflict list.
    Conflict(NameConflict),
}

impl std::fmt::Display for BindingEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NamesDiverged { uuid } => {
                write!(f, "unit {}: its names here were replaced by those of another replica", Hex(uuid))
            }
            Self::Revived { uuid } => {
                write!(f, "unit {}: removed here and changed on another replica, it is back", Hex(uuid))
            }
            Self::RemovedDespiteChange { uuid } => {
                write!(f, "unit {}: changed here and removed on another replica, it is removed", Hex(uuid))
            }
            Self::Conflict(c) => c.fmt(f),
        }
    }
}

/// What [`Engine::import_record_unguarded`] hands to the binding step.
#[derive(Debug, Default)]
pub(super) struct BindingImport {
    pub uuid: Uuid,
    /// The sender's catalog key (used only when the sender sent no binding).
    pub key: Vec<u8>,
    /// The author's binding: from the signed part of the projection, in
    /// every sign mode (an old projection's `BDx1` trailer is checked
    /// against it, or goes into the old signed part built for an Unsigned
    /// container, `alt::projection::to_v14`).  `None` when the sender's
    /// record had none.
    pub author: Option<Binding>,
    /// The local binding before the import (stored or derived); `None` when
    /// the unit was new here or has no path.
    pub local_before: Option<Binding>,
    /// Whether the unit had a record here before the import.
    pub local_existed: bool,
    /// The incoming stream version vector (content, or meta for a unit
    /// without content).
    pub incoming_stream_vv: VersionVector,
    /// The local stream version vector before the import.
    pub local_stream_vv: VersionVector,
    /// The author's signature (Signed and WriterSet mode, verified).
    pub carried_sig: Option<[u8; 64]>,
    /// The author's signed part, in every sign mode.
    pub carried_payload: Option<Vec<u8>>,
}

impl BindingImport {
    /// The binding a record written with the author's signature must carry:
    /// the author's; none under an old signed part (an Altrecord has no
    /// binding, its names come from the catalog).
    pub fn for_author_record(&self) -> Option<Binding> {
        match &self.carried_payload {
            Some(p) if !p.starts_with(crate::unit::SIGNING_DOMAIN_V14) => None,
            _ => self.author.clone(),
        }
    }

    /// The binding a record this replica merges must carry before the binding
    /// step decides: the local one, or the author's for a new unit.
    pub fn for_local_record(&self) -> Option<Binding> {
        self.local_before.clone().or_else(|| self.author.clone())
    }
}

pub(super) fn is_dir(rec: &UnitRecord) -> bool {
    rec.streams[StreamKind::Content as usize].is_none()
}

fn path_string(p: &[u8]) -> String {
    String::from_utf8_lossy(p).into_owned()
}

/// The name conflicts of a session in the order they came up, with an index
/// by unit and by parent directory.
///
/// A round that brings many units before their directories puts each of them
/// on this list for a while.  Before, every one of these imports read,
/// compared and wrote the whole list: the time of a first sync grew with the
/// square of the number of files.
#[derive(Debug, Default)]
pub(super) struct ConflictList {
    entries: BTreeMap<u64, NameConflict>,
    by_unit: HashMap<Uuid, BTreeSet<u64>>,
    by_parent: HashMap<Uuid, BTreeSet<u64>>,
    next: u64,
    /// Whether the last publish wrote the list as it is.
    stored: bool,
}

impl ConflictList {
    fn new(list: Vec<NameConflict>) -> Self {
        let mut out = Self { stored: true, ..Self::default() };
        for c in list {
            out.push(c);
        }
        out
    }

    fn push(&mut self, c: NameConflict) -> u64 {
        let at = self.next;
        self.insert(at, c);
        at
    }

    fn insert(&mut self, at: u64, c: NameConflict) {
        self.by_unit.entry(c.uuid).or_default().insert(at);
        self.by_parent.entry(c.name.parent).or_default().insert(at);
        self.entries.insert(at, c);
        self.next = self.next.max(at + 1);
    }

    fn remove(&mut self, at: u64) -> Option<NameConflict> {
        let c = self.entries.remove(&at)?;
        for (index, key) in [(&mut self.by_unit, c.uuid), (&mut self.by_parent, c.name.parent)] {
            if let Some(set) = index.get_mut(&key) {
                set.remove(&at);
                if set.is_empty() {
                    index.remove(&key);
                }
            }
        }
        Some(c)
    }

    /// Takes a change of the entry `at` back.
    pub(super) fn put_back(&mut self, at: u64, prev: Option<NameConflict>, stored: bool) {
        self.remove(at);
        if let Some(c) = prev {
            self.insert(at, c);
        }
        self.stored = stored;
    }

    fn to_vec(&self) -> Vec<NameConflict> {
        self.entries.values().cloned().collect()
    }

    fn of_unit(&self, uuid: &Uuid) -> impl Iterator<Item = (u64, &NameConflict)> {
        Self::at(&self.entries, self.by_unit.get(uuid))
    }

    fn of_parent(&self, dir: &Uuid) -> impl Iterator<Item = (u64, &NameConflict)> {
        Self::at(&self.entries, self.by_parent.get(dir))
    }

    fn at<'a>(entries: &'a BTreeMap<u64, NameConflict>, at: Option<&'a BTreeSet<u64>>) -> impl Iterator<Item = (u64, &'a NameConflict)> {
        at.into_iter().flatten().filter_map(|n| entries.get(n).map(|c| (*n, c)))
    }
}

fn encode_conflicts(list: &[NameConflict]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(CONFLICTS_MAGIC);
    out.push(CONFLICTS_VERSION);
    out.extend_from_slice(&(list.len() as u32).to_le_bytes());
    for c in list {
        out.extend_from_slice(&c.uuid);
        out.push(c.kind as u8);
        out.extend_from_slice(&c.name.parent);
        out.extend_from_slice(&(c.name.name.len() as u16).to_le_bytes());
        out.extend_from_slice(&c.name.name);
        out.extend_from_slice(&(c.path.len() as u32).to_le_bytes());
        out.extend_from_slice(c.path.as_bytes());
        match c.bound_to {
            None => out.push(0),
            Some(u) => {
                out.push(1);
                out.extend_from_slice(&u);
            }
        }
        let vv = c.binding_vv.to_bytes();
        out.extend_from_slice(&(vv.len() as u32).to_le_bytes());
        out.extend_from_slice(&vv);
    }
    out
}

fn decode_conflicts(buf: &[u8]) -> Result<Vec<NameConflict>> {
    let bad = |what: &str| Error::Integrity(format!("name conflicts: {what}"));
    let mut off = 0usize;
    let take = |off: &mut usize, n: usize| -> Result<&[u8]> {
        let s = buf.get(*off..*off + n).ok_or_else(|| Error::Integrity("name conflicts: truncated".into()))?;
        *off += n;
        Ok(s)
    };
    if take(&mut off, 4)? != CONFLICTS_MAGIC {
        return Err(bad("bad magic"));
    }
    if take(&mut off, 1)?[0] != CONFLICTS_VERSION {
        return Err(bad("unknown version"));
    }
    let n = u32::from_le_bytes(take(&mut off, 4)?.try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(n.min(4096));
    for _ in 0..n {
        let uuid: Uuid = take(&mut off, 16)?.try_into().unwrap();
        let kind = NameConflictKind::from_u8(take(&mut off, 1)?[0])?;
        let parent: Uuid = take(&mut off, 16)?.try_into().unwrap();
        let nl = u16::from_le_bytes(take(&mut off, 2)?.try_into().unwrap()) as usize;
        let name = take(&mut off, nl)?.to_vec();
        let pl = u32::from_le_bytes(take(&mut off, 4)?.try_into().unwrap()) as usize;
        let path = String::from_utf8(take(&mut off, pl)?.to_vec()).map_err(|_| bad("path not utf-8"))?;
        let bound_to = match take(&mut off, 1)?[0] {
            0 => None,
            1 => Some(take(&mut off, 16)?.try_into().unwrap()),
            _ => return Err(bad("bad bound flag")),
        };
        let vl = u32::from_le_bytes(take(&mut off, 4)?.try_into().unwrap()) as usize;
        let binding_vv = VersionVector::from_bytes(take(&mut off, vl)?)?;
        out.push(NameConflict { uuid, kind, name: NameEntry { parent, name }, path, bound_to, binding_vv });
    }
    if off != buf.len() {
        return Err(bad("trailing bytes"));
    }
    Ok(out)
}

impl Engine {
    // ── Reading names ────────────────────────────────────────────────────────

    /// The binding of `uuid`: the stored one, or one derived from the key
    /// catalog for a record without it.  `None` when the uuid has no record
    /// or a record without binding and without a path (a commit unit).
    pub fn binding_of(&self, uuid: Uuid) -> Result<Option<Binding>> {
        let Some(head) = self.cat_get_uuid(&uuid)? else {
            return Ok(None);
        };
        let rec = self.read_head_record(head)?;
        self.current_binding(&uuid, &rec)
    }

    /// A path of `uuid` here, `None` for a removed unit and for one without a
    /// path.  A unit with several names has several paths.
    pub fn path_of_unit(&self, uuid: &Uuid) -> Result<Option<String>> {
        for e in self.binding_of(*uuid)?.unwrap_or_default().names {
            if let Some(p) = self.path_of_entry(&e, 0)? {
                if self.cat_get_path(&p)? == Some(*uuid) {
                    return Ok(Some(path_string(&p)));
                }
            }
        }
        Ok(None)
    }

    pub(super) fn read_head_record(&self, addr: BlockAddr) -> Result<UnitRecord> {
        read_unit_record(
            &self.backend,
            addr,
            self.header.cipher,
            &self.root_key,
            self.header.sign_mode,
            &self.header.writer_pubkey,
            self.writer_set.as_ref(),
            self.key_ring.container_id(),
        )
    }

    pub(super) fn current_binding(&self, uuid: &Uuid, rec: &UnitRecord) -> Result<Option<Binding>> {
        match &rec.binding {
            Some(b) => Ok(Some(b.clone())),
            None => self.derive_binding(uuid),
        }
    }

    /// The catalog keys bound to `uuid` that are paths.
    pub(super) fn catalog_keys_of(&self, uuid: &Uuid) -> Result<Vec<Vec<u8>>> {
        let mut keys = self.cat_paths_of(uuid)?;
        keys.retain(|k| !is_bookkeeping(k));
        Ok(keys)
    }

    /// Binding derived from the key catalog, version vector empty.
    fn derive_binding(&self, uuid: &Uuid) -> Result<Option<Binding>> {
        let keys = self.catalog_keys_of(uuid)?;
        if keys.is_empty() {
            return Ok(None);
        }
        let mut b = Binding::default();
        for k in keys {
            b.names.push(self.lookup_entry_for_key(&k)?);
        }
        b.normalize();
        Ok(Some(b))
    }

    /// The name entry of `key` without creating anything: the parent is the
    /// unit at the parent path, or the implicit directory uuid of that path.
    pub(super) fn lookup_entry_for_key(&self, key: &[u8]) -> Result<NameEntry> {
        let (parent_path, name) = split_key(key);
        if name.is_empty() || name.len() > u16::MAX as usize {
            return Err(Error::Integrity(format!("path without a valid name: {}", path_string(key))));
        }
        let parent = match parent_path {
            None => FLAT_PARENT,
            Some([]) => ROOT_PARENT,
            Some(p) => match self.cat_get_path(p)? {
                Some(u) => u,
                // Not a path a directory can have (`/a//b`): only the uuid.
                None if split_key(p).1.is_empty() => implicit_dir_uuid(p),
                None => self.implicit_dir_slot(p, &self.lookup_entry_for_key(p)?)?.0,
            },
        };
        Ok(NameEntry { parent, name: name.to_vec() })
    }

    /// The name entry of `key`; missing parent directories are created.
    /// Fails when a parent path names a file.
    pub(super) fn entry_for_key(&mut self, key: &[u8]) -> Result<NameEntry> {
        let (parent_path, name) = split_key(key);
        if name.is_empty() || name.len() > u16::MAX as usize {
            return Err(Error::Integrity(format!("path without a valid name: {}", path_string(key))));
        }
        let parent = match parent_path {
            None => FLAT_PARENT,
            Some([]) => ROOT_PARENT,
            Some(p) => self.ensure_dir_path(p)?,
        };
        Ok(NameEntry { parent, name: name.to_vec() })
    }

    /// The name entry of `uuid` whose path here is `path`; when no stored
    /// entry resolves to it, the entry derived from the path.
    pub(super) fn entry_at_path(&self, uuid: &Uuid, path: &[u8]) -> Result<NameEntry> {
        if let Some(b) = self.binding_of(*uuid)? {
            for e in &b.names {
                if self.path_of_entry(e, 0)?.as_deref() == Some(path) {
                    return Ok(e.clone());
                }
            }
        }
        self.lookup_entry_for_key(path)
    }

    /// The uuid a directory sfs creates at `path` gets, and the record it has
    /// here: none, a tombstone (the directory was removed), or one that
    /// already has the name `entry` and is not placed.  A directory that was
    /// renamed keeps its uuid, so the next one of the path is taken; every
    /// replica that knows the rename takes the same.  Before, a new entry
    /// under the old path took the renamed directory for a removed one and
    /// gave it the old name again.
    fn implicit_dir_slot(&self, path: &[u8], entry: &NameEntry) -> Result<(Uuid, Option<(BlockAddr, UnitRecord)>)> {
        let mut n = 0u32;
        loop {
            let uuid = implicit_dir_uuid_nth(path, n);
            let Some(head) = self.cat_get_uuid(&uuid)? else {
                return Ok((uuid, None));
            };
            let rec = self.read_head_record(head)?;
            if self.current_binding(&uuid, &rec)?.is_none_or(|b| b.is_removed() || b.names.contains(entry)) {
                return Ok((uuid, Some((head, rec))));
            }
            n += 1;
        }
    }

    /// The uuid of the directory at `path`, created (with its own missing
    /// parents) when absent.
    pub(super) fn ensure_dir_path(&mut self, path: &[u8]) -> Result<Uuid> {
        if let Some(u) = self.cat_get_path(path)? {
            let head = self.cat_get_uuid(&u)?.ok_or_else(|| {
                Error::Integrity(format!("path {} names a unit without a record", path_string(path)))
            })?;
            if !is_dir(&self.read_head_record(head)?) {
                return Err(Error::Integrity(format!("parent is not a directory: {}", path_string(path))));
            }
            return Ok(u);
        }
        let entry = self.entry_for_key(path)?;
        self.entry_changed(&entry.parent);
        let (uuid, existing) = self.implicit_dir_slot(path, &entry)?;
        // A new implicit directory is versioned under IMPLICIT_ALIAS: every
        // replica that creates it writes the same names and streams, so the
        // records meet as equal; a non-empty vv sends it with the sync.
        let mut binding = Binding::new_single(entry, crate::version::vector::IMPLICIT_ALIAS);
        match existing {
            Some((head, rec)) => {
                // The directory existed and was removed (a tombstone): bring
                // it back under its name.
                binding.vv = match &rec.binding {
                    Some(old) => old.vv.clone(),
                    None => VersionVector::new(),
                };
                binding.vv.bump(self.local_alias)?;
                self.write_binding_record(&uuid, head, rec, binding, true)?;
                self.key_catalog.remove_path(&mut self.backend, &mut self.alloc, removed_key(&uuid).as_bytes())?;
            }
            None => {
                let mut meta = empty_content_stream();
                meta.vv.bump(crate::version::vector::IMPLICIT_ALIAS)?;
                let rec = UnitRecord {
                    uuid,
                    streams: [None, Some(meta)],
                    parent: None,
                    concurrent_strains: Vec::new(),
                    signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
                    db: None,
                    superseded: Vec::new(),
                    written: Written::default(),
                    entries_changed: None,
                    binding: Some(binding),
                };
                let addr = write_unit_record(&mut self.backend, &mut self.alloc, &rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;
                self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, addr)?;
            }
        }
        self.key_catalog.put_path(&mut self.backend, &mut self.alloc, path, &uuid)?;
        if let Ok(s) = std::str::from_utf8(path) {
            self.resolve_cache.lock().unwrap().remove(s);
        }
        Ok(uuid)
    }

    /// The path of a directory unit here, `None` when it has no record, is
    /// removed, or its parents do not resolve.  `depth` guards against a
    /// cycle in the stored bindings.
    pub(super) fn dir_path(&self, dir: &Uuid, depth: usize) -> Result<Option<Vec<u8>>> {
        if depth > MAX_DEPTH {
            return Ok(None);
        }
        let Some(head) = self.cat_get_uuid(dir)? else {
            return Ok(None);
        };
        let rec = self.read_head_record(head)?;
        match &rec.binding {
            Some(b) => match b.names.first() {
                None => Ok(None),
                Some(e) => self.path_of_entry(e, depth + 1),
            },
            None => Ok(self.catalog_keys_of(dir)?.into_iter().next()),
        }
    }

    /// The path of a name entry here, `None` when its parent does not resolve.
    pub(super) fn path_of_entry(&self, e: &NameEntry, depth: usize) -> Result<Option<Vec<u8>>> {
        if e.parent == FLAT_PARENT {
            return Ok(Some(e.name.clone()));
        }
        let base = if e.parent == ROOT_PARENT {
            Vec::new()
        } else {
            match self.dir_path(&e.parent, depth)? {
                Some(p) => p,
                None => return Ok(None),
            }
        };
        let mut p = base;
        p.push(b'/');
        p.extend_from_slice(&e.name);
        Ok(Some(p))
    }

    /// Why [`Self::path_of_entry`] has no path for a name in the directory
    /// `parent`: a directory on the way up is removed here, or one has not
    /// arrived.  A parent that is here may itself wait for its parent.
    fn unplaced_kind(&self, parent: &Uuid) -> Result<NameConflictKind> {
        let mut dir = *parent;
        for _ in 0..MAX_DEPTH {
            let Some(head) = self.cat_get_uuid(&dir)? else {
                return Ok(NameConflictKind::AwaitingParent);
            };
            match self.read_head_record(head)?.binding {
                Some(b) => match b.names.first() {
                    Some(e) => dir = e.parent,
                    None => return Ok(NameConflictKind::ParentRemoved),
                },
                None => return Ok(NameConflictKind::AwaitingParent),
            }
        }
        Ok(NameConflictKind::ParentRemoved)
    }

    /// `true` when `ancestor` is `dir` or one of its parents.
    fn is_ancestor(&self, ancestor: &Uuid, dir: &Uuid) -> Result<bool> {
        let mut cur = *dir;
        for _ in 0..MAX_DEPTH {
            if cur == *ancestor {
                return Ok(true);
            }
            if cur == ROOT_PARENT || cur == FLAT_PARENT {
                return Ok(false);
            }
            let Some(head) = self.cat_get_uuid(&cur)? else {
                return Ok(false);
            };
            let rec = self.read_head_record(head)?;
            let Some(b) = self.current_binding(&cur, &rec)? else {
                return Ok(false);
            };
            match b.names.first() {
                Some(e) => cur = e.parent,
                None => return Ok(false),
            }
        }
        Ok(true)
    }

    // ── Writing names (local operations) ────────────────────────────────────

    /// Writes a new head for `uuid` with `binding`.  `local_change` bumps the
    /// stream version vector with the local alias, so the sync sees the
    /// change (as `write_meta` does).
    pub(super) fn write_binding_record(
        &mut self,
        uuid: &Uuid,
        head_addr: BlockAddr,
        old: UnitRecord,
        binding: Binding,
        local_change: bool,
    ) -> Result<BlockAddr> {
        // The fragments keep their suites and tags.  The record is written in
        // the v14 form: an Altrecord's fragments get the MACs of their blocks
        // first; its binding is the one given.
        let mut streams = match old.signed {
            Signed::V14 { .. } => old.streams.clone(),
            Signed::Alt { .. } => self.streams_with_macs(&old, true)?,
        };
        if local_change {
            let slot = if streams[StreamKind::Content as usize].is_some() {
                StreamKind::Content as usize
            } else {
                StreamKind::Meta as usize
            };
            if let Some(sm) = streams[slot].as_mut() {
                sm.vv.bump(self.local_alias)?;
            }
        }
        let rec = UnitRecord {
            uuid: *uuid,
            streams,
            parent: Some(head_addr),
            concurrent_strains: old.concurrent_strains.clone(),
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            db: old.db,
            superseded: Vec::new(),
            written: Written::default(),
            // A removed unit keeps its content for a while from now
            // ([`Engine::gc`]).
            entries_changed: if binding.is_removed() { crate::retention::system_time() } else { old.entries_changed },
            binding: Some(binding),
        };
        let addr = write_unit_record(&mut self.backend, &mut self.alloc, &rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;
        self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, uuid, addr)?;
        Ok(addr)
    }

    /// Changes the names of `uuid` by `f` as a local operation (rename, link,
    /// unlink, remove): new dot in the name list and in the stream.
    pub(super) fn change_names(&mut self, uuid: &Uuid, f: impl FnOnce(&mut Vec<NameEntry>)) -> Result<Binding> {
        let head = self.cat_get_uuid(uuid)?.ok_or_else(|| Error::NotFound("no record for the unit".into()))?;
        let rec = self.read_head_record(head)?;
        let mut b = self.current_binding(uuid, &rec)?.unwrap_or_default();
        f(&mut b.names);
        b.normalize();
        b.vv.bump(self.local_alias)?;
        self.write_binding_record(uuid, head, rec, b.clone(), true)?;
        if b.is_removed() {
            self.key_catalog.put_path(&mut self.backend, &mut self.alloc, removed_key(uuid).as_bytes(), uuid)?;
            self.drop_merged(uuid)?;
        }
        Ok(b)
    }

    /// The directories that are one with the one at `path`.
    pub(super) fn merged_at(&self, path: &[u8]) -> Result<Vec<Uuid>> {
        let mut out = Vec::new();
        for (_, uuid) in self.cat_scan_paths(MERGED_PREFIX.as_bytes())? {
            if self.dir_path(&uuid, 0)?.as_deref() == Some(path) {
                out.push(uuid);
            }
        }
        Ok(out)
    }

    /// The directories `merged` get the name `entry`, or are removed: what the
    /// directory they are one with gets.
    pub(super) fn change_merged(&mut self, merged: &[Uuid], entry: Option<&NameEntry>) -> Result<()> {
        for uuid in merged {
            self.change_names(uuid, |names| {
                names.clear();
                names.extend(entry.cloned());
            })?;
        }
        Ok(())
    }

    /// `uuid` is one with no other directory any more.
    fn drop_merged(&mut self, uuid: &Uuid) -> Result<()> {
        let key = merged_key(uuid);
        if self.cat_get_path(key.as_bytes())?.is_some() {
            self.key_catalog.remove_path(&mut self.backend, &mut self.alloc, key.as_bytes())?;
        }
        Ok(())
    }

    /// Creates the missing parent directories of every path once
    /// (containers from rc.1/rc.2 and from interim builds before the
    /// binding).  Records are not rewritten: a record without binding gets it
    /// derived.  Skipped on a replica that cannot write (read-only, or one
    /// that cannot sign: no signing key, or one outside the Writer-Set).
    /// Returns the number of directories created.
    pub fn ensure_parent_dirs(&mut self) -> Result<u64> {
        if self.read_only || !self.can_sign_fresh() {
            return Ok(0);
        }
        if self.cat_get_path(BINDINGS_MARKER_KEY.as_bytes())?.is_some() {
            return Ok(0);
        }
        self.guarded(|e| {
            let mut created = 0u64;
            let keys: Vec<Vec<u8>> = e.cat_scan_paths(b"/")?.into_iter().map(|(k, _)| k).collect();
            for k in keys {
                let (parent, _) = split_key(&k);
                if let Some(p) = parent {
                    if !p.is_empty() && e.cat_get_path(p)?.is_none() {
                        e.ensure_dir_path(p)?;
                        created += 1;
                    }
                }
            }
            e.create_unit_inner(BINDINGS_MARKER_KEY, true, None, None)?;
            e.publish()?;
            Ok(created)
        })
    }

    /// Creates [`ROOT_DIR_KEY`] when the container has none, like every
    /// directory sfs creates itself the same unit on every replica.  Returns
    /// whether it is there; a replica that cannot write does not create it.
    pub fn ensure_root_dir(&mut self) -> Result<bool> {
        if self.cat_get_path(ROOT_DIR_KEY.as_bytes())?.is_some() {
            return Ok(true);
        }
        if self.read_only || !self.can_sign_fresh() {
            return Ok(false);
        }
        self.guarded(|e| {
            e.ensure_dir_path(ROOT_DIR_KEY.as_bytes())?;
            e.publish()?;
            Ok(true)
        })
    }

    // ── Times of directories ─────────────────────────────────────────────────

    /// When a name in the directory at `path` ([`ROOT_DIR_KEY`]: the root) was
    /// added or removed on this replica last, by a local change or by the
    /// sync, in Unix seconds and nanoseconds.  `head` is its head record.
    pub fn entries_changed(&self, path: &str, head: &UnitRecord) -> Option<(i64, u32)> {
        let dir = if path == ROOT_DIR_KEY { ROOT_PARENT } else { head.uuid };
        self.dir_times.get(&dir).copied().max(head.entries_changed)
    }

    /// Notes that a name in the directory `dir` is added or removed now; the
    /// next publish writes it into the directory's record.
    pub(super) fn entry_changed(&mut self, dir: &Uuid) {
        if *dir != FLAT_PARENT {
            if let Some(now) = crate::retention::system_time() {
                let prev = self.dir_times.insert(*dir, now);
                if self.suppress_commit {
                    self.op_journal.push(OpEntry::DirTime { dir: *dir, prev });
                }
            }
        }
    }

    /// [`Self::entry_changed`] for the directory of the name `path`.  An entry
    /// may name another unit as its parent, one below [`MERGED_PREFIX`]: for a
    /// name that is there already, the path decides.
    pub(super) fn name_changed(&mut self, path: &[u8]) -> Result<()> {
        match split_key(path) {
            (Some(b""), _) => self.entry_changed(&ROOT_PARENT),
            (Some(dir), _) => {
                if let Some(uuid) = self.cat_get_path(dir)? {
                    self.entry_changed(&uuid);
                }
            }
            (None, _) => {}
        }
        Ok(())
    }

    /// Writes what [`Self::entry_changed`] noted, one record per directory.
    /// Only the local part changes: the new record takes the place of the old
    /// one in the chain, whose block is free with the header commit.
    pub(super) fn stage_dir_times(&mut self) -> Result<()> {
        for (dir, at) in std::mem::take(&mut self.dir_times) {
            let unit = match dir {
                ROOT_PARENT => self.cat_get_path(ROOT_DIR_KEY.as_bytes())?,
                dir => Some(dir),
            };
            let Some(uuid) = unit else { continue };
            let Some(head) = self.cat_get_uuid(&uuid)? else { continue };
            let rec = self.read_head_record(head)?;
            if rec.entries_changed >= Some(at) || !is_dir(&rec) {
                continue;
            }
            let rec = UnitRecord { entries_changed: Some(at), ..rec };
            self.replace_record(&uuid, head, &rec)?;
        }
        Ok(())
    }

    // ── Conflict list ────────────────────────────────────────────────────────

    /// The local conflict list.  Survives a restart, is not
    /// synced.
    ///
    /// The stored list is a unit, and in a signed container a record of this
    /// replica.  One that cannot sign (a reader: Signed without a signing
    /// key, a WriterSet non-member) stores none; its list comes from the
    /// records and the catalog once per session and is kept in memory.
    /// Before, the first entry (a file that arrived before its directory)
    /// ended every sync round of a reader.  A conflict it dismisses
    /// ([`NameResolution::KeepMine`]) is there again after a reopen.
    pub fn name_conflicts(&self) -> Result<Vec<NameConflict>> {
        self.with_conflicts(ConflictList::to_vec)
    }

    /// Runs `f` on the conflict list, which the first call of a session reads.
    fn with_conflicts<R>(&self, f: impl FnOnce(&ConflictList) -> R) -> Result<R> {
        let known = self.conflicts.lock().unwrap().is_some();
        let read = if known { None } else { Some(ConflictList::new(self.read_conflicts()?)) };
        let mut list = self.conflicts.lock().unwrap();
        Ok(f(list.get_or_insert_with(|| read.unwrap_or_default())))
    }

    /// The conflict list as the container has it.
    fn read_conflicts(&self) -> Result<Vec<NameConflict>> {
        if self.cat_get_path(NAME_CONFLICTS_KEY.as_bytes())?.is_none() {
            if self.header.sign_mode == crate::container::header::SignMode::Unsigned {
                return Ok(Vec::new());
            }
            return self.derive_conflicts();
        }
        let buf = self.read(NAME_CONFLICTS_KEY)?;
        if buf.is_empty() {
            return Ok(Vec::new());
        }
        decode_conflicts(&buf)
    }

    /// The conflicts the records and the catalog show: names that are not
    /// placed, and removed directories that still have their path here.  A
    /// unit without a binding (a commit, an Altrecord) has none.
    fn derive_conflicts(&self) -> Result<Vec<NameConflict>> {
        let mut paths: HashMap<Uuid, Vec<Vec<u8>>> = HashMap::new();
        for (k, u) in self.cat_scan_paths(&[])? {
            if !is_bookkeeping(&k) {
                paths.entry(u).or_default().push(k);
            }
        }
        let mut out = Vec::new();
        for (uuid, head) in self.cat_scan_all()? {
            let rec = self.read_head_record(head)?;
            let Some(b) = &rec.binding else { continue };
            let here = paths.get(&uuid).map(Vec::as_slice).unwrap_or_default();
            let conflict = |kind, name, path: &[u8], bound_to| NameConflict {
                uuid,
                kind,
                name,
                path: path_string(path),
                bound_to,
                binding_vv: b.vv.clone(),
            };
            if b.is_removed() {
                if let Some(p) = here.first() {
                    out.push(conflict(NameConflictKind::RemoveNonEmptyDir, self.lookup_entry_for_key(p)?, p, None));
                }
                continue;
            }
            for e in &b.names {
                let path = self.path_of_entry(e, 0)?;
                let holder = match &path {
                    Some(p) => self.cat_get_path(p)?,
                    None => None,
                };
                if holder == Some(uuid) {
                    continue;
                }
                if is_dir(&rec) && !here.is_empty() {
                    // The move into itself was not applied.
                    out.push(conflict(NameConflictKind::Cycle, e.clone(), &[], None));
                    continue;
                }
                match (path, holder) {
                    (None, _) => out.push(conflict(self.unplaced_kind(&e.parent)?, e.clone(), &[], None)),
                    (Some(p), Some(other)) if !self.same_directory(&rec, &other)? => {
                        out.push(conflict(NameConflictKind::NameTaken, e.clone(), &p, Some(other)));
                    }
                    (Some(_), Some(_)) => {}
                    // The name is free by now.
                    (Some(p), None) => out.push(conflict(NameConflictKind::NameTaken, e.clone(), &p, None)),
                }
            }
        }
        Ok(out)
    }

    /// Whether `rec` and the unit `other` are directories with the same
    /// metadata: under one name they are one.
    pub(super) fn same_directory(&self, rec: &UnitRecord, other: &Uuid) -> Result<bool> {
        let Some(head) = self.cat_get_uuid(other)? else {
            return Ok(false);
        };
        if !is_dir(rec) {
            return Ok(false);
        }
        let other_rec = self.read_head_record(head)?;
        Ok(is_dir(&other_rec) && self.dir_meta(rec)? == self.dir_meta(&other_rec)?)
    }

    /// Whether the conflict list has changes no publish wrote.
    pub(super) fn conflicts_changed(&self) -> bool {
        self.conflicts.lock().unwrap().as_ref().is_some_and(|list| !list.stored)
    }

    /// Drops the list in memory, unless it has changes of the open batch: the
    /// next use reads it from the container.
    pub(super) fn forget_conflicts(&self) {
        let mut list = self.conflicts.lock().unwrap();
        if list.as_ref().is_some_and(|list| list.stored) {
            *list = None;
        }
    }

    /// Writes the conflict list when it has changed, once per publish.  A
    /// replica that cannot sign a record keeps it in memory.
    pub(super) fn stage_conflicts(&mut self) -> Result<()> {
        if !self.conflicts_changed() {
            return Ok(());
        }
        if self.can_sign_fresh() {
            let list = self.name_conflicts()?;
            // Part of the publish that calls this, which publishes it.
            let mark = self.op_journal.len();
            let outer = std::mem::replace(&mut self.suppress_commit, true);
            let written = self.write_conflicts(&list);
            self.suppress_commit = outer;
            self.op_journal.truncate(mark);
            written?;
        }
        if let Some(list) = self.conflicts.lock().unwrap().as_mut() {
            list.stored = true;
        }
        Ok(())
    }

    fn write_conflicts(&mut self, list: &[NameConflict]) -> Result<()> {
        if self.cat_get_path(NAME_CONFLICTS_KEY.as_bytes())?.is_none() {
            if list.is_empty() {
                return Ok(());
            }
            self.create_unit_inner(NAME_CONFLICTS_KEY, true, None, None)?;
        }
        self.replace_content(NAME_CONFLICTS_KEY, &if list.is_empty() { Vec::new() } else { encode_conflicts(list) })
    }

    /// Makes `bytes` the content of the unit at `path`.
    pub(super) fn replace_content(&mut self, path: &str, bytes: &[u8]) -> Result<()> {
        self.truncate_unguarded(path, 0)?;
        if !bytes.is_empty() {
            self.write_unguarded(path, 0, bytes)?;
        }
        Ok(())
    }

    /// Takes the entries `remove` off the conflict list and adds `add`.  Inside a
    /// batch the journal has each step, so that a failed operation takes its
    /// own back and leaves those before it.
    fn change_conflicts(&mut self, remove: &[u64], add: Vec<NameConflict>) -> Result<()> {
        if remove.is_empty() && add.is_empty() {
            return Ok(());
        }
        self.with_conflicts(|_| ())?;
        let mut list = self.conflicts.lock().unwrap();
        let Some(list) = list.as_mut() else { return Ok(()) };
        let mut steps = Vec::with_capacity(remove.len() + add.len());
        for &at in remove {
            let stored = std::mem::replace(&mut list.stored, false);
            steps.push(OpEntry::Conflict { at, prev: list.remove(at).map(Box::new), stored });
        }
        for c in add {
            let stored = std::mem::replace(&mut list.stored, false);
            steps.push(OpEntry::Conflict { at: list.push(c), prev: None, stored });
        }
        if self.suppress_commit {
            self.op_journal.extend(steps);
        }
        Ok(())
    }

    /// Adds `c` unless an entry for the same unit, kind and binding version
    /// vector is listed; reports it as an event when added.
    fn add_conflict(&mut self, c: NameConflict) -> Result<()> {
        let (listed, old) = self.with_conflicts(|list| {
            let same: Vec<(u64, &NameConflict)> = list.of_unit(&c.uuid).filter(|(_, x)| x.kind == c.kind).collect();
            (same.iter().any(|(_, x)| x.binding_vv == c.binding_vv), same.iter().map(|(at, _)| *at).collect::<Vec<_>>())
        })?;
        if listed {
            return Ok(());
        }
        self.change_conflicts(&old, vec![c.clone()])?;
        self.binding_events.push(BindingEvent::Conflict(c));
        Ok(())
    }

    /// Makes `open` the entries of `uuid` for names that have no place here:
    /// one per name, since a unit can have several (hard links).  Reports the
    /// new ones.
    fn set_unplaced(&mut self, uuid: &Uuid, open: Vec<NameConflict>) -> Result<()> {
        let same = |a: &NameConflict, b: &NameConflict| {
            (a.uuid, a.kind, &a.name, &a.binding_vv) == (b.uuid, b.kind, &b.name, &b.binding_vv)
        };
        let (gone, new) = self.with_conflicts(|list| {
            let gone: Vec<u64> = list
                .of_unit(uuid)
                .filter(|(_, c)| UNPLACED.contains(&c.kind) && !open.iter().any(|o| same(o, c)))
                .map(|(at, _)| at)
                .collect();
            let new: Vec<NameConflict> = open.iter().filter(|o| !list.of_unit(uuid).any(|(_, c)| same(o, c))).cloned().collect();
            (gone, new)
        })?;
        self.change_conflicts(&gone, new.clone())?;
        self.binding_events.extend(new.into_iter().map(BindingEvent::Conflict));
        Ok(())
    }

    /// Takes the entries of a removed unit off the list: nothing is open for
    /// it any more.  Before, those of a directory whose removal had to wait for
    /// its entries stayed, and so did the one that a local removal settled.
    fn drop_conflicts(&mut self, uuid: &Uuid) -> Result<()> {
        let gone = self.with_conflicts(|list| list.of_unit(uuid).map(|(at, _)| at).collect::<Vec<_>>())?;
        self.change_conflicts(&gone, Vec::new())
    }

    /// The name events of the imports since the last call (for the sync
    /// report).
    pub fn take_binding_events(&mut self) -> Vec<BindingEvent> {
        std::mem::take(&mut self.binding_events)
    }

    /// Resolves a [`NameConflictKind::NameTaken`] conflict of the unit `uuid`
    /// as the app decided.  Other kinds are resolved by changing
    /// the units with the ordinary operations; their entries are dropped by
    /// [`Self::finish_import_round`] once they no longer apply, or here with
    /// [`NameResolution::KeepMine`].
    pub fn resolve_name_conflict(&mut self, uuid: Uuid, how: NameResolution) -> Result<()> {
        self.guarded(|e| e.resolve_name_conflict_unguarded(uuid, how))
    }

    fn resolve_name_conflict_unguarded(&mut self, uuid: Uuid, how: NameResolution) -> Result<()> {
        let Some(c) = self.with_conflicts(|list| list.of_unit(&uuid).next().map(|(_, c)| c.clone()))? else {
            return Err(Error::NotFound("no name conflict for this unit".into()));
        };
        match how {
            NameResolution::KeepMine => {}
            NameResolution::TakeTheirs => {
                if c.kind != NameConflictKind::NameTaken {
                    return Err(Error::Integrity("take_theirs needs a name-taken conflict".into()));
                }
                let path = c.path.clone();
                if let Some(mine) = self.cat_get_path(path.as_bytes())? {
                    self.remove_name_unguarded(&path, &mine)?;
                }
                self.place_names(&uuid)?;
            }
            NameResolution::RenameTheirs(new) => {
                if self.cat_get_path(new.as_bytes())?.is_some() {
                    return Err(Error::Integrity(format!("rename target exists: {new}")));
                }
                let entry = self.entry_for_key(new.as_bytes())?;
                let old = c.name.clone();
                self.change_names(&uuid, |names| {
                    names.retain(|n| *n != old);
                    names.push(entry);
                })?;
                self.place_names(&uuid)?;
            }
        }
        let gone = self.with_conflicts(|list| {
            list.of_unit(&uuid).filter(|(_, x)| (x.kind, &x.name) == (c.kind, &c.name)).map(|(at, _)| at).collect::<Vec<_>>()
        })?;
        self.change_conflicts(&gone, Vec::new())?;
        self.publish()
    }

    /// Drops the catalog key `path` and leaves the unit's names as they are,
    /// no tombstone: for units without a path by design (commit units, Arc
    /// 22) that a recovery linked under `.sfs/lost+found/`.  `remove` would
    /// record a removal there that reaches other replicas.
    pub(crate) fn unlink_pathless(&mut self, path: &str) -> Result<()> {
        self.guarded(|e| {
            e.key_catalog.remove_path(&mut e.backend, &mut e.alloc, path.as_bytes())?;
            e.resolve_cache.lock().unwrap().remove(path);
            e.publish()
        })
    }

    /// Settles the names of `units` that another unit got when a recovery
    /// rebuilt the key catalog from the records.  The conflict list says who
    /// had the name before; a unit it does not list is added.
    pub(crate) fn settle_contested_names(&mut self, units: &[Uuid]) -> Result<()> {
        self.guarded(|e| {
            for uuid in units {
                e.settle_contested(uuid)?;
            }
            e.publish()
        })
    }

    fn settle_contested(&mut self, uuid: &Uuid) -> Result<()> {
        let Some(head) = self.cat_get_uuid(uuid)? else { return Ok(()) };
        let rec = self.read_head_record(head)?;
        let Some(b) = rec.binding.clone() else { return Ok(()) };
        let mut open = false;
        for name in &b.names {
            let Some(path) = self.path_of_entry(name, 0)? else { continue };
            let holder = match self.cat_get_path(&path)? {
                Some(u) if u == *uuid => continue,
                holder => holder,
            };
            let listed = |unit: Uuid| {
                self.with_conflicts(|list| {
                    list.of_unit(&unit).any(|(_, c)| c.kind == NameConflictKind::NameTaken && c.path.as_bytes() == path)
                })
            };
            let had_it = listed(*uuid)?;
            match holder {
                Some(other) if had_it || !listed(other)? => {
                    if self.same_directory(&rec, &other)? {
                        self.put_name(merged_key(uuid).as_bytes(), uuid)?;
                        continue;
                    }
                    open = true;
                    if !had_it {
                        self.add_conflict(NameConflict {
                            uuid: *uuid,
                            kind: NameConflictKind::NameTaken,
                            name: name.clone(),
                            path: path_string(&path),
                            bound_to: Some(other),
                            binding_vv: b.vv.clone(),
                        })?;
                    }
                }
                // Free, or it was this unit's.
                _ => self.put_name(&path, uuid)?,
            }
        }
        // Reachable by its name now, or one directory with the holder.
        if !open {
            for key in self.catalog_keys_of(uuid)? {
                if key.starts_with(LOST_FOUND_PREFIX.as_bytes()) {
                    self.key_catalog.remove_path(&mut self.backend, &mut self.alloc, &key)?;
                }
            }
        }
        Ok(())
    }

    fn put_name(&mut self, path: &[u8], uuid: &Uuid) -> Result<()> {
        self.key_catalog.put_path(&mut self.backend, &mut self.alloc, path, uuid)?;
        if let Ok(s) = std::str::from_utf8(path) {
            self.resolve_cache.lock().unwrap().remove(s);
        }
        Ok(())
    }

    /// Removes the name `path` of `uuid` as a local operation.
    pub(super) fn remove_name_unguarded(&mut self, path: &str, uuid: &Uuid) -> Result<()> {
        let mut prefix = path.as_bytes().to_vec();
        prefix.push(b'/');
        if !self.cat_scan_paths(&prefix)?.is_empty() {
            return Err(Error::Integrity(format!("directory not empty: {path}")));
        }
        let entry = self.entry_at_path(uuid, path.as_bytes())?;
        let merged = self.merged_at(path.as_bytes())?;
        self.name_changed(path.as_bytes())?;
        self.change_names(uuid, |names| names.retain(|n| *n != entry))?;
        if self.with_conflicts(|list| list.of_unit(uuid).next().is_some())? && self.binding_of(*uuid)?.is_none_or(|b| b.is_removed()) {
            self.drop_conflicts(uuid)?;
        }
        self.change_merged(&merged, None)?;
        self.key_catalog.remove_path(&mut self.backend, &mut self.alloc, path.as_bytes())?;
        self.resolve_cache.lock().unwrap().remove(path);
        Ok(())
    }

    // ── Import ───────────────────────────────────────────────────────────────

    /// Decides the names of an imported unit and updates the key catalog.
    /// Runs after the streams were imported.
    pub(super) fn apply_incoming_binding(&mut self, bi: &BindingImport) -> Result<()> {
        // A commit without a path stays without one.
        if bi.author.is_none() && commits::commit_of_key(&bi.key) == Some(bi.uuid) {
            return Ok(());
        }
        let uuid = bi.uuid;
        let incoming = match &bi.author {
            Some(b) => b.clone(),
            None => {
                // A sender without binding: one name from its key, no dot.
                if bi.key.is_empty() || is_bookkeeping(&bi.key) {
                    return Ok(());
                }
                Binding { names: vec![self.entry_for_key(&bi.key)?], vv: VersionVector::new() }
            }
        };
        let Some(head) = self.cat_get_uuid(&uuid)? else {
            return Ok(());
        };
        let head_rec = self.read_head_record(head)?;

        // 1. Which name list wins.
        //
        // A binding without a dot carries no change of names: every change
        // bumps its VV (`change_names`), so its names are a catalog's (an
        // Altrecord has no binding and brings one name from its key; a
        // record that took the v14 form took the names of its catalog,
        // `to_v14_streams`).  Such a binding only adds names and removes no
        // local one.  Before, its empty VV dominated an empty local
        // one and its names replaced the local ones: a unit with several
        // names before v14 lost every name the sender's catalog lacked.
        // Cost: a name removed before v14 on another replica stays here, as
        // before v14.
        //
        // Not for a directory: it has one name (no `link`), and a directory
        // renamed before v14 moves with its entries to the incoming name
        // (step 5).  Not where the union would have to be written into a v14
        // head by a replica that cannot sign a record of its own (Signed
        // without a signing key, a WriterSet non-member): it takes the
        // author's names, and the round goes on.  The names of an
        // Altrecord head are the catalog's and are kept without a write.
        let union_names = incoming.vv == VersionVector::new()
            && !is_dir(&head_rec)
            && (matches!(head_rec.signed, Signed::Alt { .. }) || self.can_sign_fresh());
        let mut target = incoming.clone();
        let events_before = self.binding_events.len();
        if bi.local_existed {
            if let Some(local) = &bi.local_before {
                let incoming_changed = !bi.local_stream_vv.dominates(&bi.incoming_stream_vv);
                let local_changed = !bi.incoming_stream_vv.dominates(&bi.local_stream_vv);
                // A record that is older in its names and its streams brings
                // nothing: a replica reads back the removal it sent in the
                // same round, after a change of a peer brought the unit back.
                let known = incoming.vv != VersionVector::new()
                    && local.vv.dominates(&incoming.vv)
                    && !incoming_changed;
                if known || (local.names == incoming.names && local.vv == incoming.vv) {
                    target = local.clone();
                } else if local.is_removed() && !incoming.is_removed() && incoming_changed && !incoming.vv.dominates(&local.vv) {
                    // Removed here, changed there concurrently: the change
                    // arrived later and brings the unit back.
                    target = Binding { names: incoming.names.clone(), vv: local.vv.join(&incoming.vv) };
                    self.binding_events.push(BindingEvent::Revived { uuid });
                } else if incoming.vv.dominates(&local.vv) {
                    if union_names && !local.is_removed() {
                        // The local VV is empty too: the local names and the
                        // incoming ones.
                        let mut names = local.names.clone();
                        names.extend(incoming.names.iter().cloned());
                        target = Binding { names, vv: local.vv.clone() };
                        target.normalize();
                    } else if incoming.is_removed() && !local.is_removed() && local_changed {
                        self.binding_events.push(BindingEvent::RemovedDespiteChange { uuid });
                    } else if local.vv == VersionVector::new()
                        && !incoming.is_removed()
                        && local.names.iter().any(|n| !incoming.names.contains(n))
                    {
                        // The names here are from before v14 and carry no dot:
                        // a rename of the peer that knew them and one that did
                        // not look the same.  The incoming ones are taken, and
                        // the name that goes is reported.
                        self.binding_events.push(BindingEvent::NamesDiverged { uuid });
                    }
                } else if local.vv.dominates(&incoming.vv) {
                    target = local.clone();
                } else if local.names == incoming.names {
                    // Concurrent changes to the same names: nothing diverged.
                    target = Binding { names: local.names.clone(), vv: local.vv.join(&incoming.vv) };
                } else {
                    // Concurrent: the later arrival wins here.
                    target = Binding { names: incoming.names.clone(), vv: local.vv.join(&incoming.vv) };
                    if incoming.is_removed() && !local.is_removed() {
                        self.binding_events.push(BindingEvent::RemovedDespiteChange { uuid });
                    } else {
                        self.binding_events.push(BindingEvent::NamesDiverged { uuid });
                    }
                }
            }
        }

        // A replica that cannot sign a record of its own cannot write a
        // merged name list: the unit has the names its head's author signed,
        // until a writer's merge arrives (before, the refused
        // record ended every sync round).
        if !self.can_sign_fresh() && matches!(head_rec.signed, Signed::V14 { .. }) {
            if let Some(b) = head_rec.binding.as_ref().filter(|b| **b != target) {
                if b.names != target.names {
                    self.binding_events.truncate(events_before);
                }
                target = b.clone();
            }
        }

        // 2. A directory move into itself is not applied.
        if is_dir(&head_rec) && target != bi.local_before.clone().unwrap_or_default() {
            for e in &target.names {
                if e.parent != ROOT_PARENT && e.parent != FLAT_PARENT && self.is_ancestor(&uuid, &e.parent)? {
                    self.add_conflict(NameConflict {
                        uuid,
                        kind: NameConflictKind::Cycle,
                        name: e.clone(),
                        path: String::new(),
                        bound_to: None,
                        binding_vv: incoming.vv.clone(),
                    })?;
                    target = bi.local_before.clone().unwrap_or_default();
                    break;
                }
            }
        }

        // 3. The removal of a directory that here still has entries is
        //    checked again at the end of the round.
        let old_paths: Vec<Vec<u8>> = self.catalog_keys_of(&uuid)?;
        // Where the directory is one with another here: its entries are there.
        let merged_path = match self.cat_get_path(merged_key(&uuid).as_bytes())? {
            Some(_) => match bi.local_before.as_ref().and_then(|b| b.names.first()) {
                Some(name) => self.path_of_entry(name, 0)?,
                None => None,
            },
            None => None,
        };
        if is_dir(&head_rec)
            && target.is_removed()
            && !bi.local_before.as_ref().is_none_or(|b| b.is_removed())
            && self.has_entries(&uuid, old_paths.iter().chain(&merged_path))?
        {
            self.pending_dir_removals.retain(|(u, _)| *u != uuid);
            self.pending_dir_removals.push((uuid, target.clone()));
            target = bi.local_before.clone().unwrap_or_default();
        }

        // 4. Write the head with the target binding when it differs.  A head
        //    in the old form (`Signed::Alt`) has no binding: its names are
        //    the catalog's (`current_binding`), and only changed names are
        //    written, to the catalog alone.  The head stays an
        //    Altrecord; taking the v14 form here would need every block of
        //    the unit, and one that has not arrived would end the round.  The
        //    next local write converts it.
        if matches!(head_rec.signed, Signed::Alt { .. }) {
            let sorted = |mut names: Vec<NameEntry>| {
                names.sort();
                names.dedup();
                names
            };
            // No names in the catalog (`None`) is never unchanged: a removal
            // still places the tombstone key in step 5.
            let current = self.current_binding(&uuid, &head_rec)?.map(|b| sorted(b.names));
            if current.is_some_and(|names| names == sorted(target.names.clone())) {
                return Ok(());
            }
        } else if head_rec.binding.as_ref() != Some(&target) {
            self.rewrite_imported_binding(&uuid, head, head_rec, target.clone(), bi)?;
        }

        // 5. Catalog: tombstone key, old names out, new names in.
        let rk = removed_key(&uuid);
        if target.is_removed() {
            self.key_catalog.put_path(&mut self.backend, &mut self.alloc, rk.as_bytes(), &uuid)?;
            self.drop_conflicts(&uuid)?;
        } else if self.cat_get_path(rk.as_bytes())?.is_some() {
            self.key_catalog.remove_path(&mut self.backend, &mut self.alloc, rk.as_bytes())?;
        }
        self.place_names_from(&uuid, &target, &old_paths, &incoming.vv)?;
        if let Some(path) = merged_path {
            if self.dir_path(&uuid, 0)?.as_deref() != Some(&path) {
                self.place_tree(&path, None)?;
            }
        }
        // A removal of the last entry can empty a directory whose removal
        // was put off.
        if !self.pending_dir_removals.is_empty() {
            self.settle_dir_removals(false)?;
        }
        Ok(())
    }

    /// Writes the head of an imported unit with `binding`.  With the author's
    /// streams and binding the author's signature is kept; otherwise the
    /// record is signed here.
    fn rewrite_imported_binding(&mut self, uuid: &Uuid, head: BlockAddr, rec: UnitRecord, binding: Binding, bi: &BindingImport) -> Result<()> {
        let mut new_rec = rec.clone();
        new_rec.binding = Some(binding);
        new_rec.superseded = Vec::new();
        // A head in the old form (`Signed::Alt`) is not written: its names
        // are the catalog's, which the caller updates, and it keeps its form
        // until the next local write (also for a directory removal put
        // off to the end of the round).
        if matches!(rec.signed, Signed::Alt { .. }) {
            return Ok(());
        }
        // Nor is one of a replica that cannot sign a record of its own: the
        // head stays as its author signed it, and only this replica's catalog
        // has the other names (a move of a directory into itself, a removal
        // put off while the directory has entries).
        if !self.can_sign_fresh() {
            return Ok(());
        }
        // The author's signed part is kept when the record with `binding` is
        // what it covers, in every sign mode (with its signature in Signed and
        // WriterSet mode).
        let fresh = Signed::V14 { write_epoch: self.header.key_epoch, signature: None };
        let intent = match &bi.carried_payload {
            Some(payload) if payload.starts_with(crate::unit::SIGNING_DOMAIN_V14) => {
                let write_epoch = crate::unit::parse_signing_payload_v14(payload)?.write_epoch;
                new_rec.signed = Signed::V14 { write_epoch, signature: bi.carried_sig };
                if new_rec.signing_payload() == *payload {
                    RecordSignIntent::Preserve
                } else {
                    new_rec.signed = fresh;
                    RecordSignIntent::Fresh
                }
            }
            _ => {
                new_rec.signed = fresh;
                RecordSignIntent::Fresh
            }
        };
        let _ = head;
        let addr = write_unit_record(&mut self.backend, &mut self.alloc, &new_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), intent)?;
        self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, uuid, addr)?;
        Ok(())
    }

    /// Places the current names of `uuid` into the catalog (after a
    /// resolution).
    fn place_names(&mut self, uuid: &Uuid) -> Result<()> {
        let Some(b) = self.binding_of(*uuid)? else {
            return Ok(());
        };
        let old = self.catalog_keys_of(uuid)?;
        let vv = b.vv.clone();
        self.place_names_from(uuid, &b, &old, &vv)
    }

    /// Updates the catalog keys of `uuid` from `old_paths` to the paths of
    /// `target`; a name that cannot be placed goes to the conflict list.
    /// A directory that moves takes its entries with it.
    fn place_names_from(&mut self, uuid: &Uuid, target: &Binding, old_paths: &[Vec<u8>], incoming_vv: &VersionVector) -> Result<()> {
        let head = self.cat_get_uuid(uuid)?.ok_or_else(|| Error::NotFound("no record for the unit".into()))?;
        let rec = self.read_head_record(head)?;
        let unit_is_dir = is_dir(&rec);
        let mut new_paths: Vec<Vec<u8>> = Vec::new();
        let mut unplaced: Vec<NameConflict> = Vec::new();
        let mut merged = false;
        let conflict = |kind, name: &NameEntry, path: &[u8], bound_to| NameConflict {
            uuid: *uuid,
            kind,
            name: name.clone(),
            path: path_string(path),
            bound_to,
            binding_vv: incoming_vv.clone(),
        };
        for e in &target.names {
            let Some(path) = self.path_of_entry(e, 0)? else {
                unplaced.push(conflict(self.unplaced_kind(&e.parent)?, e, &[], None));
                continue;
            };
            match self.cat_get_path(&path)? {
                Some(u) if u == *uuid => new_paths.push(path),
                // Two directories with the same metadata are one here: the
                // entries of this one resolve through its binding to the same
                // path.  A record before v14 has no names to follow.
                Some(other) if self.same_directory(&rec, &other)? => merged = rec.binding.is_some(),
                Some(other) => unplaced.push(conflict(NameConflictKind::NameTaken, e, &path, Some(other))),
                None => {
                    self.key_catalog.put_path(&mut self.backend, &mut self.alloc, &path, uuid)?;
                    self.name_changed(&path)?;
                    if let Ok(s) = std::str::from_utf8(&path) {
                        self.resolve_cache.lock().unwrap().remove(s);
                    }
                    new_paths.push(path);
                }
            }
        }
        if merged {
            self.put_name(merged_key(uuid).as_bytes(), uuid)?;
        } else {
            self.drop_merged(uuid)?;
        }
        let mut vacated: Vec<Vec<u8>> = Vec::new();
        for old in old_paths {
            if new_paths.contains(old) {
                continue;
            }
            if self.cat_get_path(old)? != Some(*uuid) {
                continue;
            }
            vacated.push(old.clone());
            // A directory that moved takes its entries along (the flat index
            // holds full paths): the prefix changes, unless the entries of
            // another directory are among them.
            if unit_is_dir {
                if new_paths.is_empty() || !self.cat_scan_paths(MERGED_PREFIX.as_bytes())?.is_empty() {
                    self.name_changed(old)?;
                    self.place_tree(old, Some(uuid))?;
                    continue;
                }
                if let Some(new_base) = new_paths.first().cloned() {
                    let mut prefix = old.clone();
                    prefix.push(b'/');
                    for (k, u) in self.cat_scan_paths(&prefix)? {
                        let mut nk = new_base.clone();
                        nk.extend_from_slice(&k[old.len()..]);
                        self.key_catalog.put_path(&mut self.backend, &mut self.alloc, &nk, &u)?;
                        self.key_catalog.remove_path(&mut self.backend, &mut self.alloc, &k)?;
                        let mut cache = self.resolve_cache.lock().unwrap();
                        if let Ok(s) = std::str::from_utf8(&k) {
                            cache.remove(s);
                        }
                        if let Ok(s) = std::str::from_utf8(&nk) {
                            cache.remove(s);
                        }
                    }
                }
            }
            self.key_catalog.remove_path(&mut self.backend, &mut self.alloc, old)?;
            self.name_changed(old)?;
            if let Ok(s) = std::str::from_utf8(old) {
                self.resolve_cache.lock().unwrap().remove(s);
            }
        }
        self.set_unplaced(uuid, unplaced)?;
        // Units that waited for a name this import freed, or for this
        // directory, are placed now: the order of the imports in a round is
        // name arrive in either order).  A directory of the same name as another
        // has no path of its own, and its entries go to the other one.
        let dir_resolves = unit_is_dir && self.dir_path(uuid, 0)?.is_some();
        let waiting: Vec<Uuid> = self.with_conflicts(|list| {
            let mut at: BTreeMap<u64, Uuid> = BTreeMap::new();
            if !vacated.is_empty() {
                let freed = |c: &NameConflict| {
                    c.kind == NameConflictKind::NameTaken && vacated.iter().any(|v| v.as_slice() == c.path.as_bytes())
                };
                at.extend(list.entries.iter().filter(|(_, c)| freed(c)).map(|(n, c)| (*n, c.uuid)));
            }
            if dir_resolves {
                let waits = |c: &NameConflict| matches!(c.kind, NameConflictKind::AwaitingParent | NameConflictKind::ParentRemoved);
                at.extend(list.of_parent(uuid).filter(|(_, c)| waits(c)).map(|(n, c)| (n, c.uuid)));
            }
            at.into_values().collect()
        })?;
        for w in waiting {
            if w != *uuid {
                self.place_names(&w)?;
            }
        }
        Ok(())
    }

    /// Gives every unit below the path `old`, and every directory that is one
    /// with another, the paths its names have now.  `holder` is the directory
    /// that had `old` and leaves it.
    fn place_tree(&mut self, old: &[u8], holder: Option<&Uuid>) -> Result<()> {
        let mut prefix = old.to_vec();
        prefix.push(b'/');
        let mut keys = self.cat_scan_paths(&prefix)?;
        keys.extend(self.cat_scan_paths(MERGED_PREFIX.as_bytes())?);
        // The names first: those of a record before v14 are in the catalog.
        let mut units: Vec<(Uuid, Binding)> = Vec::new();
        let mut seen: HashSet<Uuid> = HashSet::new();
        for (_, uuid) in &keys {
            if seen.insert(*uuid) {
                if let Some(b) = self.binding_of(*uuid)? {
                    units.push((*uuid, b));
                }
            }
        }
        if let Some(holder) = holder {
            keys.push((old.to_vec(), *holder));
        }
        for (key, uuid) in &keys {
            if self.cat_get_path(key)? == Some(*uuid) {
                self.key_catalog.remove_path(&mut self.backend, &mut self.alloc, key)?;
                if let Ok(s) = std::str::from_utf8(key) {
                    self.resolve_cache.lock().unwrap().remove(s);
                }
            }
        }
        for (uuid, b) in units {
            let others = self.catalog_keys_of(&uuid)?;
            let vv = b.vv.clone();
            self.place_names_from(&uuid, &b, &others, &vv)?;
        }
        Ok(())
    }

    /// Whether the directory `dir` has entries at one of `paths`.  Those of a
    /// directory that is one with it do not count: that one keeps the place.
    fn has_entries<'a>(&self, dir: &Uuid, paths: impl Iterator<Item = &'a Vec<u8>>) -> Result<bool> {
        let alone = self.cat_scan_paths(MERGED_PREFIX.as_bytes())?.is_empty();
        for path in paths {
            let mut prefix = path.clone();
            prefix.push(b'/');
            for (key, uuid) in self.cat_scan_paths(&prefix)? {
                if alone {
                    return Ok(true);
                }
                let own = |b: Binding| b.names.iter().any(|n| n.parent == *dir);
                if !key[prefix.len()..].contains(&b'/') && self.binding_of(uuid)?.is_some_and(own) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    /// The metadata of a directory record, for the comparison of two directories of one name.
    fn dir_meta(&self, rec: &UnitRecord) -> Result<Vec<u8>> {
        match &rec.streams[StreamKind::Meta as usize] {
            Some(sm) if !sm.frags.is_empty() => self.read_meta_plaintext(&rec.uuid, sm),
            _ => Ok(Vec::new()),
        }
    }

    /// Ends a sync round's imports: units waiting for their parent are placed
    /// when it arrived or was brought back, and directory removals put off because the directory
    /// still had entries are applied when it is empty now, else listed as a
    /// conflict.
    pub fn finish_import_round(&mut self) -> Result<()> {
        self.guarded(|e| {
            let mut changed = false;
            for c in e.name_conflicts()? {
                let ready = match c.kind {
                    NameConflictKind::AwaitingParent | NameConflictKind::ParentRemoved => {
                        e.path_of_entry(&c.name, 0)?.is_some()
                    }
                    // Free by now, or a directory with the same metadata has
                    // it: the change of both arrives as two records.
                    NameConflictKind::NameTaken => match e.path_of_entry(&c.name, 0)? {
                        Some(p) => match (e.cat_get_path(&p)?, e.cat_get_uuid(&c.uuid)?) {
                            (Some(holder), Some(head)) => e.same_directory(&e.read_head_record(head)?, &holder)?,
                            (holder, _) => holder.is_none(),
                        },
                        None => false,
                    },
                    _ => false,
                };
                if ready {
                    e.place_names(&c.uuid)?;
                    changed = true;
                }
            }
            changed |= e.settle_dir_removals(true)?;
            // Conflicts the round itself resolved are not reported.
            let open = e.name_conflicts()?;
            e.binding_events.retain(|ev| match ev {
                BindingEvent::Conflict(c) => open.iter().any(|o| o.uuid == c.uuid && o.kind == c.kind),
                _ => true,
            });
            if changed {
                e.publish()?;
            }
            Ok(())
        })
    }

    /// Applies the put-off directory removals whose directory is empty now.
    /// With `final_round` the others go to the conflict list; without it they
    /// stay put off (a peer serving imports has no round end; the remover
    /// sends the removal again in its next round).  Returns whether anything
    /// changed.
    pub(super) fn settle_dir_removals(&mut self, final_round: bool) -> Result<bool> {
        let mut changed = false;
        let mut keep = Vec::new();
        for (uuid, target) in std::mem::take(&mut self.pending_dir_removals) {
            let Some(head) = self.cat_get_uuid(&uuid)? else { continue };
            let rec = self.read_head_record(head)?;
            let old_paths = self.catalog_keys_of(&uuid)?;
            let merged = self.cat_get_path(merged_key(&uuid).as_bytes())?.is_some();
            let merged_path = if merged { self.dir_path(&uuid, 0)? } else { None };
            if !self.has_entries(&uuid, old_paths.iter().chain(&merged_path))? {
                let bi = BindingImport::default();
                self.rewrite_imported_binding(&uuid, head, rec, target.clone(), &bi)?;
                self.key_catalog.put_path(&mut self.backend, &mut self.alloc, removed_key(&uuid).as_bytes(), &uuid)?;
                self.drop_merged(&uuid)?;
                for p in &old_paths {
                    self.name_changed(p)?;
                    self.place_tree(p, Some(&uuid))?;
                }
                self.drop_conflicts(&uuid)?;
                changed = true;
            } else if final_round {
                let name = self.current_binding(&uuid, &rec)?.and_then(|b| b.names.first().cloned()).unwrap_or(NameEntry { parent: ROOT_PARENT, name: Vec::new() });
                let path = old_paths.first().or(merged_path.as_ref()).map(|p| path_string(p)).unwrap_or_default();
                self.add_conflict(NameConflict { uuid, kind: NameConflictKind::RemoveNonEmptyDir, name, path, bound_to: None, binding_vv: target.vv.clone() })?;
                changed = true;
            } else {
                keep.push((uuid, target));
            }
        }
        self.pending_dir_removals = keep;
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicts_roundtrip() {
        let mut vv = VersionVector::new();
        vv.bump(3).unwrap();
        let list = vec![
            NameConflict { uuid: [1; 16], kind: NameConflictKind::NameTaken, name: NameEntry { parent: ROOT_PARENT, name: b"x".to_vec() }, path: "/x".into(), bound_to: Some([2; 16]), binding_vv: vv.clone() },
            NameConflict { uuid: [3; 16], kind: NameConflictKind::AwaitingParent, name: NameEntry { parent: [9; 16], name: b"y".to_vec() }, path: String::new(), bound_to: None, binding_vv: VersionVector::new() },
        ];
        assert_eq!(decode_conflicts(&encode_conflicts(&list)).unwrap(), list);
        assert!(decode_conflicts(b"SFNC\x02\0\0\0\0").is_err());
    }

    #[test]
    fn conflict_list_index_follows_the_entries() {
        let entry = |unit: u8, parent: u8| NameConflict {
            uuid: [unit; 16],
            kind: NameConflictKind::AwaitingParent,
            name: NameEntry { parent: [parent; 16], name: vec![unit] },
            path: String::new(),
            bound_to: None,
            binding_vv: VersionVector::new(),
        };
        let mut list = ConflictList::new(vec![entry(1, 8), entry(2, 9), entry(1, 9)]);
        let units = |list: &ConflictList| list.to_vec().iter().map(|c| c.uuid[0]).collect::<Vec<_>>();
        let of_unit = |list: &ConflictList, u: u8| list.of_unit(&[u; 16]).map(|(at, _)| at).collect::<Vec<_>>();
        let of_parent = |list: &ConflictList, d: u8| list.of_parent(&[d; 16]).map(|(at, _)| at).collect::<Vec<_>>();
        assert!(list.stored);
        assert_eq!((of_unit(&list, 1), of_parent(&list, 9)), (vec![0, 2], vec![1, 2]));

        let gone = list.remove(1).unwrap();
        assert_eq!(gone.uuid, [2; 16]);
        assert_eq!(list.remove(1), None);
        assert_eq!((of_unit(&list, 2), of_parent(&list, 9)), (vec![], vec![2]));
        let at = list.push(entry(3, 8));
        assert_eq!((at, units(&list), of_parent(&list, 8)), (3, vec![1, 1, 3], vec![0, 3]));

        // Back, newest first: the list and its order are as they were.
        list.put_back(at, None, false);
        list.put_back(1, Some(gone), true);
        assert!(list.stored);
        assert_eq!((units(&list), of_unit(&list, 2), of_parent(&list, 8)), (vec![1, 2, 1], vec![1], vec![0]));
    }

    #[test]
    fn implicit_dir_uuid_is_stable_per_path() {
        assert_eq!(implicit_dir_uuid(b"/a/b"), implicit_dir_uuid(b"/a/b"));
        assert_ne!(implicit_dir_uuid(b"/a/b"), implicit_dir_uuid(b"/a/c"));
    }
}
