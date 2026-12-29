//! Change set (format v13): which units and paths changed since the
//! last commit.
//!
//! A commit records every unit under its scope with the versions it had.  To
//! build the next commit without resolving every path again, the engine keeps a
//! persistent set of what changed since the last commit.  It is a trie in the
//! catalog node format, rooted at `ContainerHeader::changes_root`, and always
//! relative to the commit `ContainerHeader::commit_head` names: only a commit
//! moves HEAD, and it starts a new, empty set (`changes_root` = 0) in the same
//! header (before, the base commit was a key `B` in the trie, which
//! cost three node pairs per commit).
//!
//! | key                     | meaning                                        |
//! |-------------------------|------------------------------------------------|
//! | `I` ‖ uuid              | the unit's record address changed (content,    |
//! |                         | meta, pins, creation)                          |
//! | `P` ‖ uuid ‖ path bytes | the binding `path → uuid` was created or       |
//! |                         | dropped (create, rename, remove)               |
//!
//! Keys start with the random uuid after the tag byte, so the trie stays a few
//! levels deep whatever the path length; two paths of one unit share a node
//! prefix (before v14: a node pair per shared byte, 136 KiB per rename).
//!
//! The catalogs record touched uuids and bindings themselves
//! ([`crate::catalog::trie::KeyCatalog::touched`]); the engine moves them into
//! this trie on publish, inside the same header flip as the catalog changes, so
//! the set is crash-consistent with the catalogs.  A set that cannot be kept
//! exact (a v12 container, a catalog replaced as a whole) is marked unknown
//! ([`CHANGES_UNKNOWN`]); the next commit then scans the catalogs and starts a
//! fresh set.  A superset (a uuid recorded although nothing changed in the end)
//! is harmless: the commit reads that unit and finds the same versions.

use std::collections::{BTreeSet, HashSet};

use crate::catalog::trie::{Trie, MAX_KEY_LEN};
use crate::container::alloc::Allocator;
use crate::container::backend::Backend;
use crate::container::header::{BlockAddr, CHANGES_UNKNOWN};
use crate::crypto::CipherSuiteId;
use crate::unit::Uuid;
use crate::Result;

const TAG_ID: u8 = b'I';
const TAG_PATH: u8 = b'P';
/// Value stored under `I` and `P` keys (the key carries the information).
const MARK: &[u8] = &[1];

/// What changed since the last commit (HEAD), as one commit needs it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(crate) struct ChangeSnapshot {
    /// Units whose record changed.
    pub ids: BTreeSet<Uuid>,
    /// `(uuid, path)` bindings created or dropped.
    pub paths: BTreeSet<(Uuid, String)>,
}

enum State {
    /// Not tracked: the next commit scans.
    Unknown,
    /// Tracked.  `trie` is `None` while the set is empty;
    /// `keys` caches the `I`/`P` keys present in the trie (loaded on first
    /// use) so a unit changed many times is written to the trie once.
    Known { trie: Option<Trie>, keys: Option<HashSet<Vec<u8>>> },
}

/// The persistent change set of an engine.
pub(crate) struct ChangeSet {
    state: State,
}

fn id_key(uuid: &Uuid) -> Vec<u8> {
    let mut k = Vec::with_capacity(17);
    k.push(TAG_ID);
    k.extend_from_slice(uuid);
    k
}

fn path_key(uuid: &Uuid, path: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(17 + path.len());
    k.push(TAG_PATH);
    k.extend_from_slice(uuid);
    k.extend_from_slice(path);
    k
}

impl ChangeSet {
    /// The change set named by a header's `changes_root`.
    pub fn from_header(value: u64, cipher: CipherSuiteId, key: &[u8; 32]) -> Self {
        let state = match value {
            CHANGES_UNKNOWN => State::Unknown,
            0 => State::Known { trie: None, keys: Some(HashSet::new()) },
            root => State::Known { trie: Some(Trie::open(root, cipher, key)), keys: None },
        };
        ChangeSet { state }
    }

    /// An empty, tracked set (a new container).
    pub fn empty() -> Self {
        ChangeSet { state: State::Known { trie: None, keys: Some(HashSet::new()) } }
    }

    /// Value for `ContainerHeader::changes_root`.
    pub fn header_value(&self) -> u64 {
        match &self.state {
            State::Unknown => CHANGES_UNKNOWN,
            State::Known { trie: None, .. } => 0,
            State::Known { trie: Some(t), .. } => t.root(),
        }
    }

    /// `true` while the set is tracked.
    pub fn is_known(&self) -> bool {
        matches!(self.state, State::Known { .. })
    }

    /// Stop tracking until the next commit (a catalog was replaced as a whole,
    /// or the set could not be written).
    pub fn mark_unknown(&mut self) {
        self.state = State::Unknown;
    }

    /// Add touched uuids and bindings to the trie (called by publish, before
    /// the header that names the new root is written).  No-op when unknown.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        b: &mut Backend,
        a: &mut Allocator,
        ids: &BTreeSet<Uuid>,
        paths: &[(Uuid, Vec<u8>)],
        cipher: CipherSuiteId,
        key: &[u8; 32],
    ) -> Result<()> {
        if ids.is_empty() && paths.is_empty() {
            return Ok(());
        }
        let res = self.record_inner(b, a, ids, paths, cipher, key);
        if res.is_err() {
            // A partly written set is not exact; never let a commit trust it.
            self.mark_unknown();
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn record_inner(
        &mut self,
        b: &mut Backend,
        a: &mut Allocator,
        ids: &BTreeSet<Uuid>,
        paths: &[(Uuid, Vec<u8>)],
        cipher: CipherSuiteId,
        key: &[u8; 32],
    ) -> Result<()> {
        let State::Known { trie, keys } = &mut self.state else {
            return Ok(());
        };
        if keys.is_none() {
            let mut set = HashSet::new();
            if let Some(t) = trie.as_ref() {
                for (k, _) in t.scan_prefix(b, &[])? {
                    set.insert(k);
                }
            }
            *keys = Some(set);
        }
        let keys = keys.as_mut().expect("loaded above");
        let mut wanted: Vec<Vec<u8>> = ids.iter().map(id_key).collect();
        wanted.extend(paths.iter().map(|(u, p)| path_key(u, p)));
        for k in wanted {
            if keys.contains(&k) {
                continue;
            }
            if k.len() > MAX_KEY_LEN {
                // A path too long for a trie key cannot be recorded exactly.
                self.state = State::Unknown;
                return Ok(());
            }
            if trie.is_none() {
                *trie = Some(Trie::create(b, a, cipher, key)?);
            }
            trie.as_mut().expect("created above").put(b, a, &k, MARK)?;
            keys.insert(k);
        }
        Ok(())
    }

    /// Everything changed since the last commit: the persisted trie plus the
    /// catalogs' bindings not yet published.  `None` when the set is unknown
    /// or holds a path that is not UTF-8 (engine paths are `&str`).
    pub fn snapshot(
        &self,
        b: &Backend,
        pending_ids: &BTreeSet<Uuid>,
        pending_paths: &[(Uuid, Vec<u8>)],
    ) -> Result<Option<ChangeSnapshot>> {
        let State::Known { trie, .. } = &self.state else {
            return Ok(None);
        };
        let mut snap = ChangeSnapshot::default();
        let add_path = |snap: &mut ChangeSnapshot, uuid: Uuid, path: &[u8]| -> bool {
            match std::str::from_utf8(path) {
                Ok(p) => {
                    snap.paths.insert((uuid, p.to_string()));
                    true
                }
                Err(_) => false,
            }
        };
        if let Some(t) = trie {
            for (k, _) in t.scan_prefix(b, &[TAG_ID])? {
                if k.len() == 17 {
                    let mut u = [0u8; 16];
                    u.copy_from_slice(&k[1..]);
                    snap.ids.insert(u);
                }
            }
            for (k, _) in t.scan_prefix(b, &[TAG_PATH])? {
                if k.len() < 17 {
                    continue;
                }
                let mut u = [0u8; 16];
                u.copy_from_slice(&k[1..17]);
                if !add_path(&mut snap, u, &k[17..]) {
                    return Ok(None);
                }
            }
        }
        snap.ids.extend(pending_ids.iter().copied());
        for (u, p) in pending_paths {
            if !add_path(&mut snap, *u, p) {
                return Ok(None);
            }
        }
        Ok(Some(snap))
    }

    /// Start a fresh, empty, tracked set (called by a commit, inside its
    /// transaction, which also moves HEAD to the new commit).  Writes nothing:
    /// the empty set is `changes_root` = 0.  The nodes of the previous set are
    /// released after the header flip.
    pub fn reset(&mut self, b: &Backend, a: &mut Allocator) {
        if let State::Known { trie: Some(old), .. } = &self.state {
            // Best effort: a node that cannot be visited stays allocated (it is
            // unreachable from the new header and only not reused).
            let _ = old.retire_all_nodes(b, a);
        }
        self.state = State::Known { trie: None, keys: Some(HashSet::new()) };
    }

    /// See [`Trie::compact`].
    pub fn compact(&mut self, b: &mut Backend, a: &mut Allocator, from: &std::ops::Range<u64>) -> Result<()> {
        match &mut self.state {
            State::Known { trie: Some(t), .. } => t.compact(b, a, from),
            _ => Ok(()),
        }
    }

    /// See [`Trie::pack`].
    pub fn pack(&mut self, b: &mut Backend, a: &mut Allocator) -> Result<()> {
        match &mut self.state {
            State::Known { trie: Some(t), .. } => t.pack(b, a),
            _ => Ok(()),
        }
    }

    /// Root of the trie (`0` if empty or unknown); for allocator rebuilds.
    pub fn trie_root(&self) -> BlockAddr {
        match &self.state {
            State::Known { trie: Some(t), .. } => t.root(),
            _ => 0,
        }
    }
}
