//! Commits, the history of a unit, and going back to an earlier state.

use super::*;

/// Reserved system key that held the commit-DAG HEAD before rc.3 (D-19).
///
/// A content unit under the hidden `.sfs/` namespace whose payload is the 16-byte
/// commitish of the most recent commit.  Since rc.3 HEAD is
/// `ContainerHeader::commit_head`; this unit is read only by the lift to v14
/// ([`Engine::upgrade`]) and by scan recovery of a container before v14
/// ([`take_commit_head_unit`]), which move the HEAD into the header and drop
/// the path in the same header commit.
pub(crate) const COMMIT_HEAD_KEY: &str = ".sfs/COMMIT_HEAD";

/// Path prefix of the commit units written before rc.3
/// (`.sfs/commits/<hex-commitish>`).  Newer commit units have no path: their
/// uuid is the commitish.
pub(super) const LEGACY_COMMITS_PREFIX: &str = ".sfs/commits/";

/// Head-record state of a unit as a commit needs it.
pub(super) struct UnitNow {
    pub(super) head_addr: BlockAddr,
    pub(super) content_ver: crate::block::BlockVersion,
    pub(super) meta_ver: crate::block::BlockVersion,
    /// [`StreamMeta::state_id`]; all-zero without content.
    pub(super) state: crate::commit::StateId,
    /// The content stream has fragments, so a commit pins it.
    pub(super) pinnable: bool,
    /// Commits whose content is still that of the head record
    /// ([`StreamMeta::unchanged_since`]).
    pub(super) pins: Vec<Uuid>,
}

impl Engine {
    /// Snapshot the current versions of `paths` into a named commit.
    ///
    /// 1. Collects `(uuid, content_ver, meta_ver)` for each path.
    /// 2. Adds a `CommitBitmap` to each unit's content stream with all
    ///    currently-present fragment bits set (lazy CoW pinning, D-19).
    /// 3. Writes the commit record (format `c4`, every entry pinned by this
    ///    commit) as a unit without a path whose uuid is the commitish, and
    ///    advances HEAD (`ContainerHeader::commit_head`).
    /// 4. Starts a new change set relative to this commit.
    /// 5. Publishes everything in **one** atomic `publish()` call.
    ///
    /// Steps 2–4 run as one [`Self::transaction`]: on the outermost call it
    /// opens the allocator reclaim scope (catalog nodes superseded within the
    /// commit are reused, as in [`Self::begin_batch`]), and on an error it
    /// restores `suppress_commit` and publishes nothing.  Inside an open batch or
    /// transaction the commit is staged and published with the outer scope.
    ///
    /// Only the id catalog changes for a pinned unit (its record address); the
    /// key catalog's path → uuid mapping stays as it is and is not rewritten.
    ///
    /// For a commit over every unit under some path prefixes, which pins only
    /// units changed since the previous commit, see [`Self::commit_scope`].
    ///
    /// Returns the commit's UUID (commitish).
    pub fn commit(&mut self, paths: &[&str], title: &str, message: &str) -> Result<Uuid> {
        self.guarded(|e| e.commit_unguarded(paths, title, message))
    }

    fn commit_unguarded(&mut self, paths: &[&str], title: &str, message: &str) -> Result<Uuid> {
        // C2 fix: flush any pending WAL overlay writes to the committed head
        // before snapshotting fragment versions for the commit record.  Without
        // this, write_async data that hasn't been checkpointed would be absent
        // from the commit's pin bitmaps and version entries.
        self.checkpoint()?;

        let commitish = self.fresh_uuid();
        let parents: Vec<Uuid> = self.commit_heads()?;

        // Read-only: every path is resolved and its head record decoded before
        // anything is staged, so an unknown path fails here with nothing changed.
        // The resolved `(uuid, head_addr)` pairs are kept for step 2, which would
        // otherwise resolve every path a second time; with more units than
        // `RESOLVE_CACHE_CAP` that second resolution is a full key-trie walk
        // (about one node read per path byte) for nearly every unit.  Only the
        // address is kept, not the record, so memory stays O(units × 24 bytes).
        let mut entries: Vec<(Uuid, crate::block::BlockVersion, crate::block::BlockVersion)> =
            Vec::with_capacity(paths.len());
        let mut pinned_by: Vec<Uuid> = Vec::with_capacity(paths.len());
        let mut states: Vec<crate::commit::StateId> = Vec::with_capacity(paths.len());
        let mut heads: Vec<(Uuid, BlockAddr)> = Vec::with_capacity(paths.len());
        let mut seen: std::collections::HashSet<Uuid> =
            std::collections::HashSet::with_capacity(paths.len());
        for &path in paths {
            let uuid = self.uuid_for_path(path)?;
            let now = self
                .unit_now(&uuid)?
                .ok_or_else(|| Error::NotFound(format!("no record for path: {path}")))?;
            entries.push((uuid, now.content_ver, now.meta_ver));
            pinned_by.push(if now.pinnable { commitish } else { [0u8; 16] });
            states.push(now.state);
            // A path listed twice is pinned once (its step-1 address would be
            // stale for the second occurrence).
            if now.pinnable && seen.insert(uuid) {
                heads.push((uuid, now.head_addr));
            }
        }

        let commit_obj = Commit {
            title: title.to_string(),
            message: message.to_string(),
            commitish,
            parents,
            entries,
            // c2/c3 (1.0.0-rc.3): record each unit's path at commit time so reads
            // at this commit survive later `rename`/`remove`.
            paths: paths.iter().map(|p| p.to_string()).collect(),
            scope: None,
            pinned_by,
            states,
        };

        // ── 2.–4. Stage pins, the commit unit, HEAD and the new change set as
        // one transaction.  `transaction` suppresses the per-op publishes,
        // opens the reclaim scope on the outermost call (catalog nodes
        // superseded within the commit are recycled instead of each pinned unit
        // copying the shared upper id-trie nodes again), restores
        // `suppress_commit` on every exit path and publishes once on success.
        self.transaction(|eng| {
            for &(uuid, head_addr) in &heads {
                eng.stage_pin(&uuid, head_addr, commitish)?;
            }
            eng.stage_commit_record(&CommitRecord::new(commit_obj, None))
        })?;

        // ── 5. ONE atomic publish: done by `transaction` on the outermost call.
        Ok(commitish)
    }

    /// Commit every unit whose path starts with one of `prefixes`.
    ///
    /// The commit names all those units with the versions they have now, like
    /// [`Self::commit`] over the full list, but
    ///
    /// * it pins only units whose versions differ from the parent commit; an
    ///   unchanged unit stays protected by the pin of the commit that first
    ///   recorded its version, which its entry names (`pinned_by`), and
    /// * it does not resolve every path: when the parent commit (HEAD in the
    ///   header) has the same scope and the change set is tracked, the entries
    ///   are the parent's, updated for the units and paths changed since (read
    ///   and write work in proportion to the changes).  The change set is always
    ///   relative to the header's HEAD: only a commit moves HEAD, and it starts
    ///   a new, empty set.  Otherwise (first commit, a different scope, a change
    ///   set that is unknown after the lift to v14, key rotation or recovery)
    ///   both catalogs are scanned once and every head record under the scope
    ///   is read.
    ///
    /// Its record holds only what differs from the list of the parent when that
    /// has the same scope (format `c5`), and a full list from time to time
    /// (`CommitRecord::new`).
    ///
    /// Returns `Ok(None)` when the parent has the same scope and no unit under
    /// it changed (versions, paths, set of units), and when there is no parent
    /// and no unit under the scope.  It writes nothing then, except after a
    /// scan with an unknown change set and HEAD in the header: a new, empty
    /// change set is published so the next commit takes the fast path.  A parent with another
    /// scope (or an explicit list) is always followed by a new commit, so the
    /// next commit can take the fast path.
    ///
    /// Paths under `.sfs/` (commit records of earlier versions, HEAD) are never
    /// included.
    pub fn commit_scope(
        &mut self,
        prefixes: &[&str],
        title: &str,
        message: &str,
    ) -> Result<Option<Uuid>> {
        self.guarded(|e| e.commit_scope_unguarded(prefixes, title, message))
    }

    fn commit_scope_unguarded(
        &mut self,
        prefixes: &[&str],
        title: &str,
        message: &str,
    ) -> Result<Option<Uuid>> {
        use crate::block::BlockVersion;
        use std::collections::hash_map::Entry as MapEntry;
        use std::collections::{BTreeSet, HashSet};

        self.checkpoint()?;

        let mut scope: Vec<String> = prefixes.iter().map(|p| p.to_string()).collect();
        scope.sort();
        scope.dedup();
        let in_scope = |p: &str| !p.starts_with(".sfs/") && scope.iter().any(|s| p.starts_with(s.as_str()));

        // HEAD, and the commits of other replicas that do not descend from it.
        let parents = self.commit_heads()?;
        let parent = match parents.first().copied() {
            Some(id) => Some(self.commit_with_chain(id)?),
            None => None,
        };
        let (parent, chain) = match parent {
            Some((commit, chain)) => (Some(commit), chain),
            None => (None, Chain::default()),
        };
        // The parent's entries by path, and its versions by uuid with the
        // commit holding the pin for that version.  `c1`/`c2` parents pinned
        // every entry themselves.
        #[derive(Clone)]
        struct Entry {
            uuid: Uuid,
            cv: BlockVersion,
            mv: BlockVersion,
            state: crate::commit::StateId,
            /// `Some` once decided; `None` = still to decide (step 3).
            pinned_by: Option<Uuid>,
        }
        let mut parent_by_path: BTreeMap<String, Entry> = BTreeMap::new();
        let mut parent_by_uuid: HashMap<Uuid, (BlockVersion, BlockVersion, Uuid)> = HashMap::new();
        if let Some(p) = &parent {
            for e in p.entries_with_paths() {
                let holder = match e.pinned_by {
                    Some(h) => h,
                    None if p.pinned_by.is_empty() => p.commitish,
                    None => [0u8; 16],
                };
                parent_by_uuid.insert(e.uuid, (e.content_ver, e.meta_ver, holder));
                if let Some(path) = e.path {
                    parent_by_path.insert(
                        path,
                        Entry {
                            uuid: e.uuid,
                            cv: e.content_ver,
                            mv: e.meta_ver,
                            state: e.state.unwrap_or_default(),
                            pinned_by: Some(holder),
                        },
                    );
                }
            }
        }
        let same_scope = parent.as_ref().is_some_and(|p| p.scope.as_ref() == Some(&scope));

        // `now` caches each unit read; only units read here can need a pin.
        let mut now: HashMap<Uuid, UnitNow> = HashMap::new();
        let snapshot = if same_scope {
            self.changes.snapshot(&self.backend, self.id_catalog.touched(), self.key_catalog.touched())?
        } else {
            None
        };
        // The set is relative to `header.commit_head`; without
        // a HEAD there is no parent it tracks.
        let head_in_header = self.header.commit_head != [0u8; 16];
        let fast = head_in_header && snapshot.is_some();
        let mut current: BTreeMap<String, Entry>;
        if fast {
            let snap = snapshot.expect("fast path has a snapshot");
            if snap.ids.is_empty() && snap.paths.is_empty() {
                return Ok(None);
            }
            current = parent_by_path.clone();
            let touched: HashSet<Uuid> =
                snap.ids.iter().copied().chain(snap.paths.iter().map(|(u, _)| *u)).collect();
            let mut candidates: BTreeSet<String> = snap.paths.iter().map(|(_, p)| p.clone()).collect();
            for (path, e) in &parent_by_path {
                if touched.contains(&e.uuid) {
                    candidates.insert(path.clone());
                }
            }
            // Every binding change goes through `KeyCatalog::put_path` or
            // `remove_path`, which record it with its path (`snap.paths`).  A
            // parent path not listed there is still bound to the uuid the
            // parent recorded, so it is not looked up again: the lookup reads
            // one key-catalog node per shared path byte.
            let rebound: HashSet<&str> = snap.paths.iter().map(|(_, p)| p.as_str()).collect();
            for path in candidates {
                let parent_uuid = current.remove(&path).map(|e| e.uuid);
                if !in_scope(&path) {
                    continue;
                }
                let uuid = match parent_uuid {
                    Some(u) if !rebound.contains(path.as_str()) => u,
                    _ => match self.cat_get_path(path.as_bytes())? {
                        Some(u) => u,
                        None => continue,
                    },
                };
                let u = match now.entry(uuid) {
                    MapEntry::Occupied(o) => o.into_mut(),
                    MapEntry::Vacant(v) => match self.unit_now(&uuid)? {
                        Some(u) => v.insert(u),
                        None => continue,
                    },
                };
                current.insert(path, Entry { uuid, cv: u.content_ver, mv: u.meta_ver, state: u.state, pinned_by: None });
            }
        } else {
            // One walk over each catalog instead of a point lookup per path.
            let addrs: HashMap<Uuid, BlockAddr> = self.cat_scan_all()?.into_iter().collect();
            current = BTreeMap::new();
            for prefix in &scope {
                for (path_bytes, uuid) in self.cat_scan_paths(prefix.as_bytes())? {
                    let Ok(path) = String::from_utf8(path_bytes) else { continue };
                    if !in_scope(&path) || current.contains_key(&path) {
                        continue;
                    }
                    let u = match now.entry(uuid) {
                        MapEntry::Occupied(o) => o.into_mut(),
                        MapEntry::Vacant(v) => {
                            let Some(&head_addr) = addrs.get(&uuid) else { continue };
                            v.insert(self.unit_now_at(head_addr)?)
                        }
                    };
                    current.insert(path, Entry { uuid, cv: u.content_ver, mv: u.meta_ver, state: u.state, pinned_by: None });
                }
            }
        }

        // ── 3. Decide pins: inherit the parent's pin for an unchanged version
        //       whose bitmap is still in the record; pin everything else that
        //       has content.
        let mut to_pin: Vec<(Uuid, BlockAddr)> = Vec::new();
        let mut pin_seen: HashSet<Uuid> = HashSet::new();
        let commitish = self.fresh_uuid();
        for e in current.values_mut() {
            if e.pinned_by.is_some() {
                continue; // carried over unchanged (fast path)
            }
            let u = &now[&e.uuid];
            let inherited = parent_by_uuid
                .get(&e.uuid)
                .filter(|(cv, mv, _)| *cv == e.cv && *mv == e.mv)
                .map(|&(_, _, holder)| holder)
                .filter(|h| !u.pinnable || u.pins.contains(h));
            e.pinned_by = Some(match inherited {
                Some(h) => h,
                None if u.pinnable => {
                    if pin_seen.insert(e.uuid) {
                        to_pin.push((e.uuid, u.head_addr));
                    }
                    commitish
                }
                None => [0u8; 16],
            });
        }
        let unchanged = to_pin.is_empty()
            && current.len() == parent_by_path.len()
            && current.iter().zip(parent_by_path.iter()).all(|((p1, a), (p2, b))| {
                p1 == p2 && a.uuid == b.uuid && a.cv == b.cv && a.mv == b.mv
            });
        if same_scope && unchanged {
            if !fast && head_in_header && !self.is_read_only() {
                // The scan showed the scope equals the parent (HEAD): track
                // changes relative to it again (one header write, no commit), so
                // the next commit takes the fast path instead of scanning again.
                self.transaction(|eng| {
                    eng.id_catalog.take_touched();
                    eng.key_catalog.take_touched();
                    eng.changes.reset(&eng.backend, &mut eng.alloc);
                    Ok(())
                })?;
            }
            return Ok(None);
        }
        if parent.is_none() && current.is_empty() {
            return Ok(None);
        }

        let mut entries = Vec::with_capacity(current.len());
        let mut paths = Vec::with_capacity(current.len());
        let mut pinned_by = Vec::with_capacity(current.len());
        let mut states = Vec::with_capacity(current.len());
        for (path, e) in current {
            entries.push((e.uuid, e.cv, e.mv));
            paths.push(path);
            pinned_by.push(e.pinned_by.expect("decided in step 3"));
            states.push(e.state);
        }
        let commit_obj = Commit {
            title: title.to_string(),
            message: message.to_string(),
            commitish,
            parents,
            entries,
            paths,
            scope: Some(scope),
            pinned_by,
            states,
        };
        let record = CommitRecord::new(commit_obj, parent.as_ref().map(|p| (p, chain)));

        // ── 4. Stage pins, commit unit, HEAD and the new change set; publish
        //       once (see `commit`).
        self.transaction(|eng| {
            for &(uuid, head_addr) in &to_pin {
                eng.stage_pin(&uuid, head_addr, commitish)?;
            }
            eng.stage_commit_record(&record)
        })?;
        Ok(Some(commitish))
    }

    /// Head-record state of `uuid` as a commit needs it (`None`: no record).
    pub(super) fn unit_now(&self, uuid: &Uuid) -> Result<Option<UnitNow>> {
        match self.cat_get_uuid(uuid)? {
            Some(addr) => self.unit_now_at(addr).map(Some),
            None => Ok(None),
        }
    }

    /// [`Self::unit_now`] for a known head-record address.
    fn unit_now_at(&self, head_addr: BlockAddr) -> Result<UnitNow> {
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        let ver = |k: StreamKind| {
            rec.streams[k as usize]
                .as_ref()
                .and_then(|sm| sm.versions().max())
                .unwrap_or(0)
        };
        let content = rec.streams[StreamKind::Content as usize].as_ref();
        Ok(UnitNow {
            head_addr,
            content_ver: ver(StreamKind::Content),
            meta_ver: ver(StreamKind::Meta),
            state: content.filter(|sm| !sm.frags.is_empty()).map(StreamMeta::state_id).unwrap_or_default(),
            pinnable: content.is_some_and(|sm| !sm.frags.is_empty()),
            pins: content.map(|sm| sm.unchanged_commits().collect()).unwrap_or_default(),
        })
    }

    /// Add a pin bitmap for `commitish` with every current fragment bit set to
    /// the head record of `uuid` (lazy CoW pinning, D-19), write the record and
    /// point the id catalog at it.  The key catalog is NOT touched: the
    /// path → uuid mapping does not change, and rewriting it copied one CoW
    /// node pair (8 KiB) per path byte per unit on every commit.
    ///
    /// The new record replaces the head and keeps its parent.
    pub(super) fn stage_pin(&mut self, uuid: &Uuid, head_addr: BlockAddr, commitish: Uuid) -> Result<()> {
        let mut rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        if let Some(sm) = rec.streams[StreamKind::Content as usize].as_mut() {
            let n_frags = sm.frags.len();
            if n_frags > 0 {
                let mut bits: Vec<u8> = Vec::new();
                for frag_idx in 0..n_frags {
                    bitmap_set_bit(&mut bits, frag_idx);
                }
                sm.pins.push(CommitBitmap { commit: commitish, bits });
            }
        }
        // Pins are in the local part: the signed part (either form) and its
        // signature stay as they are.
        let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Preserve)?;
        self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, uuid, rec_addr)
    }

    /// Steps 3–4 of a commit, inside its transaction: write the commit unit,
    /// advance HEAD, then drop what the catalogs touched up to here and start a
    /// new, empty change set relative to this commit (the commit's own record
    /// and catalog writes are not changes).
    ///
    /// The commit unit has no path: its uuid is the commitish, it is
    /// written as one record and one id-catalog entry, and HEAD is
    /// `ContainerHeader::commit_head`.  The path `.sfs/commits/<hex>` cost one
    /// key-catalog node pair per shared path byte (16 pairs, 128 KiB per
    /// commit), and creating the unit before writing it a second record and
    /// id-catalog entry.
    fn stage_commit_record(&mut self, record: &CommitRecord) -> Result<()> {
        let commitish = record.commit.commitish;
        if self.cat_get_uuid(&commitish)?.is_some() {
            let hex: String = commitish.iter().map(|b| format!("{b:02x}")).collect();
            return Err(Error::Integrity(format!("commit {hex}: a unit with this uuid exists")));
        }
        let empty = UnitRecord {
            uuid: commitish,
            streams: [Some(empty_content_stream()), None],
            parent: None,
            concurrent_strains: Vec::new(),
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            db: None,
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            binding: None,
        };
        let (_, commit_rec) = self.stage_write_rec(commitish, None, empty, 0, &record.encode())?;
        let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &commit_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;
        self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &commitish, rec_addr)?;

        // New change set relative to this commit.
        // Everything the catalogs touched so far is either part of this commit
        // or outside its scope; a later commit with another scope scans anyway.
        // Its parents were all heads.
        self.set_other_heads(&[])?;
        self.id_catalog.take_touched();
        self.key_catalog.take_touched();
        self.changes.reset(&self.backend, &mut self.alloc);
        self.header.commit_head = commitish;
        Ok(())
    }

    /// The states the content of `path` had, newest → oldest, each as the
    /// version [`Self::checkout`] takes ([`StreamMeta::state_version`]).
    /// Records that follow each other with the same content (a change of
    /// metadata, a rename, a block that arrived) are one entry, with the
    /// version of the oldest: it stays when such a record is added.
    ///
    /// A state that no commit holds is left out once a block of it is gone:
    /// released by the retention, or by a change of the fragment size, which
    /// keeps only what a commit pins.  Before, it was named, and `checkout` of
    /// it failed as if the container were damaged.  A state that a commit
    /// holds is always named.
    ///
    /// Returns `Err(NotFound)` if `path` does not exist or never had content.
    pub fn history(&self, path: &str) -> Result<Vec<crate::block::BlockVersion>> {
        Ok(self.history_with_commits(path)?.into_iter().map(|(version, _)| version).collect())
    }

    /// [`Self::history`] with the commits that hold each state, by their pins:
    /// a commit names the state whose fragments it pins all.
    pub fn history_with_commits(&self, path: &str) -> Result<Vec<(crate::block::BlockVersion, Vec<[u8; 16]>)>> {
        let head_addr = self.head_record_addr(path)?;
        let mut out: Vec<(crate::block::BlockVersion, Vec<[u8; 16]>)> = Vec::new();
        let mut last: Option<StreamMeta> = None;
        let mut addr = head_addr;
        let mut kept = KeptBlocks { head: None, tail: None };
        loop {
            let rec = read_unit_record(&self.backend, addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
            let Some(sm) = &rec.streams[StreamKind::Content as usize] else {
                // No content stream at this record — skip it, continue chain.
                match rec.parent {
                    Some(p) => { addr = p; continue; }
                    None => break,
                }
            };
            if sm.frags.is_empty() {
                match rec.parent {
                    Some(p) => { addr = p; continue; }
                    None => break,
                }
            }
            if last.as_ref().is_some_and(|newer| gc::same_content(newer, sm)) {
                out.last_mut().expect("pushed with `last`").0 = sm.state_version();
            } else {
                if let Some(newer) = last.take() {
                    self.drop_released(&rec.uuid, newer, &mut out, &mut kept)?;
                }
                out.push((sm.state_version(), Vec::new()));
                last = Some(sm.clone());
            }
            let commits = &mut out.last_mut().expect("just pushed").1;
            for c in sm.unchanged_commits() {
                if !commits.contains(&c) {
                    commits.push(c);
                }
            }
            match rec.parent {
                Some(p) => addr = p,
                None => break,
            }
        }
        if let Some(oldest) = last {
            let uuid = self.uuid_for_path(path)?;
            self.drop_released(&uuid, oldest, &mut out, &mut kept)?;
        }
        if out.is_empty() {
            return Err(Error::NotFound(format!(
                "history: no content versions found for path: {path}"
            )));
        }
        Ok(out)
    }

    /// Takes the last entry of `out` off again when its content `sm` is not
    /// the head's, no commit holds it, and one of its blocks is neither in the
    /// head nor in the tail.
    fn drop_released(
        &self,
        uuid: &Uuid,
        sm: StreamMeta,
        out: &mut Vec<(BlockVersion, Vec<[u8; 16]>)>,
        kept: &mut KeptBlocks,
    ) -> Result<()> {
        let Some(head) = &kept.head else {
            kept.head = Some(sm);
            return Ok(());
        };
        if out.last().is_none_or(|(_, commits)| !commits.is_empty()) {
            return Ok(());
        }
        for (f, entry) in sm.frags.iter().enumerate() {
            let in_head = head.frags.get(f).is_some_and(|h| h.version == entry.version && !is_hole(h.loc));
            if entry.version == 0 || in_head {
                continue;
            }
            let tail = match &mut kept.tail {
                Some(tail) => tail,
                none => none.insert(self.tail_history_index(uuid)?),
            };
            if !tail.contains_key(&(f as FragIndex, entry.version)) {
                out.pop();
                return Ok(());
            }
        }
        Ok(())
    }

    /// Build a `(frag, version) → tail-payload BlockLoc` index for one unit by a
    /// single scan of the self-describing EvictionTail (D-17, v11).
    ///
    /// Under the in-place write model a superseded version's bytes live EXACTLY
    /// ONCE, in a tail `EvictedBlock`, keyed by `(uuid, frag, old_version)` — the
    /// old live slot was reused.  Historical resolve (`checkout`, time-machine)
    /// therefore looks a non-current version up here instead of walking parent
    /// records' now-stale `locations[]`.  The returned `BlockLoc` points directly
    /// at the block's verbatim ciphertext inside the tail record (payload offset =
    /// `EVICT_HEADER_SIZE + commits*16`), so the normal `read_fragment` path opens
    /// it, with the tag and the suite the tail block names.  Cold path — D-5 permits history to be slower than the O(1) live read.
    fn tail_history_index(
        &self,
        uuid: &Uuid,
    ) -> Result<HashMap<(FragIndex, BlockVersion), TailCopy>> {
        let scanned = self.scan_tail()?;
        let mut newest: HashMap<(FragIndex, BlockVersion), (TailCopy, u64)> = HashMap::new();
        for b in scanned {
            if &b.uuid != uuid {
                continue;
            }
            let copy = TailCopy {
                loc: BlockLoc {
                    addr: b.loc_addr + b.payload_off as u64,
                    len: b.length,
                },
                block: BlockLoc { addr: b.loc_addr, len: b.encoded_len },
                tag: b.tag,
                suite: b.suite,
            };
            // Duplicates: a rolled-back overwrite may leave a redundant copy
            // (same ciphertext), and a crash after a root-key rotation's
            // publish leaves the old-key copy next to the re-sealed one.  The
            // copy with the higher `target_commit_seq` wins.
            match newest.entry((b.frag, b.old_version)) {
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert((copy, b.target_commit_seq));
                }
                std::collections::hash_map::Entry::Occupied(mut o) => {
                    if b.target_commit_seq > o.get().1 {
                        o.insert((copy, b.target_commit_seq));
                    }
                }
            }
        }
        Ok(newest.into_iter().map(|(k, (copy, _))| (k, copy)).collect())
    }

    /// Reconstruct the full content of `path` as of version `at`.
    ///
    /// That is the newest record with the version `at` as [`Self::history`]
    /// lists it, else the newest whose fragments are all at or below `at`.
    ///
    /// Returns `Err(NotFound)` if `path` does not exist or `at` is before any
    /// written version.
    pub fn checkout(&self, path: &str, at: crate::block::BlockVersion) -> Result<Vec<u8>> {
        let (head_addr, head, target) = self.state_at(path, at)?;
        self.reconstruct((head_addr, &head), path, &target, None)
    }

    /// [`Self::checkout`] in pieces of at most one fragment (4 MiB), in order,
    /// for a content that may not fit into the memory.  An error of `sink`
    /// ends it.
    pub fn checkout_to(
        &self,
        path: &str,
        at: crate::block::BlockVersion,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let (head_addr, head, target) = self.state_at(path, at)?;
        self.reconstruct_to((head_addr, &head), path, &target, None, sink)
    }

    /// The head of `path` with its address, and the record [`Self::checkout`]
    /// reads for version `at`.
    fn state_at(&self, path: &str, at: crate::block::BlockVersion) -> Result<(BlockAddr, UnitRecord, UnitRecord)> {
        let head_addr = self.head_record_addr(path)?;
        let (head, target) = self.find_state(head_addr, |sm| sm.state_version() == at, None)?;
        let target = match target {
            Some(t) => Some(t),
            None => {
                let below = |sm: &StreamMeta| !sm.frags.is_empty() && sm.versions().max() <= Some(at);
                self.find_state(head_addr, below, None)?.1
            }
        };
        let target = target
            .ok_or_else(|| Error::NotFound(format!("checkout: no record with version ≤ {at} found for path: {path}")))?;
        Ok((head_addr, head, target))
    }

    /// Number of positioned backend reads since the last
    /// [`reset_backend_read_ops`](Self::reset_backend_read_ops) (lets
    /// callers and tests measure the bitmap fast path).
    pub fn backend_read_ops(&self) -> u64 {
        self.backend.read_ops()
    }

    /// Reset the backend read counter to zero.
    pub fn reset_backend_read_ops(&self) {
        self.backend.reset_read_ops();
    }

    /// Reconstruct `path` AS OF commit `commitish` using the lazy-CoW bitmap
    /// fast-path (D-19 step 3).
    ///
    /// Per the spec, the commit's pin bitmap is consulted FIRST: a set bit means
    /// the fragment is unchanged since the commit, so the HEAD's live block is
    /// used directly — **no MVCC history walk** for that fragment.  Only bit-clear
    /// fragments are looked up in the record chain (far fewer reads for a
    /// mostly-unchanged commit — measurable via [`Engine::backend_read_ops`]).
    pub fn checkout_at_commit(&self, path: &str, commitish: Uuid) -> Result<Vec<u8>> {
        self.read_at_commit(commitish, path)
    }

    /// Current `(content_ver, meta_ver)` of the unit at `path`, computed as
    /// [`Self::commit`] records them; lets a caller see whether a new commit
    /// would differ from an earlier one.  `0` for an empty stream.
    pub fn unit_versions(&self, path: &str) -> Result<(crate::block::BlockVersion, crate::block::BlockVersion)> {
        let head_addr = self.head_record_addr(path)?;
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        let ver = |k: StreamKind| {
            rec.streams[k as usize]
                .as_ref()
                .and_then(|sm| sm.versions().max())
                .unwrap_or(0)
        };
        Ok((ver(StreamKind::Content), ver(StreamKind::Meta)))
    }

    /// Layout check: the blocks the current state names must not
    /// overlap one another and must not lie in a freelist.  Returns one line
    /// per conflict (at most 32); empty means consistent.
    ///
    /// Live: the header area, the nodes of the key catalog, the id catalog and
    /// the change set, every id-reachable record with its parent chain and its
    /// concurrent strain records, the fragment blocks the head records name,
    /// the eviction-tail blocks and the WAL region.  Fragments below
    /// `BASE_BLOCK` are byte ranges (packed sub-blocks share a block).  Parent
    /// records' fragment locations are not counted: under the in-place model
    /// they may name a slot that was released since.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] of kind `Unsupported` for a sealed archive (its records
    /// and fragments are laid out without block alignment), and any error
    /// reading a node, record or the eviction tail.
    pub fn layout_conflicts(&self) -> Result<Vec<String>> {
        if self.sealed.is_some() {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "layout_conflicts: sealed archive (unaligned layout)",
            )));
        }
        let mut live: Vec<(u64, u64, String)> = Vec::new();
        let node = 2 * BASE_BLOCK as u64;
        live.push((0, self.alloc.data_start(), "header".into()));
        let crypto = crate::catalog::trie::NodeCrypto::new(self.header.cipher, &self.root_key);
        for (name, root) in [
            ("key node", self.header.roots.key_root),
            ("id node", self.header.roots.id_root),
            ("change-set node", self.changes.trie_root()),
        ] {
            if root != 0 {
                crate::catalog::trie::Trie::for_each_node_block(&self.backend, root, &crypto, &mut |a| {
                    live.push((a, a + node, name.to_string()));
                })?;
            }
        }
        let frag_range = |loc: BlockLoc| -> (u64, u64) {
            if loc.len > 0 && (loc.len as u64) < BASE_BLOCK as u64 {
                (loc.addr, loc.addr + loc.len as u64)
            } else {
                (loc.addr, loc.addr + round_up_block(loc.len as u64).max(BASE_BLOCK as u64))
            }
        };
        let mut visited: HashSet<BlockAddr> = HashSet::new();
        for (uuid, head) in self.cat_scan_all()? {
            let hex: String = uuid[..4].iter().map(|b| format!("{b:02x}")).collect();
            // First the head and its strains, then the older records: those can
            // name a record that is still a strain of the head.
            let mut heads = vec![head];
            let mut older: Vec<BlockAddr> = Vec::new();
            while let Some((addr, first)) = heads.pop().map(|a| (a, true)).or_else(|| older.pop().map(|a| (a, false))) {
                if !visited.insert(addr) {
                    continue;
                }
                let raw = unit_record_raw_size(&self.backend, addr, self.header.cipher)?;
                live.push((addr, addr + round_up_block(raw), format!("record {hex}@{addr:#x}")));
                let rec = read_unit_record(&self.backend, addr, self.header.cipher, &self.root_key, crate::container::header::SignMode::Unsigned, &[0u8; 32], None, &NO_CONTAINER)?;
                if first {
                    for (k, sm) in rec.streams.iter().enumerate() {
                        let Some(sm) = sm else { continue };
                        for (i, loc) in sm.frags.iter().map(|f| f.loc).enumerate() {
                            if !is_hole(loc) {
                                let (a, e) = frag_range(loc);
                                live.push((a, e, format!("unit {hex} stream {k} frag {i}")));
                            }
                        }
                    }
                }
                // Only the current head's strains are heads.  An older
                // record of the chain still names the strain records the
                // head has since replaced (`import_block` rewrites a strain
                // when it places a block); those are records, their blocks
                // are the current strain's or history.
                let strains = rec.concurrent_strains.iter().copied();
                if first {
                    heads.extend(strains);
                } else {
                    older.extend(strains);
                }
                older.extend(rec.parent);
            }
        }
        let mut free = self.alloc.free_extents();
        free.sort_unstable_by_key(|&(a, l, _)| (a, l));
        let tail_end = self.alloc.wal_reservation_start().unwrap_or(self.backend.len());
        for b in self.scan_tail_blocks(self.alloc.tail_low(), tail_end)? {
            let end = b.loc_addr + round_up_block(b.encoded_len as u64);
            // `evict` frees unpinned tail blocks without erasing them: a
            // dropped block still scans as valid.  It is not live when it
            // lies wholly in a tail free extent; a pinned one is never
            // dropped and stays a conflict there.
            let dropped = b.commits.is_empty()
                && free.iter().any(|&(fa, fl, r)| r == Region::EvictionTail && fa <= b.loc_addr && end <= fa + fl);
            if !dropped {
                live.push((b.loc_addr, end, format!("tail block @{:#x}", b.loc_addr)));
            }
        }
        if let Some(w) = self.alloc.wal_reservation_start() {
            live.push((w, w + WAL_REGION_SIZE, "WAL region".into()));
        }
        if let Some((lo, hi)) = self.alloc.protected_top() {
            live.push((lo, hi, "committed top block (until the next publish)".into()));
        }
        if let Some(ws_field) = self.header.writer_set {
            let (a, len) = decode_blob_loc(ws_field);
            if a != 0 && len != 0 {
                live.push((a, a + round_up_to_block(len), "Writer-Set blob".into()));
            }
        }
        if let Some((a, e)) = key_ring_extent(&self.header) {
            live.push((a, e, "key-ring blob".into()));
        }

        let mut out = Vec::new();
        live.sort_by_key(|&(a, e, _)| (a, e));
        let mut reach: Option<(u64, usize)> = None; // (end, index of the range that reaches it)
        for (i, (a, e, name)) in live.iter().enumerate() {
            if let Some((end, j)) = reach {
                if *a < end {
                    out.push(format!("{name} [{a:#x}, {e:#x}) overlaps {} [{:#x}, {:#x})", live[j].2, live[j].0, live[j].1));
                }
            }
            if reach.is_none_or(|(end, _)| *e > end) {
                reach = Some((*e, i));
            }
        }
        for (a, e, name) in &live {
            // Free extents of the three regions may overlap each other, so
            // every extent starting before `e` is a candidate.
            let idx = free.partition_point(|&(fa, _, _)| fa < *e);
            for &(fa, fl, r) in free[..idx].iter().filter(|&&(fa, fl, _)| fa + fl > *a) {
                out.push(format!("{name} [{a:#x}, {e:#x}) lies in free extent [{fa:#x}, {:#x}) ({r:?})", fa + fl));
            }
        }
        // The freelists of the three regions must not share blocks either: a
        // block in two of them is lent twice.
        for w in free.windows(2) {
            let ((a0, l0, r0), (a1, _, r1)) = (w[0], w[1]);
            if a1 < a0 + l0 {
                out.push(format!("free extent [{a0:#x}, {:#x}) ({r0:?}) overlaps free extent at {a1:#x} ({r1:?})", a0 + l0));
            }
        }
        out.truncate(32);
        Ok(out)
    }

    /// The newest commit, if any: `ContainerHeader::commit_head`.  A
    /// container before v14 whose commits predate rc.3 keeps its HEAD in
    /// the unit `.sfs/COMMIT_HEAD`, read only by the lift ([`Self::upgrade`])
    /// and by scan recovery, which move it into the header: until then it
    /// shows no HEAD here.
    pub fn commit_head(&self) -> Result<Option<Uuid>> {
        Ok((self.header.commit_head != [0u8; 16]).then_some(self.header.commit_head))
    }

    /// The commit `commitish` with its whole list.  When its record holds only
    /// what differs from the first parent, the records back to the last full
    /// list are read too.
    pub fn load_commit(&self, commitish: Uuid) -> Result<Commit> {
        Ok(self.commit_with_chain(commitish)?.0)
    }

    fn commit_with_chain(&self, commitish: Uuid) -> Result<(Commit, Chain)> {
        let mut records = vec![self.commit_record(commitish)?];
        while let Some(base) = self.base_record(&records[records.len() - 1])? {
            records.push(base);
        }
        CommitRecord::resolve(records)
    }

    /// The record of the commit whose list that of `record` is relative to;
    /// `None` when `record` has a full one.
    fn base_record(&self, record: &CommitRecord) -> Result<Option<CommitRecord>> {
        let Some(id) = record.base() else { return Ok(None) };
        let base = self.commit_record(id).map_err(|e| {
            let what = format!("commit {}: the list of its parent {}: {e}", hex_uuid(&record.commit.commitish), hex_uuid(&id));
            match e {
                Error::NotFound(_) => Error::NotFound(what),
                Error::Integrity(_) => Error::Integrity(what),
                e => e,
            }
        })?;
        // Every step goes down: no circle of commits keeps a reader here.
        if base.depth != record.depth - 1 {
            return Err(Error::Integrity(format!("commit {}: its depth is not one more than that of its parent", hex_uuid(&record.commit.commitish))));
        }
        Ok(Some(base))
    }

    /// The commit `commitish` as its unit holds it: the unit whose uuid is the
    /// commitish, or for an earlier commit the unit at `.sfs/commits/<hex>`.
    /// Enough for everything but the whole list.
    pub(crate) fn commit_record(&self, commitish: Uuid) -> Result<CommitRecord> {
        let commit_hex: String = commitish.iter().map(|b| format!("{b:02x}")).collect();
        let commit_bytes = match self.cat_get_uuid(&commitish)? {
            Some(head_addr) => self.read_head(head_addr)?,
            None => self.read(&format!("{LEGACY_COMMITS_PREFIX}{commit_hex}"))?,
        };
        let record = CommitRecord::decode(&commit_bytes)?;
        if record.commit.commitish != commitish {
            return Err(Error::Integrity(format!(
                "commit {commit_hex}: the record holds another commitish"
            )));
        }
        Ok(record)
    }

    /// The units pinned by commit `commitish`, each with its path at commit
    /// time (`None` for commits written before 1.0.0-rc.3).
    pub fn commit_entries(&self, commitish: Uuid) -> Result<Vec<crate::commit::CommitEntry>> {
        Ok(self.load_commit(commitish)?.entries_with_paths())
    }

    /// The entry of `path` in the commit `commitish`, from the newest record
    /// back to the last full list that names it.
    ///
    /// `c2` commits resolve `path` through their own recorded paths, so a unit
    /// stays addressable under its old path after `rename` or `remove`.  `c1`
    /// commits carry no paths and fall back to the CURRENT path → uuid mapping
    /// (the behaviour before 1.0.0-rc.3).
    fn commit_entry_for(&self, commitish: Uuid, path: &str) -> Result<crate::commit::CommitEntry> {
        let commit_hex = hex_uuid(&commitish);
        let not_in = || Error::NotFound(format!("path {path} not in commit {commit_hex}"));
        let mut record = self.commit_record(commitish)?;
        let mut i = record.commit.paths.iter().position(|p| p == path);
        while i.is_none() {
            if record.removed.iter().any(|p| p == path) {
                return Err(not_in());
            }
            let Some(base) = self.base_record(&record)? else { break };
            record = base;
            i = record.commit.paths.iter().position(|p| p == path);
        }
        let commit = &record.commit;
        let i = if let Some(i) = i {
            i
        } else if !commit.paths.is_empty() || commit.entries.is_empty() {
            return Err(not_in());
        } else {
            let uuid = self.uuid_for_path(path)?;
            commit.entries.iter().position(|(u, _, _)| *u == uuid).ok_or_else(|| {
                Error::NotFound(format!("unit {path} not pinned by commit {commit_hex}"))
            })?
        };
        let (uuid, content_ver, meta_ver) = commit.entries[i];
        Ok(crate::commit::CommitEntry {
            path: Some(path.to_string()),
            uuid,
            content_ver,
            meta_ver,
            pinned_by: commit.pinned_by.get(i).copied().filter(|p| *p != [0u8; 16]),
            state: commit.states.get(i).copied().filter(|s| *s != [0u8; 8]),
        })
    }

    /// Content of `path` as committed in `commitish`.
    ///
    /// The unit is found through the commit's entries and its uuid, not through
    /// the current key catalog: a unit renamed or removed after the commit is
    /// still read under the path it had then.  Uses the commit's pin bitmap fast
    /// path where available.
    pub fn read_at_commit(&self, commitish: Uuid, path: &str) -> Result<Vec<u8>> {
        let entry = self.commit_entry_for(commitish, path)?;
        self.read_entry(commitish, &entry)
    }

    /// Content of a unit as pinned by `entry` of commit `commitish` (from
    /// [`Self::commit_entries`]). Does not read the commit record again, so a
    /// caller reading many units of one commit decodes it once.
    pub fn read_entry(&self, commitish: Uuid, entry: &crate::commit::CommitEntry) -> Result<Vec<u8>> {
        let label = entry.path.as_deref().unwrap_or("<unit>");
        let head_addr = self
            .cat_get_uuid(&entry.uuid)?
            .ok_or_else(|| Error::NotFound(format!("read_at_commit: no record for unit of {label}")))?;
        // Version 0 = the unit had no content when committed (see `commit`).
        if entry.content_ver == 0 {
            return Ok(Vec::new());
        }
        // The commit's pins, or for a `c3` entry of a unit unchanged since an
        // earlier commit, that commit's.  The committed state is the record in
        // which they still cover every fragment.  Its version alone does not
        // name it: after a merge, and after a write of another replica in a
        // container of rc.1 or rc.2, a later state can have the same one.
        let holder = entry.pinned_by.unwrap_or(commitish);
        let (head, target) = self.find_state(head_addr, |sm| sm.unchanged_since(&holder), None)?;
        let target = match target {
            Some(t) => t,
            // A commit of another replica whose state this one had only
            // later, or a re-key by rc.1 or rc.2 that dropped the pins: the
            // state the entry names, for an entry before `c4` the one state
            // with its version.
            None => {
                let at = entry.content_ver;
                let (_, found) = match entry.state {
                    Some(id) => self.find_state(head_addr, |sm| sm.state_id() == id, None)?,
                    None => self.find_state(head_addr, |sm| sm.versions().max() == Some(at), Some(label))?,
                };
                found.ok_or_else(|| Error::NotFound(format!("read_at_commit: this replica does not have version {at} of {label}")))?
            }
        };
        let fast_bits = head.streams[StreamKind::Content as usize]
            .as_ref()
            .and_then(|sm| sm.pins.iter().find(|p| p.commit == holder))
            .map(|p| p.bits.clone());
        self.reconstruct((head_addr, &head), label, &target, fast_bits.as_deref())
    }

    /// Meta-stream bytes of `path` (plaintext) as committed in `commitish`.
    ///
    /// Walks the unit's record chain from its head to the record whose meta
    /// version equals the commit's `meta_ver`.  `Ok(None)` if the unit had no
    /// meta when committed.  `Err(NotFound)` if that record is no longer in the
    /// chain.
    pub fn read_meta_at_commit(&self, commitish: Uuid, path: &str) -> Result<Option<Vec<u8>>> {
        let entry = self.commit_entry_for(commitish, path)?;
        self.read_meta_entry(&entry)
    }

    /// Meta bytes of a unit in the version `entry` pins; see [`Self::read_entry`].
    pub fn read_meta_entry(&self, entry: &crate::commit::CommitEntry) -> Result<Option<Vec<u8>>> {
        let label = entry.path.as_deref().unwrap_or("<unit>");
        let (uuid, meta_ver) = (entry.uuid, entry.meta_ver);
        if meta_ver == 0 {
            return Ok(None);
        }
        let mut addr = self
            .cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound(format!("read_meta_at_commit: no record for unit of {label}")))?;
        loop {
            let rec = read_unit_record(&self.backend, addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
            if let Some(sm) = &rec.streams[StreamKind::Meta as usize] {
                if !sm.frags.is_empty() && sm.versions().max() == Some(meta_ver) {
                    return self.read_meta_plaintext(&uuid, sm).map(Some);
                }
            }
            match rec.parent {
                Some(p) => addr = p,
                None => break,
            }
        }
        Err(Error::NotFound(format!(
            "read_meta_at_commit: meta version {meta_ver} of {label} no longer in the record chain"
        )))
    }

    /// The head record at `head_addr`, and the newest record of its chain whose
    /// content stream `is` accepts.  With `unique` (a label for the error) every
    /// record it accepts has to name the same content.
    fn find_state(
        &self,
        head_addr: BlockAddr,
        is: impl Fn(&StreamMeta) -> bool,
        unique: Option<&str>,
    ) -> Result<(UnitRecord, Option<UnitRecord>)> {
        let read = |addr| read_unit_record(&self.backend, addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id());
        let head = read(head_addr)?;
        let mut found: Option<UnitRecord> = None;
        let mut rec = head.clone();
        loop {
            if let Some(sm) = rec.streams[StreamKind::Content as usize].as_ref().filter(|sm| is(sm)) {
                let Some(label) = unique else {
                    return Ok((head, Some(rec)));
                };
                let state = |sm: &StreamMeta| (sm.versions().collect::<Vec<_>>(), sm.fragsize_exp, sm.last_frag_length);
                match found.as_ref().and_then(|f| f.streams[StreamKind::Content as usize].as_ref()) {
                    Some(newer) if state(newer) != state(sm) => {
                        return Err(Error::Integrity(format!("{label}: two states have the version of the commit, and no pins tell them apart")));
                    }
                    Some(_) => {}
                    None => found = Some(rec.clone()),
                }
            }
            match rec.parent {
                Some(p) => rec = read(p)?,
                None => return Ok((head, found)),
            }
        }
    }

    /// The content `target` names, a record of the chain from the head record
    /// `head_rec` at `head_addr`; `path` only labels errors.  `fast_bitmap`:
    /// the fragments the head still has as `target` names them.
    fn reconstruct(
        &self,
        head: (BlockAddr, &UnitRecord),
        path: &str,
        target: &UnitRecord,
        fast_bitmap: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let len = target.streams[StreamKind::Content as usize].as_ref().map_or(0, stream_byte_len);
        let mut out = content_buffer(len)?;
        self.reconstruct_to(head, path, target, fast_bitmap, &mut |piece| {
            out.extend_from_slice(piece);
            Ok(())
        })?;
        Ok(out)
    }

    /// [`Self::reconstruct`] in pieces of at most one fragment, in order.
    fn reconstruct_to(
        &self,
        (head_addr, head_rec): (BlockAddr, &UnitRecord),
        path: &str,
        target: &UnitRecord,
        fast_bitmap: Option<&[u8]>,
        sink: &mut dyn FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let Some(target_sm) = &target.streams[StreamKind::Content as usize] else {
            return Ok(());
        };
        // A record in the v14 form names a MAC for every fragment with a
        // version, an Altrecord none.
        let has_macs = matches!(target.signed, Signed::V14 { .. });

        let n = target_sm.frags.len();
        if n == 0 {
            return Ok(());
        }

        // Do NOT use the global content_cipher here — each fragment's
        // block may have been sealed under an OLDER suite (this is the headline
        // time-machine bug).  The matched fragment entry names its suite; we
        // open each block under THAT suite.
        let fragsize = 1usize << target_sm.fragsize_exp;
        // The zeros of a hole; empty until there is one.
        let mut zeros = Vec::new();

        // The head stream tells us each fragment's CURRENT version + live slot;
        // any older version's bytes live in the tail (in-place model, D-17).
        let head_sm = head_rec.streams[StreamKind::Content as usize]
            .as_ref()
            .ok_or_else(|| Error::Integrity("checkout: head has no content stream".into()))?;
        // Scan the tail once, only if some requested fragment is historical.
        let mut tail_index: Option<HashMap<(FragIndex, BlockVersion), TailCopy>> = None;

        for frag in 0..n {
            // A set bit means the fragment is UNCHANGED since the commit, so the
            // HEAD's live block IS the committed version — resolve it in O(1)
            // straight from the head, skipping the parent-chain walk AND the tail
            // scan.  Correctness is identical to the history walk below (which we
            // still take when the bit is clear or no bitmap was supplied).
            let fast_hit = fast_bitmap
                .map(|bits| bitmap_get_bit(bits, frag))
                .unwrap_or(false)
                && frag < head_sm.frags.len()
                && !is_hole(head_sm.frags[frag].loc);

            let (loc, ver, content_suite, tag, from_tail) = if fast_hit {
                let f = head_sm.frag(frag);
                (f.loc, f.version, Some(f.suite), f.tag.clone(), false)
            } else if is_hole(target_sm.frags[frag].loc) {
                if target_sm.frags[frag].version != 0 {
                    // Before, such a fragment read as zeros here.
                    return Err(Error::NotFound(format!("checkout: fragment {frag} of {path} has no block here (not synced, or released by gc)")));
                }
                // A hole at version `at`: zeros (handled below).
                (target_sm.frags[frag].loc, target_sm.frags[frag].version, None, Vec::new(), false)
            } else {
                // The fragment's version at `at` is the target record's; find
                // the newest record with exactly that version (its suite is the
                // one the block is sealed with now, e.g. after re-cipher).
                let ver = target_sm.frags[frag].version;
                let resolved = PersistenceStore::resolve_exact_version(
                    &self.backend,
                    head_addr,
                    frag as u32,
                    ver,
                    self.header.cipher,
                    &self.root_key,
                    self.header.sign_mode,
                    &self.header.writer_pubkey,
                    self.writer_set.as_ref(),
                    self.key_ring.container_id(),
                )?;
                let Some((_, content_suite)) = resolved else {
                    return Err(Error::Integrity(format!(
                        "checkout: fragment {frag} version {ver} not found in the record chain"
                    )));
                };
                // v11 (D-17): the resolved version is CURRENT (still in its live slot)
                // iff the head's version for this fragment equals it; otherwise the
                // version was superseded and its bytes are in the tail — the parent
                // record's `locations[]` now points at the REUSED live slot and is
                // stale, so it must NOT be read.
                let is_current = frag < head_sm.frags.len()
                    && head_sm.frags[frag].version == ver
                    && !is_hole(head_sm.frags[frag].loc);
                if is_current {
                    (head_sm.frags[frag].loc, ver, content_suite, head_sm.frag(frag).tag.clone(), false)
                } else {
                    let idx = match &tail_index {
                        Some(m) => m,
                        None => {
                            tail_index = Some(self.tail_history_index(&head_rec.uuid)?);
                            tail_index.as_ref().unwrap()
                        }
                    };
                    let copy = idx.get(&(frag as FragIndex, ver)).cloned().ok_or_else(|| {
                        let what = format!("checkout: superseded fragment {frag} version {ver} not found in tail");
                        // Only a commit keeps a version for good.
                        if fast_bitmap.is_none() && target_sm.unchanged_commits().next().is_none() {
                            Error::NotFound(format!("{what}: no commit holds this version of {path}, and it was released"))
                        } else {
                            Error::Integrity(what)
                        }
                    })?;
                    if !has_macs {
                        let mut raw = vec![0u8; copy.block.len as usize];
                        self.backend.read_at(copy.block.addr, &mut raw)?;
                        EvictedBlock::decode(&raw, copy.loc.len as usize, alt_suites(self.header.cipher))?;
                    }
                    // The tail block names the suite its payload is sealed
                    // under (`b4`); for a `b2`/`b3` block, which stores none,
                    // the record's entry says it.
                    (copy.loc, ver, copy.suite.or(content_suite), copy.tag, true)
                }
            };
            // Mirror the read_at / read hole guard: sparse HOLE fragments
            // (loc = {addr:0, len:0}) must be zero-filled, NOT passed to
            // read_fragment (which errors on AEAD or silently omits bytes on
            // CIPHER_NONE/XTS).
            if is_hole(loc) {
                let frag_len = if frag == n - 1 {
                    target_sm.last_frag_length as usize
                } else {
                    fragsize
                };
                zeros.resize(fragsize.max(frag_len), 0u8);
                sink(&zeros[..frag_len])?;
            } else {
                // Open this fragment under the suite of the record it came from.
                let suite = self.content_suite_from_opt(content_suite)?;
                let mut plain =
                    self.read_fragment(suite.as_ref(), &head_rec.uuid, frag as u32, ver, loc, &tag)?;
                // Apply the same partial-last-fragment zero-pad that read_at uses:
                // if the on-disk plaintext is shorter than the logical fragment
                // length (can happen when a fragment was the last at write time but
                // the file was later extended), pad with zeros to the logical length.
                let logical_len = if frag == n - 1 {
                    target_sm.last_frag_length as usize
                } else {
                    fragsize
                };
                // A tail copy must be the bytes its record's MAC covers:
                // the header says only uuid, fragment and version, and XTS
                // and NONE do not authenticate.  Without a MAC its CRC-32
                // was checked above.
                if from_tail && has_macs {
                    let got = self.mac_for(&head_rec.uuid, StreamKind::Content, frag, ver, &plain[..logical_len.min(plain.len())])?;
                    if !crate::crypto::integrity::mac_eq(&got, &target_sm.frags[frag].mac) {
                        return Err(Error::Integrity(format!(
                            "checkout: fragment {frag} version {ver} of {path}: the copy in the tail does not match \
                             the MAC of its record"
                        )));
                    }
                }
                // An Altrecord has no MAC.  XTS does not authenticate: a block
                // sealed otherwise (a GCM copy read as XTS is 16 bytes longer)
                // decrypts to wrong bytes.  Only the length can show it, and
                // only past the fragment size: no fragment is longer
                // (enospc_model seed 24 returned 16 bytes too many).  A shorter
                // wrong copy is not detected there.
                if plain.len() > fragsize {
                    return Err(Error::Integrity(format!(
                        "checkout: fragment {frag} version {ver} of {path} has {} bytes, more than the fragment size {fragsize}",
                        plain.len()
                    )));
                }
                // The last fragment has its true logical length (D-11), also
                // when it is padded or from another container.
                plain.resize(logical_len, 0);
                sink(&plain)?;
            }
        }

        Ok(())
    }
}
