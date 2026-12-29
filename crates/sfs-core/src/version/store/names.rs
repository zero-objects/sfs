//! Units and directories by path: creating, listing, renaming, linking, removing.

use super::*;

/// `uuid` in lower-case hex, for messages.
pub(super) fn hex_uuid(uuid: &Uuid) -> String {
    uuid.iter().map(|b| format!("{b:02x}")).collect()
}

impl Engine {
    /// Create a new content-only unit at `path`.  Returns its UUID.
    ///
    /// Errors if `path` already maps to a unit.
    pub fn create_unit(&mut self, path: &str) -> Result<Uuid> {
        self.guarded(|e| e.create_unit_unguarded(path))
    }

    fn create_unit_unguarded(&mut self, path: &str) -> Result<Uuid> {
        self.create_unit_inner(path, /* content */ true, None, None)
    }

    /// Create a **KV-record** content unit (D-23) at `path`, stamped
    /// with a [`DbHead`](crate::unit::DbHead) carrying `store` and `pk`.  Returns
    /// its UUID.  The head is preserved across subsequent content writes.
    pub fn create_kv_unit(
        &mut self,
        path: &str,
        store: [u8; 16],
        pk: [u8; 16],
    ) -> Result<Uuid> {
        self.guarded(|e| e.create_kv_unit_unguarded(path, store, pk))
    }

    fn create_kv_unit_unguarded(
        &mut self,
        path: &str,
        store: [u8; 16],
        pk: [u8; 16],
    ) -> Result<Uuid> {
        let db = crate::unit::DbHead {
            store,
            pk,
            kind: crate::unit::UnitKind::KvRecord,
        };
        self.create_unit_inner(path, /* content */ true, Some(db), None)
    }

    /// Return the [`DbHead`](crate::unit::DbHead) stamped on the unit at `path`,
    /// or `None` for an ordinary blob/file unit.  Pure read.
    pub fn unit_db_head(&self, path: &str) -> Result<Option<crate::unit::DbHead>> {
        let head = self.head_record_addr(path)?;
        let rec = read_unit_record(
            &self.backend,
            head,
            self.header.cipher,
            &self.root_key,
            self.header.sign_mode,
            &self.header.writer_pubkey,
            self.writer_set.as_ref(),
            self.key_ring.container_id(),
        )?;
        Ok(rec.db)
    }

    /// Create a **meta-only** unit (a directory) at `path`.  Returns its UUID.
    ///
    /// A directory is a unit with a metadata stream and **no content stream**;
    /// `read_at` on it returns an empty result (the absent-content contract).
    ///
    /// # Path convention
    ///
    /// Directories are registered under their path **without** a trailing slash
    /// (e.g. `mkdir("/foo")`, not `"/foo/"`).  `list("/foo/")` then enumerates
    /// the directory's contents (everything keyed under the `"/foo/"` prefix).
    /// This is consistent with `create_unit`, which also keys on the exact path.
    pub fn mkdir(&mut self, path: &str) -> Result<Uuid> {
        self.guarded(|e| e.mkdir_unguarded(path))
    }

    fn mkdir_unguarded(&mut self, path: &str) -> Result<Uuid> {
        self.create_unit_inner(path, /* content */ false, None, None)
    }

    /// Create a file AND stamp its FS-metadata stream in one record + one
    /// catalog pass (the mount's per-file create hot path).
    /// Equivalent to `create_unit` + `write_meta` but half the catalog CoW work.
    pub fn create_unit_with_meta(&mut self, path: &str, meta_bytes: &[u8]) -> Result<Uuid> {
        self.guarded(|e| e.create_unit_with_meta_unguarded(path, meta_bytes))
    }

    fn create_unit_with_meta_unguarded(&mut self, path: &str, meta_bytes: &[u8]) -> Result<Uuid> {
        self.create_unit_inner(path, /* content */ true, None, Some(meta_bytes))
    }

    /// Create a directory AND stamp its FS-metadata stream in one pass.
    pub fn mkdir_with_meta(&mut self, path: &str, meta_bytes: &[u8]) -> Result<Uuid> {
        self.guarded(|e| e.mkdir_with_meta_unguarded(path, meta_bytes))
    }

    fn mkdir_with_meta_unguarded(&mut self, path: &str, meta_bytes: &[u8]) -> Result<Uuid> {
        self.create_unit_inner(path, /* content */ false, None, Some(meta_bytes))
    }

    /// Shared create path for files (`content = true`) and directories
    /// (`content = false`, meta-only).  Rejects a duplicate path.  `db` stamps
    /// an optional NoSQL head.
    pub(super) fn create_unit_inner(
        &mut self,
        path: &str,
        content: bool,
        db: Option<crate::unit::DbHead>,
        meta: Option<&[u8]>,
    ) -> Result<Uuid> {
        if self.cat_get_path(path.as_bytes())?
            .is_some()
        {
            return Err(Error::Integrity(format!("unit already exists: {path}")));
        }
        // The name in the record; missing parent
        // directories are created first.
        let entry = self.entry_for_key(path.as_bytes())?;
        let parent_dir = entry.parent;
        let binding = crate::unit::Binding::new_single(entry, self.local_alias);
        let uuid = self.fresh_uuid();

        // When `meta` is supplied, stamp the FS metadata stream
        // into the INITIAL record — one record + one catalog pass instead of a
        // create followed by a separate write_meta (halves the mount's per-file
        // catalog CoW work).  A file's meta slot is otherwise None; a directory's
        // is an empty placeholder stream (unchanged behaviour).
        let meta_slot = match meta {
            Some(bytes) => Some(self.stage_meta_stream(uuid, bytes)?),
            None if content => None,
            None => Some(empty_content_stream()),
        };
        let streams = if content {
            [Some(empty_content_stream()), meta_slot]
        } else {
            [None, meta_slot]
        };
        let rec = UnitRecord {
            uuid,
            streams,
            parent: None,
            concurrent_strains: Vec::new(),
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            db,
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            binding: Some(binding),
        };
        let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;

        // Catalogs: id → record addr, raw path → full uuid.
        self.id_catalog
            .put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        self.key_catalog
            .put_path(&mut self.backend, &mut self.alloc, path.as_bytes(), &uuid)?;
        self.entry_changed(&parent_dir);

        // Invalidate any stale cache entry for this path before publishing.
        // This handles both "new create" (path was absent) and "recreate after
        // remove" (path may still be cached with the OLD uuid) correctly.
        self.resolve_cache.lock().unwrap().remove(path);

        self.publish()?;
        Ok(uuid)
    }

    /// List the paths under `prefix`, sorted (recursive prefix scan, D-13).
    ///
    /// Returns every path key that has `prefix` as a byte prefix, in sorted
    /// order, by scanning the path-keyed `KeyCatalog` (path
    /// locality is preserved because the catalog keys on raw path bytes, not
    /// `hash128(path)`).  The listing is **recursive** — `list("/a/")` returns
    /// `/a/b` *and* `/a/b/c`.  An empty `prefix` (or `"/"`) lists the whole
    /// keyspace.  Directories are units too and are in the list;
    /// [`Self::list_files`] leaves them out.
    pub fn list(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self.list_units(prefix)?.into_iter().map(|(path, _)| path).collect())
    }

    /// [`Self::list`] without the directories.
    pub fn list_files(&self, prefix: &str) -> Result<Vec<String>> {
        let units = self.list_units(prefix)?;
        let mut files = Vec::with_capacity(units.len());
        for (i, (path, uuid)) in units.iter().enumerate() {
            // With an entry right behind it, it is one: no record to read.
            let above_next = units
                .get(i + 1)
                .and_then(|(next, _)| next.strip_prefix(path.as_str()))
                .is_some_and(|rest| rest.starts_with('/'));
            if !above_next && !self.is_dir_unit(uuid)? {
                files.push(path.clone());
            }
        }
        Ok(files)
    }

    /// Whether the unit is a directory (metadata only, no content stream), for
    /// one known by its uuid, such as an entry of a commit
    /// ([`Self::commit_entries`]): its path may have changed since.
    pub fn is_dir_unit(&self, uuid: &Uuid) -> Result<bool> {
        let head = self
            .cat_get_uuid(uuid)?
            .ok_or_else(|| Error::NotFound("is_dir_unit: no record for uuid".into()))?;
        Ok(self.read_head_record(head)?.streams[StreamKind::Content as usize].is_none())
    }

    fn list_units(&self, prefix: &str) -> Result<Vec<(String, Uuid)>> {
        let pairs = self.cat_scan_paths(prefix.as_bytes())?;
        // A removed unit has no name, and a directory that is one with
        // another is not listed twice; their keys are bookkeeping for the sync.
        pairs
            .into_iter()
            .filter(|(k, _)| !binding::is_bookkeeping(k))
            .map(|(k, uuid)| match String::from_utf8(k) {
                Ok(path) => Ok((path, uuid)),
                Err(e) => Err(Error::Integrity(format!("non-utf8 path key: {e}"))),
            })
            .collect()
    }

    /// List the **immediate** children under `prefix` (one level, D2-4).
    ///
    /// Returns one [`DirEntry`] per distinct immediate child name under
    /// `prefix`, sorted lexicographically by name, deduplicated.
    ///
    /// # Prefix convention
    ///
    /// - `prefix` **must** end with `/` to unambiguously bound the scan to
    ///   entries under a directory.  For the root use `"/"`.
    /// - Example: `list_dir("/a/")` enumerates the immediate children of `/a`.
    ///
    /// # Algorithm
    ///
    /// 1. Calls `KeyCatalog::scan_paths(prefix)` to obtain all registered
    ///    paths that start with `prefix` (recursive).
    /// 2. For each such path, strips `prefix` to get the *remainder*, then
    ///    takes the first path segment (everything up to the first `/` or the
    ///    full remainder if no `/`).
    /// 3. If the remainder contains a `/` (i.e. the full path is a deeper
    ///    descendant), the segment is an intermediate directory: `is_dir = true`,
    ///    `uuid = None` unless a unit is also registered at `prefix + segment`.
    /// 4. If the remainder has no `/`, the segment is a direct child unit:
    ///    `is_dir` is `true` iff the unit's `UnitRecord` has **no** Content
    ///    stream (meta-only / `mkdir` directory, D-13).
    /// 5. When a segment appears both as a direct child AND as a prefix for
    ///    deeper keys, `is_dir = true` wins.
    /// 6. Entries are sorted by name and deduplicated.
    ///
    /// # Non-existent prefix
    ///
    /// Returns an empty `Vec` without error (consistent with an empty directory).
    ///
    /// # Errors
    ///
    /// Propagates I/O or integrity errors from the catalog or unit-record reads.
    pub fn list_dir(&self, prefix: &str) -> Result<Vec<DirEntry>> {
        // Scan all descendant paths under the prefix.
        let pairs = self.cat_scan_paths(prefix.as_bytes())?;

        // BTreeMap keyed by segment name; value = (is_dir, Option<Uuid>).
        // `is_dir` starts false and is upgraded to true when we discover
        // deeper descendants or a meta-only unit.
        let mut segments: BTreeMap<String, (bool, Option<Uuid>)> = BTreeMap::new();

        for (path_bytes, uuid) in pairs {
            if binding::is_bookkeeping(&path_bytes) {
                continue; // see `list`
            }
            let full_path = String::from_utf8(path_bytes)
                .map_err(|e| Error::Integrity(format!("non-utf8 path key: {e}")))?;

            // Strip the prefix to get the remainder.
            let remainder = full_path
                .strip_prefix(prefix)
                .ok_or_else(|| {
                    Error::Integrity(format!(
                        "scan_paths returned path {full_path:?} without prefix {prefix:?}"
                    ))
                })?;

            // Extract the first path segment.
            let (segment, has_deeper) = match remainder.find('/') {
                Some(slash_pos) => (&remainder[..slash_pos], true),
                None => (remainder, false),
            };

            let entry = segments.entry(segment.to_string()).or_insert((false, None));

            if has_deeper {
                // This path has deeper descendants → the segment is a directory.
                entry.0 = true;
                // Don't clobber a uuid already set by a direct child entry.
            } else {
                // Direct child: set uuid from the registration.
                entry.1 = Some(uuid);
                // Only check meta-only if is_dir is still false (avoids redundant
                // IdCatalog + read_unit_record round-trip when deeper-path hits
                // already set is_dir=true).
                if !entry.0 {
                    let is_meta_only = self.is_meta_only_unit(&uuid)?;
                    if is_meta_only {
                        entry.0 = true;
                    }
                }
            }
        }

        // Build and return sorted DirEntry list.
        Ok(segments
            .into_iter()
            .map(|(name, (is_dir, uuid))| DirEntry { name, is_dir, uuid })
            .collect())
    }

    /// Return `true` if the unit at `uuid` is a meta-only unit (directory).
    ///
    /// A meta-only unit has a Meta stream and no Content stream in its head
    /// `UnitRecord` (see [`Engine::mkdir`]).  If the unit record cannot be
    /// read (e.g. because it has been unlinked or is a pure intermediate
    /// directory with no registered unit), returns `false`.
    fn is_meta_only_unit(&self, uuid: &Uuid) -> Result<bool> {
        let Some(head_addr) = self.cat_get_uuid(uuid)? else {
            return Ok(false);
        };
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        // Meta-only: Meta stream present AND Content stream absent.
        let has_content = rec.streams[crate::unit::StreamKind::Content as usize].is_some();
        let has_meta = rec.streams[crate::unit::StreamKind::Meta as usize].is_some();
        Ok(has_meta && !has_content)
    }

    /// Rename `old` → `new`: move the path-key to point at the SAME uuid.
    ///
    /// History follows the **uuid**, not the path (D-13): the unit's record chain
    /// is untouched, only the `KeyCatalog` mapping changes.  Rejects if `new`
    /// already exists or `old` is missing.  Commits atomically (CoW catalogs +
    /// one flush + header commit) — until the header commit publishes the new
    /// `key_root`, the OLD root still resolves `old`.
    pub fn rename(&mut self, old: &str, new: &str) -> Result<()> {
        self.guarded(|e| e.rename_unguarded(old, new))
    }

    fn rename_unguarded(&mut self, old: &str, new: &str) -> Result<()> {
        let uuid = self.cat_get_path(old.as_bytes())?
            .ok_or_else(|| Error::NotFound(format!("rename source missing: {old}")))?;
        if self.cat_get_path(new.as_bytes())?
            .is_some()
        {
            return Err(Error::Integrity(format!("rename target exists: {new}")));
        }
        // A directory with entries moves with them (the
        // entries keep their parent uuid, the flat index their full paths).
        let mut prefix = old.as_bytes().to_vec();
        prefix.push(b'/');
        if !self.cat_scan_paths(&prefix)?.is_empty() {
            return self.rename_prefix_unguarded(old, new).map(|_| ());
        }
        if new.len() > old.len() && new.as_bytes()[..old.len()] == *old.as_bytes() && new.as_bytes()[old.len()] == b'/' {
            return Err(Error::Integrity(format!("rename: target {new} is inside the source {old}")));
        }
        // The name in the record changes with a new dot.
        let old_entry = self.entry_at_path(&uuid, old.as_bytes())?;
        let new_entry = self.entry_for_key(new.as_bytes())?;
        let merged = self.merged_at(old.as_bytes())?;
        self.name_changed(old.as_bytes())?;
        self.entry_changed(&new_entry.parent);
        self.change_merged(&merged, Some(&new_entry))?;
        self.change_names(&uuid, |names| {
            names.retain(|n| *n != old_entry);
            names.push(new_entry);
        })?;
        // Insert the new key first, then remove the old — both CoW on the same
        // catalog, published together by the single header commit below.
        self.key_catalog
            .put_path(&mut self.backend, &mut self.alloc, new.as_bytes(), &uuid)?;
        self.key_catalog
            .remove_path(&mut self.backend, &mut self.alloc, old.as_bytes())?;

        // Invalidate both sides of the rename in the cache before publishing.
        // After this publish, `old` no longer maps to any uuid and `new` maps
        // to the uuid that `old` used to have.  Remove both to avoid stale hits.
        {
            let mut cache = self.resolve_cache.lock().unwrap();
            cache.remove(old);
            cache.remove(new);
        }

        self.publish()
    }

    /// Create a **hardlink**: bind `new_path` to the SAME unit as
    /// `existing_path` (D-13: aliases = multiple path keys → one uuid).
    ///
    /// Both keys resolve to one unit afterwards — one content, one history,
    /// one version stream.  `remove` on either key is an unlink (the unit
    /// lives while any key remains; D-13 remove has always been key-only).
    /// Commits atomically.
    ///
    /// # Errors
    ///
    /// - `NotFound` — `existing_path` is not registered.
    /// - `Integrity` — `new_path` already exists.
    pub fn link(&mut self, existing_path: &str, new_path: &str) -> Result<()> {
        self.guarded(|e| e.link_unguarded(existing_path, new_path))
    }

    fn link_unguarded(&mut self, existing_path: &str, new_path: &str) -> Result<()> {
        let uuid = self.cat_get_path(existing_path.as_bytes())?
            .ok_or_else(|| Error::NotFound(format!("link source missing: {existing_path}")))?;
        if self.cat_get_path(new_path.as_bytes())?
            .is_some()
        {
            return Err(Error::Integrity(format!("link target exists: {new_path}")));
        }
        // One more name in the record.
        let entry = self.entry_for_key(new_path.as_bytes())?;
        self.entry_changed(&entry.parent);
        self.change_names(&uuid, |names| names.push(entry))?;
        self.key_catalog
            .put_path(&mut self.backend, &mut self.alloc, new_path.as_bytes(), &uuid)?;
        self.resolve_cache.lock().unwrap().remove(new_path);
        self.publish()
    }

    /// Rename the unit at `old` AND every descendant key `old/…` to
    /// `new` / `new/…` — the D-13 directory move (O(n) prefix rewrite,
    /// "classic object-store price").
    ///
    /// # Prefix semantics
    ///
    /// Only the exact key `old` and keys continuing with `/` are moved —
    /// `/ab` is NOT a descendant of `/a` (raw byte-prefix scans are filtered).
    ///
    /// # Validations (fail-closed, before any mutation)
    ///
    /// - `new` must not equal `old` or be a descendant of `old` (self-capture:
    ///   `mv /a /a/b` would swallow its own subtree).
    /// - The source set must be non-empty (`NotFound` otherwise).
    /// - The target namespace must be empty: neither `new` nor any `new/…`
    ///   key may exist.
    ///
    /// # Atomicity
    ///
    /// All key moves commit under **one** transaction / header commit — a
    /// crash mid-rename leaves the old namespace fully intact (CoW catalog).
    /// The transaction's reclaim scope recycles the O(n) intermediate
    /// catalog spines, so a big directory move does not balloon the container.
    /// UUIDs are stable: rename writes only the KeyCatalog; unit history and
    /// signatures follow the uuid, no record is rewritten (D-13).
    ///
    /// Returns the number of keys moved.
    pub fn rename_prefix(&mut self, old: &str, new: &str) -> Result<u64> {
        self.guarded(|e| e.rename_prefix_unguarded(old, new))
    }

    fn rename_prefix_unguarded(&mut self, old: &str, new: &str) -> Result<u64> {
        let is_sub = |candidate: &str, base: &str| {
            candidate == base
                || (candidate.len() > base.len()
                    && candidate.as_bytes()[..base.len()] == *base.as_bytes()
                    && candidate.as_bytes()[base.len()] == b'/')
        };
        if is_sub(new, old) {
            return Err(Error::Integrity(format!(
                "rename_prefix: target {new} is (inside) the source {old}"
            )));
        }

        // Collect the source set: exact key or `old/` descendants.
        let mut moves: Vec<(String, Uuid)> = Vec::new();
        for (k, uuid) in self.cat_scan_paths(old.as_bytes())? {
            let is_exact = k.len() == old.len();
            let is_child = k.len() > old.len() && k[old.len()] == b'/';
            if !(is_exact || is_child) {
                continue; // "/ab" matched the raw prefix scan for "/a"
            }
            let k = String::from_utf8(k)
                .map_err(|e| Error::Integrity(format!("non-utf8 path key: {e}")))?;
            moves.push((k, uuid));
        }
        if moves.is_empty() {
            return Err(Error::NotFound(format!(
                "rename_prefix: source not found: {old}"
            )));
        }

        // Target namespace must be empty (exact or descendants).
        for (k, _) in self.cat_scan_paths(new.as_bytes())? {
            let is_exact = k.len() == new.len();
            let is_child = k.len() > new.len() && k[new.len()] == b'/';
            if is_exact || is_child {
                return Err(Error::Integrity(format!(
                    "rename_prefix: target exists: {new}"
                )));
            }
        }

        let n = moves.len() as u64;
        // The moved directory gets its new name in its
        // record; its entries keep their parent uuid.  A directory that is
        // only implied by the paths is created first.
        let top = match moves.iter().find(|(k, _)| k == old) {
            Some((_, u)) => *u,
            None => self.ensure_dir_path(old.as_bytes())?,
        };
        let old_entry = self.entry_at_path(&top, old.as_bytes())?;
        self.transaction(|e| {
            let new_entry = e.entry_for_key(new.as_bytes())?;
            let merged = e.merged_at(old.as_bytes())?;
            e.name_changed(old.as_bytes())?;
            e.entry_changed(&new_entry.parent);
            e.change_merged(&merged, Some(&new_entry))?;
            e.change_names(&top, |names| {
                names.retain(|x| *x != old_entry);
                names.push(new_entry);
            })?;
            if !moves.iter().any(|(k, _)| k == old) {
                e.key_catalog.put_path(&mut e.backend, &mut e.alloc, new.as_bytes(), &top)?;
                e.key_catalog.remove_path(&mut e.backend, &mut e.alloc, old.as_bytes())?;
            }
            for (old_key, uuid) in &moves {
                let new_key = format!("{new}{}", &old_key[old.len()..]);
                e.key_catalog.put_path(
                    &mut e.backend,
                    &mut e.alloc,
                    new_key.as_bytes(),
                    uuid,
                )?;
                e.key_catalog.remove_path(
                    &mut e.backend,
                    &mut e.alloc,
                    old_key.as_bytes(),
                )?;
                let mut cache = e.resolve_cache.lock().unwrap();
                cache.remove(old_key);
                cache.remove(&new_key);
            }
            Ok(())
        })?;
        Ok(n)
    }

    /// Unlink `path`: remove the path-key.  The unit's history (record chain +
    /// blocks) remains until eviction — this is an unlink, not a purge (D-13).
    /// Commits atomically.  Errors if `path` does not exist.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        self.guarded(|e| e.remove_unguarded(path))
    }

    fn remove_unguarded(&mut self, path: &str) -> Result<()> {
        let Some(uuid) = self.cat_get_path(path.as_bytes())? else {
            return Err(Error::NotFound(format!("remove: path not found: {path}")));
        };
        // The name leaves the record with a new dot; without
        // names left the record is a tombstone and the removal syncs.  A
        // directory with entries is not removed.
        self.remove_name_unguarded(path, &uuid)?;
        self.publish()
    }
}
