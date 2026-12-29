//! Writing, truncating and extending the content of a unit: which fragments change,
//! and in which order the new and the old bytes are written (see the parent
//! module).

use super::*;

/// v11 (D-17) in-place overwrite batching cap.  [`Engine::stage_write`] defers
/// every in-place slot overwrite of a multi-fragment write behind a SINGLE
/// `flush()` barrier (all undo copies durable before any live slot is
/// destroyed), so a 256-fragment 1 MiB overwrite pays ONE undo fsync instead of
/// 256.  To keep the deferred new-ciphertext blocks from growing unbounded on a
/// huge single write (fragsize caps at 4 MiB, so past ~64 MiB the fragment
/// count grows linearly again as `size / 4 MiB`), the buffer is drained — one flush +
/// the accumulated applies — whenever it reaches this many bytes.  Well under
/// the 256 MiB staging cap; the reduction on the worst path is `frags-per-flush
/// = INPLACE_BATCH_BYTES / footprint` (≥ 16384 at the 4 KiB fragsize, so a whole
/// 1 MiB overwrite never drains mid-write and pays exactly one undo barrier).
const INPLACE_BATCH_BYTES: usize = 64 * 1024 * 1024;

impl Engine {
    /// Truncate the content stream of the unit at `path` to `new_size` bytes.
    ///
    /// If `new_size >= current_size`, this is a no-op (use `write` to extend).
    /// If `new_size == 0`, the content stream is set to empty (no fragments).
    /// Otherwise, reads the content up to `new_size` bytes, discards the rest,
    /// and writes a new `UnitRecord` whose content stream reflects only those
    /// fragments.
    ///
    /// Commits atomically (one flush + header commit).
    ///
    /// Used by `setattr(size=N)` in `sfs-mount` when N < current_size.
    pub fn truncate(&mut self, path: &str, new_size: u64) -> Result<()> {
        self.settle_wal_for(path)?;
        self.guarded(|e| e.truncate_unguarded(path, new_size))
    }

    /// Runs `f`; what it overwrites or cuts off is not kept as an old version,
    /// unless a commit names it.  For a container that has no room for it, as
    /// [`Self::make_room`] drops old versions there: without this a file could
    /// not be emptied, nor overwritten where only gaps are free.  Under KeepAll
    /// everything is kept as usual.
    pub fn without_old_versions<T>(&mut self, f: impl FnOnce(&mut Self) -> T) -> T {
        let before = std::mem::replace(
            &mut self.drop_replaced,
            self.header.params.eviction_code != EvictionStrategy::KeepAll.to_eviction_code(),
        );
        let done = f(self);
        self.drop_replaced = before;
        done
    }

    pub(super) fn truncate_unguarded(&mut self, path: &str, new_size: u64) -> Result<()> {
        let uuid = self.uuid_for_path(path)?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound(format!("truncate: no record for path: {path}")))?;
        let old_rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;

        let Some(old_size) = old_rec.streams[StreamKind::Content as usize].as_ref().map(stream_byte_len) else {
            // No content stream — nothing to truncate.
            return Ok(());
        };
        if new_size >= old_size {
            // Truncate to >= current size is a no-op (use write to extend).
            return Ok(());
        }

        // The first write on an Altrecord gives every fragment its MAC:
        // the kept prefix from the blocks, the Meta stream from the
        // metadata.  Truncate to 0 drops every Content fragment and reads
        // none of them.
        let old_rec = self.head_for_write(old_rec, new_size != 0)?;
        let Some(old_sm) = old_rec.streams[StreamKind::Content as usize].clone() else {
            return Ok(());
        };

        if new_size == 0 {
            // Truncate to 0: replace content stream with an empty one.  Every
            // dropped fragment goes to the tail first, as `write` does with a
            // replaced one: the new head no longer names it,
            // so its version would otherwise be unreadable for a commit and
            // for `checkout`.
            let mut dropped = old_sm.clone();
            for frag in 0..dropped.frags.len() {
                self.evict_replaced(&uuid, &mut dropped, frag)?;
            }
            // The version vector is carried and bumped, not reset (as the kernel driver does, `kernel/sfs_cow.h` deviation 1).
            // A reset vector let the next write reuse dot (alias, 1): the
            // same (uuid, frag, version) block context as fragments whose
            // ciphertext is still on disk, and a version at or below the one
            // a commit names, so `reconstruct_at_addr` took the new head for
            // the committed version and `read_at_commit` returned the
            // current bytes.
            let mut new_sm = empty_content_stream();
            new_sm.vv = old_sm.vv.clone();
            new_sm.vv.bump(self.local_alias)?;
            let parent = self.parent_for(head_addr, &old_rec)?;
            let new_rec = UnitRecord {
                uuid,
                streams: [Some(new_sm), old_rec.streams[StreamKind::Meta as usize].clone()],
                parent,
                concurrent_strains: old_rec.concurrent_strains.clone(),
                signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
                db: old_rec.db,   // C-04: preserve DbHead across supersede (truncate-0)
                superseded: Vec::new(),
                written: Written::default(),
                entries_changed: None,
                binding: old_rec.binding.clone(),
            };
            let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &new_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;
            // The path → uuid binding does not change: only the id catalog.
            self.id_catalog
                .put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
            return self.publish();
        }

        // Re-derive fragment structure for the truncated content.
        let exp = old_sm.fragsize_exp;
        let fragsize = 1u64 << exp;
        let new_frag_count = new_size.div_ceil(fragsize) as usize;
        let frag_start_of_last = (new_frag_count as u64 - 1) * fragsize;

        // Only the new last fragment is re-sealed, so only its bytes are read
        // (this read the whole kept prefix before).
        let last_plain = self.read_at(path, frag_start_of_last, (new_size - frag_start_of_last) as usize)?;
        if last_plain.len() as u64 != new_size - frag_start_of_last {
            return Err(Error::Integrity(format!(
                "truncate {path}: read {} bytes of the last fragment, expected {}",
                last_plain.len(),
                new_size - frag_start_of_last
            )));
        }

        // Build the truncated StreamMeta: keep only the first new_frag_count
        // fragments.  Dropped fragments go to the tail first.
        let mut new_sm = old_sm.clone();
        for frag in new_frag_count..new_sm.frags.len() {
            self.evict_replaced(&uuid, &mut new_sm, frag)?;
        }
        new_sm.frags.truncate(new_frag_count);
        new_sm.pins.iter_mut().for_each(|pin| {
            pin.bits.truncate(new_frag_count.div_ceil(8));
        });
        // Update last_frag_length for the new final fragment.
        new_sm.last_frag_length = (new_size - frag_start_of_last) as u32;
        let sync_id = new_sm.vv.bump(self.local_alias)?;

        // Re-seal the new last fragment to EXACTLY its logical bytes under a
        // FRESH dot, always.  Two reasons:
        //  * When the cut lands inside a real fragment its stored ciphertext
        //    still holds the full pre-truncate plaintext; a later `extend` that
        //    raises `last_frag_length` would resurface those bytes instead of
        //    zeros (POSIX violation found by the T-01 differential fuzz).
        //  * The content version (`max(unit_map)`) must change with the size: a
        //    commit names a unit's content by that version, so a cut on a
        //    fragment boundary that kept every version left two records with
        //    one version and different lengths (reads at the commit returned
        //    the shorter one, `commit_scope` saw no change).
        // The old block goes to the tail first.  A fresh dot is
        // mandatory: re-sealing under the old version would reuse the GCM
        // nonce (uuid|frag|version).
        let last = new_frag_count - 1;
        self.evict_replaced(&uuid, &mut new_sm, last)?;
        let new_ver = crate::block::pack_dot(self.local_alias, sync_id);
        // Re-sealed under the write suite of the fragment's own suite; the
        // kept prefix keeps its blocks and their per-fragment suites
        // in its entries.
        let sealed = self.seal_fragment(uuid, new_sm.frag(last).suite, last, new_ver, exp, last_plain)?;
        *new_sm.frag_mut(last) = sealed;

        let parent = self.parent_for(head_addr, &old_rec)?;
        let new_rec = UnitRecord {
            uuid,
            streams: [Some(new_sm), old_rec.streams[StreamKind::Meta as usize].clone()],
            parent,
            concurrent_strains: old_rec.concurrent_strains.clone(),
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            db: old_rec.db,   // C-04: preserve DbHead across supersede (truncate)
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            binding: old_rec.binding.clone(),
        };
        let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &new_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;
        // The path → uuid binding does not change: only the id catalog.
        self.id_catalog
            .put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        self.publish()
    }

    /// The version `sm` names at `frag`, which `truncate` or `extend` is
    /// about to replace or drop, goes to the tail as `write` puts a replaced
    /// fragment there: pinned or not, once per fragment per batch (the copy
    /// of the committed version), and again when a commit inside the batch
    /// pins the current version.  Its pin bits are cleared.  Before only pinned versions were copied: `history()` kept
    /// naming the others and `checkout` of them failed ("superseded fragment
    /// … not found in tail").
    pub(super) fn evict_replaced(&mut self, uuid: &Uuid, sm: &mut StreamMeta, frag: usize) -> Result<()> {
        let Some(loc) = sm.frags.get(frag).map(|f| f.loc) else { return Ok(()) };
        // Of a hole as well: it is no longer what the commit has there.
        let commits = unpin(sm, frag);
        if is_hole(loc) {
            return Ok(());
        }
        let journaled = self.inplace_undo_journaled.contains(&(*uuid, frag as FragIndex));
        if !commits.is_empty() || !journaled && !self.drop_replaced {
            let ver = sm.frags[frag].version;
            let target_commit_seq = self.header.commit_seq + 1;
            self.evict_block(uuid, frag as u32, ver, loc, sm.frag(frag).suite, sm.frag(frag).tag.clone(), commits, 0, target_commit_seq)?;
            self.mark_journaled(*uuid, frag as FragIndex);
        }
        self.retire_replaced(loc);
        Ok(())
    }

    /// Release the block of a replaced fragment with the next header commit
    /// ([`Allocator::retire_part`]): the head no longer names it, and history
    /// reads the tail copy.  Before, `truncate`, `extend` and a
    /// `write` that moved a fragment to another slot left the old block
    /// allocated until the next open.
    fn retire_replaced(&mut self, loc: BlockLoc) {
        self.alloc.retire_part(loc);
    }

    /// Before fragment `frag` of `sm` gets a new block: when a commit pins the
    /// current one, move it to the tail as the copy these commits read, and
    /// clear their pins.  A hole has no block to move.
    pub(super) fn evict_if_pinned(&mut self, uuid: &Uuid, sm: &mut StreamMeta, frag: usize) -> Result<()> {
        let Some(loc) = sm.frags.get(frag).map(|f| f.loc) else { return Ok(()) };
        let commits = unpin(sm, frag);
        if is_hole(loc) || commits.is_empty() {
            return Ok(());
        }
        let ver = sm.frags[frag].version;
        // A history copy, never a rollback source; the sequence number marks
        // it uncommitted until the publish that supersedes the version lands
        // (see `rebuild_tail`).
        let target_commit_seq = self.header.commit_seq + 1;
        self.evict_block(uuid, frag as u32, ver, loc, sm.frag(frag).suite, sm.frag(frag).tag.clone(), commits, 0, target_commit_seq)
    }

    /// Extend the content stream of `path` to `new_size` bytes using sparse holes.
    ///
    /// If `new_size <= current_size` this is a no-op (use [`Self::truncate`] to
    /// shrink).  Otherwise the content stream's `unit_map` / `locations` are grown
    /// with **hole markers** — entries with `version=0` and `BlockLoc { addr: 0,
    /// len: 0 }` — so the logical size increases without writing the gap's zero
    /// bytes to disk.  The read path (`read_at`, `read`) returns zeros for hole
    /// fragments, making the extension transparent to readers.  The new last
    /// fragment is the exception: it is sealed under a fresh version (zeros, or
    /// the old last fragment's bytes plus zeros), so the content version changes
    /// with the size.
    ///
    /// # Why this is safe
    ///
    /// The `addr == 0, len == 0` sentinel is the same value that `grow_stream`
    /// already uses for not-yet-written fragments inside a normal write; `read_at`
    /// and `read` now explicitly detect this sentinel and zero-fill instead of
    /// calling `read_fragment`.  `stage_write` already skips loading / evicting
    /// fragments whose old location has `len == 0` (guarded below with the same
    /// sentinel check).
    ///
    /// # Crash safety
    ///
    /// Commits atomically: one `flush` barrier + one `publish` (header commit).
    /// A crash before the header commit leaves the OLD size in place — the new
    /// unit record (which contains the extended `unit_map`) is unreachable.
    ///
    /// Used by `setattr(size=N)` in `sfs-mount` when `N > current_size`.
    pub fn extend(&mut self, path: &str, new_size: u64) -> Result<()> {
        self.settle_wal_for(path)?;
        self.guarded_cut(path, new_size, |e| e.extend_unguarded(path, new_size))
    }

    fn extend_unguarded(&mut self, path: &str, new_size: u64) -> Result<()> {
        let uuid = self.uuid_for_path(path)?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound(format!("extend: no record for path: {path}")))?;
        let old_rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;

        let Some(old_size) = old_rec.streams[StreamKind::Content as usize].as_ref().map(stream_byte_len) else {
            // No content stream yet — nothing to extend.
            return Ok(());
        };
        if new_size <= old_size {
            // extend to same or smaller size is a no-op.
            return Ok(());
        }

        check_unit_size(new_size)?;

        // The fragment size goes with the size here as with a write.  Before,
        // a small file extended to 100 GiB had 26 million fragments of 4 KiB in its
        // record.
        let exp = derive_fragsize_exp(new_size, FRAGSIZE_FLOOR_EXP, MAX_FRAGSIZE_EXP);
        let old_exp = old_rec.streams[StreamKind::Content as usize]
            .as_ref()
            .filter(|sm| !sm.frags.is_empty())
            .map_or(exp, |sm| sm.fragsize_exp);
        if exp > old_exp && !self.keep_cut {
            let (_, new_rec) = self.stage_rechunk(uuid, head_addr, old_rec, 0, &[], new_size, exp)?;
            return self.publish_head(&new_rec);
        }

        // The first write on an Altrecord gives every fragment its MAC;
        // the fragments extend keeps stay as they are.
        let old_rec = self.head_for_write(old_rec, true)?;
        let Some(old_sm) = old_rec.streams[StreamKind::Content as usize].clone() else {
            return Ok(());
        };

        let exp = if old_sm.frags.is_empty() {
            // File has no fragments yet: derive the fragment size from the size
            // we are extending TO.  This is the mount's flush path
            // (extend-then-write): THIS call materialises the stream, so the
            // old assumption "a subsequent real write will override" never
            // held — write only re-derives while the unit_map is EMPTY, and we
            // are about to fill it with holes.  With the floor value a 400 MB
            // file was pinned to 4 KiB fragments forever: 102 400 preads +
            // 102 400 HKDF tweak derivations per full read (measured; the
            // single biggest mount read-path loss).
            derive_fragsize_exp(new_size, FRAGSIZE_FLOOR_EXP, MAX_FRAGSIZE_EXP)
        } else {
            old_sm.fragsize_exp
        };
        let fragsize = 1u64 << exp;

        // Compute how many fragments are needed for the new logical size.
        let new_frag_count = new_size.div_ceil(fragsize) as usize;

        // Clone the old stream and grow it with hole markers.
        let mut new_sm = old_sm.clone();
        new_sm.fragsize_exp = exp;
        grow_stream(&mut new_sm, new_frag_count, self.header.content_cipher);

        // Update the length of the last fragment.
        new_sm.last_frag_length = crate::block::last_frag_length(new_size, exp);

        // Bump the version vector to record this change.
        let sync_id = new_sm.vv.bump(self.local_alias)?;

        // Seal the new last fragment as a real block under a fresh dot:
        // the content version (`max(unit_map)`) must change with the
        // size, because a commit names a unit's content by that version.
        // Before, extend only appended holes (version 0) or raised
        // `last_frag_length`, so two records had one version and different
        // lengths: a read at an earlier commit returned the extended length
        // and `commit_scope` saw no change.  Growth inside the old last
        // fragment re-seals its bytes plus zeros (the old block goes to the
        // tail first when a commit pins it); growth past it seals zeros for the
        // new last fragment only, the fragments between stay holes.  Cost: one
        // fragment of at most `2^exp` bytes per extend.
        let last = new_frag_count - 1;
        let old_n = old_sm.frags.len();
        let last_len = new_sm.last_frag_length as usize;
        // Extend keeps existing blocks with their per-fragment suites and
        // appends holes under the current suite (`grow_stream`).
        let (plain, suite) = if last < old_n {
            let start = last as u64 * fragsize;
            let mut p = self.read_at(path, start, (old_size - start) as usize)?;
            p.resize(last_len, 0);
            self.evict_replaced(&uuid, &mut new_sm, last)?;
            (p, old_sm.frag(last).suite)
        } else {
            (vec![0u8; last_len], self.header.content_cipher)
        };
        let new_ver = crate::block::pack_dot(self.local_alias, sync_id);
        *new_sm.frag_mut(last) = self.seal_fragment(uuid, suite, last, new_ver, exp, plain)?;

        let parent = self.parent_for(head_addr, &old_rec)?;
        let new_rec = UnitRecord {
            uuid,
            streams: [Some(new_sm), old_rec.streams[StreamKind::Meta as usize].clone()],
            parent,
            concurrent_strains: old_rec.concurrent_strains.clone(),
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            db: old_rec.db,   // C-04: preserve DbHead across supersede (extend)
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            binding: old_rec.binding.clone(),
        };
        self.publish_head(&new_rec)
    }

    /// Writes `rec` as the head of its unit, whose path stays, and publishes.
    fn publish_head(&mut self, rec: &UnitRecord) -> Result<()> {
        let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;
        self.id_catalog
            .put_uuid(&mut self.backend, &mut self.alloc, &rec.uuid, rec_addr)?;
        self.publish()
    }

    /// Write `data` to `path` at byte `offset`.
    ///
    /// Re-chunks the affected fragments, writes only the changed blocks as new
    /// LiveMid blocks, evicts superseded blocks to the tail, appends a new unit
    /// record, updates catalogs, then publishes via a single flush barrier +
    /// header commit.
    pub fn write(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        self.settle_wal_for(path)?;
        self.guarded_cut(path, offset.saturating_add(data.len() as u64), |e| e.write_unguarded(path, offset, data))
    }

    /// `change`, after which the content of `path` ends at `end` at least.
    /// Larger fragments need all of the old content: where some of it does not
    /// open, the file keeps the fragments it has, and what is written to the
    /// others is stored.
    fn guarded_cut(&mut self, path: &str, end: u64, change: impl Fn(&mut Self) -> Result<()>) -> Result<()> {
        let done = self.guarded(&change);
        if !matches!(done, Err(Error::Crypto(_) | Error::Integrity(_))) || self.op_depth > 0 {
            return done;
        }
        let size = self.unit_summary(path)?.size;
        let exp = derive_fragsize_exp(size.max(end), FRAGSIZE_FLOOR_EXP, MAX_FRAGSIZE_EXP);
        if size == 0 || exp <= self.content_fragsize_exp(path)? {
            return done;
        }
        self.keep_cut = true;
        let done = self.guarded(&change);
        self.keep_cut = false;
        done
    }

    pub(super) fn write_unguarded(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        let uuid = self.uuid_for_path(path)?;
        self.write_unit(uuid, offset, data)
    }

    /// [`Self::write`] to the unit `uuid`, whose names stay.
    pub(super) fn write_unit(&mut self, uuid: Uuid, offset: u64, data: &[u8]) -> Result<()> {
        let (_, new_rec) = phase!(STAGE_NS, self.stage_write(uuid, offset, data))?;
        let rec_addr = phase!(RECORD_NS, write_unit_record(&mut self.backend, &mut self.alloc, &new_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh))?;
        phase!(ID_TRIE_NS, self.id_catalog
            .put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr))?;
        // No key-catalog write: the caller resolved the path
        // to `uuid` through the key catalog, so the mapping exists and does not
        // change.  Rewriting it copied one CoW node pair per shared path byte on
        // every write.
        self.publish()
    }

    /// Stage a write: compute the new `UnitRecord` (new blocks written, old
    /// blocks evicted) without touching catalogs or the header.
    fn stage_write(
        &mut self,
        uuid: Uuid,
        offset: u64,
        data: &[u8],
    ) -> Result<(Uuid, UnitRecord)> {
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound(format!("write: no record for unit {}", hex_uuid(&uuid))))?;
        let old_rec = self.read_head_record(head_addr)?;
        self.stage_write_rec(uuid, Some(head_addr), old_rec, offset, data)
    }

    /// [`Self::stage_write`] on a given record.  `head_addr` is where `old_rec`
    /// is stored and becomes the new record's parent; `None` stages a new unit
    /// in one record (`old_rec` was never written, the new record has no
    /// parent; used for commit units).
    pub(super) fn stage_write_rec(
        &mut self,
        uuid: Uuid,
        head_addr: Option<BlockAddr>,
        old_rec: UnitRecord,
        offset: u64,
        data: &[u8],
    ) -> Result<(Uuid, UnitRecord)> {
        if data.is_empty() {
            return Err(Error::Integrity("write: empty data".into()));
        }
        let mut sm = old_rec.streams[StreamKind::Content as usize]
            .clone()
            .unwrap_or_else(empty_content_stream);

        // Derive fragsize on the first real write; reuse the stored exp after.
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::Integrity("write: offset overflow".into()))?;
        if sm.frags.is_empty() {
            sm.fragsize_exp =
                derive_fragsize_exp(end, FRAGSIZE_FLOOR_EXP, MAX_FRAGSIZE_EXP);
        }
        let exp = sm.fragsize_exp;
        let fragsize = 1u64 << exp;

        // New logical unit size = max(old size, end).
        let old_size = stream_byte_len(&sm);

        // Reject gap writes: writing at an offset past the current end would
        // leave the range [old_size, offset) as unwritten hole fragments that
        // this function does not fill in.  Callers that want to grow a file
        // with holes must call Engine::extend first, then write at the desired
        // offset — or call Engine::write at the current end to append directly.
        if offset > old_size {
            return Err(Error::Integrity(format!(
                "gap write unsupported: offset {offset} is past current size {old_size}; \
                 call extend() first to create a sparse region"
            )));
        }

        let new_size = old_size.max(end);
        if end > old_size {
            check_unit_size(end)?;
        }

        // Spec §3 D-2b "Konsequenz": when a unit grows over a power-of-two band
        // the derived `fragsize` changes → the unit is re-chunked (all chunk IDs
        // new).  The frozen-exp model (derive once at first write) kept a 100 B →
        // 300 MB file on 4 KiB fragments forever (75k fragments vs the ~2.5k the
        // target band wants — the metadata-bloat / read-amplification D-2b exists
        // to prevent).  `derive_fragsize_exp` is monotone non-decreasing in size,
        // so growth can only raise the exponent; when it does, hand the whole
        // write to the re-chunk path (re-split at the new fragsize
        // with FRESH causal dots → old fragments become tail history).  When the
        // unit_map was empty above, `exp` was just derived from `end`, so
        // `needed_exp == exp` and we never re-chunk a first write.
        let needed_exp =
            derive_fragsize_exp(new_size, FRAGSIZE_FLOOR_EXP, MAX_FRAGSIZE_EXP);
        if needed_exp > exp && !self.keep_cut {
            // Not reached for an unwritten record: its unit_map is empty, so
            // `exp` was just derived from `end` and equals `needed_exp`.
            let head_addr = head_addr
                .ok_or_else(|| Error::Integrity("write: re-chunk of an unwritten record".into()))?;
            return self.stage_rechunk(uuid, head_addr, old_rec, offset, data, new_size, needed_exp);
        }

        // The first write on an Altrecord gives every fragment its MAC and the
        // record its binding; the fragments this write does not
        // touch keep the MAC of their block.
        let old_rec = self.head_for_write(old_rec, true)?;
        if let Some(conv) = old_stream(&old_rec) {
            for (f, c) in sm.frags.iter_mut().zip(&conv.frags) {
                f.mac = c.mac;
            }
        }

        let new_frag_count = new_size.div_ceil(fragsize) as usize;

        // Grow the per-fragment vectors to the new count (new frags start as
        // holes, filled below as they are written).
        grow_stream(&mut sm, new_frag_count, self.header.content_cipher);

        // Determine the range of fragments this write touches.
        let first = frag_index(offset, exp) as usize;
        let last = frag_index(end - 1, exp) as usize;

        // Bump the VV first so all touched fragments share the same causal dot.
        let sync_id = sm.vv.bump(self.local_alias)?;

        // v11 (D-17) batched in-place barrier: every in-place slot overwrite this
        // write performs is DEFERRED into `pending_inplace` (its new ciphertext
        // block + destination slot address).  The undo copy of each such fragment
        // is written to the tail INSIDE the loop (no fsync); the live slots are
        // overwritten only AFTER a single `flush()` makes ALL undo copies durable.
        // This turns the per-fragment undo fsync (256 on a 1 M overwrite) into one
        // barrier (→ 3 fsyncs total) without changing WHAT is durable, only WHEN —
        // a crash during the apply loop is rolled back from the (durable) tail undo
        // copies exactly as before, just batched.
        let mut pending_inplace: Vec<(u64, Vec<u8>)> = Vec::new();
        let mut pending_bytes: usize = 0;

        // Every touched fragment gets the same fresh causal dot, and is sealed
        // under the current write suite; the others keep theirs
        // (suites are per fragment).
        let new_ver = pack_dot(self.local_alias, sync_id);
        let sealer = self.sealer(uuid, self.header.content_cipher, exp)?;
        let per_window = seal::window(exp);
        for from in (first..=last).step_by(per_window) {
            let plains = (from..=last.min(from + per_window - 1))
                .map(|frag| {
                    let bytes = self.fragment_after_write(&uuid, old_stream(&old_rec), frag, exp, new_size, offset, data)?;
                    // Count the plaintext bytes being committed and the encrypt call
                    // (stats feature: no-op when off).
                    bump!(BYTES_WRITTEN, bytes.len());
                    bump!(ENCRYPT_CALLS, 1);
                    Ok(seal::Plain { frag, version: new_ver, bytes })
                })
                .collect::<Result<Vec<_>>>()?;
            for sealed in sealer.seal(plains)? {
                let frag = sealed.frag;
                // Collect commit UUIDs that pin this fragment and clear their bits.
                // Any CommitBitmap in the *new* sm (copied from old_rec) that has
                // bit `frag` set means this fragment was unchanged since that commit.
                // Since we are now overwriting it, we clear the bit (the commit no
                // longer covers this fragment's old version) and record the commit
                // UUID in the evicted block so that retention can see the pin.
                let pinned_commits = unpin(&mut sm, frag);

                // The committed live block for this fragment (if any, non-hole).
                let existing_loc: Option<BlockLoc> = if frag < old_rec_frag_count(&old_rec) {
                    old_stream(&old_rec)
                        .and_then(|s| s.frags.get(frag))
                        .map(|f| f.loc)
                        .filter(|l| !is_hole(*l))
                } else {
                    None
                };

                // The block holds the ciphertext, the record the GCM tag: a full fragment of 2^exp bytes takes 2^exp on disk.
                let cipher = sealed.block;
                let cipher_len = cipher.len() as u32;
                let new_footprint = round_up_block(cipher.len() as u64);

                // The superseded block lives EXACTLY ONCE, in the self-describing
                // tail.  When an existing committed block occupies the SAME block
                // footprint we reuse its slot in place (head stays contiguous, no
                // fresh alloc); the tail copy doubles as the crash-recovery undo
                // image.  Otherwise (footprint change / repeat overwrite in a batch /
                // new/appended fragment) we allocate fresh at the frontier — normal
                // growth — and, if there was a committed block, copy it to the tail as
                // a pure history record.
                //
                // `already_journaled` keeps a single undo image per fragment per
                // (uncommitted) transaction: the FIRST overwrite captures the
                // last-committed value; a repeat overwrite in the same batch must not
                // write a second undo image pointing at an uncommitted value.
                let already_journaled = self
                    .inplace_undo_journaled
                    .contains(&(uuid, frag as FragIndex));
                // Sub-block content fragments (D-2/D-15) are PACKED and MUST
                // relocate on overwrite: a packed slot shares its block with
                // co-resident fragments, so an in-place overwrite (which writes a
                // full BASE_BLOCK footprint) would corrupt a neighbour.  In-place
                // reuse is therefore restricted to a whole-block committed slot
                // (`len ≥ BASE_BLOCK`) whose NEW ciphertext is also whole-block and
                // occupies the SAME footprint.  A packed overwrite (or an overwrite
                // of a formerly packed slot) falls through to a fresh sub-slot,
                // leaving the old block valid until the atomic header switch —
                // exactly the D-20 crash-safety of a normal relocate.
                let new_is_packed = !cipher.is_empty() && (cipher.len() as u64) < BASE_BLOCK as u64;
                let reuse_inplace = !new_is_packed
                    && matches!(
                        existing_loc,
                        Some(l) if l.len as u64 >= BASE_BLOCK as u64
                            && round_up_block(l.len as u64) == new_footprint
                    )
                    && !already_journaled
                    // The undo image goes to the tail as well.
                    && (!self.drop_replaced || !pinned_commits.is_empty());
                let target_commit_seq = self.header.commit_seq + 1;

                let dest_loc: BlockLoc = if reuse_inplace {
                    let old_loc = existing_loc.unwrap();
                    let old_ver = old_stream(&old_rec).unwrap().frags[frag].version;
                    let old_suite = old_stream(&old_rec).unwrap().frag(frag).suite;
                    let old_tag = old_stream(&old_rec).unwrap().frag(frag).tag.clone();
                    // First, per fragment: write the undo copy to the tail — NO
                    // fsync (the barrier is coalesced for the whole write below).  The
                    // in-place slot overwrite is DEFERRED into
                    // `pending_inplace` so no live slot is destroyed until every undo
                    // copy is durable.
                    self.evict_block(
                        &uuid,
                        frag as u32,
                        old_ver,
                        old_loc,
                        old_suite,
                        old_tag,
                        pinned_commits,
                        old_loc.addr,
                        target_commit_seq,
                    )?;
                    self.mark_journaled(uuid, frag as FragIndex);
                    let mut block = cipher;
                    block.resize(new_footprint as usize, 0);
                    pending_bytes += block.len();
                    pending_inplace.push((old_loc.addr, block));
                    // Bounded staging: if the deferred new-ciphertext blocks reach the
                    // cap, drain now — ONE flush (all undo copies so far durable) then
                    // apply the buffered slot overwrites — so memory stays bounded on a
                    // huge single write.  A whole 1 MiB overwrite (256 × 4 KiB = 1 MiB)
                    // never reaches the 64 MiB cap, so it pays exactly one barrier.
                    if pending_bytes >= INPLACE_BATCH_BYTES {
                        self.backend.flush()?;
                        for (addr, blk) in pending_inplace.drain(..) {
                            self.backend.write_at(addr, &blk)?;
                        }
                        pending_bytes = 0;
                    }
                    BlockLoc { addr: old_loc.addr, len: cipher_len }
                } else {
                    if let Some(old_loc) = existing_loc {
                        // A journaled fragment whose current version a commit
                        // inside this batch pins (set again after the first
                        // overwrite cleared the bit) is history as well.  Before
                        // the copy was skipped and `read_at_commit` of
                        // that commit failed for good ("not found in tail").
                        if !pinned_commits.is_empty() || !already_journaled && !self.drop_replaced {
                            let old_ver = old_stream(&old_rec).unwrap().frags[frag].version;
                            let old_suite = old_stream(&old_rec).unwrap().frag(frag).suite;
                            let old_tag = old_stream(&old_rec).unwrap().frag(frag).tag.clone();
                            // Pure history copy (inplace_addr = 0 → never a rollback
                            // source): the old slot is superseded but not reused.
                            // `target_commit_seq` marks it uncommitted until this
                            // write's publish lands (see `rebuild_tail`).
                            self.evict_block(
                                &uuid,
                                frag as u32,
                                old_ver,
                                old_loc,
                                old_suite,
                                old_tag,
                                pinned_commits,
                                0,
                                target_commit_seq,
                            )?;
                            self.mark_journaled(uuid, frag as FragIndex);
                        }
                        self.retire_replaced(old_loc);
                    }
                    // Fresh placement — packed sub-slot or aligned whole block.
                    // A relocated packed fragment never touches the old
                    // slot, so a co-resident fragment is never corrupted.
                    self.place_content_fragment(&cipher)?
                };

                *sm.frag_mut(frag) =
                    FragEntry { version: new_ver, mac: sealed.mac, loc: dest_loc, suite: sealer.suite, tag: sealed.tag };
                // A small write is followed by others, or by a read, nearby.
                if data.len() < sealed.bytes.len() && sealer.authenticated {
                    self.open_fragments.lock().unwrap().put(sealed.mac, std::sync::Arc::new(sealed.bytes));
                }

                // Record the creation timestamp for this fragment so that if it is
                // later evicted (on the next overwrite), the evicted block can be
                // stamped with the age of the original content rather than the age
                // of the eviction event (D-3).
                self.stamp_fragment(uuid, frag as FragIndex);
            }
        }

        // Every touched fragment's undo copy is now written to the tail.  ONE
        // `flush()` makes them ALL durable, THEN every deferred in-place slot
        // overwrite is applied.  Crash-safety (proof): after this single barrier
        // all undo images are durable, so a crash anywhere in the apply loop —
        // some slots V_new, some still V_old, header not yet committed — is fully
        // recovered by `rebuild_allocator`'s undo pass (each tail block carries
        // `inplace_addr != 0` and `target_commit_seq = commit_seq+1 > active`, so
        // every touched slot is restored to V_old, idempotently).  A crash BEFORE
        // this barrier leaves the old header + untouched live slots (the deferred
        // writes never happened).  The applies are made durable before the header
        // commit by the existing publish() flush barrier — this stage barrier only
        // orders undo-before-apply; publish orders apply-before-commit.
        if !pending_inplace.is_empty() {
            self.backend.flush()?;
            // Crash-sim seam: stop AFTER the fsync'd undo copies but BEFORE any
            // live slot is overwritten (the D-17 "after step 2, before step 3"
            // window).  Reopen reads V_old — the live slots were never touched.
            if self.crash_after_tail_copy {
                return Err(Error::Integrity(
                    "simulated crash: after tail copy, before in-place apply".into(),
                ));
            }
            for (i, (addr, blk)) in pending_inplace.iter().enumerate() {
                self.backend.write_at(*addr, blk)?;
                // Crash-sim seam: stop AFTER `k` in-place applies but BEFORE the
                // header commit.  All undo copies are durable (barrier above), so
                // reopen rolls EVERY touched fragment — the `k` applied and the
                // rest — back to V_old via the tail undo pass.
                if let Some(k) = self.crash_after_n_inplace {
                    if i + 1 >= k {
                        return Err(Error::Integrity(
                            "simulated crash: mid in-place apply batch, before commit".into(),
                        ));
                    }
                }
            }
        }

        // Update stream geometry (VV was already bumped before the loop above).
        sm.last_frag_length = last_frag_length(new_size, exp);

        let parent = match head_addr {
            Some(addr) => self.parent_for(addr, &old_rec)?,
            None => None,
        };
        let new_rec = UnitRecord {
            uuid,
            streams: [Some(sm), old_rec.streams[StreamKind::Meta as usize].clone()],
            parent,
            // A local change replaces the primary strain only: the unit's other
            // strains stay (DESIGN: an unresolved divergence remains until it is
            // resolved).  Before every local write, truncate, extend and
            // metadata change dropped them: the other side's version and its dots
            // were gone on this replica, and through an engine peer the replica's
            // next change reused an own dot that another state already carried.
            concurrent_strains: old_rec.concurrent_strains.clone(),
            // New versions: the signed part is rebuilt in the v14 form.
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            // Preserve the NoSQL head across content versions: a write to
            // a KV record must not strip its DbHead.
            db: old_rec.db,
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            binding: old_rec.binding.clone(),
        };
        Ok((uuid, new_rec))
    }

    /// Re-chunk a content stream at a new fragment size (D-2b).
    ///
    /// Triggered from [`Self::stage_write`] when growth crosses a power-of-two
    /// band so `derive_fragsize_exp(new_size)` exceeds the stored `fragsize_exp`.
    /// The whole content stream is re-split at the NEW fragsize, and
    /// re-sealed under a SINGLE fresh causal dot; the old fragments become tail
    /// history.  Cold path (rare, size-band crossing only) — D-5 explicitly allows
    /// history/structural changes to be slower than the read hot path.
    ///
    /// # Crypto safety (why fresh dots make re-chunk safe)
    ///
    /// The frozen-exp model existed specifically to avoid re-sealing an old
    /// fragment index under its old dot (which would reuse a GCM nonce / XTS tweak,
    /// since both derive from `BlockCtx { uuid, frag, version, key_epoch }`).  Here
    /// every re-chunked fragment is sealed under `new_ver = pack_dot(alias,
    /// sync_id)` where `sync_id` is a freshly bumped, strictly-monotone host
    /// counter.  So `(uuid, frag, new_ver, key_epoch)` is a never-before-used
    /// crypto context even for a fragment index that also existed in the old
    /// geometry (its old blocks carry strictly smaller `sync_id`s).  The old
    /// ciphertext travels VERBATIM to the tail (never re-sealed), so no old
    /// `(key, nonce)` pair is ever reused either.
    ///
    /// # In-place-model interaction (D-17)
    ///
    /// A re-chunk changes the fragment COUNT and footprint, so it is NOT an
    /// in-place overwrite: the new fragments allocate fresh at the LiveMid frontier
    /// (normal growth) and every old fragment is copied to the self-describing
    /// EvictionTail as a PURE history record (`inplace_addr = 0` → never a rollback
    /// source, no fsync barrier — the old live slots are not overwritten).  The old
    /// record stays reachable as the new record's `parent`, so a time-machine
    /// checkout of the pre-re-chunk version resolves the old geometry via the
    /// parent chain and reads each old fragment's bytes back from the tail keyed by
    /// `(uuid, OLD frag, OLD version)` — exactly the existing superseded-fragment
    /// path in [`Self::reconstruct_at`].
    ///
    /// # Sparse holes
    ///
    /// A new fragment that nothing was ever written to stays a hole, and only
    /// one window ([`seal::window`]) of new fragments is in memory at a time.
    /// Before, the whole content was
    /// built in memory with zeros for the holes and written out: one byte
    /// into a small file that had been extended to 100 GiB took 100 GiB of both.
    /// If all of them are holes, the last one is sealed, so that the content
    /// version changes with the size ([`Self::extend`]).
    ///
    /// `data` is empty when the size alone changes.
    #[allow(clippy::too_many_arguments)]
    fn stage_rechunk(
        &mut self,
        uuid: Uuid,
        head_addr: BlockAddr,
        old_rec: UnitRecord,
        offset: u64,
        data: &[u8],
        new_size: u64,
        new_exp: u8,
    ) -> Result<(Uuid, UnitRecord)> {
        // On an Altrecord: the Meta MAC and the binding of the v14 form.
        // Every Content fragment is new below, each stamped with
        // its MAC, so the old ones are not read for one.
        let old_rec = self.head_for_write(old_rec, false)?;
        let mut old_sm = old_rec.streams[StreamKind::Content as usize]
            .clone()
            .unwrap_or_else(empty_content_stream);
        let old_exp = old_sm.fragsize_exp;
        let old_fragsize = 1usize << old_exp;
        let old_n = old_sm.frags.len();

        let sync_id = old_sm.vv.bump(self.local_alias)?;
        let new_ver = pack_dot(self.local_alias, sync_id);

        // A re-chunk is a *re-fragmentation of the same logical version*, not a
        // new content version.  An old fragment is preserved as evictable history
        // (D-17) ONLY when it is commit-pinned (a named scope, D-3); a NON-pinned
        // old fragment is FREED instead of copied into the eviction tail.  Copying
        // every re-chunked fragment to the tail was the ~3.2× multi-band-streaming
        // write-amplification (8.2 GiB physical for 2.56 GiB logical → ENOSPC on a
        // tight container); freeing the non-pinned ones brings it to ~1×.
        //
        // The free is DEFERRED: `retire_block` parks the block until the header
        // flip (`publish`) — the still-active old header references it until then,
        // so a failed/crashed commit leaves the old version fully intact.  Pinned
        // fragments (any footprint) keep the exact prior behaviour: evicted to the
        // tail as pure history.
        let old_frags = old_sm.frags.clone();
        let mut retire_blocks: Vec<BlockLoc> = Vec::new();
        for frag in 0..old_n {
            let loc = old_sm.frags[frag].loc;
            if is_hole(loc) {
                continue;
            }
            let old_ver = old_sm.frags[frag].version;
            // Collect + clear the commits pinning this fragment (as stage_write):
            // the old block carries the commit refs into the tail so a pinned
            // history checkout resolves; the NEW geometry pins nothing.
            let pinned_commits = unpin(&mut old_sm, frag);
            if pinned_commits.is_empty() {
                // NON-pinned: free (Option B) — deferred until the header flip.
                retire_blocks.push(loc);
            } else {
                // Commit-pinned: preserve as PURE history (D-17), unchanged.
                // inplace_addr = 0 (never a rollback source; old live slot is
                // not reused); target_commit_seq marks the copy uncommitted
                // until this write's publish lands (see `rebuild_tail`).
                let target_commit_seq = self.header.commit_seq + 1;
                self.evict_block(&uuid, frag as u32, old_ver, loc, old_sm.frag(frag).suite, old_sm.frag(frag).tag.clone(), pinned_commits, 0, target_commit_seq)?;
            }
        }

        // The old blocks still hold their bytes: they are free with the header.
        let new_fragsize = 1u64 << new_exp;
        let new_n = new_size.div_ceil(new_fragsize) as usize;
        let per_new = 1usize << (new_exp - old_exp);
        let data_end = offset + data.len() as u64;
        let sealer = self.sealer(uuid, self.header.content_cipher, new_exp)?;

        let mut frags = vec![FragEntry::hole(sealer.suite); new_n];
        let mut sealed_any = false;
        let per_window = seal::window(new_exp);

        for from in (0..new_n).step_by(per_window) {
            let mut plains = Vec::new();
            for frag in from..new_n.min(from + per_window) {
                let start = frag as u64 * new_fragsize;
                let end = new_size.min(start + new_fragsize);
                let old_range = (frag * per_new).min(old_n)..((frag + 1) * per_new).min(old_n);
                let written = offset < end && data_end > start;
                let last_alone = frag + 1 == new_n && !sealed_any;
                if !written && !last_alone && old_frags[old_range.clone()].iter().all(|f| is_hole(f.loc)) {
                    continue;
                }
                sealed_any = true;
                let mut content = vec![0u8; (end - start) as usize];
                for i in old_range {
                    let f = &old_frags[i];
                    let from = i as u64 * old_fragsize as u64;
                    let replaced = offset <= from && data_end >= new_size.min(from + old_fragsize as u64);
                    if is_hole(f.loc) || replaced {
                        continue;
                    }
                    // Each under its own suite: a record can have several.
                    let old_suite = cipher_of(f.suite)?;
                    let plain = self.read_fragment(old_suite.as_ref(), &uuid, i as u32, f.version, f.loc, &f.tag)?;
                    let logical = if i == old_n - 1 { old_sm.last_frag_length as usize } else { old_fragsize };
                    let at = (i as u64 * old_fragsize as u64 - start) as usize;
                    let len = plain.len().min(logical).min(content.len() - at);
                    content[at..at + len].copy_from_slice(&plain[..len]);
                }
                // The write on top (offset ≤ old size: `stage_write` refuses a gap).
                if written {
                    let (from, to) = (offset.max(start), data_end.min(end));
                    content[(from - start) as usize..(to - start) as usize]
                        .copy_from_slice(&data[(from - offset) as usize..(to - offset) as usize]);
                }
                bump!(BYTES_WRITTEN, content.len());
                bump!(ENCRYPT_CALLS, 1);
                plains.push(seal::Plain { frag, version: new_ver, bytes: content });
            }
            for s in sealer.seal(plains)? {
                // Packed-or-aligned placement (D-2/D-15).
                let loc = self.place_content_fragment(&s.block)?;
                frags[s.frag] = FragEntry { version: new_ver, mac: s.mac, loc, suite: sealer.suite, tag: s.tag };
                self.stamp_fragment(uuid, s.frag as FragIndex);
            }
        }

        // Retire the non-pinned old blocks AFTER the new geometry is placed, so
        // the new fragments land at exactly the addresses the evict-to-tail
        // implementation used (the retired blocks are still allocated during
        // placement — `retire_block` only parks them for release at `publish`).
        for loc in retire_blocks {
            self.alloc.retire_part(loc);
        }

        // Every fragment freshly sealed under the current write suite, or a hole.  Pins
        // are carried forward with cleared bitmaps: the re-chunk changed every
        // fragment ID, so no commit's "unchanged since" claim holds → all bits
        // clear ⇒ pure history walk.
        let new_sm = StreamMeta {
            frags,
            vv: old_sm.vv.clone(),
            fragsize_exp: new_exp,
            last_frag_length: last_frag_length(new_size, new_exp),
            pins: old_sm
                .pins
                .iter()
                .map(|p| CommitBitmap { commit: p.commit, bits: Vec::new() })
                .collect(),
        };
        let new_rec = UnitRecord {
            uuid,
            streams: [Some(new_sm), old_rec.streams[StreamKind::Meta as usize].clone()],
            parent: Some(head_addr),
            concurrent_strains: old_rec.concurrent_strains.clone(),
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            db: old_rec.db,
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            binding: old_rec.binding.clone(),
        };
        Ok((uuid, new_rec))
    }
}
