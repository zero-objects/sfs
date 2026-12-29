//! Transactions, batches and the header commit that publishes them.
//!
//! A failed operation inside a transaction takes back what it did and leaves the
//! rest.

use super::*;

impl Engine {
    /// Run `f` as an **atomic transaction**: every mutation it performs
    /// (`write`, `create_kv_unit`, `remove`, …) is staged under a single header
    /// commit, so the whole batch appears at once or not at all (D-19/D-20).
    ///
    /// Mechanism: individual mutations call `publish()`, which under the
    /// transaction flushes data + CoW catalog nodes but does NOT flip the header
    /// (the same `suppress_commit` batching `commit()` uses); on success a single
    /// `publish()` flips the header, atomically advancing all accumulated
    /// catalog roots.  If `f` returns `Err`, no publish happens — so on the next
    /// open the container reads its pre-transaction committed state (crash-safe
    /// all-or-nothing).  `suppress_commit` is always restored, even on error.
    ///
    /// **Exception: [`Self::write_async`].**  Its WAL record is durable when the
    /// call returns, also inside a transaction, and is not taken back when the
    /// transaction fails.  The data stays pending in the overlay and reaches the
    /// head with the next checkpoint.  Changes that must fail together with the
    /// transaction use [`Self::write`].
    ///
    /// Nesting composes: an inner `transaction` keeps the outer suppression and
    /// only the outermost scope publishes.
    pub fn transaction<F, R>(&mut self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Self) -> Result<R>,
    {
        let prev = self.suppress_commit;
        self.suppress_commit = true;
        // Open a reclaim scope on the OUTERMOST transaction only: between
        // now and the single final commit no header advance happens, so every
        // catalog node the batch supersedes is provably unreferenced by any
        // committed root and can be recycled in place.  Nested transactions
        // inherit the outer floor.  See
        // docs/analysis/2026-07-03-sfs-catalog-cow-reclaim.md.
        let outermost = !prev;
        if outermost {
            self.alloc.begin_reclaim_scope();
        }
        // An inner transaction (also one inside an open write batch) runs
        // against a savepoint: when it fails, exactly what it staged is
        // taken back, and the enclosing scope goes on with what it had
        // staged before.  Before a failed inner
        // transaction left its changes staged, and an enclosing scope that
        // did not pass the error on committed them.  Inside an engine
        // operation the savepoint of that operation covers it.
        let inner = (!outermost && self.op_depth == 0).then(|| {
            self.savepoints += 1;
            self.alloc.op_begin();
            (self.savepoint(), self.op_journal.len())
        });
        let result = f(self);
        if outermost {
            self.alloc.end_reclaim_scope();
        }
        self.suppress_commit = prev;
        if let Some((savepoint, mark)) = inner {
            self.savepoints -= 1;
            return self.end_inner_transaction(result, savepoint, mark);
        }
        match result {
            Ok(value) => {
                // Before a failed final publish returned its error
                // and left the transaction staged: reads saw it and the next
                // publish committed it.
                if !self.suppress_commit {
                    self.publish_or_roll_back()?;
                }
                Ok(value)
            }
            Err(e) => {
                if outermost {
                    // No publish on the error path → the parked old blocks
                    // must stay allocated for the still-live committed state
                    // (D-2b Option B).  Drop the parked list.
                    self.alloc.abort_deferred();
                    // The staged catalogs, records and in-place overwrites
                    // must not reach the next header commit.
                    self.rollback_to_committed()?;
                }
                Err(e)
            }
        }
    }

    /// The staged state as it is now.
    fn savepoint(&self) -> Savepoint {
        Savepoint {
            header: self.header.clone(),
            key_root: self.key_catalog.root(),
            id_root: self.id_catalog.root(),
        }
    }

    /// End an inner transaction ([`Self::transaction`]) that began at
    /// `savepoint` with `mark` entries in the journal.
    fn end_inner_transaction<R>(&mut self, result: Result<R>, savepoint: Savepoint, mark: usize) -> Result<R> {
        let err = match result {
            Ok(value) => {
                self.alloc.op_end();
                if self.savepoints == 0 {
                    self.op_journal.clear();
                }
                return Ok(value);
            }
            Err(e) => e,
        };
        if self.header.commit_seq != savepoint.header.commit_seq {
            // The closure closed the enclosing batch itself (`commit_batch`):
            // what it staged is committed, there is nothing to return to.
            self.alloc.op_end();
            self.op_journal.truncate(mark);
            return Err(Error::Integrity(format!(
                "{err}; the transaction was committed from inside, its changes stay"
            )));
        }
        let journal = self.op_journal.split_off(mark);
        match self.undo_failed_op(savepoint, journal) {
            Ok(()) => Err(err),
            Err(e) => Err(Error::Integrity(format!(
                "{err}; undoing the failed inner transaction failed as well: {e}"
            ))),
        }
    }

    /// Run a public mutating operation so that its failure leaves no partial
    /// state behind.
    ///
    /// Before, an operation that failed after it had placed blocks (e.g.
    /// ENOSPC on a fixed-size container) returned the error and left its
    /// catalog changes, in-place slot overwrites, tail copies and parked frees
    /// in place.  The slot no longer matched the head (GCM failure in the
    /// session), and the next publish of any other operation — `evict`, as
    /// the ENOSPC message advises — made the undo image committed history:
    /// the fragment stayed unreadable after a reopen.
    ///
    /// Only the outermost guarded call acts.  Outside a batch, an operation
    /// that wrote to the backend returns the engine to the committed state
    /// ([`Self::rollback_to_committed`]); one that did not write only gives
    /// back its allocations ([`Allocator::op_abort`]).  Inside a batch or transaction the
    /// other staged operations must stay: the operation runs against a
    /// savepoint (header, catalog roots, allocator log) and a failure returns
    /// to it ([`Self::undo_failed_op`]); a failing transaction then still
    /// rolls back as a whole.
    ///
    /// A container before v14 is lifted first ([`Self::lift`], format
    /// consolidation v14), as an operation of its own under the same rules:
    /// a failed lift leaves the container as it was, and no operation writes
    /// into a container before v14.  A read-only engine is not lifted; its
    /// operation fails at its own first write.
    pub(super) fn guarded<R>(&mut self, f: impl FnOnce(&mut Self) -> Result<R>) -> Result<R> {
        if self.op_depth > 0 {
            return f(self);
        }
        self.lift_if_needed()?;
        self.guarded_op(f)
    }

    /// The outermost guarded operation of [`Self::guarded`] (and of the lift).
    pub(super) fn guarded_op<R>(&mut self, f: impl FnOnce(&mut Self) -> Result<R>) -> Result<R> {
        self.op_depth = 1;
        // The entries before `mark` belong to operations that succeeded
        // inside an open savepoint; without one the journal is empty.
        let mark = self.op_journal.len();
        let writes = self.backend.write_ops();
        self.alloc.op_begin();
        let savepoint = self.suppress_commit.then(|| self.savepoint());
        let result = f(self);
        self.op_depth = 0;
        let err = match result {
            Ok(v) => {
                self.alloc.op_end();
                if self.savepoints == 0 {
                    self.op_journal.clear();
                }
                return Ok(v);
            }
            Err(e) => e,
        };
        let journal = self.op_journal.split_off(mark);
        let undone = match savepoint {
            Some(savepoint) => self.undo_failed_op(savepoint, journal),
            None if self.backend.write_ops() == writes && journal.is_empty() => {
                // Nothing reached the backend, but blocks may have been
                // allocated for it (a tail copy whose write failed).
                self.alloc.op_abort();
                self.dir_times.clear();
                *self.conflicts.lock().unwrap() = None;
                return Err(err);
            }
            None => {
                self.alloc.abort_deferred();
                self.rollback_to_committed()
            }
        };
        match undone {
            Ok(()) => Err(err),
            Err(e) => Err(Error::Integrity(format!(
                "{err}; undoing the failed operation failed as well: {e}"
            ))),
        }
    }

    /// Return to the savepoint of a failed operation inside a batch: header
    /// and catalog roots as before the operation, its tail copies and slot
    /// overwrites taken back ([`Self::repair_failed_op`]), its allocations
    /// freed and its parked frees dropped ([`Allocator::op_abort`]).  The
    /// change set is not part of the savepoint: only `commit` changes it, as
    /// its last step.
    fn undo_failed_op(&mut self, savepoint: Savepoint, journal: Vec<OpEntry>) -> Result<()> {
        self.header = savepoint.header;
        self.key_catalog.rewind(savepoint.key_root);
        self.id_catalog.rewind(savepoint.id_root);
        self.resolve_cache.lock().unwrap().clear();
        self.record_cache.lock().unwrap().clear();
        let repaired = self.repair_failed_op(journal);
        self.alloc.op_abort();
        if repaired.is_err() {
            // A slot of the committed state may hold other bytes, and the next
            // publish would make its undo image history.
            self.backend.give_up();
        }
        repaired
    }

    /// Take back the tail copies and fragment stamps of a failed operation,
    /// newest first, against the head (in memory) after the return to the
    /// savepoint.  An undo image whose version the head names at that slot is
    /// written back; a tail copy of a version the head names is a duplicate
    /// and is released with its magic cleared.
    fn repair_failed_op(&mut self, journal: Vec<OpEntry>) -> Result<()> {
        let mut wrote = false;
        for entry in journal.into_iter().rev() {
            match entry {
                OpEntry::WalCheckpoint { overlay, pending } => {
                    *self.wal_overlay.lock().unwrap() = overlay;
                    self.pending_wal_applied_seq = pending;
                }
                OpEntry::Journaled { uuid, frag } => {
                    self.inplace_undo_journaled.remove(&(uuid, frag));
                }
                OpEntry::DirTime { dir, prev } => {
                    match prev {
                        Some(at) => self.dir_times.insert(dir, at),
                        None => self.dir_times.remove(&dir),
                    };
                }
                OpEntry::Conflict { at, prev, stored } => {
                    if let Some(list) = self.conflicts.lock().unwrap().as_mut() {
                        list.put_back(at, prev.map(|c| *c), stored);
                    }
                }
                OpEntry::Stamp { uuid, frag, prev } => match prev {
                    Some(ts) => {
                        self.fragment_write_timestamps.insert((uuid, frag), ts);
                    }
                    None => {
                        self.fragment_write_timestamps.remove(&(uuid, frag));
                    }
                },
                OpEntry::TailCopy { uuid, frag, version, loc, inplace_addr, shift } => {
                    let loc = BlockLoc { addr: loc.addr + (self.alloc.tail_moved() - shift), len: loc.len };
                    // `loc.len` is the encoded length.  Header: magic(8) |
                    // uuid(16) | frag(4) | length(4) | old_version(8) | ...
                    let mut buf = vec![0u8; loc.len as usize];
                    self.backend.read_at(loc.addr, &mut buf)?;
                    let ours = buf.len() >= crate::alt::tail::HEADER_SIZE_B2
                        && is_evict_magic(&buf)
                        && buf[8..24] == uuid[..]
                        && buf[24..28] == frag.to_le_bytes()
                        && buf[32..40] == version.to_le_bytes();
                    if !ours {
                        // The operation reused the space; its allocation
                        // goes back with `op_abort`.
                        continue;
                    }
                    let head = self.head_content_stream(&uuid)?;
                    let f = frag as usize;
                    if let Some(sm) = &head {
                        if inplace_addr != 0
                            && sm.frags.get(f).is_some_and(|e| e.version == version && e.loc.addr == inplace_addr)
                        {
                            let length = u32::from_le_bytes(buf[28..32].try_into().unwrap()) as usize;
                            let ev = EvictedBlock::decode(&buf, length, alt_suites(self.header.cipher))?;
                            let mut slot = vec![0u8; round_up_block(ev.bytes.len() as u64) as usize];
                            slot[..ev.bytes.len()].copy_from_slice(&ev.bytes);
                            self.backend.write_at(inplace_addr, &slot)?;
                        }
                    }
                    // A copy of a version the head names is a duplicate, one
                    // of a version the operation made is not part of any
                    // state: both go.  The first block gets a non-zero marker
                    // without the magic, not zeros: below the committed
                    // `tail_low` a zero block right under the watermark tells
                    // the open that no uncommitted tail extension exists, and
                    // the undo images of this batch further down were missed
                    // after a crash or a rollback.
                    let mut dead = vec![0u8; BASE_BLOCK as usize];
                    dead[..8].copy_from_slice(&FREED_TAIL_MARK);
                    self.backend.write_at(loc.addr, &dead)?;
                    self.alloc.free(loc);
                    wrote = true;
                }
            }
        }
        if wrote {
            self.backend.flush()?;
        }
        self.resolve_cache.lock().unwrap().clear();
        self.forget_conflicts();
        self.record_cache.lock().unwrap().clear();
        Ok(())
    }

    /// Note that the version of `(uuid, frag)` the last header commit names
    /// is saved in the tail for this batch; inside a guarded operation a new
    /// entry goes to the journal, so a failure takes back exactly what the
    /// operation added (an entry from before must stay: it forbids a second
    /// in-place undo image for the same slot).
    pub(super) fn mark_journaled(&mut self, uuid: Uuid, frag: FragIndex) {
        if self.inplace_undo_journaled.insert((uuid, frag)) && self.op_depth > 0 {
            self.op_journal.push(OpEntry::Journaled { uuid, frag });
        }
    }

    /// Apply the pending asynchronous writes before a synchronous change of
    /// `path`'s content.  The overlay of pending `write_async` data
    /// lies over the head on every read and is written over it by the next
    /// checkpoint, so a later synchronous write under it was lost and a
    /// truncate did not take effect.  `commit`, rotation and re-cipher
    /// checkpoint for the same reason.  Inside an operation (the checkpoint's
    /// own writes) nothing is done.
    pub(super) fn settle_wal_for(&mut self, path: &str) -> Result<()> {
        if self.op_depth > 0 || self.wal_overlay.lock().unwrap().is_empty() {
            return Ok(());
        }
        let Ok(uuid) = self.uuid_for_path(path) else { return Ok(()) };
        let pending = self.wal_overlay.lock().unwrap().contains_key(&uuid);
        if pending {
            self.checkpoint()?;
        }
        Ok(())
    }

    /// Apply all pending asynchronous writes before an operation that
    /// replaces content by unit or raw key (imports, conflict resolution):
    /// the overlay would lie over the new content (as
    /// [`Self::settle_wal_for`]).
    pub(super) fn settle_wal_all(&mut self) -> Result<()> {
        if self.op_depth > 0 || self.wal_overlay.lock().unwrap().is_empty() {
            return Ok(());
        }
        self.checkpoint()
    }

    /// Drop everything staged since the last header commit and continue from
    /// the committed state, as an open after a crash would: header, catalogs,
    /// change set and allocator from disk, the undo images of in-place
    /// overwrites applied (`rebuild_allocator`), the WAL replayed, caches
    /// cleared.  Session settings (local alias, signing key, eviction clock,
    /// capability override, crash seams) stay.
    ///
    /// Before, a failed `transaction` or `commit_batch` only skipped
    /// its own header commit: the staged roots stayed in memory, reads saw
    /// them, and the next publish of any later write committed the aborted
    /// changes.
    ///
    /// When that fails, nothing is written any more ([`Backend::give_up`]).
    pub(super) fn rollback_to_committed(&mut self) -> Result<()> {
        let back = self.return_to_committed();
        if back.is_err() {
            self.backend.give_up();
        }
        back
    }

    fn return_to_committed(&mut self) -> Result<()> {
        self.backend.flush()?;
        let header = ContainerHeader::load(&self.backend, Some(&self.root_key))?;
        self.key_catalog = KeyCatalog::open(header.roots.key_root, header.cipher, &self.root_key);
        self.id_catalog = IdCatalog::open(header.roots.id_root, header.cipher, &self.root_key);
        self.changes = crate::version::changes::ChangeSet::from_header(header.changes_root, header.cipher, &self.root_key);
        // What was free for the committed state still is.
        let free = self.alloc.free_forward_parts();
        let written = self.alloc.last_written();
        self.alloc = Allocator::new(&self.backend);
        self.alloc.number_records_after(written);
        // The key ring the committed header names (a failed lift or re-key
        // staged another one in memory).
        self.key_ring = load_key_ring(&self.backend, &header, &self.root_key)?;
        self.header = header;
        self.suppress_commit = false;
        self.fragment_write_timestamps.clear();
        self.content_dates.clear();
        self.session_date = crate::retention::system_time_utc();
        self.inplace_undo_journaled.clear();
        self.dir_times.clear();
        self.resolve_cache.lock().unwrap().clear();
        *self.conflicts.lock().unwrap() = None;
        *self.record_cache.lock().unwrap() = RecordCache::new(1024);
        let next_seq = self.wal.take().map_or(0, |wal| wal.next_seq);
        self.wal_overlay.lock().unwrap().clear();
        self.pending_wal_applied_seq = None;
        let had_writer_set = self.writer_set.take().is_some();
        self.rebuild_allocator()?;
        self.alloc.adopt_free_parts(free);
        // Not what was taken since: only the records tell.
        self.gaps_found = false;
        if self.header.wal_region_offset != 0 {
            self.replay_wal()?;
            if let Some(wal) = &mut self.wal {
                // Numbers of records that failed are not used again.
                wal.next_seq = wal.next_seq.max(next_seq);
            }
        }
        if had_writer_set {
            self.ensure_writer_set_loaded()?;
        }
        Ok(())
    }

    /// Open an **explicit write batch** (close-batching for the mount).
    ///
    /// Like [`Self::transaction`] but NOT closure-scoped: the batch spans many
    /// separate calls, so the FUSE adapter can open it on the first write after
    /// a commit and close it on `fsync` / a time-or-count window / unmount.
    /// Until [`Self::commit_batch`], mutations stage their data + CoW catalog
    /// nodes and flush nothing and commit no header; reads see the staged state
    /// (the in-memory roots are advanced), a crash reads back the last committed
    /// state.  This is the D-8/§154 "append-only, async publish" behaviour and
    /// the A-option durability model (durable after `fsync`/commit, not after
    /// every `close`).
    ///
    /// Idempotent: opening an already-open batch (or one nested inside a
    /// `transaction`) is a no-op.  Uses the same reclaim scope as `transaction`,
    /// so the O(n) intermediate catalog spines of a big batch are recycled.
    pub fn begin_batch(&mut self) {
        if self.suppress_commit {
            return; // already batching / inside a transaction
        }
        self.suppress_commit = true;
        self.alloc.begin_reclaim_scope();
    }

    /// Commit the open write batch: **ONE** flush + **ONE** header commit for
    /// everything staged since [`Self::begin_batch`].  No-op if no batch is open.
    ///
    /// On error the header is not advanced (the staged data becomes unreachable
    /// garbage, reclaimed on reopen) — all-or-nothing, same as `transaction`.
    pub fn commit_batch(&mut self) -> Result<()> {
        if !self.suppress_commit {
            return Ok(()); // nothing open
        }
        self.alloc.end_reclaim_scope();
        self.suppress_commit = false;
        self.publish_or_roll_back()
    }

    /// Publish the staged state; when the publish fails, drop it and continue
    /// from the committed state, so no later publish commits what was meant
    /// to fail as a whole (a batch or transaction window).
    fn publish_or_roll_back(&mut self) -> Result<()> {
        let Err(e) = self.publish() else { return Ok(()) };
        self.alloc.abort_deferred();
        match self.rollback_to_committed() {
            Ok(()) => Err(e),
            Err(r) => Err(Error::Integrity(format!("{e}; returning to the committed state failed as well: {r}"))),
        }
    }

    /// `true` while a write batch (or transaction) is open.
    #[inline]
    pub fn batch_active(&self) -> bool {
        self.suppress_commit
    }

    /// **Crash-simulation for a reclaim-scoped transaction.**
    ///
    /// Runs `f` exactly like [`Self::transaction`] — opening the catalog reclaim
    /// scope so superseded CoW nodes are freed and reused mid-batch — but
    /// **skips the final [`ContainerHeader::commit`]**, modelling a crash after
    /// all data + CoW catalog nodes are durable but before the header flips.
    ///
    /// Proves the reclamation invariant: because only blocks allocated *within*
    /// the transaction (`addr ≥ floor`) are ever freed, the still-committed OLD
    /// roots (all `< floor`) are never overwritten, so on reopen the container
    /// reads back its exact pre-transaction state.
    #[doc(hidden)]
    pub fn transaction_simulate_crash_before_commit<F, R>(&mut self, f: F) -> Result<R>
    where
        F: FnOnce(&mut Self) -> Result<R>,
    {
        let prev = self.suppress_commit;
        self.suppress_commit = true;
        let outermost = !prev;
        if outermost {
            self.alloc.begin_reclaim_scope();
        }
        let result = f(self);
        if outermost {
            self.alloc.end_reclaim_scope();
        }
        self.suppress_commit = prev;
        // Deliberately NO publish(): the roots are advanced in memory and the
        // data is flushed, but the header is never committed → crash window.
        result
    }

    /// **Full-path crash simulation (crash before the commit).**
    ///
    /// Runs the **entire** [`Self::write`] logic — staging the data blocks, the
    /// eviction copy-out, the new unit record, the copy-on-write `IdCatalog` and
    /// `KeyCatalog` puts (which produce NEW `id_root`/`key_root`), and the single
    /// `flush()` barrier — but **suppresses only the final
    /// [`ContainerHeader::commit`]**.  This models a crash in the precise window
    /// where everything is durable but the new roots have not been published.
    ///
    /// Because the trie is copy-on-write, the mutated catalog leaf lives in a
    /// freshly-allocated block under a NEW root; the still-active OLD header names
    /// the OLD roots, so the new record AND the new catalog nodes are unreachable.
    /// On reopen, `load` returns the old roots and the unit reads its pre-write
    /// content.  (Against the previous in-place trie this would torn-publish: the
    /// unchanged old `id_root` would reach a leaf mutated to point at the
    /// uncommitted record.)
    pub fn write_simulate_crash_before_commit(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.suppress_commit = true;
        let r = self.write(path, offset, data);
        self.suppress_commit = false;
        r
    }

    /// Crash-simulation seam (D-17): run `write` up to and including the fsync'd
    /// tail undo copy of the FIRST in-place overwrite, then abort BEFORE the live
    /// slot is overwritten.  Models the "after step 2, before step 3" crash
    /// window: the live slot still holds the old version and the header is
    /// unchanged, so the tail copy is harmless.  Returns the simulated-crash
    /// `Err` (the caller drops the engine and reopens the file to verify).
    #[doc(hidden)]
    pub fn write_simulate_crash_after_tail_copy(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        self.crash_after_tail_copy = true;
        let r = self.write(path, offset, data);
        self.crash_after_tail_copy = false;
        r
    }

    /// Crash-simulation seam (D-17): run a multi-fragment in-place overwrite up to
    /// and including `k` of the batched in-place slot applies, then abort BEFORE
    /// the header commit.  Models a crash MID in-place-apply-batch: the coalesced
    /// barrier already made every touched fragment's tail undo copy durable, so on
    /// reopen the D-17 undo pass must roll ALL touched fragments — the `k` already
    /// overwritten and the untouched remainder — back to the pre-overwrite version
    /// (the header never advanced).  This is the crash-safety proof that batching
    /// the undo barrier preserves the per-fragment guarantee.  Returns the
    /// simulated-crash `Err`.
    #[doc(hidden)]
    pub fn write_simulate_crash_after_n_inplace(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        k: usize,
    ) -> Result<()> {
        self.crash_after_n_inplace = Some(k);
        let r = self.write(path, offset, data);
        self.crash_after_n_inplace = None;
        r
    }

    /// One flush barrier, then atomic header commit (the publish point, D-20).
    ///
    /// This is the *single* durability barrier of the whole write path: all new
    /// data blocks, the new unit record, and the CoW catalog nodes (which produced
    /// new `key_root`/`id_root`) are made durable by one `flush()`, and only then
    /// is the header committed to publish the new roots.  Until that commit, the
    /// active header still names the OLD roots, so none of the staged bytes are
    /// reachable — a crash here reads back exactly the pre-write state.
    ///
    /// When `self.suppress_commit` is set (crash-simulation seam, tests only) the
    /// flush still runs but the commit is skipped, modelling a crash in that exact
    /// window.
    /// `next` with the fields every header this engine writes must carry
    /// current values for (v14): the format version, the allocator's
    /// forward frontier and the change-set root.  Every
    /// `ContainerHeader::commit` of a live engine goes through this; a header
    /// with a stale frontier would let the next open hand out live blocks.
    ///
    /// Only v14 is written, and the way to it is the lift ([`Self::lift`]):
    /// an engine whose header is before v14 commits no header (`Err`), so no
    /// operation that missed the lift writes a v14 slot without key ring.
    fn stamped(&self, mut next: ContainerHeader) -> Result<ContainerHeader> {
        if !is_v14(&self.header) {
            return Err(Error::Integrity(format!(
                "header commit on a container in format v{} before its lift to v{FORMAT_VERSION}",
                self.header.format_version
            )));
        }
        next.format_version = FORMAT_VERSION;
        next.frontier = self.alloc.forward_frontier();
        next.changes_root = self.changes.header_value();
        Ok(next)
    }

    /// [`Self::stamped`] for a header written outside [`Self::publish`]
    /// (creation variants, writer-set changes, `seal_to_fit`): first records
    /// what the catalogs touched into the change set and makes those nodes
    /// durable, so the header never names catalogs whose changes the change set
    /// does not hold.
    pub(super) fn prepare_header(&mut self, next: ContainerHeader) -> Result<ContainerHeader> {
        if !is_v14(&self.header) {
            return self.stamped(next);
        }
        if self.flush_change_set()? {
            self.backend.flush()?;
        }
        self.stamped(next)
    }

    /// Commit a header outside [`Self::publish`] ([`Self::prepare_header`]):
    /// a Writer-Set or key-ring blob, outside a batch
    /// ([`Self::lift_before_header_commit`]).
    ///
    /// Placing the blob may have moved the top block (eviction tail and WAL
    /// region, `Allocator::grow_for`), so the header names where they are
    /// now, as in [`Self::publish`], and what was parked for this commit is
    /// released.  Before the header kept the old places: the next
    /// open cut the file at the end of the old WAL region, and with it the
    /// blocks placed behind it.
    pub(super) fn commit_header(&mut self, mut next: ContainerHeader) -> Result<()> {
        next.wal_region_offset = self.alloc.wal_reservation_start().unwrap_or(next.wal_region_offset);
        next.tail_low = self.alloc.tail_low();
        let next = self.prepare_header(next)?;
        ContainerHeader::commit(&mut self.backend, &next, Some(&self.root_key))?;
        // The blob the new one takes the place of is named by no header now.
        // Before, each one stayed until `gc` or `defrag`.
        let blobs = |h: &ContainerHeader| [Some(h.key_ring), h.writer_set];
        for (old, new) in blobs(&self.header).into_iter().zip(blobs(&next)) {
            if let Some((addr, len)) = old.filter(|_| old != new).map(decode_blob_loc).filter(|&(addr, len)| addr != 0 && len != 0) {
                self.alloc.retire_block(BlockLoc { addr, len: len as u32 });
            }
        }
        self.header = next;
        self.alloc.publish_deferred();
        self.alloc.number_records_for(self.header.commit_seq + 1);
        Ok(())
    }

    /// Move the catalogs' touched uuids and bindings into the persistent change
    /// set (no-op when nothing was touched).  Returns whether it wrote.  Runs inside its own reclaim scope
    /// so the change-set nodes superseded while recording are reused.
    fn flush_change_set(&mut self) -> Result<bool> {
        if self.header.commit_head == [0u8; 16] {
            // No commit the set could be relative to: the first one reads all
            // there is.  Before, the set held every unit and path until then.
            self.id_catalog.take_touched();
            self.key_catalog.take_touched();
            if self.changes.is_known() {
                self.changes.reset(&self.backend, &mut self.alloc);
                self.changes.mark_unknown();
            }
            return Ok(false);
        }
        if self.id_catalog.touched().is_empty() && self.key_catalog.touched().is_empty() {
            return Ok(false);
        }
        let ids = self.id_catalog.take_touched();
        let paths = self.key_catalog.take_touched();
        let scoped = !self.alloc.in_reclaim_scope();
        if scoped {
            self.alloc.begin_reclaim_scope();
        }
        let res = self.changes.record(
            &mut self.backend,
            &mut self.alloc,
            &ids,
            &paths,
            self.header.cipher,
            &self.root_key,
        );
        if scoped {
            self.alloc.end_reclaim_scope();
        }
        res.map(|()| true)
    }

    pub(super) fn publish(&mut self) -> Result<()> {
        if self.read_only {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "commit: container is opened read-only",
            )));
        }
        if self.suppress_commit {
            // Inside a transaction (or a crash-sim seam): NO barrier and NO
            // commit here.  The single final publish (suppress_commit=false)
            // does ONE flush + ONE header commit for the whole batch.  Flushing
            // per suppressed op turned a 2000-file transaction into 4000 fsyncs
            // (perf/sfs-txn-flush).  Crash-safe: an un-flushed, un-committed
            // write is never reachable from the still-current committed header,
            // so a crash mid-transaction reads back the pre-transaction state
            // exactly (same guarantee as before — the old header never named the
            // new roots regardless of whether the new data was flushed).
            return Ok(());
        }
        if !is_v14(&self.header) {
            // No operation ran on this container before its lift (each one
            // lifts first), so nothing is staged: an empty batch or
            // transaction commits nothing.  Anything else is refused by
            // `stamped` before it writes.
            if self.key_catalog.root() == self.header.roots.key_root
                && self.id_catalog.root() == self.header.roots.id_root
                && self.pending_wal_applied_seq.is_none()
            {
                return Ok(());
            }
            return self.stamped(self.header.clone()).map(|_| ());
        }
        // A real commit may change or reclaim head records (writes, defrag,
        // eviction, recipher).  Drop the whole record cache so no entry can
        // survive across a state change and be validated against a REUSED
        // address (the one case addr-validation alone would miss).  Cheap: this
        // only fires on real commits, and reads between commits keep the cache.
        self.record_cache.lock().unwrap().clear();
        // Each record put into the catalog replaces nodes the one before it
        // wrote: without a scope they are free only after the commit, and 256
        // new directories took 4 MiB more at its end.
        let scoped = !self.alloc.in_reclaim_scope();
        if scoped {
            self.alloc.begin_reclaim_scope();
        }
        let staged = self.stage_conflicts().and_then(|()| self.stage_dir_times());
        if scoped {
            self.alloc.end_reclaim_scope();
        }
        staged?;
        // v13: move the uuids and paths the catalogs touched since the
        // last publish into the change set, before the barrier, so the header
        // below names a change set that is exact for the catalogs it names.
        self.flush_change_set()?;
        // The barrier: make all staged data durable BEFORE the header commit,
        // so the published header never names a block that did not reach disk.
        if let Err(e) = phase!(PUBLISH_FLUSH_NS, self.backend.flush()) {
            // No header flip → the old committed state still references the
            // re-chunk's deferred non-pinned old blocks: they MUST stay allocated
            // (D-2b Option B crash-safety). Drop the list without freeing.
            self.alloc.abort_deferred();
            return Err(e);
        }
        // WAL fields: a pending checkpoint advances `wal_applied_seq`; otherwise
        // carry the current value forward.  `wal_region_offset` is published the
        // moment WAL mode is enabled so it survives a crash before any checkpoint.
        let wal_applied_seq = self
            .pending_wal_applied_seq
            .take()
            .unwrap_or(self.header.wal_applied_seq);
        // Publish the CURRENT WAL region start from the allocator (C-01: it may
        // have been relocated up since enable_wal). This header flip is what makes
        // a relocation durable — a crash before it replays the pre-relocation WAL.
        let wal_region_offset = self
            .alloc
            .wal_reservation_start()
            .unwrap_or(self.header.wal_region_offset);
        let next = ContainerHeader {
            roots: CatalogRoots {
                key_root: self.key_catalog.root(),
                id_root: self.id_catalog.root(),
            },
            commit_seq: self.header.commit_seq + 1,
            wal_applied_seq,
            wal_region_offset,
            // v11 (D-17): stamp the live EvictionTail low watermark so mount is
            // O(1).  In-place overwrites append the superseded block to the tail
            // (lowering `tail_low`); publishing the current value keeps the header
            // authoritative for the tail scan lower bound.
            tail_low: self.alloc.tail_low(),
            ..self.header.clone()
        };
        let next = self.stamped(next)?;
        if let Err(e) = phase!(
            HEADER_COMMIT_NS,
            ContainerHeader::commit(&mut self.backend, &next, Some(&self.root_key))
        ) {
            // Same as the flush leg: the header never flipped, so the old blocks
            // the re-chunk parked stay allocated for the still-live old version.
            self.alloc.abort_deferred();
            return Err(e);
        }
        self.header = next;
        // A real commit closes the transaction: in-place undo images just became
        // committed history, so the next transaction re-journals from scratch.
        self.inplace_undo_journaled.clear();
        // The header flip is durable: the successor state is published and no
        // committed root references the re-chunk's superseded non-pinned old
        // blocks any more — release them to the freelist now (D-2b Option B).
        self.alloc.publish_deferred();
        self.alloc.number_records_for(self.header.commit_seq + 1);
        Ok(())
    }
}
