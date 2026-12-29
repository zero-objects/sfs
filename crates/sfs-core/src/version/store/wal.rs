//! Asynchronous writes ([`Engine::write_async`]): the log they go to, what reads
//! see of them, and the checkpoint that stores them.

use super::*;

/// WAL region reserved size (8 MiB).
pub(super) const WAL_REGION_SIZE: u64 = 8 * 1024 * 1024;

/// The first number of a session is this much above the last one that is known,
/// more than the region has records.  What a crash left behind a torn record
/// then has a lower number than a new one in the place of that record, and the
/// scan ends there.
const SEQ_GAP: u64 = 1 << 20;

/// In-memory WAL overlay: uuid → (WAL sequence number → (logical offset,
/// plaintext)).  Keyed by sequence so writes apply in the order they were
/// made: keyed by offset (before rc.3), a second write at the same offset
/// replaced the first one whole, and an older write at a higher offset was
/// applied over a newer overlapping one — in reads and in the checkpoint.
pub(super) type WalOverlay = HashMap<[u8; 16], BTreeMap<u64, (u64, Vec<u8>)>>;

/// WAL region state (lives in [`Engine`] when WAL mode is active).
///
/// The WAL region START is NOT cached here — it is owned by the allocator
/// (`Allocator::wal_reservation_start`), which is the single source of truth
/// because `grow_for` can relocate the region up under space pressure (C-01).
pub(super) struct WalState {
    /// Next write cursor (bytes from the WAL region start).
    pub(super) write_cursor: u64,
    /// Next WAL sequence number to assign.
    pub(super) next_seq: u64,
    /// Behind the cursor there can be records of the session before.
    pub(super) used_before: bool,
}

/// Apply WAL overlay writes to a partial read result.
///
/// `out` holds the bytes for the read window `[read_offset, read_offset +
/// read_len)`.  Each overlay write that intersects the window overwrites the
/// corresponding bytes; a write extending past the current `out` length grows
/// `out` (zero-padding the gap) so a WAL write past committed EOF is honoured.
fn apply_overlay_to_read(
    out: &mut Vec<u8>,
    writes: &BTreeMap<u64, (u64, Vec<u8>)>,
    read_offset: u64,
    read_len: usize,
) {
    let read_end = read_offset.saturating_add(read_len as u64);
    // Between the committed end and a write past it are zeros; a read that
    // ended there was short before, and looked like the end of the file.
    let len = read_end.min(overlay_end(writes)).saturating_sub(read_offset) as usize;
    if len > out.len() {
        out.resize(len, 0);
    }
    // In write order (sequence), so a later write wins where they overlap.
    for (&write_offset, data) in writes.values().map(|(o, d)| (o, d)) {
        if write_offset >= read_end {
            continue;
        }
        let write_end = write_offset + data.len() as u64;
        if write_end <= read_offset {
            continue;
        }
        let copy_start = read_offset.max(write_offset);
        let copy_end = read_end.min(write_end);
        if copy_start >= copy_end {
            continue;
        }
        let dst_start = (copy_start - read_offset) as usize;
        let src_start = (copy_start - write_offset) as usize;
        let copy_len = (copy_end - copy_start) as usize;
        if dst_start + copy_len > out.len() {
            out.resize(dst_start + copy_len, 0);
        }
        out[dst_start..dst_start + copy_len]
            .copy_from_slice(&data[src_start..src_start + copy_len]);
    }
}

/// Where the last of the WAL overlay `writes` of a unit ends.
pub(super) fn overlay_end(writes: &BTreeMap<u64, (u64, Vec<u8>)>) -> u64 {
    writes.values().map(|(o, d)| o + d.len() as u64).max().unwrap_or(0)
}

/// Apply WAL overlay writes to a full-content read result (`read()` path).
fn apply_overlay_full(out: &mut Vec<u8>, writes: &BTreeMap<u64, (u64, Vec<u8>)>) {
    // In write order (sequence), so a later write wins where they overlap.
    for (&write_offset, data) in writes.values().map(|(o, d)| (o, d)) {
        let write_end = write_offset as usize + data.len();
        if write_end > out.len() {
            out.resize(write_end, 0);
        }
        out[write_offset as usize..write_end].copy_from_slice(data);
    }
}

impl Engine {
    /// Enable WAL mode.
    ///
    /// Extends the container file by `WAL_REGION_SIZE` bytes, or takes them from
    /// the end of a device, records the WAL region start, initializes in-memory
    /// WAL state, and immediately publishes the `wal_region_offset` to the
    /// header so it survives a crash.
    ///
    /// Idempotent: calling again when WAL is already active is a no-op.
    pub fn enable_wal(&mut self) -> Result<()> {
        if self.wal.is_some() {
            self.wal_asked_for = true;
            return Ok(());
        }
        // `write_async` promises durability on return, and a crash replays
        // only the WAL region a committed header names.  Inside a write batch
        // or transaction the publish below is deferred: before rc.3 the
        // call succeeded there and every asynchronous write until the batch
        // commit was lost in a crash.
        if self.suppress_commit {
            return Err(Error::Integrity(
                "enable_wal: not inside a write batch or transaction (the WAL region must be committed first)".into(),
            ));
        }
        // A failed publish returns to the committed state (no WAL).
        self.guarded(|e| e.enable_wal_unguarded())?;
        self.wal_asked_for = true;
        Ok(())
    }

    fn enable_wal_unguarded(&mut self) -> Result<()> {
        let region_start = if self.backend.is_fixed_device() { self.vacate_top()? } else { self.append_region()? };
        // Tell the allocator that [region_start, EOF) is reserved for the WAL.
        // This caps tail_low at region_start so neither grow_for nor eviction-tail
        // allocs can ever overwrite WAL data (C1 fix).
        self.alloc.set_wal_reservation(region_start);
        self.wal = Some(WalState {
            write_cursor: 0,
            next_seq: self.header.wal_applied_seq + 1,
            used_before: false,
        });
        // Publish immediately so wal_region_offset is recorded in the header
        // even if we crash before a checkpoint. On reopen, replay_wal() will
        // find the WAL region and replay any pending records.
        self.publish()
    }

    /// The region for the WAL behind the end of the container.
    fn append_region(&mut self) -> Result<u64> {
        let start = self.backend.len();
        self.backend.grow(start + WAL_REGION_SIZE)?;
        // Its space is taken now: a `write_async` must not fail because the disk
        // filled up since.
        if let Err(e) = self.backend.reserve(start, WAL_REGION_SIZE) {
            let _ = self.backend.shrink(start);
            return Err(e);
        }
        Ok(start)
    }

    /// The region for the WAL at the end of a device, which does not grow: the
    /// old versions there move below the others.
    fn vacate_top(&mut self) -> Result<u64> {
        self.alloc.void_list(&mut self.backend, true)?;
        let block = BASE_BLOCK as u64;
        let end = self.backend.len();
        let start = end.saturating_sub(WAL_REGION_SIZE) / block * block;
        let size = |len: u32| round_up_block(u64::from(len));
        let (mut tail, top): (Vec<_>, Vec<_>) =
            self.tail_blocks()?.iter().map(|b| (b.loc_addr, b.encoded_len)).partition(|&(addr, len)| addr + size(len) <= start);
        // One can begin below the region and reach into it.
        let across = top.iter().map(|b| b.0).find(|&addr| addr < start);
        let mut low = self.alloc.tail_low().min(start);
        // One more block stays zero below the tail.
        let need = top.iter().map(|b| size(b.1)).sum::<u64>() + block;
        if low < self.alloc.live_hwm() + need {
            return Err(Error::Io(std::io::ErrorKind::StorageFull.into()));
        }
        for (addr, len) in top {
            let mut bytes = vec![0u8; size(len) as usize];
            self.backend.read_at(addr, &mut bytes)?;
            low -= size(len);
            self.backend.write_at(low, &bytes)?;
            tail.push((low, len));
        }
        self.backend.zero_block(low - block)?;
        tail.sort_unstable();
        self.alloc.set_tail(low, start, &tail);
        // The old places go once no header names them.
        self.publish()?;
        self.publish()?;
        self.backend.clear(start, end - start)?;
        if let Some(addr) = across {
            // The next open would take it for a block of the tail.
            let mut dead = vec![0u8; BASE_BLOCK as usize];
            dead[..8].copy_from_slice(&FREED_TAIL_MARK);
            self.backend.write_at(addr, &dead)?;
        }
        Ok(start)
    }

    /// Returns `true` if WAL mode is currently active.
    pub fn wal_mode_active(&self) -> bool {
        self.wal.is_some()
    }

    /// Fast WAL write: encrypt `data` and append a WAL record, fsync, update overlay.
    ///
    /// This is the "async" write path: the WAL record is durable after this call
    /// (fsync'd), but the committed Head is not yet updated. Call `checkpoint()`
    /// to apply pending WAL records to the committed Head.
    ///
    /// The durability does not depend on a surrounding [`Self::transaction`] or
    /// write batch: if that fails or is dropped, the write stays.
    ///
    /// # Errors
    ///
    /// - `Integrity` if WAL mode is not enabled (call `enable_wal()` first).
    /// - `Integrity` if `data` is empty.
    /// - `Integrity` if the WAL region is full (call `checkpoint()` first).
    pub fn write_async(&mut self, path: &str, offset: u64, data: &[u8]) -> Result<()> {
        self.write_async_extents(path, &[(offset, data)])
    }

    /// [`Self::write_async`] of several `(offset, data)` of one unit, in this
    /// order and with one sync for all of them.
    ///
    /// # Errors
    ///
    /// As [`Self::write_async`]; none of the writes takes effect then.
    pub fn write_async_extents(&mut self, path: &str, extents: &[(u64, &[u8])]) -> Result<()> {
        if extents.is_empty() || extents.iter().any(|(_, data)| data.is_empty()) {
            return Err(Error::Integrity("write_async: empty data".into()));
        }
        if self.wal.is_none() {
            if !self.wal_asked_for {
                return Err(Error::Integrity(
                    "write_async: WAL mode not enabled; call enable_wal() first".into(),
                ));
            }
            // A `gc` that failed ended it.
            self.enable_wal()?;
        }
        for (offset, data) in extents {
            check_unit_size(offset.saturating_add(data.len() as u64))?;
        }
        // A container before v14 is lifted before the first write (v14).
        self.lift_if_needed()?;

        let uuid = self.uuid_for_path(path)?;
        let first_seq = self.wal.as_ref().expect("checked above").next_seq;

        // Encrypt the payload under the WAL context: (uuid, frag=u32::MAX, version=seq).
        // frag=u32::MAX is the WAL sentinel — never used by real fragments.
        // The record names the suite; `seq` repeats after a crash, so GCM seals
        // under the suite with the random nonce here as well.
        let (suite_id, suite, _) = self.write_cipher_suite()?;
        let mut encoded = Vec::new();
        for (seq, &(offset, data)) in (first_seq..).zip(extents) {
            let ctx = crate::crypto::BlockCtx {
                uuid,
                frag: u32::MAX,
                version: seq,
                key_epoch: self.header.key_epoch,
            };
            // Satisfy the SUITE minimum (XTS=16; GCM/NONE=0 → no-op) by padding the
            // payload with trailing zeros.  `plaintext_len` below records the LOGICAL
            // (unpadded) length so `replay_wal` truncates the padding on the way back.
            let mut plain = std::borrow::Cow::Borrowed(data);
            if data.len() < suite.min_plaintext_len() {
                plain.to_mut().resize(suite.min_plaintext_len(), 0u8);
            }
            let ciphertext = suite.seal(&self.root_key, &ctx, &plain)?;
            encoded.extend_from_slice(&crate::wal::encode_wal_record(&crate::wal::WalRecord {
                seq,
                uuid,
                logical_offset: offset,
                plaintext_len: data.len() as u32,
                suite: Some(suite_id),
                ciphertext,
            }));
        }
        drop(suite);

        let cursor = |e: &Self| e.wal.as_ref().map_or(0, |w| w.write_cursor);
        if cursor(self) + encoded.len() as u64 > WAL_REGION_SIZE {
            // I1: auto-checkpoint when WAL region is full instead of hard-erroring.
            // After a successful checkpoint the WAL cursor resets to 0.
            self.checkpoint()?;
            if cursor(self) + encoded.len() as u64 > WAL_REGION_SIZE {
                // Inside a batch or transaction the checkpoint is not
                // committed and the records stay needed: the cursor stays.
                let msg = if self.suppress_commit {
                    "write_async: the WAL region is full inside a write batch or transaction; commit it first"
                } else {
                    "write_async: WAL record too large for WAL region"
                };
                return Err(Error::Integrity(msg.into()));
            }
        }
        // Read the WAL region start from the ALLOCATOR (single source of truth):
        // grow_for may have relocated the WAL up since enable_wal (C-01), and a
        // cached start would place the records inside live data.
        let region_start = self
            .alloc
            .wal_reservation_start()
            .expect("write_async: WAL reservation active");

        // Fsync inside: this is the WAL durability guarantee — the records are on
        // disk before we return. No commit needed for WAL records themselves.
        self.append_wal_records(region_start, cursor(self), &encoded, extents.len() as u64)?;
        if let Some(wal) = &mut self.wal {
            wal.write_cursor += encoded.len() as u64;
        }

        // Update in-memory overlay so reads see the new data immediately.
        let mut overlay = self.wal_overlay.lock().unwrap();
        let writes = overlay.entry(uuid).or_default();
        writes.extend((first_seq..).zip(extents.iter().map(|&(offset, data)| (offset, data.to_vec()))));
        Ok(())
    }

    /// The bytes the WAL still takes before a `write_async` stores what is in it;
    /// each write needs [`Self::ASYNC_WRITE_COST`] beside its data.
    pub fn async_room(&self) -> u64 {
        self.wal.as_ref().map_or(0, |wal| WAL_REGION_SIZE - wal.write_cursor)
    }

    /// What a write needs in the WAL beside its data, at most.
    pub const ASYNC_WRITE_COST: u64 = 128;

    /// The units with asynchronous writes that no checkpoint stored yet, also
    /// those a crashed session left.
    pub fn pending_async_units(&self) -> Vec<Uuid> {
        self.wal_overlay.lock().unwrap().keys().copied().collect()
    }

    /// `stored`, the length of the content of `uuid` as its record says, with
    /// the writes that wait in the WAL.
    pub fn len_with_async(&self, uuid: &Uuid, stored: u64) -> u64 {
        self.wal_overlay.lock().unwrap().get(uuid).map_or(0, overlay_end).max(stored)
    }

    /// Checkpoint: apply all pending WAL records to the committed Head in one
    /// atomic publish.
    pub fn checkpoint(&mut self) -> Result<()> {
        // Nothing to apply: no operation, so no lift of a container before
        // v14 either (a server checkpoints on a timer).
        if self.wal_overlay.lock().unwrap().is_empty() && self.wal.is_none() {
            return Ok(());
        }
        self.guarded(|e| e.checkpoint_inner())
    }

    /// Like `checkpoint()` but suppresses the final publish.
    ///
    /// Used in crash tests to simulate a crash between "all writes flushed" and
    /// "header commit (wal_applied_seq advanced)". After this call, the WAL
    /// records are still on disk and replay will restore the writes on reopen.
    pub fn checkpoint_simulate_crash_before_publish(&mut self) -> Result<()> {
        let old_suppress = self.suppress_commit;
        self.suppress_commit = true;
        let result = self.checkpoint_inner();
        self.suppress_commit = old_suppress;
        // C3 fix: checkpoint_inner sets pending_wal_applied_seq before calling
        // publish(), but publish() skips its .take() when suppress_commit is true,
        // leaving the value stale.  Clear it now so the NEXT real publish() does
        // not advance wal_applied_seq past records that were never committed.
        self.pending_wal_applied_seq = None;
        result
    }

    /// Shared checkpoint implementation.
    fn checkpoint_inner(&mut self) -> Result<()> {
        // Where each unit's pending writes lie.  Drop the borrow before calling
        // write().
        let mut pending: Vec<(Uuid, Vec<(u64, u64)>)> = {
            let overlay = self.wal_overlay.lock().unwrap();
            let ranges = |writes: &BTreeMap<u64, (u64, Vec<u8>)>| writes.values().map(|(o, d)| (*o, o + d.len() as u64)).collect();
            overlay.iter().map(|(uuid, writes)| (*uuid, ranges(writes))).collect()
        };
        pending.sort_unstable();

        if pending.is_empty() && self.wal.is_none() {
            return Ok(());
        }

        // Get the max seq from WAL state.
        let max_seq = if let Some(ref w) = self.wal {
            if w.next_seq > 1 {
                w.next_seq - 1
            } else {
                self.header.wal_applied_seq
            }
        } else {
            self.header.wal_applied_seq
        };

        // Suppress individual publishes during the apply loop.
        let old_suppress = self.suppress_commit;
        self.suppress_commit = true;

        for (uuid, ranges) in pending {
            let applied = match self.path_of_pending(&uuid) {
                // Unit may have been removed after write_async — skip.
                Ok(None) => Ok(()),
                Ok(Some(path)) => self.store_overlay(&uuid, &path, ranges),
                Err(e) => Err(e),
            };
            if let Err(e) = applied {
                self.suppress_commit = old_suppress;
                return Err(e);
            }
        }

        // Set pending_wal_applied_seq for the ONE final publish.
        let prev_pending = self.pending_wal_applied_seq;
        self.pending_wal_applied_seq = Some(max_seq);

        // Restore suppress_commit and do ONE publish.
        self.suppress_commit = old_suppress;
        self.publish()?;

        // Clear the overlay (its writes are in the head now).  The WAL cursor
        // restarts only when the header that advances `wal_applied_seq` was
        // committed: inside a batch the publish above is deferred, the
        // records stay needed until the batch commits, and a cursor reset let
        // the next `write_async` overwrite them; a crash before the batch
        // commit then lost an acknowledged asynchronous write.
        let applied = std::mem::take(&mut *self.wal_overlay.lock().unwrap());
        if self.suppress_commit && self.op_depth > 0 {
            self.op_journal.push(OpEntry::WalCheckpoint { overlay: applied, pending: prev_pending });
        }
        if !self.suppress_commit {
            if let Some(ref mut w) = self.wal {
                w.write_cursor = 0;
            }
        }

        Ok(())
    }

    /// A path under which the pending writes of `uuid` can be stored: one of
    /// its names, or the key of a removed unit that is still there.
    fn path_of_pending(&self, uuid: &Uuid) -> Result<Option<String>> {
        if let Some(path) = self.path_of_unit(uuid)? {
            return Ok(Some(path));
        }
        let removed = removed_key(uuid);
        if self.cat_get_path(removed.as_bytes())?.as_ref() == Some(uuid) {
            return Ok(Some(removed));
        }
        // A unit whose record does not tell its names.
        let named = self.cat_scan_paths(&[])?.into_iter().find(|(_, u)| u == uuid);
        Ok(named.and_then(|(key, _)| String::from_utf8(key).ok()))
    }

    /// Writes what the overlay holds of `uuid` in `ranges` to its content, each
    /// fragment once: writes that meet in one go together, with what lies
    /// between them.  Before, every write stored its fragments again, for a
    /// large file up to 4 MiB each.
    fn store_overlay(&mut self, uuid: &Uuid, path: &str, mut ranges: Vec<(u64, u64)>) -> Result<()> {
        /// Length from which on ranges are no longer joined.
        const JOIN_MAX: u64 = 16 << 20;
        let head = self.head_content_stream(uuid)?;
        let exp = head.as_ref().filter(|sm| !sm.frags.is_empty()).map_or(0, |sm| sm.fragsize_exp);
        ranges.sort_unstable();
        let mut joined: Vec<(u64, u64)> = Vec::new();
        for (start, end) in ranges {
            match joined.last_mut() {
                Some(last) if start <= last.1 || ((last.1 - 1) >> exp == start >> exp && last.1 - last.0 < JOIN_MAX) => {
                    last.1 = last.1.max(end);
                }
                _ => joined.push((start, end)),
            }
        }
        for (start, end) in joined {
            // A write past the end lands after a zero gap, as reads show
            // it (`apply_overlay_full`).  It happens when a write batch
            // extended the unit, a `write_async` went past the old end
            // and the batch commit failed: the asynchronous write outlives
            // the dropped batch.  Before, `write` refused the
            // gap and every checkpoint failed from then on.
            let size = self.head_content_stream(uuid)?.map_or(0, |sm| stream_byte_len(&sm));
            if start > size {
                self.extend(path, start)?;
            }
            // Reads see the writes in the order they were made.
            let data = self.read_at(path, start, (end - start) as usize)?;
            if data.len() as u64 != end - start {
                return Err(Error::Integrity(format!("checkpoint: {path}: {} of {} bytes at {start} read", data.len(), end - start)));
            }
            self.write(path, start, &data)?;
        }
        Ok(())
    }

    /// Ends WAL mode: stores what waits in the WAL and gives its region back.
    /// No-op without one.
    ///
    /// While there is a region, the container keeps its length and nothing can
    /// be moved to make room ([`Self::make_room`]).
    ///
    /// # Errors
    ///
    /// Inside a write batch or transaction.
    pub fn disable_wal(&mut self) -> Result<()> {
        self.end_wal()?;
        self.wal_asked_for = false;
        Ok(())
    }

    pub(super) fn end_wal(&mut self) -> Result<()> {
        if self.wal.is_none() {
            return Ok(());
        }
        self.refuse_in_batch("disable_wal")?;
        self.checkpoint()?;
        let start = self.guarded(|e| {
            // Both header slots name the records as stored before they go.
            e.publish()?;
            let start = e.alloc.wal_reservation_start().unwrap_or(e.header.wal_region_offset);
            // Behind the eviction tail only zeros may follow.
            e.backend.clear(start, WAL_REGION_SIZE.min(e.backend.len().saturating_sub(start)))?;
            e.wal = None;
            e.alloc.end_wal_reservation();
            e.header.wal_region_offset = 0;
            e.publish()?;
            e.publish()?;
            if e.backend.is_fixed_device() {
                e.alloc.free_tail_end(start, e.backend.len());
            }
            Ok(start)
        })?;
        if !self.backend.is_fixed_device() && start < self.backend.len() {
            self.backend.shrink(start)?;
            self.backend.flush()?;
        }
        Ok(())
    }

    /// Write encoded WAL records, `count` in number, at `cursor` and make them
    /// durable.
    ///
    /// When the WAL moved since the last header commit (`grow_for` inside a
    /// write batch, C-01), the committed header still names the old region,
    /// and a crash replays that one: the record goes there as well.  The old
    /// region stays reserved until the next header commit (`protected_top`)
    /// and holds the same records up to the cursor, since the move copied
    /// it.  Before rc.3 the record went only to the new region, and a
    /// crash before the batch commit lost an acknowledged write.
    ///
    /// After an error the records are in neither region.  Their sequence numbers
    /// are used up either way: the next record is sealed under another nonce.
    fn append_wal_records(&mut self, region_start: u64, cursor: u64, encoded: &[u8], count: u64) -> Result<()> {
        if let Some(wal) = &mut self.wal {
            wal.next_seq += count;
        }
        let committed = self.header.wal_region_offset;
        let mirror = committed != 0 && committed != region_start;
        if mirror {
            let protected = self
                .alloc
                .protected_top()
                .is_some_and(|(lo, hi)| lo <= committed && committed + WAL_REGION_SIZE <= hi);
            if !protected {
                return Err(Error::Integrity(format!(
                    "write_async: the committed WAL region at {committed:#x} is not reserved"
                )));
            }
        }
        let regions = [Some(region_start), mirror.then_some(committed)];
        // What a crash left behind a torn record goes before the first record of
        // this session: when the next one crashed as well, both have the same
        // numbers.
        if self.wal.as_ref().is_some_and(|wal| wal.used_before) {
            let zeros = vec![0u8; WAL_REGION_SIZE.saturating_sub(cursor) as usize];
            for region in regions.into_iter().flatten() {
                self.backend.write_at(region + cursor, &zeros)?;
            }
            self.backend.flush()?;
            if let Some(wal) = &mut self.wal {
                wal.used_before = false;
            }
        }
        let mut write = |bytes: &[u8]| -> Result<()> {
            for region in regions.into_iter().flatten() {
                self.backend.write_at(region + cursor, bytes)?;
            }
            self.backend.flush()
        };
        let Err(e) = write(encoded) else { return Ok(()) };
        // The write fails as a whole.  A record that stays, in either region,
        // would be replayed by the next open or rollback, and the write that
        // was reported as failed would take effect.
        write(&vec![0u8; encoded.len()]).map_err(|back| {
            Error::Integrity(format!(
                "write_async: {e}; taking the WAL record back failed as well ({back}): \
                 the write may take effect with the next open"
            ))
        })?;
        Err(e)
    }

    /// Replay WAL records from the WAL region after a crash.
    ///
    /// Called from `open()` when `header.wal_region_offset != 0`. Scans the WAL
    /// region for records with seq > wal_applied_seq, decrypts them, and inserts
    /// them into the in-memory overlay. A torn trailing record is silently discarded.
    pub(super) fn replay_wal(&mut self) -> Result<()> {
        let region_start = self.header.wal_region_offset;
        let min_seq = self.header.wal_applied_seq;

        let (records, records_end) = crate::wal::scan_wal_region(
            &self.backend,
            region_start,
            WAL_REGION_SIZE,
            min_seq,
        )?;

        if records.is_empty() {
            // WAL region exists but no records to replay — set up WAL state so
            // enable_wal() idempotency works correctly on reopen.
            self.wal = Some(WalState {
                write_cursor: 0,
                next_seq: min_seq + 1 + SEQ_GAP,
                used_before: true,
            });
            return Ok(());
        }

        // Decrypt each record and insert into the overlay.
        let mut max_seq = min_seq;

        {
            let mut overlay = self.wal_overlay.lock().unwrap();
            for rec in &records {
                let ctx = crate::crypto::BlockCtx {
                    uuid: rec.uuid,
                    frag: u32::MAX,
                    version: rec.seq,
                    key_epoch: self.header.key_epoch,
                };
                let mut plaintext = cipher_of(rec.suite.unwrap_or(self.header.content_cipher))?
                    .open(&self.root_key, &ctx, &rec.ciphertext)
                    .map_err(|e| {
                        Error::Integrity(format!("WAL replay: decrypt failed: {e}"))
                    })?;

                // Strip any suite-minimum padding (XTS pads sub-16-byte payloads)
                // back to the LOGICAL length recorded at write time.
                plaintext.truncate(rec.plaintext_len as usize);

                overlay
                    .entry(rec.uuid)
                    .or_default()
                    .insert(rec.seq, (rec.logical_offset, plaintext));

                if rec.seq > max_seq {
                    max_seq = rec.seq;
                }
            }
        }

        // The next record goes after the last one still to replay.
        let write_cursor = records_end;

        self.wal = Some(WalState {
            write_cursor,
            next_seq: max_seq + 1 + SEQ_GAP,
            used_before: true,
        });

        Ok(())
    }

    /// Apply the WAL overlay for `uuid` to a partial read result `out` covering
    /// the byte range `[read_offset, read_offset + read_len)`.  No-op if there
    /// is no overlay for this uuid.
    pub(super) fn apply_wal_overlay_partial(
        &self,
        uuid: &Uuid,
        out: &mut Vec<u8>,
        read_offset: u64,
        read_len: usize,
    ) {
        let overlay = self.wal_overlay.lock().unwrap();
        if let Some(writes) = overlay.get(uuid) {
            apply_overlay_to_read(out, writes, read_offset, read_len);
        }
    }

    /// Apply the WAL overlay for `uuid` to a full-content read result `out`.
    /// No-op if there is no overlay for this uuid.
    pub(super) fn apply_wal_overlay_full(&self, uuid: &Uuid, out: &mut Vec<u8>) -> Result<()> {
        let overlay = self.wal_overlay.lock().unwrap();
        if let Some(writes) = overlay.get(uuid) {
            grow_buffer(out, overlay_end(writes))?;
            apply_overlay_full(out, writes);
        }
        Ok(())
    }
}
