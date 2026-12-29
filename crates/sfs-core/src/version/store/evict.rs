//! Which old versions the eviction tail keeps ([`Engine::evict`]), by the
//! retention strategy of the container and the commits that pin them.

use super::*;
use crate::retention::ScannedEvictedBlock;

impl Engine {
    /// Write `data` to `path` at byte `offset`, stamping any evicted blocks
    /// with `eviction_timestamp` (UTC seconds) instead of the system clock.
    ///
    /// This is the test-determinism entry point: the production `write` method
    /// uses the system clock via the default `eviction_clock` cell (which holds
    /// `None`, falling back to `system_time_utc()`).  Tests call this method
    /// with a fixed `eviction_timestamp` so all evicted blocks get a known age.
    pub fn write_with_timestamp(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        eviction_timestamp: i64,
    ) -> Result<()> {
        self.settle_wal_for(path)?;
        self.guarded(|e| e.write_with_timestamp_unguarded(path, offset, data, eviction_timestamp))
    }

    fn write_with_timestamp_unguarded(
        &mut self,
        path: &str,
        offset: u64,
        data: &[u8],
        eviction_timestamp: i64,
    ) -> Result<()> {
        *self.eviction_clock.lock().unwrap() = Some(eviction_timestamp);
        let result = self.write(path, offset, data);
        *self.eviction_clock.lock().unwrap() = None;
        result
    }

    /// Whether [`Self::date_content`] was called for the unit at `path`; `true`
    /// where there is none, whose content will be new.
    pub fn content_dated(&self, path: &str) -> Result<bool> {
        match self.uuid_for_path(path) {
            Ok(uuid) => Ok(self.content_dates.contains_key(&uuid)),
            Err(Error::NotFound(_)) => Ok(true),
            Err(e) => Err(e),
        }
    }

    /// The content of `path` that this session has not written was written at
    /// `secs` at the latest; `None`: nobody knows.  Retention goes by it once it
    /// is overwritten.  A record does not say when it was written, but who keeps
    /// times in the metadata knows, until the first change.
    pub fn date_content(&mut self, path: &str, secs: Option<i64>) -> Result<()> {
        let uuid = self.uuid_for_path(path)?;
        let at = secs.map_or(self.session_date, |secs| secs.min(self.session_date));
        self.content_dates.insert(uuid, at);
        Ok(())
    }

    /// Evict blocks from the EvictionTail using the container's configured
    /// `EvictionStrategy` (decoded from `header.params.eviction_code`) and the
    /// given `now_utc` timestamp.
    ///
    /// See `evict_with_strategy` for the full algorithm.
    pub fn evict(&mut self, now_utc: i64) -> Result<EvictReport> {
        let strategy = EvictionStrategy::from_eviction_code(self.header.params.eviction_code);
        self.evict_with_strategy(now_utc, strategy)
    }

    /// Evict blocks from the EvictionTail using the given `strategy` and
    /// `now_utc` timestamp.
    ///
    /// # Algorithm
    ///
    /// 1. Read the headers of the evicted blocks in the EvictionTail region
    ///    `[tail_low, container_len)`.
    /// 2. For each block, compute `age = now_utc - block.timestamp` and decide
    ///    keep/drop per the strategy.  Commit-pinned blocks (`commits` non-empty)
    ///    are NEVER dropped.
    /// 3. Park the dropped blocks (`Allocator::retire_block`): they are free
    ///    once the commit below is durable, not before.
    /// 4. Commit the resulting state atomically via `publish()`.
    /// 5. Erase the dropped blocks and return `EvictReport`.
    ///
    /// Not possible inside a write batch or transaction (`Error::Integrity`).
    ///
    /// The space is free for later versions; [`Self::gc`] also drops the
    /// records that named them and gives the space back to the file system.
    pub fn evict_with_strategy(
        &mut self,
        now_utc: i64,
        strategy: EvictionStrategy,
    ) -> Result<EvictReport> {
        self.evict_with(now_utc, strategy, &HashSet::new(), 0)
    }

    /// [`Self::evict_with_strategy`]; drops the unpinned versions of the units
    /// `released` whatever the strategy says ([`Self::gc`]), and further unpinned
    /// ones, the oldest first, until `at_least` bytes are dropped
    /// ([`Self::make_room`]).
    pub(super) fn evict_with(&mut self, now_utc: i64, strategy: EvictionStrategy, released: &HashSet<Uuid>, at_least: u64) -> Result<EvictReport> {
        self.refuse_in_batch("evict")?;
        // A container before v14 is lifted before the first write (v14).
        self.lift_if_needed()?;
        // Flush any pending WAL writes before touching the eviction tail so that
        // a subsequent checkpoint() sees consistent state (C2 fix).
        self.checkpoint()?;
        self.guarded(|e| e.evict_unguarded(now_utc, strategy, released, at_least))
    }

    /// The blocks of the eviction tail in the parts of it that are in use, from
    /// their headers: what an old version holds is checked when it is read.
    pub(super) fn scan_tail(&self) -> Result<Vec<ScannedEvictedBlock>> {
        let end = self.alloc.wal_reservation_start().unwrap_or(self.backend.len());
        let mut blocks = Vec::new();
        for (from, len) in self.alloc.tail_in_use(end) {
            self.walk_tail(from, from + len, &mut blocks)?;
        }
        Ok(blocks)
    }

    /// The evicted blocks in `[at, end)`, which is in use, so that one begins where
    /// the last one ends.
    fn walk_tail(&self, mut at: u64, end: u64, blocks: &mut Vec<ScannedEvictedBlock>) -> Result<()> {
        let mut head = vec![0u8; BASE_BLOCK as usize];
        while at < end {
            let block = self.read_evicted_head(&mut head, at);
            let next = block.as_ref().map(|b| at + round_up_to_block(b.encoded_len as u64));
            let (Some(block), Some(next)) = (block, next.filter(|&next| next <= end)) else {
                // Damaged: what reads as a block behind it stays.
                blocks.extend(self.scan_tail_blocks(at, end)?);
                break;
            };
            blocks.push(block);
            at = next;
        }
        Ok(())
    }

    /// The evicted block at `at` from its header; `head` is a buffer of a block.
    fn read_evicted_head(&self, head: &mut Vec<u8>, at: BlockAddr) -> Option<ScannedEvictedBlock> {
        head.resize(BASE_BLOCK as usize, 0);
        self.backend.read_at(at, head).ok()?;
        let (length, total) = evict_encoded_len(head)?;
        if total as u64 > self.backend.len() - at {
            return None;
        }
        let len = total - length;
        if len > head.len() {
            // More commits pin it than the first block names.
            head.resize(len, 0);
            self.backend.read_at(at, head).ok()?;
        }
        evicted_head(head, at)
    }

    /// [`Self::scan_tail`] with the content of every block read and checked: a
    /// damaged one is not listed.
    pub(super) fn scan_whole_tail(&self) -> Result<Vec<ScannedEvictedBlock>> {
        let end = self.alloc.wal_reservation_start().unwrap_or(self.backend.len());
        let mut blocks = Vec::new();
        for (from, len) in self.alloc.tail_in_use(end) {
            blocks.extend(self.scan_tail_blocks(from, from + len)?);
        }
        Ok(blocks)
    }

    /// The evicted blocks in `[from, to)` ([`scan_eviction_tail`]).
    pub(super) fn scan_tail_blocks(&self, from: u64, to: u64) -> Result<Vec<ScannedEvictedBlock>> {
        scan_eviction_tail(&self.backend, from, to, alt_suites(self.header.cipher))
    }

    /// Tells the allocator where the blocks of the tail begin, when it has them from
    /// the list of the last session: from one header to the next.  Before anything
    /// that releases some of them.
    pub(super) fn name_tail(&mut self) -> Result<()> {
        let mut blocks = Vec::new();
        for &(from, len) in self.alloc.unnamed_tail() {
            self.walk_tail(from, from + len, &mut blocks)?;
        }
        let blocks: Vec<_> = blocks.iter().map(|b| (b.loc_addr, b.encoded_len)).collect();
        self.alloc.name_tail_blocks(&blocks);
        Ok(())
    }

    /// The evicted blocks in use before `end`, from their headers alone: to drop
    /// one its content is not needed, and a mounted container waits meanwhile.
    ///
    /// The header has to fill the place the allocator knows.  Where it does not,
    /// the place is read as a whole, and a damaged block stays.
    fn tail_heads(&self, end: u64) -> Result<Vec<ScannedEvictedBlock>> {
        let mut blocks = Vec::new();
        let mut head = Vec::new();
        for (addr, next) in self.alloc.tail_slots(end) {
            let block = self.read_evicted_head(&mut head, addr);
            match block.filter(|b| addr + round_up_to_block(b.encoded_len as u64) == next) {
                Some(block) => blocks.push(block),
                None => blocks.extend(self.scan_tail_blocks(addr, next)?),
            }
        }
        Ok(blocks)
    }

    pub(super) fn evict_unguarded(&mut self, now_utc: i64, strategy: EvictionStrategy, released: &HashSet<Uuid>, at_least: u64) -> Result<EvictReport> {
        // C1 fix: cap the scan range at the WAL reservation boundary so we never
        // interpret WAL bytes as eviction-tail blocks.
        let container_len = self
            .alloc
            .wal_reservation_start()
            .unwrap_or_else(|| self.backend.len());

        // 1. The evicted blocks in the tail region.
        self.name_tail()?;
        let scanned_blocks = self.tail_heads(container_len)?;

        let scanned = scanned_blocks.len();

        // 2. Decide which blocks to drop per the active strategy.
        //    `apply_strategy` already refuses to include pinned blocks in the drop
        //    set — commit-pinned blocks survive unconditionally.
        let mut drop_indices = apply_strategy(&scanned_blocks, &strategy, now_utc);
        if !released.is_empty() {
            let of_released = |b: &ScannedEvictedBlock| b.commits.is_empty() && released.contains(&b.uuid);
            drop_indices.extend((0..scanned).filter(|&i| of_released(&scanned_blocks[i])));
            drop_indices.sort_unstable();
            drop_indices.dedup();
        }
        let size = |i: usize| round_up_to_block(u64::from(scanned_blocks[i].encoded_len));
        // What an earlier run dropped and could not erase is free already.
        let mut dropped_bytes: u64 =
            drop_indices.iter().filter(|&&i| self.alloc.is_allocated(scanned_blocks[i].loc_addr)).map(|&i| size(i)).sum();
        if dropped_bytes < at_least {
            let dropped: HashSet<usize> = drop_indices.iter().copied().collect();
            let mut rest: Vec<usize> = (0..scanned)
                .filter(|i| !dropped.contains(i) && scanned_blocks[*i].commits.is_empty())
                .filter(|&i| self.alloc.is_allocated(scanned_blocks[i].loc_addr))
                .collect();
            rest.sort_unstable_by_key(|&i| (scanned_blocks[i].timestamp, scanned_blocks[i].old_version, scanned_blocks[i].loc_addr));
            for i in rest {
                if dropped_bytes >= at_least {
                    break;
                }
                dropped_bytes += size(i);
                drop_indices.push(i);
            }
        }

        // `pinned_kept`: count blocks that are pinned AND would otherwise have
        // been dropped by the strategy (i.e. they survived *solely* due to the
        // pin).  `apply_strategy` skips pinned blocks, so we need to rerun with
        // pins ignored to discover the would-drop set.
        let drop_indices_no_pins =
            apply_strategy_ignoring_pins(&scanned_blocks, &strategy, now_utc);
        let drop_set_no_pins: std::collections::HashSet<usize> =
            drop_indices_no_pins.iter().copied().collect();
        let pinned_kept: usize = scanned_blocks
            .iter()
            .enumerate()
            .filter(|(i, b)| !b.commits.is_empty() && drop_set_no_pins.contains(i))
            .count();

        let mut dropped = 0usize;
        let mut bytes_reclaimed = 0u64;

        // 3. Release the dropped blocks with the commit below.  Until then the
        // committed state names them, and it stays when the commit fails.
        for idx in &drop_indices {
            let b = &scanned_blocks[*idx];
            let loc = BlockLoc {
                addr: b.loc_addr,
                len: b.encoded_len,
            };
            let rounded = round_up_to_block(b.encoded_len as u64).max(
                crate::container::backend::BASE_BLOCK as u64,
            );
            // Count only what the allocator will take back: a block it does
            // not know stays where it is.
            if self.alloc.is_allocated(loc.addr) {
                self.alloc.retire_block(loc);
                bytes_reclaimed += rounded;
            }
            dropped += 1;
        }

        let kept = scanned - dropped;

        // 4. Publish the updated state atomically.
        // Even if nothing was dropped we publish to ensure the header's
        // commit_seq stays monotone.
        self.publish()?;

        // 5. Erase them, so that the next open does not take them for history.
        if !drop_indices.is_empty() {
            let mut dead = vec![0u8; BASE_BLOCK as usize];
            dead[..8].copy_from_slice(&FREED_TAIL_MARK);
            for idx in &drop_indices {
                self.backend.write_at(scanned_blocks[*idx].loc_addr, &dead)?;
            }
        }

        Ok(EvictReport {
            scanned,
            kept,
            dropped,
            bytes_reclaimed,
            pinned_kept,
        })
    }
}
