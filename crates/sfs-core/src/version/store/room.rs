//! Room in a full container ([`Engine::make_room`]).
//!
//! A removed file keeps its content, and an overwritten one its old versions,
//! for as long as the retention strategy says.  Where nothing can grow (a
//! device, a disk without space) that ends when somebody needs the room:
//! blocks nothing names first, then the content of removed units, the one
//! removed first in front, then old versions, the oldest in front.  What a
//! commit pins stays, and under KeepAll everything does.  The kernel driver
//! follows the same order.
//!
//! Old versions lie at the end of the container, new data in front of them and
//! in the gaps.  Where only gaps are left, a version a commit pins has no place
//! to go, and where only small ones are, neither has a large fragment: then
//! content moves down into the gaps ([`RoomOptions::in_one_piece`]).

use super::gc::{keep_removed, Kept, Moves};
use super::*;
use crate::retention::ScannedEvictedBlock;

/// Options of [`Engine::make_room`].
#[derive(Debug, Clone, Default)]
pub struct RoomOptions {
    /// Removed units somebody still reads (files that are open): their content
    /// stays.
    pub in_use: HashSet<Uuid>,
    /// Drop old versions as well when the content of removed units is not
    /// enough.
    pub old_versions: bool,
    /// Strategy instead of the one the container is configured with.
    pub strategy: Option<EvictionStrategy>,
    /// Bytes wanted in one piece: content at the end moves into the gaps until
    /// there is that much room behind it.
    pub in_one_piece: u64,
}

/// What [`Engine::make_room`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RoomReport {
    /// Bytes new data can take that it could not take before.
    pub gained: u64,
    /// Removed units whose content was released.
    pub units_released: usize,
    /// Old versions dropped.
    pub versions_dropped: usize,
}

/// The content of a removed unit.
struct RemovedContent {
    /// When the unit was removed: Unix seconds and nanoseconds.
    at: (i64, u32),
    uuid: Uuid,
    head: BlockAddr,
    /// What comes back.
    bytes: u64,
    /// The blocks of its own.
    blocks: Vec<BlockLoc>,
    /// Whether a fragment shares its block with others.
    packed: bool,
}

/// The largest block the engine needs for itself: a catalog node.
pub const NODE: u64 = 2 * BASE_BLOCK as u64;

pub(super) fn is_full(e: &Error) -> bool {
    matches!(e, Error::Io(e) if e.kind() == std::io::ErrorKind::StorageFull)
}

impl Engine {
    /// Bytes new data can take without the container growing, stored in pieces
    /// of `piece` bytes.  A catalog node takes [`NODE`] in one piece.
    pub fn room(&self, piece: u64) -> u64 {
        let in_pieces = |bytes: u64| bytes - bytes % piece;
        let gaps: u64 = self.alloc.free_forward_extents().iter().map(|e| in_pieces(e.1)).sum();
        gaps + in_pieces(self.alloc.tail_low().saturating_sub(self.alloc.live_hwm()))
    }

    /// Number of units, with directories, commits and removed ones.  Reads the
    /// id catalog.
    pub fn unit_count(&self) -> Result<u64> {
        Ok(self.cat_scan_all()?.len() as u64)
    }

    /// Frees blocks inside the container until new data can take `gain` bytes
    /// more than now, in the order the module describes; less when
    /// there is not that much.
    ///
    /// Content of units removed longer ago than the strategy keeps it goes in
    /// any case.  `now_utc` is the current time in Unix seconds.  Holds the
    /// engine for the whole run; the first one of a session reads every
    /// record.
    ///
    /// # Errors
    ///
    /// Inside a write batch or transaction, on a read-only engine, and on any
    /// record that does not read.  That there is too little is no error: see
    /// [`RoomReport::gained`].
    pub fn make_room(&mut self, now_utc: i64, gain: u64, options: &RoomOptions) -> Result<RoomReport> {
        self.refuse_in_batch("make_room")?;
        self.refuse_read_only("make_room")?;
        self.lift_if_needed()?;
        // What waits in the WAL stays there when there is no room for it yet.
        let waits = match self.checkpoint() {
            Err(e) if is_full(&e) => true,
            r => r.map(|()| false)?,
        };
        let before = self.room(NODE);
        let short = |e: &Self| before.saturating_add(gain).saturating_sub(e.room(NODE));
        let mut report = RoomReport::default();
        // A session that crashed left blocks nobody knows to be free.
        if !self.gaps_found {
            self.free_unreachable()?;
        }
        let configured = || EvictionStrategy::from_eviction_code(self.header.params.eviction_code);
        let strategy = options.strategy.clone().unwrap_or_else(configured);
        if let Some(keep) = keep_removed(&strategy).filter(|_| short(self) > 0) {
            let gain = short(self);
            let full = match self.release_removed(now_utc, keep, gain, &options.in_use, &mut report) {
                Err(e) if is_full(&e) => true,
                r => r.map(|()| false)?,
            };
            if options.old_versions {
                let mut more = short(self);
                while more > 0 {
                    let evicted = self.evict_with(now_utc, strategy.clone(), &HashSet::new(), more)?;
                    self.raise_tail(short(self))?;
                    report.versions_dropped += evicted.dropped;
                    if evicted.dropped == 0 {
                        break;
                    }
                    // What was dropped can lie between versions that stay.
                    more = if short(self) > 0 { short(self).max(2 * evicted.bytes_reclaimed) } else { 0 };
                }
            }
            // There was no room for a single new record; now there may be.
            if full && short(self) > 0 {
                match self.release_removed(now_utc, keep, short(self), &options.in_use, &mut report) {
                    Err(e) if is_full(&e) => {}
                    r => r?,
                }
            }
        }
        self.lower_frontier(options.in_one_piece.max(short(self)))?;
        if waits {
            self.checkpoint()?;
        }
        report.gained = self.room(NODE).saturating_sub(before);
        Ok(report)
    }

    /// Moves what lies at the end of the forward region into the gaps below it,
    /// until about `bytes` are free between it and the eviction tail.
    fn lower_frontier(&mut self, bytes: u64) -> Result<()> {
        let short = |e: &Self| e.alloc.tail_low().saturating_sub(e.alloc.live_hwm()) < bytes;
        if !short(self) || self.alloc.wal_reservation_start().is_some() {
            return Ok(());
        }
        let live = self.free_unreachable()?;
        let Some(limit) = self.compaction_limit(&live).filter(|_| short(self)) else { return Ok(()) };
        // Some more: the records and nodes that change with it need room too.
        let wanted = self.alloc.tail_low().saturating_sub(bytes.saturating_add(bytes / 8 + (1 << 20)));
        let limit = limit.max(round_up_to_block(wanted));
        let (commits, _) = self.unnamed_units()?;
        let mut kept = Kept { named: self.named_by_commits(&commits)?, tail: self.tail_versions()?, dead: Vec::new() };
        match self.move_all(&mut kept, &Moves::down(limit), &mut GcReport::default()) {
            Err(e) if is_full(&e) => self.free_unreachable()?,
            r => r?,
        };
        self.publish()?;
        self.erase(&kept.dead)
    }

    /// Releases the content of the units removed at least `keep` seconds ago,
    /// and of further ones until `gain` bytes come back.
    fn release_removed(&mut self, now_utc: i64, keep: i64, gain: u64, in_use: &HashSet<Uuid>, report: &mut RoomReport) -> Result<()> {
        let (commits, removed) = self.unnamed_units()?;
        let mut go = self.removed_content(now_utc, &removed, in_use)?;
        let mut bytes = 0;
        let stays = go.iter().position(|u| {
            let goes = now_utc.saturating_sub(u.at.0) >= keep || bytes < gain;
            bytes += u.bytes;
            !goes
        });
        go.truncate(stays.unwrap_or(go.len()));
        if go.is_empty() {
            return Ok(());
        }
        let released: HashSet<Uuid> = go.iter().map(|u| u.uuid).collect();
        let evicted = self.evict_with(now_utc, EvictionStrategy::KeepAll, &released, 0)?;
        let mut kept = Kept { named: self.named_by_commits(&commits)?, tail: self.tail_versions()?, dead: Vec::new() };
        let mut done = GcReport::default();
        let heads: Vec<(Uuid, BlockAddr)> = go.iter().map(|u| (u.uuid, u.head)).collect();
        let rewritten = self.rewrite_units(&heads, &mut kept, &released, &Moves::none(), &mut done);
        report.units_released += done.units_released;
        if rewritten.is_err() || go.iter().any(|u| u.packed) {
            // Which blocks are free now only the records tell.
            self.free_unreachable()?;
        } else {
            go.iter().flat_map(|u| &u.blocks).for_each(|&loc| self.alloc.retire_block(loc));
        }
        // Both header slots name the state without what was released.
        self.publish()?;
        self.erase(&kept.dead)?;
        if evicted.dropped > 0 {
            self.raise_tail(gain)?;
        }
        rewritten
    }

    /// The units of `removed` that still hold content no commit pins, the one
    /// removed first in front.  One without a time counts from now.
    fn removed_content(&self, now_utc: i64, removed: &[(Uuid, BlockAddr)], in_use: &HashSet<Uuid>) -> Result<Vec<RemovedContent>> {
        let block = BASE_BLOCK as u64;
        let mut out = Vec::new();
        for &(uuid, head) in removed.iter().filter(|u| !in_use.contains(&u.0)) {
            let rec = self.read_head_record(head)?;
            if !rec.concurrent_strains.is_empty() {
                continue;
            }
            let at = rec.entries_changed.unwrap_or((now_utc, 0));
            let mut unit = RemovedContent { at, uuid, head, bytes: 0, blocks: Vec::new(), packed: false };
            if let Some(sm) = &rec.streams[StreamKind::Content as usize] {
                let pinned = |f: usize| sm.pins.iter().any(|p| bitmap_get_bit(&p.bits, f));
                for (_, frag) in sm.frags.iter().enumerate().filter(|&(f, e)| !is_hole(e.loc) && !pinned(f)) {
                    if u64::from(frag.loc.len) < block {
                        unit.packed = true;
                        unit.bytes += u64::from(frag.loc.len);
                    } else {
                        unit.blocks.push(frag.loc);
                        unit.bytes += round_up_to_block(u64::from(frag.loc.len));
                    }
                }
            }
            if unit.bytes > 0 {
                out.push(unit);
            }
        }
        out.sort_unstable_by_key(|u| (u.at, u.uuid));
        Ok(out)
    }

    /// Gives the room of dropped versions to new data, up to `gain` bytes: the
    /// lowest blocks of the eviction tail move into the gaps above them, and
    /// its lower bound rises.  Before, such a gap took only other old versions:
    /// a device full of history had no room for a new file.
    ///
    /// The caller has published: nothing is staged that would allocate before
    /// the header commit below.
    pub(super) fn raise_tail(&mut self, gain: u64) -> Result<()> {
        if self.alloc.wal_reservation_start().is_some() || gain == 0 {
            return Ok(());
        }
        self.alloc.void_list(&mut self.backend, true)?;
        let block = BASE_BLOCK as u64;
        let (low, end) = (self.alloc.tail_low(), self.backend.len());
        let size = |b: &ScannedEvictedBlock| round_up_block(u64::from(b.encoded_len));
        let tail = self.tail_blocks()?;
        // `(start, length)`, by address.
        let mut gaps: Vec<(u64, u64)> = Vec::new();
        let mut at = low;
        for b in &tail {
            if b.loc_addr > at {
                gaps.push((at, b.loc_addr - at));
            }
            at = at.max(b.loc_addr + size(b));
        }
        if end > at {
            gaps.push((at, end - at));
        }
        let mut blocks: Vec<(BlockAddr, u32)> = tail.iter().map(|b| (b.loc_addr, b.encoded_len)).collect();
        for (b, to) in tail.iter().zip(&mut blocks) {
            let need = size(b);
            // The highest gap that takes it; one below it is no gain.
            let gap = gaps.iter_mut().rev().take_while(|g| g.0 > b.loc_addr).find(|g| g.1 >= need);
            let Some(gap) = gap.filter(|_| b.loc_addr - low < gain) else { break };
            let mut bytes = vec![0u8; need as usize];
            self.backend.read_at(b.loc_addr, &mut bytes)?;
            let addr = gap.0 + gap.1 - need;
            match self.backend.write_at(addr, &bytes) {
                // The gap is a hole of the file, and the disk is full.
                Err(e) if is_full(&e) => break,
                r => r?,
            }
            gap.1 -= need;
            to.0 = addr;
            while gaps.last().is_some_and(|g| g.1 == 0) {
                gaps.pop();
            }
        }
        let tail_low = blocks.iter().map(|b| b.0).min().unwrap_or(end);
        if tail_low <= low {
            return Ok(());
        }
        // A large block can go to a gap below the old place of a small one.
        let left: Vec<BlockAddr> =
            tail.iter().zip(&blocks).filter(|(b, to)| b.loc_addr != to.0 && b.loc_addr >= tail_low).map(|(b, _)| b.loc_addr).collect();
        blocks.sort_unstable();
        self.alloc.set_tail(tail_low, end, &blocks);
        // Twice: no header slot names the old places any more.
        if let Err(e) = self.publish().and_then(|()| self.publish()) {
            self.rollback_to_committed()?;
            return Err(e);
        }
        // The next open looks below the tail for what a crash left there, and
        // takes every block that reads as one in the tail.
        let mut dead = vec![0u8; BASE_BLOCK as usize];
        dead[..8].copy_from_slice(&FREED_TAIL_MARK);
        for b in self.scan_tail_blocks(low, tail_low)? {
            self.backend.write_at(b.loc_addr, &dead)?;
        }
        for addr in left {
            self.backend.write_at(addr, &dead)?;
        }
        if tail_low - block >= self.alloc.live_hwm() {
            self.backend.zero_block(tail_low - block)?;
        }
        self.backend.flush()
    }
}
