//! Garbage collection ([`Engine::gc`]) and the list of free extents a session
//! leaves for the next one.
//!
//! # What stays
//!
//! - Every head, and every older state of a unit that can still be read: its
//!   fragments are in the head or in the eviction tail, where the container's
//!   retention strategy decides how long a version stays.  Versions a commit
//!   pins stay without limit.
//! - Metadata a commit names.
//! - The content of a removed unit for as long as
//!   [`GcOptions::keep_removed`] says, and what a commit pins of it.
//!
//! Everything else goes: records that only repeat the content of a newer one
//! (each change of metadata, each rename left one), records whose versions the
//! strategy dropped, catalog nodes, blocks of a crashed session.  Before, no
//! operation gave that space back, and a container grew with every change
//! although its content did not.
//!
//! # Order and crashes
//!
//! Each step ends in a header commit, and a block is written over only when no
//! committed state names it.  Before the file is cut both header slots name
//! the compacted state.  A crash leaves the container as of the last commit.
//!
//! # The free-extent list
//!
//! The allocator of a session starts with the forward frontier the header
//! records and knows no gap below it, nor which parts of the eviction tail are
//! in use: to find that out takes reading all of the tail.  A session that
//! committed something therefore leaves a list of both in the unused space above
//! the frontier when the engine is dropped.  The list is sealed and bound to the
//! exact header it belongs to: after any later commit, by this or another
//! program, it no longer opens and is ignored.  The first allocation of a session
//! erases it.  A session that crashed leaves none; the next open reads the tail,
//! and [`Engine::gc`] finds the gaps again.

use super::binding::{removed_key, REMOVED_PREFIX};
use super::room::is_full;
use super::*;
use crate::retention::{EvictReport, ScannedEvictedBlock};
use std::collections::BTreeSet;
use std::ops::Range;

/// Seconds a removed unit keeps its content under the Time Machine strategy.
pub const KEEP_REMOVED_DEFAULT: i64 = 30 * 86_400;

/// Units rewritten per header commit.
const UNITS_PER_COMMIT: usize = 1024;

/// Seconds `strategy` keeps the content of a removed unit; `None`: for good.
pub(super) fn keep_removed(strategy: &EvictionStrategy) -> Option<i64> {
    match strategy {
        EvictionStrategy::TimeMachine(_) => Some(KEEP_REMOVED_DEFAULT),
        EvictionStrategy::Horizon { keep } => Some(*keep),
        EvictionStrategy::KeepAll => None,
    }
}

/// Options of [`Engine::gc`].
#[derive(Debug, Clone, Default)]
pub struct GcOptions {
    /// Seconds a removed unit keeps its content, counted from its removal on
    /// this replica; 0 releases it at once.  `None`: as the retention strategy
    /// of the container says, i.e. 30 days ([`KEEP_REMOVED_DEFAULT`]) under
    /// Time Machine, its horizon under Horizon, for good under KeepAll.  A
    /// unit removed by an older version of this library has no time; it counts
    /// from the first run.
    pub keep_removed: Option<i64>,
    /// Seconds after which a removed unit whose content is released is
    /// forgotten altogether: 4 KiB each.  A replica that has not synced since
    /// the removal brings the unit back.  `None`: never.  A unit a commit
    /// names is not forgotten.
    pub forget_removed: Option<i64>,
    /// Which old versions stay.  `None`: as the container says.
    pub strategy: Option<EvictionStrategy>,
}

/// What [`Engine::gc`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Old versions, by the retention strategy.
    pub evicted: EvictReport,
    /// Removed units whose content was released.
    pub units_released: usize,
    /// Removed units forgotten ([`GcOptions::forget_removed`]).
    pub units_forgotten: usize,
    /// Records taken out of the history.
    pub records_dropped: usize,
    /// Units with an open conflict: their history stays as it is.
    pub units_in_conflict: usize,
    /// Length of the container before and after.
    pub len_before: u64,
    /// See `len_before`.
    pub len_after: u64,
    /// Free bytes inside the container, for new data.
    pub reusable_bytes: u64,
}

/// What the commits and the eviction tail hold of the units' older states.
pub(super) struct Kept {
    /// What the commits name.
    pub(super) named: Named,
    /// Fragment versions with a copy in the tail.
    pub(super) tail: HashSet<(Uuid, FragIndex, BlockVersion)>,
    /// Records this run replaced or dropped, erased at its end: the recovery
    /// without catalogs finds every record that is still legible.
    pub(super) dead: Vec<BlockAddr>,
}

/// What commits name.
#[derive(Default)]
pub(super) struct Named {
    units: HashSet<Uuid>,
    meta: HashSet<(Uuid, BlockVersion)>,
    /// The list of a commit is not here, or damaged: it may name anything.
    anything: bool,
}

impl Named {
    fn unit(&self, uuid: &Uuid) -> bool {
        self.anything || self.units.contains(uuid)
    }

    fn meta(&self, uuid: &Uuid, version: BlockVersion) -> bool {
        self.anything || self.meta.contains(&(*uuid, version))
    }
}

/// Whether two records hold the same content.
pub(super) fn same_content(a: &StreamMeta, b: &StreamMeta) -> bool {
    a.fragsize_exp == b.fragsize_exp && a.last_frag_length == b.last_frag_length && a.versions().eq(b.versions())
}

/// The blocks a pass moves.
#[derive(Clone)]
pub(super) struct Moves {
    /// Those that start in this range…
    from: Range<u64>,
    /// …to a place that ends at or below this address.
    below: u64,
}

impl Moves {
    pub(super) fn none() -> Self {
        Moves { from: 0..0, below: 0 }
    }

    /// What lies at or above `limit` into gaps below it.
    pub(super) fn down(limit: u64) -> Self {
        Moves { from: limit..u64::MAX, below: limit }
    }

    /// What starts in `window` to any place outside it.
    fn out_of(window: &Range<u64>) -> Self {
        Moves { from: window.clone(), below: u64::MAX }
    }

    /// The range that stays free of new blocks.
    fn window(&self) -> Option<&Range<u64>> {
        (self.below == u64::MAX).then_some(&self.from)
    }

    fn takes(&self, loc: &BlockLoc) -> bool {
        !is_hole(*loc) && self.from.contains(&loc.addr)
    }
}

impl Engine {
    /// Gives back the space nothing needs any more and cuts the container file
    /// to what is in use: thins the old versions by the container's retention
    /// strategy ([`Self::evict`]), drops history no version and no commit
    /// needs, releases the content of units removed long ago, moves what lies
    /// at the end into the gaps and shortens the file.
    ///
    /// `now_utc` is the current time in Unix seconds.  A container on a block
    /// device keeps its length; the space is free inside.  The region of a
    /// write-ahead log goes ([`Self::disable_wal`]), and comes back at the end
    /// when this session called [`Self::enable_wal`].  Holds the engine for the whole run.  Where only small gaps
    /// are left for large blocks, it takes up to 64 MiB more for a while; when
    /// the disk has no room for that, the gaps stay.
    ///
    /// # Errors
    ///
    /// Inside a write batch or transaction, on a read-only engine, and on any
    /// record that does not read: nothing is freed on a guess.
    pub fn gc(&mut self, now_utc: i64, options: &GcOptions) -> Result<GcReport> {
        self.refuse_in_batch("gc")?;
        self.refuse_read_only("gc")?;
        self.lift_if_needed()?;
        let done = self.gc_without_wal(now_utc, options);
        // The session goes on with a log also after an error; if it cannot have
        // one now, the next `write_async` asks again.
        let log = if self.wal_asked_for { self.enable_wal() } else { Ok(()) };
        let mut report = done?;
        log?;
        report.len_after = self.backend.len();
        report.reusable_bytes = self.alloc.freed_bytes() + (self.alloc.tail_low() - self.alloc.live_hwm());
        Ok(report)
    }

    fn gc_without_wal(&mut self, now_utc: i64, options: &GcOptions) -> Result<GcReport> {
        let len_before = self.backend.len();
        self.end_wal()?;

        let strategy = options
            .strategy
            .clone()
            .unwrap_or_else(|| EvictionStrategy::from_eviction_code(self.header.params.eviction_code));
        let keep = options.keep_removed.or(keep_removed(&strategy));
        let (commits, removed) = self.unnamed_units()?;
        let released = match keep {
            Some(keep) => self.removed_before(now_utc, keep, &removed)?,
            None => HashSet::new(),
        };
        let evicted = self.evict_with(now_utc, strategy, &released, 0)?;

        // The gaps first: the records written below take them.
        self.free_unreachable()?;
        let mut kept = Kept {
            named: self.named_by_commits(&commits)?,
            tail: self.tail_versions()?,
            dead: Vec::new(),
        };
        let mut report = GcReport { evicted, len_before, ..GcReport::default() };
        let units = self.cat_scan_all()?;
        self.rewrite_units(&units, &mut kept, &released, &Moves::none(), &mut report)?;
        if let Some(after) = options.forget_removed {
            self.forget_units(now_utc, after, &released, &mut kept, &mut report)?;
        }
        let packed = self.transaction(|e| {
            e.drop_large_change_set()?;
            // Catalogs written before v14 have a leaf per key.
            e.key_catalog.pack(&mut e.backend, &mut e.alloc)?;
            e.id_catalog.pack(&mut e.backend, &mut e.alloc)?;
            e.changes.pack(&mut e.backend, &mut e.alloc)
        });
        // Without room for the new nodes the old ones stay.
        packed.or_else(|e| if is_full(&e) { Ok(()) } else { Err(e) })?;
        let live = self.free_unreachable()?;
        self.compact(&mut kept, live, &mut report)?;
        self.shrink_file()?;
        self.erase(&kept.dead)?;
        Ok(report)
    }

    pub(super) fn refuse_read_only(&self, what: &str) -> Result<()> {
        if self.read_only {
            return Err(Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!("{what}: container is opened read-only"),
            )));
        }
        Ok(())
    }

    /// The units no catalog key names: the commits, also those that do not
    /// read, and the removed ones with their head record (a tombstone, or
    /// before v14 a unit without a name).
    /// A unit with an open name conflict is neither.
    #[allow(clippy::type_complexity)]
    pub(super) fn unnamed_units(&self) -> Result<(Vec<Uuid>, Vec<(Uuid, BlockAddr)>)> {
        let mut named: HashSet<Uuid> = self.name_conflicts()?.iter().map(|c| c.uuid).collect();
        let mut commits = Vec::new();
        for (key, uuid) in self.cat_scan_paths(&[])? {
            if let Some(hex) = key.strip_prefix(LEGACY_COMMITS_PREFIX.as_bytes()) {
                // A commit before rc.3; the uuid in the key names it.
                if let Some(id) = parse_uuid_hex(hex) {
                    commits.push(id);
                }
            }
            if !key.starts_with(REMOVED_PREFIX.as_bytes()) {
                named.insert(uuid);
            }
        }
        let mut removed = Vec::new();
        for (uuid, head) in self.cat_scan_all()? {
            if named.contains(&uuid) {
                continue;
            }
            let rec = self.read_head_record(head)?;
            if rec.binding.as_ref().is_some_and(|b| !b.is_removed()) {
                continue;
            }
            if !self.holds_commit(&rec)? {
                removed.push((uuid, head));
                continue;
            }
            commits.push(uuid);
        }
        Ok((commits, removed))
    }

    /// Whether the content of `rec` starts as an encoded commit.
    pub(super) fn holds_commit(&self, rec: &UnitRecord) -> Result<bool> {
        Ok(self.first_fragment(rec)?.is_some_and(|plain| Commit::starts(&plain)))
    }

    /// The units of `removed` that were removed at least `keep` seconds ago.
    /// One without a time gets the current one, so that it counts from now.
    fn removed_before(&mut self, now_utc: i64, keep: i64, removed: &[(Uuid, BlockAddr)]) -> Result<HashSet<Uuid>> {
        let mut released = HashSet::new();
        let mut undated = Vec::new();
        for &(uuid, head) in removed {
            match self.read_head_record(head)?.entries_changed {
                Some((at, _)) if now_utc.saturating_sub(at) < keep => {}
                None if keep > 0 => undated.push((uuid, head)),
                _ => {
                    released.insert(uuid);
                }
            }
        }
        for units in undated.chunks(UNITS_PER_COMMIT) {
            self.transaction(|e| {
                for &(uuid, head) in units {
                    let rec = e.read_head_record(head)?;
                    let rec = UnitRecord { entries_changed: Some((now_utc, 0)), ..rec };
                    e.replace_record(&uuid, head, &rec)?;
                }
                Ok(())
            })?;
        }
        Ok(released)
    }

    /// Writes `rec`, the head record at `head` with another local part, in its
    /// place.
    pub(super) fn replace_record(&mut self, uuid: &Uuid, head: BlockAddr, rec: &UnitRecord) -> Result<()> {
        let addr = self.write_preserved_record(rec)?;
        self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, uuid, addr)?;
        self.retire_record(head)
    }

    /// Writes `rec` with its signed part as it is.
    fn write_preserved_record(&mut self, rec: &UnitRecord) -> Result<BlockAddr> {
        write_unit_record(
            &mut self.backend,
            &mut self.alloc,
            rec,
            self.header.cipher,
            &self.root_key,
            self.header.sign_mode,
            self.header.key_epoch,
            self.signing_key.as_ref(),
            self.writer_set.as_ref(),
            &self.header.writer_pubkey,
            self.key_ring.container_id(),
            RecordSignIntent::Preserve,
        )
    }

    /// Frees the block of the record at `addr` with the next header commit.
    pub(super) fn retire_record(&mut self, addr: BlockAddr) -> Result<()> {
        let len = unit_record_raw_size(&self.backend, addr, self.header.cipher)? as u32;
        self.alloc.retire_block(BlockLoc { addr, len });
        Ok(())
    }

    /// What the lists of `commits`, all that are here, name.
    ///
    /// A record whose list is relative to another commit needs no more than
    /// its own entries: the others are in the records before it, which are
    /// among `commits` too.
    pub(super) fn named_by_commits(&self, commits: &[Uuid]) -> Result<Named> {
        let mut named = Named::default();
        let here: HashSet<Uuid> = commits.iter().copied().collect();
        for &id in commits {
            let record = match self.commit_record(id) {
                Ok(record) => record,
                Err(Error::Integrity(_) | Error::NotFound(_)) => {
                    named.anything = true;
                    continue;
                }
                Err(e) => return Err(e),
            };
            named.anything |= record.base().is_some_and(|base| !here.contains(&base));
            named.units.extend(record.commit.entries.iter().map(|e| e.0));
            named.meta.extend(record.commit.entries.iter().filter(|e| e.2 != 0).map(|e| (e.0, e.2)));
        }
        Ok(named)
    }

    /// Takes the units of `released` that were removed at least `after` seconds
    /// ago out of the catalogs, except those a commit names or with an open
    /// conflict.
    fn forget_units(&mut self, now_utc: i64, after: i64, released: &HashSet<Uuid>, kept: &mut Kept, report: &mut GcReport) -> Result<()> {
        let units: Vec<Uuid> = released.iter().filter(|u| !kept.named.unit(u)).copied().collect();
        for units in units.chunks(UNITS_PER_COMMIT) {
            self.transaction(|e| {
                for uuid in units {
                    let Some(head) = e.cat_get_uuid(uuid)? else { continue };
                    let rec = e.read_head_record(head)?;
                    if !rec.concurrent_strains.is_empty() || rec.entries_changed.is_some_and(|(at, _)| now_utc.saturating_sub(at) < after) {
                        continue;
                    }
                    let mut next = Some(head);
                    while let Some(addr) = next {
                        next = e.read_head_record(addr)?.parent;
                        kept.dead.push(addr);
                    }
                    e.id_catalog.remove_uuid(&mut e.backend, &mut e.alloc, uuid)?;
                    e.key_catalog.remove_path(&mut e.backend, &mut e.alloc, removed_key(uuid).as_bytes())?;
                    report.units_forgotten += 1;
                }
                // No commit names them: no change the next commit has to look at.
                e.id_catalog.take_touched();
                e.key_catalog.take_touched();
                Ok(())
            })?;
        }
        Ok(())
    }

    /// The blocks in the eviction tail that are in use, by address: not those
    /// a strategy dropped, and one of several copies of the same version.
    pub(super) fn tail_blocks(&self) -> Result<Vec<ScannedEvictedBlock>> {
        let scanned = self.scan_tail()?;
        // The copy with the highest sequence number is the one that is read
        // (`tail_history_index`).
        let mut newest: HashMap<(Uuid, FragIndex, BlockVersion), usize> = HashMap::new();
        for (i, b) in scanned.iter().enumerate() {
            let at = newest.entry((b.uuid, b.frag, b.old_version)).or_insert(i);
            if b.target_commit_seq > scanned[*at].target_commit_seq {
                *at = i;
            }
        }
        let keep: BTreeSet<usize> = newest.into_values().collect();
        Ok(scanned.into_iter().enumerate().filter(|(i, _)| keep.contains(i)).map(|(_, b)| b).collect())
    }

    pub(super) fn tail_versions(&self) -> Result<HashSet<(Uuid, FragIndex, BlockVersion)>> {
        Ok(self.tail_blocks()?.into_iter().map(|b| (b.uuid, b.frag, b.old_version)).collect())
    }

    /// The extents of the forward region in use, sorted and merged: the nodes
    /// of the catalogs and the change set, every head (also of a removed unit
    /// and of a concurrent strain) with its blocks, the older records with
    /// their metadata, the key ring, the Writer-Set, and what waits for a
    /// header commit.
    ///
    /// The fragment locations of an older record are not in use: a version
    /// that is no longer in the head is read from the eviction tail, and the
    /// slot the record names may hold other bytes by now.
    fn forward_live(&self) -> Result<Vec<(u64, u64)>> {
        let block = BASE_BLOCK as u64;
        let mut live: Vec<(u64, u64)> = Vec::new();
        let crypto = crate::catalog::trie::NodeCrypto::new(self.header.cipher, &self.root_key);
        for root in [self.key_catalog.root(), self.id_catalog.root(), self.changes.trie_root()] {
            if root != 0 {
                crate::catalog::trie::Trie::for_each_node_block(&self.backend, root, &crypto, &mut |a| {
                    live.push((a, a + 2 * block));
                })?;
            }
        }
        let mut visited: HashSet<BlockAddr> = HashSet::new();
        for (_, head) in self.cat_scan_all()? {
            // First the head and its strains, then the older records: those
            // can name a record that is still a strain of the head.
            let mut heads = vec![head];
            let mut older: Vec<BlockAddr> = Vec::new();
            while let Some((addr, is_head)) = heads.pop().map(|a| (a, true)).or_else(|| older.pop().map(|a| (a, false))) {
                // A strain shares its ancestors with the primary.
                if visited.insert(addr) {
                    let size = unit_record_raw_size(&self.backend, addr, self.header.cipher)?;
                    live.push((addr, addr + round_up_block(size)));
                    // Space accounting: the signature does not matter.
                    let rec = read_unit_record(&self.backend, addr, self.header.cipher, &self.root_key, crate::container::header::SignMode::Unsigned, &[0u8; 32], None, &crate::crypto::integrity::NO_CONTAINER)?;
                    for (kind, sm) in rec.streams.iter().enumerate() {
                        let Some(sm) = sm.as_ref().filter(|_| is_head || kind == StreamKind::Meta as usize) else { continue };
                        for loc in sm.frags.iter().map(|f| f.loc).filter(|l| !is_hole(*l)) {
                            // A packed fragment holds its whole block.
                            let start = loc.addr - loc.addr % block;
                            live.push((start, round_up_to_block(loc.addr + loc.len as u64).max(start + block)));
                        }
                    }
                    let strains = rec.concurrent_strains.iter().copied();
                    if is_head {
                        heads.extend(strains);
                    } else {
                        older.extend(strains);
                    }
                    older.extend(rec.parent);
                }
            }
        }
        for loc in self.alloc.deferred_blocks() {
            live.push((loc.addr, loc.addr + round_up_to_block(loc.len as u64).max(block)));
        }
        live.extend(self.alloc.protected_top());
        live.extend(key_ring_extent(&self.header));
        if let Some((addr, len)) = self.header.writer_set.map(decode_blob_loc).filter(|&(a, l)| a != 0 && l != 0) {
            live.push((addr, addr + round_up_to_block(len)));
        }
        live.sort_unstable();
        let mut merged: Vec<(u64, u64)> = Vec::new();
        for (start, end) in live {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        Ok(merged)
    }

    /// Makes every block of the forward region nothing names free, and returns
    /// the extents in use ([`Self::forward_live`]).
    pub(super) fn free_unreachable(&mut self) -> Result<Vec<(u64, u64)>> {
        let live = self.forward_live()?;
        self.alloc.set_forward_live(&live);
        self.gaps_found = true;
        Ok(live)
    }

    /// Rewrites those of `units` (uuid and head) that hold something `gc` drops
    /// or `moves` names ([`Self::rewrite_unit`]).  What a commit replaces is free
    /// only after it: in a full container each one takes fewer units.
    pub(super) fn rewrite_units(&mut self, units: &[(Uuid, BlockAddr)], kept: &mut Kept, released: &HashSet<Uuid>, moves: &Moves, report: &mut GcReport) -> Result<()> {
        let (mut done, mut at_once, mut room) = (0, UNITS_PER_COMMIT, u64::MAX);
        while done < units.len() {
            let units = &units[done..units.len().min(done + at_once)];
            let (before, dead) = (report.clone(), kept.dead.len());
            let written = self.transaction(|e| {
                for (uuid, head) in units {
                    e.rewrite_unit(uuid, *head, kept, released.contains(uuid), moves, report)?;
                }
                // No change the next commit has to look at.
                e.id_catalog.take_touched();
                Ok(())
            });
            match written {
                Err(e) if is_full(&e) && units.len() > 1 => {
                    at_once = (units.len() / 8).max(1);
                    *report = before;
                    kept.dead.truncate(dead);
                    // What the failed one took is free again.
                    self.free_unreachable()?;
                    room = self.room(NODE);
                }
                r => {
                    r?;
                    done += units.len();
                    if self.room(NODE) / 2 >= room {
                        (at_once, room) = ((2 * at_once).min(UNITS_PER_COMMIT), 2 * room);
                    }
                }
            }
            if let Some(window) = moves.window() {
                // What this transaction moved out of it is free now.
                self.alloc.withhold(window.start, window.end);
            }
        }
        Ok(())
    }

    /// Takes the records out of the history of `uuid` that nothing needs, with
    /// `release` also the content of its head that no commit pins, and moves
    /// what `moves` names.
    ///
    /// The signed part of every record stays; only the local part changes.
    fn rewrite_unit(&mut self, uuid: &Uuid, head_addr: BlockAddr, kept: &mut Kept, release: bool, moves: &Moves, report: &mut GcReport) -> Result<()> {
        const CONTENT: usize = StreamKind::Content as usize;
        const META: usize = StreamKind::Meta as usize;
        let mut chain = vec![(head_addr, self.read_head_record(head_addr)?)];
        if !chain[0].1.concurrent_strains.is_empty() {
            // A strain is a record of its own over the same ancestors.
            report.units_in_conflict += usize::from(moves.from.is_empty());
            return Ok(());
        }
        while let Some(parent) = chain[chain.len() - 1].1.parent {
            chain.push((parent, self.read_head_record(parent)?));
        }

        // The head: what is released, what moves.
        let mut head_changed = false;
        if let Some(sm) = chain[0].1.streams[CONTENT].as_mut().filter(|_| release) {
            let pinned = |f: usize| sm.pins.iter().any(|p| bitmap_get_bit(&p.bits, f));
            let free: Vec<usize> = (0..sm.frags.len()).filter(|&f| !is_hole(sm.frags[f].loc) && !pinned(f)).collect();
            for &f in &free {
                sm.frags[f].loc = BlockLoc { addr: 0, len: 0 };
                sm.frags[f].tag = Vec::new();
            }
            head_changed = !free.is_empty();
            report.units_released += usize::from(head_changed);
        }
        if let Some(mut sm) = chain[0].1.streams[CONTENT].take() {
            // From the end: when the room does not last for all, what stays is
            // not the last block.
            let mut order: Vec<usize> = (0..sm.frags.len()).filter(|&f| moves.takes(&sm.frags[f].loc)).collect();
            order.sort_unstable_by_key(|&f| std::cmp::Reverse(sm.frags[f].loc.addr));
            for f in order {
                head_changed |= self.move_content_block(&mut sm.frags[f].loc, moves)?;
            }
            chain[0].1.streams[CONTENT] = Some(sm);
        }

        // The version `history` gives the content of record `i`: that of the
        // oldest record in the row that has it.
        let named_by = |i: usize| {
            let content = |i: usize| chain[i].1.streams[CONTENT].as_ref().filter(|sm| !sm.frags.is_empty());
            let first = content(i);
            let row = (i..chain.len()).filter_map(content).take_while(|sm| first.is_some_and(|f| same_content(f, sm)));
            row.last().map_or(0, StreamMeta::state_version)
        };

        // The records that stay, newest first.
        let mut keep: Vec<usize> = vec![0];
        for i in 1..chain.len() {
            let [content, meta] = &chain[i].1.streams;
            let newer = |kind: usize| keep.iter().filter_map(|&k| chain[k].1.streams[kind].as_ref()).collect::<Vec<_>>();
            let readable = |sm: &StreamMeta| {
                sm.frags.iter().enumerate().all(|(f, e)| {
                    let in_head = chain[0].1.streams[CONTENT]
                        .as_ref()
                        .and_then(|h| h.frags.get(f))
                        .is_some_and(|h| h.version == e.version && !is_hole(h.loc));
                    e.version == 0 || (!is_hole(e.loc) && (in_head || kept.tail.contains(&(*uuid, f as FragIndex, e.version))))
                })
            };
            // Of the records with one content: the one `history` takes the
            // version from, and those a commit is read from.
            let content_needed = content.as_ref().filter(|sm| !sm.frags.is_empty()).is_some_and(|sm| {
                let same: Vec<&StreamMeta> = newer(CONTENT).into_iter().filter(|n| same_content(n, sm)).collect();
                let names_it = named_by(i) == sm.state_version() && !same.iter().any(|n| n.state_version() == sm.state_version());
                readable(sm) && (same.is_empty() || names_it || !sm.unchanged_commits().all(|c| same.iter().any(|n| n.unchanged_since(&c))))
            });
            let meta_needed = meta.as_ref().and_then(|sm| sm.versions().max()).is_some_and(|v| {
                kept.named.meta(uuid, v) && !newer(META).iter().any(|n| n.versions().max() == Some(v))
            });
            if content_needed || meta_needed {
                keep.push(i);
            }
        }
        report.records_dropped += chain.len() - keep.len();
        kept.dead.extend((0..chain.len()).filter(|i| !keep.contains(i)).map(|i| chain[i].0));

        // The new chain, oldest record first: a record is written again when
        // the one below it changed.
        let mut parent: Option<BlockAddr> = None;
        let mut moved_meta: HashMap<BlockAddr, BlockLoc> = HashMap::new();
        for &i in keep.iter().rev() {
            let (addr, mut rec) = chain[i].clone();
            let mut changed = moves.from.contains(&addr) || rec.parent != parent || (i == 0 && head_changed);
            if let Some(sm) = rec.streams[META].as_mut() {
                if let Some(old) = sm.frags.first().map(|f| f.loc).filter(|l| moves.takes(l)) {
                    let loc = match moved_meta.get(&old.addr) {
                        Some(loc) => Some(*loc),
                        None => self.move_meta_block(uuid, sm, i == 0)?,
                    };
                    if let Some(loc) = loc {
                        moved_meta.insert(old.addr, loc);
                        sm.frags[0].loc = loc;
                        changed = true;
                    }
                }
            }
            if i != 0 && !rec.concurrent_strains.is_empty() {
                // Only a head has strains; those of an older record are
                // resolved.
                rec.concurrent_strains = Vec::new();
                changed = true;
            }
            changed |= !rec.superseded.is_empty();
            if !changed {
                parent = Some(addr);
                continue;
            }
            rec.parent = parent;
            // The merged strains are gone.
            rec.superseded = Vec::new();
            parent = Some(self.write_preserved_record(&rec)?);
            self.retire_record(addr)?;
            kept.dead.push(addr);
        }
        if let Some(addr) = parent.filter(|&a| a != head_addr) {
            self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, uuid, addr)?;
        }
        Ok(())
    }

    /// Moves a content block to another place, if `moves` allows the one there
    /// is.  Its bytes do not depend on the address.
    fn move_content_block(&mut self, loc: &mut BlockLoc, moves: &Moves) -> Result<bool> {
        let size = round_up_to_block(loc.len as u64);
        let end = self.alloc.first_fit(loc.len, Region::LiveMid).map_or(u64::MAX, |a| a + size);
        if end > moves.below {
            return Ok(false);
        }
        let mut bytes = vec![0u8; loc.len as usize];
        self.backend.read_at(loc.addr, &mut bytes)?;
        *loc = self.place_content_fragment(&bytes)?;
        Ok(true)
    }

    /// Seals the metadata of `sm` again in another block: its seal is bound to
    /// the address.  `None` for metadata of an older record that no longer
    /// opens (a root-key rotation keeps such an entry, see
    /// [`Self::rekey_history`]); it stays unreadable.
    fn move_meta_block(&mut self, uuid: &Uuid, sm: &StreamMeta, is_head: bool) -> Result<Option<BlockLoc>> {
        let plain = match self.read_meta_plaintext(uuid, sm) {
            Ok(plain) => plain,
            Err(Error::Integrity(_)) if !is_head => return Ok(None),
            Err(e) => return Err(e),
        };
        let root_key = self.root_key;
        let new = self.stage_meta_sealed_under(*uuid, &plain, sm.frags[0].version, sm.vv.clone(), &root_key)?;
        Ok(Some(new.frags[0].loc))
    }

    /// Moves what lies at the end of the forward region into the gaps below
    /// it, so that the frontier sinks.
    fn compact(&mut self, kept: &mut Kept, mut live: Vec<(u64, u64)>, report: &mut GcReport) -> Result<()> {
        if self.backend.is_fixed_device() {
            return Ok(());
        }
        // A round leaves something behind when a gap was too small or the
        // catalog nodes it wrote took some; the next one takes it on.
        for _ in 0..4 {
            let before = self.alloc.live_hwm();
            let Some(limit) = self.compaction_limit(&live) else { break };
            live = self.move_all(kept, &Moves::down(limit), report)?;
            if self.alloc.live_hwm() + before / 64 >= before {
                break;
            }
        }
        match self.squeeze(kept, live, report) {
            // No room to make room: the gaps stay, everything is as it was.
            Err(e) if is_full(&e) => {
                self.free_unreachable()?;
                Ok(())
            }
            r => r,
        }
    }

    /// Moves everything `moves` names and returns the extents in use after it.
    pub(super) fn move_all(&mut self, kept: &mut Kept, moves: &Moves, report: &mut GcReport) -> Result<Vec<(u64, u64)>> {
        // A pack block opened before lies at the end, or in the window.
        self.alloc.close_pack();
        let units = self.cat_scan_all()?;
        self.rewrite_units(&units, kept, &HashSet::new(), moves, report)?;
        self.free_unreachable()?;
        if let Some(window) = moves.window() {
            self.alloc.withhold(window.start, window.end);
        }
        self.transaction(|e| {
            e.compact_catalogs(&moves.from)?;
            e.header.key_ring = e.move_blob(e.header.key_ring, &moves.from)?;
            if let Some(field) = e.header.writer_set {
                e.header.writer_set = Some(e.move_blob(field, &moves.from)?);
            }
            Ok(())
        })?;
        self.free_unreachable()
    }

    /// The gaps that are too small for the blocks at the end: clears a window
    /// with many of them and fills it from the end, as long as that pays.
    fn squeeze(&mut self, kept: &mut Kept, mut live: Vec<(u64, u64)>, report: &mut GcReport) -> Result<()> {
        loop {
            let before = self.alloc.live_hwm();
            let used: u64 = live.iter().map(|(a, b)| b - a).sum();
            let size = round_up_to_block((used / 8).clamp(1 << 20, 64 << 20));
            let Some(window) = self.gappy_window(size) else { return Ok(()) };
            live = self.move_all(kept, &Moves::out_of(&window), report)?;
            // As much from the end as the window holds, with some room for the
            // records and nodes that change with it.
            let mut fits = size / 16 * 15;
            let mut limit = self.alloc.live_hwm();
            for &(start, stop) in live.iter().rev().take_while(|e| e.1 > window.end) {
                let n = (stop - start.max(window.end)).min(fits);
                limit = stop - n;
                fits -= n;
                if fits == 0 {
                    break;
                }
            }
            limit = round_up_to_block(limit);
            for _ in 0..3 {
                live = self.move_all(kept, &Moves::down(limit), report)?;
                // What did not fit any more goes into the gaps the others left.
                match live.iter().find(|e| e.0 >= limit) {
                    Some(&(start, _)) => limit = start,
                    None => break,
                }
            }
            if self.alloc.live_hwm() + size / 16 > before {
                return Ok(());
            }
        }
    }

    /// The `size` bytes from the start of a gap that have the most free space
    /// in them, at least a quarter.
    fn gappy_window(&self, size: u64) -> Option<Range<u64>> {
        let gaps = self.alloc.free_forward_extents();
        let end = self.alloc.live_hwm();
        let mut best: Option<(u64, u64)> = None;
        let (mut next, mut free) = (0, 0);
        for (i, &(start, len)) in gaps.iter().enumerate() {
            if start + size > end {
                break;
            }
            while next < gaps.len() && gaps[next].0 < start + size {
                free += gaps[next].1;
                next += 1;
            }
            // The last gap can go on behind the window.
            let (last, last_len) = gaps[next - 1];
            let inside = free - (last + last_len).saturating_sub(start + size);
            if best.is_none_or(|(_, most)| inside > most) {
                best = Some((start, inside));
            }
            debug_assert!(next > i);
            free -= len;
        }
        best.filter(|&(_, inside)| inside >= size / 4).map(|(start, _)| start..start + size)
    }

    /// The change set saves the next commit a walk over the catalogs.  One
    /// that is as large as they are saves nothing: that commit walks.
    fn drop_large_change_set(&mut self) -> Result<()> {
        let crypto = crate::catalog::trie::NodeCrypto::new(self.header.cipher, &self.root_key);
        let count = |root: BlockAddr| -> Result<u64> {
            let mut n = 0;
            if root != 0 {
                crate::catalog::trie::Trie::for_each_node_block(&self.backend, root, &crypto, &mut |_| n += 1)?;
            }
            Ok(n)
        };
        if count(self.changes.trie_root())? >= count(self.key_catalog.root())? + count(self.id_catalog.root())? {
            self.changes.reset(&self.backend, &mut self.alloc);
            self.changes.mark_unknown();
        }
        Ok(())
    }

    fn compact_catalogs(&mut self, from: &Range<u64>) -> Result<()> {
        self.key_catalog.compact(&mut self.backend, &mut self.alloc, from)?;
        self.id_catalog.compact(&mut self.backend, &mut self.alloc, from)?;
        self.changes.compact(&mut self.backend, &mut self.alloc, from)
    }

    /// The address from which on everything in use fits into the gaps below:
    /// `None` when there is too little to win.
    pub(super) fn compaction_limit(&self, live: &[(u64, u64)]) -> Option<u64> {
        const MIN_GAIN: u64 = 16 * BASE_BLOCK as u64;
        let end = self.alloc.live_hwm();
        let used: u64 = live.iter().map(|(a, b)| b - a).sum();
        let mut above = 0;
        let mut limit = end;
        for &(start, stop) in live.iter().rev() {
            let free_below = (start - self.alloc.data_start()) - (used - above - (stop - start));
            // What fits: some room stays for the copies of catalog nodes and
            // for gaps too small for a block.
            let fits = (free_below.saturating_sub(MIN_GAIN / 4) / 5 * 4).saturating_sub(above);
            if fits < stop - start {
                limit = limit.min(round_up_to_block(stop - fits));
                break;
            }
            above += stop - start;
            limit = start;
        }
        (limit + MIN_GAIN <= end).then_some(limit)
    }

    /// Copies a blob the header names (key ring, Writer-Set) into a gap when
    /// it starts in `from`, and returns its place.
    fn move_blob(&mut self, field: [u8; 16], from: &Range<u64>) -> Result<[u8; 16]> {
        let (addr, len) = decode_blob_loc(field);
        if !from.contains(&addr) || len == 0 {
            return Ok(field);
        }
        let mut bytes = vec![0u8; round_up_to_block(len) as usize];
        self.backend.read_at(addr, &mut bytes)?;
        let loc = self.alloc.alloc_aligned(&mut self.backend, len as u32, Region::LiveMid)?;
        self.backend.write_at(loc.addr, &bytes)?;
        self.alloc.retire_block(BlockLoc { addr, len: len as u32 });
        Ok(encode_blob_loc(loc.addr, len))
    }

    /// Puts the eviction tail right above the forward region and cuts the
    /// file behind it; between them stays the room the free-extent list
    /// needs.  Not when the gap between them is smaller than the tail: its
    /// blocks would lie on their own copies.
    fn shrink_file(&mut self) -> Result<()> {
        if self.backend.is_fixed_device() {
            // Both header slots name the state without what was dropped.
            self.publish()?;
            self.publish()?;
            return self.raise_tail(u64::MAX);
        }
        self.alloc.void_list(&mut self.backend, true)?;
        let tail = self.tail_blocks()?;
        let size = |b: &ScannedEvictedBlock| round_up_block(b.encoded_len as u64);
        let total: u64 = tail.iter().map(size).sum();
        let gaps = self.alloc.free_forward_parts().len();
        // The tail becomes one piece.
        let room = match gaps + usize::from(!tail.is_empty()) {
            0 => 0,
            n => round_up_to_block((FREE_LIST_OVERHEAD + 16 * (n + 1)) as u64).min(FREE_LIST_MAX) + BASE_BLOCK as u64,
        };
        let (floor, tail_low, len) = (self.alloc.live_hwm() + room, self.alloc.tail_low(), self.backend.len());
        // The tail moves down in rounds: a round writes up to the first block
        // it copies.  Many rounds for little are not worth it.
        if floor + total >= len || floor > tail_low || (floor + total > tail_low && tail_low - floor < total / 32) {
            self.publish()?;
            return self.publish();
        }
        let mut at = floor;
        let mut blocks: Vec<(BlockAddr, u32)> = tail.iter().map(|b| (b.loc_addr, b.encoded_len)).collect();
        let mut done = 0;
        loop {
            let (first, top) = (done, tail.get(done).map_or(at, |b| b.loc_addr));
            while done < tail.len() && at + size(&tail[done]) <= top {
                let mut bytes = vec![0u8; size(&tail[done]) as usize];
                self.backend.read_at(tail[done].loc_addr, &mut bytes)?;
                self.backend.write_at(at, &bytes)?;
                blocks[done].0 = at;
                at += bytes.len() as u64;
                done += 1;
            }
            if let Some(last) = tail.last().filter(|_| done == first) {
                // No room for this one: the rest stays.
                at = last.loc_addr + size(last);
                done = tail.len();
            }
            // Until the cut, or until they are marked, the old copies lie
            // behind the new ones; an open after a crash in between finds both
            // and the next run drops one.
            let end = if done == tail.len() { at } else { len };
            self.alloc.set_tail(floor, end, &blocks);
            if let Err(e) = self.publish().and_then(|()| self.publish()) {
                self.rollback_to_committed()?;
                return Err(e);
            }
            if done == tail.len() {
                break;
            }
            // The next round writes over them; no header may stay in front of
            // other bytes.
            let mut dead = vec![0u8; BASE_BLOCK as usize];
            dead[..8].copy_from_slice(&FREED_TAIL_MARK);
            for b in &tail[first..done] {
                self.backend.write_at(b.loc_addr, &dead)?;
            }
            self.backend.flush()?;
        }
        if at >= len {
            return Ok(());
        }
        self.backend.shrink(at)?;
        self.backend.flush()
    }

    /// Overwrites the start of the blocks at `addrs` that are free now.  Both
    /// header slots name the state without them.
    pub(super) fn erase(&mut self, addrs: &[BlockAddr]) -> Result<()> {
        let free = self.alloc.free_forward_extents();
        let block = vec![0u8; BASE_BLOCK as usize];
        for &addr in addrs {
            let at = free.partition_point(|&(start, _)| start <= addr);
            if at > 0 && addr < free[at - 1].0 + free[at - 1].1 {
                self.backend.write_at(addr, &block)?;
            }
        }
        Ok(())
    }

    // ── The free-extent list ─────────────────────────────────────────────────

    /// Leaves what is free in the forward region, down to parts of pack blocks,
    /// and what is in use in the eviction tail for the next session (see the
    /// module docs).  Best effort: without the list the next session does not know
    /// the gaps and reads the tail, nothing else.  A list that is written half
    /// does not open.
    pub(super) fn save_free_list(&mut self) {
        if self.read_only
            || self.sealed.is_some()
            || self.suppress_commit
            || self.backend.gave_up()
            || (self.header.commit_seq == self.opened_seq && self.alloc.list_is_there())
            || !is_v14(&self.header)
            || self.alloc.protected_top().is_some()
            || std::thread::panicking()
        {
            return;
        }
        let frontier = self.header.frontier;
        let end = self.header.tail_low.min(self.alloc.tail_low()).min(self.backend.len());
        // One block stays zero below the tail: the open looks there for an
        // interrupted write.
        let room = end.saturating_sub(frontier + BASE_BLOCK as u64).min(FREE_LIST_MAX) as usize;
        let mut room = room.saturating_sub(FREE_LIST_OVERHEAD) / 16;
        let tail_end = self.alloc.wal_reservation_start().unwrap_or(self.backend.len());
        // All of it or nothing: what is missing would be taken for free.
        let tail = Some(self.alloc.tail_in_use(tail_end))
            .filter(|runs| !self.alloc.tail_staged() && tail_end.is_multiple_of(BASE_BLOCK as u64) && runs.len() < room / 2);
        room = room.saturating_sub(1 + tail.as_ref().map_or(0, Vec::len));
        let mut extents = self.alloc.free_forward_parts();
        extents.retain_mut(|(addr, len)| {
            *len = (*len).min(frontier.saturating_sub(*addr));
            *len > 0
        });
        // The largest ones, if not all fit.
        extents.sort_unstable_by_key(|&(_, len)| std::cmp::Reverse(len));
        let all = self.gaps_found && extents.len() <= room;
        extents.truncate(room);
        // Without the list the next open would read the tail from the header's
        // bound on, also where nothing is in use any more.
        if extents.is_empty() && (tail.is_none() || self.header.tail_low >= tail_end) {
            return;
        }
        let mut first = tail.as_ref().map_or((0, 0), |runs| (tail_end, runs.len() as u64));
        first.1 |= if all { FREE_LIST_ALL } else { 0 };
        let pairs: Vec<(u64, u64)> = [first].into_iter().chain(tail.into_iter().flatten()).chain(extents).collect();
        let _ = self.backend.write_at(frontier, &self.seal_free_list(&pairs));
        // The engine may go on after `close`.
        self.alloc.list_lies_at(frontier);
        self.opened_seq = self.header.commit_seq;
    }

    fn seal_free_list(&self, pairs: &[(u64, u64)]) -> Vec<u8> {
        let plain: Vec<u8> = pairs.iter().flat_map(|(a, l)| [a.to_le_bytes(), l.to_le_bytes()]).flatten().collect();
        let aad = self.free_list_aad();
        // The nonce comes from what is sealed: it repeats only with the same
        // list for the same header.
        let mac = crate::crypto::header_mac(&self.root_key, &[&aad[..], &plain].concat());
        let nonce: [u8; 12] = mac[..12].try_into().expect("12 of 32 bytes");
        let key = crate::crypto::derive_meta_key(&self.root_key);
        let sealed = crate::crypto::AeadAes256Gcm::seal_with_nonce(&key, &nonce, &aad, &plain);
        let mut blob = FREE_LIST_MAGIC.to_vec();
        blob.extend_from_slice(&(sealed.len() as u32).to_le_bytes());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&sealed);
        blob.resize(round_up_to_block(blob.len() as u64) as usize, 0);
        blob
    }

    /// The whole header: the list opens for this state of this container only.
    fn free_list_aad(&self) -> Vec<u8> {
        [&FREE_LIST_MAGIC[..], &self.header.body_bytes()].concat()
    }

    /// The list the last session left, if there is one for this header.
    pub(super) fn read_free_list(&mut self) -> Result<Option<FreeList>> {
        Ok(self.open_free_list()?.and_then(|plain| FreeList::parse(&plain, self.header.tail_low)))
    }

    fn open_free_list(&mut self) -> Result<Option<Vec<u8>>> {
        if !is_v14(&self.header) {
            return Ok(None);
        }
        let (at, len) = (self.header.frontier, self.backend.len());
        let mut head = [0u8; FREE_LIST_OVERHEAD - 16];
        if at == 0 || at.saturating_add(BASE_BLOCK as u64) > len {
            return Ok(None);
        }
        // Nothing of the container lies there.  Who only reads can do without; who
        // writes has to know whether there is a list to erase.
        let there = |read: Result<()>| match read {
            Err(_) if self.read_only => Ok(false),
            read => read.map(|()| true),
        };
        if !there(self.backend.read_at(at, &mut head))? {
            return Ok(None);
        }
        let sealed_len = u64::from(u32::from_le_bytes(head[8..12].try_into().expect("4 bytes")));
        if head[..8] != FREE_LIST_MAGIC || sealed_len > FREE_LIST_MAX || at + head.len() as u64 + sealed_len > len {
            return Ok(None);
        }
        let mut sealed = vec![0u8; sealed_len as usize];
        if !there(self.backend.read_at(at + head.len() as u64, &mut sealed))? {
            return Ok(None);
        }
        let nonce: [u8; 12] = head[12..24].try_into().expect("12 bytes");
        let key = crate::crypto::derive_meta_key(&self.root_key);
        // One that does not open belongs to another state of the container.
        let Ok(plain) = crate::crypto::AeadAes256Gcm::open_with_nonce(&key, &nonce, &self.free_list_aad(), &sealed) else {
            return Ok(None);
        };
        self.alloc.list_lies_at(at);
        Ok(Some(plain))
    }
}

/// What a session leaves for the next one: pairs of `u64`, the first one the end of
/// the eviction tail and the number of its parts in use (0 and 0: not described) with
/// [`FREE_LIST_ALL`], then these parts and then the free ones of the forward region, each with address
/// and length.
pub(super) struct FreeList {
    /// End of the tail and its parts in use, by address.
    pub(super) tail: Option<(u64, Vec<(BlockAddr, u64)>)>,
    pub(super) forward: Vec<(BlockAddr, u64)>,
}

impl FreeList {
    /// `tail_low`: as the header says, no part of the tail lies below it.
    fn parse(plain: &[u8], tail_low: u64) -> Option<Self> {
        let u64_at = |b: &[u8]| u64::from_le_bytes(b.try_into().expect("8 bytes"));
        let mut pairs = plain.chunks_exact(16).map(|e| (u64_at(&e[..8]), u64_at(&e[8..])));
        let (end, count) = pairs.next()?;
        let count = count & !FREE_LIST_ALL;
        let runs: Vec<(u64, u64)> = pairs.by_ref().take(usize::try_from(count).ok()?).collect();
        let mut at = tail_low;
        let fits = runs.len() as u64 == count
            && runs.iter().all(|&(addr, len)| {
                let next = addr.saturating_add(len);
                let ok = addr >= at && len > 0 && next <= end && (addr | len).is_multiple_of(BASE_BLOCK as u64);
                at = next;
                ok
            });
        Some(FreeList { tail: (end != 0 && fits).then_some((end, runs)), forward: pairs.collect() })
    }
}

/// First bytes of the free-extent list.
const FREE_LIST_MAGIC: [u8; 8] = *b"sfsl\0f2\0";
/// With the number of parts of the tail: no gap of the forward region is missing.
/// Without it the kernel driver looks for the others before it drops an old version;
/// this engine always does ([`Engine::make_room`]).
const FREE_LIST_ALL: u64 = 1 << 63;
/// Magic, length, nonce and tag.
const FREE_LIST_OVERHEAD: usize = 8 + 4 + 12 + 16;
/// Largest list: 65 000 extents.
const FREE_LIST_MAX: u64 = 1 << 20;

pub(super) fn parse_uuid_hex(hex: &[u8]) -> Option<Uuid> {
    let mut out = [0u8; 16];
    if hex.len() != 32 {
        return None;
    }
    for (b, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
        *b = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

impl Engine {
    /// What dropping the engine does, for a program that ends without: leave
    /// the list of free extents for the next session.  Commits nothing.
    pub fn close(&mut self) {
        self.save_free_list();
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mark for every gap is there once the session has looked for them.
    #[test]
    fn the_list_says_whether_it_has_every_gap() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("t.sfs");
        let key = [7; 32];
        let mut e = Engine::create_with_key(&file, key).unwrap();
        for looked in [false, true] {
            for i in 0..40u8 {
                let path = format!("/{looked}-{i}");
                e.create_unit(&path).unwrap();
                e.write(&path, 0, &[i; 9000]).unwrap();
            }
            if looked {
                e.free_unreachable().unwrap();
                e.write("/true-1", 0, &[1; 9000]).unwrap();
            }
            drop(e);
            e = Engine::open_with_key(&file, key).unwrap();
            let plain = e.open_free_list().unwrap().unwrap();
            assert_eq!(plain[15] & 0x80 != 0, looked);
            assert!(FreeList::parse(&plain, e.header.tail_low).unwrap().tail.is_some());
        }
        let known: u64 = e.alloc.free_forward_parts().iter().map(|p| p.1).sum();
        e.free_unreachable().unwrap();
        assert_eq!(known, e.alloc.free_forward_parts().iter().map(|p| p.1).sum::<u64>());
    }
}
