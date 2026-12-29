//! What is allocated, found again when a container opens: the live blocks from the
//! catalogs, the eviction tail by a scan.

use super::*;

/// Push `max_end` past every node block of a trie (primary + backup of each
/// node), starting from `root`.  Each node occupies `2 × BASE_BLOCK` bytes.
fn collect_trie_frontier(
    b: &Backend,
    root: BlockAddr,
    crypto: &crate::catalog::trie::NodeCrypto,
    max_end: &mut u64,
) -> Result<()> {
    if root == 0 {
        return Ok(());
    }
    crate::catalog::trie::Trie::for_each_node_block(b, root, crypto, &mut |addr| {
        *max_end = (*max_end).max(addr + 2 * BASE_BLOCK as u64);
    })
}

impl Engine {
    /// Rebuild the allocator's live set from the committed catalogs (O(1) mount).
    ///
    /// Walks the catalog tries and every live unit's HEAD record only (v11,
    /// D-17) and pushes the allocator's forward frontier past the highest live
    /// forward-region block, so fresh allocations never overwrite live data after
    /// a reopen.  Under the in-place model the head names every current fragment
    /// block, so no parent-chain walk is needed — the frontier is O(live) not
    /// O(device).  All live blocks (catalog nodes, records, fragment locations)
    /// are forward-region (`CatalogHead`/`LiveMid`); the allocator invariant
    /// `live_hwm ≥ head_hwm` means a single frontier covers both.  The tail scan
    /// lower bound is read from the header's `tail_low` (sanity-clamped), so mount
    /// cost is independent of container size and history depth.
    ///
    /// Also scans the `EvictionTail` region and registers each discovered
    /// evicted block in the allocator's `region_tags` map via
    /// `register_eviction_tail_block`.  This allows a subsequent `evict()` call
    /// to call `free(loc)` on those blocks and actually reclaim their space —
    /// without registration, `free` silently no-ops for blocks that were written
    /// in a previous session.
    ///
    /// Where the last session left its list, the tail is known from it and not
    /// looked at.  Returns the free parts of the forward region the list names.
    pub(super) fn rebuild_allocator(&mut self) -> Result<Vec<(BlockAddr, u64)>> {
        self.alloc.number_records_for(self.header.commit_seq + 1);
        let mut max_end: u64 = 2 * BASE_BLOCK as u64; // data region start

        let bump = |addr: BlockAddr, size: u64, max_end: &mut u64| {
            if addr != 0 {
                *max_end = (*max_end).max(addr + size);
            }
        };

        // v13: the header records the forward frontier of the writer
        // that published it, so open does not walk the catalogs and decode every
        // head record (O(units) node and record reads).  The walk below runs
        // only when the frontier is not recorded: a v12 container before its
        // lift to v14 (a v14 header always records it), or a recorded frontier
        // past the end of the backend.
        let recorded_frontier = self.header.frontier;
        if recorded_frontier == 0 || recorded_frontier > self.backend.len() {
            max_end = self.walk_forward_frontier(max_end)?;
        } else {
            max_end = max_end.max(recorded_frontier);
        }

        // 1b. WriterSet blob block: if a Writer-Set blob is stored,
        //     push max_end past its block so re-allocations never overwrite it.
        if let Some(ws_field) = self.header.writer_set {
            let (addr, len) = decode_blob_loc(ws_field);
            if addr != 0 && len != 0 {
                bump(addr, round_up_to_block(len), &mut max_end);
            }
        }
        // 1c. Key-ring blob: same as the Writer-Set blob.
        if let Some((addr, end)) = key_ring_extent(&self.header) {
            bump(addr, end - addr, &mut max_end);
        }

        self.alloc.set_forward_frontier(max_end);
        let list = self.read_free_list()?;
        let (tail, forward) = list.map_or((None, Vec::new()), |l| (l.tail, l.forward));
        self.rebuild_tail(max_end, tail)?;
        if (max_end..self.alloc.tail_low()).contains(&self.header.tail_low) {
            self.alloc.tail_was_raised();
        }
        Ok(forward)
    }

    /// End of the live forward region, reconstructed by walking every node of
    /// both catalogs (and of the change set) and every head record with its
    /// fragment locations.  O(units); used by open when the header does not
    /// record the frontier, and by [`Self::verify_recorded_frontier`].
    fn walk_forward_frontier(&self, start: u64) -> Result<u64> {
        self.walk_forward_frontier_mode(start, false)
    }

    /// [`Self::walk_forward_frontier`]; with `exact`, a record or fragment
    /// ends at `addr + len` instead of `addr + round_up_block(len)`.  The
    /// default over-estimates by up to one block for packed (not block-aligned)
    /// records and fragments, which is safe for open but not a bound to
    /// compare a recorded frontier against.
    fn walk_forward_frontier_mode(&self, start: u64, exact: bool) -> Result<u64> {
        let mut max_end = start;
        let bump = |addr: BlockAddr, size: u64, max_end: &mut u64| {
            if addr != 0 {
                *max_end = (*max_end).max(addr + size);
            }
        };
        let extent = |len: u64| if exact { len } else { round_up_block(len) };

        // 1. Catalog trie nodes (reachable from both roots, and the change set).
        let trie_crypto = crate::catalog::trie::NodeCrypto::new(self.header.cipher, &self.root_key);
        collect_trie_frontier(&self.backend, self.header.roots.key_root, &trie_crypto, &mut max_end)?;
        collect_trie_frontier(&self.backend, self.header.roots.id_root, &trie_crypto, &mut max_end)?;
        collect_trie_frontier(&self.backend, self.changes.trie_root(), &trie_crypto, &mut max_end)?;

        // 2. Every live unit — HEAD record only (v11, D-17 O(1) mount).
        //
        // Under the in-place model the live region holds ONLY current versions:
        // every live fragment block is named by its unit's HEAD record's
        // `locations[]`, and superseded versions live in the eviction tail (not
        // the forward region).  So the forward frontier is the max end over head
        // records + catalog nodes — an O(live) walk.  The parent chain is pure
        // lineage metadata now; walking it (the old O(device) mount cost, ~300×)
        // is no longer needed to find live blocks.
        let entries = self.cat_scan_all()?;
        for (_uuid, head_addr) in entries {
            // Use raw_size to compute the on-disk footprint without decrypting.
            let raw_size = unit_record_raw_size(&self.backend, head_addr, self.header.cipher)?;
            bump(head_addr, extent(raw_size), &mut max_end);
            // Decrypt ONLY the head to walk its current fragment locations.
            // Signature verification is skipped here (structural space accounting only).
            let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, crate::container::header::SignMode::Unsigned, &[0u8; 32], None, &NO_CONTAINER)?;
            self.mount_head_decodes.fetch_add(1, Ordering::Relaxed);
            for sm in rec.streams.iter().flatten() {
                for loc in sm.frags.iter().map(|f| f.loc) {
                    bump(loc.addr, extent(loc.len as u64), &mut max_end);
                }
            }
        }
        Ok(max_end)
    }

    /// Test and diagnostics hook: walk the catalogs and head records
    /// and return `(recorded, live_end, open_walk)`: the header's frontier, the
    /// block-rounded end of the last live byte, and the frontier an open
    /// without a recorded one computes (up to one block above `live_end`, see
    /// [`Self::walk_forward_frontier_mode`]).  A healthy recorded frontier is
    /// at or above `live_end`; below it, new allocations would overwrite live
    /// blocks.
    #[doc(hidden)]
    pub fn verify_recorded_frontier(&self) -> Result<(u64, u64, u64)> {
        let exact = self.walk_forward_frontier_mode(2 * BASE_BLOCK as u64, true)?;
        let open = self.walk_forward_frontier_mode(2 * BASE_BLOCK as u64, false)?;
        Ok((self.header.frontier, round_up_to_block(exact), round_up_to_block(open)))
    }

    /// `true` while the change set is tracked (format v13): the next
    /// [`Self::commit_scope`] whose parent has the same scope takes the fast
    /// path.  `false` after a v12 migration, key rotation or scan recovery
    /// until the next commit.
    #[doc(hidden)]
    pub fn change_set_tracked(&self) -> bool {
        self.changes.is_known()
    }

    /// The content of `uuid` as the catalogs name it, `None` for no such unit.
    /// The signature is not checked: the Writer-Set may not be loaded yet.
    fn committed_content(&self, uuid: &Uuid) -> Result<Option<StreamMeta>> {
        let Some(addr) = self.cat_get_uuid(uuid)? else { return Ok(None) };
        let rec = read_unit_record(&self.backend, addr, self.header.cipher, &self.root_key, crate::container::header::SignMode::Unsigned, &[0u8; 32], None, &NO_CONTAINER)?;
        Ok(rec.streams[StreamKind::Content as usize].clone())
    }

    /// Steps 3 and 4 of [`Self::rebuild_allocator`]: register the eviction
    /// tail above `max_end` and undo uncommitted in-place overwrites.  `listed`:
    /// the tail as the last session left it, with its end.
    fn rebuild_tail(&mut self, max_end: u64, listed: Option<(u64, Vec<(BlockAddr, u64)>)>) -> Result<()> {
        // 3. Scan the EvictionTail region and register each existing evicted block
        //    in the allocator's region_tags so a subsequent evict() can free them.
        //
        //    The EvictionTail grows DOWNWARD from EOF.  Its blocks occupy the
        //    range `[max_end, wal_start)` — everything above the live forward
        //    data but below the WAL reservation (or EOF when no WAL).
        //
        //    `register_eviction_tail_block` will lower `tail_low` for each block
        //    found so that future forward allocations cannot collide with tail blocks.
        //
        //    C1 fix: when WAL is present, cap container_len at wal_region_offset so
        //    we never scan or register WAL bytes as eviction-tail blocks, and
        //    restore the allocator's WAL reservation so grow_for stays bounded.
        let wal_offset = self.header.wal_region_offset;
        let container_len = if wal_offset != 0 {
            // Restore the WAL reservation so all subsequent alloc ops stay bounded.
            self.alloc.set_wal_reservation(wal_offset);
            // Eviction tail lives in [max_end, wal_offset), not [max_end, EOF).
            wal_offset
        } else {
            self.backend.len()
        };
        // A session that ended well, and none since has written anything: there is
        // nothing to undo.  Before, every open read every old version.
        // A file that goes on behind the WAL region was made longer by a session that
        // crashed: it is cut below.
        let wal_end = wal_offset + WAL_REGION_SIZE;
        let longer = wal_offset != 0 && !self.backend.is_fixed_device() && self.backend.len() > wal_end;
        if let Some((_, runs)) = listed.filter(|l| l.0 == container_len && !longer) {
            self.alloc.adopt_tail(runs, container_len);
            return Ok(());
        }
        // v11 (D-17) O(1) mount: use the header's persisted `tail_low` as the tail
        // scan LOWER bound instead of scanning the whole free gap from the forward
        // frontier.  Two safety checks keep this correct:
        //
        //  * Sanity clamp: a `tail_low` outside `[frontier, container_len]` is an
        //    untrusted / stale hint (e.g. a recovery default of 0) → full scan.
        //  * Crash-window probe: `header.tail_low` is the COMMITTED watermark, but
        //    an uncommitted in-place overwrite writes its undo copy to the tail
        //    (lowering the real watermark) BEFORE the commit that would publish it.
        //    Those undo images sit BELOW `header.tail_low` and MUST be found for
        //    rollback.  The tail packs contiguously downward and the space beneath
        //    the real bottom is zero, so if the block just below `header.tail_low`
        //    is non-zero an uncommitted extension is present → full scan from the
        //    frontier (rare, recovery only).  Otherwise the header watermark is
        //    authoritative → O(1).
        let frontier_aligned = round_up_to_block(max_end);
        let hinted_tail_low = self.header.tail_low;
        let scan_from = if hinted_tail_low < frontier_aligned || hinted_tail_low > container_len {
            max_end
        } else if hinted_tail_low > frontier_aligned {
            let probe_addr = hinted_tail_low - BASE_BLOCK as u64;
            let mut probe = vec![0u8; BASE_BLOCK as usize];
            self.backend.read_at(probe_addr, &mut probe)?;
            if probe.iter().any(|&x| x != 0) {
                max_end // uncommitted crash-window tail extension → full scan
            } else {
                hinted_tail_low // clean committed watermark → O(1)
            }
        } else {
            // hinted_tail_low == frontier_aligned: empty tail, nothing to scan.
            hinted_tail_low
        };
        // Scan from the (clamped) tail low watermark up to the usable boundary.
        let mut scanned = self.scan_tail_blocks(scan_from, container_len)?;
        let active_seq = self.header.commit_seq;
        // Every publish commits the allocator's `tail_low` and its own
        // `commit_seq`.  With a trusted watermark a tail block is therefore
        // uncommitted when it lies below `header.tail_low` or names a later
        // `target_commit_seq`: the crashed (or rolled back) session wrote it
        // after its last commit.  Undo images among them are applied below.
        // The rest are history copies of a superseding write that never
        // landed, i.e. duplicates of versions that are still live.  They are
        // neither registered nor kept: registered, they became tail history,
        // and once a rotation or re-cipher resealed the live block a lookup of
        // that version read the copy under the old key or suite
        // (`read_at_commit` returned wrong bytes for XTS content).  Their magic
        // is cleared after the undo pass, so a later commit that reaches the
        // same sequence number does not adopt them.  An untrusted watermark
        // (recovery default) keeps the old behaviour: everything counts.
        let hint_trusted = hinted_tail_low >= frontier_aligned && hinted_tail_low <= container_len;
        let uncommitted = |b: &crate::retention::ScannedEvictedBlock| {
            hint_trusted && (b.loc_addr < hinted_tail_low || b.target_commit_seq > active_seq)
        };
        let stale: Vec<u64> = scanned.iter().filter(|b| uncommitted(b)).map(|b| b.loc_addr).collect();
        // Below a trusted `header.tail_low` only an uncommitted extension
        // counts: blocks written after the last commit, which name a later
        // `target_commit_seq`.  Other valid-looking blocks there are stale
        // copies of committed ones: a WAL-mode move of the top block leaves
        // the old tail and WAL bytes in place (`grow_for`), the WAL end trips
        // the probe above, and the full scan registered the old copies as
        // tail.  `tail_low` then sank to the frontier and the next move copied
        // the whole file (the file doubled with every move).  The
        // uncommitted extension is not gap-free: a failed operation inside
        // the batch releases its copies, and a block of a non-WAL move lies
        // across the watermark.  A rule that kept only a gap-free chain from
        // the watermark dropped undo images below such a gap, and their slots
        // stayed overwritten.
        if scan_from < hinted_tail_low && hint_trusted {
            scanned.retain(|b| b.loc_addr >= hinted_tail_low || b.target_commit_seq > active_seq);
        }
        let mut undo_applied = false;
        let mut blocks: Vec<(BlockAddr, u32)> = Vec::new();
        for b in scanned.iter().filter(|b| !uncommitted(b)) {
            self.alloc.register_eviction_tail_block(b.loc_addr, b.encoded_len);
            blocks.push((b.loc_addr, b.encoded_len));
        }
        // What `evict` dropped, and other gaps between the blocks, is free
        // again.  Before, it was not: a tail only ever grew.
        if hint_trusted {
            blocks.sort_unstable();
            self.alloc.set_tail(self.alloc.tail_low(), container_len, &blocks);
        }

        // v11 (D-17) crash recovery — UNDO uncommitted in-place overwrites.
        //
        // An in-place overwrite copies the OLD block to the tail (fsync) BEFORE
        // destroying the live slot, and only THEN commits the header.  A tail
        // block that carries `inplace_addr != 0` with `target_commit_seq >
        // active commit_seq` therefore records an overwrite whose header commit
        // never landed: the live slot at `inplace_addr` may hold a half-applied /
        // torn new version that the (still-active) old header does not name.
        // Restore the slot from the undo image so the current version reads the
        // pre-overwrite bytes.  Idempotent (re-running rewrites the same bytes),
        // so a crash mid-recovery is safe.  A committed overwrite
        // (`target_commit_seq <= active`) leaves the tail block as pure history.
        //
        // In WAL mode the scan above stops at the committed WAL start.  A
        // session that moved the top block (tail ⊕ WAL) up (`grow_for`) and
        // crashed before the publish wrote its undo images into the moved tail,
        // above the committed WAL end; the committed block itself stayed intact
        // (`Allocator::protected_top`).  Those images are applied as well (Arc
        // 23: they were missed and the committed fragment no longer
        // authenticated).  They are not registered: that range is not part of
        // the committed layout.
        //
        // An image is applied only where the committed head of its unit has that
        // version in that slot.  The scan goes through blocks no commit names,
        // and without encryption these can hold a file that holds a container:
        // before, the undo images of that one were written over other files.  A
        // block of a committed state lies on whole blocks before the frontier.
        let mut undo: Vec<crate::retention::ScannedEvictedBlock> =
            scanned.iter().filter(|b| b.inplace_addr != 0 && b.target_commit_seq > active_seq).cloned().collect();
        if wal_offset != 0 {
            let file_len = self.backend.len();
            if file_len > wal_end {
                let above = self.scan_tail_blocks(wal_end, file_len)?;
                undo.extend(above.into_iter().filter(|b| b.inplace_addr != 0 && b.target_commit_seq > active_seq));
            }
        }
        let mut heads: HashMap<Uuid, Option<Option<StreamMeta>>> = HashMap::new();
        undo.retain(|b| {
            let end = b.inplace_addr.saturating_add(round_up_block(u64::from(b.length)));
            if b.inplace_addr < 2 * BASE_BLOCK as u64 || !b.inplace_addr.is_multiple_of(BASE_BLOCK as u64) || end > round_up_to_block(max_end) {
                return false;
            }
            let head = heads.entry(b.uuid).or_insert_with(|| self.committed_content(&b.uuid).ok());
            // A head that does not read says nothing against the image.
            let Some(head) = head else { return true };
            let slot = head.as_ref().and_then(|sm| sm.frags.get(b.frag as usize));
            slot.is_some_and(|e| e.version == b.old_version && e.loc.addr == b.inplace_addr && e.loc.len == b.length)
        });
        for b in &undo {
            {
                let mut buf = vec![0u8; b.encoded_len as usize];
                self.backend.read_at(b.loc_addr, &mut buf)?;
                let ev = EvictedBlock::decode(&buf, b.length as usize, alt_suites(self.header.cipher))?;
                // Write the pre-overwrite ciphertext back into the live slot,
                // padded to its block footprint (matching how it was written).
                let mut slot = vec![0u8; round_up_block(ev.bytes.len() as u64) as usize];
                slot[..ev.bytes.len()].copy_from_slice(&ev.bytes);
                self.backend.write_at(b.inplace_addr, &slot)?;
                undo_applied = true;
            }
        }
        if undo_applied {
            self.backend.flush()?;
        }
        // The undo images are durable in their slots now; clear the magic of
        // every uncommitted tail block (see above).  A read-only open leaves
        // them: it neither registers them nor commits.
        if !stale.is_empty() && !self.read_only {
            let zeros = vec![0u8; BASE_BLOCK as usize];
            for addr in &stale {
                self.backend.write_at(*addr, &zeros)?;
            }
            self.backend.flush()?;
        }
        // The next open need not look below the tail again.
        if hint_trusted && scan_from < hinted_tail_low && !self.read_only {
            self.backend.zero_block(hinted_tail_low - BASE_BLOCK as u64)?;
        }

        // The committed WAL region ends the committed layout (`enable_wal`,
        // `grow_for` and recovery keep it flush at the end of file).  Bytes
        // above it are what a crashed session moved up and never published;
        // their undo images were applied above.  Drop them: `grow_for` counts
        // everything above `tail_low` as the block it moves, so after each such
        // crash the next move copied and doubled them (40 crashed
        // rounds grew a 600 KB container to 100 GB).
        if longer && !self.read_only {
            self.backend.shrink(wal_end)?;
            self.backend.flush()?;
        }

        Ok(())
    }
}
