//! Defragmentation ([`Engine::defrag`]): content blocks move to the front, into
//! the holes that removed and replaced blocks left.

use super::*;

impl Engine {
    /// Compact the forward region by relocating LiveMid fragment blocks to lower
    /// addresses where orphaned holes exist.
    ///
    /// # Algorithm (cold-front compaction)
    ///
    /// 1. Scan all live blocks reachable from the **current** catalog roots (HEAD
    ///    records only — not the full parent chain) to find orphan holes between
    ///    them.
    /// 2. Populate the LiveMid freelist with those holes so [`Allocator::first_fit`]
    ///    can find lower-address slots.
    /// 3. For each live unit whose fragments can be relocated to lower addresses:
    ///    - Copy each relocatable fragment's ciphertext bytes to the lower slot.
    ///    - Build a new [`UnitRecord`] with updated locations and `parent: None`
    ///      (severs the parent chain so old block references become unreachable
    ///      on the next `rebuild_allocator` pass, enabling true space reclaim).
    ///    - Write the new record, update both catalogs (copy-on-write).
    ///    - Call `Self::publish` — atomic commit.  Only after this are the new
    ///      locations durable.
    ///    - Register the old fragment blocks in `region_tags` and free them back
    ///      to the LiveMid freelist for reuse within this session.
    ///
    /// # Crash safety
    ///
    /// Each unit's relocation is published atomically.  A crash before step (d)
    /// leaves the container in the pre-defrag layout (old catalog roots intact).
    /// A crash after step (d) leaves it in the new compacted layout.  The old
    /// blocks at higher addresses become unreachable orphans in both cases.
    ///
    /// # Space reclamation
    ///
    /// Within the current session, freed old blocks re-enter the LiveMid freelist
    /// and may be reused immediately.  On the next `open()` + `rebuild_allocator()`
    /// the `live_hwm` frontier is recomputed from the new (lower) block addresses,
    /// so the apparent container size decreases.
    ///
    /// Not possible inside a write batch or transaction (`Error::Integrity`).
    pub fn defrag(&mut self) -> Result<DefragReport> {
        self.defrag_inner(false)
    }

    /// Defrag with a simulated crash: performs all writes and the flush barrier
    /// but suppresses the final header commit for the **first** unit processed.
    ///
    /// After this call the container is in exactly the state it would be after a
    /// power failure between `flush()` and `commit()` during a real defrag.  The
    /// old catalog roots are still active; all newly-written blocks are durable
    /// but unreachable from any committed header.  On reopen, `rebuild_allocator`
    /// will not find any of the staged new blocks in the live set.
    ///
    /// # Purpose
    ///
    /// Used by integration tests to verify that a crash mid-defrag leaves all
    /// original data intact and readable.
    pub fn defrag_simulate_crash_before_commit(&mut self) -> Result<DefragReport> {
        self.defrag_inner(true)
    }

    /// Shared implementation for [`Self::defrag`] and
    /// [`Self::defrag_simulate_crash_before_commit`].
    fn defrag_inner(&mut self, simulate_crash: bool) -> Result<DefragReport> {
        self.refuse_in_batch("defrag")?;
        // A container before v14 is lifted before the first write (v14).
        self.lift_if_needed()?;
        // C2 fix: apply any pending WAL overlay writes to the committed head
        // before scanning for live block intervals.  Without this, the live-block
        // scan would not see WAL-path data and could treat those blocks as gaps,
        // potentially overwriting them during compaction.
        self.checkpoint()?;
        // A failure keeps the units moved so far and takes the one it met back.
        self.guarded(|e| e.defrag_unguarded(simulate_crash))
    }

    fn defrag_unguarded(&mut self, simulate_crash: bool) -> Result<DefragReport> {
        let mut report = DefragReport::default();

        //
        // Removed units, older records and concurrent strains keep their
        // blocks (`forward_live`).
        self.free_unreachable()?;
        let all_paths: Vec<(Vec<u8>, Uuid)> = self.cat_scan_paths(&[])?;

        // Re-collect (path, uuid) for the move loop.  We collected them above as
        // Vec<(Vec<u8>, Uuid)>; convert paths to String now for cache invalidation.
        let units: Vec<(String, Uuid)> = all_paths
            .into_iter()
            .filter_map(|(k, uuid)| String::from_utf8(k).ok().map(|s| (s, uuid)))
            .collect();

        // I2 — double-free guard: the blocks this run freed and nothing has
        // taken since.  Such a block must not be freed again.
        let mut freed_this_session: std::collections::HashSet<u64> =
            std::collections::HashSet::new();

        for (path, uuid) in units {
            let Some(head_addr) = self.cat_get_uuid(&uuid)? else {
                continue;
            };
            let old_rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;

            // Only compact units that have a Content stream with at least one
            // real (non-hole) fragment.
            let Some(sm) = old_rec.streams[StreamKind::Content as usize].clone() else {
                continue; // directory (meta-only), skip
            };
            if sm.frags.is_empty() {
                continue;
            }

            //
            // Defrag MUST NOT sever the MVCC parent chain or reclaim fragment
            // blocks that hold committed / pinned / historical versions.
            //
            // We skip any unit that:
            //   (a) has a parent record (`old_rec.parent.is_some()`): this unit
            //       IS itself an older version in some chain — relocating and
            //       setting `parent: None` in the new record would sever the link
            //       to all earlier versions and destroy `history()`/`checkout()`.
            //   (b) has any non-empty pin bitmap in its content stream: at least
            //       one commit has pinned fragments of this unit.  Severing the
            //       chain would orphan the blocks that carry those pinned versions.
            //
            // Only units with NO history (single-version, uncommitted) are safe
            // to relocate — they form a trivial one-node chain and there is
            // nothing to sever.
            let has_pins = sm
                .pins
                .iter()
                .any(|p| p.bits.iter().any(|&b| b != 0));
            if old_rec.parent.is_some() || has_pins {
                // This unit has reachable history.  Skip it entirely — correct
                // over thorough.
                continue;
            }

            let mut new_locations: Vec<BlockLoc> = sm.frags.iter().map(|f| f.loc).collect();
            let mut old_locs_to_free: Vec<BlockLoc> = Vec::new();
            let mut any_moved = false;

            for (fi, old_loc) in sm.frags.iter().map(|f| f.loc).enumerate() {
                if is_hole(old_loc) {
                    continue;
                }
                // Packed sub-block fragment (D-2/D-15): its slot is a
                // shared block owned by the session PackAllocator, not a
                // whole-block extent in the LiveMid freelist.  Relocating it via
                // the whole-block compactor would allocate a fresh full block
                // (de-packing) and, worse, the old sub-slot cannot be freed
                // without corrupting co-resident fragments.  Packed blocks are
                // already dense, so skip them — leave them in place.
                if (old_loc.len as u64) < BASE_BLOCK as u64 {
                    continue;
                }
                // Peek: is there a lower free slot in the LiveMid freelist?
                let Some(candidate_addr) =
                    self.alloc.first_fit(old_loc.len, Region::LiveMid)
                else {
                    continue; // no free space at all
                };
                if candidate_addr >= old_loc.addr {
                    continue; // lowest free slot is at the same or higher address
                }

                // Allocate the lower slot.
                let new_blk =
                    self.alloc
                        .alloc_aligned(&mut self.backend, old_loc.len, Region::LiveMid)?;
                // alloc_aligned uses first_fit → must return the same lower address.
                debug_assert!(
                    new_blk.addr < old_loc.addr,
                    "defrag: new block addr ({:#x}) not lower than old ({:#x})",
                    new_blk.addr,
                    old_loc.addr
                );

                // I2: a block an earlier unit of this run left is a gap like any
                // other, its commit is durable; now it is in use again.
                freed_this_session.remove(&new_blk.addr);

                // Copy the ciphertext bytes to the new location (raw copy: the
                // ciphertext is bound to `(uuid, frag, version)` via AEAD/XTS,
                // not to the block address, so a raw copy is valid and the block
                // can be decrypted at the new address using the same ctx).
                let needed =
                    round_up_to_block(old_loc.len as u64).max(BASE_BLOCK as u64) as usize;
                let mut buf = vec![0u8; needed];
                self.backend
                    .read_at(old_loc.addr, &mut buf[..old_loc.len as usize])?;
                // Write full block (ciphertext + zero padding).
                self.backend.write_at(new_blk.addr, &buf)?;

                new_locations[fi] = BlockLoc {
                    addr: new_blk.addr,
                    len: old_loc.len,
                };
                old_locs_to_free.push(old_loc);
                report.blocks_moved += 1;
                report.bytes_relocated += old_loc.len as u64;
                any_moved = true;
            }

            if !any_moved {
                continue;
            }

            // Build a new UnitRecord with updated locations.
            //
            // For units that passed the safety guard above (no parent, no pins),
            // there is no history to sever: this IS the only version, so
            // `parent: None` is correct — the old record (with old block addrs)
            // becomes an unreachable orphan on the next `rebuild_allocator` pass.
            //
            // We do NOT bump the version vector (M1): relocation is
            // content-invariant; bumping would create a spurious version entry
            // that confuses `history()` and `checkout()`.
            let mut new_sm = sm.clone();
            for (f, loc) in new_sm.frags.iter_mut().zip(new_locations) {
                f.loc = loc;
            }
            // NOTE: new_sm.vv is intentionally NOT bumped (pure relocation).

            let new_rec = UnitRecord {
                uuid,
                streams: [
                    Some(new_sm),
                    old_rec.streams[StreamKind::Meta as usize].clone(),
                ],
                parent: None,
                // Carry the strain pointers verbatim (the guard above ensures this is
                // a parent-less leaf, so this is normally empty).
                concurrent_strains: old_rec.concurrent_strains.clone(),
                // defrag relocates ciphertext WITHOUT re-encrypting, so each fragment
                // keeps its suite and tag (a mixed record stays
                // mixed after relocation).
                // Preserve the ORIGINAL author's signed part: defrag only
                // changes at-rest locations (outside the signed part), so an old
                // signed part stays byte-identical, the signature stays valid and
                // record_signer still returns the true author.
                signed: old_rec.signed.clone(),
                db: old_rec.db,
                superseded: Vec::new(),
                written: Written::default(),
                entries_changed: old_rec.entries_changed,
                binding: old_rec.binding.clone(),
            };
            let rec_addr =
                write_unit_record(&mut self.backend, &mut self.alloc, &new_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Preserve)?;
            self.id_catalog
                .put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
            self.key_catalog.put_path(
                &mut self.backend,
                &mut self.alloc,
                path.as_bytes(),
                &uuid,
            )?;

            // Crash-safe publish.
            //
            // If `simulate_crash` is set we suppress the commit for this first
            // unit and then return immediately.  The new blocks are flushed to disk
            // but the old catalog roots remain active — modelling a crash between
            // the flush barrier and the header commit.
            if simulate_crash {
                let old_suppress = self.suppress_commit;
                self.suppress_commit = true;
                let r = self.publish();
                self.suppress_commit = old_suppress;
                r?;
                // Stop after the first simulated crash — return the partial report.
                return Ok(report);
            }

            self.publish()?;

            // After the durable publish, release old fragment blocks back to the
            // LiveMid freelist so they can be reused within this session.
            for old_loc in &old_locs_to_free {
                // I2: guard against double-free within this defrag session.
                debug_assert!(
                    !freed_this_session.contains(&old_loc.addr),
                    "defrag I2: double-free detected for block {:#x}",
                    old_loc.addr
                );
                if freed_this_session.insert(old_loc.addr) {
                    self.alloc
                        .register_live_block(old_loc.addr, Region::LiveMid);
                    self.alloc.free(*old_loc);
                }
            }

            // I3 — bytes_reclaimed_estimate: count only the genuinely-reclaimed
            // orphan fragment blocks.  We do NOT count the old head record here
            // because that record is NOT freed within this session — it remains
            // on disk until the next `rebuild_allocator` pass discovers it is
            // unreachable.  Adding it would overcount and mislead callers.
            for &old_loc in &old_locs_to_free {
                report.bytes_reclaimed_estimate +=
                    round_up_to_block(old_loc.len as u64).max(BASE_BLOCK as u64);
            }

            report.units_compacted += 1;

            // Invalidate the resolve cache for this path — the unit record address
            // and catalog roots changed.
            self.resolve_cache.lock().unwrap().remove(&path);
        }

        Ok(report)
    }
}
