//! Units with concurrent versions: finding them, reading a version, and resolving.
//!
//! A unit two replicas changed at the same time has several strains.  The first
//! is what reads give; the others stay until [`Engine::resolve_conflict`].

use super::*;

/// Build a [`StrainInfo`] from a `UnitRecord`.
///
/// Returns `Err(Integrity)` if the record has no content stream.
fn strain_info_from_record(rec: &UnitRecord, message: String) -> Result<StrainInfo> {
    let sm = rec.streams[crate::unit::StreamKind::Content as usize]
        .as_ref()
        .ok_or_else(|| {
            Error::Integrity("strain_info_from_record: no content stream".into())
        })?;
    let size = stream_byte_len(sm);
    let present: Vec<bool> = sm.frags.iter().map(|f| !is_hole(f.loc)).collect();
    Ok(StrainInfo {
        message,
        vv: sm.vv.clone(),
        size,
        frag_versions: sm.versions().collect(),
        present,
        last_frag_length: sm.last_frag_length,
        fragsize_exp: sm.fragsize_exp,
    })
}

/// Format a one-line "Marker + Message" for a strain (§5).
///
/// `index == 0` is the primary strain; `index >= 1` are concurrent (diverged)
/// strains.  The message names the strain kind, its logical size, and its
/// version-vector position so a surface can tell coexisting strains apart.
fn strain_message(index: usize, sm: &StreamMeta) -> String {
    let size = stream_byte_len(sm);
    if index == 0 {
        format!("primary strain — {size} bytes @ VV {:?}", sm.vv)
    } else {
        format!(
            "conflict: concurrent strain #{index} (diverged edit) — {size} bytes @ VV {:?}",
            sm.vv
        )
    }
}

impl Engine {
    /// Return `true` iff the primary head for `key` has any concurrent strains.
    ///
    /// This is `O(1)` per call (reads only the head unit record for the primary).
    /// Returns `false` for units with no content stream (directories).
    pub fn has_conflict(&self, key: &[u8]) -> Result<bool> {
        let uuid = self.uuid_of_sync_key(key)?
            .ok_or_else(|| Error::NotFound("has_conflict: key not found".into()))?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound("has_conflict: no record for uuid".into()))?;
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        Ok(!rec.concurrent_strains.is_empty())
    }

    /// Return strain summaries for the unit at `key`: primary strain first,
    /// then each concurrent strain in registration order.
    ///
    /// Each [`StrainInfo`] carries the VV and logical byte size.
    /// When there is only one strain (no conflict), returns a single-element vec.
    ///
    /// A unit without a content stream (a directory) yields one strain with no
    /// fragments, its VV the Meta stream's.
    ///
    /// Returns `Err(NotFound)` if `key` is not registered.
    pub fn unit_strains(&self, key: &[u8]) -> Result<Vec<StrainInfo>> {
        let uuid = self.cat_get_path(key)?
            .ok_or_else(|| Error::NotFound("unit_strains: key not found".into()))?;
        self.unit_strains_of(uuid)?
            .ok_or_else(|| Error::NotFound("unit_strains: no record for uuid".into()))
    }

    /// [`Self::unit_strains`] of the unit `uuid`, also for a unit without a
    /// path (an open name conflict).  `None` when the uuid has no
    /// record.
    pub fn unit_strains_of(&self, uuid: Uuid) -> Result<Option<Vec<StrainInfo>>> {
        let Some(head_addr) = self.cat_get_uuid(&uuid)? else {
            return Ok(None);
        };
        let primary_rec =
            read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;

        let mut out = Vec::new();

        // A unit without content (a directory, D-13) has one strain and no
        // fragments: its metadata merges last-writer-wins and never splits.
        // Before this was an error, and the sync, which asks every
        // pulled unit for its strains, failed for every container holding a
        // directory with metadata (every `mkdir` through the mount).
        if primary_rec.streams[StreamKind::Content as usize].is_none() {
            let vv = primary_rec.streams[StreamKind::Meta as usize]
                .as_ref()
                .map(|sm| sm.vv.clone())
                .unwrap_or_default();
            out.push(StrainInfo {
                message: "primary strain — no content".to_string(),
                vv,
                size: 0,
                frag_versions: Vec::new(),
                present: Vec::new(),
                last_frag_length: 0,
                fragsize_exp: 0,
            });
            return Ok(Some(out));
        }

        // Primary strain.
        {
            let msg = primary_rec.streams[StreamKind::Content as usize]
                .as_ref()
                .map(|sm| strain_message(0, sm))
                .unwrap_or_else(|| "primary strain".to_string());
            out.push(strain_info_from_record(&primary_rec, msg)?);
        }

        // Concurrent strains.
        for (i, &strain_addr) in primary_rec.concurrent_strains.iter().enumerate() {
            let strain_rec =
                read_unit_record(&self.backend, strain_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
            let msg = strain_rec.streams[StreamKind::Content as usize]
                .as_ref()
                .map(|sm| strain_message(i + 1, sm))
                .unwrap_or_else(|| format!("conflict: concurrent strain #{}", i + 1));
            out.push(strain_info_from_record(&strain_rec, msg)?);
        }

        Ok(Some(out))
    }

    /// Read and return the plaintext content of the strain at `strain_index` for `path`.
    ///
    /// `strain_index == 0` returns the primary head's content (same as `read`).
    /// `strain_index == 1..N` returns the content of the corresponding concurrent strain.
    ///
    /// Returns `Err(NotFound)` if the index is out of range and `Err(Integrity)`
    /// if a block of the strain has not arrived in this replica.
    pub fn read_strain(&self, path: &str, strain_index: usize) -> Result<Vec<u8>> {
        if strain_index == 0 {
            // Primary strain: delegate to normal read.
            return self.read(path);
        }
        let (rec, sm) = self.strain_stream(path.as_bytes(), strain_index)?;
        self.assemble_head_stream(&rec, &sm)
    }

    /// The record and the content stream of concurrent strain `strain_index`
    /// (from 1) of the unit at `key`.
    pub(super) fn strain_stream(&self, key: &[u8], strain_index: usize) -> Result<(UnitRecord, StreamMeta)> {
        let uuid = self.cat_get_path(key)?
            .ok_or_else(|| Error::NotFound("read_strain: key not found".into()))?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound("read_strain: no record for uuid".into()))?;
        let head = self.read_head_record(head_addr)?;
        let strain_addr = strain_index
            .checked_sub(1)
            .and_then(|i| head.concurrent_strains.get(i).copied())
            .ok_or_else(|| Error::NotFound(format!("read_strain: strain index {strain_index} out of range")))?;
        let mut rec = self.read_head_record(strain_addr)?;
        let sm = rec.streams[StreamKind::Content as usize]
            .take()
            .ok_or_else(|| Error::NotFound("read_strain: strain has no content stream".into()))?;
        Ok((rec, sm))
    }

    /// Resolve a conflict on the unit at `key` using the supplied [`Resolution`].
    ///
    /// If there is no conflict (`concurrent_strains` is empty) this is a no-op.
    /// Otherwise, the chosen/merged content is re-chunked as a new primary
    /// `StreamMeta` whose VV is the join of all strain VVs bumped by one local
    /// counter, and `concurrent_strains` is cleared.  A single atomic
    /// `publish()` finalises the change.
    pub fn resolve_conflict(&mut self, key: &[u8], r: Resolution) -> Result<()> {
        self.settle_wal_all()?;
        self.guarded(|e| e.resolve_conflict_unguarded(key, r))
    }

    /// Drop the strains of the unit at `key` whose records do not read
    /// (damaged on disk) and return how many there were; the primary strain
    /// and every readable one stay.
    ///
    /// A strain that does not read ends every import of the unit, so every
    /// sync round, and [`Self::resolve_conflict`]: none of them drops a state
    /// it cannot name.  This is the repair, on the user's order
    /// only.  What the strain held is lost on this replica; the next sync
    /// round brings it back from a replica or store that still has it, since
    /// no version vector here covers it.  The head keeps its author's signed
    /// part: the strain list is not in it.
    pub fn drop_unreadable_strains(&mut self, key: &[u8]) -> Result<usize> {
        self.guarded(|e| e.drop_unreadable_strains_unguarded(key))
    }

    fn drop_unreadable_strains_unguarded(&mut self, key: &[u8]) -> Result<usize> {
        let uuid = self.cat_get_path(key)?
            .ok_or_else(|| Error::NotFound("drop_unreadable_strains: key not found".into()))?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound("drop_unreadable_strains: no record for uuid".into()))?;
        let mut head = self.read_head_record(head_addr)?;
        let mut kept = Vec::with_capacity(head.concurrent_strains.len());
        for &addr in &head.concurrent_strains {
            match self.read_head_record(addr) {
                Ok(_) => kept.push(addr),
                // The device failed, not the record (an address past the end
                // of the container is a damaged one).
                Err(Error::Io(e)) if e.kind() != std::io::ErrorKind::UnexpectedEof => return Err(Error::Io(e)),
                Err(_) => {}
            }
        }
        let dropped = head.concurrent_strains.len() - kept.len();
        if dropped == 0 {
            return Ok(0);
        }
        head.concurrent_strains = kept;
        let addr = write_unit_record(&mut self.backend, &mut self.alloc, &head, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Preserve)?;
        self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, addr)?;
        self.publish()?;
        Ok(dropped)
    }

    fn resolve_conflict_unguarded(&mut self, key: &[u8], r: Resolution) -> Result<()> {
        let uuid = self.cat_get_path(key)?
            .ok_or_else(|| Error::NotFound("resolve_conflict: key not found".into()))?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound("resolve_conflict: no record for uuid".into()))?;
        let primary_rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;

        // No-op if no conflict.
        if primary_rec.concurrent_strains.is_empty() {
            return Ok(());
        }

        // On an Altrecord: the Meta MAC and the binding of the v14 form.
        // The resolution replaces every Content fragment, each new
        // one stamped with its MAC, so the old ones are not read for one.
        let primary_rec = self.head_for_write(primary_rec, false)?;

        let primary_sm = primary_rec.streams[StreamKind::Content as usize]
            .as_ref()
            .cloned()
            .unwrap_or_else(empty_content_stream);

        // 1. Compute resolved_vv = join of all strain VVs, then bump.
        let mut resolved_vv = primary_sm.vv.clone();
        for &strain_addr in &primary_rec.concurrent_strains {
            let strain_rec = read_unit_record(&self.backend, strain_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
            if let Some(sm) = &strain_rec.streams[StreamKind::Content as usize] {
                resolved_vv = resolved_vv.join(&sm.vv);
            }
        }
        let sync_id = resolved_vv.bump(self.local_alias)?;

        // 2. The resolved content: the bytes given, or the stream to read one
        // new fragment at a time from.  A block of it that has not arrived
        // ends the resolution before it writes anything.  Before, a chosen
        // strain was built in memory and its holes were written out as zeros.
        enum Chosen {
            Bytes(Vec<u8>),
            Strain(Box<(UnitRecord, StreamMeta)>),
        }
        let chosen = match r {
            Resolution::ChooseStrain(0) => Chosen::Strain(Box::new((primary_rec.clone(), primary_sm.clone()))),
            Resolution::ChooseStrain(i) => Chosen::Strain(Box::new(self.strain_stream(key, i)?)),
            Resolution::MergedContent(b) => Chosen::Bytes(b),
        };
        let (resolved_len, chosen_exp) = match &chosen {
            Chosen::Bytes(b) => (b.len() as u64, 0),
            Chosen::Strain(strain) => {
                let sm = &strain.1;
                (0..sm.frags.len()).try_for_each(|f| check_arrived(sm, f))?;
                (stream_byte_len(sm), sm.fragsize_exp)
            }
        };
        check_unit_size(resolved_len)?;

        // The new head replaces every fragment of the primary and carries no
        // pins: a block a commit pins goes to the eviction tail first, as in
        // `truncate` and `extend` (D-17).  Before, the pins were dropped with
        // the old head and a read at that commit failed right after the
        // resolution ("superseded fragment … not found in tail").
        {
            let mut old_sm = primary_sm.clone();
            for f in 0..old_sm.frags.len() {
                self.evict_if_pinned(&uuid, &mut old_sm, f)?;
            }
        }

        // 3. The new primary StreamMeta.  Its fragments are as large as those
        // of the primary, or larger when the content needs it: a long strain
        // over a short primary had one of 4 KiB for each 4 KiB.
        let exp = derive_fragsize_exp(resolved_len.max(1), FRAGSIZE_FLOOR_EXP, MAX_FRAGSIZE_EXP)
            .max(chosen_exp)
            .max(if primary_sm.frags.is_empty() { 0 } else { primary_sm.fragsize_exp });
        let fragsize = 1u64 << exp;
        let n_frags = resolved_len.div_ceil(fragsize) as usize;

        let sealer = self.sealer(uuid, self.header.content_cipher, exp)?;
        let per_window = seal::window(exp);
        let mut new_frags = vec![FragEntry::hole(sealer.suite); n_frags];
        let mut sealed_any = false;

        let new_ver = crate::block::pack_dot(self.local_alias, sync_id);

        for from in (0..n_frags).step_by(per_window) {
            let mut plains = Vec::new();
            for frag in from..n_frags.min(from + per_window) {
                let frag_start = frag as u64 * fragsize;
                let frag_end = (frag_start + fragsize).min(resolved_len);
                let bytes = match &chosen {
                    Chosen::Bytes(b) => b[frag_start as usize..frag_end as usize].to_vec(),
                    Chosen::Strain(strain) => {
                        let (rec, sm) = &**strain;
                        let per_new = 1usize << (exp - sm.fragsize_exp);
                        let old = frag * per_new..((frag + 1) * per_new).min(sm.frags.len());
                        // Holes stay holes.  If there is nothing else, the last
                        // one is sealed, as in `stage_rechunk`.
                        let last_alone = frag + 1 == n_frags && !sealed_any;
                        if !last_alone && sm.frags[old.clone()].iter().all(|f| is_hole(f.loc)) {
                            continue;
                        }
                        let mut content = vec![0u8; (frag_end - frag_start) as usize];
                        for f in old.clone() {
                            if let Some(part) = self.head_fragment(rec, sm, f)? {
                                content[(f - old.start) << sm.fragsize_exp..][..part.len()].copy_from_slice(&part);
                            }
                        }
                        content
                    }
                };
                sealed_any = true;
                plains.push(seal::Plain { frag, version: new_ver, bytes });
            }
            for s in sealer.seal(plains)? {
                // Packed-or-aligned placement (D-2/D-15).
                let loc = self.place_content_fragment(&s.block)?;
                new_frags[s.frag] = FragEntry { version: new_ver, mac: s.mac, loc, suite: sealer.suite, tag: s.tag };
                self.stamp_fragment(uuid, s.frag as FragIndex);
            }
        }

        let new_last_frag_length = if n_frags == 0 {
            0u32
        } else {
            crate::block::last_frag_length(resolved_len, exp)
        };

        let new_sm = StreamMeta {
            frags: new_frags,
            vv: resolved_vv,
            fragsize_exp: exp,
            last_frag_length: new_last_frag_length,
            pins: Vec::new(),
        };

        let new_rec = UnitRecord {
            uuid,
            streams: [Some(new_sm), primary_rec.streams[StreamKind::Meta as usize].clone()],
            parent: Some(head_addr),
            concurrent_strains: Vec::new(), // CLEARED
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            db: primary_rec.db,   // C-12: preserve DbHead across conflict resolution
            // §5: record the SECOND superseding edge(s).  `parent` is the
            // first edge (the previous primary head in this replica's linear
            // lineage); the resolved-away concurrent strain heads are the merge's
            // other back-edges.  Together they make the merge's two
            // superseding edges discoverable by history/audit tooling.
            superseded: primary_rec.concurrent_strains.clone(),
            written: Written::default(),
            entries_changed: None,
            binding: primary_rec.binding.clone(),
        };
        let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &new_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;
        self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        self.key_catalog.put_path(&mut self.backend, &mut self.alloc, key, &uuid)?;
        // Invalidate cache.
        if let Ok(key_str) = std::str::from_utf8(key) {
            self.resolve_cache.lock().unwrap().remove(key_str);
        }
        self.publish()
    }
}
