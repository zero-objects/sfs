//! Content fragments: placing, sealing, reading and freeing them, and the MACs
//! the records name (format v14).
//!
//! # Shared blocks
//!
//! A fragment whose sealed bytes do not fill a [`BASE_BLOCK`] shares one with
//! others; so does the metadata of a unit.  The allocator has one open block at
//! a time ([`Allocator::alloc_packed`]): the bytes go behind the last ones, and
//! a new block is opened where they do not fit.  The location names the place in
//! the block; there is nothing else about it on disk.  The nonce or tweak of a
//! fragment comes from what it is, not from where it lies, so two in one block
//! never repeat one.
//!
//! A part that nothing names any more is dead, and a block whose parts are all
//! dead is free.  The dead parts are in the list a session leaves for the next
//! one ([`Allocator::free_forward_parts`]).  Every way to free an extent goes through the allocator, which closes the
//! open block when that lies in it.  The kernel driver follows the same rule
//! (`sfs_falloc.c`).

use super::*;

/// Build an empty content stream (new / freshly created unit).
pub(super) fn empty_content_stream() -> StreamMeta {
    StreamMeta {
        frags: Vec::new(),
        vv: VersionVector::new(),
        fragsize_exp: FRAGSIZE_FLOOR_EXP,
        last_frag_length: 0,
        pins: Vec::new(),
    }
}

/// Borrow the content stream of a record, if present.
pub(super) fn old_stream(rec: &UnitRecord) -> Option<&StreamMeta> {
    rec.streams[StreamKind::Content as usize].as_ref()
}

/// Number of fragments in a record's content stream (0 if none).
pub(super) fn old_rec_frag_count(rec: &UnitRecord) -> usize {
    old_stream(rec).map(|s| s.frags.len()).unwrap_or(0)
}

/// Logical byte length of a content stream from its fragment geometry.
pub(super) fn stream_byte_len(sm: &StreamMeta) -> u64 {
    let n = sm.frags.len();
    if n == 0 {
        return 0;
    }
    let fragsize = 1u64 << sm.fragsize_exp;
    (n as u64 - 1) * fragsize + sm.last_frag_length as u64
}

/// The logical length of fragment `f` of `sm` by the record's geometry.  A MAC
/// covers these bytes; a block may carry more past them.
pub(super) fn frag_byte_len(sm: &StreamMeta, f: usize) -> usize {
    if f + 1 == sm.frags.len() {
        sm.last_frag_length as usize
    } else {
        1 << sm.fragsize_exp
    }
}

/// Fragment `f` of a head has no block: `Ok` for a sparse hole (version 0),
/// which reads as zeros.  A version without a block is one a sync has not
/// brought yet; its content is not here, and zeros would pass for it.
pub(super) fn check_arrived(sm: &StreamMeta, f: usize) -> Result<()> {
    if sm.frags[f].version != 0 && is_hole(sm.frags[f].loc) {
        return Err(Error::Integrity(format!("the block of fragment {f} has not arrived in this replica")));
    }
    Ok(())
}

/// Return `true` if `loc` is a sparse-hole sentinel (not yet written to disk).
///
/// The sentinel is `{ addr: 0, len: 0 }` — the same value [`grow_stream`]
/// inserts for freshly-grown fragment slots and [`Engine::extend`] uses for
/// large logical extends that must not materialise real zero bytes.
///
/// Callers in the read path zero-fill the corresponding byte range; callers in
/// the write path skip the decrypt and eviction steps for hole fragments.
#[inline]
pub(super) fn is_hole(loc: BlockLoc) -> bool {
    loc.addr == 0 && loc.len == 0
}

/// The blocks a unit still has, for [`Engine::history_with_commits`].
pub(super) struct KeptBlocks {
    /// The content of the newest state.
    pub(super) head: Option<StreamMeta>,
    /// The copies in the tail, once a state needs them.
    pub(super) tail: Option<HashMap<(FragIndex, BlockVersion), TailCopy>>,
}

/// Whether a fragment of `sm` has a version and no block yet (not synced): an
/// Altrecord with such a fragment cannot take the v14 form here, its MAC can
/// only come from that block.
pub(super) fn has_pending_block(sm: &StreamMeta) -> bool {
    sm.frags.iter().any(|f| f.version != 0 && is_hole(f.loc))
}

/// Grow a stream to `new_count` fragments: new fragments are holes under
/// `suite` ([`FragEntry::hole`]); existing entries untouched.
pub(super) fn grow_stream(sm: &mut StreamMeta, new_count: usize, suite: CipherSuiteId) {
    if sm.frags.len() < new_count {
        sm.resize(new_count, suite);
    }
}

impl Engine {
    /// The pins of the local head `old` carried to a head that names
    /// `new_map`: every pinned block whose version the new head no longer
    /// names at that fragment (replaced or dropped) goes to the eviction tail
    /// first, its bits cleared; the rest stay pinned in the head.  Used where
    /// sync replaces the local head (fast-forward, auto-merge).  Those paths
    /// built the new head without pins and left the pinned blocks behind, so
    /// a read at a local commit failed after the next pull ("superseded
    /// fragment … not found in tail").
    pub(super) fn carry_pins_to(&mut self, uuid: &Uuid, old: Option<&StreamMeta>, new_map: &[crate::block::BlockVersion]) -> Result<Vec<crate::unit::CommitBitmap>> {
        let Some(old) = old else { return Ok(Vec::new()) };
        let mut old = old.clone();
        for f in 0..old.frags.len() {
            if new_map.get(f) != Some(&old.frags[f].version) {
                self.evict_if_pinned(uuid, &mut old, f)?;
            }
        }
        Ok(old.pins)
    }

    /// Sets the MAC of fragment `frag` of `sm` at `ver` over its logical bytes
    /// `logical` ([`Self::mac_for`]).
    pub(super) fn stamp_mac(&self, sm: &mut StreamMeta, uuid: &Uuid, kind: StreamKind, frag: usize, ver: BlockVersion, logical: &[u8]) -> Result<()> {
        sm.frag_mut(frag).mac = self.mac_for(uuid, kind, frag, ver, logical)?;
        Ok(())
    }

    /// The MAC of a fragment ([`crate::crypto::integrity::frag_mac`] under
    /// the integrity key), in every container mode: a v14 record names one
    /// for every fragment with a version, also in an unsigned container.
    /// [`crate::crypto::integrity::HOLE_MAC`] for version 0.
    pub(super) fn mac_for(&self, uuid: &Uuid, kind: StreamKind, frag: usize, ver: BlockVersion, logical: &[u8]) -> Result<crate::crypto::integrity::FragMac> {
        let k = self.integrity_key()?;
        Ok(crate::crypto::integrity::frag_mac(&k, uuid, kind as u8, frag as u32, ver, logical))
    }

    /// `rec` with its signed part in the v14 form, for the first write on an
    /// Altrecord.
    ///
    /// Every stream is read once in full through the read paths
    /// ([`Self::read_fragment`] under each fragment's own suite, which checks
    /// the GCM tag where the suite has one; [`Self::read_meta_plaintext`]),
    /// and every fragment gets the MAC of its plaintext ([`Self::mac_for`],
    /// the function the write paths stamp with).  The binding comes from the
    /// catalog as [`Self::current_binding`] gives it for a record without
    /// one, and `signed` becomes `Signed::V14 { write_epoch:
    /// header.key_epoch, signature: None }`; [`write_unit_record`] signs it
    /// (`Fresh`).  The local part stays as it is.
    ///
    /// A read error ends the conversion, and with it the write: no fragment
    /// gets a MAC in place of one its block could not give.  A fragment with
    /// a version and no block (not synced yet) is `Err(Integrity)`.
    pub(crate) fn to_v14(&self, rec: &UnitRecord) -> Result<UnitRecord> {
        self.to_v14_streams(rec, true)
    }

    /// [`Self::to_v14`]; with `content == false` the Content stream is not
    /// read and its MACs stay as they are, for a caller that replaces every
    /// Content fragment (re-chunk, conflict resolution, truncate to 0): the
    /// result is a base for such a write only, never written itself.
    fn to_v14_streams(&self, rec: &UnitRecord, content: bool) -> Result<UnitRecord> {
        let mut out = rec.clone();
        out.streams = self.streams_with_macs(rec, content)?;
        out.binding = self.current_binding(&rec.uuid, rec)?;
        out.signed = Signed::V14 { write_epoch: self.header.key_epoch, signature: None };
        Ok(out)
    }

    /// The streams of `rec` with the MAC of every fragment read from its
    /// block (the streams of [`Self::to_v14_streams`]), for a caller that
    /// sets the binding itself.
    pub(super) fn streams_with_macs(&self, rec: &UnitRecord, content: bool) -> Result<[Option<StreamMeta>; 2]> {
        let mut streams = rec.streams.clone();
        if content {
            if let Some(sm) = streams[StreamKind::Content as usize].as_mut() {
                self.stamp_content_macs(&rec.uuid, sm)?;
            }
        }
        if let Some(sm) = streams[StreamKind::Meta as usize].as_mut() {
            self.stamp_meta_mac(&rec.uuid, sm)?;
        }
        Ok(streams)
    }

    /// Whether this replica can write a record of its own
    /// (`RecordSignIntent::Fresh`): always in an Unsigned container, else when
    /// [`fresh_signer`] names a key.  A replica that cannot takes the author's state where an
    /// import would merge into a record of its own.
    pub(super) fn can_sign_fresh(&self) -> bool {
        self.header.sign_mode == crate::container::header::SignMode::Unsigned
            || fresh_signer(self.header.sign_mode, self.signing_key.as_ref(), self.writer_set.as_ref()).is_ok()
    }

    /// The base of a write that changes signed fields of the record `rec`:
    /// an Altrecord in the v14 form ([`Self::to_v14_streams`] with
    /// `content`), a v14 record as it is.
    pub(super) fn head_for_write(&self, rec: UnitRecord, content: bool) -> Result<UnitRecord> {
        match rec.signed {
            Signed::V14 { .. } => Ok(rec),
            Signed::Alt { .. } => self.to_v14_streams(&rec, content),
        }
    }

    /// Sets the MAC of every fragment of the Content stream `sm` of `uuid`
    /// over the plaintext of its block (see [`Self::to_v14`],
    /// [`Self::content_block_macs`]).  A fragment with a version and no block
    /// is `Err(Integrity)`.
    fn stamp_content_macs(&self, uuid: &Uuid, sm: &mut StreamMeta) -> Result<()> {
        let macs = self.content_block_macs(uuid, sm)?;
        for (i, (f, mac)) in sm.frags.iter_mut().zip(macs).enumerate() {
            f.mac = mac.ok_or_else(|| {
                let hex: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
                Error::Integrity(format!(
                    "unit {hex}: content fragment {i} (version {}) has no block yet (not synced); \
                     the record cannot take the v14 form until it arrives",
                    f.version
                ))
            })?;
        }
        Ok(())
    }

    /// The MAC of every fragment of the Content stream `sm` of `uuid`, over
    /// its logical bytes read from its block under the fragment's own suite
    /// ([`Self::read_fragment`]; the GCM tag is checked where the suite has
    /// one).  [`crate::crypto::integrity::HOLE_MAC`] for a hole (version 0),
    /// `None` for a fragment with a version and no block yet (not synced).  A
    /// read error is returned as it is.
    pub(super) fn content_block_macs(&self, uuid: &Uuid, sm: &StreamMeta) -> Result<Vec<Option<crate::crypto::integrity::FragMac>>> {
        let mut out = Vec::with_capacity(sm.frags.len());
        for (i, f) in sm.frags.iter().enumerate() {
            out.push(if f.version == 0 {
                Some(crate::crypto::integrity::HOLE_MAC)
            } else if is_hole(f.loc) {
                None
            } else {
                Some(self.stored_block_mac(uuid, sm, i)?)
            });
        }
        Ok(out)
    }

    /// The MAC of fragment `i` of the Content stream `sm`, over its logical
    /// bytes read from its block here.
    pub(super) fn stored_block_mac(&self, uuid: &Uuid, sm: &StreamMeta, i: usize) -> Result<crate::crypto::integrity::FragMac> {
        use zeroize::Zeroize;
        let f = &sm.frags[i];
        let suite = cipher_of(f.suite)?;
        let mut plain = self.read_fragment(suite.as_ref(), uuid, i as FragIndex, f.version, f.loc, &f.tag)?;
        // The logical bytes, as the write paths stamp them and `block_mac`
        // reads them: a block may carry bytes past the end of the fragment.
        let logical = frag_byte_len(sm, i);
        let mac = self.mac_for(uuid, StreamKind::Content, i, f.version, &plain[..logical.min(plain.len())]);
        plain.zeroize();
        mac
    }

    /// Sets the MAC of the fragment of the Meta stream `sm` of `uuid` over
    /// the metadata ([`Self::read_meta_plaintext`]), as
    /// [`Self::stage_meta_stream_versioned`] stamps it.  An empty stream has
    /// nothing to stamp; a Meta stream has at most one fragment.
    pub(super) fn stamp_meta_mac(&self, uuid: &Uuid, sm: &mut StreamMeta) -> Result<()> {
        match sm.frags.len() {
            0 => Ok(()),
            1 => {
                let version = sm.frags[0].version;
                let plain = self.read_meta_plaintext(uuid, sm)?;
                self.stamp_mac(sm, uuid, StreamKind::Meta, 0, version, &plain)
            }
            n => Err(Error::Integrity(format!("meta stream with {n} fragments (at most one)"))),
        }
    }

    /// Seal `plain` as content fragment `frag` of unit `uuid` under version
    /// `ver` (a fresh dot) and place it.  Pads like `stage_write`: to the full
    /// fragment with `pad_blocks` (D-11), else to the suite minimum; the read
    /// path trims back to `last_frag_length`.
    ///
    /// Seals under [`write_suite`]`(suite)` and returns the record's entry.
    pub(super) fn seal_fragment(
        &mut self,
        uuid: Uuid,
        suite: CipherSuiteId,
        frag: usize,
        version: BlockVersion,
        exp: u8,
        bytes: Vec<u8>,
    ) -> Result<FragEntry> {
        let sealer = self.sealer(uuid, suite, exp)?;
        let s = sealer
            .seal(vec![seal::Plain { frag, version, bytes }])?
            .pop()
            .expect("one fragment in, one out");
        let loc = self.place_content_fragment(&s.block)?;
        self.stamp_fragment(uuid, frag as FragIndex);
        Ok(FragEntry { version, mac: s.mac, loc, suite: sealer.suite, tag: s.tag })
    }

    /// The logical bytes of fragment `frag` once `data` is written at `offset`
    /// over the content `old`, which is `new_size` long then.
    ///
    /// The fragment in place is read only when the write leaves some of it: a
    /// hole and what a longer content adds are zeros.  Its block can be longer
    /// than its logical length (padding), with zeros at the end.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn fragment_after_write(
        &self,
        uuid: &Uuid,
        old: Option<&StreamMeta>,
        frag: usize,
        exp: u8,
        new_size: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<Vec<u8>> {
        let start = (frag as u64) << exp;
        let end = new_size.min(start + (1 << exp));
        let (from, to) = (offset.max(start), (offset + data.len() as u64).min(end));
        let new = &data[(from - offset) as usize..(to - offset) as usize];
        if (from, to) == (start, end) {
            return Ok(new.to_vec());
        }
        let mut bytes = match old.and_then(|sm| sm.frags.get(frag)) {
            Some(f) if !is_hole(f.loc) => match self.open_fragment(&f.mac) {
                Some(open) => open.to_vec(),
                // Under its own suite: a record can have several.
                None => self.read_fragment(cipher_of(f.suite)?.as_ref(), uuid, frag as u32, f.version, f.loc, &f.tag)?,
            },
            _ => Vec::new(),
        };
        bytes.resize((end - start) as usize, 0);
        bytes[(from - start) as usize..(to - start) as usize].copy_from_slice(new);
        Ok(bytes)
    }

    /// Set the creation stamp of a fragment to now; inside a guarded operation
    /// the previous value goes to the journal.
    pub(super) fn stamp_fragment(&mut self, uuid: Uuid, frag: FragIndex) {
        let ts = (*self.eviction_clock.lock().unwrap()).unwrap_or_else(crate::retention::system_time_utc);
        let prev = self.fragment_write_timestamps.insert((uuid, frag), ts);
        if self.op_depth > 0 {
            self.op_journal.push(OpEntry::Stamp { uuid, frag, prev });
        }
    }

    /// The content stream of `uuid`'s current head (in-memory catalogs), or
    /// `None` when the unit has no head or no content stream.
    pub(super) fn head_content_stream(&self, uuid: &Uuid) -> Result<Option<StreamMeta>> {
        let Some(addr) = self.cat_get_uuid(uuid)? else { return Ok(None) };
        let rec = read_unit_record(&self.backend, addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        Ok(rec.streams[StreamKind::Content as usize].clone())
    }

    /// Copy `old_loc`'s stored bytes to a fresh EvictionTail block, wrapped in a
    /// self-describing evicted-block header (D-17).
    ///
    /// `commits` lists the commit UUIDs that had this fragment pinned at
    /// eviction time (may be empty).  Retention does not
    /// reclaim a block that has one.
    ///
    /// The `timestamp` stamped on the evicted block reflects **when the block
    /// being evicted was originally written** — looked up from
    /// `fragment_write_timestamps` — NOT the time of the current (overwriting)
    /// write.  This is the correct age for Time-Machine thinning: a block
    /// written 5 h ago and overwritten 30 min ago should be treated as 5 h old,
    /// not 30 min old.  The map lives in memory; for what it does not know there
    /// is [`Self::date_content`], and without that the time before this session.
    /// Before, it was the time of the overwriting write: the version from
    /// before an open shared its second with the next one, and thinning
    /// dropped it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn evict_block(
        &mut self,
        uuid: &Uuid,
        frag: FragIndex,
        old_version: BlockVersion,
        old_loc: BlockLoc,
        old_suite: CipherSuiteId,
        old_tag: Vec<u8>,
        commits: Vec<Uuid>,
        inplace_addr: u64,
        target_commit_seq: u64,
    ) -> Result<()> {
        let timestamp = self
            .fragment_write_timestamps
            .get(&(*uuid, frag))
            .or_else(|| self.content_dates.get(uuid))
            .copied()
            .or_else(|| *self.eviction_clock.lock().unwrap())
            .unwrap_or(self.session_date);

        let len = old_loc.len as usize;
        let ev = EvictedBlock {
            uuid: *uuid,
            frag,
            length: old_loc.len,
            old_version,
            commits,
            bytes: Vec::new(),
            timestamp,
            inplace_addr,
            target_commit_seq,
            suite: old_suite,
            tag: old_tag,
        };
        // The bytes go from their block straight behind the head
        // ([`EvictedBlock::encode`] with them in between).
        let mut block = ev.encode_head(len + 2 * BASE_BLOCK as usize)?;
        let at = block.len();
        block.resize(at + len, 0);
        self.backend.read_at(old_loc.addr, &mut block[at..])?;
        let crc = crc32fast::hash(&block);
        block.extend_from_slice(&crc.to_le_bytes());
        let loc = self.alloc.alloc_aligned(&mut self.backend, block.len() as u32, Region::EvictionTail)?;
        block.resize(round_up_block(block.len() as u64) as usize, 0);
        self.backend.write_at(loc.addr, &block)?;
        // Journal only a copy that reached the backend: a copy whose write
        // failed was never a rollback source (the slot overwrites follow all
        // copies), and its block is released with the operation's other
        // allocations.
        if self.op_depth > 0 {
            self.op_journal.push(OpEntry::TailCopy { uuid: *uuid, frag, version: old_version, loc, inplace_addr, shift: self.alloc.tail_moved() });
        }
        // v11 (D-17): NO fsync here.  When this tail block is the UNDO image for an
        // in-place overwrite (`inplace_addr != 0`) it MUST be durable before the
        // caller destroys the live slot — but the caller ([`Self::stage_write`])
        // now coalesces that barrier: it writes EVERY touched fragment's undo copy
        // first, issues ONE `flush()`, and only THEN applies the in-place slot
        // overwrites.  A whole-file overwrite therefore pays a single undo fsync
        // instead of one per fragment (258 → 3 fsyncs on the 1 M
        // overwrite).  Crash-safety is unchanged — after the single barrier all
        // undo copies are durable, so a crash during any in-place apply is rolled
        // back from the tail exactly as before, just batched.  (A pure history copy
        // — `inplace_addr == 0` — never needed a barrier; the publish() flush
        // covers it and the old slot is not overwritten.)
        // The old live slot is NOT freed here: for an in-place overwrite the
        // caller reuses `inplace_addr` for the new ciphertext (single copy, head
        // stays contiguous); for a relocate/append it stays as a hole reclaimed by
        // a later defrag/GC.  Either way the superseded version now lives exactly
        // once in this self-describing tail block (D-17).
        Ok(())
    }

    /// Place one sealed **content** fragment's ciphertext in the LiveMid region
    /// and return its stored [`BlockLoc`] (D-2/D-15).
    ///
    /// This is the single shared "packed-or-aligned place fragment" helper for
    /// every content write site, so packing and kernel byte-parity stay
    /// consistent.  The write is performed here:
    ///
    /// - **Sub-block packing** when `0 < cipher.len() < BASE_BLOCK`: the
    ///   fragment is bump-allocated into the [`PackAllocator`]'s open block
    ///   (opening a fresh whole block when the current one cannot fit it).  The
    ///   returned location is the raw sub-block `{addr, len = cipher.len()}`.
    /// - **Whole-block** otherwise (`cipher.len() == 0` or `≥ BASE_BLOCK`):
    ///   allocate an aligned block, write the ciphertext padded to the block
    ///   footprint, and return `{addr, len = cipher.len()}` — byte-identical to
    ///   the pre-packing behaviour, so interior/`pad_blocks` fragments and large
    ///   files are unaffected.
    ///
    /// The caller must NOT overwrite a previously packed slot in place (a
    /// co-resident fragment would be corrupted); overwrites relocate through
    /// this helper to a fresh sub-slot and evict the old block to the tail.
    pub(super) fn place_content_fragment(&mut self, cipher: &[u8]) -> Result<BlockLoc> {
        let len = cipher.len();
        if len > 0 && (len as u64) < BASE_BLOCK as u64 {
            // Sub-block packing: bump-allocate inside the allocator's open pack
            // block, opening a fresh whole LiveMid block when the payload will
            // not fit.  The open-block state lives in the allocator so every
            // free path closes it on overlap (seed-8 soak finding).
            let addr = self.alloc.alloc_packed(&mut self.backend, len as u64, Part::Content)?;
            self.backend.write_at(addr, cipher)?;
            Ok(BlockLoc { addr, len: len as u32 })
        } else {
            // Whole-block placement (unchanged behaviour): interior fragments,
            // pad_blocks fragments, and large files land on their own block(s).
            let loc = self.alloc.alloc_aligned(
                &mut self.backend,
                len as u32,
                Region::LiveMid,
            )?;
            if len.is_multiple_of(BASE_BLOCK as usize) {
                self.backend.write_at(loc.addr, cipher)?;
            } else {
                let mut block = cipher.to_vec();
                block.resize(round_up_block(len as u64) as usize, 0);
                self.backend.write_at(loc.addr, &block)?;
            }
            Ok(BlockLoc { addr: loc.addr, len: len as u32 })
        }
    }

    /// Read + decrypt one fragment's plaintext from `loc`; `tag` is its
    /// tag from the record or tail header, empty when the
    /// block holds the whole sealed form.
    pub(super) fn read_fragment(
        &self,
        suite: &dyn crate::crypto::CipherSuite,
        uuid: &Uuid,
        frag: FragIndex,
        version: BlockVersion,
        loc: BlockLoc,
        tag: &[u8],
    ) -> Result<Vec<u8>> {
        let mut bytes = vec![0u8; loc.len as usize];
        self.backend.read_at(loc.addr, &mut bytes)?;
        crate::crypto::tag::attach(&mut bytes, tag);
        let ctx = BlockCtx {
            uuid: *uuid,
            frag,
            version,
            // Security-Fix #4: content is sealed under the epoch in effect at
            // write time. On the normal read path `header.key_epoch` is that
            // epoch; during a re-key it is still the OLD epoch while this reads
            // OLD-key content (the header is bumped only after the re-seal loop),
            // so this correctly matches how the block was sealed.
            key_epoch: self.header.key_epoch,
        };
        // Count the decrypt call (stats feature: no-op when off).
        bump!(DECRYPT_CALLS, 1);
        suite.open_in_place(&self.root_key, &ctx, &mut bytes)?;
        // Count bytes returned to the caller (stats feature: no-op when off).
        bump!(BYTES_READ, bytes.len());
        Ok(bytes)
    }

    /// The **content** cipher suite (decision C).
    ///
    /// Content fragments seal/open under `header.content_cipher`, the agile suite
    /// that [`Self::recipher`] can change.  Metadata (unit records + catalog trie
    /// nodes) instead uses `header.cipher` directly at every call site and is NEVER
    /// routed through here.  For a container where `content_cipher == cipher`
    /// (every pre-v5 container, and every freshly-created one) this returns the
    /// same suite as before, so existing behaviour is byte-identical.
    pub(super) fn cipher_suite(&self) -> Result<Box<dyn crate::crypto::CipherSuite>> {
        CipherRegistry::get(self.header.content_cipher).ok_or_else(|| {
            Error::Crypto(format!(
                "unknown content cipher suite id {}",
                self.header.content_cipher
            ))
        })
    }

    /// The suite new content blocks are sealed with ([`write_suite`] of
    /// `header.content_cipher`), its cipher and the length of the tag it
    /// keeps in the record (see [`write_cipher`]).
    pub(super) fn write_cipher_suite(&self) -> Result<(CipherSuiteId, Box<dyn crate::crypto::CipherSuite>, usize)> {
        write_cipher(self.header.content_cipher)
    }

    /// The suite content fragment `frag` of `rec` is sealed with
    /// ([`crate::unit::FragEntry::suite`]; suites are per
    /// fragment, so a mixed record, e.g. a partially re-ciphered unit pulled
    /// from a peer, opens each fragment correctly).
    ///
    /// `Err(Integrity)` when `rec` has no Content stream or no fragment
    /// `frag`.
    fn content_frag_suite_id(&self, rec: &UnitRecord, frag: usize) -> Result<CipherSuiteId> {
        rec.streams[StreamKind::Content as usize]
            .as_ref()
            .and_then(|sm| sm.frags.get(frag))
            .map(|f| f.suite)
            .ok_or_else(|| Error::Integrity(format!("unit record has no content fragment {frag}")))
    }

    /// Boxed [`CipherSuite`] for content fragment `frag` of `rec` (per-fragment).
    pub(super) fn cipher_for_frag(
        &self,
        rec: &UnitRecord,
        frag: usize,
    ) -> Result<Box<dyn crate::crypto::CipherSuite>> {
        cipher_of(self.content_frag_suite_id(rec, frag)?)
    }


    /// Resolve a content suite id (as returned by `resolve_exact_version`) into a
    /// [`CipherSuite`].  Since v14 every fragment names its suite; `None` (a
    /// hole, never opened) falls back to the container's `header.cipher`.
    pub(super) fn content_suite_from_opt(
        &self,
        suite: Option<CipherSuiteId>,
    ) -> Result<Box<dyn crate::crypto::CipherSuite>> {
        cipher_of(suite.unwrap_or(self.header.cipher))
    }
}
