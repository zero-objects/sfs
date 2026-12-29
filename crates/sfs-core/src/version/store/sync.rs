//! What the sync takes from a container and brings to it: the list of units, sealed
//! blocks and sealed records.  See [`Engine::import_record`] for how a record is
//! taken in.

use super::*;

/// The key epoch a record projection ([`Engine::export_record`]) names in
/// clear: the envelope v14 ([`crate::version::projection::key_epoch`]) or
/// the one of v13 ([`crate::alt::projection::epoch`]); `None` for the
/// envelope written before rc.3 (no epoch; it is read as the reader's
/// current epoch).
pub fn projection_key_epoch(opaque: &[u8]) -> Option<u64> {
    crate::version::projection::key_epoch(opaque).or_else(|| crate::alt::projection::epoch(opaque))
}

/// The uuid a record projection's envelope names in clear: its first 16
/// bytes (every envelope form starts with it); the nil uuid for a shorter
/// blob.  For [`Error::RecordRejected`] of a projection that does not open.
fn envelope_uuid(opaque: &[u8]) -> Uuid {
    match opaque.get(..16) {
        Some(prefix) => prefix.try_into().expect("slice is 16 bytes"),
        None => [0; 16],
    }
}

/// The plaintext of a record projection, by the layout of its envelope
/// ([`Engine::open_projection`]).
pub(super) enum ProjectionPlain {
    /// The envelope v14: the plaintext of [`crate::version::projection`].
    V14(Vec<u8>),
    /// An envelope before v14: the plaintext of [`crate::alt::projection`].
    Alt(Vec<u8>),
}

/// What [`Engine::reseal_record_from_epoch`] made of a stored projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordReseal {
    /// Sealed under this replica's key epoch (or without an epoch): nothing
    /// to re-seal.  `frags` are the `(frag, version)` blocks it names; they
    /// can still be sealed under an earlier epoch.
    Current { frags: Vec<(u32, BlockVersion)> },
    /// Re-sealed under the current key epoch.  `vv` is the version vector
    /// the store files the projection under (content, or meta for a unit
    /// without content); `frags` as in `Current`.
    Resealed {
        vv: VersionVector,
        blob: Vec<u8>,
        frags: Vec<(u32, BlockVersion)>,
    },
    /// Sealed under a later key epoch than this replica's: it cannot open it.
    Later { key_epoch: u64 },
}

impl Engine {
    /// Export the raw ciphertext for `(uuid, frag, version)` without decrypting.
    ///
    /// Resolves `(uuid, frag, version)` to the `BlockLoc` of a head that names
    /// it (the primary or a concurrent strain) and returns the stored
    /// ciphertext bytes verbatim — exactly as written to disk by the write path.
    /// An older version is not served: its location may hold other bytes now.
    ///
    /// # Sync portability
    ///
    /// Because the nonce/tweak is derived deterministically from
    /// `BlockCtx { uuid, frag, version }` (D-7), the returned ciphertext will
    /// decrypt correctly on **any** replica that holds the same container key,
    /// provided it imports the block at the same `(uuid, frag, version)` triple.
    /// The sync layer therefore never needs the key; it moves opaque bytes.
    ///
    /// # Returned content suite
    ///
    /// Also returns the block's **source content suite** — the suite this exact
    /// `(uuid, frag, version)` block was sealed with — the suite of the matched
    /// record's [`FragEntry`] (`FragEntry::suite`, present in every record since
    /// v14; for an Altrecord `UnitRecord::from_alt` fills it from
    /// [`AltSuites`]).  The sync layer must
    /// thread this to the importing peer (in the `[suite|ct]` frame) so the peer
    /// stamps the imported record with the TRUE source suite and reads the block
    /// correctly even when its own current write suite differs.
    ///
    /// # Errors
    ///
    /// Returns `Err(NotFound)` if `uuid` is not registered in the `IdCatalog`,
    /// or if no head names `(frag, version)` with a block.
    pub fn export_block(
        &self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
    ) -> Result<(Vec<u8>, CipherSuiteId)> {
        // Resolve uuid → head record address.
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound("export_block: uuid not found".to_string()))?;

        // Only a head (the primary or a concurrent strain) that names
        // `version` at `frag` with a block: its location holds that version.
        // An older record of the chain names the location the version had
        // then; a later write overwrites a live slot in place (D-17) or the
        // slot is freed and reused, so that location may hold other bytes.
        // The chain walk used before served them under the old version (a
        // GCM reader failed authentication, an XTS or NONE reader got wrong
        // bytes).  The checkout path reads such versions from the
        // eviction tail; the sync only asks for versions a frontier names,
        // and a version this replica no longer has is NotFound (the caller
        // skips it and fetches the newer record).
        //
        // Surface the block's TRUE source content suite (2nd tuple
        // element): the fragment entry's suite.
        //
        // A block may live ONLY in a concurrent strain (an imported
        // conflicting version this replica merely stores as a bystander): the
        // serving peer must be able to hand a third replica the FULL
        // frontier's blocks.
        let head_rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        let named = |rec: &UnitRecord| -> Option<(BlockLoc, CipherSuiteId, Vec<u8>)> {
            let sm = rec.streams[StreamKind::Content as usize].as_ref()?;
            let f = sm.frags.get(frag as usize).filter(|f| f.version == version && !is_hole(f.loc))?;
            Some((f.loc, f.suite, f.tag.clone()))
        };
        let mut hit = named(&head_rec);
        if hit.is_none() {
            for &strain_addr in &head_rec.concurrent_strains {
                let strain = read_unit_record(&self.backend, strain_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
                hit = named(&strain);
                if hit.is_some() {
                    break;
                }
            }
        }
        let Some((loc, source_suite, tag)) = hit else {
            return Err(Error::NotFound(format!(
                "export_block: no block for uuid/frag={frag}/version={version}"
            )));
        };

        // Read the raw ciphertext bytes without decrypting.  Over the sync a
        // block is the whole sealed form with the suite of its fragment: the
        // tag kept in the record goes back on.
        let mut ciphertext = Vec::with_capacity(loc.len as usize + crate::crypto::tag::NONCE_TAG_LEN);
        ciphertext.resize(loc.len as usize, 0u8);
        self.backend.read_at(loc.addr, &mut ciphertext)?;
        crate::crypto::tag::attach(&mut ciphertext, &tag);
        Ok((ciphertext, source_suite))
    }

    /// Import an opaque ciphertext block for `(uuid, frag, version)` without
    /// decrypting or re-encrypting.
    ///
    /// Writes `ciphertext` to a fresh `LiveMid` block and updates the unit's
    /// content stream so `locations[frag]` points at the new block and
    /// `unit_map[frag] == version`.  A single atomic `publish()` finalises the
    /// change.
    ///
    /// `frag_len` is the **logical plaintext length** of this fragment (needed to
    /// maintain `last_frag_length` so that `read()` returns the correct byte
    /// count for the last fragment).  The sync layer carries this alongside the
    /// ciphertext.
    ///
    /// # Unit existence
    ///
    /// The unit identified by `uuid` must already exist in both catalogs (i.e.
    /// the sync layer must have called [`Self::register_unit_uuid`] for the target
    /// path / uuid pair before calling `import_block`).  If the unit does not
    /// exist in the `IdCatalog` this call returns `Err(NotFound)`.
    ///
    /// Once the unit has a history (a write, or a record taken in with
    /// [`Self::import_record`]), only a version one of its heads names is
    /// taken, for the head that has no block for it; every other version is
    /// `Err(NotFound)` and nothing changes.  When every head that names the
    /// version holds a block, the call changes nothing
    /// ([`Self::replace_block_at_epoch`] replaces one).
    ///
    /// # Fragment vector sizing
    ///
    /// If `frag` is beyond the current fragment count the content-stream vectors
    /// are grown to accommodate it.  Gaps are filled with hole sentinels
    /// (`addr=0, len=0`), consistent with the sparse-extend convention.
    ///
    /// # Sync portability
    ///
    /// The stored ciphertext is bound to `(uuid, frag, version)` via the
    /// nonce/tweak (D-7).  A subsequent `read()` on this replica, using the same
    /// container key, will decrypt correctly — the invariant is that export and
    /// import share the same `(uuid, frag, version)` triple, the same key, AND
    /// the same cipher suite.
    ///
    /// # `content_suite` — read-correctness across suites
    ///
    /// `content_suite` is the block's **true source suite** — the suite the
    /// exporting peer sealed this block under (surfaced by [`Self::export_block`]
    /// and threaded through the `[suite|ct]` frame).  The imported fragment
    /// entry gets that suite (in EVERY branch), NOT the importer's own
    /// `header.content_cipher`, so the block reads correctly even when this
    /// peer's current write suite differs.  `ciphertext` is the whole sealed
    /// form; under a suite with a tag in the record
    /// ([`crate::crypto::record_tag_len`]) the tag is split off into the
    /// entry, under every other suite the block keeps all of it.
    pub fn import_block(
        &mut self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
        ciphertext: &[u8],
        frag_len: u32,
        content_suite: CipherSuiteId,
    ) -> Result<()> {
        self.settle_wal_all()?;
        self.guarded(|e| e.import_block_unguarded(uuid, frag, version, ciphertext, frag_len, content_suite))
    }

    /// Opens `ciphertext` (sealed here under the current key) and compares
    /// the MAC of its first `logical_len` plaintext bytes with `expected`
    /// ([`Self::block_mac`]).
    #[allow(clippy::too_many_arguments)]
    fn check_block_mac(
        &self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
        ciphertext: &[u8],
        content_suite: CipherSuiteId,
        logical_len: usize,
        expected: &crate::crypto::integrity::FragMac,
    ) -> Result<()> {
        let got = self.block_mac(uuid, frag, version, ciphertext, content_suite, logical_len)?;
        if !crate::crypto::integrity::mac_eq(&got, expected) {
            return Err(Error::BlockRejected { uuid, frag, version });
        }
        Ok(())
    }

    /// Opens `ciphertext` (sealed here under the current key, in the whole
    /// sealed form) and returns the MAC ([`Self::mac_for`]) of its plaintext
    /// cut to `logical_len`, the fragment length by the geometry of the
    /// record that names the block ([`frag_logical_len`]).  The same cut as
    /// [`Self::content_block_macs`]: a block with bytes past the logical end
    /// gets the MAC the local conversion gives it.
    ///
    /// `ciphertext` is the incoming block: a suite this replica does not
    /// know, or a ciphertext that does not open under it (the GCM tag, a
    /// wrong length), is [`Error::BlockUnreadable`] (SaaS peering).  An
    /// error of this replica's integrity key stays as it is.
    fn block_mac(
        &self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
        ciphertext: &[u8],
        content_suite: CipherSuiteId,
        logical_len: usize,
    ) -> Result<crate::crypto::integrity::FragMac> {
        let plain = self.open_incoming_block(uuid, frag, version, ciphertext, content_suite)?;
        self.mac_for(&uuid, StreamKind::Content, frag as usize, version, &plain[..logical_len.min(plain.len())])
    }

    /// Opens an incoming block (sealed here under the current key, in the
    /// whole sealed form); [`Error::BlockUnreadable`] when its suite is not
    /// known here or it does not open under it.
    fn open_incoming_block(
        &self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
        ciphertext: &[u8],
        content_suite: CipherSuiteId,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let unreadable = || Error::BlockUnreadable { uuid, frag, version };
        let cs = CipherRegistry::get(content_suite).ok_or_else(unreadable)?;
        cs.open(&self.root_key, &BlockCtx { uuid, frag, version, key_epoch: self.header.key_epoch }, ciphertext)
            .map(zeroize::Zeroizing::new)
            .map_err(|_| unreadable())
    }

    pub(super) fn import_block_unguarded(
        &mut self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
        ciphertext: &[u8],
        frag_len: u32,
        content_suite: CipherSuiteId,
    ) -> Result<()> {
        // Resolve uuid → head record address.
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| {
                Error::NotFound(
                    "import_block: uuid not registered — call register_unit_uuid first"
                        .to_string(),
                )
            })?;

        let primary_rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;

        // Determine which head (primary or a strain) needs `version` at `frag`.
        let primary_sm = primary_rec.streams[StreamKind::Content as usize]
            .as_ref()
            .cloned()
            .unwrap_or_else(empty_content_stream);

        // A head needs the block when it names `version` at `frag` and has no
        // block there yet.  A strain split leaves the strain's fragments as
        // holes, also those with the primary's version (unchanged since the
        // common base).  This used to hand every such block to the primary,
        // which already held it: the strain stayed a hole ("not yet synced")
        // and every sync placed one more copy.  Each head keeps its
        // own copy; heads never share a block, because a write relocates or
        // overwrites the primary's blocks in place.
        let version_at = |sm: &StreamMeta| sm.frags.get(frag as usize).map_or(0, |f| f.version);
        let hole_at = |sm: &StreamMeta| sm.frags.get(frag as usize).is_none_or(|f| is_hole(f.loc));
        let primary_owns = version_at(&primary_sm) == version;
        let primary_needs = primary_owns && hole_at(&primary_sm);
        // The head that gets the block: the primary when it needs it, else
        // the first strain that does (read once, placed below).
        let mut target_strain: Option<(usize, UnitRecord)> = None;
        if !primary_needs {
            for (idx, &addr) in primary_rec.concurrent_strains.iter().enumerate() {
                let rec = read_unit_record(&self.backend, addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
                if rec.streams[StreamKind::Content as usize].as_ref().is_some_and(|sm| version_at(sm) == version && hole_at(sm)) {
                    target_strain = Some((idx, rec));
                    break;
                }
            }
        }
        if primary_owns && !primary_needs && target_strain.is_none() {
            // Every head that names this version already holds a block.
            return Ok(());
        }
        // No head names this version.  Only a unit without a write of its own
        // takes it (`register_unit_uuid`, no record imported yet: the version
        // vector is empty), built block by block; its record changes with the
        // block.  A unit with a history gets a version from a record
        // (`import_record`), whose MAC the block must match: taking the block
        // as it is changed the primary's content without a record, with a MAC
        // made from the block itself.  No import step of
        // a sync round reaches this case: the round, the peer transport
        // and `reclassify_strain` import only a version that a head names and
        // has no block for.
        let new_frag = !primary_owns && target_strain.is_none();
        if new_frag && !primary_sm.vv.is_empty() {
            return Err(Error::NotFound(format!(
                "import_block: no head of unit {} names version {version} of fragment {frag}; import its record first",
                hex_uuid(&uuid)
            )));
        }

        // The block must match the MAC the record's author signed: a key holder without an accepted signature can seal a block
        // that opens under the content key, but not one with that MAC.  The
        // MAC is the one of the head that gets the block, when that record
        // has the v14 form (every fragment with a version has its MAC there);
        // the primary may name the same version in the old form while a
        // v14 strain needs the block.  It covers the fragment's logical bytes
        // by that head's geometry (`frag_logical_len`).
        //
        // A record in the old form (`Signed::Alt`) has no MAC: the block is
        // checked only by the AEAD of its suite, the GCM tag of suite 1 (in
        // the block) or 3 (in the record); a block under XTS or NONE has no
        // content check, as before v14.  The old signed part covers the
        // versions, not the bytes.  It is opened here: a damaged one leaves
        // the fragment a hole, which the next round fetches again.  Before,
        // it was placed, failed on every read, and no round replaced it.
        let mac_at = |rec: &UnitRecord, sm: &StreamMeta| match rec.signed {
            Signed::V14 { .. } => sm.frags.get(frag as usize).map(|f| (f.mac, frag_byte_len(sm, frag as usize))),
            Signed::Alt { .. } => None,
        };
        let expected_mac = if primary_needs {
            mac_at(&primary_rec, &primary_sm)
        } else if let Some((_, rec)) = &target_strain {
            rec.streams[StreamKind::Content as usize].as_ref().and_then(|sm| mac_at(rec, sm))
        } else {
            // A unit without a write of its own: no record, no MAC.
            None
        };
        if let Some((expected, logical_len)) = expected_mac {
            self.check_block_mac(uuid, frag, version, ciphertext, content_suite, logical_len, &expected)?;
        } else if !new_frag {
            self.open_incoming_block(uuid, frag, version, ciphertext, content_suite)?;
        }

        // Write the ciphertext to LiveMid — packed into a shared block when it
        // is a sub-block fragment (D-2/D-15), else its own block.  The
        // tag of a block under "GCM, tag in the record" goes into the record;
        // suite 1 keeps it in the block.
        // A suite this replica does not know, or a sealed form shorter than
        // its tag: the block does not open.
        let tag_len = tag_len_of(content_suite).map_err(|_| Error::BlockUnreadable { uuid, frag, version })?;
        let (block_bytes, new_tag) =
            crate::crypto::tag::split(ciphertext, tag_len).map_err(|_| Error::BlockUnreadable { uuid, frag, version })?;
        let new_tag = new_tag.to_vec();
        let new_bloc_loc = self.place_content_fragment(block_bytes)?;

        if primary_needs {
            self.stamp_fragment(uuid, frag);
            // Update the primary head's stream, preserving concurrent_strains.
            // The geometry stays as `import_record` set it: `frag_len` comes
            // from the caller's view, which may be another head's (the strain
            // pass of `sfs-sync` passes the strain's geometry).
            let mut sm = primary_sm;
            // Per-fragment suites: the imported fragment takes
            // its TRUE source suite (threaded via the `[suite|ct]` frame); every
            // other fragment keeps its own.  When some fragments are under a
            // different suite (e.g. this peer kept stale-suite blocks while
            // pulling a re-ciphered fragment) the stream is MIXED and reads
            // per fragment.
            let f = sm.frag_mut(frag as usize);
            (f.loc, f.suite, f.tag) = (new_bloc_loc, content_suite, new_tag);
            // NOTE: We intentionally do NOT bump the VV here.
            //
            // The VV represents the causal WRITE history for this unit.  Importing
            // a block from a remote replica is a sync operation, not a new local write.
            // The VV was already set to the correct value by `import_record` (which
            // carries the remote's VV in the RecordProjection).  Bumping it here would
            // inflate the local VV above the remote's, causing the sync engine to
            // believe that local is AHEAD when it is actually AT THE SAME VERSION.
            //
            // Leaving the VV unchanged keeps it semantically accurate: it reflects only
            // the write operations that produced the content, not the number of imports.
            let new_rec = UnitRecord {
                uuid,
                streams: [Some(sm), primary_rec.streams[StreamKind::Meta as usize].clone()],
                parent: Some(head_addr),
                concurrent_strains: primary_rec.concurrent_strains, // PRESERVE
                // Preserve the ORIGINAL author's signature: placing a pulled
                // block only updates the location, suite and tag (the local part)
                // — the signed fields (versions/vv/geometry) were
                // already set by the preceding import_record from the verified
                // payload, so the carried signature stays valid and record_signer
                // still returns the original author, not the local importer.
                signed: primary_rec.signed.clone(),
                db: primary_rec.db,
                superseded: Vec::new(),
                written: Written::default(),
                entries_changed: None,
                binding: primary_rec.binding.clone(),
            };
            let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &new_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Preserve)?;
            self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        } else if let Some((idx, mut strain_rec)) = target_strain {
            // CoW the strain record (the one that needs `version` at
            // `frag`): update its location for this frag.
            let mut sm = strain_rec.streams[StreamKind::Content as usize]
                .clone()
                .unwrap_or_else(empty_content_stream);
            // Only the location: the strain's geometry is the one its
            // `import_record` set.  `frag_len` came from the primary's
            // view in the first pull pass of `sfs-sync` and cut a strain
            // to the primary's last fragment length.
            // The imported fragment lives in the STRAIN: it takes its true
            // source suite, the others keep theirs (mixed
            // strains read per fragment).
            let f = sm.frag_mut(frag as usize);
            (f.loc, f.suite, f.tag) = (new_bloc_loc, content_suite, new_tag);
            strain_rec.streams[StreamKind::Content as usize] = Some(sm);
            // Preserve the strain's ORIGINAL author signature: only the
            // local part changed; `strain_rec.signed` is the carried original.
            let new_strain_addr = write_unit_record(&mut self.backend, &mut self.alloc, &strain_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Preserve)?;

            // Update primary's concurrent_strains: the strain's new address.
            let mut updated_strains = primary_rec.concurrent_strains.clone();
            updated_strains[idx] = new_strain_addr;
            let new_primary = UnitRecord {
                uuid,
                streams: primary_rec.streams.clone(),
                parent: Some(head_addr),
                concurrent_strains: updated_strains,
                // The primary's OWN content is unchanged here (only the strain
                // pointer moved), so PRESERVE the primary's content suites.
                // PRESERVE the primary's ORIGINAL author signature:
                // this rewrite changes ONLY `concurrent_strains`
                // (replica-local pointers, now EXCLUDED from signing_payload).
                // The primary's signed fields are byte-identical, so the carried
                // signature stays valid and the primary keeps its true author
                // attribution rather than being re-attributed to the local engine.
                signed: primary_rec.signed.clone(),
                db: primary_rec.db,
                superseded: Vec::new(),
                written: Written::default(),
                entries_changed: None,
                binding: primary_rec.binding.clone(),
            };
            let new_primary_addr = write_unit_record(&mut self.backend, &mut self.alloc, &new_primary, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Preserve)?;
            self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, new_primary_addr)?;
        } else {
            // A unit without a write of its own (checked above): the
            // block brings the version.
            let mut sm = primary_sm;
            let needed = frag as usize + 1;
            grow_stream(&mut sm, needed, self.header.content_cipher);
            let n = sm.frags.len();
            let signed_changed = sm.frags[frag as usize].version != version
                || needed > primary_rec.streams[StreamKind::Content as usize].as_ref().map_or(0, |s| s.frags.len())
                || (frag as usize == n - 1 && sm.last_frag_length != frag_len);
            if frag as usize == n - 1 {
                sm.last_frag_length = frag_len;
            }
            // Imported frag → its true source suite; other fragments keep
            // theirs (mixed records read per-fragment).
            // The new version gets the MAC of this block over its logical
            // bytes by the new geometry: no head names it, so no MAC was
            // signed for it.
            let mac = self.block_mac(uuid, frag, version, ciphertext, content_suite, frag_byte_len(&sm, frag as usize))?;
            let f = sm.frag_mut(frag as usize);
            (f.version, f.mac, f.loc, f.suite, f.tag) = (version, mac, new_bloc_loc, content_suite, new_tag);
            // NOTE: We intentionally do NOT bump the VV here (see above).
            let mut new_rec = UnitRecord {
                uuid,
                streams: [Some(sm), primary_rec.streams[StreamKind::Meta as usize].clone()],
                parent: Some(head_addr),
                concurrent_strains: primary_rec.concurrent_strains,
                // Preserve the ORIGINAL author's signature when only the
                // local part changed; the signed fields were already set by
                // import_record.
                signed: primary_rec.signed.clone(),
                db: primary_rec.db,
                superseded: Vec::new(),
                written: Written::default(),
                entries_changed: None,
                binding: primary_rec.binding.clone(),
            };
            if signed_changed {
                // An Altrecord takes the v14 form with the MACs of all
                // its blocks, this one included.  Every other
                // fragment has its block (checked above).
                if matches!(new_rec.signed, Signed::Alt { .. }) {
                    new_rec = self.to_v14(&new_rec)?;
                }
                signed_fields_changed(&mut new_rec, self.header.key_epoch);
            }
            let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &new_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Preserve)?;
            self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        }

        // KeyCatalog: the path→uuid mapping already exists (set by
        // register_unit_uuid); re-put with the same uuid is a no-op for the
        // mapping itself but still CoW-refreshes the spine, which is correct.
        // We do NOT re-put here — the uuid does not change and KeyCatalog is
        // already consistent.  Only id_catalog needs the new record address.

        self.publish()
    }

    /// Register a path → uuid mapping for sync import.
    ///
    /// Creates a minimal content-unit record for `uuid` (if not already present
    /// in the `IdCatalog`) and binds `path` → `uuid` in the `KeyCatalog`.  After
    /// this call the unit can receive blocks via [`Self::import_block`] and its
    /// content can be read via [`Self::read`].
    ///
    /// If `uuid` already exists in the `IdCatalog` but `path` is unbound, only
    /// the `KeyCatalog` entry is added.  If both already exist this is a no-op
    /// (returns `Ok(())`).
    ///
    /// # Design note
    ///
    /// This is the thin sync-layer primitive for establishing path identity on the
    /// importing replica.  It does NOT generate a new UUID — the sync layer
    /// supplies the UUID from the exporting replica so that `(uuid, frag, version)`
    /// triples are consistent across containers.
    pub fn register_unit_uuid(&mut self, path: &str, uuid: Uuid) -> Result<()> {
        // Check if path already maps somewhere.
        let existing_path = self.cat_get_path(path.as_bytes())?;

        // If the path is already bound to a DIFFERENT uuid, reject immediately.
        // Writing uuid_Y's record while the path still points at uuid_X would
        // produce a dangling id_catalog entry and a publish() of corrupt state.
        if let Some(bound_uuid) = existing_path {
            if bound_uuid != uuid {
                return Err(Error::Integrity(format!(
                    "register_unit_uuid: path {path:?} is already bound to a different uuid"
                )));
            }
        }

        // Check if uuid already has a record.
        let existing_uuid = self.cat_get_uuid(&uuid)?;

        if existing_path.is_some() && existing_uuid.is_some() {
            // Both already set up with the same uuid — idempotent.
            return Ok(());
        }
        // A container before v14 is lifted before the first write (v14).
        self.lift_if_needed()?;

        // Create the unit record if uuid not yet registered.
        if existing_uuid.is_none() {
            let entry = self.entry_for_key(path.as_bytes())?;
            self.entry_changed(&entry.parent);
            let binding = crate::unit::Binding::new_single(entry, self.local_alias);
            let rec = UnitRecord {
                uuid,
                streams: [Some(empty_content_stream()), None],
                parent: None,
                concurrent_strains: Vec::new(),
                signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
                db: None,
                superseded: Vec::new(),
                written: Written::default(),
                entries_changed: None,
                binding: Some(binding),
            };
            let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;
            self.id_catalog
                .put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        }

        // Bind path → uuid if not already done.
        if existing_path.is_none() {
            self.key_catalog.put_path(
                &mut self.backend,
                &mut self.alloc,
                path.as_bytes(),
                &uuid,
            )?;
            // Invalidate any stale cache entry for this path.
            self.resolve_cache.lock().unwrap().remove(path);
        }

        self.publish()
    }

    /// Return a cleartext manifest of every live content unit for sync diffing.
    ///
    /// The sync layer needs `(uuid, vv, frag_versions, sizing)` in the clear to
    /// compute the block-granular diff — `export_record` is encrypted and therefore
    /// opaque to the diff.  This accessor reads only the head unit record for each
    /// unit (O(1) per unit) and exposes only the metadata needed for diffing; no
    /// plaintext content ever appears.
    ///
    /// Directory (meta-only) units ARE included (D-4b/D-13): their entry
    /// carries the Meta stream's VV and empty content-fragment arrays, so
    /// directories and metadata-only changes reach peers.
    ///
    /// A commit has no path; it is listed under the key `.sfs/commits/<uuid>`,
    /// which the receiver recognizes ([`Self::settle_commits`]).
    pub fn sync_manifest(&self) -> Result<Vec<UnitSyncState>> {
        // Scan the full key space to enumerate all registered units.
        let pairs = self.cat_scan_paths(&[])?;
        let mut out = Vec::with_capacity(pairs.len());
        let mut seen: HashSet<Uuid> = HashSet::new();
        for (key_bytes, uuid) in pairs {
            // Keys under `.sfs/local/` stay on this replica;
            // a unit with several names (hard links) is listed once.
            if !seen.insert(uuid) || key_bytes.starts_with(LOCAL_PREFIX.as_bytes()) {
                continue;
            }
            if let Some(state) = self.unit_sync_state_inner(key_bytes, uuid)? {
                out.push(state);
            }
        }
        for uuid in self.commits_without_path(&seen)? {
            out.extend(self.unit_sync_state_inner(commits::commit_key(&uuid), uuid)?);
        }
        Ok(out)
    }

    /// Return the [`UnitSyncState`] for a single `uuid`, or `None` when the
    /// uuid is unknown or the unit stays on this replica.  A directory (meta-only) unit yields a state carrying its
    /// Meta-stream VV and empty content arrays.
    ///
    /// Per-unit variant of [`Engine::sync_manifest`]: the first call of a
    /// session reads the key catalog once for the uuid-to-path index, later
    /// ones only the unit's record. Used by the P2P `EngineTransport`
    /// to answer `have`/`get_records` for one unit.
    pub fn unit_sync_state(&self, uuid: Uuid) -> Result<Option<UnitSyncState>> {
        // The ID first: an unknown one needs no path.
        let Some(_head) = self.cat_get_uuid(&uuid)? else {
            return Ok(None);
        };
        let shared = |key: &Vec<u8>| !key.starts_with(LOCAL_PREFIX.as_bytes());
        match self.cat_paths_of(&uuid)?.into_iter().find(shared) {
            Some(key) => self.unit_sync_state_inner(key, uuid),
            None if self.is_commit_unit(&uuid)? => self.unit_sync_state_inner(commits::commit_key(&uuid), uuid),
            None => Ok(None),
        }
    }

    /// The [`UnitSyncState`] of every unit in the conflict list
    /// ([`Self::name_conflicts`]) that has no path here; `key` is empty.
    ///
    /// Such a unit is not in the [`Self::sync_manifest`], and is not sent.
    /// Its record is here, and the sync fetches its blocks with it:
    /// a unit that gets its name later ([`Self::resolve_name_conflict`], the
    /// parent's arrival) reads at once.  Before, its fragments stayed holes
    /// until the round after that; the blocks a ring entry carried were
    /// passed over.
    pub fn unnamed_sync_states(&self) -> Result<Vec<UnitSyncState>> {
        let conflicts = self.name_conflicts()?;
        if conflicts.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        // The units with a catalog key (a removed one has its tombstone key),
        // and those taken below.
        let mut seen: HashSet<Uuid> = self.cat_scan_paths(&[])?.into_iter().map(|(_, uuid)| uuid).collect();
        for c in conflicts {
            if !seen.insert(c.uuid) {
                continue;
            }
            if let Some(state) = self.unit_sync_state_inner(Vec::new(), c.uuid)? {
                out.push(state);
            }
        }
        Ok(out)
    }

    /// The version vector the sync compares for the unit `uuid` (the content
    /// stream's, or the meta stream's for a unit without content), also for
    /// a unit without a path.  `None` when the uuid has no record.
    ///
    /// A removed unit keeps its record until eviction (D-13) but leaves the
    /// [`Self::sync_manifest`]: the sync compares this VV with the
    /// transport's, so the replica that removed it does not fetch it back
    /// unless another replica changed it since.
    pub fn unit_vv(&self, uuid: Uuid) -> Result<Option<VersionVector>> {
        let Some(head_addr) = self.cat_get_uuid(&uuid)? else {
            return Ok(None);
        };
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        let sm = rec.streams[StreamKind::Content as usize].as_ref().or(rec.streams[StreamKind::Meta as usize].as_ref());
        Ok(Some(sm.map(|sm| sm.vv.clone()).unwrap_or_default()))
    }

    /// Shared body of [`Engine::sync_manifest`] / [`Engine::unit_sync_state`]:
    /// read the head record for `(key, uuid)` and project the cleartext sync
    /// state (content units carry block-granular state; meta-only directories
    /// carry the Meta-stream VV with empty content arrays).
    fn unit_sync_state_inner(
        &self,
        key_bytes: Vec<u8>,
        uuid: Uuid,
    ) -> Result<Option<UnitSyncState>> {
        // Resolve uuid → head record.
        let Some(head_addr) = self.cat_get_uuid(&uuid)? else {
            return Ok(None); // Stale key without a record — skip.
        };
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        match &rec.streams[StreamKind::Content as usize] {
            Some(sm) => {
                // Content (file) unit: block-granular sync state.
                // Populate present[f]: true iff locations[f] is NOT a hole sentinel.
                let present: Vec<bool> = sm.frags.iter().map(|f| !is_hole(f.loc)).collect();
                Ok(Some(UnitSyncState {
                    uuid,
                    key: key_bytes,
                    vv: sm.vv.clone(),
                    frag_versions: sm.versions().collect(),
                    present,
                    removed: rec.binding.as_ref().is_some_and(|b| b.is_removed()),
                    last_frag_length: sm.last_frag_length,
                    fragsize_exp: sm.fragsize_exp,
                }))
            }
            None => {
                // Meta-only unit (directory, D-13): it MUST appear in the
                // sync manifest so directories and their metadata reach peers.  It
                // has no content fragments (empty frag arrays); the meta stream
                // travels inline in `export_record`'s projection, so the block-diff
                // layer pulls nothing extra.  `vv` is the META stream's VV so the
                // manifest can still detect concurrent directory-metadata edits.
                let meta_vv = rec.streams[StreamKind::Meta as usize]
                    .as_ref()
                    .map(|sm| sm.vv.clone())
                    .unwrap_or_default();
                Ok(Some(UnitSyncState {
                    uuid,
                    key: key_bytes,
                    vv: meta_vv,
                    frag_versions: Vec::new(),
                    present: Vec::new(),
                    removed: rec.binding.as_ref().is_some_and(|b| b.is_removed()),
                    last_frag_length: 0,
                    fragsize_exp: 0,
                }))
            }
        }
    }

    /// Return the 32-byte container root key.
    ///
    /// Returns the per-container root key stored in this engine.  For containers
    /// created with the keyless constructors (`Engine::create`, `Engine::open`)
    /// this is `PHASE1_KEY`.  For containers created with `create_with_key` /
    /// `open_with_key` it is the caller-supplied key.
    pub fn root_key(&self) -> Result<[u8; 32]> {
        Ok(self.root_key)
    }

    /// Derive the peering channel (id, access secret) of the current root key
    /// and key epoch.  A re-key changes both, see
    /// [`crate::crypto::channel`].
    pub fn channel_keys(&self) -> Result<crate::crypto::channel::ChannelKeys> {
        use zeroize::Zeroize;
        let mut root = self.root_key()?;
        let keys = crate::crypto::channel::ChannelKeys::derive(&root, self.key_epoch());
        root.zeroize();
        Ok(keys)
    }

    /// Export the record projection v14 of the unit at `key`
    /// ([`crate::version::projection`]): the catalog key, the head's signed
    /// part with its signature (Signed, WriterSet) and its metadata in
    /// plaintext, sealed in the envelope of the current key epoch (AAD
    /// `rec-proj-v3`).  Every other field of the unit is in the signed part.
    /// Local addresses are not included; they are replica-local.
    ///
    /// # Errors
    ///
    /// `Err(NotFound)` when `key` is not registered in the `KeyCatalog`;
    /// `Err(Integrity)` when the head carries no signature in a signed
    /// container.
    pub fn export_record(&self, key: &[u8]) -> Result<Vec<u8>> {
        // 1. Resolve key → uuid.
        let uuid = self.uuid_of_sync_key(key)?
            .ok_or_else(|| Error::NotFound("export_record: key not found".into()))?;

        // 2. Load head record → project.
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound("export_record: no record for uuid".to_string()))?;
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        self.project_record(key, uuid, &rec)
    }

    /// Export the **full concurrent frontier** of `key`: the primary head's
    /// projection plus one projection per unresolved concurrent strain
    /// (the peer-serving form of `Transport::get_records`).
    ///
    /// A store transport accumulates concurrent projections server-side; a
    /// LIVE peer holds the same information as its head + `concurrent_strains`
    /// records.  Serving the strains lets a third replica learn about a
    /// conflict from ANY peer that has seen it, not only from the authors.
    pub fn export_records_frontier(&self, key: &[u8]) -> Result<Vec<Vec<u8>>> {
        let uuid = self.uuid_of_sync_key(key)?
            .ok_or_else(|| Error::NotFound("export_records_frontier: key not found".into()))?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| {
                Error::NotFound("export_records_frontier: no record for uuid".to_string())
            })?;
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        let mut out = Vec::with_capacity(1 + rec.concurrent_strains.len());
        for &strain_addr in &rec.concurrent_strains {
            let strain_rec = read_unit_record(&self.backend, strain_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
            out.push(self.project_record(key, uuid, &strain_rec)?);
        }
        out.push(self.project_record(key, uuid, &rec)?);
        Ok(out)
    }

    /// Build the sealed record projection v14 for `rec` (shared body of
    /// [`Self::export_record`] and [`Self::export_records_frontier`]; layout in
    /// [`crate::version::projection`]).
    ///
    /// The plaintext has a fixed layout: the catalog key (an Altrecord's
    /// names come from the catalog, the receiver derives them from it), the
    /// signed part in its form (v14 or the old payload of an Altrecord,
    /// unchanged), the signature in a signed container, and the metadata.
    /// The metadata is carried in plaintext because its at-rest seal binds
    /// the block's local address (see `meta_stream_aad`); the importer seals
    /// it anew.  Its version, VV, geometry and (v14) MAC are in the signed
    /// part.
    pub(super) fn project_record(&self, key: &[u8], uuid: Uuid, rec: &UnitRecord) -> Result<Vec<u8>> {
        use crate::container::header::SignMode;
        let signature = match self.header.sign_mode {
            SignMode::Unsigned => None,
            SignMode::Signed | SignMode::WriterSet => Some(rec.signature().ok_or_else(|| {
                Error::Integrity(
                    "export_record: the record carries no signature in a signed container; \
                     write the unit again to sign it"
                        .into(),
                )
            })?),
        };
        let meta = match rec.streams[StreamKind::Meta as usize].as_ref() {
            Some(sm) if !sm.frags.is_empty() => Some(self.read_meta_plaintext(&uuid, sm)?),
            _ => None,
        };
        let plain = crate::version::projection::RecordProjection {
            key: key.to_vec(),
            payload: rec.signing_payload(),
            signature,
            meta,
        }
        .encode();
        Ok(self.seal_projection(&uuid, &plain))
    }

    /// Wrap a projection plaintext in the envelope v14 under the current
    /// key epoch ([`crate::version::projection::seal`]): AES-256-GCM under
    /// the meta key of the current root key, AAD
    /// `uuid || "rec-proj-v3" || key_epoch`, in a GCM container; in clear
    /// otherwise.
    pub(super) fn seal_projection(&self, uuid: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        let meta_key =
            (self.header.cipher == CIPHER_AES256_GCM).then(|| crate::crypto::derive_meta_key(&self.root_key));
        crate::version::projection::seal(uuid, self.header.key_epoch, meta_key.as_ref(), plaintext)
    }

    /// The root key of `key_epoch`: the current key, or an earlier one from
    /// the key ring.  [`Error::KeyUnavailable`] for a later epoch or an
    /// earlier one this replica never held.
    fn key_of_epoch(&self, key_epoch: u64) -> Result<[u8; 32]> {
        if key_epoch == self.header.key_epoch {
            return Ok(self.root_key);
        }
        if key_epoch < self.header.key_epoch {
            if let Some(k) = self.key_ring.key(key_epoch) {
                return Ok(*k);
            }
        }
        Err(Error::KeyUnavailable { key_epoch, current: self.header.key_epoch })
    }

    /// Open a projection envelope: returns `(uuid, key_epoch, plaintext)`,
    /// the plaintext in the layout of its envelope.  The envelope v14
    /// ([`Self::seal_projection`]) is tried first; the envelopes before v14
    /// are read by [`crate::alt::projection`] (the one without epoch counts
    /// as the current epoch).  An envelope of an earlier key epoch opens with
    /// the key ring.
    ///
    /// An envelope before v14 whose random nonce starts with the v14 magic
    /// (2^-32) is read in the old form when the v14 form does not open;
    /// when neither opens, the error of the v14 form stands.
    pub(super) fn open_projection(&self, opaque: &[u8]) -> Result<([u8; 16], u64, ProjectionPlain)> {
        use crate::crypto::derive_meta_key;
        let gcm = self.header.cipher == CIPHER_AES256_GCM;
        let key_of = |e: u64| self.key_of_epoch(e).map(|k| derive_meta_key(&k));
        let v14_err = if crate::version::projection::key_epoch(opaque).is_some() {
            let key_of: Option<&dyn Fn(u64) -> Result<[u8; 32]>> = if gcm { Some(&key_of) } else { None };
            match crate::version::projection::open(opaque, key_of) {
                Ok((uuid, key_epoch, plain)) => return Ok((uuid, key_epoch, ProjectionPlain::V14(plain))),
                Err(e) => Some(e),
            }
        } else {
            None
        };
        let old = if gcm {
            crate::alt::projection::open_keyed(&derive_meta_key(&self.root_key), &key_of, opaque)
        } else {
            crate::alt::projection::open_unencrypted(opaque)
        };
        match (old, v14_err) {
            (Ok((uuid, key_epoch, plain)), _) => {
                Ok((uuid, key_epoch.unwrap_or(self.header.key_epoch), ProjectionPlain::Alt(plain)))
            }
            (Err(_), Some(e)) | (Err(e), None) => Err(e),
        }
    }

    /// Open a projection ([`Self::open_projection`]) and read its plaintext
    /// as a projection v14: the v14 layout as it is, a layout before v14
    /// through [`crate::alt::projection::to_v14`] (which checks the old
    /// unsigned copies against the signed part, or builds the old signed
    /// part of an Unsigned container's projection with the NoSQL head of the
    /// local record of the unit).  Returns `(uuid, key_epoch, projection)`.
    ///
    /// A projection that does not open or does not decode is the sender's
    /// (SaaS peering, rule 5): [`Error::RecordRejected`] for the uuid its
    /// envelope names (its first 16 bytes; the nil uuid for a shorter blob).
    /// No key for its epoch stays [`Error::KeyUnavailable`]; an error of
    /// this replica's records (the NoSQL head read for an old Unsigned
    /// projection) stays as it is.
    pub(super) fn open_record_projection(&self, opaque: &[u8]) -> Result<(Uuid, u64, crate::version::projection::RecordProjection)> {
        let (uuid, key_epoch, plain) = self.open_projection(opaque).map_err(|e| match e {
            e @ (Error::KeyUnavailable { .. } | Error::Io(_)) => e,
            _ => Error::RecordRejected { uuid: envelope_uuid(opaque) },
        })?;
        let rejected = |_| Error::RecordRejected { uuid };
        let proj = match plain {
            ProjectionPlain::V14(plain) => crate::version::projection::RecordProjection::decode(&plain).map_err(rejected)?,
            ProjectionPlain::Alt(plain) => {
                let old = crate::alt::projection::parse(&plain, self.header.sign_mode).map_err(rejected)?;
                let db = match (&old.signature, self.cat_get_uuid(&uuid)?) {
                    (None, Some(addr)) => self.read_head_record(addr)?.db,
                    _ => None,
                };
                crate::alt::projection::to_v14(old, &uuid, db, &|n| self.meta_stored_len(n)).map_err(rejected)?
            }
        };
        Ok((uuid, key_epoch, proj))
    }

    /// Re-seal a stored record projection of an earlier key epoch under the
    /// current one, for the store refresh after a re-key.
    ///
    /// The signed part, and with it the author's signature, stays as it is;
    /// the plaintext is written in the v14 layout (a projection before v14
    /// through [`crate::alt::projection::to_v14`]) and sealed in the
    /// envelope v14.
    ///
    /// A blob that does not open or decode is [`Error::RecordRejected`], as
    /// on import; one of an epoch without a ring key is
    /// [`Error::KeyUnavailable`].
    pub fn reseal_record_from_epoch(&self, blob: &[u8]) -> Result<RecordReseal> {
        if let Some(e) = projection_key_epoch(blob) {
            if e > self.header.key_epoch {
                return Ok(RecordReseal::Later { key_epoch: e });
            }
        }
        let (uuid, key_epoch, proj) = self.open_record_projection(blob)?;
        let rejected = |_| Error::RecordRejected { uuid };
        let part = crate::unit::parse_signed_part(&proj.payload, proj.signature).map_err(rejected)?;
        let [content, meta] = &part.streams;
        let frags: Vec<(u32, BlockVersion)> = content
            .as_ref()
            .map(|c| {
                c.versions
                    .iter()
                    .enumerate()
                    .filter(|(_, &v)| v != 0)
                    .map(|(f, &v)| (f as u32, v))
                    .collect()
            })
            .unwrap_or_default();
        if key_epoch >= self.header.key_epoch {
            return Ok(RecordReseal::Current { frags });
        }
        let vv = match content.as_ref().or(meta.as_ref()) {
            Some(s) => VersionVector::from_bytes(&s.vv_bytes).map_err(rejected)?,
            None => VersionVector::new(),
        };
        let projection = self.seal_projection(&uuid, &proj.encode());
        Ok(RecordReseal::Resealed { vv, blob: projection, frags })
    }

    /// Re-seal a content block of `key_epoch` under the current key and key
    /// epoch.  `ciphertext` is the block as
    /// [`Self::export_block`] of a replica at `key_epoch` returned it, sealed
    /// by `suite` for `(uuid, frag, version)`.  Returns the block and its suite
    /// ([`write_suite`]`(suite)`).  A block of the current epoch comes back
    /// unchanged; for a later epoch or an earlier one without a ring key the
    /// result is [`Error::KeyUnavailable`].
    pub fn reseal_block_from_epoch(
        &self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
        suite: CipherSuiteId,
        key_epoch: u64,
        ciphertext: &[u8],
    ) -> Result<(CipherSuiteId, Vec<u8>)> {
        use zeroize::Zeroize;
        if key_epoch == self.header.key_epoch {
            return Ok((suite, ciphertext.to_vec()));
        }
        let key = self.key_of_epoch(key_epoch)?;
        let cs = CipherRegistry::get(suite).ok_or_else(|| {
            Error::Crypto(format!("reseal_block: unknown content cipher suite id {suite}"))
        })?;
        let mut plain = cs.open(&key, &BlockCtx { uuid, frag, version, key_epoch }, ciphertext)?;
        let ct = write_cipher(suite).and_then(|(id, cipher, _)| {
            let ctx = BlockCtx { uuid, frag, version, key_epoch: self.header.key_epoch };
            Ok((id, cipher.seal(&self.root_key, &ctx, &plain)?))
        });
        plain.zeroize();
        ct
    }

    /// [`Self::import_block`] for a block sealed under `key_epoch` (the
    /// epoch the sync frame names): a block of an earlier epoch is
    /// re-sealed under the current key first ([`Self::reseal_block_from_epoch`]).
    #[allow(clippy::too_many_arguments)]
    pub fn import_block_at_epoch(
        &mut self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
        ciphertext: &[u8],
        frag_len: u32,
        content_suite: CipherSuiteId,
        key_epoch: u64,
    ) -> Result<()> {
        if key_epoch == self.header.key_epoch {
            return self.import_block(uuid, frag, version, ciphertext, frag_len, content_suite);
        }
        // An incoming block of an earlier epoch that does not open under its
        // suite with that epoch's key: `BlockUnreadable`; no key for the
        // epoch stays `KeyUnavailable`.
        let (content_suite, ct) = self
            .reseal_block_from_epoch(uuid, frag, version, content_suite, key_epoch, ciphertext)
            .map_err(|e| match e {
                Error::Crypto(_) | Error::Integrity(_) => Error::BlockUnreadable { uuid, frag, version },
                e => e,
            })?;
        self.import_block(uuid, frag, version, &ct, frag_len, content_suite)
    }

    /// Takes a block that a re-cipher of another replica sealed anew at the
    /// same version in the place of the one stored here: every head
    /// of the unit (the primary, a strain) that names `version` at `frag` and
    /// holds a block of another suite gets the new location, suite and tag.
    /// Returns whether a head changed.
    ///
    /// Only the block's sealing may differ: its plaintext must have the MAC
    /// the head's record carries, for a record in the old form (no MAC) the
    /// one of the block stored here; else [`Error::BlockRejected`], and
    /// [`Error::BlockUnreadable`] when it does not open.  The signed part and
    /// its signature stay as they are.  A block under
    /// [`crate::crypto::CIPHER_NONE`] replaces no sealed one.  A fragment
    /// without a block here is [`Self::import_block_at_epoch`]'s.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_block_at_epoch(
        &mut self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
        ciphertext: &[u8],
        content_suite: CipherSuiteId,
        key_epoch: u64,
    ) -> Result<bool> {
        if version == 0 || content_suite == crate::crypto::CIPHER_NONE {
            return Ok(false);
        }
        self.settle_wal_all()?;
        self.guarded(|e| e.replace_block_unguarded(uuid, frag, version, ciphertext, content_suite, key_epoch))
    }

    fn replace_block_unguarded(
        &mut self,
        uuid: Uuid,
        frag: u32,
        version: BlockVersion,
        ciphertext: &[u8],
        content_suite: CipherSuiteId,
        key_epoch: u64,
    ) -> Result<bool> {
        let Some(head_addr) = self.cat_get_uuid(&uuid)? else {
            return Ok(false);
        };
        let fi = frag as usize;
        let mut primary = self.read_head_record(head_addr)?;
        // The heads to change, `None` for the primary, else the strain's index.
        let holds_other = |rec: &UnitRecord| {
            rec.streams[StreamKind::Content as usize]
                .as_ref()
                .and_then(|sm| sm.frags.get(fi))
                .is_some_and(|f| f.version == version && !is_hole(f.loc) && f.suite != content_suite)
        };
        let mut heads: Vec<(Option<usize>, UnitRecord)> = Vec::new();
        for (idx, &addr) in primary.concurrent_strains.iter().enumerate() {
            let rec = self.read_head_record(addr)?;
            if holds_other(&rec) {
                heads.push((Some(idx), rec));
            }
        }
        if holds_other(&primary) {
            heads.push((None, primary.clone()));
        }
        if heads.is_empty() {
            return Ok(false);
        }

        let unreadable = || Error::BlockUnreadable { uuid, frag, version };
        let resealed;
        let (content_suite, ciphertext) = if key_epoch == self.header.key_epoch {
            (content_suite, ciphertext)
        } else {
            resealed = self.reseal_block_from_epoch(uuid, frag, version, content_suite, key_epoch, ciphertext).map_err(
                |e| match e {
                    Error::Crypto(_) | Error::Integrity(_) => unreadable(),
                    e => e,
                },
            )?;
            (resealed.0, &resealed.1[..])
        };
        let tag_len = tag_len_of(content_suite).map_err(|_| unreadable())?;
        let (block_bytes, tag) = crate::crypto::tag::split(ciphertext, tag_len).map_err(|_| unreadable())?;

        // Every check before the first placement.
        for (_, rec) in &heads {
            let sm = rec.streams[StreamKind::Content as usize].as_ref().expect("selected by its Content stream");
            let expected = match rec.signed {
                Signed::V14 { .. } => sm.frags[fi].mac,
                Signed::Alt { .. } => self.stored_block_mac(&uuid, sm, fi)?,
            };
            self.check_block_mac(uuid, frag, version, ciphertext, content_suite, frag_byte_len(sm, fi), &expected)?;
        }

        // Heads never share a block (`import_block_unguarded`): one copy each.
        // The records that replace them keep their parent, as in `recipher`.
        for (idx, mut rec) in heads {
            let loc = self.place_content_fragment(block_bytes)?;
            let sm = rec.streams[StreamKind::Content as usize].as_mut().expect("selected by its Content stream");
            let f = sm.frag_mut(fi);
            (f.loc, f.suite, f.tag) = (loc, content_suite, tag.to_vec());
            match idx {
                Some(i) => {
                    primary.concurrent_strains[i] = write_unit_record(&mut self.backend, &mut self.alloc, &rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Preserve)?;
                }
                None => primary.streams[StreamKind::Content as usize] = rec.streams[StreamKind::Content as usize].take(),
            }
        }
        let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &primary, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Preserve)?;
        self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        self.publish()?;
        Ok(true)
    }

    /// `true` after a re-key ([`Self::rotate_root_key`], [`Self::adopt_rekey`])
    /// until a sync round re-sealed what the sync store holds under earlier
    /// keys and called [`Self::finish_key_refresh`].
    pub fn key_refresh_pending(&self) -> bool {
        self.key_ring.refresh_pending()
    }

    /// The key epochs before the current one this replica holds a root key for.
    pub fn key_ring_epochs(&self) -> Vec<u64> {
        self.key_ring.epochs()
    }

    /// Whether this replica holds the root key of every key epoch from
    /// `key_epoch` up to its own: it can re-seal every item of a store sealed
    /// since then.
    pub fn holds_keys_since(&self, key_epoch: u64) -> bool {
        (key_epoch..self.header.key_epoch).all(|e| self.key_ring.key(e).is_some())
    }

    /// Clear the refresh mark [`Self::key_refresh_pending`] reports: the
    /// key ring is sealed anew without it (version 3, `Self::ring_v3`) and
    /// the header names the new blob.
    pub fn finish_key_refresh(&mut self) -> Result<()> {
        if !self.key_ring.refresh_pending() {
            return Ok(());
        }
        if self.read_only {
            return Err(Error::Integrity("finish_key_refresh: engine is read-only".into()));
        }
        // A container before v14 is lifted before the first write (v14).
        self.lift_before_header_commit("finish_key_refresh")?;
        let mut ring = self.ring_v3()?;
        ring.refresh_pending = false;
        let blob = ring.seal(&self.root_key, self.header.key_epoch);
        let loc = store_writerset_blob(&mut self.backend, &mut self.alloc, &blob)?;
        let next_header = ContainerHeader {
            key_ring: encode_blob_loc(loc.addr, blob.len() as u64),
            commit_seq: self.header.commit_seq + 1,
            ..self.header.clone()
        };
        self.commit_header(next_header)?;
        self.key_ring = crate::crypto::key_ring::Ring::V3(ring);
        Ok(())
    }

    /// Import a record projection produced by [`Self::export_record`] (the
    /// projection v14, [`crate::version::projection`]; a projection before
    /// v14 is read through [`crate::alt::projection`]).
    ///
    /// Opens the envelope, checks the signature by sign mode, and creates or
    /// updates the unit from the signed part (every sign mode):
    /// - Writes a head record with the signed stream metadata (versions,
    ///   MACs, fragsize geometry, version vector) and hole slots for the
    ///   blocks (filled by subsequent `import_block` calls), and the metadata
    ///   sealed anew here.
    /// - The names come from the signed binding, or from the catalog key for
    ///   a signed part without one (an Altrecord).
    ///
    /// # Idempotency
    ///
    /// If the unit is already present with the same uuid, the record is
    /// overwritten with the incoming projection (last-writer-wins for the
    /// stream metadata).
    ///
    /// # Errors
    ///
    /// - `Err(RecordRejected)` — the incoming data are the sender's fault
    ///   (SaaS peering, rule 5; before, most of these were `Integrity`): the
    ///   envelope does not open (GCM tag, tampered blob), the projection is
    ///   truncated or malformed, a signature is present in an Unsigned
    ///   container or missing in a signed one, the signature does not verify
    ///   under the container's writer key (Signed) or no writer the
    ///   Writer-Set accepts signed it (WriterSet), the signed part names
    ///   another uuid, or the metadata disagree with the signed stream or
    ///   its MAC.
    /// - `Err(KeyUnavailable)` — sealed under a key epoch this replica holds
    ///   no key for.
    /// - Read errors of the local head and its strains as they come.
    ///
    /// Since the name binding a name held here by another
    /// unit is no error: the unit is imported without that name and listed
    /// in [`Self::name_conflicts`].
    pub fn import_record(&mut self, opaque: &[u8]) -> Result<Uuid> {
        self.import_record_carrying(opaque).map(|(uuid, _)| uuid)
    }

    /// [`Self::import_record`], with the version vector the imported record
    /// carries: the one of its signed Content stream, or for a unit without
    /// one the one of its signed Meta stream.  It is the vector
    /// [`Self::unit_vv`] reports for a unit whose head is exactly this
    /// record.  The ring client (SaaS peering) compares it with the unit's
    /// vector after the import instead of the vector a ring entry names
    /// outside the record.
    pub fn import_record_carrying(&mut self, opaque: &[u8]) -> Result<(Uuid, VersionVector)> {
        self.settle_wal_all()?;
        self.guarded(|e| e.import_record_unguarded(opaque))
    }

    fn import_record_unguarded(&mut self, opaque: &[u8]) -> Result<(Uuid, VersionVector)> {
        // A conflict list that comes from the records is worked out before
        // this unit is one of them, so that its conflict is a new entry.
        if self.header.sign_mode != crate::container::header::SignMode::Unsigned {
            self.name_conflicts()?;
        }
        // The streams first, then the names and the catalog.
        let mut bind_import = BindingImport::default();
        let uuid = self.import_record_streams(opaque, &mut bind_import)?;
        let roots = (self.key_catalog.root(), self.id_catalog.root());
        self.apply_incoming_binding(&bind_import)?;
        if (self.key_catalog.root(), self.id_catalog.root()) != roots || self.conflicts_changed() {
            self.publish()?;
        }
        Ok((uuid, bind_import.incoming_stream_vv))
    }
}
