//! The metadata stream of a unit: one fragment, sealed under its place.

use super::*;

/// AAD for a sealed meta-stream block (hardened by Security-Fix #5):
/// `0x02 ‖ uuid(16) ‖ addr(u64 LE) ‖ version(u64 LE)` = 33 bytes.
///
/// Kind marker `0x02` domain-separates meta-stream blocks from unit records
/// (`0x01`) and trie nodes (addr ‖ node_kind).
///
/// **Address + version binding (#5):** the original AAD was uuid-only, so an
/// attacker could copy an *older* sealed meta ciphertext for the same unit over
/// the current block (a per-object rollback of a symlink target / xattr) and the
/// GCM tag would still verify — undetectable even inside a signed GCM container.
/// Binding the block address (`addr`) and the meta-stream version dot
/// (`version`) makes such a rollback fail the tag check: every MVCC meta version
/// lives at a fresh address and carries a distinct dot, so old ciphertext only
/// authenticates at its original `(addr, version)`.
///
/// This is safe w.r.t. defrag: the defrag pass relocates only CONTENT fragment
/// blocks — meta-stream blocks are carried verbatim at their original address
/// (see `defrag_inner`) — and sync/import never copy meta ciphertext to a new
/// address (record projections do not carry the meta stream).  So a meta block's
/// `(addr, version)` is stable for the life of the ciphertext.
pub(super) fn meta_stream_aad(uuid: &Uuid, addr: u64, version: u64) -> [u8; 33] {
    let mut aad = [0u8; 33];
    aad[0] = 0x02;
    aad[1..17].copy_from_slice(uuid);
    aad[17..25].copy_from_slice(&addr.to_le_bytes());
    aad[25..33].copy_from_slice(&version.to_le_bytes());
    aad
}

/// The Meta stream of an incoming record as its signed part names it ([`Engine::meta_from_signed`]).
pub(super) enum IncomingMeta {
    /// The metadata (plaintext) with the version dot of its one fragment.
    Data { plain: Vec<u8>, version: crate::block::BlockVersion, vv: VersionVector },
    /// A stream without a fragment: an implicit directory (`ensure_dir_path`)
    /// has a version vector and no metadata.  The projection carries no
    /// metadata for it; the geometry is the signed one.
    Empty { vv: VersionVector, fragsize_exp: u8, last_frag_length: u32 },
}

impl IncomingMeta {
    pub(super) fn vv(&self) -> &VersionVector {
        match self {
            Self::Data { vv, .. } | Self::Empty { vv, .. } => vv,
        }
    }
}

/// How an imported Meta stream meets the local one.
#[derive(Debug, PartialEq)]
pub(super) enum MetaMerge {
    /// The local stream stays as it is.
    KeepLocal,
    /// The incoming bytes, under the given VV.
    TakeIncoming(VersionVector),
    /// The local bytes, under the given VV (the join).
    KeepLocalUnder(VersionVector),
}

/// The Meta stream is last-writer-wins on its VV.  Concurrent edits (two
/// replicas changed the metadata since they last met) used to make each
/// replica take the other's bytes and VV, so they swapped and stayed apart.
/// Now the larger exclusive dot wins ([`VersionVector::exclusive_dot`]) and
/// both sides keep the join: every replica ends with the same bytes and VV.
pub(super) fn meta_merge(local: &VersionVector, incoming: &VersionVector) -> MetaMerge {
    if local.dominates(incoming) {
        return MetaMerge::KeepLocal;
    }
    if incoming.dominates(local) {
        return MetaMerge::TakeIncoming(incoming.clone());
    }
    let joined = local.join(incoming);
    if incoming.exclusive_dot(local) > local.exclusive_dot(incoming) {
        MetaMerge::TakeIncoming(joined)
    } else {
        MetaMerge::KeepLocalUnder(joined)
    }
}

impl Engine {
    /// Write raw metadata bytes to the Meta stream of the unit at `path`.
    ///
    /// The meta bytes (encoded [`FsAttr`] via `encode_meta`) are stored as a
    /// single-fragment, **unencrypted** block in the `LiveMid` region.  The
    /// existing Content stream (if any) is preserved unchanged.  Commits
    /// atomically via a single flush barrier + header commit.
    ///
    /// Used by `setattr` and `create` (initial meta write) in `sfs-mount`.
    ///
    /// # At-rest sealing
    ///
    /// The meta stream is sealed at rest: file attributes and symlink targets
    /// are as confidential as the content.  It also travels to the peers
    /// (D-4b/D-13): `export_record`/`import_record` carry the DECRYPTED meta
    /// bytes inside the projection's GCM envelope and re-seal them at the peer's
    /// local block address, so directories (meta-only units) and chmod/xattr
    /// changes reach peers.
    ///
    /// Since format **v9**, when the metadata cipher is `CIPHER_AES256_GCM` the
    /// stored block is `nonce(12) ‖ ct ‖ tag(16)` sealed under the metadata
    /// subkey K_m with AAD = [`meta_stream_aad`] (uuid-bound, NOT address-bound
    /// — the defrag pass relocates stream blocks verbatim).  The reader is
    /// v12-only: pre-v9 raw-meta containers are rejected (`UnsupportedVersion`),
    /// not migrated, so a GCM container always seals meta.  `CIPHER_NONE`
    /// containers store raw meta by definition.  Read side: [`Engine::read_meta`].
    /// Seal (format v9 + GCM) or pass through `meta_bytes`, allocate + write a
    /// `LiveMid` block, and build the single-fragment meta [`StreamMeta`].
    /// Shared by [`Self::write_meta`] and the create-with-meta fusion:
    /// creating a file and stamping its FS metadata in ONE record + ONE catalog
    /// pass instead of two (the mount's per-file hot path).
    pub(super) fn stage_meta_stream(&mut self, uuid: Uuid, meta_bytes: &[u8]) -> Result<StreamMeta> {
        self.stage_meta_stream_versioned(uuid, meta_bytes, None)
    }

    /// Stage a meta-stream block, advancing the meta stream's version vector
    /// from `prior_vv` (D-4b conformance).
    ///
    /// The Meta stream is an independent versioned lineage per D-4b — its VV must
    /// accumulate strict-monotonically per D-4 exactly like the Content stream
    /// does in [`Self::stage_write`].  Passing `prior_vv = Some(old_meta_vv)`
    /// clones that vector and bumps the local alias, so two sequential
    /// `write_meta` calls produce distinguishable, increasing meta VVs
    /// (`{alias→1}`, `{alias→2}`, …) and a cross-host concurrent meta edit is
    /// detectable as concurrency.  `prior_vv = None` starts a fresh lineage
    /// (`{alias→1}`) for a unit that has no meta stream yet.
    fn stage_meta_stream_versioned(
        &mut self,
        uuid: Uuid,
        meta_bytes: &[u8],
        prior_vv: Option<&crate::version::vector::VersionVector>,
    ) -> Result<StreamMeta> {
        // Compute the stream version dot up front — it is bound into the block
        // AAD (#5) so a rolled-back meta ciphertext (different dot) fails the tag.
        // Accumulate from the unit's EXISTING meta VV (D-4 strict monotonicity)
        // rather than rebuilding a fresh `{alias→1}` on every write.
        let mut meta_vv = prior_vv.cloned().unwrap_or_default();
        let meta_s = meta_vv.bump(self.local_alias)?;
        let dot = pack_dot(self.local_alias, meta_s);

        let root_key = self.root_key;
        let mut sm = self.stage_meta_sealed_under(uuid, meta_bytes, dot, meta_vv, &root_key)?;
        // The MAC is over the metadata, not the sealed block.
        self.stamp_mac(&mut sm, &uuid, StreamKind::Meta, 0, dot, meta_bytes)?;
        Ok(sm)
    }

    /// Materialise a Meta stream from an IMPORTED plaintext (D-4b sync).
    ///
    /// Unlike [`Self::stage_meta_stream_versioned`] this does NOT bump a VV — it
    /// preserves the ORIGINAL author's meta version dot (`meta_version`) and VV
    /// (`meta_vv`) so the meta lineage stays causally consistent across replicas.
    /// The plaintext is re-sealed at the newly-allocated LOCAL block address (the
    /// at-rest seal is address-bound, so it must be recomputed on import).
    fn stage_meta_from_import(
        &mut self,
        uuid: Uuid,
        plain: &[u8],
        meta_version: crate::block::BlockVersion,
        meta_vv: crate::version::vector::VersionVector,
    ) -> Result<StreamMeta> {
        let root_key = self.root_key;
        let mut sm = self.stage_meta_sealed_under(uuid, plain, meta_version, meta_vv, &root_key)?;
        // Same metadata, version and uuid give the same MAC: an import gets
        // the author's MAC back.
        self.stamp_mac(&mut sm, &uuid, StreamKind::Meta, 0, meta_version, plain)?;
        Ok(sm)
    }

    /// The Meta stream of an imported record that keeps its author's signed
    /// part: the author's Meta stream (`ext_meta`), sealed here under the
    /// same version dot and VV, so the signed fields match.  In the v14 form
    /// (`v14`) it gets its MAC, the one the author signed
    /// ([`Self::stage_meta_from_import`]); an Altrecord names none.  `None`
    /// without a Meta stream.
    pub(super) fn author_meta(
        &mut self,
        uuid: Uuid,
        v14: bool,
        ext_meta: Option<&IncomingMeta>,
    ) -> Result<Option<StreamMeta>> {
        match ext_meta {
            None => Ok(None),
            Some(IncomingMeta::Data { plain, version, vv }) if !v14 => {
                let root_key = self.root_key;
                Ok(Some(self.stage_meta_sealed_under(uuid, plain, *version, vv.clone(), &root_key)?))
            }
            Some(m) => Ok(Some(self.stage_incoming_meta(uuid, m, m.vv().clone())?)),
        }
    }

    /// The incoming Meta stream `m` staged here under `vv` (the author's or
    /// a join): the metadata re-sealed with its MAC
    /// ([`Self::stage_meta_from_import`]), or a stream without a fragment
    /// with the signed geometry.
    pub(super) fn stage_incoming_meta(&mut self, uuid: Uuid, m: &IncomingMeta, vv: VersionVector) -> Result<StreamMeta> {
        match m {
            IncomingMeta::Data { plain, version, .. } => self.stage_meta_from_import(uuid, plain, *version, vv),
            IncomingMeta::Empty { fragsize_exp, last_frag_length, .. } => Ok(StreamMeta {
                frags: Vec::new(),
                vv,
                fragsize_exp: *fragsize_exp,
                last_frag_length: *last_frag_length,
                pins: Vec::new(),
            }),
        }
    }

    /// The Meta stream of a projection: the metadata (`plain`) with the Meta
    /// stream of its signed part (`signed`).  Both are present or both
    /// absent; a stream with metadata has one fragment and the geometry it
    /// gets when it is staged here (`fragsize_exp` 0, `last_frag_length` =
    /// stored length, [`Self::meta_stored_len`]).  A signed stream without a
    /// fragment (an implicit directory, `ensure_dir_path`) carries no
    /// metadata: [`IncomingMeta::Empty`].  The old payload and the v14 form
    /// both carry version, VV and geometry.
    ///
    /// `Err(Integrity)` on any difference.
    pub(super) fn meta_from_signed(
        &self,
        signed: Option<&crate::unit::PartStream>,
        plain: Option<Vec<u8>>,
    ) -> Result<Option<IncomingMeta>> {
        let disagree = |what: &str| {
            Error::Integrity(format!(
                "import_record: projection metadata disagrees with signed payload ({what}, tampered)"
            ))
        };
        match (signed, plain) {
            (None, None) => Ok(None),
            (Some(s), None) if s.versions.is_empty() => Ok(Some(IncomingMeta::Empty {
                vv: VersionVector::from_bytes(&s.vv_bytes)?,
                fragsize_exp: s.fragsize_exp,
                last_frag_length: s.last_frag_length,
            })),
            (Some(s), Some(plain)) => {
                let [version] = s.versions[..] else {
                    return Err(disagree("version"));
                };
                if s.fragsize_exp != 0 || s.last_frag_length as usize != self.meta_stored_len(plain.len()) {
                    return Err(disagree("geometry"));
                }
                let vv = VersionVector::from_bytes(&s.vv_bytes)?;
                Ok(Some(IncomingMeta::Data { plain, version, vv }))
            }
            _ => Err(disagree("presence")),
        }
    }

    /// Length of a stored meta block for `plain_len` bytes of metadata:
    /// `nonce(12) ‖ ct ‖ tag(16)` when Meta blocks are sealed
    /// ([`Self::meta_seal_active`]), else the plaintext.  It is the Meta
    /// stream's `last_frag_length`.
    pub(super) fn meta_stored_len(&self, plain_len: usize) -> usize {
        if self.meta_seal_active() {
            plain_len + 12 + 16
        } else {
            plain_len
        }
    }

    /// Seal `plain` as a meta block under the meta key of `root_key` at a fresh
    /// address, keeping the given version dot and VV.  Shared by
    /// [`Self::stage_meta_from_import`] (the container's key) and root-key
    /// rotation (the new key).
    pub(super) fn stage_meta_sealed_under(
        &mut self,
        uuid: Uuid,
        plain: &[u8],
        meta_version: crate::block::BlockVersion,
        meta_vv: crate::version::vector::VersionVector,
        root_key: &[u8; 32],
    ) -> Result<StreamMeta> {
        // Placed BEFORE sealing: the address goes into the AAD (#5).
        let len = self.meta_stored_len(plain.len());
        let packed = len > 0 && len < BASE_BLOCK as usize;
        let addr = if packed {
            self.alloc.alloc_packed(&mut self.backend, len as u64, Part::Meta)?
        } else {
            self.alloc.alloc_aligned(&mut self.backend, len as u32, Region::LiveMid)?.addr
        };
        let mut stored = Vec::with_capacity(round_up_block(len as u64) as usize);
        if self.meta_seal_active() {
            use crate::crypto::{derive_meta_key, AeadAes256Gcm};
            let mut nonce = [0u8; 12];
            getrandom::fill(&mut nonce).expect("OS entropy unavailable");
            let aad = meta_stream_aad(&uuid, addr, meta_version);
            stored.extend_from_slice(&nonce);
            stored.extend_from_slice(&AeadAes256Gcm::seal_with_nonce(&derive_meta_key(root_key), &nonce, &aad, plain));
        } else {
            stored.extend_from_slice(plain);
        }
        debug_assert_eq!(stored.len(), len);
        if !packed {
            stored.resize(round_up_block(len as u64) as usize, 0);
        }
        self.backend.write_at(addr, &stored)?;
        // The MAC is the caller's: an import stamps it, a re-key keeps the
        // one the record had.
        Ok(self.meta_stream(meta_version, BlockLoc { addr, len: len as u32 }, meta_vv))
    }

    /// A Meta stream of one fragment at `version` stored at `loc` (the whole
    /// stored block, so `last_frag_length = loc.len`), under the Meta suite
    /// ([`Self::meta_suite`]) with an empty tag and no MAC yet.
    fn meta_stream(&self, version: BlockVersion, loc: BlockLoc, vv: VersionVector) -> StreamMeta {
        StreamMeta {
            frags: vec![FragEntry {
                version,
                mac: crate::crypto::integrity::HOLE_MAC,
                loc,
                suite: self.meta_suite(),
                tag: Vec::new(),
            }],
            vv,
            fragsize_exp: 0,
            last_frag_length: loc.len,
            pins: Vec::new(),
        }
    }

    /// The suite of every Meta fragment (R16a): [`CIPHER_AES256_GCM`] when
    /// Meta blocks are sealed ([`Self::meta_seal_active`]), else
    /// [`CIPHER_NONE`].  Meta blocks hold `nonce ‖ ct ‖ tag`; the tag stays
    /// in the block.
    fn meta_suite(&self) -> CipherSuiteId {
        meta_suite_for(self.header.cipher)
    }

    pub fn write_meta(&mut self, path: &str, meta_bytes: &[u8]) -> Result<()> {
        self.guarded(|e| e.write_meta_unguarded(path, meta_bytes))
    }

    fn write_meta_unguarded(&mut self, path: &str, meta_bytes: &[u8]) -> Result<()> {
        let uuid = self.uuid_for_path(path)?;
        if self.stage_meta(uuid, meta_bytes)? {
            for merged in self.merged_at(path.as_bytes())? {
                self.stage_meta(merged, meta_bytes)?;
            }
        }
        self.key_catalog
            .put_path(&mut self.backend, &mut self.alloc, path.as_bytes(), &uuid)?;
        self.publish()
    }

    /// Writes a head of `uuid` with this metadata; whether it is a directory.
    fn stage_meta(&mut self, uuid: Uuid, meta_bytes: &[u8]) -> Result<bool> {
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound(format!("write_meta: no record for unit {}", hex_uuid(&uuid))))?;
        let old_rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        // The first write on an Altrecord gives every fragment its MAC;
        // the Content fragments stay.
        let old_rec = self.head_for_write(old_rec, true)?;

        // D-4b: accumulate the Meta stream's VV from its existing value
        // so each chmod/xattr write is strictly-monotonic and cross-host edits are
        // detectable, mirroring the Content stream's VV handling.
        let prior_meta_vv = old_rec.streams[StreamKind::Meta as usize]
            .as_ref()
            .map(|sm| sm.vv.clone());
        let meta_sm =
            self.stage_meta_stream_versioned(uuid, meta_bytes, prior_meta_vv.as_ref())?;

        // write_meta leaves the Content fragments UNCHANGED, with their
        // per-fragment suites.
        // The sync compares the Content stream's VV of a unit with content
        // (`sync_manifest`): without a dot there a metadata change never
        // reached another replica.  The fragments stay.
        let mut content = old_rec.streams[StreamKind::Content as usize].clone();
        if let Some(sm) = content.as_mut() {
            sm.vv.bump(self.local_alias)?;
        }
        // Older metadata is read through a commit only.  Without one the record
        // replaces its predecessor, unless that is the only one that has the
        // version `history` lists the content under.  Before, every change of
        // metadata left a record and a block for good.
        let replaces = self.header.commit_head == [0u8; 16]
            && old_rec.concurrent_strains.is_empty()
            && match old_rec.streams[StreamKind::Content as usize].as_ref().filter(|sm| !sm.frags.is_empty()) {
                None => true,
                Some(sm) => match old_rec.parent {
                    None => false,
                    Some(parent) => {
                        let below = self.read_head_record(parent)?;
                        below.streams[StreamKind::Content as usize].as_ref().is_some_and(|b| gc::same_content(b, sm))
                    }
                },
            };
        let new_rec = UnitRecord {
            uuid,
            streams: [content, Some(meta_sm)],
            parent: if replaces { old_rec.parent } else { Some(head_addr) },
            concurrent_strains: old_rec.concurrent_strains.clone(),
            signed: Signed::V14 { write_epoch: self.header.key_epoch, signature: None },
            db: old_rec.db,   // C-04: preserve DbHead across supersede (write_meta)
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: old_rec.entries_changed,
            binding: old_rec.binding.clone(),
        };
        let rec_addr = write_unit_record(&mut self.backend, &mut self.alloc, &new_rec, self.header.cipher, &self.root_key, self.header.sign_mode, self.header.key_epoch, self.signing_key.as_ref(), self.writer_set.as_ref(), &self.header.writer_pubkey, self.key_ring.container_id(), RecordSignIntent::Fresh)?;
        self.id_catalog
            .put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        if replaces {
            self.retire_head(head_addr, &old_rec)?;
        }
        Ok(binding::is_dir(&new_rec))
    }

    /// Frees the record at `addr`, which the new head replaces, and its
    /// metadata block with the next header commit; not the block when the
    /// record below names it as well.
    fn retire_head(&mut self, addr: BlockAddr, rec: &UnitRecord) -> Result<()> {
        let meta = |rec: &UnitRecord| rec.streams[StreamKind::Meta as usize].as_ref().and_then(|sm| sm.frags.first()).map(|f| f.loc);
        let below = match rec.parent {
            Some(parent) => meta(&self.read_head_record(parent)?),
            None => None,
        };
        if let Some(loc) = meta(rec).filter(|l| !is_hole(*l) && Some(*l) != below) {
            self.alloc.retire_part(loc);
        }
        self.retire_record(addr)
    }

    /// The parent of the record that gives the unit with the head `old` at
    /// `addr` new content.  A head without content, as `create` writes it, is
    /// read through a commit only: without one it makes way, like metadata in
    /// [`Self::stage_meta`].  Before, every file kept the block of the
    /// record it was created with.
    pub(super) fn parent_for(&mut self, addr: BlockAddr, old: &UnitRecord) -> Result<Option<BlockAddr>> {
        let empty = old.streams[StreamKind::Content as usize].as_ref().is_none_or(|sm| sm.frags.is_empty());
        if empty && self.header.commit_head == [0u8; 16] && old.concurrent_strains.is_empty() {
            self.retire_record(addr)?;
            return Ok(old.parent);
        }
        Ok(Some(addr))
    }

    /// True iff meta-stream blocks are sealed in this container.
    ///
    /// In v10 the metadata cipher is pinned to `CIPHER_AES256_GCM` (Security-Fix
    /// #5, enforced at [`Engine::open_with_key`]), so meta sealing is always
    /// active for any container this engine can open.  The cipher check is kept
    /// as a defensive invariant.
    #[inline]
    pub(super) fn meta_seal_active(&self) -> bool {
        self.header.cipher == CIPHER_AES256_GCM
    }

    /// Read the Meta-stream bytes of the unit at `path` (plaintext).
    ///
    /// Returns `Ok(None)` if the unit has no Meta stream (or an empty one).
    /// In a sealed container (see [`Engine::write_meta`]) the stored
    /// `nonce ‖ ct ‖ tag` block is opened under the metadata subkey; any
    /// tampering with the stored bytes fails the AEAD tag check and surfaces
    /// as an `Err`.  In legacy / `CIPHER_NONE` containers the raw bytes are
    /// returned as stored.
    ///
    /// This is the ONLY supported way to read meta bytes — callers must not
    /// `read_at` the meta `BlockLoc` directly (the stored bytes are ciphertext
    /// in sealed containers).
    pub fn read_meta(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let uuid = self.uuid_for_path(path)?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound(format!("read_meta: no record for path: {path}")))?;
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        let Some(sm) = &rec.streams[StreamKind::Meta as usize] else {
            return Ok(None);
        };
        if sm.frags.is_empty() {
            return Ok(None);
        }
        let loc = sm.frags[0].loc;
        let mut stored = vec![0u8; loc.len as usize];
        self.backend.read_at(loc.addr, &mut stored)?;
        if self.meta_seal_active() {
            use crate::crypto::{derive_meta_key, AeadAes256Gcm};
            if stored.len() < 12 + 16 {
                return Err(Error::Integrity(format!(
                    "read_meta: sealed meta block too short ({} bytes) for {path}",
                    stored.len()
                )));
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&stored[..12]);
            // AAD binds the stored block address + meta-stream version dot (#5) —
            // both taken from the (authenticated) head record's meta stream.
            let version = sm.frags[0].version;
            let aad = meta_stream_aad(&uuid, loc.addr, version);
            let meta_key = derive_meta_key(&self.root_key);
            let plaintext = AeadAes256Gcm::open_with_nonce(&meta_key, &nonce, &aad, &stored[12..])?;
            Ok(Some(plaintext))
        } else {
            Ok(Some(stored))
        }
    }

    /// Decrypt and return the plaintext of a unit's Meta-stream block.
    ///
    /// Mirrors [`Self::read_meta`]'s block read + unseal, but works from a
    /// `(uuid, StreamMeta)` pair so the sync/export path can obtain the plaintext
    /// meta bytes to carry cross-replica (the at-rest seal is address-bound, so
    /// sealed bytes cannot be copied verbatim — see `meta_stream_aad`).
    pub(super) fn read_meta_plaintext(&self, uuid: &Uuid, sm: &StreamMeta) -> Result<Vec<u8>> {
        let loc = sm.frags[0].loc;
        let mut stored = vec![0u8; loc.len as usize];
        self.backend.read_at(loc.addr, &mut stored)?;
        if self.meta_seal_active() {
            use crate::crypto::{derive_meta_key, AeadAes256Gcm};
            if stored.len() < 12 + 16 {
                return Err(Error::Integrity(format!(
                    "read_meta_plaintext: sealed meta block too short ({} bytes)",
                    stored.len()
                )));
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&stored[..12]);
            let version = sm.frags[0].version;
            let aad = meta_stream_aad(uuid, loc.addr, version);
            let meta_key = derive_meta_key(&self.root_key);
            Ok(AeadAes256Gcm::open_with_nonce(&meta_key, &nonce, &aad, &stored[12..])?)
        } else {
            Ok(stored)
        }
    }

    /// Return the Meta stream's version vector for the unit at `path` (D-4b).
    ///
    /// `Ok(None)` when the unit has no Meta stream.  Exposes the independent
    /// meta-stream lineage so a surface/sync layer — and conformance
    /// tests — can observe that sequential `write_meta` calls advance the meta VV
    /// monotonically and that cross-host meta edits are concurrent.
    pub fn meta_stream_vv(&self, path: &str) -> Result<Option<VersionVector>> {
        let uuid = self.uuid_for_path(path)?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound(format!("meta_stream_vv: no record for path: {path}")))?;
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        Ok(rec.streams[StreamKind::Meta as usize].as_ref().map(|sm| sm.vv.clone()))
    }
}
