//! What the container and a unit look like, for programs that show it and for
//! tests; and the damage and crashes tests ask for (feature `test-hooks`).

use super::*;

impl Engine {
    /// The active header's catalog roots + commit_seq (for assertions/reopen).
    pub fn header(&self) -> &ContainerHeader {
        &self.header
    }

    /// `true` for a container in format v14 (created so, or lifted).  A
    /// grant v1 is read only before ([`crate::alt::key::open_grant_v1`]).
    pub fn is_format_v14(&self) -> bool {
        is_v14(&self.header)
    }

    /// Return the current head-record decode count accumulated across all
    /// `read_at` calls on this `Engine` instance.
    ///
    /// Each successful `read_at` call increments the counter by exactly 1
    /// (the single `read_unit_record` that materialises the head record).
    /// Useful in tests to assert O(1)-per-read behaviour: reset, call
    /// `read_at` once on an N-fragment file, assert count == 1.
    ///
    /// This is a **test-observability seam**.  It is `pub` so that integration
    /// tests in `crates/sfs-core/tests/` (which compile as a separate crate)
    /// can access it; the `unit_record_decode_count` prefix makes its purpose
    /// unambiguous.  Production callers have no reason to use it.
    /// TEST/DIAGNOSTIC: fragment-size exponent of `path`'s content stream.
    pub fn content_fragsize_exp(&self, path: &str) -> Result<u8> {
        let head_addr = self.head_record_addr(path)?;
        let rec = read_unit_record(&self.backend, head_addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
        let sm = rec.streams[StreamKind::Content as usize]
            .as_ref()
            .ok_or_else(|| Error::NotFound(format!("no content stream: {path}")))?;
        Ok(sm.fragsize_exp)
    }

    pub fn unit_record_decode_count(&self) -> u64 {
        self.unit_record_decode_count.load(Ordering::Relaxed)
    }

    /// Reset the head-record decode counter to zero.
    ///
    /// Call before a `read_at` under test so the assertion is unaffected by
    /// earlier calls (e.g. from setup writes or prior test steps).
    ///
    /// See [`Self::unit_record_decode_count`] for the rationale behind `pub`.
    pub fn reset_unit_record_decode_count(&self) {
        self.unit_record_decode_count.store(0, Ordering::Relaxed);
    }

    /// Number of unit-record decodes performed by `rebuild_allocator` during the
    /// last open (v11 O(1) mount observability).  Equals the count of LIVE units
    /// under the head-only walk; independent of version-history depth.
    pub fn mount_head_decodes(&self) -> u64 {
        self.mount_head_decodes.load(Ordering::Relaxed)
    }

    /// The current head unit-record address for `path`.
    ///
    /// Resolution is two-hop: `path → uuid` (a direct O(depth) `KeyCatalog`
    /// lookup via [`Self::uuid_for_path`]) then `uuid → record addr` (the
    /// authoritative IdCatalog mapping kept current by `create_unit` / `write`).
    pub fn head_record_addr(&self, path: &str) -> Result<BlockAddr> {
        let uuid = self.uuid_for_path(path)?;
        self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound(format!("no record for path: {path}")))
    }

    /// Read and decrypt the `UnitRecord` at `addr` using the container's cipher.
    ///
    /// This is the cipher-agnostic equivalent of a raw backend read: callers
    /// that previously read `backend().read_at(addr + 4, …)` and called
    /// `UnitRecord::decode` must use this method instead to work correctly
    /// with v3 GCM containers where the record is encrypted.
    pub fn read_record_at(&self, addr: BlockAddr) -> Result<crate::unit::UnitRecord> {
        read_unit_record(&self.backend, addr, self.header.cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())
    }

    /// **Test seam (Security-Fix #5):** GCM-seal `rec` in place at `addr` using
    /// the container's metadata key, **without re-signing** and without touching
    /// the catalogs.
    ///
    /// Since v10 every unit record is GCM-sealed metadata, a raw on-disk byte
    /// flip no longer produces a *decodable* record — it just fails the GCM tag.
    /// To keep exercising the RECORD SIGNATURE (the defence against a same-key
    /// insider who can forge the GCM layer), signing tests decode the head
    /// record, tamper a signed field or the signature itself, then call this to
    /// write it back **validly sealed** so the read path reaches — and rejects
    /// at — the Ed25519 signature check, not merely the GCM tag.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_reseal_record_at(
        &mut self,
        addr: BlockAddr,
        rec: &crate::unit::UnitRecord,
    ) -> Result<()> {
        use crate::crypto::{derive_meta_key, AeadAes256Gcm};
        // Unchecked: signing tests tamper signed fields on purpose (an old
        // signed part that disagrees with the record must reach the reader).
        let encoded = rec.encode_unchecked();
        let ct_len = encoded.len() + 16;
        let total = 4 + 12 + ct_len;
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).expect("OS entropy unavailable");
        // AAD mirrors `write_unit_record`'s GCM path: addr(8 LE) || kind(0x01).
        let mut aad = [0u8; 9];
        aad[..8].copy_from_slice(&addr.to_le_bytes());
        aad[8] = 0x01u8;
        let meta_key = derive_meta_key(&self.root_key);
        let ct = AeadAes256Gcm::seal_with_nonce(&meta_key, &nonce, &aad, &encoded);
        let mut block = vec![0u8; round_up_block(total as u64) as usize];
        block[..4].copy_from_slice(&(ct_len as u32).to_le_bytes());
        block[4..16].copy_from_slice(&nonce);
        block[16..16 + ct_len].copy_from_slice(&ct);
        self.backend.write_at(addr, &block)?;
        self.backend.flush()?;
        Ok(())
    }

    /// **Test seam (Security-Fix #5):** unwrap a record-projection transport blob
    /// produced by [`Self::export_record`] into `(uuid, plaintext_projection)`:
    /// the plaintext of the projection v14 ([`crate::version::projection`]),
    /// or of a projection before v14 as its envelope holds it.
    ///
    /// The projection transport is GCM-sealed (metadata is always GCM), so
    /// forgery tests cannot flip a byte in a plaintext projection.  This
    /// exposes the decrypted projection so a test can tamper a field and
    /// re-wrap via [`Self::debug_wrap_projection`], exercising
    /// `import_record`'s checks against the signed part rather than merely
    /// the transport tag.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_unwrap_projection(&self, blob: &[u8]) -> Result<([u8; 16], Vec<u8>)> {
        let (uuid, _key_epoch, plaintext) = self.open_projection(blob)?;
        let (sync::ProjectionPlain::V14(plaintext) | sync::ProjectionPlain::Alt(plaintext)) = plaintext;
        Ok((uuid, plaintext))
    }

    /// **Test seam (Security-Fix #5):** wrap a (possibly tampered) plaintext
    /// of the projection v14 into the envelope v14 exactly as
    /// [`Self::export_record`] does, so a re-wrapped projection has a VALID
    /// transport tag and reaches the signature and field checks in
    /// [`Self::import_record`].
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_wrap_projection(&self, uuid: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
        self.seal_projection(uuid, plaintext)
    }

    /// **Test seam:** write raw bytes at `addr` through the engine's own backend
    /// handle (the container file is exclusively locked, so tests cannot open a
    /// second `Backend`).  Used to simulate at-rest relocation/tampering.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_write_raw(&mut self, addr: BlockAddr, bytes: &[u8]) -> Result<()> {
        self.backend.write_at(addr, bytes)?;
        self.backend.flush()?;
        Ok(())
    }

    /// **Test seam:** add the catalog key `new_path` for the unit at
    /// `existing_path`, as `link` did before v14 (rc.2 wrote the key alone).
    /// The unit's record is not written: an Altrecord stays one, its names
    /// are the catalog's.  [`Self::link`] writes the names into the record
    /// and so takes the v14 form; no fixture holds an Altrecord with two
    /// names.  A container before v14 is lifted first, as for every write.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_add_catalog_key(&mut self, existing_path: &str, new_path: &str) -> Result<()> {
        self.guarded(|e| {
            let uuid = e
                .cat_get_path(existing_path.as_bytes())?
                .ok_or_else(|| Error::NotFound(format!("debug_add_catalog_key: no unit at {existing_path}")))?;
            if e.cat_get_path(new_path.as_bytes())?.is_some() {
                return Err(Error::Integrity(format!("debug_add_catalog_key: {new_path} exists")));
            }
            e.key_catalog.put_path(&mut e.backend, &mut e.alloc, new_path.as_bytes(), &uuid)?;
            e.resolve_cache.lock().unwrap().remove(new_path);
            e.publish()
        })
    }

    /// **Test seam:** drop the catalog key `path`, as `rename_prefix`
    /// and `remove` did before v14 (rc.2 changed the keys alone).  With
    /// [`Self::debug_add_catalog_key`] a test renames a unit the way a
    /// replica before v14 did, without writing its record.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_remove_catalog_key(&mut self, path: &str) -> Result<()> {
        self.guarded(|e| {
            if e.cat_get_path(path.as_bytes())?.is_none() {
                return Err(Error::NotFound(format!("debug_remove_catalog_key: no key {path}")));
            }
            e.key_catalog.remove_path(&mut e.backend, &mut e.alloc, path.as_bytes())?;
            e.resolve_cache.lock().unwrap().remove(path);
            e.publish()
        })
    }

    /// **Test seam:** take the UUIDs of new units and commits from a fixed
    /// sequence instead of the OS random source.  Two engines with the same
    /// seed and the same calls build id catalogs of the same shape, so a test
    /// can count catalog nodes.  Never for two replicas of one container: their
    /// units would share UUIDs.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_seed_uuids(&mut self, seed: u64) {
        self.uuid_seed = Some((seed, 0));
    }

    /// **Test seam:** how many records before that of the commit `id` are read
    /// for its list.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_commit_depth(&self, id: Uuid) -> Result<u8> {
        Ok(self.commit_record(id)?.depth)
    }

    /// **Test seam:** catalog node pairs written since the engine was opened.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_catalog_node_pairs(&self) -> u64 {
        self.alloc.node_pairs()
    }

    /// **Test seam:** nodes from the root of the id catalog to the entry of
    /// `uuid`, both included.
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn debug_id_catalog_depth(&self, uuid: &Uuid) -> Result<usize> {
        self.id_catalog.trie().depth(&self.backend, uuid)
    }

    /// Borrow the backend (read-only) for `PersistenceStore` calls in tests.
    pub fn backend(&self) -> &Backend {
        &self.backend
    }

    /// Test seam: the `n`-th positioned container write from now fails once
    /// with an I/O error (see [`Backend::fail_write_after`]); `None` clears it.
    #[doc(hidden)]
    pub fn fail_write_after(&mut self, n: Option<u64>) {
        self.backend.fail_write_after(n);
    }

    /// **Test seam**: the `n`-th flush from now (0 = the next one) fails with
    /// an I/O error (see [`Backend::fail_flush_after`]); `None` clears it.
    #[doc(hidden)]
    pub fn fail_flush_after(&mut self, n: Option<u64>) {
        self.backend.fail_flush_after(n);
    }

    /// Current low watermark of the allocator's EvictionTail (test accessor).
    pub fn alloc_tail_low(&self) -> BlockAddr {
        self.alloc.tail_low()
    }

    /// Current high watermark of the allocator's LiveMid frontier (test accessor).
    pub fn alloc_live_hwm(&self) -> BlockAddr {
        self.alloc.live_hwm()
    }

    /// Bytes in blocks freed in this session ([`Allocator::freed_bytes`]).
    pub fn alloc_freed_bytes(&self) -> u64 {
        self.alloc.freed_bytes()
    }

    /// The part of [`Self::alloc_freed_bytes`] in the eviction tail.
    pub fn alloc_freed_tail_bytes(&self) -> u64 {
        self.alloc.freed_tail_bytes()
    }

    /// Current container length in bytes (test accessor).
    pub fn container_len(&self) -> u64 {
        self.backend.len()
    }

    /// Shrink the container to fit exactly its live content — the `sfs-pack`
    /// primitive for a minimally-sized, read-only image.
    ///
    /// Computes `hwm = round_up_to_block(alloc_live_hwm())` (the block-aligned
    /// top of the LiveMid frontier), stamps it into the header's `tail_low`,
    /// **commits the header** (a `set_len` alone would not do — the header is
    /// MAC-authenticated and carries `tail_low`), then truncates the backend to
    /// `hwm` and flushes.  Returns the new container length.
    ///
    /// # Ordering / crash-safety
    ///
    /// The header commit happens BEFORE the truncate.  A crash in that window
    /// leaves a header whose `tail_low == hwm` over a still-larger file; the next
    /// mount scans `[hwm, old_len)`, finds only zeros (no EvictedBlock magic),
    /// and treats the surplus as harmless slack.  Committing `tail_low` is
    /// mandatory: a bare `set_len` would leave `tail_low` pointing PAST the new
    /// EOF, and the remount recovery scan `[tail_low, container_len)` would be
    /// inconsistent.
    ///
    /// # Preconditions
    ///
    /// There must be NO occupied EvictionTail block above `hwm`.  The tail grows
    /// downward from EOF, so "empty tail" means `alloc_tail_low() ==
    /// container_len()`.  A non-empty tail (retained history / in-place undo
    /// images) would be destroyed by the truncate, so this returns an error
    /// instead of corrupting data.  A freshly packed container satisfies the
    /// precondition by construction.
    pub fn seal_to_fit(&mut self) -> Result<u64> {
        // A container before v14 is lifted before the first write (v14), and
        // before the frontier is read: the lift places the key ring.
        self.lift_before_header_commit("seal_to_fit")?;
        let container_len = self.backend.len();
        let tail_low = self.alloc.tail_low();
        // Empty tail ⇔ tail_low sits at EOF.  Anything lower means occupied
        // EvictionTail blocks live in [tail_low, container_len) — all ABOVE hwm —
        // which the truncate would drop.  Refuse rather than destroy them.
        if tail_low < container_len {
            return Err(Error::Integrity(format!(
                "seal_to_fit: EvictionTail is not empty (tail_low={tail_low}, \
                 container_len={container_len}) — refusing to truncate live history"
            )));
        }

        let hwm = round_up_to_block(self.alloc.live_hwm());
        if hwm > container_len {
            // Should not happen (the live frontier lives below the free gap), but
            // never grow here — that is not this method's job.
            return Err(Error::Integrity(format!(
                "seal_to_fit: live_hwm rounds up to {hwm} which exceeds \
                 container_len {container_len}"
            )));
        }

        self.alloc.void_list(&mut self.backend, false)?;

        // Commit the header with the shrunk tail_low FIRST (durable, MAC-signed).
        let next = ContainerHeader {
            commit_seq: self.header.commit_seq + 1,
            tail_low: hwm,
            ..self.header.clone()
        };
        let next = self.prepare_header(next)?;
        ContainerHeader::commit(&mut self.backend, &next, Some(&self.root_key))?;
        self.header = next;

        // Then drop the surplus tail bytes and make the smaller file durable.
        if hwm < container_len {
            self.backend.shrink(hwm)?;
        }
        self.backend.flush()?;
        Ok(hwm)
    }

    /// Byte offset where the data region begins (after header+reserved). Read accessor.
    pub fn alloc_data_start(&self) -> u64 {
        self.alloc.data_start()
    }

    /// The unit UUID bound to `path` — with a coherent in-memory resolve cache.
    ///
    /// # Fast path (cache hit)
    ///
    /// If `path` is present in the bounded `resolve_cache`, its UUID is returned
    /// immediately (~O(1) HashMap lookup) with no disk I/O.
    ///
    /// # Slow path (cache miss)
    ///
    /// Delegates to `KeyCatalog::get_path` (the O(depth) trie walk via
    /// `pread`).  On success the result is inserted into the cache before
    /// returning.  If the cache is at capacity (`RESOLVE_CACHE_CAP` entries)
    /// the whole cache is cleared first (clear-on-full policy) — this keeps
    /// memory bounded while still giving a warm-cache benefit for typical
    /// working sets that fit within the cap.
    ///
    /// # Correctness guarantee
    ///
    /// Every mutation that changes the path→uuid mapping removes the affected
    /// path key(s) from the cache before publishing the new catalog roots.
    /// The invalidation sites are: `create_unit_inner` (new mapping or
    /// recreate-after-remove), `rename` (old and new path), `remove`
    /// (deleted path).  A stale cache entry can therefore NEVER be observed:
    /// any mutation clears the relevant key before the next caller can see
    /// the updated trie state.
    ///
    /// The `KeyCatalog` keys on raw path bytes and holds the full 16-byte uuid, so
    /// resolution is O(depth) with no IdCatalog scan.  Distinct paths resolve to their
    /// own distinct uuids — no cross-talk.
    pub fn uuid_for_path(&self, path: &str) -> Result<Uuid> {
        {
            let cache = self.resolve_cache.lock().unwrap();
            if let Some(&uuid) = cache.get(path) {
                return Ok(uuid);
            }
        }

        let uuid = self.cat_get_path(path.as_bytes())?
            .ok_or_else(|| Error::NotFound(format!("path not found: {path}")))?;

        {
            let mut cache = self.resolve_cache.lock().unwrap();
            if cache.len() >= RESOLVE_CACHE_CAP {
                cache.clear();
            }
            cache.insert(path.to_string(), uuid);
        }

        Ok(uuid)
    }

    /// Return a summary of the unit at `path` by decoding its head record once.
    ///
    /// This is a pure read — no writes, no side effects.  Returns
    /// `Err(NotFound)` if `path` has no registered unit.
    pub fn unit_summary(&self, path: &str) -> Result<UnitSummary> {
        let head_addr = self.head_record_addr(path)?;
        Ok(self.summary_of(&self.read_head_record(head_addr)?))
    }

    pub(super) fn summary_of(&self, rec: &UnitRecord) -> UnitSummary {
        let content_sm = rec.streams[StreamKind::Content as usize].as_ref();
        let is_dir = content_sm.is_none();

        let (size, fragment_count, version) = if let Some(sm) = content_sm {
            let n = sm.frags.len() as u64;
            (stream_byte_len(sm), n, sm.versions().max().unwrap_or(0))
        } else {
            // Directory (meta-only): derive version from meta stream if present.
            let meta_version = rec.streams[StreamKind::Meta as usize]
                .as_ref()
                .and_then(|sm| sm.versions().max())
                .unwrap_or(0);
            (0, 0, meta_version)
        };

        UnitSummary {
            uuid: rec.uuid,
            is_dir,
            size: self.len_with_async(&rec.uuid, size),
            fragment_count,
            version,
        }
    }
}
