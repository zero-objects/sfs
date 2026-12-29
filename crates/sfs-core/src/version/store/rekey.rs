//! A new content cipher ([`Engine::recipher`]) or a new root key
//! ([`Engine::rotate_root_key`], [`Engine::adopt_rekey`]) for the whole container.
//!
//! Everything is written anew next to what is there, and one header commit
//! switches over.

use super::*;

impl Engine {
    /// Re-encrypt **all live content fragments** under a new content cipher.
    ///
    /// # Decoupled scope (decision C)
    ///
    /// This is **content-only**.  Content fragments are sealed/opened under
    /// `header.content_cipher` (the agile suite); this method reads every live
    /// fragment under the OLD `content_cipher`, re-seals it under
    /// `new_content_suite`, and writes the new ciphertext to freshly-allocated
    /// blocks.  **Metadata** (unit records + catalog trie nodes) is sealed under
    /// `header.cipher` and is **never** touched: it stays exactly as it was (e.g.
    /// GCM-authenticated) regardless of the content cipher.  This is what makes
    /// XTS / NONE valid *content* targets without requiring an XTS/NONE metadata
    /// domain.
    ///
    /// The per-fragment AEAD nonce / XTS tweak is derived deterministically from
    /// `BlockCtx { uuid, frag, version }` (D-7).  Because the `version` does not
    /// change across re-cipher, the new suite derives its own nonce/tweak from the
    /// same identity — no nonce reuse across suites (the suites have independent
    /// derivations) and `(uuid, frag, version)` remains write-once per suite.
    ///
    /// # Crash safety (same publish discipline as defrag/commit — no new path)
    ///
    /// All re-ciphered blocks, the new unit records, and the CoW catalog nodes are
    /// staged into otherwise-free space; they are unreachable from the still-active
    /// (old-roots, old `content_cipher`) header.  A **single** `Self::publish`
    /// then makes everything durable with one flush barrier and atomically commits
    /// BOTH the new catalog roots AND the new `content_cipher` in the same header
    /// (publish copies `content_cipher` forward from `self.header`, which we set
    /// just before publishing).  Therefore a crash:
    ///
    /// - **before** the commit → reopen yields the fully-OLD state: old
    ///   `content_cipher` + old records/roots pointing at the old (still-present)
    ///   blocks.  The staged new blocks are orphans.
    /// - **after** the commit → reopen yields the fully-NEW state: new
    ///   `content_cipher` + new records/roots pointing at the re-sealed blocks.
    ///
    /// The result is never torn.  Metadata is untouched in both outcomes.
    ///
    /// # No-op
    ///
    /// If `new_content_suite == header.content_cipher` this returns `Ok(())`
    /// without writing anything.
    ///
    /// # Errors
    ///
    /// - [`Error::Crypto`] if either the old or new content suite id is unknown.
    /// - [`Error::Integrity`] / [`Error::Crypto`] on a read/decrypt/re-seal
    ///   failure (the partial work is unpublished and harmlessly orphaned).
    ///
    /// # Returns
    ///
    /// The **refresh set**: every `(uuid, frag, version)` this call
    /// re-sealed under `new_content_suite` (holes and units already at the target
    /// are skipped, so they do not appear).  The sync layer uses this set to
    /// force-re-push exactly those blocks to the backend at their SAME version,
    /// overwriting the server's stale (old-suite) copies — the ONLY sanctioned
    /// same-version re-upload in the protocol (see [`crate::version::store`] /
    /// `SyncEngine::sync`).  The set is built as content is re-sealed but is only
    /// RETURNED on the committed path; on the simulate-crash path nothing is
    /// committed and no refresh set escapes.
    ///
    /// `recipher` to any GCM suite takes every content fragment to suite 4
    /// ([`CIPHER_AES256_GCM_NT`]) — including fragments under suite 1 or 3 of a
    /// container that already names GCM — and sets `header.content_cipher` to
    /// suite 4.  Only the local part of a
    /// record changes; a `Signed::Alt` record stays byte-identical in its
    /// signed part.
    pub fn recipher(
        &mut self,
        new_content_suite: CipherSuiteId,
    ) -> Result<Vec<(Uuid, u32, BlockVersion)>> {
        let gcm_target = write_suite(new_content_suite) == CIPHER_AES256_GCM_NT;
        if new_content_suite == self.header.content_cipher && !gcm_target {
            return Ok(Vec::new());
        }
        // Pending asynchronous writes are a commit of their own.
        self.checkpoint()?;
        // All or nothing: before, a failure left the units done so far
        // re-sealed in memory, the next commit published them, and their
        // refresh set was lost.
        self.guarded(|e| e.recipher_inner(new_content_suite, /* simulate_crash */ false))
    }

    /// Re-cipher with a simulated crash: stages all re-sealed content, new records,
    /// and CoW catalog nodes, runs the flush barrier, but **suppresses the final
    /// header commit** — modelling a power failure between "everything durable" and
    /// "new roots + new content_cipher published".
    ///
    /// After this call the container is in exactly the crash window: the old header
    /// (old roots, old `content_cipher`) is still active; all new blocks/records are
    /// on disk but unreachable.  On reopen the engine reads back the fully-OLD
    /// state (test seam, mirrors [`Self::defrag_simulate_crash_before_commit`]).
    pub fn recipher_simulate_crash_before_commit(
        &mut self,
        new_content_suite: CipherSuiteId,
    ) -> Result<()> {
        // The crash path commits nothing, so no refresh set escapes — drop it.
        self.recipher_inner(new_content_suite, /* simulate_crash */ true)
            .map(|_| ())
    }

    fn recipher_inner(
        &mut self,
        new_content_suite: CipherSuiteId,
        simulate_crash: bool,
    ) -> Result<Vec<(Uuid, u32, BlockVersion)>> {
        // No-op fast path: nothing to do if the content cipher is unchanged.
        // GCM is the exception: a container whose header names GCM may still
        // hold fragments sealed as suite 1 or 3 (derived nonce), and those go
        // to suite 4 (the scan below finds out; with none the call ends
        // without a commit).
        let gcm_target = write_suite(new_content_suite) == CIPHER_AES256_GCM_NT;
        if new_content_suite == self.header.content_cipher && !gcm_target {
            return Ok(Vec::new());
        }
        // A container before v14 is lifted before the first write (v14).
        self.lift_if_needed()?;

        // Validate both suites up front so we fail before staging anything.
        // Fragments are re-sealed under the write suite of the target
        // ([`write_suite`]: GCM blocks keep their tag in the record).
        let old_suite = self.cipher_suite()?; // current content_cipher
        let new_write_suite = write_suite(new_content_suite);
        if CipherRegistry::get(new_write_suite).is_none() || record_tag_len(new_write_suite).is_none() {
            return Err(Error::Crypto(format!(
                "recipher: unknown target content cipher suite id {new_content_suite}"
            )));
        }

        // Flush any pending WAL writes into the committed head first, so the
        // re-cipher sees ALL committed content (mirrors defrag's checkpoint).
        // WAL content is sealed under the content cipher; after checkpoint the
        // overlay is empty and every content fragment lives in a committed record.
        self.checkpoint()?;

        // Refresh set: every (uuid, frag, version) re-sealed under the new suite.
        // Built as we re-seal, but only RETURNED on the committed path (the
        // simulate-crash branch discards it — nothing is durable to refresh).
        // The sync layer force-re-pushes exactly these blocks so the backend
        // never holds a stale old-suite copy under the same version.
        let mut refresh_set: Vec<(Uuid, u32, BlockVersion)> = Vec::new();

        // Iterate EVERY live unit via the IdCatalog (uuid → head record addr).
        let entries = self.cat_scan_all()?;

        for (uuid, head_addr) in entries {
            let old_rec = read_unit_record(
                &self.backend,
                head_addr,
                self.header.cipher, // METADATA cipher — unchanged
                &self.root_key,
                self.header.sign_mode,
                &self.header.writer_pubkey,
                self.writer_set.as_ref(),
                self.key_ring.container_id(),
            )?;

            // Only units with a Content stream have content fragments to re-seal.
            let Some(sm) = old_rec.streams[StreamKind::Content as usize].clone() else {
                continue; // directory / meta-only unit: no content
            };
            if sm.frags.is_empty() {
                continue;
            }

            let mut new_sm = sm.clone();
            let mut any_resealed = false;

            let full = if self.header.pad_blocks { 1usize << sm.fragsize_exp } else { 0 };
            let sealer = seal::Sealer::without_mac(uuid, new_content_suite, &self.root_key, self.header.key_epoch, full)?;
            let per_window = seal::window(sm.fragsize_exp);
            for from in (0..sm.frags.len()).step_by(per_window) {
                let mut plains = Vec::new();
                for fi in from..sm.frags.len().min(from + per_window) {
                    let old_loc = sm.frags[fi].loc;
                    if is_hole(old_loc) {
                        continue; // sparse hole: no on-disk block to re-seal
                    }
                    // Open each fragment under ITS OWN suite (the
                    // record may be MIXED: some fragments under the old suite, some
                    // already under another, e.g. an imported partially-re-ciphered
                    // unit).  Using one record-wide suite to open would mis-decrypt a
                    // differently-sealed fragment into garbage.  A fragment already
                    // under the TARGET suite needs no re-seal — skip it.  A fragment
                    // of suite 1 or 3 (GCM, derived nonce) is NOT under suite 4: it
                    // is re-sealed.
                    let frag_suite_id = sm.frags[fi].suite;
                    if frag_suite_id == new_write_suite {
                        continue;
                    }
                    let frag_suite = CipherRegistry::get(frag_suite_id).ok_or_else(|| {
                        Error::Crypto(format!(
                            "recipher: unknown source content cipher suite id {frag_suite_id}"
                        ))
                    })?;
                    let version = sm.frags[fi].version;

                    // Read + decrypt under this fragment's OWN suite.  This returns the
                    // full sealed plaintext, INCLUDING any padding bytes (D-11 block
                    // padding or a prior suite's min-size padding).  Truncate to the
                    // fragment's LOGICAL length before re-sealing so the new suite
                    // stores only the logical bytes (then re-pads to its own minimum
                    // below).  Only the LAST fragment can be shorter than the fragment
                    // size; full fragments are already exact.
                    let mut plain = self.read_fragment(
                        frag_suite.as_ref(),
                        &uuid,
                        fi as u32,
                        version,
                        old_loc,
                        &sm.frags[fi].tag,
                    )?;
                    // Truncate to the fragment's LOGICAL length before re-sealing, so
                    // the new suite stores only the logical bytes (then re-pads to its
                    // own minimum below).  Only the LAST fragment can be shorter than
                    // the fragment size; full fragments are already exact.  Mirrors the
                    // truncation in `read()`.
                    if fi == sm.frags.len() - 1 {
                        plain.truncate(sm.last_frag_length as usize);
                    }

                    // Sealed under the NEW content suite with the SAME uuid, fragment,
                    // version and key epoch (a cipher change does not touch it): the
                    // new suite derives its own nonce or tweak from them.  A short
                    // last fragment is padded as on a write: to what the suite takes
                    // at least, and to the whole fragment in a container that hides
                    // lengths (before, a recipher stored it in its true length).
                    plains.push(seal::Plain { frag: fi, version, bytes: plain });
                }
                for s in sealer.seal(plains)? {
                    // Placed packed-or-aligned into a fresh LiveMid slot.
                    // The re-seal keeps the SAME (uuid, frag, version) BlockCtx, so a
                    // relocated sub-slot decrypts identically at its new address.
                    let loc = self.place_content_fragment(&s.block)?;
                    let f = new_sm.frag_mut(s.frag);
                    (f.loc, f.suite, f.tag) = (loc, sealer.suite, s.tag);
                    any_resealed = true;

                    // Record this re-sealed fragment in the refresh set so the sync
                    // layer re-pushes it at the SAME version under the new suite.
                    refresh_set.push((uuid, s.frag as u32, s.version));
                }
            }

            if !any_resealed {
                continue;
            }

            // `new_sm` is the head with the updated content locations, suites
            // and tags.  The version vector, versions, MACs, geometry, pins,
            // parent, and meta stream are all preserved verbatim — re-cipher is
            // content-invariant at the logical level (only the on-disk
            // ciphertext encoding changed).

            // Attribution preservation: re-cipher is a pure
            // at-rest rewrite — it changes only fields outside the signed part
            // (locations, suites, tags).  So the ORIGINAL author's
            // signature stays valid verbatim.  We carry it forward and write with
            // `Preserve` (no re-sign with the local key), so `record_signer`
            // verifies the original signature against the Writer-Set and returns the
            // TRUE author — never the re-cipherer.  This also means re-cipher no
            // longer requires the re-cipherer to hold write authority (it is
            // maintenance, not a logical write), and the head signature is
            // byte-identical before/after re-cipher.
            let new_rec = UnitRecord {
                uuid,
                streams: [
                    Some(new_sm),
                    old_rec.streams[StreamKind::Meta as usize].clone(),
                ],
                parent: old_rec.parent,
                concurrent_strains: old_rec.concurrent_strains.clone(),
                // The head's fragments name the suite they were re-sealed under;
                // parent-chain + strain records keep their own (old) suite, which
                // is exactly what makes checkout/read_strain of pre-recipher data correct.
                // Carry the original signed part verbatim (see comment above).
                signed: old_rec.signed.clone(),
                db: old_rec.db,
                superseded: old_rec.superseded.clone(),
                written: Written::default(),
                entries_changed: old_rec.entries_changed,
                binding: old_rec.binding.clone(),
            };

            // Write the new record under the METADATA cipher (unchanged) and point
            // the catalog at it via copy-on-write — staged, not yet published.
            let rec_addr = write_unit_record(
                &mut self.backend,
                &mut self.alloc,
                &new_rec,
                self.header.cipher, // METADATA cipher — unchanged
                &self.root_key,
                self.header.sign_mode,
                self.header.key_epoch,
                self.signing_key.as_ref(),
                self.writer_set.as_ref(),
                &self.header.writer_pubkey,
                self.key_ring.container_id(),
                RecordSignIntent::Preserve,
            )?;
            self.id_catalog
                .put_uuid(&mut self.backend, &mut self.alloc, &uuid, rec_addr)?;
        }

        // Nothing re-sealed and the header already names the target (GCM
        // asked on a container that is on suite 4 throughout): no commit.
        if refresh_set.is_empty() && self.header.content_cipher == new_write_suite {
            return Ok(Vec::new());
        }

        // Set the new content_cipher in memory so the single publish below commits
        // it atomically with the new catalog roots (publish copies it forward via
        // `..self.header.clone()`).  Until that commit lands, the active on-disk
        // header still names the OLD content_cipher and OLD roots.
        self.header.content_cipher = new_write_suite;

        // Resolve cache maps path → uuid; uuids are unchanged by re-cipher, so the
        // cache stays valid (only record addresses changed, which the cache does
        // not store).  No invalidation needed.

        if simulate_crash {
            // Crash window: flush staged bytes but suppress the commit, then bail.
            // Restore the in-memory content_cipher so a subsequent (non-crashed)
            // call on this same Engine instance is consistent; the on-disk header
            // is what reopen reads, and it was never advanced.
            let old_suppress = self.suppress_commit;
            self.suppress_commit = true;
            let r = self.publish();
            self.suppress_commit = old_suppress;
            r?;
            self.header.content_cipher = old_suite.id();
            // Crash path: nothing committed, so no refresh set escapes.
            return Ok(Vec::new());
        }

        // Single atomic publish: one flush barrier, then commit the new roots +
        // new content_cipher together.  Only on the committed path do we hand the
        // refresh set back to the caller (the blocks are now durable).
        self.publish()?;
        Ok(refresh_set)
    }

    /// The container's current key epoch: a non-secret monotonic
    /// high-water-mark counter bumped by each [`Self::rotate_root_key`].  A fresh
    /// container starts at `0`; a v1..v7 container decodes as `0`.
    pub fn key_epoch(&self) -> u64 {
        self.header.key_epoch
    }

    /// Rotate the container's master `root_key` to `new_root_key`, re-encrypting
    /// the WHOLE container under it via a SINGLE atomic header publish, then
    /// bumping `key_epoch`.  This is the data-integrity-critical core of
    /// revocation (forward re-key, D-12 / R1).
    ///
    /// `root_key` is the master from which BOTH the content keys (per the content
    /// suite) and the metadata key (`derive_meta_key`, used for unit records +
    /// catalog trie nodes) are derived, so rotating it requires re-encrypting
    /// EVERYTHING under the new key:
    ///   1. every live content fragment — re-sealed under the new key's content
    ///      suite (same per-fragment suite, new key);
    ///   2. every live unit record — re-encrypted under the new `derive_meta_key`;
    ///   3. each LIVE concurrent strain — re-keyed and preserved (its content
    ///      re-sealed, its head rewritten under the new meta key carrying its own
    ///      signature), kept reachable from the re-keyed primary so an unresolved
    ///      conflict survives the re-key with both sides intact;
    ///   4. the KeyCatalog + IdCatalog tries — rebuilt fresh under the new key.
    ///
    /// All staged to fresh locations; the new catalog roots + the bumped
    /// `key_epoch` are committed by ONE `Self::publish` (mirrors
    /// [`Self::recipher`], extended to metadata).
    ///
    /// # History (D-12)
    ///
    /// Pinned history is carried: every eviction-tail block a commit pins is
    /// re-sealed under the new key, the pins stay, and the records of the
    /// parent chain whose versions are all retained (head or pinned) are
    /// rewritten under the new meta key, so a read at a commit made before the
    /// rotation still works.  Unpinned history is dropped: its tail blocks are
    /// released after the publish (magic cleared) and its records are not
    /// carried, so `history()` names only versions that can be read.  The old
    /// records become orphans reclaimed on the next open.  LIVE concurrent
    /// strains are preserved — they are current unresolved-conflict data, not
    /// history — without their parent chains.  Not possible inside a write
    /// batch or transaction (`Error::Integrity`).
    ///
    /// # Crash safety (non-negotiable — a bug here = an unrecoverable container)
    ///
    /// The entire re-key is ONE atomic header commit.  A crash before it → reopen
    /// reads the OLD roots + OLD `key_epoch` (fully decryptable with the OLD
    /// `root_key`); a crash after → fully-new.  Never torn.
    ///
    /// # Key-secrecy fail-closed
    ///
    /// The header does NOT store `root_key`.  After this returns, opening with the
    /// OLD key fails closed (the metadata GCM auth fails — the old key no longer
    /// decrypts the re-keyed catalogs/records).
    ///
    /// # Attribution
    ///
    /// Each record's Ed25519 signature is carried VERBATIM (re-key changes only
    /// `signing_payload`-EXCLUDED fields — locations, on-disk encoding — so the
    /// original author's signature stays valid under the new key; the re-keyer
    /// never re-signs and need not hold write authority).
    ///
    /// # Owner-only
    ///
    /// For a `Signed` container the engine must hold the writer (owner) key
    /// (`pubkey == header.writer_pubkey`); for a `WriterSet` container the engine
    /// must hold the owner key (`pubkey == header.owner_pubkey`).  A plain
    /// `Unsigned` container has no owner concept — any holder of `root_key` may
    /// rotate (it already holds the master key).
    ///
    /// # Errors
    ///
    /// - [`Error::Integrity`] if the owner-only check fails.
    /// - [`Error::Integrity`] / [`Error::Crypto`] on a read/decrypt/re-seal/sign
    ///   failure (the partial work is unpublished and harmlessly orphaned).
    ///
    /// After an error the container and this engine are as before the call, on
    /// the old key.
    pub fn rotate_root_key(&mut self, new_root_key: &[u8; 32]) -> Result<()> {
        self.rotate_root_key_inner(new_root_key, /* simulate_crash */ false)
    }

    /// Re-key with a simulated crash: stages all re-sealed content, re-keyed
    /// records, and the fresh catalog tries, runs the flush barrier, but
    /// **suppresses the final header commit** and restores the OLD in-memory state
    /// — modelling a power failure between "everything durable" and "new roots +
    /// new key_epoch published".  After this call the on-disk header still names
    /// the OLD roots / OLD `key_epoch`; on reopen the engine reads back the
    /// fully-OLD state (test seam, mirrors
    /// [`Self::recipher_simulate_crash_before_commit`]).
    pub fn rotate_root_key_simulate_crash_before_commit(
        &mut self,
        new_root_key: &[u8; 32],
    ) -> Result<()> {
        self.rotate_root_key_inner(new_root_key, /* simulate_crash */ true)
    }

    /// Owner-only gate for [`Self::rotate_root_key`].
    ///
    /// `Unsigned` → always Ok (no owner concept; the caller already holds
    /// `root_key`).  `Signed` → the engine's signing key must equal
    /// `header.writer_pubkey`.  `WriterSet` → it must equal `header.owner_pubkey`.
    fn require_rotate_owner(&self) -> Result<()> {
        use crate::container::header::SignMode;
        match self.header.sign_mode {
            SignMode::Unsigned => Ok(()),
            SignMode::Signed => {
                let sk = self.signing_key.as_ref().ok_or_else(|| {
                    Error::Integrity(
                        "rotate_root_key: Signed container requires the owner signing key".into(),
                    )
                })?;
                if crate::crypto::sign::keypair_pubkey(sk) != self.header.writer_pubkey {
                    return Err(Error::Integrity(
                        "rotate_root_key: engine's signing key is not the container owner (Signed)"
                            .into(),
                    ));
                }
                Ok(())
            }
            SignMode::WriterSet => {
                let sk = self.signing_key.as_ref().ok_or_else(|| {
                    Error::Integrity(
                        "rotate_root_key: WriterSet container requires the owner signing key".into(),
                    )
                })?;
                if crate::crypto::sign::keypair_pubkey(sk) != self.header.owner_pubkey {
                    return Err(Error::Integrity(
                        "rotate_root_key: engine's signing key is not the container owner (WriterSet)"
                            .into(),
                    ));
                }
                Ok(())
            }
        }
    }

    /// Re-seal every live content fragment of `sm` (a content stream of unit
    /// `uuid`) under `new_root_key`, writing each to a FRESH `LiveMid` block.
    /// Returns a new [`StreamMeta`] whose locations and tags name the
    /// re-sealed blocks; geometry, suites and VV are preserved.
    ///
    /// `pins` are CLEARED on the returned stream: a re-key is forward (it severs
    /// the pre-rotation parent chain — see [`Self::rotate_root_key_inner`]), so
    /// any retention pin would otherwise reference a now-orphaned (old-key,
    /// reclaimed) version.  Clearing pins keeps the invariant "no dangling pin".
    ///
    /// Shared by the re-key for BOTH the primary head and each concurrent strain
    /// so both sides of an unresolved conflict are re-sealed identically.
    fn reseal_content_under_new_key(
        &mut self,
        uuid: &Uuid,
        sm: &StreamMeta,
        new_root_key: &[u8; 32],
        target_key_epoch: u64,
    ) -> Result<StreamMeta> {
        let mut new_sm = sm.clone();
        let per_window = seal::window(sm.fragsize_exp);
        for from in (0..sm.frags.len()).step_by(per_window) {
            // Read + decrypt every fragment under its suite with the OLD key and
            // the OLD epoch (`self.root_key` and `self.header.key_epoch` stay the
            // old ones throughout the re-key loop).  `read_fragment` returns the
            // full on-disk plaintext incl. padding, so block length and
            // `read_at`'s `last_frag_length` truncation stay consistent.
            let mut plains: BTreeMap<CipherSuiteId, Vec<seal::Plain>> = BTreeMap::new();
            for (frag, f) in sm.frags.iter().enumerate().skip(from).take(per_window) {
                if is_hole(f.loc) {
                    continue; // sparse hole: no on-disk block to re-seal
                }
                let bytes = self.read_fragment(cipher_of(f.suite)?.as_ref(), uuid, frag as u32, f.version, f.loc, &f.tag)?;
                plains.entry(f.suite).or_default().push(seal::Plain { frag, version: f.version, bytes });
            }
            // Security-Fix #4: sealed verbatim under the NEW key AND the NEW
            // (target) epoch, with the suite's write suite and the same uuid,
            // fragment and version, since subsequent reads run at
            // `header.key_epoch == target_key_epoch`.
            for (suite, plains) in plains {
                let sealer = seal::Sealer::without_mac(*uuid, suite, new_root_key, target_key_epoch, 0)?;
                for s in sealer.seal(plains)? {
                    // Packed-or-aligned placement into a fresh LiveMid slot.
                    let loc = self.place_content_fragment(&s.block)?;
                    let f = new_sm.frag_mut(s.frag);
                    (f.loc, f.suite, f.tag) = (loc, sealer.suite, s.tag);
                }
            }
        }
        // The pins stay: the pinned history is carried (`rekey_history`).
        Ok(new_sm)
    }

    /// The meta stream of `rec`, re-sealed under the meta key of
    /// `new_root_key` (root-key rotation).  A sealed meta block is bound to
    /// the meta key derived from the root key; carried verbatim (as before)
    /// every unit's metadata failed GCM authentication after the
    /// rotation.  Version dot and VV are kept.  Unsealed meta (`CIPHER_NONE`)
    /// and an empty stream are carried as they are.
    ///
    /// `keep_unopenable` (a record of the carried history): a meta
    /// block that no longer opens (`Err(Integrity)`, its block reused since)
    /// leaves the meta entry as it is, local and signed part; a read of that
    /// state's metadata ends with `Integrity` as before the rotation.  Any
    /// other error is returned, and without the flag every error is.
    fn reseal_meta_under_new_key(
        &mut self,
        uuid: &Uuid,
        rec: &UnitRecord,
        new_root_key: &[u8; 32],
        keep_unopenable: bool,
    ) -> Result<Option<StreamMeta>> {
        let Some(sm) = rec.streams[StreamKind::Meta as usize].as_ref() else {
            return Ok(None);
        };
        if !self.meta_seal_active() || sm.frags.is_empty() {
            return Ok(Some(sm.clone()));
        }
        // `self.root_key` is still the old key here.
        let plain = match self.read_meta_plaintext(uuid, sm) {
            Ok(plain) => plain,
            Err(Error::Integrity(_)) if keep_unopenable => return Ok(Some(sm.clone())),
            Err(e) => return Err(e),
        };
        let version = sm.frags[0].version;
        let mut new_sm = self.stage_meta_sealed_under(*uuid, &plain, version, sm.vv.clone(), new_root_key)?;
        new_sm.pins = sm.pins.clone();
        // A maintenance rewrite keeps the signed part: the MAC as it was
        // (the same value for a v14 record, `HOLE_MAC` for an Altrecord).
        new_sm.frags[0].mac = sm.frags[0].mac;
        Ok(Some(new_sm))
    }

    /// Shared implementation for [`Self::rotate_root_key`] and
    /// [`Self::rotate_root_key_simulate_crash_before_commit`].
    fn rotate_root_key_inner(
        &mut self,
        new_root_key: &[u8; 32],
        simulate_crash: bool,
    ) -> Result<()> {
        // Owner-only: reject non-owners BEFORE staging anything.
        self.require_rotate_owner()?;
        // Delegate the shared re-key body: epoch = current+1, no WS adoption.
        let new_epoch = self.header.key_epoch + 1;
        self.rekey_core(new_root_key, new_epoch, None, simulate_crash)
    }

    /// Shared re-key body used by both [`Self::rotate_root_key_inner`] and
    /// [`Self::adopt_rekey`].
    ///
    /// Performs: checkpoint → fresh catalogs under `new_root_key` → re-key every
    /// live unit + concurrent strain (both with `RecordSignIntent::Preserve`) →
    /// SINGLE atomic publish that flips `id_root + key_root + key_epoch` and,
    /// when `adopt_ws` is `Some((encoded_loc, ws_epoch))`, ALSO sets
    /// `header.writer_set + writer_set_epoch` in the SAME commit.
    ///
    /// `target_key_epoch` is set EXACTLY (not `+1`) in the header: `rotate_root_key`
    /// passes `current+1`; `adopt_rekey` passes `new_key_epoch` directly.
    ///
    /// When `simulate_crash` is true the flush barrier runs but the commit is
    /// suppressed and OLD in-memory state is restored (crash-sim seam).
    ///
    /// # Safety invariant
    ///
    /// The caller is responsible for staging the WS blob BEFORE calling this
    /// function when `adopt_ws` is `Some`; the encoded location must already be
    /// durable on the backend so it survives the flush barrier inside publish.
    fn rekey_core(
        &mut self,
        new_root_key: &[u8; 32],
        target_key_epoch: u64,
        adopt_ws: Option<([u8; 16], u64)>, // (encoded blob_loc, ws.epoch)
        simulate_crash: bool,
    ) -> Result<()> {
        // A batch's undo images are sealed under the old key and needed by the
        // open after a crash before the batch commit; the re-key replaces the
        // whole tail and publishes on its own.
        if self.suppress_commit {
            return Err(Error::Integrity(
                "rotate_root_key: not possible inside a write batch or transaction; commit it first".into(),
            ));
        }
        // The new key ring (version 3) carries the integrity key on; without
        // one the re-key does not start (the error names the remedy).
        self.integrity_key()?;
        // A container before v14 is lifted before the re-key (v14), in a
        // header commit of its own.
        self.lift_if_needed()?;
        self.checkpoint()?;
        // The eviction tail as committed: its pinned blocks are re-sealed under
        // the new key, and all of it goes once the re-key is published.  A
        // damaged one must not get a new checksum.
        let committed_seq = self.header.commit_seq;
        self.name_tail()?;
        let old_tail = self.scan_whole_tail()?;
        let moved_at_scan = self.alloc.tail_moved();
        let mut new_tail: Vec<(BlockLoc, u64)> = Vec::new();
        let staged = self.rekey_core_staged(
            new_root_key,
            target_key_epoch,
            adopt_ws,
            simulate_crash,
            &old_tail,
            moved_at_scan,
            committed_seq,
            &mut new_tail,
        );
        // Every address taken during the re-key, moved with the tail since.
        let moved = self.alloc.tail_moved();
        let new_tail: Vec<BlockLoc> = new_tail
            .into_iter()
            .map(|(loc, at)| BlockLoc { addr: loc.addr + (moved - at), len: loc.len })
            .collect();
        if let Err(e) = staged {
            // Both the header commit and taking its slot back can have failed
            // (`ContainerHeader::commit`): then the container may be on the new
            // key, and the copies are its pinned history.
            if let Err(on_disk) = ContainerHeader::load(&self.backend, Some(&self.root_key)) {
                return Err(Error::Integrity(format!("{e}; the container may be on the new key: {on_disk}")));
            }
            // The re-sealed copies are not part of any state; left in place, a
            // read of the history would take them (the newest copy wins).
            return match self.kill_tail_blocks(&new_tail) {
                Ok(()) => Err(e),
                Err(k) => Err(Error::Integrity(format!(
                    "{e}; releasing the re-sealed tail copies failed as well: {k}"
                ))),
            };
        }
        if simulate_crash {
            return self.kill_tail_blocks(&new_tail);
        }
        // Published: the old tail blocks are sealed under the old key and are
        // replaced (pinned) or dropped (unpinned).  Each one that still holds
        // what the scan found gets its magic cleared and is freed.  A failure
        // here is not reported: the re-key is committed, and a block left in
        // place is only space (its version is named by no record of the new
        // chains, and a re-sealed copy has the higher `target_commit_seq`).
        let mut erased = false;
        let shift = self.alloc.tail_moved() - moved_at_scan;
        for b in &old_tail {
            let at = b.loc_addr + shift;
            let mut buf = vec![0u8; b.encoded_len as usize];
            if self.backend.read_at(at, &mut buf).is_err() {
                continue;
            }
            let Ok(now) = EvictedBlock::decode(&buf, b.length as usize, alt_suites(self.header.cipher)) else { continue };
            if now.uuid != b.uuid
                || now.frag != b.frag
                || now.old_version != b.old_version
                || now.target_commit_seq != b.target_commit_seq
            {
                continue;
            }
            let mut dead = vec![0u8; BASE_BLOCK as usize];
            dead[..8].copy_from_slice(&FREED_TAIL_MARK);
            if self.backend.write_at(at, &dead).is_err() {
                break;
            }
            self.alloc.free(BlockLoc { addr: at, len: b.encoded_len });
            erased = true;
        }
        if erased {
            let _ = self.backend.flush();
        }
        // So is everything else sealed under the old key: content, records,
        // catalogs, key ring.  Before, a re-key left the container at twice
        // its size, and the next one made it three times.  A failure is not
        // reported either: the re-key is committed, and `gc` looks again.
        let _ = self.free_unreachable();
        self.resolve_cache.lock().unwrap().clear();
        self.forget_conflicts();
        Ok(())
    }

    /// Clear the magic of tail blocks a failed or simulated re-key wrote and
    /// free them.
    pub(super) fn kill_tail_blocks(&mut self, locs: &[BlockLoc]) -> Result<()> {
        if locs.is_empty() {
            return Ok(());
        }
        for &loc in locs {
            // Every slot gets the marker, not only the first.  The write of
            // the last block can have failed, and its extent can hold the
            // headers of tail copies that a grow left in place (`grow_for`
            // copies the tail up; the tail later extends down over the old
            // copies).  The scan steps through a free extent slot by slot and
            // would take those copies as tail blocks.
            let mut dead = vec![0u8; round_up_block(loc.len as u64) as usize];
            for slot in dead.chunks_mut(BASE_BLOCK as usize) {
                slot[..8].copy_from_slice(&FREED_TAIL_MARK);
            }
            self.backend.write_at(loc.addr, &dead)?;
            self.alloc.free(loc);
        }
        self.backend.flush()?;
        self.resolve_cache.lock().unwrap().clear();
        self.forget_conflicts();
        Ok(())
    }

    /// The history of `uuid` that the retention pins keep, carried across a
    /// root-key rotation (before, D-12 dropped the
    /// whole history and the pins, and a read at a commit made before the
    /// rotation failed or, through a stale tail block, returned wrong bytes).
    ///
    /// Retained are the head's versions and the versions of pinned tail
    /// blocks.  Each pinned tail block is re-sealed under the new key into a
    /// new tail block (same header fields, `target_commit_seq` of the re-key's
    /// publish; written blocks go to `new_tail`).  A record of the old chain is
    /// carried when every version it names is retained: it is rewritten under
    /// the new key, oldest first, with its meta stream re-sealed and the suite
    /// of every fragment written out (the record that named a version last, as
    /// `resolve_exact_version` found it in the full chain, may not be carried).
    /// Unpinned history is dropped with its records, so `history()` names only
    /// versions that can be read.  Returns the parent for the new head.
    #[allow(clippy::too_many_arguments)]
    fn rekey_history(
        &mut self,
        uuid: &Uuid,
        head: &UnitRecord,
        new_head: Option<&StreamMeta>,
        tail: &[&crate::retention::ScannedEvictedBlock],
        moved_at_scan: u64,
        committed_seq: u64,
        new_root_key: &[u8; 32],
        target_key_epoch: u64,
        new_tail: &mut Vec<(BlockLoc, u64)>,
    ) -> Result<Option<BlockAddr>> {
        let meta_cipher = self.header.cipher;
        // The old chain, newest first (`self.root_key` is still the old key).
        let mut chain: Vec<UnitRecord> = Vec::new();
        let mut next = head.parent;
        while let Some(addr) = next {
            let rec = read_unit_record(&self.backend, addr, meta_cipher, &self.root_key, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())?;
            next = rec.parent;
            chain.push(rec);
        }
        let mut suites: HashMap<(FragIndex, BlockVersion), CipherSuiteId> = HashMap::new();
        for rec in std::iter::once(head).chain(chain.iter()) {
            if let Some(sm) = &rec.streams[StreamKind::Content as usize] {
                for (f, e) in sm.frags.iter().enumerate() {
                    if !is_hole(e.loc) {
                        suites.entry((f as FragIndex, e.version)).or_insert(e.suite);
                    }
                }
            }
        }
        // Suite and tag of the copy that is read for a version: the re-sealed
        // live block of the head, else the re-sealed tail copy.
        let mut copies: HashMap<(FragIndex, BlockVersion), (CipherSuiteId, Vec<u8>)> = HashMap::new();
        if let Some(sm) = new_head {
            for (f, e) in sm.frags.iter().enumerate() {
                if !is_hole(e.loc) {
                    copies.entry((f as FragIndex, e.version)).or_insert_with(|| (e.suite, e.tag.clone()));
                }
            }
        }
        let mut retained: HashSet<(FragIndex, BlockVersion)> = HashSet::new();
        if let Some(sm) = &head.streams[StreamKind::Content as usize] {
            for (f, v) in sm.versions().enumerate() {
                retained.insert((f as FragIndex, v));
            }
        }
        // One copy per fragment and version, the newest.
        let mut pinned: BTreeMap<(FragIndex, BlockVersion), &crate::retention::ScannedEvictedBlock> = BTreeMap::new();
        for &b in tail {
            if b.commits.is_empty() || b.target_commit_seq > committed_seq || !suites.contains_key(&(b.frag, b.old_version)) {
                continue;
            }
            let e = pinned.entry((b.frag, b.old_version)).or_insert(b);
            if b.target_commit_seq > e.target_commit_seq {
                *e = b;
            }
        }
        for (&(frag, ver), b) in &pinned {
            // The suite the tail block names (`b4`), else the record's (`b2`,
            // `b3`).
            let old_suite_id = b.suite.unwrap_or(suites[&(frag, ver)]);
            let suite = cipher_of(old_suite_id)?;
            let (new_suite_id, new_suite, tag_len) = write_cipher(old_suite_id)?;
            // The tail moves up when the re-key's own allocations grow the
            // file (`grow_for`).
            let at = b.loc_addr + (self.alloc.tail_moved() - moved_at_scan);
            let payload = BlockLoc {
                addr: at + b.payload_off as u64,
                len: b.length,
            };
            let plain = self.read_fragment(suite.as_ref(), uuid, frag, ver, payload, &b.tag)?;
            let ctx = BlockCtx { uuid: *uuid, frag, version: ver, key_epoch: target_key_epoch };
            let (ct, tag) = crate::crypto::tag::detach(new_suite.seal(new_root_key, &ctx, &plain)?, tag_len)?;
            let ev = EvictedBlock {
                uuid: *uuid,
                frag,
                length: ct.len() as u32,
                old_version: ver,
                commits: b.commits.clone(),
                bytes: ct,
                timestamp: b.timestamp,
                inplace_addr: 0,
                target_commit_seq: committed_seq + 1,
                suite: new_suite_id,
                tag: tag.clone(),
            };
            copies.entry((frag, ver)).or_insert((new_suite_id, tag));
            let encoded = ev.encode()?;
            let loc = self.alloc.alloc_aligned(&mut self.backend, encoded.len() as u32, Region::EvictionTail)?;
            new_tail.push((loc, self.alloc.tail_moved()));
            let mut block = vec![0u8; round_up_block(encoded.len() as u64) as usize];
            block[..encoded.len()].copy_from_slice(&encoded);
            self.backend.write_at(loc.addr, &block)?;
            retained.insert((frag, ver));
        }
        let carried = |rec: &UnitRecord| match &rec.streams[StreamKind::Content as usize] {
            Some(sm) => sm
                .frags
                .iter()
                .enumerate()
                .all(|(f, e)| is_hole(e.loc) || retained.contains(&(f as FragIndex, e.version))),
            None => true,
        };
        let kept: Vec<&UnitRecord> = chain.iter().filter(|r| carried(r)).collect();
        let mut parent: Option<BlockAddr> = None;
        for rec in kept.into_iter().rev() {
            // Each fragment takes suite and tag of its re-sealed copy.  A
            // record that names a version without one is not carried:
            // `history()` names only versions that can be read.
            let mut content = rec.streams[StreamKind::Content as usize].clone();
            let mut readable = true;
            if let Some(sm) = content.as_mut() {
                for (f, e) in sm.frags.iter_mut().enumerate() {
                    if is_hole(e.loc) {
                        continue;
                    }
                    let Some(copy) = copies.get(&(f as FragIndex, e.version)) else {
                        readable = false;
                        break;
                    };
                    (e.suite, e.tag) = copy.clone();
                }
            }
            if !readable {
                continue;
            }
            // A meta block that no longer opens (reused since) keeps its entry
            // as it is: dropping the stream would change the record's
            // signed part (an Altrecord's payload names the stream).  A read
            // of that state's metadata ends with `Integrity`.  Other errors
            // are returned.
            let meta = self.reseal_meta_under_new_key(uuid, rec, new_root_key, true)?;
            let new_rec = UnitRecord {
                uuid: *uuid,
                streams: [content, meta],
                parent,
                concurrent_strains: Vec::new(),
                signed: rec.signed.clone(),
                db: rec.db,
                superseded: Vec::new(),
                written: Written::default(),
                entries_changed: None,
                binding: rec.binding.clone(),
            };
            let addr = write_unit_record(
                &mut self.backend,
                &mut self.alloc,
                &new_rec,
                meta_cipher,
                new_root_key,
                self.header.sign_mode,
                self.header.key_epoch,
                self.signing_key.as_ref(),
                self.writer_set.as_ref(),
                &self.header.writer_pubkey,
                self.key_ring.container_id(),
                RecordSignIntent::Preserve,
            )?;
            parent = Some(addr);
        }
        Ok(parent)
    }

    /// The staged part of [`Self::rekey_core`]: new catalogs, every unit
    /// re-keyed with its carried history ([`Self::rekey_history`]), one
    /// publish (or the simulated crash).
    #[allow(clippy::too_many_arguments)]
    fn rekey_core_staged(
        &mut self,
        new_root_key: &[u8; 32],
        target_key_epoch: u64,
        adopt_ws: Option<([u8; 16], u64)>,
        simulate_crash: bool,
        old_tail: &[crate::retention::ScannedEvictedBlock],
        moved_at_scan: u64,
        committed_seq: u64,
        new_tail: &mut Vec<(BlockLoc, u64)>,
    ) -> Result<()> {
        // Drain the WAL into committed records first (under the OLD key), so the
        // re-key sees ALL committed content and the overlay is empty (mirrors
        // recipher/defrag).  `rekey_core` did it already; this is a no-op then.
        self.checkpoint()?;
        let mut tail_of: HashMap<Uuid, Vec<&crate::retention::ScannedEvictedBlock>> = HashMap::new();
        for b in old_tail {
            tail_of.entry(b.uuid).or_default().push(b);
        }

        // The METADATA cipher is FIXED (only the KEY rotates).  Catalog tries and
        // unit records are sealed under `derive_meta_key(root_key)` using this
        // suite; rebuilding them under `new_root_key` re-derives a fresh meta key.
        let meta_cipher = self.header.cipher;

        // Build FRESH, EMPTY catalogs under the NEW key (staged, not yet live).
        let mut new_id_catalog =
            IdCatalog::create(&mut self.backend, &mut self.alloc, meta_cipher, new_root_key)?;
        let mut new_key_catalog =
            KeyCatalog::create(&mut self.backend, &mut self.alloc, meta_cipher, new_root_key)?;

        // Rebuild the KeyCatalog (path → uuid) under the NEW key by enumerating
        // every path via the OLD key_catalog.  uuids are key-independent identity.
        let path_pairs = self.cat_scan_paths(&[])?;
        for (path, uuid) in &path_pairs {
            new_key_catalog.put_path(&mut self.backend, &mut self.alloc, path, uuid)?;
        }

        // Re-key EVERY live unit record (head records via the IdCatalog) — unlike
        // recipher, which skips content-less units, EVERY record must be rewritten
        // because the metadata key changed (a record left under the old meta key
        // would be undecryptable under the new key).
        let entries = self.cat_scan_all()?;
        for (uuid, head_addr) in entries {
            // Read the old head record under the OLD key (self.root_key is still
            // the old key throughout this loop — read_fragment below relies on it).
            let old_rec = read_unit_record(
                &self.backend,
                head_addr,
                meta_cipher,
                &self.root_key,
                self.header.sign_mode,
                &self.header.writer_pubkey,
                self.writer_set.as_ref(),
                self.key_ring.container_id(),
            )?;

            // Re-seal the primary head's live content fragments under the NEW key
            // (fresh blocks; each fragment's own suite + BlockCtx preserved).
            let new_content = match &old_rec.streams[StreamKind::Content as usize] {
                Some(sm) if !sm.frags.is_empty() => {
                    Some(self.reseal_content_under_new_key(&uuid, sm, new_root_key, target_key_epoch)?)
                }
                // No content (directory / meta-only unit) or an all-hole stream:
                // preserve the stream verbatim — only the at-rest KEY changes.
                other => other.clone(),
            };

            // Re-key every LIVE concurrent strain (C1 data-loss fix).  Concurrent
            // strain records hold a still-unresolved side of a conflict and are
            // reachable ONLY via `old_rec.concurrent_strains`.  For each one: read
            // it under the OLD key, re-seal its content under the NEW key to fresh
            // blocks, and write the new strain record under the NEW meta key
            // carrying its OWN signature verbatim (Preserve — key-independent
            // payload).  Its parent chain is not carried (commits pin only the
            // primary's history), but the strain HEAD itself survives.  We collect the NEW
            // strain addresses and hang them on the re-keyed primary below, so
            // both sides stay re-keyed AND mutually reachable; `unit_strains` /
            // `read_strain` / `resolve_conflict` see the SAME conflict after the
            // re-key.  (Strains are a FLAT set on the primary — no recursion.)
            let mut new_strain_addrs: Vec<u64> =
                Vec::with_capacity(old_rec.concurrent_strains.len());
            for &strain_addr in &old_rec.concurrent_strains {
                let strain_rec = read_unit_record(
                    &self.backend,
                    strain_addr,
                    meta_cipher,
                    &self.root_key,
                    self.header.sign_mode,
                    &self.header.writer_pubkey,
                    self.writer_set.as_ref(),
                    self.key_ring.container_id(),
                )?;
                let new_strain_content = match &strain_rec.streams[StreamKind::Content as usize] {
                    Some(sm) if !sm.frags.is_empty() => Some(
                        self.reseal_content_under_new_key(&uuid, sm, new_root_key, target_key_epoch)?,
                    ),
                    other => other.clone(),
                };
                let new_strain_meta = self.reseal_meta_under_new_key(&uuid, &strain_rec, new_root_key, false)?;
                let new_strain_rec = UnitRecord {
                    uuid,
                    streams: [new_strain_content, new_strain_meta],
                    parent: None,
                    concurrent_strains: Vec::new(),
                    signed: strain_rec.signed.clone(),
                    db: strain_rec.db,
                    superseded: Vec::new(),
                    written: Written::default(),
                    entries_changed: None,
                    binding: strain_rec.binding.clone(),
                };
                let new_strain_addr = write_unit_record(
                    &mut self.backend,
                    &mut self.alloc,
                    &new_strain_rec,
                    meta_cipher,
                    new_root_key,
                    self.header.sign_mode,
                    self.header.key_epoch,
                    self.signing_key.as_ref(),
                    self.writer_set.as_ref(),
                    &self.header.writer_pubkey,
                    self.key_ring.container_id(),
                    RecordSignIntent::Preserve,
                )?;
                new_strain_addrs.push(new_strain_addr);
            }

            // Build the new primary head: identity + geometry + suites are
            // preserved; only the content locations (re-sealed) change.  The
            // signature is carried VERBATIM (signing_payload is key-independent and
            // EXCLUDES parent/locations/suites/strains) and written with
            // `Preserve`, so no re-sign and no write-authority requirement.
            //
            // FORWARD re-key (NOT a clone of defrag — defrag relocates ciphertext
            // WITHOUT changing the key and SKIPS parented/pinned units; re-key
            // changes the key and rewrites every unit):
            //   * `parent` is the pinned history rewritten under the new key
            //     (`rekey_history`): the old records are sealed
            //     under the old meta key, and `rebuild_allocator` walks the chain
            //     on every open.  Unpinned history is dropped.  (Before, D-12
            //     severed the chain and cleared the pins.)
            //   * `pins` are kept (`reseal_content_under_new_key`).
            //   * LIVE concurrent strains ARE preserved (re-keyed above): they are
            //     current unresolved conflict data, not history.
            let tail_blocks = tail_of.get(&uuid).map(Vec::as_slice).unwrap_or(&[]);
            let parent = self.rekey_history(&uuid, &old_rec, new_content.as_ref(), tail_blocks, moved_at_scan, committed_seq, new_root_key, target_key_epoch, new_tail)?;
            let new_meta = self.reseal_meta_under_new_key(&uuid, &old_rec, new_root_key, false)?;
            let new_rec = UnitRecord {
                uuid,
                streams: [new_content, new_meta],
                parent,
                concurrent_strains: new_strain_addrs,
                signed: old_rec.signed.clone(),
                db: old_rec.db,
                superseded: Vec::new(),
                written: Written::default(),
                entries_changed: old_rec.entries_changed,
                binding: old_rec.binding.clone(),
            };

            // Write the new record under the NEW key (new meta key) and point the
            // NEW id_catalog at it — staged, not yet published.
            let new_addr = write_unit_record(
                &mut self.backend,
                &mut self.alloc,
                &new_rec,
                meta_cipher,
                new_root_key,
                self.header.sign_mode,
                self.header.key_epoch,
                self.signing_key.as_ref(),
                self.writer_set.as_ref(),
                &self.header.writer_pubkey,
                self.key_ring.container_id(),
                RecordSignIntent::Preserve,
            )?;
            new_id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, new_addr)?;
        }

        // The old key goes into the key ring, sealed under the
        // new key and published with it, and the store refresh is marked.  A
        // sync store and other replicas still hold items under the old key.
        // The integrity key stays with the container; taken while
        // the root key is still the old one (`ring_v3`).  Built and stored
        // before the swap below: an error leaves the state in memory as it was.
        let mut new_ring = self.ring_v3()?;
        new_ring.insert(self.header.key_epoch, self.root_key);
        new_ring.refresh_pending = true;
        let ring_blob = new_ring.seal(new_root_key, target_key_epoch);
        let ring_loc = store_writerset_blob(&mut self.backend, &mut self.alloc, &ring_blob)?;

        // Swap the catalog handles + advance the header fields in memory so the
        // single publish below commits new roots + new key_epoch (+ optionally the
        // new writer_set + writer_set_epoch) all atomically.  Stash the OLD state
        // so the crash seam can restore it.
        let old_id_catalog = std::mem::replace(&mut self.id_catalog, new_id_catalog);
        let old_key_catalog = std::mem::replace(&mut self.key_catalog, new_key_catalog);
        // v13: the change set is sealed under the old key and the
        // catalogs were rebuilt as a whole; publish it as unknown, the next
        // commit scans and starts a new set under the new key.
        let mut unknown = crate::version::changes::ChangeSet::empty();
        unknown.mark_unknown();
        let old_changes = std::mem::replace(&mut self.changes, unknown);
        let old_root_key = self.root_key;
        let old_key_epoch = self.header.key_epoch;
        let old_writer_set_field = self.header.writer_set;
        let old_writer_set_epoch = self.header.writer_set_epoch;
        let old_key_ring_field = self.header.key_ring;
        let old_key_ring = std::mem::replace(&mut self.key_ring, crate::crypto::key_ring::Ring::V3(new_ring));

        self.root_key = *new_root_key;
        self.header.key_epoch = target_key_epoch;
        self.header.key_ring = encode_blob_loc(ring_loc.addr, ring_blob.len() as u64);
        // When adopting a new Writer-Set, set the header fields BEFORE publish so
        // the single commit includes them (old-or-new atomicity for WS + key_epoch).
        if let Some((encoded_loc, ws_epoch)) = adopt_ws {
            self.header.writer_set = Some(encoded_loc);
            self.header.writer_set_epoch = ws_epoch;
        }
        // Resolve cache maps path → uuid; uuids are unchanged by re-key, so the
        // cache stays valid (it never stores record addresses).  No invalidation.

        // Single atomic publish: one flush barrier, then commit the new id_root +
        // key_root + key_epoch (+ writer_set + writer_set_epoch when adopting) all
        // together (the publish point — old-or-new, never torn).  The crash
        // window of `simulate_crash`: the staged bytes, but no commit.
        let old_suppress = self.suppress_commit;
        self.suppress_commit = old_suppress || simulate_crash;
        let published = self.publish();
        self.suppress_commit = old_suppress;
        if simulate_crash || published.is_err() {
            // The on-disk header names the OLD state: restore it in memory
            // (roots/key/epoch/catalogs/WS), so this Engine and a reopen see
            // the same container.  Before, a failed publish left the engine on
            // the new key: the caller then releases the re-sealed tail copies,
            // reads of the pinned history failed, and the next successful
            // commit published a re-key that had been reported as failed.
            self.id_catalog = old_id_catalog;
            self.key_catalog = old_key_catalog;
            self.changes = old_changes;
            self.root_key = old_root_key;
            self.header.key_epoch = old_key_epoch;
            self.header.writer_set = old_writer_set_field;
            self.header.writer_set_epoch = old_writer_set_epoch;
            self.header.key_ring = old_key_ring_field;
            self.key_ring = old_key_ring;
        }
        published
    }

    /// Peer-local, crash-safe re-key that adopts a new Writer-Set atomically.
    ///
    /// This is the grant-authorized (NOT owner-gated) peer-side counterpart of
    /// [`Self::rotate_root_key`].  A remaining peer that has recovered the new
    /// `root_key` from its own sealed grant calls this to re-encrypt its own
    /// replica and adopt the supplied `new_ws_blob` — all in a SINGLE atomic
    /// commit, so a crash leaves the container either fully-old or fully-new.
    ///
    /// # Authorization (fail-closed, BEFORE any staging)
    ///
    /// 1. Container must be in `WriterSet` mode (else `Err`).
    /// 2. `WriterSet::open(new_ws_blob)` must succeed (owner-sig verified).
    /// 3. `new_ws.owner_pubkey == header.owner_pubkey` (same container owner).
    /// 4. `new_ws.key_epoch == new_key_epoch` (WS is bound to exactly this epoch).
    /// 5. `new_ws.is_valid_successor_of(current_ws)` (monotonic, no rollback).
    /// 6. `new_ws.container` is this container's id.
    ///
    /// Any failure in steps 1–6 → `Err`, no state change, no staging.
    ///
    /// # Atomicity
    ///
    /// The `new_ws_blob` is staged to a fresh backend location before the publish.
    /// The SINGLE publish that flips `id_root + key_root + key_epoch` ALSO sets
    /// `header.writer_set + writer_set_epoch` to the adopted set.  Crash before →
    /// fully-old `(old key, old WS, old key_epoch)`; crash after → fully-new
    /// `(new key, new WS, new_key_epoch)`.  Never torn, never a
    /// `key_epoch`/`writer_set_epoch` mismatch.
    ///
    /// # Post-call
    ///
    /// `self.writer_set = Some(new_ws)` and `self.root_key = new_root_key`.
    /// The caller does NOT need a signing key — all records are rewritten with
    /// `RecordSignIntent::Preserve` (key-independent payload, no re-sign).
    pub fn adopt_rekey(
        &mut self,
        new_root_key: &[u8; 32],
        new_key_epoch: u64,
        new_ws_blob: &[u8],
    ) -> Result<()> {
        self.adopt_rekey_inner(new_root_key, new_key_epoch, new_ws_blob, false)
    }

    /// Crash-sim seam for [`Self::adopt_rekey`]: stages everything, runs the flush
    /// barrier, but suppresses the final header commit and restores OLD in-memory
    /// state — modelling a power failure between "everything durable" and "new
    /// roots + new key_epoch + new WS published".
    pub fn adopt_rekey_simulate_crash_before_commit(
        &mut self,
        new_root_key: &[u8; 32],
        new_key_epoch: u64,
        new_ws_blob: &[u8],
    ) -> Result<()> {
        self.adopt_rekey_inner(new_root_key, new_key_epoch, new_ws_blob, true)
    }

    /// Shared implementation for [`Self::adopt_rekey`] and
    /// [`Self::adopt_rekey_simulate_crash_before_commit`].
    fn adopt_rekey_inner(
        &mut self,
        new_root_key: &[u8; 32],
        new_key_epoch: u64,
        new_ws_blob: &[u8],
        simulate_crash: bool,
    ) -> Result<()> {
        use crate::container::header::SignMode;
        use crate::version::writerset::WriterSet;

        if self.header.sign_mode != SignMode::WriterSet {
            return Err(Error::Integrity(
                "adopt_rekey requires a WriterSet container".into(),
            ));
        }

        let new_ws = WriterSet::open(new_ws_blob)?;

        if new_ws.owner_pubkey != self.header.owner_pubkey {
            return Err(Error::Integrity(
                "adopt_rekey: new Writer-Set owner_pubkey does not match container owner".into(),
            ));
        }

        if new_ws.key_epoch != new_key_epoch {
            return Err(Error::Integrity(format!(
                "adopt_rekey: Writer-Set key_epoch {} != requested new_key_epoch {}",
                new_ws.key_epoch, new_key_epoch
            )));
        }

        // Load the current WS from memory or from the backend if not cached.
        let current_ws = match self.writer_set.as_ref() {
            Some(ws) => ws.clone(),
            None => load_and_verify_writerset(&self.backend, &self.header, Some(self.key_ring.container_id()))?,
        };
        if !new_ws.is_valid_successor_of(&current_ws) {
            return Err(Error::Integrity(
                "adopt_rekey: new Writer-Set is not a valid successor of the current set"
                    .into(),
            ));
        }

        // The re-key needs the integrity key (`rekey_core` checks it as well):
        // without it nothing is written, the Writer-Set blob included.  It
        // names the container the set has to be for.
        if new_ws.container != self.own_container_id()? {
            return Err(Error::Integrity(
                "adopt_rekey: new Writer-Set is that of another container".into(),
            ));
        }
        // A container before v14 is lifted before the first write (v14).  A
        // write batch is refused by `rekey_core`; the lift is not staged there.
        if !self.suppress_commit {
            self.lift_if_needed()?;
        }

        //
        // Stage the new WS blob to a FRESH backend location.  This write is
        // durable after the flush barrier inside publish; the address is included
        // in the same single commit as the new roots + key_epoch.
        let ws_blob_loc =
            store_writerset_blob(&mut self.backend, &mut self.alloc, new_ws_blob)?;
        let encoded_ws_loc = encode_blob_loc(ws_blob_loc.addr, new_ws_blob.len() as u64);

        // Run the shared re-key core (checkpoint → fresh catalogs → re-key every
        // unit + strain → single atomic publish including the WS fields).
        // On crash-sim, rekey_core restores the OLD in-memory state including
        // header.writer_set / writer_set_epoch, so we do NOT update self.writer_set
        // in that path (state is fully old).
        self.rekey_core(
            new_root_key,
            new_key_epoch,
            Some((encoded_ws_loc, new_ws.epoch)),
            simulate_crash,
        )?;

        if !simulate_crash {
            // Publish succeeded: update the in-memory writer_set to the new one.
            // self.root_key was already updated inside rekey_core.
            self.writer_set = Some(new_ws);
        }
        Ok(())
    }
}
