//! One round of [`SyncEngine::sync`] and [`SyncEngine::sync_with_identity`] against
//! a [`Transport`].
//!
//! What the round leaves out goes into the report; it ends early only for an error
//! of the transport or the engine, or for a re-key this replica cannot follow.

use super::*;

/// Runs one round: agree on the cipher, reconcile the Writer-Set, push, pull the
/// records, pull their blocks, then bring the store up to date where a new cipher or
/// a new key sealed the same content anew.
pub(super) fn run(
    engine: &mut sfs_core::Engine,
    transport: &mut dyn Transport,
    account: &str,
    identity: Option<&sfs_core::crypto::Identity>,
) -> Result<SyncReport> {
    let mut round = Round { engine, transport, account, skipped: Vec::new(), stale_units: BTreeSet::new() };
    // First, so that every block pushed below is sealed under the agreed cipher.
    let resealed = round.agree_on_cipher()?;
    let outcome = round.sync_writer_set(identity)?;
    // A leading key epoch this replica could NOT advance to: the rest of the round
    // would import records and blocks that need the new key.  Left at its old epoch
    // the replica keeps its cached content readable; a later sync (once the matching
    // grant arrives) tries again.  No brick, no torn state.
    if matches!(outcome, SyncOutcome::RekeyPending | SyncOutcome::Revoked) {
        return Ok(SyncReport::early(outcome));
    }

    // Parent directories that rc.1/rc.2 containers only implied by their paths become
    // units once, so their names can sync.
    round.engine.ensure_parent_dirs().map_err(io)?;
    // The state BEFORE any import: after `import_record` the local fragment versions
    // are the remote's, and which blocks to pull shows only against this one.
    let before = round.engine.sync_manifest().map_err(io)?;
    round.push(&before)?;
    let remote_uuids = round.transport.list_records(account)?;
    round.pull_records(&before, &remote_uuids)?;
    round.pull_missing_blocks(&before, &remote_uuids)?;
    round.replace_resealed(&before, resealed)?;
    round.refresh_store()?;

    // The commits that arrived: HEAD, other heads, pins.
    round.engine.settle_commits().map_err(io)?;
    // Name events of the round; a name held here by another unit is also a path
    // conflict (the unit stays without that name).
    let name_events = take_name_events(round.engine, &mut round.skipped);
    Ok(SyncReport { outcome, skipped: round.skipped, name_events })
}

fn io(e: sfs_core::Error) -> SyncError {
    SyncError::Io(e.to_string())
}

struct Round<'a> {
    engine: &'a mut sfs_core::Engine,
    transport: &'a mut dyn Transport,
    account: &'a str,
    /// Items left out of this round: units whose path is bound to another unit,
    /// items left out for want of a key, blocks that do not match their signed MAC,
    /// records no accepted writer signed, and this replica's Writer-Set when the
    /// partner refuses it.
    skipped: Vec<Skipped>,
    /// Units whose records or blocks arrived under an earlier key epoch (sealed
    /// anew in the store by [`Round::refresh_store`]).
    stale_units: BTreeSet<Uuid>,
}

impl Round<'_> {
    /// Publishes the ciphers of this replica and moves its future writes to the one
    /// all peers agree on.  Returns the blocks sealed anew by that,
    /// `(uuid, frag, version)`: only these get a sanctioned push at the same version
    /// ([`Round::replace_resealed`]).
    ///
    /// `negotiate` is a PURE DETERMINISTIC function of the full caps set: every peer
    /// that has fetched the same caps computes the SAME target, so they converge over
    /// passes without coordination.  This is the CONVERGENCE of future writes; that a
    /// block reads correctly under any suite is the source suite each one carries
    /// (`[suite|ct]` framing on push and pull).
    fn agree_on_cipher(&mut self) -> Result<Vec<(Uuid, u32, BlockVersion)>> {
        // This device's stable id: the host alias that already identifies the
        // replica in the VV / fragment-dot machinery.
        let peer_id = format!("peer-{}", self.engine.local_alias());
        let ranked = self.engine.ranked_caps();
        self.transport.publish_caps(self.account, &peer_id, &ranked)?;

        // This peer's caps and those of every OTHER one.  The transport may or may
        // not echo ours back; without the echo the local peer counts exactly once.
        let mut peers: Vec<Vec<RankedCap>> = vec![ranked];
        peers.extend(self.transport.fetch_caps(self.account)?.into_iter().filter(|(id, _)| *id != peer_id).map(|(_, c)| c));

        // Only GENUINE agreement of several peers.  A lone device has nothing to
        // converge with and must NOT move itself to its own hardware-best suite
        // (often XTS) on every sync, regardless of what a future peer can speak.
        // That is the case over `LocalTransport`, whose `fetch_caps` returns
        // nothing, and where it echoes this device alone.
        if peers.len() < 2 {
            return Ok(Vec::new());
        }
        // Disjoint caps leave the suite as it is and are no error of the round.
        let Some(target) = negotiate(&peers) else { return Ok(Vec::new()) };
        // Compared as written: a GCM target (suite 1) and a header on suite 3 are the
        // same GCM.
        let current = self.engine.header().content_cipher;
        if sfs_core::crypto::write_suite(target) == sfs_core::crypto::write_suite(current) {
            return Ok(Vec::new());
        }
        self.engine.recipher(target).map_err(io)
    }

    /// Reconciles the Writer-Set of a WriterSet container with the partner's.
    ///
    /// The remote set is pulled first and adopted if it is a verified valid successor
    /// of the local one; then the local set goes out (which may now be the adopted
    /// one).  In this order the server always receives the set of the highest epoch,
    /// and a replica with a lower epoch does not silently clobber the stored one.
    ///
    /// With an `identity` ([`SyncEngine::sync_with_identity`]) and a remote set whose
    /// `key_epoch` LEADS this replica's, a re-key after a revoke has not been applied
    /// here yet.  The raw `adopt_writer_set` would advance `writer_set_epoch` but NOT
    /// `key_epoch` and brick the container on reopen; instead the replica pulls its
    /// epoch-tagged grant, recovers the new `root_key`, and performs a crash-safe
    /// local `adopt_rekey` that re-keys its own content AND adopts the new set
    /// atomically.  Without a matching grant it does NOT adopt and stays at its old
    /// epoch — a graceful lockout.  The reconciliation itself is
    /// [`reconcile_writer_set`], shared with the ring client (SaaS peering).
    fn sync_writer_set(&mut self, identity: Option<&sfs_core::crypto::Identity>) -> Result<SyncOutcome> {
        let mut outcome = SyncOutcome::Converged;
        if self.engine.header().sign_mode != sfs_core::container::header::SignMode::WriterSet {
            return Ok(outcome);
        }
        if let Some(remote_blob) = self.transport.get_writer_set(self.account)? {
            let grant = match identity {
                Some(id) if writer_set_key_epoch(&remote_blob)? > self.engine.header().key_epoch => {
                    self.transport.get_key_grant(self.account, &id.x25519_pubkey())?
                }
                _ => None,
            };
            outcome = reconcile_writer_set(self.engine, remote_blob, grant, identity)?;
            if matches!(outcome, SyncOutcome::RekeyPending | SyncOutcome::Revoked) {
                return Ok(outcome);
            }
        }
        // The owner's replica of a container of rc.1 or rc.2: a set that names the
        // container, before it goes out.
        self.engine.bind_writer_set().map_err(io)?;
        if let Some(local_blob) = self.engine.sealed_writer_set_blob() {
            match self.transport.put_writer_set(self.account, local_blob) {
                Ok(()) => {}
                // The partner refuses this replica's set: a lower
                // `(key_epoch, epoch)` than its own, another owner or container, or a
                // signature it does not verify (over HTTP: 409).  Reported; the round
                // goes on and the partner keeps its set.
                Err(SyncError::WriterSetDowngrade(_)) => self.skipped.push(Skipped {
                    uuid: [0; 16],
                    frag: None,
                    version: None,
                    reason: SkipReason::WriterSetRejected,
                    refused_by_peer: true,
                }),
                Err(e) => return Err(e),
            }
        }
        Ok(outcome)
    }

    /// The version vector the transport holds for each unit, in one request.  Before,
    /// every round asked for each unit on its own, twice.
    fn held(&self) -> Result<HashMap<Uuid, VersionVector>> {
        Ok(self.transport.list_units(self.account)?.into_iter().collect())
    }

    /// Sends every unit the transport does not hold in this or a newer version.
    ///
    /// - Equal, or the transport strictly ahead: nothing to send, and a push would
    ///   downgrade the remote.
    /// - Local strictly ahead: brings the transport up to date.
    /// - Concurrent: sent as well, the merge logic handles it.
    ///
    /// A unit the transport does not know is sent whatever its VV is: a file or
    /// directory nobody wrote to since it was created has an empty one.  Before, that
    /// counted as known and the unit never left the replica; the entries of such a
    /// directory had no path elsewhere.
    fn push(&mut self, units: &[UnitSyncState]) -> Result<()> {
        let held = self.held()?;
        for unit in units {
            if !held.get(&unit.uuid).is_some_and(|vv| vv.dominates(&unit.vv)) {
                self.push_unit(unit)?;
            }
        }
        Ok(())
    }

    fn push_unit(&mut self, unit: &UnitSyncState) -> Result<()> {
        // The sealed projection goes with the VV, so that the transport can keep the
        // concurrent frontier without decrypting.
        let projection = self.engine.export_record(&unit.key).map_err(io)?;
        // A record the peer refuses: leave the unit out (no blocks, no VV) and go on
        // with the others.
        if let Err(e) = self.transport.put_record(self.account, unit.uuid, unit.vv.clone(), projection) {
            self.skipped.push(refused_by_peer(e, unit.uuid, None)?);
            return Ok(());
        }

        // The blocks in batches (a large unit is many fragments; per-request overhead
        // would otherwise dominate).
        let key_epoch = self.engine.key_epoch();
        let geometry = FragGeometry::of_state(unit);
        let frags = unit.frag_versions.len();
        let mut refused = false;
        let mut from = 0;
        while from < frags {
            let part = from..part_end(from, frags, PART_BYTES, |f| geometry.frag_len(f as u32).into());
            from = part.end;
            let blocks = unit_blocks_where(self.engine, unit, key_epoch, part.clone(), |_, _| true)?;
            match self.transport.put_blocks(self.account, blocks) {
                Ok(()) => {}
                // The peer refused a block of the batch (it does not match the MAC in
                // its record, or does not open there): the blocks go one by one
                // (insert-if-absent, so those it took are passed over), each refused
                // one is reported and the others arrive.  Before (format
                // consolidation v14, rule 5) the round ended there.
                Err(SyncError::BlockRejected { .. } | SyncError::BlockUnreadable { .. }) => {
                    refused |= self.push_blocks_singly(unit, key_epoch, part)?;
                }
                // No key there: no block of the unit can be placed.
                Err(e) => {
                    self.skipped.push(refused_by_peer(e, unit.uuid, None)?);
                    refused = true;
                    break;
                }
            }
        }
        // The VV says the transport holds the unit; not so with a block it refused.
        if refused {
            return Ok(());
        }
        self.transport.set_vv(self.account, unit.uuid, unit.vv.clone())
    }

    /// Pushes the blocks `frags` of `unit` one by one, after the peer refused one of
    /// the batch.  Every refused block is reported.  Returns whether one was refused.
    fn push_blocks_singly(&mut self, unit: &UnitSyncState, key_epoch: u64, frags: std::ops::Range<usize>) -> Result<bool> {
        let mut refused = false;
        for (uuid, frag, version, framed) in unit_blocks_where(self.engine, unit, key_epoch, frags, |_, _| true)? {
            if let Err(e) = self.transport.put_block(self.account, uuid, frag, version, framed) {
                self.skipped.push(refused_by_peer(e, uuid, Some(frag))?);
                refused = true;
            }
        }
        Ok(refused)
    }

    /// Imports the records of every unit the transport is ahead of.
    ///
    /// ALL frontier blobs (concurrent record projections) of a unit are imported:
    /// `import_record` is idempotent and classifies each as fast-forward / ignore /
    /// auto-merge / strain-split; both sides of a concurrent pair are precisely what
    /// triggers a strain-split (conflict) on the pulling replica.
    fn pull_records(&mut self, before: &[UnitSyncState], remote_uuids: &[Uuid]) -> Result<()> {
        // The transport's `set_vv` stores the JOIN of all pushes so far.  If the local
        // VV dominates it, all frontier VVs are dominated: nothing new to pull.  In the
        // conflict case at least one is concurrent with the local VV.
        let held = self.held()?;
        let local_vvs: HashMap<Uuid, &VersionVector> = before.iter().map(|u| (u.uuid, &u.vv)).collect();
        let mut to_fetch: Vec<Uuid> = Vec::new();
        for uuid in remote_uuids {
            let remote_vv = held.get(uuid).cloned().unwrap_or_default();
            // A unit without a name here (an open name conflict) is not in the
            // manifest but keeps its record: its VV counts as well.  A removed unit is
            // in the manifest under its tombstone key `.sfs/removed/<uuid>`.
            let known = match local_vvs.get(uuid) {
                Some(vv) => vv.dominates(&remote_vv),
                None => self.engine.unit_vv(*uuid).map_err(io)?.is_some_and(|vv| vv.dominates(&remote_vv)),
            };
            if !known {
                to_fetch.push(*uuid);
            }
        }

        let key_epoch = self.engine.key_epoch();
        for part in to_fetch.chunks(PART_RECORDS) {
            let mut projections: Vec<(Uuid, Vec<u8>)> = Vec::new();
            for &uuid in part {
                for projection in self.transport.get_records(self.account, uuid)? {
                    if sfs_core::version::store::projection_key_epoch(&projection).is_some_and(|e| e < key_epoch) {
                        self.stale_units.insert(uuid);
                    }
                    projections.push((uuid, projection));
                }
            }
            let skipped = &mut self.skipped;
            batched(self.engine, |engine| {
                for (uuid, projection) in &projections {
                    import_record_into(engine, *uuid, projection, skipped)?;
                }
                Ok(())
            })?;
        }
        // Units waiting for their parent and put-off directory removals.
        self.engine.finish_import_round().map_err(io)
    }

    /// Fetches the blocks the records now name and this replica did not have
    /// `before`.
    ///
    /// The import set the fragment versions of a pulled unit to the remote's, with
    /// holes for the blocks; those of the others stayed.  The state after the import is
    /// therefore what the transport holds, and the difference to the state before is
    /// what is missing.
    fn pull_missing_blocks(&mut self, before: &[UnitSyncState], remote_uuids: &[Uuid]) -> Result<()> {
        let key_epoch = self.engine.key_epoch();
        let after = self.engine.sync_manifest().map_err(io)?;
        // Units without a name here (an open name conflict) get their blocks in the
        // round of their record as well.
        let unnamed = self.engine.unnamed_sync_states().map_err(io)?;
        let after: HashMap<Uuid, &UnitSyncState> = after.iter().chain(&unnamed).map(|u| (u.uuid, u)).collect();
        let before: HashMap<Uuid, &UnitSyncState> = before.iter().map(|u| (u.uuid, u)).collect();
        let is_removed = |uuid: Uuid| after.get(&uuid).is_some_and(|u| u.removed);

        // A unit that is new here, or had no name before, counts with its state now, in
        // which every fragment without a block is a hole.  A hole counts as version 0
        // (`pre_import_state`): the pull heals itself.  Units the transport does not
        // name have nothing to pull.
        let local: Vec<UnitState> = remote_uuids
            .iter()
            .map(|&uuid| pre_import_state(uuid, before.get(&uuid).or(after.get(&uuid)).copied(), is_removed(uuid)))
            .collect();
        let remote: Vec<UnitState> = remote_uuids
            .iter()
            .filter_map(|&uuid| {
                after.get(&uuid).map(|u| UnitState { uuid, vv: u.vv.clone(), frag_versions: u.frag_versions.clone() })
            })
            .collect();
        let wants: Vec<BlockWant> = SyncEngine::diff(&local, &remote)
            .to_pull
            .iter()
            .map(|b| BlockWant {
                uuid: b.uuid,
                frag: b.frag,
                version: b.version,
                geometry: after.get(&b.uuid).copied().map(FragGeometry::of_state),
                // The sender may have released the content of a removed unit
                // (`Engine::gc`).
                may_miss: is_removed(b.uuid),
            })
            .collect();
        self.pull_blocks(&wants, key_epoch)?;

        // The other strains of a unit in conflict: the manifest names the primary one
        // only, and after a strain-split the blocks of the second are ALL holes
        // (`strain_wants`, shared with the ring client).
        for &uuid in remote_uuids.iter().filter(|u| after.contains_key(*u)) {
            for want in strain_wants(self.engine, uuid)? {
                let wants: Vec<BlockWant> = want
                    .into_iter()
                    .map(|w| BlockWant {
                        uuid,
                        frag: w.frag,
                        version: w.version,
                        geometry: Some(w.geometry),
                        may_miss: false,
                    })
                    .collect();
                self.pull_blocks(&wants, key_epoch)?;
            }
        }
        Ok(())
    }

    fn pull_blocks(&mut self, wants: &[BlockWant], key_epoch: u64) -> Result<()> {
        pull_blocks(
            self.engine,
            self.transport,
            self.account,
            wants,
            key_epoch,
            &mut self.skipped,
            &mut self.stale_units,
        )
    }

    /// Replaces the transport's copy of every block a change of the cipher sealed anew
    /// — the SOLE sanctioned push at the same version.
    ///
    /// A recipher re-seals the content under the new suite WITHOUT bumping fragment
    /// versions (the logical content is unchanged, so the VV / frontier must stay put —
    /// no spurious conflicts).  The normal push therefore skips these blocks, and the
    /// transport's ciphertext is still the OLD suite.  Left alone it can end up holding
    /// ONE unit's fragments under MIXED suites (a stale block plus a newer partial
    /// overwrite); a record before v14 (one suite for the whole record) could not
    /// represent the mix → silent corruption / auth error on a fresh peer.
    ///
    /// `overwrite_block` is keyed by (account, uuid, frag, version), so this needs no
    /// wire change and the server stays byte-opaque.
    ///
    /// HARD CONSTRAINT (maintainer): this is the ONLY place in the whole sync protocol
    /// where a re-upload with the SAME version is allowed.  It is EXPLICIT and BOUNDED —
    /// driven solely by the set `Engine::recipher` returned.  Everywhere else the
    /// existing rule stands ([`Round::push`] keeps its VV-dominance skip, and
    /// `put_block` is insert-if-absent, so a stale block never silently clobbers a
    /// refreshed one).  This is NOT a blanket always-re-push.
    fn replace_resealed(&mut self, before: &[UnitSyncState], resealed: Vec<(Uuid, u32, BlockVersion)>) -> Result<()> {
        if resealed.is_empty() {
            return Ok(());
        }
        // Only units this round exchanged.  A unit with an open name conflict never
        // reaches the transport, and one whose record or blocks the peer refused as a
        // whole (`frag: None`, `refused_by_peer`) did not either.  Before, their blocks
        // went out as well: an engine peer failed the whole sync ("uuid not
        // registered"), a store received blocks of units it never had.
        let kept_back: HashSet<Uuid> = self
            .skipped
            .iter()
            .filter(|s| s.is_path_bound() || (s.refused_by_peer && s.frag.is_none()))
            .map(|s| s.uuid)
            .collect();
        let exchanged: HashSet<Uuid> = before.iter().map(|u| u.uuid).filter(|u| !kept_back.contains(u)).collect();
        let key_epoch = self.engine.key_epoch();
        for (uuid, frag, version) in resealed.into_iter().filter(|(u, _, _)| exchanged.contains(u)) {
            let (ct, suite) = match self.engine.export_block(uuid, frag, version) {
                Ok(pair) => pair,
                // A hole / missing block has no on-disk ciphertext; recipher never adds
                // those to the set, but stay defensive and skip rather than abort the
                // whole sync.
                Err(sfs_core::Error::NotFound(_)) => continue,
                Err(e) => return Err(io(e)),
            };
            // A block an engine peer refuses is reported, the round goes on (rule 5).
            let framed = frame_block(suite, key_epoch, &ct);
            if let Err(e) = self.transport.overwrite_block(self.account, uuid, frag, version, framed) {
                self.skipped.push(refused_by_peer(e, uuid, Some(frag))?);
            }
        }
        Ok(())
    }

    /// Seals the items of the store anew after a re-key.
    ///
    /// A re-key re-seals the local container only.  The store keeps the records and
    /// blocks it was sent under the earlier key, and a replica that holds only the new
    /// key (a member granted after the re-key) cannot open them.  The replica that
    /// re-keyed therefore re-seals, in its next round, every record frontier the store
    /// holds and the blocks those records name, at the same VV and version (`put_record`
    /// with the stored VV replaces that entry; `overwrite_block` is the sanctioned
    /// same-version overwrite).  The plaintext and the authors' signatures stay as they
    /// are.  Items of earlier epochs this round met otherwise are re-sealed as well, per
    /// unit.  Not against an engine peer, which re-seals on import.
    ///
    /// The mark `key_refresh_pending` goes only when the store took every re-sealed
    /// item: a refused one stays there under the earlier key, which a replica with only
    /// the new key cannot open, so the next round tries again.
    ///
    /// The mark covers one store.  A store keeps up to which key epoch its items were
    /// re-sealed (`Transport::sealed_epoch`): every replica that holds the keys since
    /// then re-seals the rest.  Before, a second store of the same container kept its
    /// items under the earlier key.
    fn refresh_store(&mut self) -> Result<()> {
        if !self.transport.keeps_sealed_items() {
            return Ok(());
        }
        let key_epoch = self.engine.key_epoch();
        let behind = match self.transport.sealed_epoch(self.account)? {
            Some(e) if e < key_epoch => self.engine.holds_keys_since(e),
            _ => false,
        };
        let full = self.engine.key_refresh_pending() || behind;
        let uuids: Vec<Uuid> = if full {
            self.transport.list_records(self.account)?
        } else {
            std::mem::take(&mut self.stale_units).into_iter().collect()
        };
        let without_key = |skipped: &[Skipped]| {
            skipped.iter().filter(|s| matches!(s.reason, SkipReason::KeyUnavailable { .. })).count()
        };
        let before = without_key(&self.skipped);
        let mut taken = true;
        for uuid in uuids {
            taken &= self.refresh_unit(uuid, key_epoch)?;
        }
        if full && taken {
            self.engine.finish_key_refresh().map_err(io)?;
            // Not with an item this replica holds no key for.
            if without_key(&self.skipped) == before {
                self.transport.set_sealed_epoch(self.account, key_epoch)?;
            }
        }
        Ok(())
    }

    /// Re-seals the records the store holds for `uuid`, and the blocks they name, that
    /// are sealed under an earlier key epoch.
    ///
    /// Returns whether the store took every item re-sealed here.  An item it refuses is
    /// reported (`refused_by_peer`), and so is one of the store this replica cannot
    /// re-seal (no key for its epoch, a record or block that does not open); the round
    /// goes on (rule 5).
    fn refresh_unit(&mut self, uuid: Uuid, key_epoch: u64) -> Result<bool> {
        use sfs_core::version::store::RecordReseal;
        let mut taken = true;
        let mut frags: BTreeSet<(u32, BlockVersion)> = BTreeSet::new();
        for blob in self.transport.get_records(self.account, uuid)? {
            match self.engine.reseal_record_from_epoch(&blob) {
                Ok(RecordReseal::Resealed { vv, blob, frags: f }) => {
                    match self.transport.put_record(self.account, uuid, vv, blob) {
                        Ok(()) => frags.extend(f),
                        // The store keeps the record it holds.
                        Err(e) => {
                            let entry = refused_by_peer(e, uuid, None)?;
                            self.report_once(entry);
                            taken = false;
                        }
                    }
                }
                // The record needs nothing; the blocks it names can still be older.
                Ok(RecordReseal::Current { frags: f }) => frags.extend(f),
                Ok(RecordReseal::Later { .. }) => {}
                Err(sfs_core::Error::KeyUnavailable { key_epoch, .. }) => self.skipped.push(Skipped {
                    uuid,
                    frag: None,
                    version: None,
                    reason: SkipReason::KeyUnavailable { key_epoch },
                    refused_by_peer: false,
                }),
                // The stored blob does not open or decode; the import of this round
                // reported it when it fetched it.
                Err(sfs_core::Error::RecordRejected { .. }) => push_record_rejected(&mut self.skipped, uuid),
                Err(e) => return Err(io(e)),
            }
        }
        // Fragments have up to 4 MiB: 16 of them are a part ([`PART_BYTES`]).
        let keys: Vec<(Uuid, u32, u64)> = frags.iter().map(|&(f, v)| (uuid, f, v)).collect();
        for part in keys.chunks(16) {
            let fetched = self.transport.get_blocks(self.account, part)?;
            for (&(_, frag, version), framed) in part.iter().zip(fetched) {
                if let Some(framed) = framed {
                    taken &= self.refresh_block(uuid, frag, version, &framed, key_epoch)?;
                }
            }
        }
        Ok(taken)
    }

    /// Re-seals the block `framed` of the store if it is sealed under an earlier key
    /// epoch.  Returns `false` if the store refused it.
    fn refresh_block(&mut self, uuid: Uuid, frag: u32, version: BlockVersion, framed: &[u8], key_epoch: u64) -> Result<bool> {
        let unreadable = Skipped {
            uuid,
            frag: Some(frag),
            version: Some(version),
            reason: SkipReason::BlockUnreadable,
            refused_by_peer: false,
        };
        // A frame too short for its header.
        let Ok((suite, block_epoch, ct)) = unframe_block(framed) else {
            self.report_once(unreadable);
            return Ok(true);
        };
        let Some(block_epoch) = block_epoch.filter(|&e| e < key_epoch) else { return Ok(true) };
        match self.engine.reseal_block_from_epoch(uuid, frag, version, suite, block_epoch, ct) {
            Ok((new_suite, new_ct)) => {
                let framed = frame_block(new_suite, key_epoch, &new_ct);
                if let Err(e) = self.transport.overwrite_block(self.account, uuid, frag, version, framed) {
                    self.skipped.push(refused_by_peer(e, uuid, Some(frag))?);
                    return Ok(false);
                }
            }
            // The store's block does not open under its suite with that epoch's key.
            Err(sfs_core::Error::Crypto(_) | sfs_core::Error::Integrity(_)) => self.report_once(unreadable),
            Err(sfs_core::Error::KeyUnavailable { key_epoch, .. }) => self.skipped.push(Skipped {
                uuid,
                frag: Some(frag),
                version: None,
                reason: SkipReason::KeyUnavailable { key_epoch },
                refused_by_peer: false,
            }),
            Err(e) => return Err(io(e)),
        }
        Ok(true)
    }

    /// Reports an item the round may meet more than once.
    fn report_once(&mut self, entry: Skipped) {
        if !self.skipped.contains(&entry) {
            self.skipped.push(entry);
        }
    }
}
