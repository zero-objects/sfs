//! `EngineTransport`: a live [`Engine`] answering the [`Transport`]
//! protocol (D-8).
//!
//! The star topology stores blobs in a blind server; P2P replaces the blind
//! server with a **peer that answers the same protocol from its own live
//! container**:
//!
//! | Transport call | Engine mapping |
//! |---|---|
//! | `have` / `list_units` | cleartext sync state from the head records |
//! | `get_block` | `export_block` + the `[suite:u16 LE ‖ ct]` wire framing |
//! | `put_block` | unframe + `import_block` (insert-if-absent preserved) |
//! | `overwrite_block` | as `put_block`; a block of another suite is replaced (`replace_block_at_epoch`) |
//! | `put_record` | `import_record` (frontier/strain-split logic reused) |
//! | `get_records` | `export_records_frontier` (head + strains) |
//! | `set_vv` | no-op — the engine IS the source of VV truth |
//! | `fetch_caps` | the engine's own ranked caps (suite convergence) |
//!
//! Because [`SyncEngine::sync`](crate::SyncEngine::sync) only ever talks to a
//! `dyn Transport`, this makes **engine↔engine sync** work unchanged — the
//! in-process form is the D-8 "local daemon" core, and S3 serves exactly this
//! adapter over the network.
//!
//! # Scope (S3b — full)
//!
//! - **WriterSet containers are served**: the serving side applies the same
//!   epoch-gated adoption rules as a no-identity client (a leading remote
//!   re-key is acknowledged but never adopted — no brick; the daemon
//!   converges later as a client via `sync_with_identity`).
//! - `get_records` serves the **full concurrent frontier** (head + unresolved
//!   strains), so a third replica learns about a conflict from ANY peer.
//! - Key grants live IN the container (`.sfs/grants/<x25519-hex>` units) and
//!   therefore propagate through any topology.
//! - `account` is checked against the account this adapter was constructed
//!   for — a peer serves exactly one container.

use sfs_core::crypto::CipherSuiteId;
use sfs_core::version::store::{Engine, StrainInfo};
use sfs_core::version::vector::VersionVector;

use crate::{frame_block, unframe_block, RankedCap, Result, SyncError, Transport, Uuid};

/// A [`Transport`] implementation backed by a live local [`Engine`].
///
/// See the module docs for the exact call mapping and S1 scope limits.
pub struct EngineTransport<'e> {
    engine: &'e mut Engine,
    /// The single account this peer serves (checked on every call).
    account: String,
}

impl<'e> EngineTransport<'e> {
    /// Wrap `engine` as the serving side of a P2P sync for `account`.
    ///
    /// WriterSet containers are servable since S3b: the serving side applies
    /// the same epoch-gated adoption rules as a no-identity client (see
    /// [`Transport::put_writer_set`] impl below) — a leading remote re-key is
    /// acknowledged but NOT adopted (no brick); the daemon converges later by
    /// running its own `sync_with_identity` as a client.
    pub fn new(engine: &'e mut Engine, account: impl Into<String>) -> Result<Self> {
        Ok(Self {
            engine,
            account: account.into(),
        })
    }

    /// Fail-closed account check: a peer serves exactly one container.
    fn check_account(&self, account: &str) -> Result<()> {
        if account == self.account {
            Ok(())
        } else {
            Err(SyncError::Io(format!(
                "EngineTransport: unknown account {account:?} (this peer serves {:?})",
                self.account
            )))
        }
    }

    /// Logical fragment length for `frag` from the unit's head geometry —
    /// the exact mirror of the client-side pull computation.
    fn frag_len_from_head(&self, uuid: Uuid, frag: u32, ct_len: usize) -> Result<u32> {
        let heads = self.heads(uuid, "frag_len_from_head")?;
        Ok(match heads.first() {
            Some(u) => {
                let n = u.frag_versions.len();
                let is_last = n > 0 && frag as usize == n - 1;
                if is_last {
                    u.last_frag_length
                } else {
                    1u32 << u.fragsize_exp
                }
            }
            None => ct_len as u32,
        })
    }

    /// The heads of the unit `uuid`, the primary first; empty when it is
    /// unknown here.  By uuid: a unit whose name another unit holds here has
    /// no path, and its blocks are taken all the same.  Before, it
    /// counted as unknown: a push stored its record, dropped its blocks and
    /// was repeated in every round.
    fn heads(&self, uuid: Uuid, op: &str) -> Result<Vec<StrainInfo>> {
        self.engine
            .unit_strains_of(uuid)
            .map(Option::unwrap_or_default)
            .map_err(|e| SyncError::Io(format!("peer {op}: {e}")))
    }

    /// The join of the VVs of the unit's head and its strains: what a store
    /// answers after the pushes of every strain (its `set_vv` keeps the join).
    /// The head's VV alone hid a strain from the other replicas: their VV
    /// dominated the head, so they never pulled the conflict.
    fn frontier_vv(&self, uuid: Uuid) -> Result<Option<VersionVector>> {
        Ok(self.heads(uuid, "frontier_vv")?.into_iter().map(|h| h.vv).reduce(|acc, vv| acc.join(&vv)))
    }

    /// Import a framed block (`[suite | key epoch | ct]`).  A block of an
    /// earlier key epoch is re-sealed under this peer's key; one this peer
    /// holds no key for is refused with [`SyncError::KeyUnavailable`].
    /// One whose plaintext does not match the MAC in this peer's
    /// record is refused with [`SyncError::BlockRejected`], one
    /// that does not open here with [`SyncError::BlockUnreadable`]; the
    /// pushing replica reports it and pushes its other blocks (format
    /// consolidation v14, rule 5).  Before, it was `SyncError::Io` and ended
    /// the pusher's round.
    fn import_framed(&mut self, uuid: Uuid, frag: u32, version: u64, framed: &[u8], op: &str) -> Result<()> {
        let (suite, key_epoch, ct) = self.unframe(uuid, frag, version, framed)?;
        let frag_len = self.frag_len_from_head(uuid, frag, ct.len())?;
        self.engine
            .import_block_at_epoch(uuid, frag, version, ct, frag_len, suite, key_epoch)
            .map_err(|e| block_error(e, op))
    }

    /// Suite, key epoch (this peer's for a frame without one) and sealed
    /// bytes of a pushed frame; one too short is the pusher's
    /// ([`SyncError::BlockUnreadable`]).
    fn unframe<'f>(&self, uuid: Uuid, frag: u32, version: u64, framed: &'f [u8]) -> Result<(CipherSuiteId, u64, &'f [u8])> {
        let (suite, key_epoch, ct) =
            unframe_block(framed).map_err(|_| SyncError::BlockUnreadable { uuid, frag, version })?;
        Ok((suite, key_epoch.unwrap_or(self.engine.key_epoch()), ct))
    }

    /// Whether a head of the unit (the primary or a strain) names `version` at
    /// `frag` and has no block there yet.
    fn head_needs(&self, uuid: Uuid, frag: u32, version: u64) -> Result<bool> {
        let f = frag as usize;
        Ok(self
            .heads(uuid, "head_needs")?
            .iter()
            .any(|s| s.frag_versions.get(f) == Some(&version) && !s.present.get(f).copied().unwrap_or(false)))
    }
}

/// A block error of the engine as the peer answers it: what is the pushing
/// side's fault keeps its cause, everything else is [`SyncError::Io`].
fn block_error(e: sfs_core::Error, op: &str) -> SyncError {
    match e {
        sfs_core::Error::KeyUnavailable { key_epoch, current } => SyncError::KeyUnavailable { key_epoch, current },
        sfs_core::Error::BlockRejected { uuid, frag, version } => SyncError::BlockRejected { uuid, frag, version },
        // Suite, tag or length (SaaS peering).
        sfs_core::Error::BlockUnreadable { uuid, frag, version } => SyncError::BlockUnreadable { uuid, frag, version },
        e => SyncError::Io(format!("peer {op}: {e}")),
    }
}

impl Transport for EngineTransport<'_> {
    fn have(&self, account: &str, uuid: Uuid) -> Result<VersionVector> {
        self.check_account(account)?;
        self.frontier_vv(uuid)?.ok_or(SyncError::NotFound)
    }

    fn list_units(&self, account: &str) -> Result<Vec<(Uuid, VersionVector)>> {
        self.check_account(account)?;
        let failed = |e| SyncError::Io(format!("peer list_units: {e}"));
        let named = self.engine.sync_manifest().map_err(failed)?;
        // A unit whose name another one has here is held as well.
        let unnamed = self.engine.unnamed_sync_states().map_err(failed)?;
        named
            .into_iter()
            .chain(unnamed)
            .map(|u| Ok((u.uuid, self.frontier_vv(u.uuid)?.unwrap_or(u.vv))))
            .collect()
    }

    fn get_block(&self, account: &str, uuid: Uuid, frag: u32, version: u64) -> Result<Vec<u8>> {
        self.check_account(account)?;
        match self.engine.export_block(uuid, frag, version) {
            // Serve the same `[suite ‖ ct]` framing the store holds, so the
            // pulling side's unframe path is identical for store and peer.
            Ok((ct, suite)) => Ok(frame_block(suite, self.engine.key_epoch(), &ct)),
            Err(sfs_core::Error::NotFound(_)) => Err(SyncError::NotFound),
            Err(e) => Err(SyncError::Io(format!("peer get_block: {e}"))),
        }
    }

    fn put_block(
        &mut self,
        account: &str,
        uuid: Uuid,
        frag: u32,
        version: u64,
        ciphertext: Vec<u8>,
    ) -> Result<()> {
        self.check_account(account)?;
        // The pusher sends every block of its unit after its record.  A block
        // is placed only where a head (the primary or a strain) names
        // (frag, version) and holds no block yet; any other push is a no-op
        // (insert-if-absent, as the store).  Before:
        // - a version that resolved in the primary was skipped although a
        //   strain named it as a hole: the strain stayed "not yet synced" on
        //   this peer and on every replica that pulled it from here;
        // - a version no head names (the record was merged here) went to
        //   `import_block`'s new-fragment branch, which wrote it into the
        //   primary's unit map: the head named an older version than its VV
        //   (unsigned) or failed with "Preserve signature does not verify"
        //   (Signed, WriterSet).
        if !self.head_needs(uuid, frag, version)? {
            return Ok(());
        }
        self.import_framed(uuid, frag, version, &ciphertext, "put_block")
    }

    /// As one header commit (see `batched`); a refused block keeps those
    /// before it.
    fn put_blocks(&mut self, account: &str, blocks: Vec<(Uuid, u32, u64, Vec<u8>)>) -> Result<()> {
        let failed = |e: sfs_core::Error| SyncError::Io(format!("peer put_blocks: {e}"));
        let own = !self.engine.batch_active();
        let mut units: Vec<Uuid> = blocks.iter().map(|b| b.0).collect();
        units.dedup();
        if own {
            self.engine.begin_batch();
        }
        let done =
            blocks.into_iter().try_for_each(|(uuid, frag, version, ct)| self.put_block(account, uuid, frag, version, ct));
        if own {
            let committed = self.engine.commit_batch();
            done?;
            committed.map_err(failed)?;
            // The serving side has no end of a round: a commit is taken in as
            // soon as its blocks are here.
            for uuid in units {
                if self.engine.is_commit_unit(&uuid).map_err(failed)? {
                    self.engine.settle_commits().map_err(failed)?;
                    break;
                }
            }
            return Ok(());
        }
        done
    }

    fn overwrite_block(
        &mut self,
        account: &str,
        uuid: Uuid,
        frag: u32,
        version: u64,
        ciphertext: Vec<u8>,
    ) -> Result<()> {
        self.check_account(account)?;
        // Re-cipher backend refresh: same version, re-sealed bytes.  A head
        // that names (frag, version) without a block takes it as in
        // `put_block`; one that holds the version under another suite takes
        // the new sealing of the same plaintext in its place.
        // Before, it kept its copy: both read (the suite is recorded per
        // fragment), but the block stayed under the suite the replicas had
        // agreed to leave.  A version no head names here (this peer has a
        // newer one or merged) changes nothing; before it went to
        // `import_block`'s new-fragment branch: the head fell back to the old
        // version (unsigned) or the sync failed with "Preserve signature does
        // not verify" (Signed, WriterSet).
        if self.head_needs(uuid, frag, version)? {
            self.import_framed(uuid, frag, version, &ciphertext, "overwrite_block")?;
        }
        let (suite, key_epoch, ct) = self.unframe(uuid, frag, version, &ciphertext)?;
        self.engine
            .replace_block_at_epoch(uuid, frag, version, ct, suite, key_epoch)
            .map(|_changed| ())
            .map_err(|e| block_error(e, "overwrite_block"))
    }

    fn set_vv(&mut self, account: &str, _uuid: Uuid, _vv: VersionVector) -> Result<()> {
        self.check_account(account)?;
        // No-op: a store needs to be TOLD the VV; a live engine derived it from
        // the imported record itself and is the source of VV truth.
        Ok(())
    }

    fn put_record(
        &mut self,
        account: &str,
        _uuid: Uuid,
        _vv: VersionVector,
        projection: Vec<u8>,
    ) -> Result<()> {
        self.check_account(account)?;
        // The engine's import implements the frontier rule for real: dominance
        // supersedes, concurrency strain-splits, idempotent re-push is a no-op.
        // A name another unit holds here is no error: the unit is imported
        // without it.
        match self.engine.import_record(&projection) {
            Ok(_) => Ok(()),
            Err(sfs_core::Error::KeyUnavailable { key_epoch, current }) => {
                Err(SyncError::KeyUnavailable { key_epoch, current })
            }
            Err(sfs_core::Error::RecordRejected { uuid }) => Err(SyncError::RecordRejected(uuid)),
            Err(e) => Err(SyncError::Io(format!("peer put_record: {e}"))),
        }
    }

    fn get_records(&self, account: &str, uuid: Uuid) -> Result<Vec<Vec<u8>>> {
        self.check_account(account)?;
        // S3b: serve the FULL concurrent frontier — head + unresolved strains —
        // so a third replica learns about a conflict from ANY peer that saw it.
        match self
            .engine
            .unit_sync_state(uuid)
            .map_err(|e| SyncError::Io(format!("peer get_records: {e}")))?
        {
            Some(u) => self
                .engine
                .export_records_frontier(&u.key)
                .map_err(|e| SyncError::Io(format!("peer get_records: {e}"))),
            None => Ok(Vec::new()),
        }
    }

    fn keeps_sealed_items(&self) -> bool {
        false
    }

    fn list_records(&self, account: &str) -> Result<Vec<Uuid>> {
        self.check_account(account)?;
        let manifest = self
            .engine
            .sync_manifest()
            .map_err(|e| SyncError::Io(format!("peer list_records: {e}")))?;
        Ok(manifest.into_iter().map(|u| u.uuid).collect())
    }

    fn publish_caps(&mut self, account: &str, _peer_id: &str, _ranked: &[RankedCap]) -> Result<()> {
        self.check_account(account)?;
        // No-op: a live peer's caps are intrinsic (see fetch_caps); it does not
        // need to be told the other side's caps — it fetches them itself when
        // IT runs a sync round.
        Ok(())
    }

    fn fetch_caps(&self, account: &str) -> Result<Vec<(String, Vec<RankedCap>)>> {
        self.check_account(account)?;
        // Serve this peer's own ranked caps under its stable peer id, so the
        // remote's deterministic negotiate() sees the same caps set this peer
        // uses locally — both converge on the same suite without coordination.
        let peer_id = format!("peer-{}", self.engine.local_alias());
        Ok(vec![(peer_id, self.engine.ranked_caps())])
    }

    // ── S3b: live-peer Writer-Set + key-grant reconciliation ─────────────────

    fn get_writer_set(&self, account: &str) -> Result<Option<Vec<u8>>> {
        self.check_account(account)?;
        Ok(self.engine.sealed_writer_set_blob())
    }

    fn put_writer_set(&mut self, account: &str, blob: Vec<u8>) -> Result<()> {
        self.check_account(account)?;
        if self.engine.header().sign_mode
            != sfs_core::container::header::SignMode::WriterSet
        {
            // A plain container ignores WS pushes (store semantics: acknowledged,
            // nothing to reconcile).
            return Ok(());
        }
        // The SAME safety gate a no-identity client applies (`round::Round::sync_writer_set`):
        // a LEADING remote key_epoch must not be adopted here — the raw adopt
        // would advance writer_set_epoch without key_epoch and brick this
        // container on reopen.  Acknowledge (Ok) without adopting; this daemon
        // converges later by running its own sync_with_identity as a client.
        // A blob that does not open (malformed, owner signature) is the
        // pushing client's: refused as `WriterSetDowngrade` (over HTTP 409),
        // which the client reports and goes on.
        let remote_ws = sfs_core::version::writerset::WriterSet::open(&blob)
            .map_err(|e| SyncError::WriterSetDowngrade(format!("malformed pushed writer-set: {e}")))?;
        if remote_ws.key_epoch > self.engine.header().key_epoch {
            return Ok(()); // graceful skip — RekeyPending-equivalent for a server
        }
        // Same-epoch / lagging: the add-only adopt enforces valid-successor +
        // monotonicity fail-closed (a malformed push is the CLIENT's error).
        self.engine
            .adopt_writer_set(blob)
            .map(|_adopted| ())
            .map_err(|e| SyncError::Io(format!("peer put_writer_set: {e}")))
    }

    fn put_key_grant(
        &mut self,
        account: &str,
        grantee_x25519_pub: &[u8; 32],
        blob: Vec<u8>,
    ) -> Result<()> {
        self.check_account(account)?;
        let refused = |e: sfs_core::Error| SyncError::GrantRefused(e.to_string());
        self.engine.ensure_writer_set_loaded().map_err(|e| SyncError::Io(format!("peer put_key_grant: {e}")))?;
        let owner = self.engine.grant_signer_pubkey().map_err(refused)?;
        let container = self.engine.container_id().map_err(refused)?;
        let stored = self.get_key_grant(account, grantee_x25519_pub)?;
        crate::check_grant(
            &blob,
            grantee_x25519_pub,
            &owner,
            container.as_ref(),
            self.engine.key_epoch(),
            stored.as_deref(),
        )?;
        // Grants live IN the container as sealed units (`.sfs/grants/<hex>`), so
        // they propagate through ANY topology — a peer that has seen a grant can
        // hand it to the grantee without the owner being online.
        let path = grant_path(grantee_x25519_pub);
        if self.engine.uuid_for_path(&path).is_err() {
            self.engine
                .create_unit(&path)
                .map_err(|e| SyncError::Io(format!("peer put_key_grant: {e}")))?;
        }
        self.engine
            .write(&path, 0, &blob)
            .map_err(|e| SyncError::Io(format!("peer put_key_grant: {e}")))
    }

    fn get_key_grant(
        &self,
        account: &str,
        grantee_x25519_pub: &[u8; 32],
    ) -> Result<Option<Vec<u8>>> {
        self.check_account(account)?;
        match self.engine.read(&grant_path(grantee_x25519_pub)) {
            Ok(blob) => Ok(Some(blob)),
            Err(sfs_core::Error::NotFound(_)) => Ok(None),
            Err(e) => Err(SyncError::Io(format!("peer get_key_grant: {e}"))),
        }
    }
}

/// Container path for the sealed key grant addressed to `grantee` (S3b).
fn grant_path(grantee_x25519_pub: &[u8; 32]) -> String {
    let mut hex = String::with_capacity(64);
    for b in grantee_x25519_pub {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    format!(".sfs/grants/{hex}")
}
