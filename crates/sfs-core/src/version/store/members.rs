//! Who may write and who may read: the Writer-Set, key grants, and the integrity
//! key.

use super::*;

impl Engine {
    /// Create a fresh **WriterSet** container at `path`.
    ///
    /// - Derives the owner Ed25519 key from `owner_signing_seed` (seed never
    ///   leaves the client).
    /// - Sets `sign_mode = WriterSet`, `owner_pubkey`, `writer_set_epoch = 0`.
    /// - Builds the initial `WriterSet { epoch: 0, owner_pubkey, writers: [owner] }`,
    ///   seals it (owner-signed), and persists the blob in one allocated backend block;
    ///   the block address + length are encoded in `header.writer_set` as
    ///   `addr:u64LE || len:u64LE`.  The blob is PUBLIC — no secret is stored.
    pub fn create_writerset_with_key(
        path: &Path,
        root_key: [u8; 32],
        owner_signing_seed: [u8; 32],
    ) -> Result<Self> {
        use crate::container::header::SignMode;
        use crate::version::writerset::WriterSet;
        let (owner_pubkey, owner_sk) = crate::crypto::sign::keypair_from_seed(&owner_signing_seed);

        // Start from a plain keyed container.
        let mut engine = Self::create_with_key(path, root_key)?;

        // Build the initial Writer-Set (epoch 0, owner is the sole writer).
        let initial_ws = WriterSet {
            epoch: 0,
            key_epoch: 0,
            owner_pubkey,
            container: *engine.key_ring.container_id(),
            before_v14: false,
            writers: vec![owner_pubkey],
            // No one has ever been removed from a fresh container.
            removed: vec![],
            removed_at: Vec::new(),
        };
        let blob = initial_ws.seal(&owner_sk);

        // Persist the blob as a raw backend block.
        let blob_loc = store_writerset_blob(&mut engine.backend, &mut engine.alloc, &blob)?;

        // Commit the header with WriterSet mode + the blob location.
        let next = ContainerHeader {
            sign_mode: SignMode::WriterSet,
            owner_pubkey,
            writer_set_epoch: 0,
            writer_set: Some(encode_blob_loc(blob_loc.addr, blob.len() as u64)),
            commit_seq: engine.header.commit_seq + 1,
            ..engine.header.clone()
        };
        let next = engine.prepare_header(next)?;
        ContainerHeader::commit(&mut engine.backend, &next, Some(&engine.root_key))?;
        engine.header = next;
        engine.signing_key = Some(owner_sk);
        engine.writer_set = Some(initial_ws);
        Ok(engine)
    }

    /// Open an existing **WriterSet** container, loading and verifying the
    /// stored Writer-Set blob.
    ///
    /// `signing_seed` is the identity key for THIS engine instance (may be the
    /// owner or any writer).  The owner-signature on the blob is verified against
    /// `header.owner_pubkey` regardless of who opens the container.
    pub fn open_writerset_with_key(
        path: &Path,
        root_key: [u8; 32],
        signing_seed: [u8; 32],
    ) -> Result<Self> {
        use crate::container::header::SignMode;

        let mut engine = Self::open_with_key(path, root_key)?;
        if engine.header.sign_mode != SignMode::WriterSet {
            return Err(Error::Integrity(
                "open_writerset_with_key: container is not in WriterSet mode".into(),
            ));
        }

        // The Writer-Set is loaded and verified (`finish_open`).
        let (_, sk) = crate::crypto::sign::keypair_from_seed(&signing_seed);
        engine.signing_key = Some(sk);
        Ok(engine)
    }

    /// Produce a sealed key-grant blob for `grantee_x25519_pub`, signed by the
    /// owner (grant v3).
    ///
    /// Seals this engine's `root_key` to the grantee's X25519 public key via
    /// ephemeral-ECDH + HKDF-SHA256 + AES-256-GCM (authenticated sealed-box)
    /// and signs it with the engine's signing key, the key it signs records
    /// with.  Only the holder of the corresponding X25519 secret can open the
    /// blob, and it takes the grant only when the signature verifies under its
    /// container's owner key ([`Self::grant_signer_pubkey`]).
    ///
    /// # Client-side key security (G1, G3)
    ///
    /// - No grantee secret is needed: the granter only requires the grantee's
    ///   **public** X25519 key, which is safe to share.
    /// - The blob reveals nothing about `root_key` to a party that does not hold
    ///   the grantee's X25519 secret (the ciphertext is GCM-authenticated).
    /// - The caller is responsible for persisting / syncing the blob (e.g. via
    ///   `Transport::put_key_grant`).
    ///
    /// Returns `Ok(blob)` where `blob` is the 222-byte grant v3: it seals
    /// `root_key || integrity_key`, names the container and the key epoch and
    /// carries the owner's signature ([`crate::crypto::key_grant::seal_key_grant_v3`]).  A grantee
    /// that joins after a re-key cannot derive the integrity key; the
    /// grant carries it.
    ///
    /// # Errors
    ///
    /// - [`Error::Integrity`] in mode Unsigned: there is no owner key
    ///   ([`crate::crypto::key_grant::NEED_OWNER_KEY`]).
    /// - [`Error::Integrity`] when the engine has no signing key (a reader),
    ///   or its key is not the owner's (mode WriterSet: a member that is not
    ///   the owner) or not the container's signing key (mode Signed).
    /// - The error of `Self::integrity_key` when this replica has none.
    pub fn grant_read(&self, grantee_x25519_pub: &[u8; 32]) -> Result<Vec<u8>> {
        let sk = self.grant_issuer_key()?;
        let k = self.integrity_key()?;
        Ok(crate::crypto::key_grant::seal_key_grant_v3(&self.root_key, self.header.key_epoch, &k, grantee_x25519_pub, sk))
    }

    /// The key a grant for this container must be signed with (grant v3):
    /// in mode WriterSet the `owner_pubkey` of the
    /// loaded Writer-Set, in mode Signed the container's signing key
    /// (`header.writer_pubkey`, the key records are verified with,
    /// `verify_record_signature`).
    ///
    /// # Errors
    ///
    /// - [`Error::Integrity`] in mode Unsigned: there is no owner key, so no
    ///   grant is issued or accepted
    ///   ([`crate::crypto::key_grant::NEED_OWNER_KEY`]).
    /// - [`Error::Integrity`] in mode WriterSet when no Writer-Set is loaded
    ///   ([`Self::ensure_writer_set_loaded`] loads it).
    pub fn grant_signer_pubkey(&self) -> Result<[u8; 32]> {
        use crate::container::header::SignMode;
        match self.header.sign_mode {
            SignMode::Unsigned => Err(crate::crypto::key_grant::grant_needs_owner_key()),
            SignMode::Signed => Ok(self.header.writer_pubkey),
            SignMode::WriterSet => self.writer_set.as_ref().map(|ws| ws.owner_pubkey).ok_or_else(|| {
                Error::Integrity("key grant: no Writer-Set loaded to take the owner key from".into())
            }),
        }
    }

    /// The engine's signing key when it may issue a key grant: the key of
    /// [`Self::grant_signer_pubkey`].
    ///
    /// # Errors
    ///
    /// The errors of [`Self::grant_signer_pubkey`]; [`Error::Integrity`]
    /// when the engine holds no signing key or another key.
    fn grant_issuer_key(&self) -> Result<&crate::crypto::sign::SigningKeyHandle> {
        let owner = self.grant_signer_pubkey()?;
        let sk = self.signing_key.as_ref().ok_or_else(|| {
            Error::Integrity("key grant: the engine holds no signing key; only the owner issues grants".into())
        })?;
        if crate::crypto::sign::keypair_pubkey(sk) != owner {
            return Err(Error::Integrity(
                "key grant: the engine's signing key is not the owner key (WriterSet: the Writer-Set's owner, \
                 Signed: the container's signing key); only the owner issues grants"
                    .into(),
            ));
        }
        Ok(sk)
    }

    /// The integrity key of the fragment MACs, the one place
    /// it comes from:
    ///
    /// 1. the key ring of version 3, which always holds it (v14; created
    ///    with the container or the lift);
    /// 2. in a container before v14, derived from the root key of key epoch 0:
    ///    the one in the ring, or the current one at key epoch 0.  A ring of
    ///    version 2 whose own integrity key differs from it is
    ///    `Err(Integrity)`; that field counts alone only when the root key of
    ///    epoch 0 is not known ([`crate::alt::key::AltRing::integrity_key`]);
    /// 3. in a container before v14, the one a grant v3 carried
    ///    ([`Self::provide_integrity_key`], [`Self::open_with_grant`]).
    ///
    /// A container in format v14 has a ring of version 3 (`load_key_ring`),
    /// so only the first applies to it.
    ///
    /// # Errors
    ///
    /// [`Error::Integrity`] when none applies (only before v14), with the
    /// remedy [`crate::crypto::key_ring::NEED_NEW_CONTAINER`]: the container
    /// holds no root key of key epoch 0 (re-keyed before the key ring
    /// existed, rc.1/rc.2), nobody can derive the key, and the content has to
    /// move to a new container.  This holds however the engine was opened:
    /// a replica is a copy of the container, so one
    /// that lacks the key of epoch 0 has a container that lacks it, and its
    /// owner cannot issue a grant v3 (`grant_read` needs the key).
    pub(crate) fn integrity_key(&self) -> Result<[u8; 32]> {
        self.known_integrity_key()?.ok_or_else(no_integrity_key)
    }

    /// [`Self::integrity_key`] with "none applies" as `Ok(None)`; the
    /// errors are those of a ring of version 2 whose field differs from the
    /// derived key.
    fn known_integrity_key(&self) -> Result<Option<[u8; 32]>> {
        use crate::crypto::key_ring::Ring;
        match &self.key_ring {
            Ring::V3(ring) => return Ok(Some(ring.integrity)),
            Ring::Alt(ring) => {
                let current_k0 = (self.header.key_epoch == 0).then_some(&self.root_key);
                if let Some(k) = ring.integrity_key(current_k0)? {
                    return Ok(Some(k));
                }
            }
        }
        Ok(self.grant_integrity_key)
    }

    /// Whether a grant carrying the integrity key `k` belongs to this
    /// container: `true` exactly when `k` is this replica's integrity key
    /// (compared in constant time).  `false` when it differs (the grant was
    /// sealed for another container's key), and when this replica knows no
    /// integrity key: a container before v14 whose ring holds neither it
    /// nor the root key of epoch 0.  Such a replica cannot tell a
    /// grant of its container from another's; [`Self::provide_integrity_key`]
    /// would take any.  Nothing changes.
    ///
    /// # Errors
    ///
    /// The error of `Self::integrity_key` for a ring of version 2 whose own
    /// field differs from the derived key.
    pub fn integrity_key_matches(&self, k: &[u8; 32]) -> Result<bool> {
        Ok(match self.known_integrity_key()? {
            None => false,
            Some(have) => crate::crypto::p2p::ct_eq_32(&have, k),
        })
    }

    /// Takes the integrity key a grant v3 carried, when this replica has
    /// none (a container before v14 whose ring holds neither it nor the root
    /// key of epoch 0).
    /// Kept in memory; the next re-key or the lift writes it into the key
    /// ring (version 3).
    ///
    /// A replica that has one compares it with `k` in constant time; before,
    /// `k` was dropped unchecked.
    ///
    /// # Errors
    ///
    /// - [`Error::Integrity`] when the replica's integrity key differs from
    ///   `k`: the grant does not belong to this container, or one of the two
    ///   is damaged.  Nothing is taken.
    /// - The error of `Self::integrity_key` for a ring of version 2 whose
    ///   own field differs from the derived key.
    pub fn provide_integrity_key(&mut self, k: [u8; 32]) -> Result<()> {
        match self.known_integrity_key()? {
            None => {
                self.grant_integrity_key = Some(k);
                Ok(())
            }
            Some(have) if crate::crypto::p2p::ct_eq_32(&have, &k) => Ok(()),
            Some(_) => Err(Error::Integrity(
                "provide_integrity_key: the integrity key the grant carries differs from this replica's; \
                 the grant does not belong to this container, or one of them is damaged"
                    .into(),
            )),
        }
    }

    /// The key ring in version 3: the loaded one, or, before v14, one built
    /// from the ring of version 1 or 2 (or none) and [`Self::integrity_key`].
    pub(super) fn ring_v3(&self) -> Result<crate::crypto::key_ring::KeyRing> {
        use crate::crypto::key_ring::Ring;
        match &self.key_ring {
            Ring::V3(ring) => Ok(ring.clone()),
            Ring::Alt(old) => Ok(ring_v3_from(old, self.integrity_key()?)),
        }
    }

    /// Opens the grant and with its root key the container (shared by
    /// [`Self::open_with_grant`] and [`Self::open_with_grant_and_signing`]).
    ///
    /// A grant v3 opens every container in mode Signed or WriterSet; its
    /// integrity key counts for a container before v14 whose ring has none
    /// ([`Self::integrity_key`]), and must be the container's own in every
    /// other one ([`Self::provide_integrity_key`]).  The owner key its signature is checked
    /// with comes from the header, read before the root key is known (CRC
    /// only): `owner_pubkey` in mode WriterSet (the key the container's
    /// Writer-Set is verified with), `writer_pubkey` in mode Signed.  After
    /// the open the header is verified under the grant's root key, and its
    /// owner key must be the one the signature was checked with.  In mode
    /// Unsigned a grant v3 is refused
    /// ([`crate::crypto::key_grant::NEED_OWNER_KEY`]).
    ///
    /// A grant v1 is read only by [`crate::alt::key::open_grant_v1`] and only
    /// for a container before v14, in every sign mode; the engine then has
    /// the integrity key the container has, or none (`integrity_key` names
    /// the remedy).  For a container in format v14 the grant v1 is refused
    /// with the remedy ([`crate::crypto::key_grant::NEED_GRANT_V3`]) after
    /// reading the header alone, before anything is written.
    fn open_granted(path: &Path, grant_blob: &[u8], identity: &crate::crypto::Identity) -> Result<Self> {
        use zeroize::Zeroize;
        if !crate::alt::key::is_grant_v1(grant_blob) {
            let backend = Backend::open(path)?;
            let owner = grant_signer_of(&ContainerHeader::load(&backend, None)?)?;
            let grant = crate::crypto::key_grant::open_key_grant_full(grant_blob, identity, &owner)?;
            let mut engine = Self::finish_open(backend, grant.root_key)?;
            if grant_signer_of(&engine.header)? != owner {
                return Err(Error::Integrity(
                    "key grant: the verified header names another owner key than the one the grant was checked with"
                        .into(),
                ));
            }
            // A container that has the key compares it with the
            // grant's; one that has none takes it.
            engine.provide_integrity_key(grant.integrity_key)?;
            return Ok(engine);
        }
        let (mut root_key, _key_epoch) = crate::alt::key::open_grant_v1(grant_blob, identity)?;
        // The format version is read from the header alone, before the open
        // can write anything (recovery): a container in format v14 refuses a
        // grant v1 untouched.
        let opened = Backend::open(path).and_then(|backend| {
            if is_v14(&ContainerHeader::load(&backend, Some(&root_key))?) {
                return Err(crate::crypto::key_grant::grant_v1_refused());
            }
            Self::finish_open(backend, root_key)
        });
        root_key.zeroize();
        opened
    }

    /// Open an existing container using a sealed key-grant blob + grantee seed.
    ///
    /// Derives the grantee's X25519 secret from `grantee_seed`, opens the grant
    /// blob to recover `root_key`, then opens the container **read-only** with
    /// that key.
    ///
    /// The resulting engine has `signing_key = None`.  Any write attempt on a
    /// Signed or WriterSet container will fail (G4 invariant: read ≠ write).
    ///
    /// The Writer-Set of a WriterSet container is loaded and verified as by
    /// every opening, so reads authenticate records; the engine holds no
    /// signing key and cannot produce new signed records.
    ///
    /// # Errors
    ///
    /// - `Err(Error::Integrity)` if the grant blob is malformed, the wrong
    ///   length, not signed by the container's owner (grant v3), or
    ///   sealed for a different recipient (GCM authentication failure —
    ///   fail-closed per G2), and for a grant v3 in mode Unsigned.
    /// - `Err(...)` if the container at `path` cannot be opened (I/O or
    ///   integrity error).
    pub fn open_with_grant(
        path: &Path,
        grant_blob: &[u8],
        grantee_seed: &[u8; 32],
    ) -> Result<Self> {
        // Derive grantee X25519 secret from seed; open the grant to recover
        // root_key and the container with it.  signing_key stays None — G4:
        // write on Signed/WriterSet containers fails.
        let identity = crate::crypto::Identity::from_seed(grantee_seed);
        Self::open_granted(path, grant_blob, &identity)
    }

    /// Load + verify the stored Writer-Set so READS can authenticate records,
    /// WITHOUT installing any signing key.
    ///
    /// Every opening of a container calls it (sealed archives excepted), so a
    /// plain [`Engine::open_with_key`] has the read capability
    /// [`Engine::open_with_grant`] establishes: `load_and_verify_writerset`
    /// checks the owner signature, the header's owner and epoch and the
    /// key_epoch bound.  `signing_key` stays `None` (G4: any write on the
    /// signed container still fails).
    ///
    /// No-op for Unsigned/Signed containers and when the set is already
    /// loaded.
    pub fn ensure_writer_set_loaded(&mut self) -> Result<()> {
        use crate::container::header::SignMode;
        if self.header.sign_mode == SignMode::WriterSet && self.writer_set.is_none() {
            let ws = load_and_verify_writerset(&self.backend, &self.header, Some(self.key_ring.container_id()))?;
            self.writer_set = Some(ws);
        }
        Ok(())
    }

    /// Open an existing container using a sealed key-grant blob + grantee seed,
    /// **and** install the grantee's Ed25519 signing key so it can write.
    ///
    /// This combines `open_with_grant` (recover `root_key` → open container) with
    /// the signing-key installation from `open_writerset_with_key`, giving the
    /// grantee read **and** write capability — but only if the grantee is also a
    /// current Writer-Set member.
    ///
    /// # Write authority
    ///
    /// Installing the signing key does NOT bypass the Writer-Set: the write path
    /// verifies the signer's pubkey against the current Writer-Set and rejects any
    /// non-member fail-closed.  A grantee who is **not** in the Writer-Set will
    /// have their writes rejected even with a signing key.
    ///
    /// # Errors
    ///
    /// Same as `open_with_grant`: `Err(Integrity)` on grant-blob mismatch,
    /// a grant not signed by the owner, wrong recipient or mode Unsigned,
    /// `Err(...)` on I/O or container integrity errors.
    pub fn open_with_grant_and_signing(
        path: &Path,
        grant_blob: &[u8],
        grantee_seed: &[u8; 32],
    ) -> Result<Self> {
        // Build grantee Identity: provides X25519 secret (to open the grant)
        // and the Ed25519 signing key handle.
        let identity = crate::crypto::Identity::from_seed(grantee_seed);
        // Open the grant and the container with the recovered root_key.
        let mut engine = Self::open_granted(path, grant_blob, &identity)?;
        // Consume the identity to take ownership of the signing key.
        let signing_key = identity.into_signing_key();

        // Install the grantee's signing key.  The write path will
        // still reject writes if the grantee is not a Writer-Set member.
        engine.signing_key = Some(signing_key);

        Ok(engine)
    }

    /// Add a new writer to the Writer-Set (owner-only).
    ///
    /// Builds a new `WriterSet` with `epoch + 1` that is a superset of the
    /// current one, seals it with the owner key, persists it, and updates the
    /// header's `writer_set_epoch`.
    ///
    /// # Errors
    ///
    /// - `Error::Integrity` if the engine's signing key is not the owner.
    /// - `Error::Integrity` if there is no current Writer-Set (container not in
    ///   WriterSet mode).
    pub fn add_writer(&mut self, new_writer_pubkey: [u8; 32]) -> Result<()> {
        use crate::version::writerset::WriterSet;

        let current_ws = self.writer_set.as_ref().ok_or_else(|| {
            Error::Integrity(
                "add_writer: engine has no Writer-Set (not in WriterSet mode)".into(),
            )
        })?;

        let sk = self.signing_key.as_ref().ok_or_else(|| {
            Error::Integrity(
                "add_writer: engine has no signing key (verify-only engine cannot add writers)".into(),
            )
        })?;

        // Enforce owner-only: the engine's public key must match owner_pubkey.
        let engine_pubkey = crate::crypto::sign::keypair_pubkey(sk);
        if engine_pubkey != current_ws.owner_pubkey {
            return Err(Error::Integrity(
                "add_writer: engine's signing key is not the container owner".into(),
            ));
        }

        // Build the successor set (superset, epoch + 1).
        let mut new_writers = current_ws.writers.clone();
        if !current_ws.contains(&new_writer_pubkey) {
            new_writers.push(new_writer_pubkey);
        }
        let next_ws = WriterSet {
            epoch: current_ws.epoch + 1,
            // add_writer is add-only WITHIN a content-key epoch:
            // carry the current key_epoch forward unchanged.
            key_epoch: current_ws.key_epoch,
            owner_pubkey: current_ws.owner_pubkey,
            container: self.own_container_id()?,
            before_v14: current_ws.before_v14,
            writers: new_writers,
            // Carry the tombstone forward unchanged (add never alters removals).
            removed: current_ws.removed.clone(),
            removed_at: current_ws.removed_at.clone(),
        };

        self.commit_writer_set(next_ws, "add_writer")
    }

    /// Remove a writer from the Writer-Set at a re-key boundary (owner-only).
    ///
    /// This is the controlled relaxation of the add-only rule: a
    /// non-superset Writer-Set (a member dropped) is valid ONLY when it is bound
    /// to a *fresh* content-key re-key.  Concretely, `remove_writer` requires
    /// `header.key_epoch > current_writer_set.key_epoch` — i.e. a
    /// [`Self::rotate_root_key`] must have bumped `key_epoch` since the current
    /// Writer-Set was sealed.  The new set is built at
    /// `epoch = current.epoch + 1` and `key_epoch = header.key_epoch` (the
    /// just-bumped boundary), with `member_pubkey` removed; it is sealed by the
    /// owner, persisted, and the header's `writer_set_epoch` advanced.
    ///
    /// # Errors
    ///
    /// - `Error::Integrity` if the engine holds no signing key, or the key is
    ///   not the container owner (owner-only).
    /// - `Error::Integrity` if `member_pubkey` is the owner (the owner cannot be
    ///   removed) or is not currently a member.
    /// - `Error::Integrity` if no re-key boundary exists yet
    ///   (`header.key_epoch <= current.key_epoch`) — no mid-epoch removal.
    /// - `Error::Integrity` if the container is not in `WriterSet` mode.
    pub fn remove_writer(&mut self, member_pubkey: &[u8; 32]) -> Result<()> {
        use crate::version::writerset::WriterSet;

        let current_ws = self.writer_set.as_ref().ok_or_else(|| {
            Error::Integrity(
                "remove_writer: engine has no Writer-Set (not in WriterSet mode)".into(),
            )
        })?;

        let sk = self.signing_key.as_ref().ok_or_else(|| {
            Error::Integrity(
                "remove_writer: engine has no signing key (verify-only engine cannot remove writers)".into(),
            )
        })?;

        // Owner-only: the engine's public key must match the owner.
        let engine_pubkey = crate::crypto::sign::keypair_pubkey(sk);
        if engine_pubkey != current_ws.owner_pubkey {
            return Err(Error::Integrity(
                "remove_writer: engine's signing key is not the container owner".into(),
            ));
        }

        // The owner is never removable.
        if member_pubkey == &current_ws.owner_pubkey {
            return Err(Error::Integrity(
                "remove_writer: refusing to remove the container owner".into(),
            ));
        }

        // Must currently be a member.
        if !current_ws.contains(member_pubkey) {
            return Err(Error::Integrity(
                "remove_writer: target is not a current member of the Writer-Set".into(),
            ));
        }

        // Re-key boundary: removal is valid ONLY when a rotate_root_key has
        // bumped key_epoch strictly past the current Writer-Set's key_epoch.
        // Without it, dropping a member would be a silent mid-epoch removal.
        if self.header.key_epoch <= current_ws.key_epoch {
            return Err(Error::Integrity(
                "remove_writer requires a re-key (key_epoch bump) first".into(),
            ));
        }

        // Build the successor set: drop the member from `writers`, ADD it to the
        // owner-signed `removed` tombstone (so its PAST records stay readable —
        // R4 union-read), and bind to the bumped key_epoch.
        let new_writers: Vec<[u8; 32]> = current_ws
            .writers
            .iter()
            .filter(|w| *w != member_pubkey)
            .copied()
            .collect();
        let mut new_removed = current_ws.removed.clone();
        // Removal epochs: the member's records signed under
        // an earlier key epoch stay acceptable.
        let mut new_removed_at = current_ws.removed_at.clone();
        if !new_removed.contains(member_pubkey) {
            new_removed.push(*member_pubkey);
            new_removed_at.push(self.header.key_epoch);
        }
        let next_ws = WriterSet {
            epoch: current_ws.epoch + 1,
            key_epoch: self.header.key_epoch,
            owner_pubkey: current_ws.owner_pubkey,
            container: self.own_container_id()?,
            before_v14: current_ws.before_v14,
            writers: new_writers,
            removed: new_removed,
            removed_at: new_removed_at,
        };

        self.commit_writer_set(next_ws, "remove_writer")
    }

    /// Remove MULTIPLE members from the Writer-Set in a SINGLE successor at the
    /// current `key_epoch` boundary (owner-only).
    ///
    /// This is the batched form of [`Self::remove_writer`].  Because a
    /// non-superset successor is valid only ONCE per `key_epoch` bump
    /// ([`crate::version::writerset::WriterSet::is_valid_successor_of`] rejects a
    /// second non-superset set at the SAME `key_epoch`), revoking more than one
    /// writer cannot be done by looping `remove_writer`.  Instead this builds ONE
    /// new Writer-Set = current `writers` minus ALL `members`, with every removed
    /// member appended to the owner-signed `removed` tombstone, sealed at
    /// `epoch = current.epoch + 1` and `key_epoch = header.key_epoch` (the
    /// just-rotated boundary), then persisted by a single header commit.
    ///
    /// A removed member's PAST records stay readable (`writers ∪ removed`) but
    /// its NEW writes/imports are rejected (gated on `writers` alone).
    ///
    /// # Errors
    ///
    /// - `Error::Integrity` if the engine holds no signing key, or the key is not
    ///   the container owner (owner-only).
    /// - `Error::Integrity` if any target is the owner, or is not currently a
    ///   member of the Writer-Set.
    /// - `Error::Integrity` if no re-key boundary exists yet
    ///   (`header.key_epoch <= current.key_epoch`) — no mid-epoch removal.
    /// - `Error::Integrity` if the container is not in `WriterSet` mode.
    ///
    /// An empty `members` slice is a no-op (`Ok(())`).
    pub fn remove_writers(&mut self, members: &[[u8; 32]]) -> Result<()> {
        use crate::version::writerset::WriterSet;

        if members.is_empty() {
            return Ok(());
        }

        let current_ws = self.writer_set.as_ref().ok_or_else(|| {
            Error::Integrity(
                "remove_writers: engine has no Writer-Set (not in WriterSet mode)".into(),
            )
        })?;

        let sk = self.signing_key.as_ref().ok_or_else(|| {
            Error::Integrity(
                "remove_writers: engine has no signing key (verify-only engine cannot remove writers)".into(),
            )
        })?;

        // Owner-only: the engine's public key must match the owner.
        let engine_pubkey = crate::crypto::sign::keypair_pubkey(sk);
        if engine_pubkey != current_ws.owner_pubkey {
            return Err(Error::Integrity(
                "remove_writers: engine's signing key is not the container owner".into(),
            ));
        }

        // Validate every target BEFORE mutating anything (all-or-nothing).
        for member in members {
            if member == &current_ws.owner_pubkey {
                return Err(Error::Integrity(
                    "remove_writers: refusing to remove the container owner".into(),
                ));
            }
            if !current_ws.contains(member) {
                return Err(Error::Integrity(
                    "remove_writers: target is not a current member of the Writer-Set".into(),
                ));
            }
        }

        // Re-key boundary: removal is valid ONLY when a rotate_root_key has
        // bumped key_epoch strictly past the current Writer-Set's key_epoch.
        if self.header.key_epoch <= current_ws.key_epoch {
            return Err(Error::Integrity(
                "remove_writers requires a re-key (key_epoch bump) first".into(),
            ));
        }

        // Build ONE successor set: drop ALL targets from `writers`, ADD each to the
        // owner-signed `removed` tombstone, bound to the bumped key_epoch.
        let new_writers: Vec<[u8; 32]> = current_ws
            .writers
            .iter()
            .filter(|w| !members.contains(w))
            .copied()
            .collect();
        let mut new_removed = current_ws.removed.clone();
        // Removal epochs, see `remove_writer`.
        let mut new_removed_at = current_ws.removed_at.clone();
        for member in members {
            if !new_removed.contains(member) {
                new_removed.push(*member);
                new_removed_at.push(self.header.key_epoch);
            }
        }
        let next_ws = WriterSet {
            epoch: current_ws.epoch + 1,
            key_epoch: self.header.key_epoch,
            owner_pubkey: current_ws.owner_pubkey,
            container: self.own_container_id()?,
            before_v14: current_ws.before_v14,
            writers: new_writers,
            removed: new_removed,
            removed_at: new_removed_at,
        };

        self.commit_writer_set(next_ws, "remove_writers")
    }

    /// Signs `next`, the successor of the loaded Writer-Set, with this engine's
    /// key (the owner's, checked by the caller) and commits it as the
    /// container's: the blob, its place and its epoch in the header.  `what`
    /// names the operation in errors.  A container before v14 is lifted before
    /// the first write.
    fn commit_writer_set(&mut self, next: crate::version::writerset::WriterSet, what: &str) -> Result<()> {
        // Add-only within a key epoch; without a member only at a re-key.
        if !self.writer_set.as_ref().is_some_and(|current| next.is_valid_successor_of(current)) {
            return Err(Error::Integrity(format!(
                "{what}: new Writer-Set is not a valid successor of the current set"
            )));
        }
        let sk = self
            .signing_key
            .as_ref()
            .ok_or_else(|| Error::Integrity(format!("{what}: engine has no signing key")))?;
        let blob = next.seal(sk);
        self.lift_before_header_commit(what)?;
        self.store_writer_set(next, &blob)
    }

    /// Stores the sealed Writer-Set `blob` of `ws` and commits the header that
    /// names it.
    fn store_writer_set(&mut self, ws: crate::version::writerset::WriterSet, blob: &[u8]) -> Result<()> {
        let loc = store_writerset_blob(&mut self.backend, &mut self.alloc, blob)?;
        let next_header = ContainerHeader {
            writer_set_epoch: ws.epoch,
            writer_set: Some(encode_blob_loc(loc.addr, blob.len() as u64)),
            commit_seq: self.header.commit_seq + 1,
            ..self.header.clone()
        };
        self.commit_header(next_header)?;
        self.writer_set = Some(ws);
        Ok(())
    }

    /// The id of this container ([`crate::crypto::integrity::container_id`]),
    /// which the Writer-Set, the records and the key grants signed for it
    /// name.  `None` in a container before v14 that has no integrity key.
    ///
    /// # Errors
    ///
    /// The error of `Self::integrity_key` for a ring of version 2 whose own
    /// field differs from the derived key.
    pub fn container_id(&self) -> Result<Option<ContainerId>> {
        Ok(self.known_integrity_key()?.map(|k| crate::crypto::integrity::container_id(&k)))
    }

    /// [`Self::container_id`]; without one the error of [`Self::integrity_key`].
    pub(super) fn own_container_id(&self) -> Result<ContainerId> {
        self.container_id()?.ok_or_else(no_integrity_key)
    }

    /// Makes the Writer-Set name its container when it does not: a set of the
    /// form before v14, in a container of rc.1 or rc.2.  The owner signs it
    /// anew with the same members, one epoch up; the other replicas take it as
    /// any later set.  Until then they take no change of the set, since a set
    /// that names no container is not taken from a peer.
    ///
    /// Every sync calls this.  `Ok(false)`, nothing written: in the other
    /// modes, when the set names its container, when this engine does not have
    /// the owner's key or is read-only, and in a container that has no
    /// integrity key.
    ///
    /// # Errors
    ///
    /// As [`Self::add_writer`] for the write; inside a write batch.
    pub fn bind_writer_set(&mut self) -> Result<bool> {
        self.ensure_writer_set_loaded()?;
        let Some(current) = self.writer_set.as_ref().filter(|ws| ws.container == NO_CONTAINER) else {
            return Ok(false);
        };
        let owner = self.signing_key.as_ref().is_some_and(|sk| crate::crypto::sign::keypair_pubkey(sk) == current.owner_pubkey);
        let Some(container) = self.container_id()?.filter(|_| owner && !self.read_only) else {
            return Ok(false);
        };
        let next = crate::version::writerset::WriterSet { epoch: current.epoch + 1, container, ..current.clone() };
        self.commit_writer_set(next, "bind_writer_set")?;
        Ok(true)
    }

    /// Re-seal the current Writer-Set at the (just bumped) `header.key_epoch`
    /// WITHOUT membership changes (a pure re-key).
    ///
    /// A pure re-key (`revoke` with an empty removal list — e.g. key hygiene or
    /// a suspected key leak WITHOUT kicking anyone) previously left the sealed
    /// Writer-Set blob at the OLD `key_epoch`: readers comparing
    /// `remote_ws.key_epoch > local` never took the re-key reconciliation path
    /// and their next sync failed with AEAD errors on the re-keyed records.
    /// The membership-removal path (`remove_writers`) bumps the blob's epoch —
    /// this is the same seal step for the no-removal case.
    ///
    /// No-op when the blob already carries the current `key_epoch`.
    fn reseal_writer_set_at_key_epoch(&mut self) -> Result<()> {
        use crate::version::writerset::WriterSet;
        let Some(current_ws) = self.writer_set.as_ref() else {
            return Ok(()); // not in WriterSet mode — nothing to reseal
        };
        if current_ws.key_epoch == self.header.key_epoch {
            return Ok(());
        }
        let sk = self.signing_key.as_ref().ok_or_else(|| {
            Error::Integrity(
                "reseal_writer_set: engine has no signing key (verify-only engine)".into(),
            )
        })?;
        // Owner-only, like every WS mutation.
        let engine_pubkey = crate::crypto::sign::keypair_pubkey(sk);
        if engine_pubkey != current_ws.owner_pubkey {
            return Err(Error::Integrity(
                "reseal_writer_set: engine's signing key is not the container owner".into(),
            ));
        }
        let next_ws = WriterSet {
            epoch: current_ws.epoch + 1,
            key_epoch: self.header.key_epoch,
            owner_pubkey: current_ws.owner_pubkey,
            container: self.own_container_id()?,
            before_v14: current_ws.before_v14,
            writers: current_ws.writers.clone(),
            removed: current_ws.removed.clone(),
            removed_at: current_ws.removed_at.clone(),
        };
        self.commit_writer_set(next_ws, "reseal_writer_set")
    }

    /// Orchestrated forward revocation (owner-only, D-12 / R2).
    ///
    /// Performs, in order:
    /// 1. [`Self::rotate_root_key`] — the full crash-safe re-encryption of the
    ///    whole container under `new_root_key`, bumping `key_epoch`.  After this
    ///    the engine's in-memory `root_key` IS the new key and the old key/grants
    ///    decrypt nothing currently on disk.
    /// 2. [`Self::remove_writers`] — drop `remove` from the Writer-Set in ONE
    ///    successor bound to the just-bumped `key_epoch` (skipped if `remove` is
    ///    empty).  Removed writers' future writes are rejected.
    /// 3. For each x25519 public key in `remaining_reader_x25519_pubs`, produce a
    ///    fresh [`Self::grant_read`] sealing the NEW `root_key`, signed by the
    ///    owner (grant v3).  The revoked reader is simply absent from this list
    ///    and gets no new grant.
    ///
    /// Returns `Vec<(grantee_x25519_pub, grant_blob)>` for the caller to upload
    /// (e.g. `put_key_grant`).  The new `root_key` itself NEVER leaves the client:
    /// each grant blob seals it asymmetrically to one grantee.
    ///
    /// Owner-only: the engine must be able to issue grants (its signing
    /// key is the owner key, [`Self::grant_signer_pubkey`]), checked before
    /// any mutation; `rotate_root_key` and `remove_writers` check again.  In
    /// mode Unsigned there is no owner key and no grant: `Err` before
    /// any mutation.
    ///
    /// # Errors
    ///
    /// - `Error::Integrity` if the engine is not the container owner, or
    ///   the container is in mode Unsigned
    ///   ([`crate::crypto::key_grant::NEED_OWNER_KEY`]).
    /// - Propagates any error from the rotate, the batched removal, or grant
    ///   production.  An error of the rotate leaves the container on the old
    ///   key; after an error of a later step it is on `new_root_key`
    ///   ([`Self::key_epoch`] tells them apart), and the removal and the
    ///   grants can be repeated on their own.
    pub fn revoke(
        &mut self,
        new_root_key: &[u8; 32],
        remaining_reader_x25519_pubs: &[[u8; 32]],
        remove: &[[u8; 32]],
    ) -> Result<Vec<([u8; 32], Vec<u8>)>> {
        // The grants of step 3 need the owner's key: refused before step 1
        // changes anything (mode Unsigned, a non-owner engine).
        self.grant_issuer_key()?;
        // Step 1: full crash-safe re-key (owner-only gate lives here).
        self.rotate_root_key(new_root_key)?;

        // Step 2: batched member removal at the just-bumped key_epoch boundary.
        // A PURE re-key (empty removal list) still must propagate the new
        // key_epoch through the sealed Writer-Set, or readers never take the
        // re-key reconciliation path.
        if remove.is_empty() {
            self.reseal_writer_set_at_key_epoch()?;
        } else {
            self.remove_writers(remove)?;
        }

        // Step 3: re-grant the NEW key to each remaining reader.
        let mut grants = Vec::with_capacity(remaining_reader_x25519_pubs.len());
        for grantee in remaining_reader_x25519_pubs {
            let blob = self.grant_read(grantee)?;
            grants.push((*grantee, blob));
        }
        Ok(grants)
    }

    /// Return the current verified Writer-Set, if any.
    pub fn current_writer_set(&self) -> Option<&crate::version::writerset::WriterSet> {
        self.writer_set.as_ref()
    }

    /// Return the raw sealed Writer-Set blob currently stored in this container.
    ///
    /// Reads the blob verbatim from the backend using the address+length in
    /// `header.writer_set`.  Returns `None` when:
    /// - The container is not in `WriterSet` mode.
    /// - No blob has been stored yet (`header.writer_set` is `None` or all-zero).
    /// - The backend read fails (e.g. I/O error).
    pub fn sealed_writer_set_blob(&self) -> Option<Vec<u8>> {
        use crate::container::header::SignMode;
        if self.header.sign_mode != SignMode::WriterSet {
            return None;
        }
        let ws_field = self.header.writer_set?;
        let (addr, len) = decode_blob_loc(ws_field);
        if addr == 0 || len == 0 {
            return None;
        }
        let mut blob = vec![0u8; len as usize];
        self.backend.read_at(addr, &mut blob).ok()?;
        Some(blob)
    }

    /// Attempt to adopt an incoming sealed Writer-Set blob.
    ///
    /// Verification steps (in order):
    /// 1. Parse and owner-sig-verify the blob via `WriterSet::open`.
    /// 2. Check that `owner_pubkey` matches `header.owner_pubkey` (foreign-owner guard).
    /// 3. Compare with the local set:
    ///    - Same epoch → already in sync; return `Ok(false)`.
    ///    - Remote is NOT a valid successor of local → rollback or an illegal
    ///      mid-epoch removal; return `Ok(false)`.
    ///    - Remote is the set of another container (the owner signs all of
    ///      them with one key), or names none → `Ok(false)`.
    ///    - Remote IS a valid successor → adopt.
    /// 4. Store the blob, update the header, update `self.writer_set`.
    ///
    /// A pulled NON-superset Writer-Set (a member removed) is
    /// adopted only when its `key_epoch` strictly exceeds the local set's — the
    /// relaxed `WriterSet::is_valid_successor_of` rule encodes exactly this.  A
    /// non-superset at the same-or-lower key_epoch is rejected (`Ok(false)`, no
    /// state change), so the set stays add-only within an epoch.
    ///
    /// Returns `Ok(true)` on adoption, `Ok(false)` on rejection (foreign owner
    /// or container, rollback, or epoch already matches), `Err` only on I/O or parse failure.
    pub fn adopt_writer_set(&mut self, blob: Vec<u8>) -> Result<bool> {
        use crate::container::header::SignMode;
        use crate::version::writerset::WriterSet;

        if self.header.sign_mode != SignMode::WriterSet {
            return Ok(false);
        }

        // Parse and verify the blob (WriterSet::open verifies the owner signature).
        let remote_ws = WriterSet::open(&blob)?;

        // Owner must match our header.
        if remote_ws.owner_pubkey != self.header.owner_pubkey {
            return Ok(false);
        }

        // Establish the local baseline to compare against. If the set is not loaded
        // in memory (e.g. the container was opened via `open_with_key`, which leaves
        // `writer_set = None`), load + verify it from disk against the CRC-covered
        // header anchor (epoch + owner). NEVER skip the comparison: a missing
        // in-memory set must NOT let an older owner-signed blob roll the epoch back
        // (the header.writer_set_epoch high-water mark is authoritative). If there is
        // genuinely no on-disk set (writer_set field unset), fail closed.
        let local_ws = match self.writer_set.as_ref() {
            Some(ws) => ws.clone(),
            None => load_and_verify_writerset(&self.backend, &self.header, Some(self.key_ring.container_id()))?,
        };
        if remote_ws.epoch == local_ws.epoch {
            // Already in sync (equal epoch never changes membership — same owner +
            // same epoch high-water mark).
            return Ok(false);
        }
        if !remote_ws.is_valid_successor_of(&local_ws) {
            // Rollback (epoch <= local), non-superset or a set that names no
            // container: reject, no state change.
            return Ok(false);
        }
        // The local set may name no container yet; the id is this replica's own.
        if remote_ws.container != self.own_container_id()? {
            return Ok(false);
        }

        // key_epoch cross-check (defense-in-depth): a pulled
        // removal Writer-Set legitimately LEADS the local header.key_epoch during
        // sync (the re-key may have been applied on the remote first), so we do
        // NOT bind it to header.key_epoch here — that would reject a valid
        // revocation pull. The bound IS enforced on the next `open` via
        // `load_and_verify_writerset` (`ws.key_epoch <= header.key_epoch`): once
        // the paired re-key has advanced the local header, an over-claiming
        // key_epoch is caught. Adoption itself is already gated by the owner
        // signature (`WriterSet::open`), owner match, and monotonic epoch +
        // key_epoch (`is_valid_successor_of`).

        // A container before v14 is lifted before the first write (v14).
        self.lift_before_header_commit("adopt_writer_set")?;
        self.store_writer_set(remote_ws, &blob)?;
        Ok(true)
    }

    /// Return the Ed25519 public key of the member that signed the head record
    /// for `path`.
    ///
    /// - Returns `Ok(None)` for `Unsigned` containers (no signature present).
    /// - Returns `Ok(Some(pubkey))` for `Signed` containers (the single writer)
    ///   or `WriterSet` containers (the member whose key verified the signature).
    /// - Returns `Err(Integrity)` if the record signature is missing or invalid.
    /// - Returns `Err(NotFound)` if `path` has no registered unit.
    pub fn record_signer(&self, path: &str) -> Result<Option<[u8; 32]>> {
        let rec = open_unit_record(&self.backend, self.head_record_addr(path)?, self.header.cipher, &self.root_key)?;
        // The signer is the member whose key verifies the signature over the
        // record's signed part.  That part is carried verbatim through
        // re-cipher, defrag and import, so this member is the author, and no
        // field names an author that a member could set to another one (W4
        // attribution-forgery).  Searched in `writers ∪ removed`: a removed
        // member's past record stays attributed to that member.
        verify_record_signature(&rec, self.header.sign_mode, &self.header.writer_pubkey, self.writer_set.as_ref(), self.key_ring.container_id())
    }
}
