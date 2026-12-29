//! The replicas of a container: host aliases (D-4) and the capabilities each has.

use super::*;

impl Engine {
    /// Set the local host alias for this replica.
    ///
    /// Must be called before any write if this replica has a non-zero alias.
    /// The default is `0` (a container with a single host).
    pub fn set_local_alias(&mut self, alias: crate::version::vector::HostAlias) {
        self.local_alias = alias;
    }

    /// Return the current local host alias.
    pub fn local_alias(&self) -> crate::version::vector::HostAlias {
        self.local_alias
    }

    /// Load the container's peer registry from the `.sfs/peers/<alias>` units.
    ///
    /// The unit **key is the alias** (decimal), the content is a
    /// [`PeerEntry`](crate::version::vector::PeerEntry) payload — so a
    /// concurrent double-assignment of one alias by two admitting replicas
    /// surfaces as the ordinary D-13 keyspace-uniqueness conflict (strain)
    /// instead of silently corrupting version vectors.  Units with
    /// non-numeric keys or undecodable payloads are reported as errors
    /// (fail-closed: a corrupt registry must not silently shrink).
    pub fn peer_registry(&self) -> Result<crate::version::vector::PeerRegistry> {
        use crate::version::vector::{PeerEntry, PeerRegistry};
        let mut entries = Vec::new();
        for path in self.list(".sfs/peers/")? {
            let Some(alias_str) = path.strip_prefix(".sfs/peers/") else {
                continue;
            };
            let alias: crate::version::vector::HostAlias =
                alias_str.parse().map_err(|_| {
                    Error::Integrity(format!("peer registry: non-numeric alias key {path:?}"))
                })?;
            let content = self.read(&path)?;
            entries.push(PeerEntry::decode(alias, &content)?);
        }
        Ok(PeerRegistry::from_entries(self.local_alias, entries))
    }

    /// Admit a peer: assign the next free alias to `peer_pubkey` and persist
    /// the registry unit — **the** moment of container admission (called by
    /// the grantor alongside sealing the peer's key grant).
    ///
    /// - Idempotent: an already-admitted pubkey returns its existing alias.
    /// - Bootstraps the grantor's own entry (`own_pubkey` at the CURRENT
    ///   `local_alias`) if absent, so the registry always contains its writer.
    /// - Fail-closed: if the grantor's alias slot is already owned by a
    ///   DIFFERENT identity, admission errors (misconfigured local alias).
    /// - Atomic: both units commit under one transaction.
    ///
    /// The new peer never writes before learning its alias: it pulls the
    /// registry via sync, then calls [`Engine::adopt_local_alias`].
    pub fn admit_peer(
        &mut self,
        own_pubkey: [u8; 32],
        peer_pubkey: [u8; 32],
    ) -> Result<crate::version::vector::HostAlias> {
        use crate::version::vector::PeerEntry;
        let reg = self.peer_registry()?;
        if let Some(alias) = reg.alias_of(&peer_pubkey) {
            return Ok(alias); // idempotent re-admission
        }
        // Fail-closed guard: our own alias slot must be ours (or free).
        let own_alias = self.local_alias;
        let own_path = format!(".sfs/peers/{own_alias}");
        let own_entry_missing = match reg
            .entries()
            .iter()
            .find(|e| e.alias == own_alias)
        {
            Some(e) if e.pubkey == own_pubkey => false,
            Some(_) => {
                return Err(Error::Integrity(format!(
                    "admit_peer: alias {own_alias} is registered to a different identity — \
                     local alias is misconfigured"
                )))
            }
            None => true,
        };
        // Assign after (virtually) reserving our own slot.
        let mut taken: Vec<crate::version::vector::HostAlias> =
            reg.entries().iter().map(|e| e.alias).collect();
        if own_entry_missing {
            taken.push(own_alias);
        }
        taken.sort_unstable();
        let mut peer_alias: crate::version::vector::HostAlias = 0;
        for a in taken {
            if a == peer_alias {
                peer_alias = peer_alias.saturating_add(1);
            } else if a > peer_alias {
                break;
            }
        }
        if peer_alias == crate::version::vector::IMPLICIT_ALIAS {
            return Err(Error::Integrity("admit_peer: no host alias left".into()));
        }
        let peer_path = format!(".sfs/peers/{peer_alias}");

        self.transaction(|e| {
            if own_entry_missing {
                e.create_unit(&own_path)?;
                e.write(
                    &own_path,
                    0,
                    &PeerEntry {
                        alias: own_alias,
                        pubkey: own_pubkey,
                        retired: false,
                    }
                    .encode(),
                )?;
            }
            e.create_unit(&peer_path)?;
            e.write(
                &peer_path,
                0,
                &PeerEntry {
                    alias: peer_alias,
                    pubkey: peer_pubkey,
                    retired: false,
                }
                .encode(),
            )?;
            Ok(())
        })?;
        Ok(peer_alias)
    }

    /// Adopt this replica's alias from the synced registry: look up
    /// `own_pubkey` in `.sfs/peers/` and set the local alias accordingly.
    ///
    /// Returns `Ok(None)` when this identity has not been admitted (yet) —
    /// the caller must not write in that case (alias 0 stays, which
    /// is only correct for the container creator).  Call after the first
    /// (pull) sync of a freshly provisioned replica, BEFORE its first write.
    pub fn adopt_local_alias(
        &mut self,
        own_pubkey: [u8; 32],
    ) -> Result<Option<crate::version::vector::HostAlias>> {
        let reg = self.peer_registry()?;
        match reg.alias_of(&own_pubkey) {
            Some(alias) => {
                self.set_local_alias(alias);
                Ok(Some(alias))
            }
            None => Ok(None),
        }
    }

    /// Retire a peer: tombstone its registry entry (`retired = true`).
    ///
    /// The alias stays reserved forever — historical VV dots keep their
    /// attribution and the alias is never recycled.  Errors if the pubkey is
    /// not in the registry.
    pub fn retire_peer(&mut self, peer_pubkey: [u8; 32]) -> Result<()> {
        use crate::version::vector::PeerEntry;
        let reg = self.peer_registry()?;
        let Some(alias) = reg.alias_of(&peer_pubkey) else {
            return Err(Error::NotFound(
                "retire_peer: identity not in the peer registry".into(),
            ));
        };
        let path = format!(".sfs/peers/{alias}");
        self.write(
            &path,
            0,
            &PeerEntry {
                alias,
                pubkey: peer_pubkey,
                retired: true,
            }
            .encode(),
        )
    }

    /// Override this peer's ranked capability set.
    ///
    /// After this call [`Self::ranked_caps`] returns `ranked` verbatim instead of
    /// running the `rank_capabilities` benchmark.  This exists so tests can force
    /// a deterministic negotiated suite; production code never calls it.
    pub fn set_ranked_caps_override(&mut self, ranked: Vec<crate::crypto::bench::RankedCap>) {
        self.ranked_caps_override = Some(ranked);
    }

    /// This peer's ranked capability set.
    ///
    /// Returns the override if one was set via [`Self::set_ranked_caps_override`];
    /// otherwise benchmarks the registered suite set
    /// (`[CIPHER_AES256_GCM, CIPHER_XTS_AES256, CIPHER_NONE]`) via
    /// [`crate::crypto::bench::rank_capabilities`].  There is no registry-list
    /// accessor, so the three known constants are the full supported set.
    pub fn ranked_caps(&self) -> Vec<crate::crypto::bench::RankedCap> {
        if let Some(over) = &self.ranked_caps_override {
            return over.clone();
        }
        // The capability ranking is a micro-BENCHMARK of the local
        // hardware — running it once per process is enough (hardware does not
        // change mid-run), but it used to run on EVERY call: every sync round
        // (negotiate + fetch_caps on the serving peer) paid a fresh benchmark,
        // dominating small-sync latency.  Cache process-wide; the override
        // above stays as the per-engine test seam.
        static RANKED: std::sync::OnceLock<Vec<crate::crypto::bench::RankedCap>> =
            std::sync::OnceLock::new();
        RANKED
            .get_or_init(|| {
                let supported = [
                    crate::crypto::CIPHER_AES256_GCM,
                    crate::crypto::CIPHER_XTS_AES256,
                    crate::crypto::CIPHER_NONE,
                ];
                crate::crypto::bench::rank_capabilities(&supported)
            })
            .clone()
    }
}
