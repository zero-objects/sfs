//! Owner-signed, epoched Writer-Set object (v14, tag `sfsu-wse2`).
//!
//! # Wire layout
//!
//! Lengths are those of [`WriterSet::signing_bytes`] and [`WriterSet::seal`];
//! integers are little-endian.  "Signed" says whether the field lies inside
//! the signing region (everything before the trailing signature).
//!
//! | Field | Length | Signed |
//! |---|---|---|
//! | tag `b"sfsu-wse2"` (domain separation) | 9 | yes |
//! | epoch (Writer-Set version counter) | 8 | yes |
//! | key_epoch (re-key boundary the set is bound to) | 8 | yes |
//! | owner_pubkey (Ed25519 verifying key, trust anchor) | 32 | yes |
//! | container (id of the container, [`crate::crypto::integrity::container_id`]) | 16 | yes |
//! | before_v14 (0 or 1) | 1 | yes |
//! | n (number of writers) | 4 | yes |
//! | writers | n x 32 | yes |
//! | r (number of removed keys) | 4 | yes |
//! | removed | r x 32 | yes |
//! | removed_at (content-key epoch from which `removed[i]` no longer writes; exactly one per removed key) | r x 8 | yes |
//! | owner signature (Ed25519 over the signing region) | 64 | no |
//!
//! The shortest blob (no writers, no removed keys) has 146 bytes.
//!
//! # One container
//!
//! An owner signs the sets of all its containers with one key.  `container`
//! says which one a set is for; a replica takes no other
//! ([`crate::Engine::adopt_writer_set`]).  A blob with the old tag names none
//! ([`NO_CONTAINER`]): it counts where it is stored and is never taken from a
//! peer.  The owner's next change of the set, or its next sync
//! ([`crate::Engine::bind_writer_set`]), writes one that does.
//!
//! [`WriterSet::seal`] appends a 64-byte Ed25519 signature over the signing
//! region and always writes this form.  [`WriterSet::open`] reads it, and
//! hands a blob with the old tag ([`crate::alt::writerset::TAG`]) to [`crate::alt::writerset::open`]
//! (read only; a blob without removal epochs opens with all of them 0).  The
//! lift to v14 does not touch the Writer-Set blob: an old blob stays until the
//! owner changes the set.
//!
//! # Epochs
//!
//! `write_epoch` of a record ([`Signed::V14`]) and `removed_at` of a removed
//! member count the same quantity: the content-key epoch (`header.key_epoch`).
//! `key_epoch` of the set is bound to it.  A member removal is valid only at a
//! strictly higher `key_epoch` (`revoke` rotates first), so
//! `removed_at[i]` is the first epoch from which records of `removed[i]` no
//! longer count.  `removed_at.len() == removed.len()` is an invariant:
//! [`WriterSet::seal`] asserts it and [`WriterSet::open`] refuses a blob that
//! breaks it with [`crate::Error::Integrity`].
//!
//! # Accepting a foreign record
//!
//! [`WriterSet::accepts`] is the single rule that decides whether a key counts
//! as signer of a record taken in from elsewhere (sync import).  It does not
//! verify signatures; the caller finds the member whose signature verifies over
//! the record's signed message and asks `accepts` for that key.  A signature that verifies but is not accepted makes the
//! record rejected, not invalid.
//!
//! - [`Signed::V14`]: `pk` is a current writer, or it is in `removed[i]` and
//!   `write_epoch < removed_at[i]`.  With `removed_at[i] == 0` (an old blob)
//!   nothing counts: the member was removed before any v14 record was written.
//! - [`Signed::Alt`]: `before_v14` is set and `pk` is in `writers ∪ removed`;
//!   `removed_at` is not consulted.  In a container made in v14 nothing counts:
//!   the form names no container, and its signature does not cover the content.
//!
//! `key_epoch` binds a Writer-Set to a content-key re-key boundary.
//! Member *removal* (a non-superset successor) is valid ONLY when
//! `key_epoch` strictly increases; at the same `key_epoch` the add-only superset
//! rule still holds.
//!
//! `removed` is the owner-signed tombstone of pubkeys ever dropped from
//! `writers`.  Reading an EXISTING on-disk record accepts a signature from
//! `writers ∪ removed` ([`WriterSet::is_authorized_reader`]): the record was
//! vetted when it was written.
//!
//! `open` parses the entire blob, bounds-checks `n` and `r` before allocating,
//! and verifies the signature against the embedded `owner_pubkey`.

use crate::crypto::integrity::{ContainerId, CONTAINER_ID_LEN, NO_CONTAINER};
use crate::crypto::{sign, verify, SigningKeyHandle};
use crate::unit::Signed;
use crate::{Error, Result};

// ── constants ─────────────────────────────────────────────────────────────────

/// Domain-separation tag of the v14 form.
pub const TAG: &[u8; 9] = b"sfsu-wse2";
pub(crate) const TAG_LEN: usize = 9;
pub(crate) const EPOCH_LEN: usize = 8;
pub(crate) const KEY_EPOCH_LEN: usize = 8;
pub(crate) const PUBKEY_LEN: usize = 32;
pub(crate) const N_LEN: usize = 4;
/// Length of the `r` (removed count) field — a `u32` little-endian count.
pub(crate) const R_LEN: usize = 4;
pub(crate) const SIG_LEN: usize = 64;
/// Length of one removal epoch.
const REMOVED_AT_LEN: usize = 8;

/// Length of `container` and `before_v14`.
const BINDING_LEN: usize = CONTAINER_ID_LEN + 1;
/// Minimum length of a sealed Writer-Set blob of the old form (empty writer
/// list, empty removed list); the v14 form has [`BINDING_LEN`] more.
///
/// tag(9) + epoch(8) + key_epoch(8) + owner_pubkey(32) + n(4) + r(4) + sig(64) = 129
pub(crate) const MIN_BLOB_LEN: usize =
    TAG_LEN + EPOCH_LEN + KEY_EPOCH_LEN + PUBKEY_LEN + N_LEN + R_LEN + SIG_LEN;

// ── public struct ─────────────────────────────────────────────────────────────

/// An owner-managed, epoched set of writer identities.
///
/// ADD-only within a content-key epoch: `writers` may only grow. The struct
/// itself is plain data; call [`seal`](WriterSet::seal) to produce the
/// canonical signed blob and [`open`](WriterSet::open) to verify and parse one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterSet {
    /// Monotonically increasing version counter; each owner edit increments it.
    pub epoch: u64,
    /// Content-key re-key boundary this Writer-Set is bound to.
    ///
    /// Monotonic (a high-water mark). A non-superset successor (member removal)
    /// is valid ONLY when this strictly increases relative to the previous set;
    /// at the same `key_epoch` the Writer-Set remains ADD-only.
    pub key_epoch: u64,
    /// Ed25519 public key of the container owner — the sole authority for
    /// producing new Writer-Set versions.  Embedded in the signed body so the
    /// blob is self-describing.
    pub owner_pubkey: [u8; 32],
    /// The container the set is for; [`NO_CONTAINER`] in a set of the form
    /// before v14.
    pub container: ContainerId,
    /// The container has records of the form before v14: it was lifted from
    /// v12 or v13.  Only then [`Self::accepts`] takes such a record in: it
    /// names no container, and its signature does not cover the content.
    pub before_v14: bool,
    /// Current set of authorized writer identities (Ed25519 public keys).
    pub writers: Vec<[u8; 32]>,
    /// Owner-signed tombstone: pubkeys ever removed from `writers`.  Reads of
    /// existing records accept them ([`Self::is_authorized_reader`]); records
    /// taken in from elsewhere are decided by [`Self::accepts`].
    pub removed: Vec<[u8; 32]>,
    /// `removed_at[i]` is the first content-key epoch from which records of
    /// `removed[i]` no longer count; parallel to `removed`.  0 for a
    /// member removed before the field existed.
    pub removed_at: Vec<u64>,
}

impl WriterSet {
    // ── canonical encoding ────────────────────────────────────────────────────

    /// Produce the canonical byte string that is signed (the signing region).
    ///
    /// Layout: `tag | epoch LE8 | key_epoch LE8 | owner_pubkey 32 |
    /// container 16 | before_v14 1 | n LE4 | writer₀ 32 … writerₙ₋₁ 32 | r LE4 | removed₀ 32 … removedᵣ₋₁ 32 |
    /// removed_at₀ LE8 … removed_atᵣ₋₁ LE8`
    ///
    /// # Panics
    ///
    /// When `removed_at.len() != removed.len()`.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let n = self.writers.len();
        let r = self.removed.len();
        assert_eq!(self.removed_at.len(), r, "removed_at is parallel to removed");
        let mut buf = Vec::with_capacity(
            TAG_LEN
                + EPOCH_LEN
                + KEY_EPOCH_LEN
                + PUBKEY_LEN
                + BINDING_LEN
                + N_LEN
                + n * PUBKEY_LEN
                + R_LEN
                + r * (PUBKEY_LEN + REMOVED_AT_LEN),
        );
        buf.extend_from_slice(TAG);
        buf.extend_from_slice(&self.epoch.to_le_bytes());
        buf.extend_from_slice(&self.key_epoch.to_le_bytes());
        buf.extend_from_slice(&self.owner_pubkey);
        buf.extend_from_slice(&self.container);
        buf.push(self.before_v14 as u8);
        buf.extend_from_slice(&(n as u32).to_le_bytes());
        for w in &self.writers {
            buf.extend_from_slice(w);
        }
        buf.extend_from_slice(&(r as u32).to_le_bytes());
        for w in &self.removed {
            buf.extend_from_slice(w);
        }
        for at in &self.removed_at {
            buf.extend_from_slice(&at.to_le_bytes());
        }
        buf
    }

    // ── seal / open ───────────────────────────────────────────────────────────

    /// Produce a sealed, owner-signed blob in the v14 form (tag `sfsu-wse2`).
    ///
    /// The blob is `signing_bytes() || owner_signature(64)`.
    ///
    /// # Panics
    ///
    /// When `removed_at.len() != removed.len()`, and when the set names no
    /// container.
    pub fn seal(&self, owner: &SigningKeyHandle) -> Vec<u8> {
        assert_ne!(self.container, NO_CONTAINER, "a Writer-Set v14 names its container");
        let sb = self.signing_bytes();
        let sig = sign(owner, &sb);
        let mut blob = sb;
        blob.extend_from_slice(&sig);
        blob
    }

    /// Parse and verify a sealed Writer-Set blob: the v14 form (`sfsu-wse2`),
    /// or the old form ([`crate::alt::writerset::TAG`]) through [`crate::alt::writerset::open`],
    /// whose removal epochs are 0 where the blob had none.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Integrity`] on a short blob, a wrong domain tag, a
    /// length that does not fit the declared counts, and a failing owner
    /// signature.
    pub fn open(blob: &[u8]) -> Result<WriterSet> {
        if blob.len() < MIN_BLOB_LEN {
            return Err(Error::Integrity(format!(
                "writer-set blob too short: {} < {}",
                blob.len(),
                MIN_BLOB_LEN
            )));
        }
        let tag = &blob[..TAG_LEN];
        if tag == TAG {
            open_v14(blob)
        } else if tag == crate::alt::writerset::TAG {
            crate::alt::writerset::open(blob)
        } else {
            Err(Error::Integrity("writer-set: wrong domain tag".into()))
        }
    }

    // ── membership / succession ───────────────────────────────────────────────

    /// Returns `true` iff `pubkey` is a CURRENT writer in this set.
    ///
    /// A NEW local write must be signed by a current member.  It deliberately
    /// does NOT consult `removed`.
    pub fn contains(&self, pubkey: &[u8; 32]) -> bool {
        self.writers.contains(pubkey)
    }

    /// Returns `true` iff `pubkey` was EVER authorized to write — i.e. is a
    /// current writer OR a removed (tombstoned) member: `writers ∪ removed`.
    ///
    /// This is the **read authenticity** gate: an EXISTING
    /// on-disk record signed by a member who was authorized *at the time it was
    /// written* must stay readable for everyone (incl. the owner) even after that
    /// member is removed.  Records taken in from elsewhere are decided by
    /// [`Self::accepts`].
    pub fn is_authorized_reader(&self, pubkey: &[u8; 32]) -> bool {
        self.writers.contains(pubkey) || self.removed.contains(pubkey)
    }

    /// Whether `pk`, whose signature over the record's signed part the caller
    /// has verified, counts as signer of the record `signed` taken in from
    /// elsewhere (see the module doc, "Accepting a foreign record").
    ///
    /// - [`Signed::V14`]: `pk` is a current writer, or in `removed[i]` with
    ///   `write_epoch < removed_at[i]`.  The removed member chooses the epoch
    ///   it signs: with an earlier one it can keep writing records that are
    ///   accepted.
    /// - [`Signed::Alt`]: `pk` is in `writers ∪ removed`, and the container has
    ///   records of that form ([`Self::before_v14`]).
    pub fn accepts(&self, pk: &[u8; 32], signed: &Signed) -> bool {
        if matches!(signed, Signed::Alt { .. }) && !self.before_v14 {
            return false;
        }
        if self.contains(pk) {
            return true;
        }
        match signed {
            Signed::Alt { .. } => self.removed.contains(pk),
            Signed::V14 { write_epoch, .. } => self
                .removed
                .iter()
                .zip(&self.removed_at)
                .any(|(m, at)| m == pk && write_epoch < at),
        }
    }

    /// Returns `true` iff `self` is a valid successor of `prev`:
    ///
    /// - `self.epoch > prev.epoch` (strictly monotonic Writer-Set version)
    /// - `self.owner_pubkey == prev.owner_pubkey` (same owner, no ownership transfer)
    /// - `self` names a container, the one `prev` names if it names one
    /// - `self.before_v14` if `prev.before_v14`
    /// - `self.key_epoch >= prev.key_epoch` (key_epoch is a monotonic high-water
    ///   mark; a rollback is never a valid successor)
    /// - `removed_at` is parallel to `removed`, names no epoch past
    ///   `self.key_epoch`, and moves no known (non-zero) removal epoch of
    ///   `prev` later (that would admit more of the removed member's records)
    /// - **either** every writer in `prev.writers` is also in `self.writers`
    ///   (add-only) **or** `self.key_epoch > prev.key_epoch`
    ///   (member removal is valid ONLY at a genuine re-key
    ///   boundary — a strict key_epoch increase).
    ///
    /// A non-superset successor at the SAME `key_epoch` is rejected:
    /// no member is removed silently within a key epoch.
    pub fn is_valid_successor_of(&self, prev: &WriterSet) -> bool {
        if self.epoch <= prev.epoch {
            return false;
        }
        if self.owner_pubkey != prev.owner_pubkey {
            return false;
        }
        // The set of another container, or one that names none.
        if self.container == NO_CONTAINER
            || (prev.container != NO_CONTAINER && self.container != prev.container)
        {
            return false;
        }
        // Records before v14 do not go away with a new set.
        if prev.before_v14 && !self.before_v14 {
            return false;
        }
        // key_epoch is monotonic: a successor must never roll it back.
        if self.key_epoch < prev.key_epoch {
            return false;
        }
        // Removal epochs: parallel, never past the set's key epoch,
        // and a known one is never moved later.
        if self.removed_at.len() != self.removed.len() {
            return false;
        }
        if self.removed_at.iter().any(|&e| e > self.key_epoch) {
            return false;
        }
        for (m, &before) in prev.removed.iter().zip(&prev.removed_at) {
            if before == 0 {
                continue;
            }
            if let Some(j) = self.removed.iter().position(|x| x == m) {
                if self.removed_at[j] > before {
                    return false;
                }
            }
        }
        let is_superset = prev.writers.iter().all(|w| self.contains(w));
        // Superset → always OK (add-only, any key_epoch ≥ prev).
        // Non-superset (member removal) → OK only with a strict key_epoch bump.
        is_superset || self.key_epoch > prev.key_epoch
    }
}

/// Parse and verify a blob in the v14 form (tag already checked, length at
/// least [`MIN_BLOB_LEN`]).  Bounds-checks `n` and `r` before allocating.
fn open_v14(blob: &[u8]) -> Result<WriterSet> {
    let u64_at = |at: usize| {
        u64::from_le_bytes(blob[at..at + 8].try_into().expect("slice is exactly 8 bytes"))
    };
    let u32_at = |at: usize| {
        u32::from_le_bytes(blob[at..at + 4].try_into().expect("slice is exactly 4 bytes")) as usize
    };
    let epoch = u64_at(TAG_LEN);
    let key_epoch = u64_at(TAG_LEN + EPOCH_LEN);
    let owner_start = TAG_LEN + EPOCH_LEN + KEY_EPOCH_LEN;
    let mut owner_pubkey = [0u8; 32];
    owner_pubkey.copy_from_slice(&blob[owner_start..owner_start + PUBKEY_LEN]);
    let container_start = owner_start + PUBKEY_LEN;
    let n_start = container_start + BINDING_LEN;
    if blob.len() < n_start + N_LEN + R_LEN + SIG_LEN {
        return Err(Error::Integrity("writer-set: too short for the v14 form".into()));
    }
    let mut container = NO_CONTAINER;
    container.copy_from_slice(&blob[container_start..n_start - 1]);
    if container == NO_CONTAINER {
        return Err(Error::Integrity("writer-set: names no container".into()));
    }
    let before_v14 = match blob[n_start - 1] {
        0 => false,
        1 => true,
        b => return Err(Error::Integrity(format!("writer-set: before_v14 is {b}, not 0 or 1"))),
    };
    let n = u32_at(n_start);
    let writers_start = n_start + N_LEN;
    let writers_end = n
        .checked_mul(PUBKEY_LEN)
        .and_then(|b| writers_start.checked_add(b))
        .ok_or_else(|| Error::Integrity("writer-set: writers region overflows usize".into()))?;
    let removed_start = writers_end
        .checked_add(R_LEN)
        .ok_or_else(|| Error::Integrity("writer-set: removed-count field overflows usize".into()))?;
    let min_len = removed_start
        .checked_add(SIG_LEN)
        .ok_or_else(|| Error::Integrity("writer-set: minimum length overflows usize".into()))?;
    if blob.len() < min_len {
        return Err(Error::Integrity(format!(
            "writer-set: blob too short for n={n} (need {min_len} bytes before removed-count, got {})",
            blob.len()
        )));
    }
    let r = u32_at(writers_end);
    let removed_end = r
        .checked_mul(PUBKEY_LEN)
        .and_then(|b| removed_start.checked_add(b))
        .ok_or_else(|| Error::Integrity("writer-set: removed region overflows usize".into()))?;
    let region_end = r
        .checked_mul(REMOVED_AT_LEN)
        .and_then(|b| removed_end.checked_add(b))
        .ok_or_else(|| Error::Integrity("writer-set: removal epochs overflow usize".into()))?;
    let expected = region_end
        .checked_add(SIG_LEN)
        .ok_or_else(|| Error::Integrity("writer-set: total length overflows usize".into()))?;
    if blob.len() != expected {
        return Err(Error::Integrity(format!(
            "writer-set: expected {expected} bytes for n={n}, r={r}, got {}",
            blob.len()
        )));
    }

    let keys = |from: usize, to: usize| -> Vec<[u8; 32]> {
        blob[from..to]
            .chunks_exact(PUBKEY_LEN)
            .map(|c| {
                let mut pk = [0u8; 32];
                pk.copy_from_slice(c);
                pk
            })
            .collect()
    };
    let writers = keys(writers_start, writers_end);
    let removed = keys(removed_start, removed_end);
    let removed_at: Vec<u64> = (0..r).map(|i| u64_at(removed_end + i * REMOVED_AT_LEN)).collect();

    let sig: &[u8; 64] = blob[region_end..].try_into().expect("slice is exactly 64 bytes");
    if !verify(&owner_pubkey, &blob[..region_end], sig) {
        return Err(Error::Integrity("writer-set: owner signature verification failed".into()));
    }
    Ok(WriterSet { epoch, key_epoch, owner_pubkey, container, before_v14, writers, removed, removed_at })
}

// ── tests ─────────────────────────────────────────────────────────────────────


#[cfg(test)]
mod tests {
    use super::*;
    use crate::Error;
    use crate::crypto::keypair_from_seed;

    fn owner_keypair() -> ([u8; 32], SigningKeyHandle) {
        keypair_from_seed(&[0x42u8; 32])
    }

    fn writer_pubkey(seed_byte: u8) -> [u8; 32] {
        keypair_from_seed(&[seed_byte; 32]).0
    }

    /// The container of a set does not change, and a container with records
    /// from before v14 keeps them.
    #[test]
    fn successor_keeps_container_and_before_v14() {
        let (owner_pubkey, _) = owner_keypair();
        let set = |epoch, container, before_v14| WriterSet {
            epoch,
            key_epoch: 0,
            owner_pubkey,
            container,
            before_v14,
            writers: vec![owner_pubkey],
            removed: vec![],
            removed_at: vec![],
        };
        const X: ContainerId = [1; 16];
        const Y: ContainerId = [2; 16];
        for (prev, next, valid) in [
            ((X, false), (X, false), true),
            ((X, false), (Y, false), false),
            ((X, false), (NO_CONTAINER, false), false),
            ((NO_CONTAINER, true), (X, true), true),
            ((NO_CONTAINER, true), (NO_CONTAINER, true), false),
            ((X, false), (X, true), true),
            ((X, true), (X, false), false),
        ] {
            let (p, n) = (set(1, prev.0, prev.1), set(2, next.0, next.1));
            assert_eq!(n.is_valid_successor_of(&p), valid, "{prev:?} -> {next:?}");
        }
    }

    // ── seal/open round-trip + signature verifies ─────────────────────────────

    #[test]
    fn seal_open_roundtrip() {
        let (owner_pk, owner_sk) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let writer_b = writer_pubkey(0x02);

        let ws = WriterSet {
            epoch: 0,
            key_epoch: 0,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a, writer_b], removed: vec![],
        removed_at: Vec::new(),
        };

        let blob = ws.seal(&owner_sk);
        let recovered = WriterSet::open(&blob).expect("open should succeed");

        assert_eq!(recovered.epoch, ws.epoch);
        assert_eq!(recovered.key_epoch, ws.key_epoch);
        assert_eq!(recovered.owner_pubkey, ws.owner_pubkey);
        assert_eq!(recovered.writers, ws.writers);
    }

    /// key_epoch is carried through seal/open verbatim and is covered by the
    /// owner signature (a non-zero key_epoch round-trips).
    #[test]
    fn seal_open_roundtrip_key_epoch() {
        let (owner_pk, owner_sk) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let ws = WriterSet {
            epoch: 4,
            key_epoch: 7,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a], removed: vec![],
        removed_at: Vec::new(),
        };
        let blob = ws.seal(&owner_sk);
        let recovered = WriterSet::open(&blob).expect("open should succeed");
        assert_eq!(recovered, ws);
        assert_eq!(recovered.key_epoch, 7);
    }

    #[test]
    fn seal_open_empty_writers() {
        let (owner_pk, owner_sk) = owner_keypair();
        let ws = WriterSet { epoch: 7, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![], removed: vec![], removed_at: Vec::new() };
        let blob = ws.seal(&owner_sk);
        let recovered = WriterSet::open(&blob).expect("open should succeed for empty writers");
        assert_eq!(recovered, ws);
    }

    // ── tampering the epoch, key_epoch or a writer byte → open() Err ──────────

    #[test]
    fn tamper_writer_byte_rejected() {
        let (owner_pk, owner_sk) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let ws =
            WriterSet { epoch: 0, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![writer_a], removed: vec![], removed_at: Vec::new() };
        let mut blob = ws.seal(&owner_sk);

        // First writer starts at TAG+EPOCH+KEY_EPOCH+OWNER_PK+N = 9+8+8+32+4 = 61.
        blob[61] ^= 0xFF;
        let result = WriterSet::open(&blob);
        assert!(result.is_err(), "tampered writer byte must be rejected");
        match result {
            Err(Error::Integrity(_)) => {}
            other => panic!("expected Integrity, got {:?}", other),
        }
    }

    #[test]
    fn tamper_epoch_rejected() {
        let (owner_pk, owner_sk) = owner_keypair();
        let ws = WriterSet { epoch: 5, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk], removed: vec![], removed_at: Vec::new() };
        let mut blob = ws.seal(&owner_sk);

        // Flip a byte in the epoch field (starts at TAG_LEN = 9)
        blob[9] ^= 0x01;
        let result = WriterSet::open(&blob);
        assert!(result.is_err(), "tampered epoch must be rejected");
    }

    /// Flipping a byte of the signed key_epoch field invalidates the owner
    /// signature → open() Err (the re-key binding is authenticated).
    #[test]
    fn tamper_key_epoch_rejected() {
        let (owner_pk, owner_sk) = owner_keypair();
        let ws = WriterSet { epoch: 5, key_epoch: 9, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk], removed: vec![], removed_at: Vec::new() };
        let mut blob = ws.seal(&owner_sk);

        // key_epoch field starts at TAG_LEN + EPOCH_LEN = 17.
        blob[17] ^= 0x01;
        let result = WriterSet::open(&blob);
        assert!(result.is_err(), "tampered key_epoch must be rejected");
    }

    // ── truncated blob and absurd n → Err, NO panic ─────────────────────────

    #[test]
    fn truncated_blob_rejected_no_panic() {
        let (owner_pk, owner_sk) = owner_keypair();
        let ws = WriterSet { epoch: 0, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk], removed: vec![], removed_at: Vec::new() };
        let full_blob = ws.seal(&owner_sk);

        // Try every prefix length from 0 to full_blob.len()-1
        for len in 0..full_blob.len() {
            let result = WriterSet::open(&full_blob[..len]);
            assert!(
                result.is_err(),
                "truncated blob of length {} should be rejected",
                len
            );
        }
    }

    #[test]
    fn absurd_n_rejected_no_panic() {
        // Craft a blob with a valid header but n = 0xFFFF_FFFF
        let (owner_pk, owner_sk) = owner_keypair();
        let ws_base = WriterSet { epoch: 0, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![], removed: vec![], removed_at: Vec::new() };
        let mut blob = ws_base.seal(&owner_sk);

        // Overwrite n (at offset TAG+EPOCH+KEY_EPOCH+OWNER = 9+8+8+32 = 57) with 0xFFFF_FFFF.
        blob[57..61].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        // The blob length is now inconsistent with this n — open() must reject without panic
        let result = WriterSet::open(&blob);
        assert!(result.is_err(), "blob with absurd n must be rejected");
    }

    // ── is_valid_successor_of (add-only within a key_epoch) ────────────────────

    #[test]
    fn successor_accepts_epoch_plus_one_superset() {
        let (owner_pk, owner_sk) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let writer_b = writer_pubkey(0x02);

        let prev =
            WriterSet { epoch: 0, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk, writer_a], removed: vec![], removed_at: Vec::new() };
        let next = WriterSet {
            epoch: 1,
            key_epoch: 0,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a, writer_b], removed: vec![],
        removed_at: Vec::new(),
        };

        // Seal both to ensure they're valid, then verify successor logic
        let _ = prev.seal(&owner_sk);
        let _ = next.seal(&owner_sk);

        assert!(next.is_valid_successor_of(&prev), "epoch+1 superset must be accepted");
    }

    #[test]
    fn successor_rejects_equal_epoch() {
        let (owner_pk, _) = owner_keypair();
        let prev = WriterSet { epoch: 3, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk], removed: vec![], removed_at: Vec::new() };
        let next = WriterSet { epoch: 3, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk], removed: vec![], removed_at: Vec::new() };
        assert!(!next.is_valid_successor_of(&prev), "equal epoch must be rejected");
    }

    #[test]
    fn successor_rejects_lower_epoch() {
        let (owner_pk, _) = owner_keypair();
        let prev = WriterSet { epoch: 5, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk], removed: vec![], removed_at: Vec::new() };
        let next = WriterSet { epoch: 4, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk], removed: vec![], removed_at: Vec::new() };
        assert!(!next.is_valid_successor_of(&prev), "lower epoch must be rejected");
    }

    /// A dropped writer at the SAME key_epoch is rejected
    /// (no silent mid-epoch removal).
    #[test]
    fn successor_rejects_dropped_writer_same_key_epoch() {
        let (owner_pk, _) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let writer_b = writer_pubkey(0x02);

        let prev = WriterSet {
            epoch: 0,
            key_epoch: 0,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a, writer_b], removed: vec![],
        removed_at: Vec::new(),
        };
        // next drops writer_a — not a superset, same key_epoch → rejected.
        let next =
            WriterSet { epoch: 1, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk, writer_b], removed: vec![], removed_at: Vec::new() };
        assert!(
            !next.is_valid_successor_of(&prev),
            "dropped writer at the same key_epoch must be rejected"
        );
    }

    /// A non-superset successor (member removal) IS valid when
    /// the key_epoch strictly increases (a genuine re-key boundary).
    #[test]
    fn successor_accepts_dropped_writer_with_key_epoch_bump() {
        let (owner_pk, _) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let writer_b = writer_pubkey(0x02);

        let prev = WriterSet {
            epoch: 0,
            key_epoch: 0,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a, writer_b], removed: vec![],
        removed_at: Vec::new(),
        };
        // next drops writer_a — not a superset — but bumps key_epoch → accepted.
        let next =
            WriterSet { epoch: 1, key_epoch: 1, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk, writer_b], removed: vec![], removed_at: Vec::new() };
        assert!(
            next.is_valid_successor_of(&prev),
            "non-superset successor must be accepted at a key_epoch bump"
        );
    }

    /// A superset at a bumped key_epoch is also a valid successor (re-key that
    /// happens to keep everyone).
    #[test]
    fn successor_accepts_superset_with_key_epoch_bump() {
        let (owner_pk, _) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let prev = WriterSet {
            epoch: 2,
            key_epoch: 1,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a], removed: vec![],
        removed_at: Vec::new(),
        };
        let next = WriterSet {
            epoch: 3,
            key_epoch: 2,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a], removed: vec![],
        removed_at: Vec::new(),
        };
        assert!(next.is_valid_successor_of(&prev));
    }

    /// key_epoch is monotonic: a successor that rolls key_epoch BACK is rejected
    /// even if it is otherwise a superset.
    #[test]
    fn successor_rejects_key_epoch_rollback() {
        let (owner_pk, _) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let prev = WriterSet {
            epoch: 2,
            key_epoch: 3,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a], removed: vec![],
        removed_at: Vec::new(),
        };
        let next = WriterSet {
            epoch: 3,
            key_epoch: 2, // rolled back
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a], removed: vec![],
        removed_at: Vec::new(),
        };
        assert!(
            !next.is_valid_successor_of(&prev),
            "a key_epoch rollback must be rejected (monotonic high-water mark)"
        );
    }

    #[test]
    fn successor_rejects_different_owner() {
        let (owner_pk, _) = owner_keypair();
        let (other_owner_pk, _) = keypair_from_seed(&[0x99u8; 32]);

        let prev = WriterSet { epoch: 0, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk], removed: vec![], removed_at: Vec::new() };
        let next = WriterSet {
            epoch: 1,
            key_epoch: 0,
            owner_pubkey: other_owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, other_owner_pk], removed: vec![],
        removed_at: Vec::new(),
        };
        assert!(!next.is_valid_successor_of(&prev), "different owner must be rejected");
    }

    // ── contains ─────────────────────────────────────────────────────────────

    #[test]
    fn contains_present_and_absent() {
        let (owner_pk, _) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let writer_b = writer_pubkey(0x02);

        let ws =
            WriterSet { epoch: 0, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk, writer_a], removed: vec![], removed_at: Vec::new() };
        assert!(ws.contains(&owner_pk));
        assert!(ws.contains(&writer_a));
        assert!(!ws.contains(&writer_b));
    }

    // ── wrong signature but correct structure ─────────────────────────────────

    #[test]
    fn wrong_owner_sig_rejected() {
        let (owner_pk, _) = owner_keypair();
        let (_, other_sk) = keypair_from_seed(&[0x77u8; 32]);

        let ws = WriterSet { epoch: 0, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![owner_pk], removed: vec![], removed_at: Vec::new() };
        // Seal with a *different* key — the embedded owner_pubkey won't match
        let blob = ws.seal(&other_sk);
        let result = WriterSet::open(&blob);
        assert!(
            result.is_err(),
            "blob signed by non-owner key must be rejected"
        );
    }

    // ── removed tombstone (R4 union-read) ─────────────────────────────────────

    /// A non-empty `removed` tombstone round-trips through seal/open and is
    /// covered by the owner signature.
    #[test]
    fn seal_open_roundtrip_removed_tombstone() {
        let (owner_pk, owner_sk) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let removed_b = writer_pubkey(0x02);
        let removed_c = writer_pubkey(0x03);
        let ws = WriterSet {
            epoch: 5,
            key_epoch: 2,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a],
            removed: vec![removed_b, removed_c],
            removed_at: vec![1, 2],
        };
        let blob = ws.seal(&owner_sk);
        let recovered = WriterSet::open(&blob).expect("open with removed tombstone");
        assert_eq!(recovered, ws);
        assert_eq!(recovered.removed, vec![removed_b, removed_c]);
    }

    /// `contains` = current writers only; `is_authorized_reader` = writers ∪ removed.
    #[test]
    fn is_authorized_reader_is_union_contains_is_current() {
        let (owner_pk, _) = owner_keypair();
        let writer_a = writer_pubkey(0x01);
        let removed_b = writer_pubkey(0x02);
        let stranger = writer_pubkey(0x09);
        let ws = WriterSet {
            epoch: 1,
            key_epoch: 1,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk, writer_a],
            removed: vec![removed_b],
            removed_at: vec![1],
        };
        // contains: current writers ONLY (the write/import accept gate).
        assert!(ws.contains(&owner_pk));
        assert!(ws.contains(&writer_a));
        assert!(!ws.contains(&removed_b), "a removed member is NOT a current writer");
        // is_authorized_reader: union (the existing-record read gate).
        assert!(ws.is_authorized_reader(&owner_pk));
        assert!(ws.is_authorized_reader(&writer_a));
        assert!(ws.is_authorized_reader(&removed_b), "a removed member stays a reader");
        assert!(!ws.is_authorized_reader(&stranger), "a never-authorized key is neither");
    }

    /// Tampering a byte of the signed `removed` tombstone invalidates the owner
    /// signature → open() Err (the tombstone is authenticated, not attacker-set).
    #[test]
    fn tamper_removed_tombstone_rejected() {
        let (owner_pk, owner_sk) = owner_keypair();
        let removed_b = writer_pubkey(0x02);
        let ws = WriterSet {
            epoch: 1,
            key_epoch: 1,
            owner_pubkey: owner_pk,
            container: [0xC0; 16],
            before_v14: false,
            writers: vec![owner_pk],
            removed: vec![removed_b],
            removed_at: vec![1],
        };
        let mut blob = ws.seal(&owner_sk);
        // The removed pubkey occupies the 32 bytes before the 8 of its removal
        // epoch and the 64-byte sig.
        let pos = blob.len() - SIG_LEN - REMOVED_AT_LEN - 1;
        blob[pos] ^= 0xFF;
        assert!(WriterSet::open(&blob).is_err(), "tampered tombstone must be rejected");
    }

    /// An absurd `r` (removed count) is rejected without panic (bounds-checked
    /// before allocation), mirroring the `absurd_n` guard.
    #[test]
    fn absurd_removed_count_rejected_no_panic() {
        let (owner_pk, owner_sk) = owner_keypair();
        let ws = WriterSet { epoch: 0, key_epoch: 0, owner_pubkey: owner_pk, container: [0xC0; 16], before_v14: false, writers: vec![], removed: vec![], removed_at: Vec::new() };
        let mut blob = ws.seal(&owner_sk);
        // r-field sits right after n (empty writers): tag9+epoch8+key8+owner32+n4 = 61.
        let r_off = TAG_LEN + EPOCH_LEN + KEY_EPOCH_LEN + PUBKEY_LEN + N_LEN;
        blob[r_off..r_off + R_LEN].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        assert!(WriterSet::open(&blob).is_err(), "blob with absurd r must be rejected");
    }
}
