//! Unit records: reading, checking, signing and writing them, and the chain of a
//! unit's states ([`PersistenceStore`]).

use super::*;

/// Thin MVCC resolver over the unit-record chain (D-16).
///
/// Stateless: every method takes the backend and a head-record address.  The
/// "store" *is* the on-disk unit-record chain; this type is just the read-side
/// resolver over it.
pub struct PersistenceStore;

impl PersistenceStore {
    /// Resolve `frag`'s **current** location (head record's `locations[frag]`).
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_current(
        b: &Backend,
        head_record_addr: BlockAddr,
        frag: FragIndex,
        cipher: CipherSuiteId,
        key: &[u8; 32],
        sign_mode: crate::container::header::SignMode,
        writer_pubkey: &[u8; 32],
        writer_set: Option<&crate::version::writerset::WriterSet>,
        container: &ContainerId,
    ) -> Result<Option<BlockLoc>> {
        let rec = read_unit_record(b, addr_or_err(head_record_addr)?, cipher, key, sign_mode, writer_pubkey, writer_set, container)?;
        let Some(sm) = &rec.streams[StreamKind::Content as usize] else {
            return Ok(None);
        };
        Ok(sm.frags.get(frag as usize).map(|f| f.loc))
    }

    /// The newest record in the chain from `head_record_addr` whose fragment
    /// `frag` has exactly `version` and a block (not a hole): its location,
    /// and the fragment's suite in that record.
    ///
    /// Not "the newest at or below a version": a hole (version 0) that a later
    /// `extend` put where `truncate` had dropped the fragment is below every
    /// version, and versions of different writers have no order in the chain.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve_exact_version(
        b: &Backend,
        head_record_addr: BlockAddr,
        frag: FragIndex,
        version: BlockVersion,
        cipher: CipherSuiteId,
        key: &[u8; 32],
        sign_mode: crate::container::header::SignMode,
        writer_pubkey: &[u8; 32],
        writer_set: Option<&crate::version::writerset::WriterSet>,
        container: &ContainerId,
    ) -> Result<Option<(BlockLoc, Option<CipherSuiteId>)>> {
        let mut addr = head_record_addr;
        loop {
            let rec = read_unit_record(b, addr, cipher, key, sign_mode, writer_pubkey, writer_set, container)?;
            if let Some(sm) = &rec.streams[StreamKind::Content as usize] {
                if let Some(f) = sm.frags.get(frag as usize).filter(|f| f.version == version) {
                    if !is_hole(f.loc) {
                        return Ok(Some((f.loc, Some(f.suite))));
                    }
                }
            }
            match rec.parent {
                Some(p) => addr = p,
                None => return Ok(None),
            }
        }
    }
}

/// Clears the pins of fragment `frag` and returns the commits that had one.
pub(super) fn unpin(sm: &mut StreamMeta, frag: usize) -> Vec<Uuid> {
    let mut commits = Vec::new();
    for pin in sm.pins.iter_mut().filter(|p| bitmap_get_bit(&p.bits, frag)) {
        bitmap_clear_bit(&mut pin.bits, frag);
        commits.push(pin.commit);
    }
    commits
}

fn addr_or_err(addr: BlockAddr) -> Result<BlockAddr> {
    if addr == 0 {
        return Err(Error::Integrity("unit record address is unset (0)".into()));
    }
    Ok(addr)
}

//
// Unit records are stored self-describing (record magic + CRC; v14
// `RECORD_MAGIC`, or a record before v14 kept in its layout, read through
// `UnitRecord::decode` with the container's `AltSuites`).  A record is
// written into one or more BASE_BLOCK-sized blocks allocated in CatalogHead
// (records are catalog-ish metadata, not bulk Live data).  The encoded length
// is recoverable from the record itself, but to read it back we always read
// whole BASE_BLOCK chunks and let `UnitRecord::decode` find its CRC-bounded end.
//
// For v3 containers (CIPHER_AES256_GCM) the unit record is encrypted at rest
// using the metadata-domain subkey K_m (derive_meta_key) and a random 12-byte
// nonce prepended in the block.  Layout on disk for GCM:
//   reclen:u32 LE | nonce:12 | ciphertext+tag (reclen bytes) | zero padding
// For CIPHER_NONE the layout is the historical plaintext form:
//   reclen:u32 LE | encoded UnitRecord bytes | zero padding
// where reclen is the plaintext encoded length.

/// Return the Writer-Set member whose key verifies `sig` over the signed part
/// `payload` in this `container` ([`signed_message`]), searched in current writers ∪ removed tombstone: the read gate of an
/// EXISTING on-disk record.  A record authored by a
/// member who was authorized at write time stays readable for everyone
/// (incl. the owner) after that member is removed.  Whether a record taken
/// in from elsewhere (import) counts is decided by
/// [`crate::version::writerset::WriterSet::accepts`] alone.
fn writerset_verifying_member(
    ws: &crate::version::writerset::WriterSet,
    payload: &[u8],
    container: &ContainerId,
    sig: &[u8; 64],
) -> Option<[u8; 32]> {
    let message = signed_message(payload, container);
    let verifies = |m: &[u8; 32]| crate::crypto::sign::verify(m, &message, sig);
    ws.writers.iter().chain(ws.removed.iter()).copied().find(|m| verifies(m))
}

/// The Writer-Set member whose signature `sig` over `payload` a record taken
/// in from elsewhere carries, when
/// [`crate::version::writerset::WriterSet::accepts`] lets it count as signer
/// (the single acceptance rule).  `Ok(None)`: no member's signature verifies,
/// or the member that signed is not accepted for this record; both leave the
/// record out and report it (`Error::RecordRejected`).
///
/// # Errors
///
/// [`Error::Integrity`] when a signed part v14 does not parse.
pub(super) fn writerset_accepting_member(
    ws: &crate::version::writerset::WriterSet,
    payload: &[u8],
    container: &ContainerId,
    sig: &[u8; 64],
) -> Result<Option<[u8; 32]>> {
    let Some(m) = writerset_verifying_member(ws, payload, container, sig) else {
        return Ok(None);
    };
    let signed = Signed::from_payload(payload, *sig)?;
    Ok(ws.accepts(&m, &signed).then_some(m))
}

/// Verify a unit record's Ed25519 signature and return the signer's public key.
///
/// Returns:
/// - `Ok(None)`          — Unsigned mode: no signature required.
/// - `Ok(Some(pubkey))`  — Signed or WriterSet mode: the verifying member's pubkey.
/// - `Err(Integrity)`    — signature missing, verification failed, or no member matched.
///
/// For WriterSet mode the `writer_set` argument must be `Some`; for Signed mode
/// the `writer_pubkey` (from the header) is used; for Unsigned both are ignored.
/// `container` is this container's id: a record signed for another one does not
/// verify, whoever signed it.
/// Fail-closed: in WriterSet mode, if no member in the set produces a valid
/// signature the function returns `Err(Integrity)`.  An existing record is
/// verified against `writers ∪ removed` ([`writerset_verifying_member`]).
pub(super) fn verify_record_signature(
    rec: &UnitRecord,
    sign_mode: crate::container::header::SignMode,
    writer_pubkey: &[u8; 32],
    writer_set: Option<&crate::version::writerset::WriterSet>,
    container: &ContainerId,
) -> Result<Option<[u8; 32]>> {
    use crate::container::header::SignMode;
    // `match` (not `if`) so a future SignMode variant is a compile error, not a
    // silent no-verify fall-through.
    match sign_mode {
        SignMode::Unsigned => Ok(None),
        SignMode::Signed => {
            let sig = rec.signature().ok_or_else(|| {
                Error::Integrity("unit record: signature missing in Signed container".into())
            })?;
            if !crate::crypto::sign::verify(writer_pubkey, &rec.signed_message(container), &sig) {
                return Err(Error::Integrity(
                    "unit record: signature verification failed".into(),
                ));
            }
            Ok(Some(*writer_pubkey))
        }
        // WriterSet mode: try each member of the set; accept the first that verifies.
        // Fail-closed: if no member verifies → Err(Integrity).
        SignMode::WriterSet => {
            let ws = writer_set.ok_or_else(|| {
                Error::Integrity(
                    "unit record: WriterSet verification requested but no Writer-Set loaded"
                        .into(),
                )
            })?;
            let sig = rec.signature().ok_or_else(|| {
                Error::Integrity(
                    "unit record: signature missing in WriterSet container".into(),
                )
            })?;
            match writerset_verifying_member(ws, &rec.signing_payload(), container, &sig) {
                Some(member) => Ok(Some(member)),
                None => Err(Error::Integrity(
                    "unit record: no authorized writer signature (WriterSet fail-closed)".into(),
                )),
            }
        }
    }
}

/// Read, decode and verify a unit record stored at `addr`.
///
/// `cipher` and `key` are the container's cipher suite ID and encryption key.
/// For `CIPHER_AES256_GCM` the block is decrypted (GCM layout).
/// For `CIPHER_NONE` (and any other id) the block is read as plaintext.
///
/// `container` is this container's id, part of what a signature covers.
///
/// In `WriterSet` mode `writer_set` must be `Some`; the signature is verified
/// against every member in the set (fail-closed).  In `Signed` mode only
/// `writer_pubkey` is used; in `Unsigned` mode both are ignored.  An existing
/// record is verified against `writers ∪ removed`, so a removed member's past
/// records stay readable.
#[allow(clippy::too_many_arguments)]
pub(super) fn read_unit_record(
    b: &Backend,
    addr: BlockAddr,
    cipher: CipherSuiteId,
    key: &[u8; 32],
    sign_mode: crate::container::header::SignMode,
    writer_pubkey: &[u8; 32],
    writer_set: Option<&crate::version::writerset::WriterSet>,
    container: &ContainerId,
) -> Result<UnitRecord> {
    let rec = open_unit_record(b, addr, cipher, key)?;
    verify_record_signature(&rec, sign_mode, writer_pubkey, writer_set, container)?;
    Ok(rec)
}

/// The record at `addr` in either form, its signature not verified
/// ([`read_unit_record`]).
pub(super) fn open_unit_record(b: &Backend, addr: BlockAddr, cipher: CipherSuiteId, key: &[u8; 32]) -> Result<UnitRecord> {
    use crate::crypto::{derive_meta_key, AeadAes256Gcm};

    let mut len_buf = [0u8; 4];
    b.read_at(addr, &mut len_buf)?;
    let reclen = u32::from_le_bytes(len_buf) as usize;

    if cipher == CIPHER_AES256_GCM {
        // v3 GCM layout: reclen:u32 | nonce:12 | ct||tag (reclen bytes) | pad
        // reclen = ct+tag length (does NOT include the nonce).
        // Bound by the bytes actually read (the block padding behind a record
        // written by the mutable write path is never read).  Sealed archives
        // (crate::archive) store records back to back without padding.
        if addr.checked_add((4 + 12 + reclen) as u64).is_none_or(|end| end > b.len()) {
            return Err(Error::Integrity(
                "unit record (GCM) length exceeds container".into(),
            ));
        }
        let mut nonce = [0u8; 12];
        b.read_at(addr + 4, &mut nonce)?;
        let mut ct = vec![0u8; reclen];
        b.read_at(addr + 16, &mut ct)?;
        // AAD: addr(8 LE) || kind_marker(1 = unit record)
        let mut aad = [0u8; 9];
        aad[..8].copy_from_slice(&addr.to_le_bytes());
        aad[8] = 0x01u8;
        let meta_key = derive_meta_key(key);
        let encoded = AeadAes256Gcm::open_with_nonce(&meta_key, &nonce, &aad, &ct)?;
        UnitRecord::decode(&encoded, alt_suites(cipher))
    } else {
        // NONE / plaintext layout: reclen:u32 | encoded_record | pad
        let footprint = round_up_block((4 + reclen) as u64);
        if addr + footprint > b.len() {
            return Err(Error::Integrity(
                "unit record length exceeds container".into(),
            ));
        }
        let mut buf = vec![0u8; reclen];
        b.read_at(addr + 4, &mut buf)?;
        UnitRecord::decode(&buf, alt_suites(cipher))
    }
}

/// The suites of the fragments of a record before v14 that the record does
/// not name ([`AltSuites`], R16a), from the container's fixed metadata suite
/// `header.cipher`: Content falls back to it, Meta blocks are sealed with
/// AES-256-GCM exactly when it is [`CIPHER_AES256_GCM`]
/// (`Engine::meta_seal_active`).
pub fn alt_suites(header_cipher: CipherSuiteId) -> AltSuites {
    AltSuites {
        content: header_cipher,
        meta: meta_suite_for(header_cipher),
    }
}

/// The suite of every Meta fragment in a container whose metadata suite is
/// `header_cipher`: [`CIPHER_AES256_GCM`] when Meta blocks are sealed
/// (`nonce ‖ ct ‖ tag` in the block), else [`CIPHER_NONE`]; the tag is empty.
pub(super) fn meta_suite_for(header_cipher: CipherSuiteId) -> CipherSuiteId {
    if header_cipher == CIPHER_AES256_GCM {
        CIPHER_AES256_GCM
    } else {
        CIPHER_NONE
    }
}

/// The suite a new content block of a fragment under `suite` is sealed with
/// ([`write_suite`]: GCM goes to "tag in the record"), its cipher, and the
/// length of the tag it keeps in the record ([`record_tag_len`]).
pub(super) fn write_cipher(suite: CipherSuiteId) -> Result<(CipherSuiteId, Box<dyn crate::crypto::CipherSuite>, usize)> {
    let id = write_suite(suite);
    let cipher = cipher_of(id)?;
    Ok((id, cipher, tag_len_of(id)?))
}

/// The cipher of `suite`; `Err(Crypto)` for an unknown suite.
pub(super) fn cipher_of(suite: CipherSuiteId) -> Result<Box<dyn crate::crypto::CipherSuite>> {
    CipherRegistry::get(suite).ok_or_else(|| Error::Crypto(format!("unknown content cipher suite id {suite}")))
}

/// The length of the tag a fragment under `suite` keeps in the record;
/// `Err(Crypto)` for an unknown suite.
pub(super) fn tag_len_of(suite: CipherSuiteId) -> Result<usize> {
    record_tag_len(suite).ok_or_else(|| Error::Crypto(format!("unknown content cipher suite id {suite}")))
}

/// For a path that keeps the record's signature
/// ([`RecordSignIntent::Preserve`]) but changed signed fields of `rec`
/// (versions, vv, geometry, NoSQL head, binding): the signed part takes the
/// v14 form with the key epoch of the write.  A signature it carried no
/// longer covers it, so `write_unit_record` refuses the record in a signed
/// container, as before v14, where the carried signature did not verify
/// either; an unsigned container gets the v14 form without a signature
/// (an old signed part would disagree with the fields).
pub(super) fn signed_fields_changed(rec: &mut UnitRecord, key_epoch: u64) {
    let signature = match &rec.signed {
        Signed::V14 { signature, .. } => *signature,
        Signed::Alt { .. } => None,
    };
    rec.signed = Signed::V14 { write_epoch: key_epoch, signature };
}

/// Return the on-disk byte size of a unit record block at `addr` (before rounding).
///
/// Used by `rebuild_allocator` and `defrag_inner` to compute the footprint of a
/// record without decrypting it — avoids a redundant decrypt just for size.
pub(crate) fn unit_record_raw_size(
    b: &Backend,
    addr: BlockAddr,
    cipher: CipherSuiteId,
) -> Result<u64> {
    let mut len_buf = [0u8; 4];
    b.read_at(addr, &mut len_buf)?;
    let reclen = u32::from_le_bytes(len_buf) as u64;
    if cipher == CIPHER_AES256_GCM {
        // 4 reclen prefix + 12 nonce + reclen ct+tag
        Ok(4 + 12 + reclen)
    } else {
        // 4 reclen prefix + reclen plaintext
        Ok(4 + reclen)
    }
}

/// Sign-intent for [`write_unit_record`] — distinguishes a NEW logical write from
/// a pure at-rest rewrite that must preserve the original author's signature.
///
/// This is the structural fix for the W4 attribution-forgery defect: re-cipher,
/// defrag, and import must NOT re-sign with the re-cipherer's / importer's key
/// (that would silently re-attribute the write).  Because `signing_payload()`
/// excludes all at-rest / replica-local fields, the original signature stays valid
/// across these operations and can be carried verbatim.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RecordSignIntent {
    /// A NEW logical write: `signing_payload()` is newly produced and must be
    /// signed with the engine's key (WriterSet: the key must be a current member).
    Fresh,
    /// A pure AT-REST rewrite (re-cipher / defrag) or an imported record that
    /// already carries its author's signature: keep `rec.signature` verbatim.
    /// In a signed container the signature MUST be present and valid (fail-closed);
    /// the engine's own signing key is NOT required (a re-cipherer / importer need
    /// not be the author).
    Preserve,
}

/// The key a new record of a signed container is signed with: the one rule
/// for "may this replica write a record of its own" ([`write_unit_record`]
/// with [`RecordSignIntent::Fresh`], [`Engine::can_sign_fresh`]).  Signed
/// mode: any signing key; WriterSet mode: the key of a member of the loaded
/// Writer-Set.
///
/// # Errors
///
/// [`Error::Integrity`] when there is none, and in Unsigned mode (its
/// records have no signature).
pub(super) fn fresh_signer<'k>(
    sign_mode: crate::container::header::SignMode,
    signing_key: Option<&'k crate::crypto::sign::SigningKeyHandle>,
    writer_set: Option<&crate::version::writerset::WriterSet>,
) -> Result<&'k crate::crypto::sign::SigningKeyHandle> {
    use crate::container::header::SignMode;
    match sign_mode {
        SignMode::Unsigned => Err(Error::Integrity("write_unit_record: an Unsigned container signs no record".into())),
        SignMode::Signed => signing_key.ok_or_else(|| {
            Error::Integrity(
                "write_unit_record: container is Signed but no signing key present (verify-only engine cannot write)".into(),
            )
        }),
        SignMode::WriterSet => {
            let sk = signing_key.ok_or_else(|| {
                Error::Integrity(
                    "write_unit_record: container is WriterSet but no signing key present (verify-only engine cannot write)".into(),
                )
            })?;
            let ws = writer_set.ok_or_else(|| {
                Error::Integrity("write_unit_record: WriterSet mode but no Writer-Set loaded".into())
            })?;
            if !ws.contains(&crate::crypto::sign::keypair_pubkey(sk)) {
                return Err(Error::Integrity(
                    "write_unit_record: signing key is not a member of the Writer-Set (non-member write rejected)".into(),
                ));
            }
            Ok(sk)
        }
    }
}

impl Engine {
    /// Writes `rec` under the keys of this container ([`write_unit_record`]).
    pub(super) fn write_record(&mut self, rec: &UnitRecord, intent: RecordSignIntent) -> Result<BlockAddr> {
        write_unit_record(
            &mut self.backend,
            &mut self.alloc,
            rec,
            self.header.cipher,
            &self.root_key,
            self.header.sign_mode,
            self.header.key_epoch,
            self.signing_key.as_ref(),
            self.writer_set.as_ref(),
            &self.header.writer_pubkey,
            self.key_ring.container_id(),
            intent,
        )
    }
}

/// Allocate a CatalogHead block run and write a length-prefixed unit record.
///
/// For `CIPHER_AES256_GCM` the record is encrypted with the metadata-domain
/// subkey (K_m = derive_meta_key(key)) and a fresh random 12-byte nonce.
/// For `CIPHER_NONE` the record is written as plaintext.
///
/// With [`RecordSignIntent::Fresh`] the record gets the signed part in the
/// v14 form, `Signed::V14 { write_epoch: key_epoch, .. }` (the write
/// changed signed fields), in every mode; in `WriterSet`/`Signed` mode the
/// signing identity is checked (membership, fail-closed) and the signed part
/// is signed before writing.  With [`RecordSignIntent::Preserve`] the
/// record's signed part (either form) and its signature are kept verbatim
/// (and defensively re-verified) — never re-signed.
///
/// In every mode the record to write must satisfy what
/// [`UnitRecord::decode`] checks ([`UnitRecord::check_invariants`]):
/// an old signed part ([`Signed::Alt`]) is stored, not recomputed, so the
/// signature check above does not show whether the record's fields still
/// agree with it.  `Err(Integrity)` otherwise, nothing written.
///
/// Returns the block address of the record (suitable for `IdCatalog`).
#[allow(clippy::too_many_arguments)]
pub(super) fn write_unit_record(
    b: &mut Backend,
    a: &mut Allocator,
    rec: &UnitRecord,
    cipher: CipherSuiteId,
    key: &[u8; 32],
    sign_mode: crate::container::header::SignMode,
    key_epoch: u64,
    signing_key: Option<&crate::crypto::sign::SigningKeyHandle>,
    writer_set: Option<&crate::version::writerset::WriterSet>,
    writer_pubkey: &[u8; 32],
    container: &ContainerId,
    intent: RecordSignIntent,
) -> Result<BlockAddr> {
    use crate::container::header::SignMode;
    use crate::crypto::{derive_meta_key, AeadAes256Gcm};

    // Sign the record if in Signed or WriterSet mode. `match` so a future SignMode
    // variant is a compile error rather than a silent unsigned-write fall-through.
    let mut rec_owned = rec.clone();
    match (sign_mode, intent) {
        // A new logical write in an unsigned container: the v14 form without
        // a signature.
        (SignMode::Unsigned, RecordSignIntent::Fresh) => {
            rec_owned.signed = Signed::V14 { write_epoch: key_epoch, signature: None };
        }
        // Unsigned mode never carries a signature; Preserve keeps the form.
        (SignMode::Unsigned, RecordSignIntent::Preserve) => {}

        // ── Fresh: a new logical write → sign signing_payload with the engine
        // key, when it may sign ([`fresh_signer`], fail-closed) ──
        (SignMode::Signed | SignMode::WriterSet, RecordSignIntent::Fresh) => {
            let sk = fresh_signer(sign_mode, signing_key, writer_set)?;
            // The key epoch of the write goes into the signed part: a later removal leaves the records signed before it valid.
            rec_owned.signed = Signed::V14 { write_epoch: key_epoch, signature: None };
            let sig = crate::crypto::sign::sign(sk, &rec_owned.signed_message(container));
            rec_owned.signed = Signed::V14 { write_epoch: key_epoch, signature: Some(sig) };
        }

        // Fail-closed: a signed container must never get an unsigned record, and the
        // preserved signature is defensively re-verified so "preserve" is provably
        // sound (the carried signature genuinely attests this record's
        // signing_payload).
        (SignMode::Signed, RecordSignIntent::Preserve) => {
            let sig = rec.signature().ok_or_else(|| {
                Error::Integrity(
                    "write_unit_record: Preserve in Signed container but record has no signature (fail-closed)".into(),
                )
            })?;
            if !crate::crypto::sign::verify(writer_pubkey, &rec.signed_message(container), &sig) {
                return Err(Error::Integrity(
                    "write_unit_record: Preserve signature does not verify under writer_pubkey (fail-closed)".into(),
                ));
            }
        }
        (SignMode::WriterSet, RecordSignIntent::Preserve) => {
            let sig = rec.signature().ok_or_else(|| {
                Error::Integrity(
                    "write_unit_record: Preserve in WriterSet container but record has no signature (fail-closed)".into(),
                )
            })?;
            let ws = writer_set.ok_or_else(|| {
                Error::Integrity(
                    "write_unit_record: WriterSet mode but no Writer-Set loaded".into(),
                )
            })?;
            // Preserve re-writes an EXISTING, already-vetted record verbatim
            // (recipher / defrag / import re-write of the existing head); it does
            // NOT accept new content — the content was admitted earlier by the
            // current-only Fresh-sign gate or the import-accept gate (current
            // writers, or removed ones that signed before their removal).
            // So verify the carried signature against `writers ∪ removed`: a record
            // authored by a now-removed member must survive a recipher/defrag
            // after removal. This is NOT a write hole — a removed member can
            // never get NEW content to this point (Fresh signs with current
            // writers only; the import-accept gate is `WriterSet::accepts`, which
            // admits a removed member's record only by its form and write epoch).
            if writerset_verifying_member(ws, &rec.signing_payload(), container, &sig).is_none() {
                return Err(Error::Integrity(
                    "write_unit_record: Preserve signature not verified by any Writer-Set member or removed-tombstone key (fail-closed)".into(),
                ));
            }
        }
    }
    rec_owned.written = a.number_record();
    let rec = &rec_owned;

    // A record `decode` would refuse is refused here, in every mode —
    // above all an Altrecord whose fields no longer agree with its stored
    // old payload (the signature check covers only the payload).
    rec.check_invariants("write_unit_record")?;
    let encoded = rec.encode();

    if cipher == CIPHER_AES256_GCM {
        // GCM path: reclen:u32 | nonce:12 | ct||tag (reclen = ct+tag length)
        let ct_len = encoded.len() + 16; // plaintext + 16-byte GCM tag
        let total = 4 + 12 + ct_len;

        // Allocate first so we know the addr (used as AAD).
        let loc = a.alloc_aligned(b, total as u32, Region::CatalogHead)?;
        let addr = loc.addr;

        // Generate a fresh random nonce.
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).expect("OS entropy unavailable");

        // AAD: addr(8 LE) || kind_marker(1 = unit record)
        let mut aad = [0u8; 9];
        aad[..8].copy_from_slice(&addr.to_le_bytes());
        aad[8] = 0x01u8;

        let meta_key = derive_meta_key(key);
        let ct = AeadAes256Gcm::seal_with_nonce(&meta_key, &nonce, &aad, &encoded);
        debug_assert_eq!(ct.len(), ct_len);

        let mut block = vec![0u8; round_up_block(total as u64) as usize];
        // reclen = ct+tag length (does NOT include the nonce)
        block[..4].copy_from_slice(&(ct_len as u32).to_le_bytes());
        block[4..16].copy_from_slice(&nonce);
        block[16..16 + ct_len].copy_from_slice(&ct);
        b.write_at(addr, &block)?;
        Ok(addr)
    } else {
        // NONE (and XTS treated as NONE for metadata): plaintext layout
        let total = 4 + encoded.len();
        let loc = a.alloc_aligned(b, total as u32, Region::CatalogHead)?;
        let mut block = vec![0u8; round_up_block(total as u64) as usize];
        block[..4].copy_from_slice(&(encoded.len() as u32).to_le_bytes());
        block[4..4 + encoded.len()].copy_from_slice(&encoded);
        b.write_at(loc.addr, &block)?;
        Ok(loc.addr)
    }
}

/// Round `n` up to the next multiple of `BASE_BLOCK` (min one block for n > 0).
pub(super) fn round_up_block(n: u64) -> u64 {
    let b = BASE_BLOCK as u64;
    if n == 0 {
        return b;
    }
    (n + b - 1) & !(b - 1)
}

/// One decoded head record kept in the [`RecordCache`].
struct RecordCacheEntry {
    /// The head-record address this decode came from (validity token).
    addr: u64,
    /// The decoded record, shared so cache hits are a refcount bump, not a copy.
    rec: std::sync::Arc<crate::unit::UnitRecord>,
    /// Monotonic tick of last use (for LRU eviction).
    last: u64,
}

/// Bounded LRU cache of decoded head `UnitRecord`s, keyed by unit uuid.
///
/// `read_at` decodes the head record — which materialises **every** fragment
/// location — on every call.  A large file read in small (e.g. 128 KiB) chunks
/// therefore redoes the same O(fragments) decode hundreds of times; measured at
/// ~52 µs/op on a 100 MiB file, ~95% of the per-op cost and the reason sfs reads
/// trail a plain ext4-via-FUSE mount.  Caching the decoded record collapses the
/// repeat decodes into one (~2.5× read throughput).
///
/// # Correctness
///
/// [`RecordCache::get`] returns an entry **only if it still sits at the current
/// head address** — every append-only write bumps that address, so any head
/// move is a miss that re-decodes.  The one case address-validation alone would
/// miss is ABA: a freed record address later reused for the *same* uuid.  Normal
/// writes never free a committed record (the superseded record stays in the
/// parent chain), so that can only happen via a structural op (defrag /
/// eviction / recipher) — each of which commits through `publish()`, and
/// `publish()` clears the whole cache.  Together: no stale record is ever
/// returned.
pub(super) struct RecordCache {
    cap: usize,
    tick: u64,
    map: HashMap<[u8; 16], RecordCacheEntry>,
}

impl RecordCache {
    pub(super) fn new(cap: usize) -> Self {
        RecordCache { cap, tick: 0, map: HashMap::new() }
    }

    /// Return the cached record for `uuid` iff it is still at `addr`.
    pub(super) fn get(&mut self, uuid: &[u8; 16], addr: u64) -> Option<std::sync::Arc<crate::unit::UnitRecord>> {
        self.tick += 1;
        let e = self.map.get_mut(uuid)?;
        if e.addr != addr {
            return None; // head moved → stale → miss (caller re-decodes)
        }
        e.last = self.tick;
        Some(e.rec.clone())
    }

    /// Insert (or refresh) the decoded record for `uuid` at `addr`, evicting the
    /// least-recently-used entry first when at capacity.
    pub(super) fn put(&mut self, uuid: [u8; 16], addr: u64, rec: std::sync::Arc<crate::unit::UnitRecord>) {
        if self.cap == 0 {
            return;
        }
        self.tick += 1;
        if self.map.len() >= self.cap && !self.map.contains_key(&uuid) {
            if let Some(lru) = self.map.iter().min_by_key(|(_, e)| e.last).map(|(k, _)| *k) {
                self.map.remove(&lru);
            }
        }
        self.map.insert(uuid, RecordCacheEntry { addr, rec, last: self.tick });
    }

    /// Drop all entries (called on every real `publish()` — see the type doc).
    pub(super) fn clear(&mut self) {
        self.map.clear();
    }
}

#[cfg(test)]
mod r21_tests {
    use super::*;
    use crate::alt::record::{AltRecord, AltStreamMeta};

    fn alt_stream(version: BlockVersion, addr: u64, len: u32, exp: u8) -> AltStreamMeta {
        AltStreamMeta {
            unit_map: vec![version],
            locations: vec![BlockLoc { addr, len }],
            vv: VersionVector::new(),
            fragsize_exp: exp,
            last_frag_length: len,
            pins: vec![],
            macs: vec![],
            frag_tags: vec![],
        }
    }

    fn write_preserved(e: &mut Engine, rec: &UnitRecord) -> Result<BlockAddr> {
        write_unit_record(
            &mut e.backend,
            &mut e.alloc,
            rec,
            e.header.cipher,
            &e.root_key,
            e.header.sign_mode,
            e.header.key_epoch,
            e.signing_key.as_ref(),
            e.writer_set.as_ref(),
            &e.header.writer_pubkey,
            e.key_ring.container_id(),
            RecordSignIntent::Preserve,
        )
    }

    pub(super) fn read(e: &Engine, addr: BlockAddr) -> UnitRecord {
        read_unit_record(&e.backend, addr, e.header.cipher, &e.root_key, e.header.sign_mode, &e.header.writer_pubkey, e.writer_set.as_ref(), e.key_ring.container_id())
            .unwrap()
    }

    /// The old payload of an Altrecord is stored, not recomputed, so
    /// the write checks the record's fields against it.  A Meta version that
    /// differs from the payload is refused with `Integrity` before anything
    /// is allocated; the record as decoded is written.  Unsigned container:
    /// the check runs in every mode.
    #[test]
    fn alt_record_with_mismatching_fields_is_refused_on_write() {
        let mut e = Engine::create_in_memory_with_key([7u8; 32]).unwrap();
        assert_eq!(e.header.sign_mode, crate::container::header::SignMode::Unsigned);
        let alt = AltRecord {
            uuid: [3; 16],
            streams: [Some(alt_stream(7, 8192, 100, 12)), Some(alt_stream(5, 12288, 40, 0))],
            parent: None,
            concurrent_strains: vec![],
            content_suite: None,
            frag_suites: vec![],
            signature: None,
            db: None,
            superseded: vec![],
            binding: None,
            ws_key_epoch: None,
        };
        let rec = UnitRecord::from_alt(alt, alt_suites(e.header.cipher));
        assert!(matches!(rec.signed, Signed::Alt { .. }));
        write_preserved(&mut e, &rec).expect("the Altrecord as decoded is written");

        let mut bad = rec.clone();
        bad.streams[StreamKind::Meta as usize].as_mut().unwrap().frags[0].version = 6;
        let frontier = e.alloc.forward_frontier();
        assert!(
            matches!(write_preserved(&mut e, &bad), Err(Error::Integrity(_))),
            "a Meta version other than the old payload's is refused"
        );
        assert_eq!(e.alloc.forward_frontier(), frontier, "nothing allocated");

        let mut bad = rec.clone();
        bad.streams[StreamKind::Meta as usize] = None;
        assert!(
            matches!(write_preserved(&mut e, &bad), Err(Error::Integrity(_))),
            "a Meta stream the old payload names is not dropped"
        );
    }

    /// A meta block of the carried history that no longer opens (its
    /// block reused) keeps the record's meta entry unchanged through a
    /// root-key rotation; before, the stream was dropped and an Altrecord's
    /// payload then named a stream the record did not have.  The head's
    /// metadata is re-sealed and reads.
    #[test]
    fn rekey_history_keeps_unopenable_meta_entry() {
        let mut e = Engine::create_in_memory_with_key([7u8; 32]).unwrap();
        assert!(e.meta_seal_active(), "meta blocks are sealed (GCM container)");
        e.create_unit("/a").unwrap();
        e.write("/a", 0, b"content").unwrap();
        e.write_meta("/a", b"meta one").unwrap();
        // Without a commit the next change of metadata replaces this record.
        e.commit(&["/a"], "c", "").unwrap();
        e.write_meta("/a", b"meta two").unwrap();
        let uuid = e.uuid_for_path("/a").unwrap();
        let head = read(&e, e.cat_get_uuid(&uuid).unwrap().unwrap());
        let older = read(&e, head.parent.expect("history"));
        let old_meta = older.streams[StreamKind::Meta as usize].clone().expect("meta one");
        let loc = old_meta.frags[0].loc;
        assert_ne!(loc.addr, head.streams[StreamKind::Meta as usize].as_ref().unwrap().frags[0].loc.addr);

        // The place of the older metadata is reused: it no longer opens.
        e.backend.write_at(loc.addr, &vec![0xA5u8; loc.len as usize]).unwrap();

        e.rotate_root_key(&[9u8; 32]).unwrap();

        let head = read(&e, e.cat_get_uuid(&uuid).unwrap().unwrap());
        let mut next = head.parent;
        let mut carried = None;
        while let Some(addr) = next {
            let r = read(&e, addr);
            next = r.parent;
            let meta_version = r.streams[StreamKind::Meta as usize].as_ref().map(|sm| sm.frags[0].version);
            if meta_version == Some(old_meta.frags[0].version) {
                carried = Some(r);
                break;
            }
        }
        let carried = carried.expect("the older record is carried with its meta stream");
        assert_eq!(carried.streams[StreamKind::Meta as usize], Some(old_meta), "meta entry unchanged");
        assert_eq!(e.read_meta("/a").unwrap().as_deref(), Some(&b"meta two"[..]));
    }
}
