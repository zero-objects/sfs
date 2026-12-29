//! Writer-Set blobs with the tag `sfsu-wset`, the form before v14.
//!
//! [`parse`] opens a sealed blob with and without the removal epochs
//! (`removed_at`): the length of the blob decides.  [`open`] is
//! [`parse`] with zeros for the removal epochs of a blob that has none.

use crate::crypto::verify;
use crate::version::writerset::{
    WriterSet, EPOCH_LEN, KEY_EPOCH_LEN, MIN_BLOB_LEN, N_LEN, PUBKEY_LEN, R_LEN, SIG_LEN, TAG_LEN,
};
use crate::{Error, Result};

/// Domain-separation tag of this form.
pub const TAG: &[u8; 9] = b"sfsu-wset";

/// Opens a sealed Writer-Set blob of this form (tag `sfsu-wset`).  A blob
/// without removal epochs gets `removed_at = vec![0; removed.len()]`:
/// unknown, which accepts no record of a removed member.
pub fn open(blob: &[u8]) -> Result<WriterSet> {
    let mut ws = parse(blob)?;
    if ws.removed_at.is_empty() {
        ws.removed_at = vec![0; ws.removed.len()];
    }
    Ok(ws)
}

/// Parse and verify a sealed Writer-Set blob.
///
/// Performs full bounds-checking before any heap allocation for the writer
/// list; rejects short blobs, blobs where the declared `n` is inconsistent
/// with the remaining length, and blobs whose owner signature does not verify.
///
/// # Errors
///
/// Returns [`Error::Integrity`] on any of:
/// - blob shorter than `MIN_BLOB_LEN`
/// - domain tag mismatch
/// - declared `n` inconsistent with blob length
/// - `n * 32` overflows `usize`
/// - owner signature verification failure
pub fn parse(blob: &[u8]) -> Result<WriterSet> {
    // ── 1. Minimum length guard ───────────────────────────────────────────
    if blob.len() < MIN_BLOB_LEN {
        return Err(Error::Integrity(format!(
            "writer-set blob too short: {} < {}",
            blob.len(),
            MIN_BLOB_LEN
        )));
    }

    // ── 2. Domain tag ────────────────────────────────────────────────────
    let tag = &blob[..TAG_LEN];
    if tag != TAG {
        return Err(Error::Integrity("writer-set: wrong domain tag".into()));
    }

    // ── 3. Epoch ─────────────────────────────────────────────────────────
    let epoch = u64::from_le_bytes(
        blob[TAG_LEN..TAG_LEN + EPOCH_LEN]
            .try_into()
            .expect("slice is exactly 8 bytes"),
    );

    // ── 3b. Key-epoch (re-key boundary binding) ──────────────────────────
    let key_epoch_start = TAG_LEN + EPOCH_LEN;
    let key_epoch = u64::from_le_bytes(
        blob[key_epoch_start..key_epoch_start + KEY_EPOCH_LEN]
            .try_into()
            .expect("slice is exactly 8 bytes"),
    );

    // ── 4. Owner pubkey ───────────────────────────────────────────────────
    let owner_start = key_epoch_start + KEY_EPOCH_LEN;
    let owner_end = owner_start + PUBKEY_LEN;
    let mut owner_pubkey = [0u8; 32];
    owner_pubkey.copy_from_slice(&blob[owner_start..owner_end]);

    // ── 5. n (writer count) — bounds-check BEFORE allocating ─────────────
    let n_start = owner_end;
    let n_end = n_start + N_LEN;
    let n = u32::from_le_bytes(
        blob[n_start..n_end].try_into().expect("slice is exactly 4 bytes"),
    ) as usize;

    // n writers × 32 bytes must fit, plus room for the r-count field (4 bytes).
    let writers_bytes = n.checked_mul(PUBKEY_LEN).ok_or_else(|| {
        Error::Integrity("writer-set: writer count overflows usize".into())
    })?;
    let writers_end = n_end
        .checked_add(writers_bytes)
        .ok_or_else(|| Error::Integrity("writer-set: writers region overflows usize".into()))?;
    // We must be able to read the `r` count field right after the writers.
    let r_end = writers_end
        .checked_add(R_LEN)
        .ok_or_else(|| Error::Integrity("writer-set: removed-count field overflows usize".into()))?;
    if blob.len() < r_end {
        return Err(Error::Integrity(format!(
            "writer-set: blob too short for n={} (need {} bytes before removed-count, got {})",
            n,
            r_end,
            blob.len()
        )));
    }

    // ── 5b. r (removed count) — bounds-check BEFORE allocating ───────────
    let r = u32::from_le_bytes(
        blob[writers_end..r_end].try_into().expect("slice is exactly 4 bytes"),
    ) as usize;
    let removed_bytes = r.checked_mul(PUBKEY_LEN).ok_or_else(|| {
        Error::Integrity("writer-set: removed count overflows usize".into())
    })?;
    // The signing region is everything up to (but excluding) the trailing sig:
    // ...| writers | r | removed [| removed_at]
    let removed_end = r_end
        .checked_add(removed_bytes)
        .ok_or_else(|| Error::Integrity("writer-set: removed region overflows usize".into()))?;
    let expected_total = removed_end
        .checked_add(SIG_LEN)
        .ok_or_else(|| Error::Integrity("writer-set: total length overflows usize".into()))?;
    // With removal epochs: r × 8 bytes more.
    let with_epochs = r > 0
        && r.checked_mul(8)
            .and_then(|b| expected_total.checked_add(b))
            .is_some_and(|t| blob.len() == t);
    if blob.len() != expected_total && !with_epochs {
        return Err(Error::Integrity(format!(
            "writer-set: expected {} bytes for n={}, r={}, got {}",
            expected_total,
            n,
            r,
            blob.len()
        )));
    }
    let signing_region_len = if with_epochs { removed_end + r * 8 } else { removed_end };

    // ── 6. Parse writers, then removed (tombstone) ───────────────────────
    let writers_start = n_end;
    let mut writers = Vec::with_capacity(n);
    for chunk in blob[writers_start..writers_end].chunks_exact(PUBKEY_LEN) {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(chunk);
        writers.push(pk);
    }
    let removed_start = r_end;
    let mut removed = Vec::with_capacity(r);
    for chunk in blob[removed_start..removed_end].chunks_exact(PUBKEY_LEN) {
        let mut pk = [0u8; 32];
        pk.copy_from_slice(chunk);
        removed.push(pk);
    }
    let removed_at: Vec<u64> = if with_epochs {
        blob[removed_end..signing_region_len]
            .chunks_exact(8)
            .map(|c| u64::from_le_bytes(c.try_into().expect("slice is exactly 8 bytes")))
            .collect()
    } else {
        Vec::new()
    };

    // ── 7. Signature — verify over the signing region ─────────────────────
    let sig_start = signing_region_len;
    let sig: &[u8; 64] = blob[sig_start..sig_start + SIG_LEN]
        .try_into()
        .expect("slice is exactly 64 bytes");
    let signing_region = &blob[..signing_region_len];
    if !verify(&owner_pubkey, signing_region, sig) {
        return Err(Error::Integrity(
            "writer-set: owner signature verification failed".into(),
        ));
    }

    let container = crate::crypto::integrity::NO_CONTAINER;
    Ok(WriterSet { epoch, key_epoch, owner_pubkey, container, before_v14: true, writers, removed, removed_at })
}
