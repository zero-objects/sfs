//! The key ring and the Writer-Set as the header names them: loading, checking and
//! storing, also when the header is lost.

use super::*;

/// Encode a `(block_addr, blob_len)` pair into the 16-byte `header.writer_set`
/// field: first 8 bytes = addr LE, next 8 bytes = len LE.
pub(super) fn encode_blob_loc(addr: BlockAddr, len: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..8].copy_from_slice(&addr.to_le_bytes());
    out[8..].copy_from_slice(&len.to_le_bytes());
    out
}

/// Decode the `(block_addr, blob_len)` pair from a 16-byte field.
pub(super) fn decode_blob_loc(field: [u8; 16]) -> (BlockAddr, u64) {
    let addr = u64::from_le_bytes(field[..8].try_into().expect("slice is 8 bytes"));
    let len = u64::from_le_bytes(field[8..].try_into().expect("slice is 8 bytes"));
    (addr, len)
}

/// The key-ring blob's block range `[addr, end)`, if the header names one.
/// Kept live like the Writer-Set blob: open, `defrag` and
/// `layout_conflicts` count it.
pub(super) fn key_ring_extent(h: &ContainerHeader) -> Option<(BlockAddr, BlockAddr)> {
    let (addr, len) = decode_blob_loc(h.key_ring);
    (addr != 0 && len != 0).then(|| (addr, addr + round_up_to_block(len)))
}

/// `true` for a header in format v14 ([`FORMAT_VERSION`]): a container
/// created as v14 or lifted ([`Engine::upgrade`]); in memory also a lift
/// staged in a write batch.  Its key ring is of version 3, and a grant v1
/// does not open it.
pub(super) fn is_v14(h: &ContainerHeader) -> bool {
    h.format_version >= FORMAT_VERSION
}

/// Seals and stores the key ring of a new container (version 3, v14): no
/// earlier keys, the integrity key derived from `root_key`, the root key of
/// key epoch 0.  Returns the ring and the header field naming it.
pub(super) fn new_key_ring(
    backend: &mut Backend,
    alloc: &mut Allocator,
    root_key: &[u8; 32],
) -> Result<(crate::crypto::key_ring::KeyRing, [u8; 16])> {
    let ring = crate::crypto::key_ring::KeyRing::new(crate::crypto::integrity::derive_integrity_key(root_key));
    let blob = ring.seal(root_key, 0);
    let loc = store_writerset_blob(backend, alloc, &blob)?;
    Ok((ring, encode_blob_loc(loc.addr, blob.len() as u64)))
}

/// Load the key ring the header names.  A container in
/// format v14 must name one of version 3; one before v14 may name a ring of
/// version 1 or 2 ([`crate::alt::key`]) or none (empty).
pub(crate) fn load_key_ring(
    b: &Backend,
    h: &ContainerHeader,
    root_key: &[u8; 32],
) -> Result<crate::crypto::key_ring::Ring> {
    use crate::crypto::key_ring::Ring;
    let (addr, len) = decode_blob_loc(h.key_ring);
    if addr == 0 || len == 0 {
        if is_v14(h) {
            return Err(Error::Integrity("key ring: the v14 header names none".into()));
        }
        return Ok(Ring::Alt(Default::default()));
    }
    if len > (1 << 22) || addr.checked_add(len).is_none_or(|end| end > b.len()) {
        return Err(Error::Integrity("key ring: blob location out of range".into()));
    }
    let mut blob = vec![0u8; len as usize];
    b.read_at(addr, &mut blob)?;
    let ring = Ring::open(&blob, root_key, h.key_epoch)?;
    if is_v14(h) && !matches!(ring, Ring::V3(_)) {
        return Err(Error::Integrity("key ring: a v14 container needs a ring of version 3".into()));
    }
    Ok(ring)
}

/// The error of a container before v14 without integrity key, with the
/// remedy ([`crate::crypto::key_ring::NEED_NEW_CONTAINER`]).
pub(super) fn no_integrity_key() -> Error {
    Error::Integrity(format!(
        "no integrity key: the container holds no root key of key epoch 0; {}",
        crate::crypto::key_ring::NEED_NEW_CONTAINER
    ))
}

/// The key ring in version 3 for a container before v14: the root keys of
/// `old` (version 1 or 2, or empty) and `integrity`.
pub(super) fn ring_v3_from(old: &crate::alt::key::AltRing, integrity: [u8; 32]) -> crate::crypto::key_ring::KeyRing {
    let mut ring = crate::crypto::key_ring::KeyRing::new(integrity);
    ring.refresh_pending = old.refresh_pending;
    for e in old.epochs() {
        if let Some(k) = old.key(e) {
            ring.insert(e, *k);
        }
    }
    ring
}

/// The key ring scan recovery writes into the rebuilt header when it loaded
/// the header `h` (v14 names one of version 3).  `None` keeps the ring `h`
/// names: `h` is in v14 (its ring is not read here).  `Some(ring)` is a new
/// one for a header before v14, built from its ring of version 1 or 2 (or
/// none) as [`Engine::ring_v3`] builds it; the integrity key comes from that
/// ring or from `root_key` at key epoch 0 ([`Engine::integrity_key`]).
/// Without one the error names the remedy
/// ([`crate::crypto::key_ring::NEED_NEW_CONTAINER`]).  Reads only.  For a
/// header lost in both slots see [`lost_header_key_ring`].
pub(crate) fn recovery_key_ring(
    b: &Backend,
    h: &ContainerHeader,
    root_key: &[u8; 32],
) -> Result<Option<crate::crypto::key_ring::KeyRing>> {
    use crate::crypto::key_ring::Ring;
    if is_v14(h) {
        return Ok(None);
    }
    let Ring::Alt(old) = load_key_ring(b, h, root_key)? else {
        return Err(Error::Integrity("key ring: a header before v14 names a ring of version 3".into()));
    };
    let current_k0 = (h.key_epoch == 0).then_some(root_key);
    let integrity = old.integrity_key(current_k0)?.ok_or_else(no_integrity_key)?;
    Ok(Some(ring_v3_from(&old, integrity)))
}

/// The undo image of `(uuid, fragment, version)`, when the undo region holds one.
type UndoImage<'a> = &'a dyn Fn(&Uuid, FragIndex, BlockVersion) -> Option<Vec<u8>>;

/// The key epoch the blocks of `heads` are sealed at, when nothing else says:
/// the first at which one of the smallest blocks under a suite that
/// authenticates opens.  `None` when there is no such block, or none opens.
/// Reads only.
pub(crate) fn sealed_epoch<'a>(
    b: &Backend,
    heads: impl IntoIterator<Item = &'a UnitRecord>,
    root_key: &[u8; 32],
) -> Option<u64> {
    const BLOCKS: usize = 8;
    /// Epochs tried above the latest one a record was written at.
    const EPOCHS: u64 = 256;
    let mut least = 0;
    let mut blocks: Vec<(u32, Uuid, FragIndex, &FragEntry)> = Vec::new();
    for rec in heads {
        if let Signed::V14 { write_epoch, .. } = rec.signed {
            least = least.max(write_epoch);
        }
        let Some(sm) = &rec.streams[StreamKind::Content as usize] else { continue };
        let sealed = sm.frags.iter().enumerate().filter(|(_, f)| {
            f.version != 0 && !is_hole(f.loc) && write_suite(f.suite) == CIPHER_AES256_GCM_NT
        });
        blocks.extend(sealed.map(|(i, f)| (f.loc.len, rec.uuid, i as FragIndex, f)));
        blocks.sort_by_key(|&(len, uuid, frag, _)| (len, uuid, frag));
        blocks.truncate(BLOCKS);
    }
    blocks.into_iter().find_map(|(len, uuid, frag, f)| {
        let suite = cipher_of(f.suite).ok()?;
        let mut stored = vec![0u8; len as usize];
        b.read_at(f.loc.addr, &mut stored).ok()?;
        crate::crypto::tag::attach(&mut stored, &f.tag);
        (least..=least.saturating_add(EPOCHS)).find(|&key_epoch| {
            let ctx = BlockCtx { uuid, frag, version: f.version, key_epoch };
            suite.open(root_key, &ctx, &stored).map(zeroize::Zeroizing::new).is_ok()
        })
    })
}

/// The key ring scan recovery writes when both header slots were lost:
/// version 3, its integrity key derived from `root_key` as the root
/// key of key epoch 0 (the epoch of the default header).  Checked against
/// the recovered `heads` before anything is written:
///
/// - (a) a head in the v14 form written at a key epoch above 0
///   (`Signed::V14::write_epoch`): `root_key` is not the key of epoch 0;
///   `Err` with the remedy ([`crate::crypto::key_ring::NEED_NEW_CONTAINER`]);
/// - (b) heads in the v14 form whose fragments carry a MAC and have a block
///   (a fragment without block, not synced yet, is skipped): the fragments
///   are tried in uuid order, the MAC over their logical bytes
///   ([`frag_logical_len`]; Meta: the metadata).  The first match accepts
///   the key.  A fragment whose suite authenticates (AES-256-GCM: it opens
///   only as the version its record names) and whose MAC differs ends with
///   `Err`.  A fragment that does not open, or whose suite does not
///   authenticate (XTS, NONE: a damaged block opens to other bytes),
///   decides nothing on a mismatch.  A Content fragment whose live slot
///   holds an uncommitted in-place overwrite is also tried from its undo
///   image (`undo_image(uuid, frag, version)`: the sealed bytes of that
///   version in the eviction tail, read only).  No match among the
///   candidates: `Err`, the key is not taken unchecked;
/// - (c) no candidate (only heads before v14, `Signed::Alt` without MAC,
///   fragments without block, or no head): the key is taken as that of
///   epoch 0, unchecked.  Remaining risk: a container re-keyed before v14
///   gets an integrity key that is not its own; the MACs written afterwards
///   do not match those of a replica with the right key.
///
/// `header_cipher` is the recovered metadata suite (Meta blocks are sealed
/// under it, [`meta_suite_for`]).  Reads only.
pub(crate) fn lost_header_key_ring<'a>(
    b: &Backend,
    header_cipher: CipherSuiteId,
    heads: impl IntoIterator<Item = &'a UnitRecord>,
    root_key: &[u8; 32],
    undo_image: UndoImage<'_>,
) -> Result<crate::crypto::key_ring::KeyRing> {
    use crate::crypto::integrity::{derive_integrity_key, frag_mac, mac_eq, HOLE_MAC};
    let mut v14: Vec<&UnitRecord> = heads.into_iter().filter(|r| matches!(r.signed, Signed::V14 { .. })).collect();
    v14.sort_by_key(|r| r.uuid);
    // (a)
    for rec in &v14 {
        if let Signed::V14 { write_epoch, .. } = rec.signed {
            if write_epoch > 0 {
                return Err(Error::Integrity(format!(
                    "scan recovery: the key ring is lost and unit record {} was written at key epoch \
                     {write_epoch}; the integrity key comes from the root key of key epoch 0, which recovery \
                     does not have; {}",
                    hex_uuid(&rec.uuid),
                    crate::crypto::key_ring::NEED_NEW_CONTAINER
                )));
            }
        }
    }
    let integrity = derive_integrity_key(root_key);
    // (b)
    let mut candidates = 0usize;
    // Why candidates decided nothing: how many blocks could not be read or
    // did not open, and the first reason (for the error below).
    let mut closed: (usize, Option<Error>) = (0, None);
    for rec in &v14 {
        for (kind, sm) in [StreamKind::Content, StreamKind::Meta]
            .into_iter()
            .filter_map(|k| rec.streams[k as usize].as_ref().map(|sm| (k, sm)))
        {
            for (i, f) in sm.frags.iter().enumerate() {
                if f.version == 0 || f.mac == HOLE_MAC || is_hole(f.loc) {
                    continue;
                }
                candidates += 1;
                // Every plaintext is wiped when dropped (`Zeroizing`), also
                // those an early return below leaves unvisited.
                let LostHeaderPlains { plains, authenticated, failed } =
                    lost_header_fragment_plains(b, header_cipher, rec, kind, i, root_key, undo_image);
                if let Some(e) = failed {
                    closed.0 += 1;
                    closed.1.get_or_insert(e);
                }
                for plain in plains {
                    let logical = match kind {
                        StreamKind::Content => frag_byte_len(sm, i).min(plain.len()),
                        StreamKind::Meta => plain.len(),
                    };
                    let got = frag_mac(&integrity, &rec.uuid, kind as u8, i as u32, f.version, &plain[..logical]);
                    drop(plain);
                    if mac_eq(&got, &f.mac) {
                        return Ok(crate::crypto::key_ring::KeyRing::new(integrity));
                    }
                    if authenticated {
                        return Err(Error::Integrity(format!(
                            "scan recovery: the key ring is lost and the integrity key derived from the \
                             root key does not match the MAC of fragment {i} of unit {}: run recovery with the \
                             root key of key epoch 0; {}",
                            hex_uuid(&rec.uuid),
                            crate::crypto::key_ring::NEED_NEW_CONTAINER
                        )));
                    }
                }
            }
        }
    }
    if candidates > 0 {
        let why = match closed {
            (n, Some(e)) => format!("; {n} of them could not be read or opened, the first: {e}"),
            (_, None) => String::new(),
        };
        return Err(Error::Integrity(format!(
            "scan recovery: the key ring is lost and none of the {candidates} fragments with a MAC \
             matches the integrity key derived from the root key (damaged, or not the root key of key \
             epoch 0){why}; the key is not taken unchecked: run recovery with the root key of key epoch 0"
        )));
    }
    // (c)
    Ok(crate::crypto::key_ring::KeyRing::new(integrity))
}

/// What [`lost_header_fragment_plains`] found for one fragment.
struct LostHeaderPlains {
    /// The plaintexts its sources open to (wiped when dropped).
    plains: Vec<zeroize::Zeroizing<Vec<u8>>>,
    /// Whether its suite authenticates.
    authenticated: bool,
    /// The first source that could not be read or did not open.
    failed: Option<Error>,
}

/// The plaintexts fragment `i` of stream `kind` of `rec` opens to at key
/// epoch 0 ([`lost_header_key_ring`]), and whether its suite authenticates.
/// Content: under the fragment's suite, from the live slot and from
/// `undo_image`; Meta: as [`Engine::read_meta`] opens it.  A source that
/// cannot be read or does not open gives no plaintext and is named in
/// `failed`: the container is damaged, one block that fails must not end the
/// check while another fragment can still decide it.
fn lost_header_fragment_plains(
    b: &Backend,
    header_cipher: CipherSuiteId,
    rec: &UnitRecord,
    kind: StreamKind,
    i: usize,
    root_key: &[u8; 32],
    undo_image: UndoImage<'_>,
) -> LostHeaderPlains {
    use zeroize::Zeroizing;
    let mut out = LostHeaderPlains { plains: Vec::new(), authenticated: false, failed: None };
    let take = |out: &mut LostHeaderPlains, opened: Result<Vec<u8>>| match opened {
        Ok(plain) => out.plains.push(Zeroizing::new(plain)),
        Err(e) => {
            out.failed.get_or_insert(e);
        }
    };
    let Some(sm) = rec.streams[kind as usize].as_ref() else {
        return out;
    };
    let f = sm.frag(i);
    let mut stored = vec![0u8; f.loc.len as usize];
    let read = b.read_at(f.loc.addr, &mut stored);
    match kind {
        StreamKind::Content => {
            let suite = match cipher_of(f.suite) {
                Ok(suite) => suite,
                Err(e) => {
                    out.failed = Some(e);
                    return out;
                }
            };
            out.authenticated = write_suite(f.suite) == CIPHER_AES256_GCM_NT;
            let ctx = BlockCtx { uuid: rec.uuid, frag: i as u32, version: f.version, key_epoch: 0 };
            let live = read.and_then(|()| {
                crate::crypto::tag::attach(&mut stored, &f.tag);
                suite.open(root_key, &ctx, &stored)
            });
            take(&mut out, live);
            if let Some(mut image) = undo_image(&rec.uuid, i as u32, f.version) {
                crate::crypto::tag::attach(&mut image, &f.tag);
                take(&mut out, suite.open(root_key, &ctx, &image));
            }
        }
        StreamKind::Meta => {
            use crate::crypto::{derive_meta_key, AeadAes256Gcm};
            out.authenticated = meta_suite_for(header_cipher) == CIPHER_AES256_GCM;
            let sealed = out.authenticated;
            let opened = read.and_then(|()| {
                if !sealed {
                    return Ok(std::mem::take(&mut stored));
                }
                if stored.len() < 12 + 16 {
                    return Err(Error::Integrity(format!(
                        "metadata block of {} bytes is shorter than nonce and tag",
                        stored.len()
                    )));
                }
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&stored[..12]);
                let aad = meta_stream_aad(&rec.uuid, f.loc.addr, f.version);
                AeadAes256Gcm::open_with_nonce(&derive_meta_key(root_key), &nonce, &aad, &stored[12..])
            });
            take(&mut out, opened);
        }
    }
    out
}

/// Whether the write that made `rec` from `older`, the record before it, was
/// undone: a block it wrote in place holds the version of `older` again.
///
/// A crash or a failed transaction leaves the record behind, and the next
/// header commits make its number look valid.  A damaged block holds neither
/// version, so it never counts as undone.
pub(crate) fn write_undone(b: &Backend, h: &ContainerHeader, integrity: &[u8; 32], root_key: &[u8; 32], rec: &UnitRecord, older: &UnitRecord) -> bool {
    use crate::crypto::integrity::{frag_mac, mac_eq, HOLE_MAC};
    let content = |r: &UnitRecord| r.streams[StreamKind::Content as usize].clone();
    let (Some(new), Some(old)) = (content(rec), content(older)) else { return false };
    (0..new.frags.len().min(old.frags.len())).any(|i| {
        let (n, o) = (new.frag(i), old.frag(i));
        if is_hole(o.loc) || n.loc.addr != o.loc.addr || n.version == o.version || o.version == 0 || o.mac == HOLE_MAC {
            return false;
        }
        let Ok(suite) = cipher_of(o.suite) else { return false };
        let mut stored = vec![0u8; o.loc.len as usize];
        if b.read_at(o.loc.addr, &mut stored).is_err() {
            return false;
        }
        crate::crypto::tag::attach(&mut stored, &o.tag);
        let ctx = BlockCtx { uuid: rec.uuid, frag: i as u32, version: o.version, key_epoch: h.key_epoch };
        let Ok(plain) = suite.open(root_key, &ctx, &stored).map(zeroize::Zeroizing::new) else { return false };
        let logical = &plain[..frag_byte_len(&old, i).min(plain.len())];
        mac_eq(&frag_mac(integrity, &rec.uuid, StreamKind::Content as u8, i as u32, o.version, logical), &o.mac)
    })
}

/// Seals `ring` under `root_key` at `key_epoch`, stores it in a block of its
/// own and returns the header field naming it (scan recovery).
pub(crate) fn store_key_ring(
    b: &mut Backend,
    alloc: &mut Allocator,
    ring: &crate::crypto::key_ring::KeyRing,
    root_key: &[u8; 32],
    key_epoch: u64,
) -> Result<[u8; 16]> {
    let blob = ring.seal(root_key, key_epoch);
    let loc = store_writerset_blob(b, alloc, &blob)?;
    Ok(encode_blob_loc(loc.addr, blob.len() as u64))
}

/// Allocate a backend block large enough for `blob` and write it there.
///
/// Returns the `BlockLoc` (addr, len).  The blob is written verbatim — no
/// encryption, no unit-record framing.  The blob is PUBLIC (the WriterSet is
/// an owner-signed, self-describing, public object; only the owner signing
/// seed is secret and it is never stored).
pub(super) fn store_writerset_blob(
    b: &mut Backend,
    alloc: &mut Allocator,
    blob: &[u8],
) -> Result<BlockLoc> {
    use crate::container::segment::Region;
    let loc = alloc.alloc_aligned(b, blob.len() as u32, Region::LiveMid)?;
    // Write blob, then zero-pad to the full block boundary.
    let block_len = round_up_to_block(blob.len() as u64) as usize;
    let mut block = vec![0u8; block_len];
    block[..blob.len()].copy_from_slice(blob);
    b.write_at(loc.addr, &block)?;
    b.flush()?;
    Ok(loc)
}

/// The Writer-Set the header `h` names, loaded and verified as
/// [`Engine::ensure_writer_set_loaded`] loads it, for scan recovery to read
/// head records with; `None` outside WriterSet mode.  When the key ring does
/// not read, the container the set names is not checked here: opening the
/// recovered container does, with the ring recovery writes.
pub(crate) fn recovery_writer_set(
    b: &Backend,
    h: &ContainerHeader,
    root_key: &[u8; 32],
) -> Result<Option<crate::version::writerset::WriterSet>> {
    if h.sign_mode != crate::container::header::SignMode::WriterSet {
        return Ok(None);
    }
    let ring = load_key_ring(b, h, root_key).ok();
    load_and_verify_writerset(b, h, ring.as_ref().map(|r| r.container_id())).map(Some)
}

/// The owner key a grant v3 for the container of header `h` is checked with,
/// before an engine exists ([`Engine::open_with_grant`]):
/// `owner_pubkey` in mode WriterSet (the key the container's Writer-Set is
/// verified with, `load_and_verify_writerset`), `writer_pubkey` in mode
/// Signed (the key records are verified with).  [`Engine::grant_signer_pubkey`]
/// is the same for an open engine, from its loaded Writer-Set.
///
/// # Errors
///
/// [`Error::Integrity`] in mode Unsigned
/// ([`crate::crypto::key_grant::NEED_OWNER_KEY`]).
pub(super) fn grant_signer_of(h: &ContainerHeader) -> Result<[u8; 32]> {
    use crate::container::header::SignMode;
    match h.sign_mode {
        SignMode::Unsigned => Err(crate::crypto::key_grant::grant_needs_owner_key()),
        SignMode::Signed => Ok(h.writer_pubkey),
        SignMode::WriterSet => Ok(h.owner_pubkey),
    }
}

/// Load the WriterSet blob the header `h` names, verify the owner signature,
/// and check owner, epoch and key epoch against `h` and the container it
/// names against `container`, this container's id (`None`: not known, not
/// checked).  A set of the form before v14 names none and passes; it was
/// stored before the container was lifted, and none is taken in since
/// ([`Engine::adopt_writer_set`]).
pub(super) fn load_and_verify_writerset(
    b: &Backend,
    h: &ContainerHeader,
    container: Option<&ContainerId>,
) -> Result<crate::version::writerset::WriterSet> {
    use crate::version::writerset::WriterSet;
    let field = h.writer_set.ok_or_else(|| {
        Error::Integrity(
            "load_and_verify_writerset: container has no Writer-Set blob location".into(),
        )
    })?;
    let (addr, len) = decode_blob_loc(field);
    if addr == 0 || len == 0 {
        return Err(Error::Integrity(
            "load_and_verify_writerset: Writer-Set blob address/length is zero".into(),
        ));
    }
    let mut blob = vec![0u8; len as usize];
    b.read_at(addr, &mut blob)?;
    // WriterSet::open verifies the owner signature internally.
    let ws = WriterSet::open(&blob)?;
    // Additionally verify owner_pubkey matches header.
    if ws.owner_pubkey != h.owner_pubkey {
        return Err(Error::Integrity(
            "load_and_verify_writerset: Writer-Set owner_pubkey does not match header".into(),
        ));
    }
    if ws.container != NO_CONTAINER && container.is_some_and(|c| *c != ws.container) {
        return Err(Error::Integrity(
            "load_and_verify_writerset: the Writer-Set is that of another container".into(),
        ));
    }
    // Verify epoch matches header's high-water mark.
    if ws.epoch != h.writer_set_epoch {
        return Err(Error::Integrity(format!(
            "load_and_verify_writerset: Writer-Set epoch {} != header epoch {}",
            ws.epoch, h.writer_set_epoch
        )));
    }
    // Defense-in-depth: the Writer-Set's key_epoch must never
    // claim a re-key boundary the container has not actually reached. It LAGS the
    // header's re-key counter after a bare rotate (rotate bumps header.key_epoch
    // but does not re-seal the Writer-Set) and only catches up at a remove_writer,
    // so the correct invariant is `ws.key_epoch <= header.key_epoch`, not strict
    // equality. A WS claiming a higher key_epoch than the container's actual
    // counter is rejected (a removal set must be bound to a real re-key).
    if ws.key_epoch > h.key_epoch {
        return Err(Error::Integrity(format!(
            "load_and_verify_writerset: Writer-Set key_epoch {} exceeds header key_epoch {} (claims a re-key that never happened)",
            ws.key_epoch, h.key_epoch
        )));
    }
    Ok(ws)
}
