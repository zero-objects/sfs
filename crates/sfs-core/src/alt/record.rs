//! The record before v14, read-only: the layout of the unit record before
//! the v14 consolidation, including the interim fields (`binding`,
//! `macs`, `frag_tags`, `frag_suites`, `content_suite`, `ws_key_epoch`, tail
//! `sfsu-ke` in the signed payload).
//!
//! [`AltRecord`] is the former `UnitRecord`, [`AltStreamMeta`] the former
//! `StreamMeta`.  [`decode`], `encode`, [`signing_payload`] and
//! [`parse_payload`] are the former `UnitRecord::decode`,
//! `UnitRecord::encode`, `UnitRecord::signing_payload` and
//! `parse_signing_payload`, byte for byte.  `encode` stays for the archive
//! writer only.  [`crate::unit::UnitRecord::from_alt`] turns an [`AltRecord`]
//! into the v14 model; its signed part stays [`signing_payload`] unchanged.

use crate::block::BlockVersion;
use crate::container::header::BlockAddr;
use crate::container::segment::BlockLoc;
use crate::crypto::CipherSuiteId;
use crate::unit::{Binding, CommitBitmap, DbHead, StreamKind, UnitKind, Uuid};
use crate::version::vector::VersionVector;
use crate::{Error, Result};

// ── Magic ─────────────────────────────────────────────────────────────────────

/// 8-byte magic that identifies the start of a serialized [`AltRecord`].
///
/// Distinct from the container-header magic (`b"sfs\x00v1\x00\x00"`): the
/// fifth byte is `b'u'` here vs `b'\x00'` in the header.  Scan
/// recovery can distinguish both record types by comparing these 8 bytes.
pub const UNIT_MAGIC: [u8; 8] = *b"sfsu\x00r1\x00";

/// Whether `buf` starts with [`UNIT_MAGIC`], i.e. holds a record of the
/// layout before v14.
pub fn has_magic(buf: &[u8]) -> bool {
    buf.starts_with(&UNIT_MAGIC)
}

/// Valid range for `fragsize_exp` (C-11; matches the kernel driver's
/// `[12, 25]`). 12 = the 4 KiB fragment floor, 25 = a 32 MiB fragment ceiling.
/// A decoded exponent outside this range is a hostile record: `1 << exp` for
/// `exp >= 64` is a shift-overflow panic (debug) / undefined (release), and a
/// huge exponent is a memory-DoS amplifier. Validated at decode time so no
/// downstream `1 << fragsize_exp` ever sees an out-of-range value.
const MIN_FRAGSIZE_EXP: u8 = 12;
const MAX_FRAGSIZE_EXP: u8 = 25;

// ── AltStreamMeta ─────────────────────────────────────────────────────────────

/// Versioning metadata for one stream of an [`AltRecord`]: the former
/// `unit::StreamMeta`, with its parallel lists per fragment.
///
/// `unit_map[i]` holds the [`BlockVersion`] of fragment *i*.  The number of
/// fragments `n = unit_map.len()` implicitly defines the stream length (in
/// combination with `fragsize_exp` and `last_frag_length`).
///
/// # Block locations live here (D-16)
///
/// `locations[i]` is the on-disk [`BlockLoc`] of fragment *i*'s current
/// (this-version) ciphertext.  `locations` runs parallel to `unit_map`:
/// `unit_map[i]` is the version counter, `locations[i]` is where that version's
/// bytes live.  The locations are not in the signed part
/// ([`signing_payload`]), so defrag can move a block without the author's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltStreamMeta {
    /// Block-version map: `unit_map[i]` = version counter of fragment *i*.
    ///
    /// An empty `unit_map` is valid (new or empty stream).
    pub unit_map: Vec<BlockVersion>,

    /// On-disk location of fragment *i*'s current ciphertext.
    ///
    /// Parallel to `unit_map`: `locations.len() == unit_map.len()` for a
    /// well-formed stream.  An empty `locations` is valid (new or empty stream).
    pub locations: Vec<BlockLoc>,

    /// Version vector recording which host wrote which version of this stream.
    pub vv: VersionVector,

    /// `2^fragsize_exp` = byte size of each fragment (except the last).
    pub fragsize_exp: u8,

    /// Byte length of the last fragment.  0 when `unit_map` is empty.
    pub last_frag_length: u32,

    /// Per-commit unchanged bitmaps (D-19).  Empty when no commits have been
    /// pinned against this stream.
    pub pins: Vec<CommitBitmap>,

    /// Fragment MACs: `macs[i]` = MAC over the logical
    /// plaintext of fragment *i* at `unit_map[i]`
    /// ([`crate::crypto::integrity::frag_mac`]), signed with the record.
    /// Parallel to `unit_map`, or empty: a record written before the field
    /// (or by the kernel driver) carries none, and its blocks are not
    /// checked on import.  Stored as an optional record field after the
    /// binding, not in the stream encoding.
    pub macs: Vec<crate::crypto::integrity::FragMac>,

    /// Detached authentication tags: `frag_tags[i]` = the
    /// GCM tag of fragment *i*, whose block holds the ciphertext alone
    /// ([`crate::crypto::tag`]).  [`crate::alt::NO_TAG`] when the
    /// block holds the whole sealed form (XTS, NONE, written before the
    /// field).  Parallel to `unit_map`, or empty (no detached tag).  Like
    /// `locations` a property of the stored bytes: not signed.  Stored as an
    /// optional record field after the MACs.
    pub frag_tags: Vec<crate::alt::FragTag>,
}

impl AltStreamMeta {
    /// Sets the detached tag of fragment `f` and keeps `frag_tags` parallel
    /// to `unit_map`; a stream without detached tags stays without when `tag`
    /// is [`crate::alt::NO_TAG`].
    pub fn set_tag(&mut self, f: usize, tag: crate::alt::FragTag) {
        if tag == crate::alt::NO_TAG && self.frag_tags.is_empty() {
            return;
        }
        self.frag_tags.resize(self.unit_map.len(), crate::alt::NO_TAG);
        if let Some(t) = self.frag_tags.get_mut(f) {
            *t = tag;
        }
    }

    /// Keeps `frag_tags` parallel to `unit_map` after it grew or shrank.
    pub fn fit_tags(&mut self) {
        if !self.frag_tags.is_empty() {
            self.frag_tags.resize(self.unit_map.len(), crate::alt::NO_TAG);
        }
        if self.frag_tags.iter().all(|t| *t == crate::alt::NO_TAG) {
            self.frag_tags.clear();
        }
    }

    /// The detached tag of fragment `f`, [`crate::alt::NO_TAG`] when
    /// it has none.
    pub fn tag(&self, f: usize) -> crate::alt::FragTag {
        self.frag_tags.get(f).copied().unwrap_or(crate::alt::NO_TAG)
    }

    /// Sets the MAC of fragment `f` and keeps `macs` parallel to `unit_map`;
    /// fragments without a MAC yet get zeros (a hole, or a fragment written
    /// before MACs: not checked on import).
    pub fn set_mac(&mut self, f: usize, mac: crate::crypto::integrity::FragMac) {
        self.macs.resize(self.unit_map.len(), crate::crypto::integrity::HOLE_MAC);
        if let Some(m) = self.macs.get_mut(f) {
            *m = mac;
        }
    }

    /// Keeps `macs` parallel to `unit_map` after it grew or shrank; a stream
    /// without MACs stays without.
    pub fn fit_macs(&mut self) {
        if !self.macs.is_empty() {
            self.macs.resize(self.unit_map.len(), crate::crypto::integrity::HOLE_MAC);
        }
    }

    /// The MAC of fragment `f`, zeros when the stream has none.
    pub fn mac(&self, f: usize) -> crate::crypto::integrity::FragMac {
        self.macs.get(f).copied().unwrap_or(crate::crypto::integrity::HOLE_MAC)
    }
}

/// The unit record as written before v14 (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltRecord {
    /// 128-bit UUID identifying this unit.
    pub uuid: Uuid,

    /// Two independent versioned streams.  Index 0 = Content, index 1 = Meta.
    pub streams: [Option<AltStreamMeta>; 2],

    /// Block address of the previous `UnitRecord` for this unit, if any.
    ///
    /// `None` for the initial record.  Scan recovery uses it to
    /// reconstruct history chains.
    pub parent: Option<BlockAddr>,

    /// Addresses of concurrent strain head records for this unit.
    ///
    /// Empty in the common single-strain case.  When non-empty, each address
    /// points to a second `UnitRecord` written by `import_record` on a
    /// strain-split; those records are local-only and never transmitted.
    ///
    /// `Engine::resolve_conflict` merges them into a version whose VV dominates
    /// both.
    pub concurrent_strains: Vec<BlockAddr>,

    /// Cipher suite under which THIS version's content fragments are sealed
    /// (per-version content-suite tracking).
    ///
    /// - `Some(s)` — this record's content blocks (the `locations` of the
    ///   Content stream) are sealed under suite `s`.  Re-cipher only re-seals
    ///   and re-stamps the HEAD; parent-chain and concurrent-strain records keep
    ///   their own (possibly older) suite, so time-machine `checkout` and
    ///   `read_strain` open historical/strain blocks under the suite they were
    ///   actually written with.
    /// - `None` — legacy record written before this field existed.  Its content
    ///   is sealed under the container's **original** content suite; the read
    ///   path resolves that fallback via `Engine::record_content_suite`
    ///   (`header.cipher`, the fixed metadata/create-time suite — NOT the
    ///   mutable `header.content_cipher`).
    ///
    /// Wire-compatible: encoded as an OPTIONAL trailing field after
    /// `concurrent_strains` and before the CRC (see `encode`); a record
    /// without it decodes to `None`.
    pub content_suite: Option<CipherSuiteId>,

    /// Per-fragment content suites for the Content stream, parallel to its
    /// `unit_map`/`locations` by index (`frag_suites[i]` = the suite fragment `i`'s
    /// block is sealed under).
    ///
    /// **Empty = uniform record:** every content fragment uses `content_suite`
    /// (the record default). This is the common case and keeps the wire compact.
    ///
    /// **Non-empty = mixed record:** `frag_suites.len()` equals the Content
    /// stream's fragment count and is authoritative per fragment, overriding
    /// `content_suite`. A mixed record arises when a peer pulls a partially-updated
    /// unit whose fragments live under different suites on the server (e.g. one
    /// fragment was re-ciphered + partially overwritten while another kept its
    /// older-suite version). Per-fragment tracking lets `read`/`recipher` open each
    /// fragment under its own suite, so a mixed record is both readable and
    /// losslessly re-cipherable. The read path resolves a fragment's suite via
    /// `Engine::content_frag_suite`.
    pub frag_suites: Vec<CipherSuiteId>,

    /// Optional Ed25519 signature over `signing_payload()`.
    ///
    /// `None` for unsigned records (Unsigned mode, or a container from before signing).
    /// `Some([u8; 64])` in Signed mode; computed by `write_unit_record` in
    /// `store.rs` and verified by `read_unit_record`.
    ///
    /// Wire: OPTIONAL trailing field AFTER `frag_suites`, BEFORE the CRC, INSIDE
    /// CRC coverage: `sig_flag:u8 (0=None, 1=Some) | [64 bytes if Some]`.
    /// A record encoded without this field decodes to `None`.
    pub signature: Option<[u8; 64]>,

    /// NoSQL addressing head (D-23).  `None` for every ordinary
    /// file/blob unit; `Some` only for units created through the NoSQL surface.
    ///
    /// Wire: OPTIONAL trailing field AFTER `signature`, BEFORE the CRC, INSIDE
    /// CRC coverage: `db_flag:u8 (0=None, 1=Some) | [store 16 | pk 16 | kind 1]`.
    /// Records encoded before this field decode to `None`; an
    /// older decoder reading a newer record skips these trailing bytes
    /// (forward-compat), and the CRC still covers them.
    pub db: Option<DbHead>,

    /// Merge provenance: block addresses of the strain head record(s) this record
    /// SUPERSEDED by merging them away (§5, the "second
    /// superseding edge").
    ///
    /// `parent` carries the FIRST superseding edge (the previous primary head in
    /// this replica's linear lineage).  When a conflict is resolved/merged
    /// (`Engine::resolve_conflict`) the resolved-away concurrent strain heads
    /// are recorded here so a merge's back-edges to BOTH parents are discoverable
    /// by history/audit tooling — the spec's two superseding edges.  Empty for
    /// every non-merge record (the common case).
    ///
    /// These are replica-LOCAL `BlockAddr` pointers (like `concurrent_strains`),
    /// so they are EXCLUDED from [`signing_payload`].
    ///
    /// Wire: OPTIONAL trailing field AFTER `db`, BEFORE the CRC, INSIDE CRC
    /// coverage: `superseded_count:u32 LE | superseded_count × addr:u64 LE`.
    /// Records encoded before this field decode to an empty vec (forward-compat).
    pub superseded: Vec<BlockAddr>,

    /// Names of the unit in the directory hierarchy, with their own version
    /// vector.
    ///
    /// - `None` — a record written before the binding existed (rc.1/rc.2, the
    ///   kernel driver) or a unit without a path (commit units).
    ///   The engine derives the binding from the key catalog.
    /// - `Some(b)` with `b.names` empty — the unit is removed (tombstone); the
    ///   record stays so that the removal syncs.
    ///
    /// Wire: OPTIONAL trailing field AFTER `superseded`, BEFORE the CRC, INSIDE
    /// CRC coverage: `bind_flag:u8 (0=None, 1=Some) | [Binding::encode_into]`.
    /// Included in [`signing_payload`] when `Some`.
    pub binding: Option<Binding>,

    /// The Writer-Set key epoch the signer held when it signed: a record of a member removed later is
    /// accepted when this lies before the removal boundary.  Set by the
    /// signer in WriterSet mode, `None` elsewhere and in records written
    /// before the field.
    ///
    /// Wire: OPTIONAL trailing field after the detached tags:
    /// `ke_flag:u8 (0=None, 1=Some) | [epoch u64 LE]`.  Included in
    /// [`signing_payload`] when `Some` (`sfsu-ke`).
    pub ws_key_epoch: Option<u64>,
}

// ── Encoding helpers ──────────────────────────────────────────────────────────

/// Write a `u32` in little-endian order to `buf`.
#[inline]
fn push_u32_le(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Write a `u64` in little-endian order to `buf`.
#[inline]
fn push_u64_le(buf: &mut Vec<u8>, v: u64) {
    buf.extend_from_slice(&v.to_le_bytes());
}

/// Read a `u32` from `buf[off..off+4]`, little-endian.
/// Returns `Err(Integrity)` if the buffer is too short.
fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    let bytes = buf.get(off..off + 4).ok_or_else(|| {
        Error::Integrity(format!(
            "UnitRecord decode: buffer too short at offset {off} (need u32)"
        ))
    })?;
    Ok(u32::from_le_bytes(bytes.try_into().expect("exactly 4 bytes")))
}

/// Read a `u64` from `buf[off..off+8]`, little-endian.
fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    let bytes = buf.get(off..off + 8).ok_or_else(|| {
        Error::Integrity(format!(
            "UnitRecord decode: buffer too short at offset {off} (need u64)"
        ))
    })?;
    Ok(u64::from_le_bytes(bytes.try_into().expect("exactly 8 bytes")))
}

/// Read a fixed-size byte array from `buf[off..off+N]`.
fn read_bytes<const N: usize>(buf: &[u8], off: usize) -> Result<[u8; N]> {
    let slice = buf.get(off..off + N).ok_or_else(|| {
        Error::Integrity(format!(
            "UnitRecord decode: buffer too short at offset {off} (need {N} bytes)"
        ))
    })?;
    let mut arr = [0u8; N];
    arr.copy_from_slice(slice);
    Ok(arr)
}

// ── AltStreamMeta encode / decode ─────────────────────────────────────────────

fn encode_stream_meta(sm: &AltStreamMeta, buf: &mut Vec<u8>) {
    // unit_map
    push_u32_le(buf, sm.unit_map.len() as u32);
    for &v in &sm.unit_map {
        push_u64_le(buf, v);
    }
    // locations (parallel to unit_map): addr u64 LE + len u32 LE per entry
    push_u32_le(buf, sm.locations.len() as u32);
    for loc in &sm.locations {
        push_u64_le(buf, loc.addr);
        push_u32_le(buf, loc.len);
    }
    // vv
    let vv_bytes = sm.vv.to_bytes();
    push_u32_le(buf, vv_bytes.len() as u32);
    buf.extend_from_slice(&vv_bytes);
    // fragsize_exp, last_frag_length
    buf.push(sm.fragsize_exp);
    push_u32_le(buf, sm.last_frag_length);
    // pins
    push_u32_le(buf, sm.pins.len() as u32);
    for pin in &sm.pins {
        buf.extend_from_slice(&pin.commit);
        push_u32_le(buf, pin.bits.len() as u32);
        buf.extend_from_slice(&pin.bits);
    }
}

/// Decode an `AltStreamMeta` starting at `buf[off]`.
/// Returns `(AltStreamMeta, bytes_consumed)`.
fn decode_stream_meta(buf: &[u8], start: usize) -> Result<(AltStreamMeta, usize)> {
    let mut off = start;

    // unit_map — bound before allocating to prevent huge-alloc DoS.
    // Each entry is 8 bytes; reject if map_len × 8 > remaining bytes.
    let map_len = read_u32_le(buf, off)? as usize;
    off += 4;
    let remaining = buf.len().saturating_sub(off);
    if map_len > remaining / 8 {
        return Err(Error::Integrity(
            "unit_map length exceeds buffer".into(),
        ));
    }
    let mut unit_map = Vec::with_capacity(map_len);
    for _ in 0..map_len {
        unit_map.push(read_u64_le(buf, off)?);
        off += 8;
    }

    // locations — bound before allocating (each entry is 12 bytes:
    // addr u64 + len u32); reject if loc_len × 12 > remaining bytes.
    let loc_len = read_u32_le(buf, off)? as usize;
    off += 4;
    let remaining = buf.len().saturating_sub(off);
    if loc_len > remaining / 12 {
        return Err(Error::Integrity("locations length exceeds buffer".into()));
    }
    let mut locations = Vec::with_capacity(loc_len);
    for _ in 0..loc_len {
        let addr = read_u64_le(buf, off)?;
        off += 8;
        let len = read_u32_le(buf, off)?;
        off += 4;
        locations.push(BlockLoc { addr, len });
    }

    // Parity: `unit_map` and `locations` run parallel (one location per
    // fragment version).  A CRC-valid-but-crafted record with mismatched
    // lengths would otherwise index-panic in the read path (`locations[i]`
    // for `i in 0..unit_map.len()`).  Reject it as an integrity error so
    // `fsck::check` stays panic-proof on hostile input.
    if unit_map.len() != locations.len() {
        return Err(Error::Integrity(format!(
            "StreamMeta: unit_map ({}) and locations ({}) length mismatch",
            unit_map.len(),
            locations.len()
        )));
    }

    // vv — bounds-checked by .get()
    let vv_len = read_u32_le(buf, off)? as usize;
    off += 4;
    let vv_slice = buf.get(off..off + vv_len).ok_or_else(|| {
        Error::Integrity(format!(
            "UnitRecord decode: buffer too short at offset {off} for vv ({vv_len} bytes)"
        ))
    })?;
    let vv = VersionVector::from_bytes(vv_slice)?;
    off += vv_len;

    // fragsize_exp — NOTE: not validated here. The meta stream legitimately
    // carries fragsize_exp = 0, so a blanket range check at this generic decoder
    // would reject well-formed containers. The DoS-relevant check (a hostile
    // exponent feeding `1 << exp`) is applied to the CONTENT stream only, exactly
    // like the kernel driver's `content.present` gate — see `validate_content`
    // below / the caller. (C-11.)
    let fragsize_exp = *buf.get(off).ok_or_else(|| {
        Error::Integrity(format!(
            "UnitRecord decode: buffer too short at offset {off} for fragsize_exp"
        ))
    })?;
    off += 1;

    // last_frag_length
    let last_frag_length = read_u32_le(buf, off)?;
    off += 4;

    // pins — bound before allocating.
    // Each pin is at least 20 bytes (16 uuid + 4 bits_len); reject if
    // pins_count × 20 > remaining bytes.
    let pins_count = read_u32_le(buf, off)? as usize;
    off += 4;
    let remaining = buf.len().saturating_sub(off);
    if pins_count > remaining / 20 {
        return Err(Error::Integrity(
            "pins_count exceeds buffer".into(),
        ));
    }
    let mut pins = Vec::with_capacity(pins_count);
    for _ in 0..pins_count {
        let commit: [u8; 16] = read_bytes(buf, off)?;
        off += 16;
        // bits_len — bounds-checked by .get() below; no pre-alloc from unbounded value.
        let bits_len = read_u32_le(buf, off)? as usize;
        off += 4;
        let bits = buf.get(off..off + bits_len).ok_or_else(|| {
            Error::Integrity(format!(
                "UnitRecord decode: buffer too short at offset {off} for pin bits ({bits_len} bytes)"
            ))
        })?;
        off += bits_len;
        pins.push(CommitBitmap {
            commit,
            bits: bits.to_vec(),
        });
    }

    Ok((
        AltStreamMeta {
            unit_map,
            locations,
            vv,
            fragsize_exp,
            last_frag_length,
            pins,
            macs: Vec::new(),
            frag_tags: Vec::new(),
        },
        off - start,
    ))
}

/// Serialize `rec` to a self-describing byte buffer.
///
/// Layout:
/// ```text
/// UNIT_MAGIC[8] | uuid[16] | parent_flag:u8 | [parent_addr:u64 LE]
///   | stream_flags:u8 | [AltStreamMeta for Content if present]
///   | [AltStreamMeta for Meta if present]
///   | strains_count:u32 LE | strains_count × addr:u64 LE
///   | content_suite_flag:u8 | [content_suite:u16 LE if flag==1]
///   | CRC32:u32 LE
/// ```
///
/// `parent_flag` is `1` when `parent` is `Some`, `0` otherwise.
/// `stream_flags` bit 0 = Content present; bit 1 = Meta present.
/// The CRC32 covers all bytes from `UNIT_MAGIC` up to (but not including)
/// the CRC field itself.
pub(crate) fn encode(rec: &AltRecord) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();

    // Magic
    body.extend_from_slice(&UNIT_MAGIC);
    // UUID
    body.extend_from_slice(&rec.uuid);
    // Parent
    match rec.parent {
        None => {
            body.push(0u8);
        }
        Some(addr) => {
            body.push(1u8);
            push_u64_le(&mut body, addr);
        }
    }
    // Stream flags
    let mut flags: u8 = 0;
    if rec.streams[StreamKind::Content as usize].is_some() {
        flags |= 0b0000_0001;
    }
    if rec.streams[StreamKind::Meta as usize].is_some() {
        flags |= 0b0000_0010;
    }
    body.push(flags);
    // Stream bodies
    for kind_idx in 0..2usize {
        if let Some(sm) = &rec.streams[kind_idx] {
            encode_stream_meta(sm, &mut body);
        }
    }
    // concurrent_strains: strains_count:u32 LE + each addr:u64 LE
    push_u32_le(&mut body, rec.concurrent_strains.len() as u32);
    for &addr in &rec.concurrent_strains {
        push_u64_le(&mut body, addr);
    }
    // content_suite: OPTIONAL trailing field, after the strains and
    // before the CRC, still inside CRC coverage.
    //   content_suite_flag:u8   (0 = None, 1 = Some)
    //   [content_suite:u16 LE]  (present only if flag == 1)
    match rec.content_suite {
        None => body.push(0u8),
        Some(id) => {
            body.push(1u8);
            body.extend_from_slice(&id.to_le_bytes());
        }
    }
    // frag_suites (per-fragment suites): OPTIONAL trailing field after
    // content_suite, before the CRC, inside CRC coverage.
    //   frag_suites_count:u32 LE | content_suite:u16 LE × count
    // Empty (count == 0) for the uniform/common case — byte-compact and
    // backward-readable (a record encoded before this field decodes to empty).
    push_u32_le(&mut body, rec.frag_suites.len() as u32);
    for &id in &rec.frag_suites {
        body.extend_from_slice(&id.to_le_bytes());
    }
    // signature: OPTIONAL trailing field after frag_suites, before
    // the CRC, inside CRC coverage.
    //   sig_flag:u8 (0 = None, 1 = Some) | [64 bytes if Some]
    // Absent from older records; decodes to None (see decode).
    match &rec.signature {
        None => body.push(0u8),
        Some(sig) => {
            body.push(1u8);
            body.extend_from_slice(sig.as_ref());
        }
    }
    // db (D-23): OPTIONAL trailing field after signature, before the
    // CRC, inside CRC coverage.
    //   db_flag:u8 (0 = None, 1 = Some) | [store 16 | pk 16 | kind 1]
    // Absent from older records; decodes to None (see decode).
    match &rec.db {
        None => body.push(0u8),
        Some(db) => {
            body.push(1u8);
            body.extend_from_slice(&db.store);
            body.extend_from_slice(&db.pk);
            body.push(db.kind as u8);
        }
    }
    // superseded (§5): OPTIONAL trailing field after db, before the
    // CRC, inside CRC coverage.  superseded_count:u32 LE | addr:u64 LE × count.
    // Empty (count == 0) for every non-merge record — byte-compact and
    // backward-readable (a record encoded before this field decodes to empty).
    push_u32_le(&mut body, rec.superseded.len() as u32);
    for &addr in &rec.superseded {
        push_u64_le(&mut body, addr);
    }
    // binding: OPTIONAL trailing field after superseded,
    // before the CRC, inside CRC coverage.
    //   bind_flag:u8 (0 = None, 1 = Some) | [Binding::encode_into]
    match &rec.binding {
        None => body.push(0u8),
        Some(b) => {
            body.push(1u8);
            b.encode_into(&mut body);
        }
    }
    // macs: OPTIONAL trailing field after the binding.
    //   mac_flag:u8 (0 = none, 1 = present)
    //   | per present stream (Content, Meta): n:u32 LE | n × 32
    for sm in rec.streams.iter().flatten() {
        debug_assert!(sm.macs.is_empty() || sm.macs.len() == sm.unit_map.len(), "macs not parallel to unit_map");
        debug_assert!(sm.frag_tags.is_empty() || sm.frag_tags.len() == sm.unit_map.len(), "frag_tags not parallel to unit_map");
    }
    if rec.has_macs() {
        body.push(1u8);
        encode_macs_into(rec, &mut body);
    } else {
        body.push(0u8);
    }
    // detached tags: OPTIONAL trailing field after the
    // MACs, not signed.
    //   tag_flag:u8 (0 = none, 1 = present)
    //   | per present stream (Content, Meta): n:u32 LE | n × 16
    if rec.streams.iter().flatten().any(|sm| !sm.frag_tags.is_empty()) {
        body.push(1u8);
        for sm in rec.streams.iter().flatten() {
            push_u32_le(&mut body, sm.frag_tags.len() as u32);
            for t in &sm.frag_tags {
                body.extend_from_slice(t);
            }
        }
    } else {
        body.push(0u8);
    }
    // signer's Writer-Set key epoch: OPTIONAL trailing
    // field after the detached tags.
    match rec.ws_key_epoch {
        None => body.push(0u8),
        Some(e) => {
            body.push(1u8);
            push_u64_le(&mut body, e);
        }
    }
    // CRC32
    let crc = crc32fast::hash(&body);
    push_u32_le(&mut body, crc);

    body
}

/// Deserialize an [`AltRecord`] from `buf`.
///
/// Validates:
/// 1. Buffer is at least `8 + 4` bytes (magic + minimum body + CRC).
/// 2. The first 8 bytes equal [`UNIT_MAGIC`] — returns `Err(Integrity)` on
///    mismatch.
/// 3. The trailing CRC32 matches — returns `Err(Integrity)` on mismatch.
/// 4. All length-prefixed fields are within the buffer — returns
///    `Err(Integrity)` on truncation.
///
/// Never panics on malformed input.
pub fn decode(buf: &[u8]) -> Result<AltRecord> {
    // Minimum: magic(8) + uuid(16) + parent_flag(1) + stream_flags(1) + crc(4) = 30
    if buf.len() < 30 {
        return Err(Error::Integrity(format!(
            "UnitRecord decode: buffer too short ({} bytes, need ≥30)",
            buf.len()
        )));
    }

    // Validate magic
    let magic: [u8; 8] = read_bytes(buf, 0)?;
    if magic != UNIT_MAGIC {
        return Err(Error::Integrity(format!(
            "UnitRecord decode: bad magic {magic:02x?}, expected {UNIT_MAGIC:02x?}"
        )));
    }

    // CRC check: everything except the last 4 bytes (the CRC itself)
    let body_end = buf.len() - 4;
    let stored_crc = read_u32_le(buf, body_end)?;
    let computed_crc = crc32fast::hash(&buf[..body_end]);
    if stored_crc != computed_crc {
        return Err(Error::Integrity(format!(
            "UnitRecord decode: CRC mismatch (stored {stored_crc:#010x}, computed {computed_crc:#010x})"
        )));
    }

    // Now parse fields
    let mut off = 8usize;

    // UUID
    let uuid: [u8; 16] = read_bytes(buf, off)?;
    off += 16;

    // Parent
    let parent_flag = *buf.get(off).ok_or_else(|| {
        Error::Integrity(format!(
            "UnitRecord decode: buffer too short at offset {off} for parent_flag"
        ))
    })?;
    off += 1;
    let parent = match parent_flag {
        0 => None,
        1 => {
            let addr = read_u64_le(buf, off)?;
            off += 8;
            Some(addr)
        }
        other => {
            return Err(Error::Integrity(format!(
                "UnitRecord decode: invalid parent_flag {other} (expected 0 or 1)"
            )));
        }
    };

    // Stream flags
    let stream_flags = *buf.get(off).ok_or_else(|| {
        Error::Integrity(format!(
            "UnitRecord decode: buffer too short at offset {off} for stream_flags"
        ))
    })?;
    off += 1;

    // Reject unknown stream flags — bits other than 0 and 1 indicate a
    // future or garbage format; fail loud rather than silently ignore.
    if stream_flags & !0b0000_0011 != 0 {
        return Err(Error::Integrity(format!(
            "UnitRecord decode: unknown stream flags {stream_flags:#04x} (only bits 0-1 are defined)"
        )));
    }

    // Decode streams (Content=0, Meta=1) — each present bit triggers a decode.
    let mut content: Option<AltStreamMeta> = None;
    let mut meta: Option<AltStreamMeta> = None;
    for (kind_idx, slot) in [&mut content, &mut meta].iter_mut().enumerate() {
        if stream_flags & (1u8 << kind_idx) != 0 {
            // ensure we don't read into the CRC
            if off >= body_end {
                return Err(Error::Integrity(format!(
                    "UnitRecord decode: buffer exhausted before stream {kind_idx} data"
                )));
            }
            let (sm, consumed) = decode_stream_meta(&buf[..body_end], off)?;
            off += consumed;
            **slot = Some(sm);
        }
    }
    // C-11: validate the CONTENT stream's fragsize_exp (kind 0) whenever a
    // content stream is present — exactly the kernel driver's
    // `content.present` gate (kernel/sfs_record.c). The meta stream (kind 1)
    // legitimately carries exp = 0 and is exempt. `fragsize = 1 << exp` is
    // computed at many downstream sites; a hostile u8 (up to 255) shifts by
    // >= 64 (panic in debug / undefined in release) and is a memory-DoS
    // amplifier. A legitimate content stream always derives exp into
    // [12, 25] (a 0-byte file takes the 12 floor), so this never rejects a
    // well-formed container.
    if let Some(sm) = &content {
        if !(MIN_FRAGSIZE_EXP..=MAX_FRAGSIZE_EXP).contains(&sm.fragsize_exp) {
            return Err(Error::Integrity(format!(
                "content stream fragsize_exp {} out of range [{MIN_FRAGSIZE_EXP}, {MAX_FRAGSIZE_EXP}]",
                sm.fragsize_exp
            )));
        }
    }
    let streams = [content, meta];

    // concurrent_strains: strains_count:u32 LE + each addr:u64 LE
    // This field was added after the stream bodies but before the CRC.
    // If off == body_end the field is absent (old-format record with 0 strains).
    let concurrent_strains = if off < body_end {
        let strains_count = read_u32_le(buf, off)? as usize;
        off += 4;
        // Bounds check: each entry is 8 bytes.
        let remaining = body_end.saturating_sub(off);
        if strains_count > remaining / 8 {
            return Err(Error::Integrity(
                "UnitRecord decode: strains_count exceeds buffer".into(),
            ));
        }
        let mut strains = Vec::with_capacity(strains_count);
        for _ in 0..strains_count {
            strains.push(read_u64_le(buf, off)?);
            off += 8;
        }
        strains
    } else {
        Vec::new()
    };

    // content_suite: OPTIONAL trailing field after concurrent_strains.
    // If off == body_end the field is absent (an older record, or a record with
    // strains but no suite field) → None.  Both decode byte-compatibly.  The
    // flag byte sits at `off`, the optional u16 at `off + 1`; `off` IS advanced
    // past it because the per-fragment `frag_suites` field follows.
    let content_suite = if off < body_end {
        let flag = *buf.get(off).ok_or_else(|| {
            Error::Integrity(format!(
                "UnitRecord decode: buffer too short at offset {off} for content_suite_flag"
            ))
        })?;
        off += 1;
        match flag {
            0 => None,
            1 => {
                let id_bytes: [u8; 2] = read_bytes(buf, off)?;
                off += 2;
                Some(u16::from_le_bytes(id_bytes))
            }
            other => {
                return Err(Error::Integrity(format!(
                    "UnitRecord decode: invalid content_suite_flag {other} (expected 0 or 1)"
                )));
            }
        }
    } else {
        None
    };

    // frag_suites (per-fragment suites): OPTIONAL trailing field after
    // content_suite.  Absent (off == body_end) → empty (uniform record).
    //   frag_suites_count:u32 LE | suite:u16 LE × count
    let frag_suites = if off < body_end {
        let count = read_u32_le(buf, off)? as usize;
        off += 4;
        // Each entry is 2 bytes; reject a count that exceeds the remaining body.
        let remaining = body_end.saturating_sub(off);
        if count > remaining / 2 {
            return Err(Error::Integrity(
                "UnitRecord decode: frag_suites count exceeds buffer".into(),
            ));
        }
        let mut v = Vec::with_capacity(count);
        for _ in 0..count {
            let id_bytes: [u8; 2] = read_bytes(buf, off)?;
            off += 2;
            v.push(u16::from_le_bytes(id_bytes));
        }
        v
    } else {
        Vec::new()
    };

    // signature: OPTIONAL trailing field after frag_suites.
    // Absent (off == body_end) → None (older record, backward-compat).
    //   sig_flag:u8 (0 = None, 1 = Some) | [64 bytes if Some]
    let signature = if off < body_end {
        let flag = *buf.get(off).ok_or_else(|| {
            Error::Integrity(format!(
                "UnitRecord decode: buffer too short at offset {off} for sig_flag"
            ))
        })?;
        off += 1;
        match flag {
            0 => None,
            1 => {
                let sig: [u8; 64] = read_bytes(buf, off)?;
                off += 64;
                Some(sig)
            }
            other => {
                return Err(Error::Integrity(format!(
                    "UnitRecord decode: invalid sig_flag {other} (expected 0 or 1)"
                )));
            }
        }
    } else {
        None
    };

    // db (D-23): OPTIONAL trailing field after signature.
    // Absent (off == body_end) → None (older record, backward-compat).
    //   db_flag:u8 (0 = None, 1 = Some) | [store 16 | pk 16 | kind 1]
    let db = if off < body_end {
        let flag = *buf.get(off).ok_or_else(|| {
            Error::Integrity(format!(
                "UnitRecord decode: buffer too short at offset {off} for db_flag"
            ))
        })?;
        off += 1;
        match flag {
            0 => None,
            1 => {
                let store: [u8; 16] = read_bytes(buf, off)?;
                off += 16;
                let pk: [u8; 16] = read_bytes(buf, off)?;
                off += 16;
                let kind_byte = *buf.get(off).ok_or_else(|| {
                    Error::Integrity(format!(
                        "UnitRecord decode: buffer too short at offset {off} for db kind"
                    ))
                })?;
                off += 1;
                let kind = match kind_byte {
                    0 => UnitKind::Blob,
                    1 => UnitKind::KvRecord,
                    other => {
                        return Err(Error::Integrity(format!(
                            "UnitRecord decode: invalid db kind {other} (expected 0 or 1)"
                        )));
                    }
                };
                Some(DbHead { store, pk, kind })
            }
            other => {
                return Err(Error::Integrity(format!(
                    "UnitRecord decode: invalid db_flag {other} (expected 0 or 1)"
                )));
            }
        }
    } else {
        None
    };

    // superseded (§5): OPTIONAL trailing field after db.
    // Absent (off == body_end) → empty (pre-item-G record, backward-compat).
    //   superseded_count:u32 LE | addr:u64 LE × count
    let superseded = if off < body_end {
        let count = read_u32_le(buf, off)? as usize;
        off += 4;
        // Each entry is 8 bytes; reject a count that exceeds the remaining body.
        let remaining = body_end.saturating_sub(off);
        if count > remaining / 8 {
            return Err(Error::Integrity(
                "UnitRecord decode: superseded count exceeds buffer".into(),
            ));
        }
        let mut v = Vec::with_capacity(count);
        for _ in 0..count {
            v.push(read_u64_le(buf, off)?);
            off += 8;
        }
        v
    } else {
        Vec::new()
    };

    // binding: OPTIONAL trailing field after superseded.
    // Absent (off == body_end) → None (record written before the field).
    let binding = if off < body_end {
        let flag = buf[off];
        off += 1;
        match flag {
            0 => None,
            1 => {
                let (b, next) = Binding::decode_from(buf, off, body_end)?;
                off = next;
                Some(b)
            }
            other => {
                return Err(Error::Integrity(format!(
                    "UnitRecord decode: invalid bind_flag {other} (expected 0 or 1)"
                )))
            }
        }
    } else {
        None
    };

    // macs: OPTIONAL trailing field after the binding.
    let mut streams = streams;
    if off < body_end {
        let flag = buf[off];
        off += 1;
        match flag {
            0 => {}
            1 => {
                off = decode_macs_into(&mut streams, buf, off, body_end)?;
            }
            other => {
                return Err(Error::Integrity(format!(
                    "UnitRecord decode: invalid mac_flag {other} (expected 0 or 1)"
                )))
            }
        }
    }

    // detached tags: OPTIONAL trailing field after the MACs.
    if off < body_end {
        let flag = buf[off];
        off += 1;
        match flag {
            0 => {}
            1 => {
                use crate::alt::FragTag;
                use crate::crypto::tag::TAG_LEN;
                for sm in streams.iter_mut().flatten() {
                    if off + 4 > body_end {
                        return Err(Error::Integrity("frag_tags: truncated count".into()));
                    }
                    let n = read_u32_le(buf, off)? as usize;
                    off += 4;
                    if n != 0 && n != sm.unit_map.len() {
                        return Err(Error::Integrity(format!(
                            "frag_tags: {n} tags for {} fragments",
                            sm.unit_map.len()
                        )));
                    }
                    if n > (body_end - off) / TAG_LEN {
                        return Err(Error::Integrity("frag_tags: count exceeds buffer".into()));
                    }
                    let mut v: Vec<FragTag> = Vec::with_capacity(n);
                    for _ in 0..n {
                        let mut t = [0u8; TAG_LEN];
                        t.copy_from_slice(&buf[off..off + TAG_LEN]);
                        v.push(t);
                        off += TAG_LEN;
                    }
                    sm.frag_tags = v;
                }
            }
            other => {
                return Err(Error::Integrity(format!(
                    "UnitRecord decode: invalid tag_flag {other} (expected 0 or 1)"
                )))
            }
        }
    }

    // signer's Writer-Set key epoch.
    let mut ws_key_epoch = None;
    if off < body_end {
        let flag = buf[off];
        off += 1;
        match flag {
            0 => {}
            1 => {
                if off + 8 > body_end {
                    return Err(Error::Integrity("ws_key_epoch: truncated".into()));
                }
                ws_key_epoch = Some(read_u64_le(buf, off)?);
                off += 8;
            }
            other => {
                return Err(Error::Integrity(format!(
                    "UnitRecord decode: invalid ke_flag {other} (expected 0 or 1)"
                )))
            }
        }
    }

    // Tolerate trailing zeros added by future versions (forward-compat: skip
    // any remaining bytes between the last parsed field and the CRC).
    // Note: `off` was already validated against `body_end` throughout, so
    // any remaining bytes are within bounds.
    let _ = off; // off may be < body_end if a future field was not parsed here

    Ok(AltRecord {
        uuid,
        streams,
        parent,
        concurrent_strains,
        content_suite,
        frag_suites,
        signature,
        db,
        superseded,
        binding,
        ws_key_epoch,
    })
}

/// Compute the canonical signing payload for this record.
///
/// The payload is the **replica-invariant logical identity** of the write:
/// it is identical across replicas and across at-rest re-encodings
/// (re-cipher, defrag, relocation), so that an Ed25519 signature produced
/// on one device verifies on any other.
///
/// # What is INCLUDED (signed)
///
/// - Magic tag `b"sfsu-sig"` (8 bytes) — domain separator
/// - `uuid` (16 bytes)
/// - stream-present flags `u8` (bit 0 = Content, bit 1 = Meta)
/// - For each PRESENT stream, in order Content then Meta:
///   - `unit_map_len: u32 LE` | `unit_map: u64 LE × n`
///   - `vv_len: u32 LE` | `vv_bytes`
///   - `fragsize_exp: u8`
///   - `last_frag_length: u32 LE`
///
/// # What is EXCLUDED (at-rest / replica-local)
///
/// `locations[]`, `content_suite`, `frag_suites`, `pins`, `parent`,
/// `concurrent_strains`, and `signature` itself are excluded — they are
/// mutable without changing the logical write.  `parent` is
/// EXCLUDED: the parent is a replica-LOCAL history reference, so a fresh
/// import (which has no local predecessor → `parent: None`) would compute a
/// different presence flag than the source replica.  `concurrent_strains` is
/// EXCLUDED: it is a `Vec` of replica-LOCAL `BlockAddr`
/// strain-head pointers — these addresses differ on every replica, so
/// including them made `signing_payload` replica-variant and prevented the
/// original author's signature from re-verifying after import whenever a
/// record had non-empty strains (breaking concurrent same-file convergence in
/// Signed/WriterSet mode).  Each strain head is itself an independently SIGNED
/// record verified on read, so the pointer set carries no authority and need
/// not be signed.  Including either field made `signing_payload`
/// replica-variant and defeated the very "replica-invariant logical identity"
/// property this payload is documented to provide.
pub fn signing_payload(rec: &AltRecord) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();

    // Domain separator
    out.extend_from_slice(b"sfsu-sig");

    // UUID
    out.extend_from_slice(&rec.uuid);

    // stream-present flags
    let mut stream_flags: u8 = 0;
    if rec.streams[StreamKind::Content as usize].is_some() {
        stream_flags |= 0b0000_0001;
    }
    if rec.streams[StreamKind::Meta as usize].is_some() {
        stream_flags |= 0b0000_0010;
    }
    out.push(stream_flags);

    // Per-stream signed fields (Content=0, Meta=1)
    for kind_idx in 0..2usize {
        if let Some(sm) = &rec.streams[kind_idx] {
            // unit_map
            push_u32_le(&mut out, sm.unit_map.len() as u32);
            for &v in &sm.unit_map {
                push_u64_le(&mut out, v);
            }
            // vv
            let vv_bytes = sm.vv.to_bytes();
            push_u32_le(&mut out, vv_bytes.len() as u32);
            out.extend_from_slice(&vv_bytes);
            // geometry
            out.push(sm.fragsize_exp);
            push_u32_le(&mut out, sm.last_frag_length);
        }
    }

    // concurrent_strains is EXCLUDED: replica-local
    // BlockAddr pointers must not be in the cross-replica signed payload.

    // db (D-23): INCLUDED when present — store/pk/kind are the record's
    // logical identity, so a multi-user writer cannot forge which store/pk a
    // record belongs to.  Appended ONLY when `Some`: a blob unit (`db: None`)
    // — which is every file — appends nothing, so its
    // signing payload is byte-identical to before and existing signatures
    // still verify.  It is replica-invariant (store/pk/kind are logical, not
    // at-rest addresses), preserving the cross-replica signature property.
    if let Some(db) = &rec.db {
        out.extend_from_slice(b"sfsu-db");
        out.extend_from_slice(&db.store);
        out.extend_from_slice(&db.pk);
        out.push(db.kind as u8);
    }

    // binding: INCLUDED when present.  The names and
    // their version vector are logical, replica-invariant fields; a record
    // without a binding (written before the field) appends nothing, so its
    // signature still verifies.
    if let Some(b) = &rec.binding {
        out.extend_from_slice(b"sfsu-bd");
        b.encode_into(&mut out);
    }

    // fragment MACs: INCLUDED when a stream has them, so
    // a block's bytes are bound to the writer's signature.  A
    // record without MACs appends nothing.
    if rec.has_macs() {
        out.extend_from_slice(b"sfsu-mac");
        encode_macs_into(rec, &mut out);
    }

    // signer's Writer-Set key epoch: INCLUDED when set,
    // so a record keeps the epoch it was signed under whoever relays or
    // re-seals it.
    if let Some(e) = rec.ws_key_epoch {
        out.extend_from_slice(b"sfsu-ke");
        out.extend_from_slice(&e.to_le_bytes());
    }

    out
}

impl AltRecord {
    /// Whether a stream of the record carries fragment MACs.
    pub fn has_macs(&self) -> bool {
        self.streams.iter().flatten().any(|sm| !sm.macs.is_empty())
    }

    /// The record in its layout before v14, for tests (feature
    /// `test-hooks`); a container in format v14 gets no new record in it.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn encode(&self) -> Vec<u8> {
        encode(self)
    }

    /// See [`decode`].
    pub fn decode(buf: &[u8]) -> Result<Self> {
        decode(buf)
    }

    /// See [`signing_payload`].
    pub fn signing_payload(&self) -> Vec<u8> {
        signing_payload(self)
    }
}

/// `per present stream: n:u32 LE | n × 32`, the record field and the
/// signed tail share it.
fn encode_macs_into(rec: &AltRecord, out: &mut Vec<u8>) {
    for sm in rec.streams.iter().flatten() {
        push_u32_le(out, sm.macs.len() as u32);
        for m in &sm.macs {
            out.extend_from_slice(m);
        }
    }
}

/// Reads the MAC lists of the present streams (see `encode_macs_into`) into
/// `streams`; a list is empty or as long as the stream's `unit_map`.
fn decode_macs_into(streams: &mut [Option<AltStreamMeta>; 2], buf: &[u8], mut off: usize, end: usize) -> Result<usize> {
    for sm in streams.iter_mut().flatten() {
        let (macs, next) = decode_mac_list(buf, off, end, sm.unit_map.len())?;
        sm.macs = macs;
        off = next;
    }
    Ok(off)
}

fn decode_mac_list(buf: &[u8], mut off: usize, end: usize, frags: usize) -> Result<(Vec<crate::crypto::integrity::FragMac>, usize)> {
    use crate::crypto::integrity::MAC_LEN;
    if off + 4 > end {
        return Err(Error::Integrity("macs: truncated count".into()));
    }
    let n = read_u32_le(buf, off)? as usize;
    off += 4;
    if n != 0 && n != frags {
        return Err(Error::Integrity(format!("macs: {n} MACs for {frags} fragments")));
    }
    if n > (end - off) / MAC_LEN {
        return Err(Error::Integrity("macs: count exceeds buffer".into()));
    }
    let mut v = Vec::with_capacity(n);
    for _ in 0..n {
        let mut m = [0u8; MAC_LEN];
        m.copy_from_slice(&buf[off..off + MAC_LEN]);
        v.push(m);
        off += MAC_LEN;
    }
    Ok((v, off))
}

// ── Signing-payload parser ───────────────────────────────────────────────────

/// The signed fields of one stream, parsed back out of a [`signing_payload`]
/// byte blob.
///
/// `import_record` uses this to SOURCE every signed field it builds the imported
/// unit from out of the verified payload (single source of truth) rather than
/// from the projection's redundant — and unsigned — copies.  See
/// [`parse_payload`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltParsedStream {
    /// `unit_map[i]` = version counter of fragment *i* (signed).
    pub unit_map: Vec<BlockVersion>,
    /// Serialized version-vector bytes (`VersionVector::to_bytes` form, signed).
    pub vv_bytes: Vec<u8>,
    /// Fragment-size exponent (signed).
    pub fragsize_exp: u8,
    /// Last-fragment byte length (signed).
    pub last_frag_length: u32,
    /// Fragment MACs (signed); empty when the record had none.
    pub macs: Vec<crate::crypto::integrity::FragMac>,
}

/// The signed-field view of a whole record, parsed from a verified
/// [`signing_payload`] blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltParsedPayload {
    /// The 16-byte unit UUID (signed).
    pub uuid: Uuid,
    /// Content stream's signed fields, if the Content stream was present.
    pub content: Option<AltParsedStream>,
    /// Meta stream's signed fields, if the Meta stream was present.
    pub meta: Option<AltParsedStream>,
    /// The signed NoSQL head, if the record had one.
    pub db: Option<DbHead>,
    /// The signed binding, if the record had one.
    pub binding: Option<Binding>,
    /// The signer's Writer-Set key epoch, if the record had one.
    pub ws_key_epoch: Option<u64>,
}

/// Parse a [`signing_payload`] byte blob back into its signed fields.
///
/// This is the inverse of `signing_payload()` and is used by `import_record`
/// AFTER the Ed25519 signature has verified, so that every signed field used to
/// build the imported unit comes from the verified payload — not from the
/// projection's separate, unsigned copies, which anybody could have changed.
///
/// # Panic-free / hostile-input contract
///
/// The input is an attacker-influenced blob (carried inside a sync projection):
/// every length prefix is bounds-checked against the remaining buffer before any
/// allocation or slice, and a trailing-garbage check rejects a payload that has
/// leftover bytes.  Returns `Err(Integrity)` — never panics — on any
/// truncation, oversized length, unknown flag bit, or trailing junk.
pub fn parse_payload(buf: &[u8]) -> Result<AltParsedPayload> {
    // Layout (see signing_payload):
    //   b"sfsu-sig" (8) | uuid (16) | stream_flags:u8
    //   | [per present stream, Content then Meta:
    //        unit_map_len:u32 | unit_map:u64×n | vv_len:u32 | vv_bytes
    //        | fragsize_exp:u8 | last_frag_length:u32 ]
    // (concurrent_strains is EXCLUDED from the signed payload)
    let mut off = 0usize;

    // Domain separator.
    let magic = buf
        .get(off..off + 8)
        .ok_or_else(|| Error::Integrity("signing_payload: too short for magic".into()))?;
    if magic != b"sfsu-sig" {
        return Err(Error::Integrity("signing_payload: bad magic".into()));
    }
    off += 8;

    // UUID.
    let uuid: Uuid = read_bytes(buf, off)?;
    off += 16;

    // stream_flags.
    let stream_flags = *buf
        .get(off)
        .ok_or_else(|| Error::Integrity("signing_payload: too short for stream_flags".into()))?;
    off += 1;
    if stream_flags & !0b0000_0011 != 0 {
        return Err(Error::Integrity(format!(
            "signing_payload: unknown stream flags {stream_flags:#04x}"
        )));
    }

    // Per-stream signed fields (Content=bit0, Meta=bit1), in order.
    let mut streams: [Option<AltParsedStream>; 2] = [None, None];
    for (idx, slot) in streams.iter_mut().enumerate() {
        if stream_flags & (1u8 << idx) == 0 {
            continue;
        }
        // unit_map_len — bound before allocating (each entry 8 bytes).
        let map_len = read_u32_le(buf, off)? as usize;
        off += 4;
        let remaining = buf.len().saturating_sub(off);
        if map_len > remaining / 8 {
            return Err(Error::Integrity(
                "signing_payload: unit_map length exceeds buffer".into(),
            ));
        }
        let mut unit_map = Vec::with_capacity(map_len);
        for _ in 0..map_len {
            unit_map.push(read_u64_le(buf, off)?);
            off += 8;
        }
        // vv_len + vv_bytes — bounds-checked by .get().
        let vv_len = read_u32_le(buf, off)? as usize;
        off += 4;
        let vv_bytes = buf
            .get(off..off + vv_len)
            .ok_or_else(|| Error::Integrity("signing_payload: vv_bytes truncated".into()))?
            .to_vec();
        off += vv_len;
        // fragsize_exp.
        let fragsize_exp = *buf.get(off).ok_or_else(|| {
            Error::Integrity("signing_payload: too short for fragsize_exp".into())
        })?;
        off += 1;
        // last_frag_length.
        let last_frag_length = read_u32_le(buf, off)?;
        off += 4;

        *slot = Some(AltParsedStream {
            unit_map,
            vv_bytes,
            fragsize_exp,
            last_frag_length,
            macs: Vec::new(),
        });
    }
    let [content, meta] = streams;

    // concurrent_strains is EXCLUDED from the signed payload:
    // it is a replica-local pointer set and carries no cross-replica authority.

    // Optional tails, in this order: db (`sfsu-db`), binding (`sfsu-bd`).
    // Before rc.3 the db tail was not parsed and a signed KV record failed
    // here with trailing bytes.
    let mut db = None;
    if buf.get(off..off + 7) == Some(b"sfsu-db") {
        off += 7;
        let store: [u8; 16] = read_bytes(buf, off)?;
        off += 16;
        let pk: [u8; 16] = read_bytes(buf, off)?;
        off += 16;
        let kind = match buf.get(off) {
            Some(0) => UnitKind::Blob,
            Some(1) => UnitKind::KvRecord,
            _ => return Err(Error::Integrity("signing_payload: bad db kind".into())),
        };
        off += 1;
        db = Some(DbHead { store, pk, kind });
    }
    let mut binding = None;
    if buf.get(off..off + 7) == Some(b"sfsu-bd") {
        off += 7;
        let (b, next) = Binding::decode_from(buf, off, buf.len())?;
        off = next;
        binding = Some(b);
    }
    let mut content = content;
    let mut meta = meta;
    if buf.get(off..off + 8) == Some(b"sfsu-mac") {
        off += 8;
        for sig in [&mut content, &mut meta].into_iter().flatten() {
            let (macs, next) = decode_mac_list(buf, off, buf.len(), sig.unit_map.len())?;
            sig.macs = macs;
            off = next;
        }
    }
    let mut ws_key_epoch = None;
    if buf.get(off..off + 7) == Some(b"sfsu-ke") {
        off += 7;
        let e: [u8; 8] = read_bytes(buf, off)?;
        off += 8;
        ws_key_epoch = Some(u64::from_le_bytes(e));
    }

    // No trailing garbage: a well-formed payload is fully consumed.
    if off != buf.len() {
        return Err(Error::Integrity(format!(
            "signing_payload: {} trailing bytes after parse",
            buf.len() - off
        )));
    }

    Ok(AltParsedPayload {
        uuid,
        content,
        meta,
        db,
        binding,
        ws_key_epoch,
    })
}

// ─── Unit tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    //! The record tests from before v14 (formerly in `unit.rs`), on the
    //! reader of the old layout.

    use super::*;

    // ── helpers ───────────────────────────────────────────────────────────────

    fn make_uuid(seed: u8) -> Uuid {
        [seed; 16]
    }

    fn make_vv(bumps: &[(u16, u32)]) -> VersionVector {
        let mut vv = VersionVector::new();
        for &(alias, count) in bumps {
            for _ in 0..count {
                vv.bump(alias).unwrap();
            }
        }
        vv
    }

    fn make_stream(n_frags: u32, n_pins: usize) -> AltStreamMeta {
        let unit_map: Vec<u64> = (0..n_frags).map(|i| i as u64 + 1).collect();
        // locations parallel to unit_map: distinct, block-aligned addresses.
        let locations: Vec<BlockLoc> = (0..n_frags)
            .map(|i| BlockLoc {
                addr: 0x2000 + i as u64 * 0x1000,
                len: 4096,
            })
            .collect();
        let vv = make_vv(&[(0, 3)]);
        let fragsize_exp = 12u8;
        let last_frag_length = if n_frags == 0 { 0 } else { 1024 };
        let pins = (0..n_pins)
            .map(|i| CommitBitmap {
                commit: make_uuid(i as u8),
                bits: if n_frags == 0 {
                    vec![]
                } else {
                    // ceil(n_frags / 8) bytes
                    vec![0xA5u8; (n_frags as usize).div_ceil(8)]
                },
            })
            .collect();
        AltStreamMeta {
            unit_map,
            locations,
            vv,
            fragsize_exp,
            last_frag_length,
            pins,
            macs: Vec::new(),
            frag_tags: Vec::new(),
        }
    }

    // ── UNIT_MAGIC distinctness ───────────────────────────────────────────────

    #[test]
    fn unit_magic_distinct_from_header_magic() {
        use crate::container::header::MAGIC as HEADER_MAGIC;
        assert_ne!(UNIT_MAGIC, HEADER_MAGIC, "UNIT_MAGIC must differ from container header magic");
    }

    // ── encode / decode roundtrips ────────────────────────────────────────────

    #[test]
    fn roundtrip_content_only() {
        let rec = AltRecord {
            uuid: make_uuid(1),
            streams: [Some(make_stream(4, 0)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(rec, decoded);
    }

    #[test]
    fn roundtrip_meta_only() {
        let rec = AltRecord {
            uuid: make_uuid(2),
            streams: [None, Some(make_stream(2, 1))],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(rec, decoded);
    }

    #[test]
    fn roundtrip_both_streams() {
        let rec = AltRecord {
            uuid: make_uuid(3),
            streams: [Some(make_stream(8, 2)), Some(make_stream(1, 1))],
            parent: Some(0x0000_DEAD_BEEF_0000),
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(rec, decoded);
    }

    #[test]
    fn roundtrip_with_parent_some() {
        let rec = AltRecord {
            uuid: make_uuid(4),
            streams: [Some(make_stream(1, 0)), None],
            parent: Some(4096),
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(rec.parent, decoded.parent);
        assert_eq!(rec, decoded);
    }

    #[test]
    fn roundtrip_with_parent_none() {
        let rec = AltRecord {
            uuid: make_uuid(5),
            streams: [None, Some(make_stream(3, 0))],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(rec.parent, decoded.parent);
        assert_eq!(rec, decoded);
    }

    #[test]
    fn roundtrip_empty_unit_map() {
        let rec = AltRecord {
            uuid: make_uuid(6),
            streams: [Some(make_stream(0, 0)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(rec, decoded);
    }

    #[test]
    fn roundtrip_locations_parallel_to_unit_map() {
        // locations must survive encode/decode and stay parallel to unit_map.
        let rec = AltRecord {
            uuid: make_uuid(0x7C),
            streams: [Some(make_stream(5, 0)), Some(make_stream(2, 1))],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(rec, decoded);
        let content = decoded.streams[0].as_ref().unwrap();
        assert_eq!(content.locations.len(), content.unit_map.len());
        assert_eq!(content.locations[0], BlockLoc { addr: 0x2000, len: 4096 });
        assert_eq!(content.locations[4], BlockLoc { addr: 0x6000, len: 4096 });
    }

    #[test]
    fn roundtrip_empty_locations() {
        let rec = AltRecord {
            uuid: make_uuid(0x7D),
            streams: [
                Some(AltStreamMeta {
                    unit_map: vec![],
                    locations: vec![],
                    vv: VersionVector::new(),
                    fragsize_exp: 12,
                    last_frag_length: 0,
                    pins: vec![],
                    macs: Vec::new(),
                    frag_tags: Vec::new(),
                }),
                None,
            ],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(rec, decoded);
        assert!(decoded.streams[0].as_ref().unwrap().locations.is_empty());
    }

    #[test]
    fn roundtrip_nonempty_unit_map() {
        let rec = AltRecord {
            uuid: make_uuid(7),
            streams: [Some(make_stream(16, 0)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(rec, decoded);
    }

    #[test]
    fn roundtrip_zero_pins() {
        let rec = AltRecord {
            uuid: make_uuid(8),
            streams: [Some(make_stream(4, 0)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).unwrap();
        assert_eq!(rec, decoded);
        assert!(decoded.streams[0].as_ref().unwrap().pins.is_empty());
    }

    #[test]
    fn roundtrip_one_pin() {
        let rec = AltRecord {
            uuid: make_uuid(9),
            streams: [Some(make_stream(8, 1)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).unwrap();
        assert_eq!(rec, decoded);
        assert_eq!(decoded.streams[0].as_ref().unwrap().pins.len(), 1);
    }

    #[test]
    fn roundtrip_many_pins() {
        let rec = AltRecord {
            uuid: make_uuid(10),
            streams: [Some(make_stream(32, 5)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).unwrap();
        assert_eq!(rec, decoded);
        assert_eq!(decoded.streams[0].as_ref().unwrap().pins.len(), 5);
    }

    /// Directory = meta-only unit (D-13).
    #[test]
    fn roundtrip_directory_meta_only() {
        let dir = AltRecord {
            uuid: make_uuid(0xDD),
            streams: [None, Some(make_stream(0, 0))],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = dir.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode failed");
        assert_eq!(dir, decoded);
        assert!(decoded.streams[StreamKind::Content as usize].is_none());
        assert!(decoded.streams[StreamKind::Meta as usize].is_some());
    }

    // ── error cases ───────────────────────────────────────────────────────────

    #[test]
    fn crc_mismatch_returns_err() {
        let rec = AltRecord {
            uuid: make_uuid(11),
            streams: [Some(make_stream(4, 0)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let mut encoded = rec.encode();
        // Flip a byte in the body (not the CRC itself) — index 10 is inside uuid
        let flip_idx = 10;
        encoded[flip_idx] ^= 0xFF;
        let result = AltRecord::decode(&encoded);
        assert!(result.is_err(), "CRC mismatch must return Err");
        match result.unwrap_err() {
            Error::Integrity(_) => {}
            other => panic!("expected Integrity error, got {other:?}"),
        }
    }

    #[test]
    fn wrong_magic_returns_err() {
        let rec = AltRecord {
            uuid: make_uuid(12),
            streams: [None, Some(make_stream(1, 0))],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let mut encoded = rec.encode();
        // Corrupt the magic
        encoded[0] = b'X';
        let result = AltRecord::decode(&encoded);
        assert!(result.is_err(), "wrong magic must return Err");
        match result.unwrap_err() {
            // wrong magic is caught before CRC (magic check comes first)
            Error::Integrity(_) => {}
            other => panic!("expected Integrity error, got {other:?}"),
        }
    }

    #[test]
    fn truncated_buffer_returns_err_not_panic() {
        let rec = AltRecord {
            uuid: make_uuid(13),
            streams: [Some(make_stream(4, 1)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        // Try decoding prefixes of every length — none must panic
        for len in 0..encoded.len() {
            let _ = AltRecord::decode(&encoded[..len]);
            // result can be Ok or Err, but must not panic
        }
    }

    #[test]
    fn empty_buffer_returns_err() {
        let result = AltRecord::decode(&[]);
        assert!(result.is_err());
    }

    #[test]
    fn all_stream_combos_roundtrip() {
        // None/None (degenerate but must roundtrip)
        let rec = AltRecord {
            uuid: make_uuid(0xAA),
            streams: [None, None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("none/none roundtrip failed");
        assert_eq!(rec, decoded);
    }

    // ── I1: huge length prefix with valid CRC must Err before alloc ───────────

    /// Build a record with a crafted `unit_map_len` of 0x0FFF_FFFF in the body,
    /// recompute a valid CRC over that body, and verify decode returns Err
    /// immediately (the bound fires before any large Vec allocation).
    #[test]
    fn huge_unit_map_len_with_valid_crc_returns_err() {
        // Encode a real record so we have the right framing.
        let rec = AltRecord {
            uuid: make_uuid(0xBB),
            streams: [Some(make_stream(0, 0)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let mut encoded = rec.encode();
        // The body (before CRC) ends at encoded.len() - 4.
        let body_end = encoded.len() - 4;

        // Find the offset of unit_map_len inside the encoded body.
        // Layout: UNIT_MAGIC(8) + uuid(16) + parent_flag(1) + stream_flags(1)
        //       = 26 bytes before the first AltStreamMeta.
        // AltStreamMeta starts with unit_map_len:u32.
        let unit_map_len_off = 26usize;

        // Overwrite unit_map_len with 0x0FFF_FFFF.
        let huge: u32 = 0x0FFF_FFFF;
        encoded[unit_map_len_off..unit_map_len_off + 4]
            .copy_from_slice(&huge.to_le_bytes());

        // Recompute CRC over the tampered body so it matches.
        let new_crc = crc32fast::hash(&encoded[..body_end]);
        encoded[body_end..body_end + 4].copy_from_slice(&new_crc.to_le_bytes());

        // decode must return Err (the bound fires, no large alloc).
        let result = AltRecord::decode(&encoded);
        assert!(
            result.is_err(),
            "huge unit_map_len with valid CRC must return Err, not panic or Ok"
        );
    }

    // ── M2: truncation at every prefix for meta-only, both-streams, parent=Some ─

    #[test]
    fn truncated_meta_only_returns_err_not_panic() {
        let rec = AltRecord {
            uuid: make_uuid(0xC0),
            streams: [None, Some(make_stream(3, 1))],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        for len in 0..encoded.len() {
            let _ = AltRecord::decode(&encoded[..len]);
        }
    }

    #[test]
    fn truncated_both_streams_returns_err_not_panic() {
        let rec = AltRecord {
            uuid: make_uuid(0xC1),
            streams: [Some(make_stream(4, 2)), Some(make_stream(2, 1))],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        for len in 0..encoded.len() {
            let _ = AltRecord::decode(&encoded[..len]);
        }
    }

    #[test]
    fn truncated_parent_some_returns_err_not_panic() {
        let rec = AltRecord {
            uuid: make_uuid(0xC2),
            streams: [Some(make_stream(4, 1)), None],
            parent: Some(0xDEAD_BEEF_1234_5678),
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        for len in 0..encoded.len() {
            let _ = AltRecord::decode(&encoded[..len]);
        }
    }

    // ── M3: unknown stream flags must return Err ──────────────────────────────

    #[test]
    fn unknown_stream_flags_returns_err() {
        // Build a valid None/None record, then set stream_flags = 0b0000_0100
        // (bit 2 set — currently undefined), recompute CRC.
        let rec = AltRecord {
            uuid: make_uuid(0xD0),
            streams: [None, None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let mut encoded = rec.encode();
        let body_end = encoded.len() - 4;

        // stream_flags is at offset 8(magic)+16(uuid)+1(parent_flag) = 25.
        let flags_off = 25usize;
        encoded[flags_off] = 0b0000_0100; // unknown bit set

        // Recompute CRC so the check passes and we reach the flags validation.
        let new_crc = crc32fast::hash(&encoded[..body_end]);
        encoded[body_end..body_end + 4].copy_from_slice(&new_crc.to_le_bytes());

        let result = AltRecord::decode(&encoded);
        assert!(result.is_err(), "unknown stream_flags must return Err");
        match result.unwrap_err() {
            Error::Integrity(msg) => {
                assert!(
                    msg.contains("unknown stream flags"),
                    "expected 'unknown stream flags' in error message, got: {msg}"
                );
            }
            other => panic!("expected Integrity error, got {other:?}"),
        }
    }

    // ── content_suite round-trips ─────────────────────────────────────────────

    /// `content_suite: None` round-trips, and the encoded form is byte-identical
    /// to what a record without the field would produce — i.e. a single 0 flag
    /// byte is appended.  This is the legacy-compatible default.
    #[test]
    fn roundtrip_content_suite_none() {
        let rec = AltRecord {
            uuid: make_uuid(0xE0),
            streams: [Some(make_stream(3, 0)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        let decoded = AltRecord::decode(&encoded).expect("decode None");
        assert_eq!(rec, decoded);
        assert_eq!(decoded.content_suite, None);
    }

    /// `content_suite: Some(id)` round-trips for every defined suite id.
    #[test]
    fn roundtrip_content_suite_some() {
        use crate::crypto::{CIPHER_AES256_GCM, CIPHER_NONE, CIPHER_XTS_AES256};
        for id in [CIPHER_NONE, CIPHER_AES256_GCM, CIPHER_XTS_AES256, 0xBEEF_u16] {
            let rec = AltRecord {
                uuid: make_uuid(0xE1),
                streams: [Some(make_stream(2, 1)), Some(make_stream(1, 0))],
                parent: Some(0x1234),
                concurrent_strains: vec![0xAAAA, 0xBBBB],
                content_suite: Some(id),
                frag_suites: Vec::new(),
                signature: None,
                db: None,
                superseded: Vec::new(),
                binding: None,
                ws_key_epoch: None,
            };
            let encoded = rec.encode();
            let decoded = AltRecord::decode(&encoded).expect("decode Some");
            assert_eq!(rec, decoded, "content_suite Some({id}) must round-trip");
            assert_eq!(decoded.content_suite, Some(id));
        }
    }

    /// A MIXED record — non-empty `frag_suites` (per-fragment suites) — round-trips
    /// byte-exactly, including the empty (uniform) case.
    #[test]
    fn roundtrip_frag_suites_mixed() {
        use crate::crypto::{CIPHER_AES256_GCM, CIPHER_NONE, CIPHER_XTS_AES256};
        // Empty (uniform) round-trips as empty.
        let uniform = AltRecord {
            uuid: make_uuid(0xD2),
            streams: [Some(make_stream(3, 0)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: Some(CIPHER_AES256_GCM),
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let d = AltRecord::decode(&uniform.encode()).expect("decode uniform");
        assert_eq!(uniform, d);
        assert!(d.frag_suites.is_empty());

        // Mixed per-fragment suites round-trip element-for-element.
        let mixed = AltRecord {
            uuid: make_uuid(0xD3),
            streams: [Some(make_stream(3, 1)), Some(make_stream(2, 0))],
            parent: Some(0x99),
            concurrent_strains: vec![0x1],
            content_suite: Some(CIPHER_AES256_GCM),
            frag_suites: vec![CIPHER_AES256_GCM, CIPHER_XTS_AES256, CIPHER_NONE],
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let d = AltRecord::decode(&mixed.encode()).expect("decode mixed");
        assert_eq!(mixed, d, "mixed frag_suites must round-trip");
        assert_eq!(
            d.frag_suites,
            vec![CIPHER_AES256_GCM, CIPHER_XTS_AES256, CIPHER_NONE]
        );
    }

    /// An older record (encoded WITHOUT the content_suite trailing field) still
    /// decodes, yielding `content_suite: None`.  We simulate the old wire form by
    /// truncating the suite flag byte and recomputing the CRC.
    #[test]
    fn legacy_record_without_content_suite_decodes_to_none() {
        let rec = AltRecord {
            uuid: make_uuid(0xE2),
            streams: [Some(make_stream(2, 0)), None],
            parent: None,
            concurrent_strains: Vec::new(),
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let encoded = rec.encode();
        // Strip ALL optional trailing fields that sit just before the 4-byte CRC:
        //   1-byte content_suite_flag (0 = None)
        //   4-byte frag_suites_count (0 = empty)
        //   1-byte sig_flag (0 = None)
        //   1-byte db_flag, 4-byte superseded_count
        //   1-byte bind_flag, mac_flag, tag_flag, ke_flag
        //   = 15 bytes total.
        // Recompute the CRC over the shortened body — reproducing exactly the byte
        // layout an older encoder produced (none of those trailing fields present →
        // all decode to their defaults: None / empty / None).
        let body_end = encoded.len() - 4;
        let mut legacy = encoded[..body_end - 15].to_vec(); // drop all optional trailing fields
        let crc = crc32fast::hash(&legacy);
        legacy.extend_from_slice(&crc.to_le_bytes());

        let decoded = AltRecord::decode(&legacy).expect("legacy decode");
        assert_eq!(decoded.content_suite, None);
        assert!(decoded.frag_suites.is_empty());
        assert_eq!(decoded.uuid, rec.uuid);
        assert_eq!(decoded.streams, rec.streams);
    }

    // ── parse_signing_payload ─────────────────────────────────────────────────

    /// `parse_signing_payload` is the exact inverse of `signing_payload()` for
    /// every stream combination, including parent presence and concurrent strains.
    #[test]
    fn parse_signing_payload_roundtrips() {
        let combos = [
            (Some(make_stream(3, 0)), None),
            (None, Some(make_stream(2, 1))),
            (Some(make_stream(4, 2)), Some(make_stream(1, 0))),
            (Some(make_stream(0, 0)), None),
            (None, None),
        ];
        for (content, meta) in combos {
            for (parent, strains) in [
                (None, Vec::new()),
                (Some(0xDEAD_u64), vec![0x1111_u64, 0x2222]),
            ] {
                let rec = AltRecord {
                    uuid: make_uuid(0x5A),
                    streams: [content.clone(), meta.clone()],
                    parent,
                    concurrent_strains: strains.clone(),
                    content_suite: None,
                    frag_suites: Vec::new(),
                    signature: None,
                    db: None,
                    superseded: Vec::new(),
                    binding: None,
                    ws_key_epoch: None,
                };
                let payload = rec.signing_payload();
                let parsed = parse_payload(&payload).expect("parse ok");

                assert_eq!(parsed.uuid, rec.uuid);
                let _ = parent; // parent is no longer part of signing_payload
                let _ = &strains; // concurrent_strains is no longer in signing_payload (strains-fix)
                for (idx, sm) in [&content, &meta].iter().enumerate() {
                    let got = if idx == 0 { &parsed.content } else { &parsed.meta };
                    match (sm, got) {
                        (Some(sm), Some(p)) => {
                            assert_eq!(p.unit_map, sm.unit_map);
                            assert_eq!(p.vv_bytes, sm.vv.to_bytes());
                            assert_eq!(p.fragsize_exp, sm.fragsize_exp);
                            assert_eq!(p.last_frag_length, sm.last_frag_length);
                        }
                        (None, None) => {}
                        _ => panic!("stream presence mismatch at idx {idx}"),
                    }
                }
            }
        }
    }

    /// Hostile input: truncation at every prefix, a bad magic, a huge unit_map_len
    /// with a valid magic, and trailing garbage — all must return Err, never panic.
    #[test]
    fn parse_signing_payload_hostile_input_returns_err_not_panic() {
        let rec = AltRecord {
            uuid: make_uuid(0x5B),
            streams: [Some(make_stream(3, 0)), Some(make_stream(2, 0))],
            parent: Some(0x99),
            concurrent_strains: vec![0x1],
            content_suite: None,
            frag_suites: Vec::new(),
            signature: None,
            db: None,
            superseded: Vec::new(),
            binding: None,
            ws_key_epoch: None,
        };
        let payload = rec.signing_payload();

        // Truncation at every prefix must not panic.
        for len in 0..payload.len() {
            let _ = parse_payload(&payload[..len]);
        }

        // Full payload parses.
        assert!(parse_payload(&payload).is_ok());

        // Bad magic.
        let mut bad_magic = payload.clone();
        bad_magic[0] ^= 0xFF;
        assert!(parse_payload(&bad_magic).is_err());

        // Huge unit_map_len (content stream length prefix sits at offset 25:
        // magic(8) + uuid(16) + stream_flags(1)).
        let mut huge = payload.clone();
        huge[25..29].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        assert!(parse_payload(&huge).is_err());

        // Trailing garbage.
        let mut trailing = payload.clone();
        trailing.push(0xAB);
        assert!(parse_payload(&trailing).is_err());
    }
}
