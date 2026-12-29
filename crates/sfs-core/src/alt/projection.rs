//! Record projections of the layouts before v14: the transport envelope and
//! the plaintext inside it.
//!
//! # Envelope
//!
//! Two forms are read, with AES-256-GCM under the meta key of the root key
//! (a container with another cipher carries the plaintext in clear):
//!
//! - without key epoch (rc.1, rc.2): `uuid[16] | nonce[12] | ct || tag`,
//!   AAD `uuid || "rec-proj-v1"`; read as the reader's current epoch;
//! - with key epoch: `uuid[16] | "SFe1" | key_epoch u64 LE |
//!   nonce[12] | ct || tag`, AAD `uuid || "rec-proj-v2" || key_epoch`,
//!   under the meta key of the root key of `key_epoch`.
//!
//! [`open`] opens both with one key; [`open_keyed`] takes the key of the
//! epoch the envelope names from a callback (the engine looks it up in its
//! key ring).
//!
//! # Plaintext
//!
//! ```text
//! key_len:u32 | key | fragsize_exp:u8 | last_frag_length:u32 | n_frags:u32
//!   | unit_map (n × u64) | vv_len:u32 | vv
//!   | [sig:64 | payload_len:u32 | signing_payload]      (Signed, WriterSet)
//!   | ["MSx1" | has_content:u8 | meta_present:u8
//!        | [meta_version:u64 | meta_vv_len:u32 | meta_vv | meta_len:u32 | meta]]
//!   | ["BDx1" | binding]
//! ```
//!
//! All integers are little-endian.  [`parse`] reads it with its trailers;
//! [`to_v14`] brings it into the content of the projection v14
//! ([`crate::version::projection::RecordProjection`]), which the import
//! reads.

use crate::alt::record::{AltRecord, AltStreamMeta};
use crate::block::BlockVersion;
use crate::container::header::SignMode;
use crate::crypto::AeadAes256Gcm;
use crate::unit::{Binding, DbHead, Uuid};
use crate::version::projection::RecordProjection;
use crate::version::vector::VersionVector;
use crate::{Error, Result};

/// Envelope magic with key epoch: the epoch follows in clear.
pub const EPOCH_MAGIC: &[u8; 4] = b"SFe1";

/// AAD of the envelope without key epoch: `uuid || "rec-proj-v1"`.
fn aad_v1(uuid: &[u8; 16]) -> [u8; 16 + 11] {
    let mut aad = [0u8; 16 + 11];
    aad[..16].copy_from_slice(uuid);
    aad[16..].copy_from_slice(b"rec-proj-v1");
    aad
}

/// AAD of the envelope with key epoch:
/// `uuid || "rec-proj-v2" || key_epoch (u64 LE)`.
pub fn aad_with_epoch(uuid: &[u8; 16], key_epoch: u64) -> [u8; 16 + 11 + 8] {
    let mut aad = [0u8; 16 + 11 + 8];
    aad[..16].copy_from_slice(uuid);
    aad[16..27].copy_from_slice(b"rec-proj-v2");
    aad[27..].copy_from_slice(&key_epoch.to_le_bytes());
    aad
}

/// The key epoch an envelope names in clear, `None` for the envelope without.
pub fn epoch(opaque: &[u8]) -> Option<u64> {
    if opaque.len() >= 28 && &opaque[16..20] == EPOCH_MAGIC {
        Some(u64::from_le_bytes(opaque[20..28].try_into().expect("slice is 8 bytes")))
    } else {
        None
    }
}

/// Opens a GCM envelope of either form under `meta_key` (the meta key of the
/// root key the envelope is sealed under).  Returns
/// `(uuid, key_epoch, plaintext)`; `key_epoch` is `None` for the envelope
/// without epoch.
pub fn open(meta_key: &[u8; 32], opaque: &[u8]) -> Result<([u8; 16], Option<u64>, Vec<u8>)> {
    open_keyed(meta_key, &|_| Ok(*meta_key), opaque)
}

/// Opens a GCM envelope of either form.  `current_meta_key` opens the
/// envelope without epoch; the one with epoch opens under
/// `meta_key_of_epoch(key_epoch)`, which fails with
/// [`Error::KeyUnavailable`] when the replica holds no key of that epoch.
/// Returns `(uuid, key_epoch, plaintext)`, `key_epoch` `None` for the
/// envelope without epoch.
pub fn open_keyed(
    current_meta_key: &[u8; 32],
    meta_key_of_epoch: &dyn Fn(u64) -> Result<[u8; 32]>,
    opaque: &[u8],
) -> Result<([u8; 16], Option<u64>, Vec<u8>)> {
    let uuid = uuid_prefix(opaque)?;
    let without_epoch = || -> Result<Vec<u8>> {
        if opaque.len() < 16 + 12 + 16 {
            return Err(Error::Integrity(
                "import_record: GCM blob too short (need uuid+nonce+tag)".into(),
            ));
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&opaque[16..28]);
        AeadAes256Gcm::open_with_nonce(current_meta_key, &nonce, &aad_v1(&uuid), &opaque[28..])
    };
    let Some(key_epoch) = epoch(opaque) else {
        return Ok((uuid, None, without_epoch()?));
    };
    let body = &opaque[28..];
    let with_epoch = || -> Result<Vec<u8>> {
        let meta_key = meta_key_of_epoch(key_epoch)?;
        if body.len() < 12 + 16 {
            return Err(Error::Integrity(
                "import_record: GCM blob too short (need uuid+epoch+nonce+tag)".into(),
            ));
        }
        let mut nonce = [0u8; 12];
        nonce.copy_from_slice(&body[..12]);
        AeadAes256Gcm::open_with_nonce(&meta_key, &nonce, &aad_with_epoch(&uuid, key_epoch), &body[12..])
    };
    match with_epoch() {
        Ok(p) => Ok((uuid, Some(key_epoch), p)),
        // An envelope without epoch whose random nonce happens to start
        // with the magic (2^-32) opens in the old form; otherwise the
        // error of the epoch form stands.
        Err(e) => match without_epoch() {
            Ok(p) => Ok((uuid, None, p)),
            Err(_) => Err(e),
        },
    }
}

/// Opens an envelope of a container without encryption: `uuid | plaintext`
/// or `uuid | "SFe1" | key_epoch | plaintext`.
pub fn open_unencrypted(opaque: &[u8]) -> Result<([u8; 16], Option<u64>, Vec<u8>)> {
    let uuid = uuid_prefix(opaque)?;
    match epoch(opaque) {
        None => Ok((uuid, None, opaque[16..].to_vec())),
        Some(e) => Ok((uuid, Some(e), opaque[28..].to_vec())),
    }
}

fn uuid_prefix(opaque: &[u8]) -> Result<[u8; 16]> {
    if opaque.len() < 16 {
        return Err(Error::Integrity(
            "import_record: opaque blob too short (need ≥ 16 bytes for uuid)".into(),
        ));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&opaque[..16]);
    Ok(uuid)
}

/// The signature block of a projection of a signed container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltSignedPart {
    /// Ed25519 signature over `payload`.
    pub sig: [u8; 64],
    /// The signing payload ([`crate::alt::record::signing_payload`] form).
    pub payload: Vec<u8>,
}

/// The meta stream carried by a projection (`MSx1` trailer).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltMetaPart {
    /// The version of the meta block (`unit_map[0]` of the meta stream).
    pub version: BlockVersion,
    /// The version vector of the meta stream, `VersionVector::to_bytes` form.
    pub vv_bytes: Vec<u8>,
    /// The meta block, plaintext.
    pub plain: Vec<u8>,
}

/// A projection plaintext, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltProjection {
    /// The catalog key of the unit.
    pub key: Vec<u8>,
    /// Fragment-size exponent of the content stream.
    pub fragsize_exp: u8,
    /// Length of the last content fragment.
    pub last_frag_length: u32,
    /// Content stream: version of every fragment.
    pub unit_map: Vec<BlockVersion>,
    /// Content stream: version vector, `VersionVector::to_bytes` form.
    pub vv_bytes: Vec<u8>,
    /// The signature block; `Some` in every sign mode but `Unsigned`.
    pub signature: Option<AltSignedPart>,
    /// `false` when the unit has no content stream (a directory): the
    /// `MSx1` trailer says so; without the trailer `true`.
    pub has_content: bool,
    /// The `MSx1` trailer's meta stream, if it carries one.
    pub meta: Option<AltMetaPart>,
    /// The `BDx1` trailer's binding, if the projection has one.
    pub binding: Option<Binding>,
}

/// The part of a projection plaintext before the trailers: the content
/// section and the signature block.  [`parse_head`] reads it, so that the
/// signature can be checked before [`parse_trailers`] reads what follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltHead {
    /// The catalog key of the unit.
    pub key: Vec<u8>,
    /// Fragment-size exponent of the content stream.
    pub fragsize_exp: u8,
    /// Length of the last content fragment.
    pub last_frag_length: u32,
    /// Content stream: version of every fragment.
    pub unit_map: Vec<BlockVersion>,
    /// Content stream: version vector, `VersionVector::to_bytes` form.
    pub vv_bytes: Vec<u8>,
    /// The signature block; `Some` in every sign mode but `Unsigned`.
    pub signature: Option<AltSignedPart>,
    /// Where the trailers start in the plaintext.
    pub trailers_at: usize,
}

/// The trailers of a projection plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AltTrailers {
    /// `false` when the unit has no content stream (a directory): the
    /// `MSx1` trailer says so; without the trailer `true`.
    pub has_content: bool,
    /// The `MSx1` trailer's meta stream, if it carries one.
    pub meta: Option<AltMetaPart>,
    /// The `BDx1` trailer's binding, if the projection has one.
    pub binding: Option<Binding>,
}

/// Reads a projection plaintext of a container of `sign_mode`: head and
/// trailers ([`parse_head`], [`parse_trailers`]).  Bytes after the last known
/// trailer are not read.  Never panics: every length is checked against the
/// remaining bytes before it is used.
pub fn parse(plain: &[u8], sign_mode: SignMode) -> Result<AltProjection> {
    let h = parse_head(plain, sign_mode)?;
    let t = parse_trailers(plain, h.trailers_at)?;
    Ok(AltProjection {
        key: h.key,
        fragsize_exp: h.fragsize_exp,
        last_frag_length: h.last_frag_length,
        unit_map: h.unit_map,
        vv_bytes: h.vv_bytes,
        signature: h.signature,
        has_content: t.has_content,
        meta: t.meta,
        binding: t.binding,
    })
}

/// Reads the content section and, in every sign mode but `Unsigned`, the
/// signature block of a projection plaintext.
pub fn parse_head(plain: &[u8], sign_mode: SignMode) -> Result<AltHead> {
    let short = |what: &str| Error::Integrity(format!("import_record: projection too short ({what})"));
    let mut off = 0usize;
    let take = |off: &mut usize, n: usize, what: &str| -> Result<std::ops::Range<usize>> {
        let end = off
            .checked_add(n)
            .filter(|&e| e <= plain.len())
            .ok_or_else(|| short(what))?;
        let r = *off..end;
        *off = end;
        Ok(r)
    };
    let u32_at = |r: std::ops::Range<usize>| u32::from_le_bytes(plain[r].try_into().unwrap()) as usize;

    let key_len = u32_at(take(&mut off, 4, "key_len")?);
    let key = plain[take(&mut off, key_len, "key bytes")?].to_vec();
    let fragsize_exp = plain[take(&mut off, 1, "fragsize_exp")?][0];
    let last_frag_length = u32::from_le_bytes(plain[take(&mut off, 4, "last_frag_length")?].try_into().unwrap());
    let n_frags = u32_at(take(&mut off, 4, "n_frags")?);
    let map = take(&mut off, n_frags.checked_mul(8).ok_or_else(|| short("unit_map"))?, "unit_map")?;
    let unit_map = plain[map].chunks_exact(8).map(|c| u64::from_le_bytes(c.try_into().unwrap())).collect();
    let vv_len = u32_at(take(&mut off, 4, "vv_len")?);
    let vv_bytes = plain[take(&mut off, vv_len, "vv_bytes")?].to_vec();

    let signature = if sign_mode == SignMode::Unsigned {
        None
    } else {
        let mode = if sign_mode == SignMode::WriterSet { "WriterSet" } else { "Signed" };
        if plain.len() < off + 64 + 4 {
            return Err(Error::Integrity(format!(
                "import_record: {mode} projection missing signature block"
            )));
        }
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&plain[take(&mut off, 64, "signature")?]);
        let payload_len = u32_at(take(&mut off, 4, "payload_len")?);
        let payload = plain[take(&mut off, payload_len, "signing_payload")?].to_vec();
        Some(AltSignedPart { sig, payload })
    };

    Ok(AltHead {
        key,
        fragsize_exp,
        last_frag_length,
        unit_map,
        vv_bytes,
        signature,
        trailers_at: off,
    })
}

/// Reads the `MSx1` meta trailer and the `BDx1` binding trailer that start at
/// `at` (`AltHead::trailers_at`).
pub fn parse_trailers(plain: &[u8], at: usize) -> Result<AltTrailers> {
    let short = |what: &str| Error::Integrity(format!("import_record: projection too short ({what})"));
    let mut off = at;
    let take = |off: &mut usize, n: usize, what: &str| -> Result<std::ops::Range<usize>> {
        let end = off
            .checked_add(n)
            .filter(|&e| e <= plain.len())
            .ok_or_else(|| short(what))?;
        let r = *off..end;
        *off = end;
        Ok(r)
    };
    let u32_at = |r: std::ops::Range<usize>| u32::from_le_bytes(plain[r].try_into().unwrap()) as usize;

    // MSx1: magic, has_content and meta_present are 6 bytes.
    let mut has_content = true;
    let mut meta = None;
    if plain.len() >= off + 6 && &plain[off..off + 4] == b"MSx1" {
        off += 4;
        has_content = plain[off] != 0;
        let meta_present = plain[off + 1] != 0;
        off += 2;
        if meta_present {
            let version = u64::from_le_bytes(
                plain[take(&mut off, 8, "meta version")?].try_into().unwrap(),
            );
            let mvv_len = u32_at(take(&mut off, 4, "meta vv_len")?);
            let vv_bytes = plain[take(&mut off, mvv_len, "meta vv bytes")?].to_vec();
            let meta_len = u32_at(take(&mut off, 4, "meta_len")?);
            let meta_plain = plain[take(&mut off, meta_len, "meta bytes")?].to_vec();
            meta = Some(AltMetaPart { version, vv_bytes, plain: meta_plain });
        }
    }

    // BDx1: the binding of the unit.
    let mut binding = None;
    if plain.len() >= off + 4 && &plain[off..off + 4] == b"BDx1" {
        off += 4;
        let (b, next) = Binding::decode_from(plain, off, plain.len())?;
        off = next;
        binding = Some(b);
    }
    let _ = off;

    Ok(AltTrailers { has_content, meta, binding })
}

/// A projection plaintext before v14 ([`parse`]) of the unit `uuid` in the
/// content of the projection v14: catalog key, signed part, metadata.
///
/// - With a signature block (Signed, WriterSet): the signed part is its
///   payload with its signature.  The copies the old plaintext carries
///   beside it must agree with it, else `Err(Integrity)` (tampered): the
///   content section (presence, versions, geometry, version vector), the
///   version and version vector of the `MSx1` meta stream (presence
///   included) and a `BDx1` binding.  The signed part names every field the
///   import reads; the copies are not carried on.
/// - Without (Unsigned): the projection has no signed part.  Its old signed
///   part is built from its fields as a record before v14 has it
///   ([`crate::alt::record::signing_payload`], no signature): the content
///   section, the `MSx1` meta stream with the stored length
///   `meta_stored_len` gives its block here (`fragsize_exp` 0), the `BDx1`
///   binding and `db`.  The projection carries no NoSQL head; `db` is the
///   one the importer keeps (its record of the unit), as the import before
///   v14 kept it.
pub fn to_v14(
    p: AltProjection,
    uuid: &Uuid,
    db: Option<DbHead>,
    meta_stored_len: &dyn Fn(usize) -> usize,
) -> Result<RecordProjection> {
    let meta_plain = p.meta.as_ref().map(|m| m.plain.clone());
    let Some(AltSignedPart { sig, payload }) = p.signature.clone() else {
        let payload = unsigned_payload(&p, uuid, db, meta_stored_len)?;
        return Ok(RecordProjection { key: p.key, payload, signature: None, meta: meta_plain });
    };
    let tampered = |what: &str| -> Result<()> {
        Err(Error::Integrity(format!(
            "import_record: projection {what} disagrees with signed payload (tampered)"
        )))
    };
    let part = crate::unit::parse_signed_part(&payload, Some(sig))?;
    match &part.streams[0] {
        Some(c) => {
            if !p.has_content {
                tampered("content presence")?;
            }
            if c.versions != p.unit_map {
                tampered("unit_map")?;
            }
            if c.fragsize_exp != p.fragsize_exp {
                tampered("fragsize_exp")?;
            }
            if c.last_frag_length != p.last_frag_length {
                tampered("last_frag_length")?;
            }
            if c.vv_bytes != VersionVector::from_bytes(&p.vv_bytes)?.to_bytes() {
                tampered("vv")?;
            }
        }
        None if p.has_content => {
            return Err(Error::Integrity(
                "import_record: the signed payload has no Content stream, the projection carries content".into(),
            ));
        }
        None => {}
    }
    match (&part.streams[1], &p.meta) {
        (None, None) => {}
        // A Meta stream without a fragment (an implicit directory) carries
        // no metadata.
        (Some(s), None) if s.versions.is_empty() => {}
        (Some(s), Some(m)) => {
            if s.versions != [m.version] {
                tampered("metadata version")?;
            }
            if s.vv_bytes != VersionVector::from_bytes(&m.vv_bytes)?.to_bytes() {
                tampered("metadata version vector")?;
            }
        }
        _ => tampered("metadata presence")?,
    }
    if p.binding.is_some() && p.binding != part.binding {
        tampered("binding")?;
    }
    Ok(RecordProjection { key: p.key, payload, signature: Some(sig), meta: meta_plain })
}

/// The old signed part of a projection of an unsigned container, built from
/// its fields (see [`to_v14`]).
fn unsigned_payload(
    p: &AltProjection,
    uuid: &Uuid,
    db: Option<DbHead>,
    meta_stored_len: &dyn Fn(usize) -> usize,
) -> Result<Vec<u8>> {
    let stream = |unit_map: Vec<BlockVersion>, vv: VersionVector, fragsize_exp: u8, last_frag_length: u32| {
        AltStreamMeta {
            unit_map,
            locations: Vec::new(),
            vv,
            fragsize_exp,
            last_frag_length,
            pins: Vec::new(),
            macs: Vec::new(),
            frag_tags: Vec::new(),
        }
    };
    let content = if p.has_content {
        Some(stream(p.unit_map.clone(), VersionVector::from_bytes(&p.vv_bytes)?, p.fragsize_exp, p.last_frag_length))
    } else {
        None
    };
    let meta = match &p.meta {
        Some(m) => {
            let stored = u32::try_from(meta_stored_len(m.plain.len())).map_err(|_| {
                Error::Integrity("import_record: projection metadata longer than a block".into())
            })?;
            Some(stream(vec![m.version], VersionVector::from_bytes(&m.vv_bytes)?, 0, stored))
        }
        None => None,
    };
    let rec = AltRecord {
        uuid: *uuid,
        streams: [content, meta],
        parent: None,
        concurrent_strains: Vec::new(),
        content_suite: None,
        frag_suites: Vec::new(),
        signature: None,
        db,
        superseded: Vec::new(),
        binding: p.binding.clone(),
        ws_key_epoch: None,
    };
    Ok(crate::alt::record::signing_payload(&rec))
}
