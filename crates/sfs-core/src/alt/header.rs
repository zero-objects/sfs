//! Header slots of the layouts before v14 (v12 and v13).
//!
//! [`from_wire`] reads a v12 or v13 slot (length, CRC, MAC and fields), as
//! [`ContainerHeader::from_wire`] read it before v14; [`decode_slot`] decodes
//! the fields once CRC and MAC hold.  [`encode_v12_slot`] writes the v12 slot
//! for the archive writer.  The engine writes only v14; a container of these
//! layouts is lifted at its first changing operation (`Engine::upgrade`).

use crate::container::header::{
    ContainerHeader, BODY_SIZE_V12, BODY_SIZE_V14, CHANGES_UNKNOWN, HEADER_MAC_SIZE,
};
use crate::{Error, Result};

/// Format version of rc.1 and rc.2 containers (183-byte body).
pub const FORMAT_VERSION_V12: u16 = 12;

/// Format version of interim builds between rc.2 and rc.3 (body of 215 bytes,
/// commit 6451507, or 231 bytes with `key_ring`).
pub const FORMAT_VERSION_V13: u16 = 13;

/// Body size of the v13 slot before the key ring (commit 6451507): v12 body +
/// `frontier` (8) + `changes_root` (8) + `commit_head` (16) = 215 bytes.
pub(crate) const BODY_SIZE_V13_NO_RING: usize = BODY_SIZE_V12 + 8 + 8 + 16;

/// `true` for a format version this module reads (v12, v13).
pub fn is_alt_version(format_version: u16) -> bool {
    format_version == FORMAT_VERSION_V12 || format_version == FORMAT_VERSION_V13
}

/// Body size of a slot of `format_version` in its larger layout (v12: 183,
/// v13: 231).
fn body_size_for(format_version: u16) -> usize {
    if format_version == FORMAT_VERSION_V13 {
        BODY_SIZE_V14
    } else {
        BODY_SIZE_V12
    }
}

/// Reads a v12 or v13 slot from `raw` (the slot's first bytes, at least the
/// v14 wire size the caller reads).
///
/// The CRC over the version's body, then (with `mac_key`) the header MAC are
/// checked as in [`ContainerHeader::from_wire`].  A v13 slot has two layouts
/// (body 231 with `key_ring`, body 215 of commit 6451507 without): the one
/// whose CRC and MAC hold is read; if neither holds, the error is that of the
/// 231 layout.
pub fn from_wire(raw: &[u8], mac_key: Option<&[u8; 32]>) -> Result<ContainerHeader> {
    if raw.len() < 10 {
        return Err(Error::Integrity("header buffer too short".into()));
    }
    let format_version = u16::from_le_bytes(raw[8..10].try_into().unwrap());
    if !is_alt_version(format_version) {
        return Err(Error::UnsupportedVersion(format_version as u32));
    }
    let mut body_size = body_size_for(format_version);
    if raw.len() < body_size + 4 + HEADER_MAC_SIZE {
        return Err(Error::Integrity(format!(
            "header buffer too short for v{format_version}"
        )));
    }
    if let Err(e) = ContainerHeader::check_slot(raw, body_size, mac_key) {
        if format_version == FORMAT_VERSION_V13
            && ContainerHeader::check_slot(raw, BODY_SIZE_V13_NO_RING, mac_key).is_ok()
        {
            body_size = BODY_SIZE_V13_NO_RING;
        } else {
            return Err(e);
        }
    }
    decode_slot_sized(raw, format_version, body_size)
}

/// Decodes the fields of a header slot of `format_version` (12 or 13) from
/// `buf`, which starts at the slot's first byte.
///
/// Length and version are checked here; the CRC and the header MAC are the
/// caller's ([`from_wire`]).  A v12 slot has no `frontier`, `commit_head` and
/// `key_ring` (zero) and `changes_root` is [`CHANGES_UNKNOWN`]; a v13 slot
/// carries them.
pub fn decode_slot(buf: &[u8], format_version: u16) -> Result<ContainerHeader> {
    decode_slot_sized(buf, format_version, body_size_for(format_version))
}

/// [`decode_slot`] for a slot whose body is `body_size` bytes: for v13 either
/// 231 (with `key_ring`) or 215 (commit 6451507, without: `key_ring` is zero).
pub fn decode_slot_sized(buf: &[u8], format_version: u16, body_size: usize) -> Result<ContainerHeader> {
    if !is_alt_version(format_version) {
        return Err(Error::UnsupportedVersion(format_version as u32));
    }
    if buf.len() < body_size {
        return Err(Error::Integrity("header slot shorter than its body".into()));
    }
    if u16::from_le_bytes(buf[8..10].try_into().unwrap()) != format_version {
        return Err(Error::Integrity("header slot names another format version".into()));
    }
    // The fields after `body_size` are not part of the slot: decode from a
    // full-size body whose tail is zero.
    let mut body = [0u8; BODY_SIZE_V14];
    body[..body_size].copy_from_slice(&buf[..body_size]);
    let mut h = ContainerHeader::parse_body(&body)?;

    // frontier + changes_root + commit_head + key_ring (bytes BODY_SIZE_V12..
    // BODY_SIZE_V14) — v13 fields.  A v12 slot has none: the frontier is
    // reconstructed on open, the change set is not tracked and HEAD is the
    // unit `.sfs/COMMIT_HEAD`.  A v13 slot of 215 bytes has no key ring
    // (zero, as `parse_body` read it from the zero tail).
    if format_version == FORMAT_VERSION_V12 {
        h.frontier = 0;
        h.changes_root = CHANGES_UNKNOWN;
        h.commit_head = [0u8; 16];
        h.key_ring = [0u8; 16];
    }
    Ok(h)
}

/// Writes the v12 slot of `h` (`h.format_version` is [`FORMAT_VERSION_V12`]):
/// `body[0..183] ‖ crc[183..187] ‖ mac[187..219]`, the MAC under `mac_key`.
/// Only the archive writer uses it: an archive never changes, so the fields
/// after the salt mean nothing for it, and a v12 slot stays byte-identical
/// to the archives of rc.1 and rc.2.
pub fn encode_v12_slot(h: &ContainerHeader, mac_key: &[u8; 32]) -> Vec<u8> {
    assert_eq!(h.format_version, FORMAT_VERSION_V12, "encode_v12_slot writes v12 slots");
    let full = h.body_bytes();
    let body = &full[..BODY_SIZE_V12];
    let crc = crc32fast::hash(body);
    let mut buf = vec![0u8; BODY_SIZE_V12 + 4 + HEADER_MAC_SIZE];
    buf[..BODY_SIZE_V12].copy_from_slice(body);
    buf[BODY_SIZE_V12..BODY_SIZE_V12 + 4].copy_from_slice(&crc.to_le_bytes());
    let mac = crate::crypto::header_mac(mac_key, body);
    buf[BODY_SIZE_V12 + 4..].copy_from_slice(&mac);
    buf
}
