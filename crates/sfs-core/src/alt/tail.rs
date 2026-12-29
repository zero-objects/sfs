//! Tail blocks (evicted blocks) of the layouts before v14.
//!
//! [`decode`] reads the block with magic `sfse\0b2\0` (header without the
//! detached tag, written before rc.3) and the block with magic
//! `sfse\0b3\0` (header with the tag, the form of v13).  The v14 form
//! (`sfse\0b4\0`, with suite) is read by [`EvictedBlock::decode`].  [`decode`]
//! decodes `b2` and `b3` to [`EvictedBlock`]; a `b2` block and a `b3` block
//! with the tag of zeros ([`crate::alt::NO_TAG`]) have the empty tag.  The
//! suite comes from the container's [`crate::unit::AltSuites`] (a tag in the
//! header means suite 3).

use crate::crypto::CIPHER_AES256_GCM_RT;
use crate::version::store::EvictedBlock;
use crate::{Error, Result};

/// Magic of a tail block written before rc.3 (`b2`): header without the tag
/// ([`HEADER_SIZE_B2`]).
pub const MAGIC_B2: [u8; 8] = *b"sfse\x00b2\x00";

/// Magic of the tail block of v13 (`b3`): header with the tag
/// ([`HEADER_SIZE_B3`]), no suite.
pub const MAGIC_B3: [u8; 8] = *b"sfse\x00b3\x00";

/// Header size of a `b2` tail block.
pub const HEADER_SIZE_B2: usize = 8 + 16 + 4 + 4 + 8 + 4 + 8 + 8 + 8;

/// Header size of a `b3` tail block: [`HEADER_SIZE_B2`] and the tag (16).
pub const HEADER_SIZE_B3: usize = HEADER_SIZE_B2 + 16;

/// Whether `m` starts a `b2` tail block.
pub fn is_b2(m: &[u8]) -> bool {
    m.len() >= 8 && m[..8] == MAGIC_B2
}

/// Whether `m` starts a tail block this reader knows (`b2` or `b3`).
pub fn is_known_magic(m: &[u8]) -> bool {
    m.len() >= 8 && (m[..8] == MAGIC_B3 || m[..8] == MAGIC_B2)
}

/// Fixed header size of the tail block whose first bytes are `m`
/// ([`is_known_magic`]).
pub fn header_size(m: &[u8]) -> usize {
    if is_b2(m) {
        HEADER_SIZE_B2
    } else {
        HEADER_SIZE_B3
    }
}

/// The tag of the tail block whose header `m` holds.  `b3` keeps it there; its
/// zeros ([`crate::alt::NO_TAG`]) and a `b2` block mean "no detached tag": the
/// empty tag.
pub fn tag(m: &[u8]) -> Vec<u8> {
    let tag = m.get(HEADER_SIZE_B2..HEADER_SIZE_B3).filter(|tag| !is_b2(m) && **tag != crate::alt::NO_TAG);
    tag.map(<[u8]>::to_vec).unwrap_or_default()
}

/// Decode and CRC-validate a self-describing evicted block.
///
/// `byte_len` must match the `length` field stored in the buffer; callers
/// may pass the stored value directly (it is cross-checked against the
/// header field).  The full buffer is read self-describing: magic(8) +
/// uuid(16) + frag(4) + length(4) + old_version(8) + commits_count(4) +
/// timestamp(8) + commits(n×16) + bytes(length) + CRC32(4).
pub fn decode(buf: &[u8], byte_len: usize, alt: crate::unit::AltSuites) -> Result<EvictedBlock> {
    if buf.len() < 8 || !is_known_magic(buf) {
        return Err(Error::Integrity("evicted block: bad magic".into()));
    }
    let header_size = header_size(buf);
    // Minimum: fixed header + 0 commits + byte_len bytes + CRC32 (4).
    let min_total = header_size
        .checked_add(byte_len)
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| Error::Integrity("evicted block length overflow".into()))?;
    if buf.len() < min_total {
        return Err(Error::Integrity(format!(
            "evicted block buffer too short: have {}, need ≥{min_total}",
            buf.len()
        )));
    }
    // Parse the fixed header fields.
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&buf[8..24]);
    let frag = u32::from_le_bytes(buf[24..28].try_into().unwrap());
    let length = u32::from_le_bytes(buf[28..32].try_into().unwrap());
    let old_version = u64::from_le_bytes(buf[32..40].try_into().unwrap());
    let commits_count = u32::from_le_bytes(buf[40..44].try_into().unwrap()) as usize;
    let timestamp = i64::from_le_bytes(buf[44..52].try_into().unwrap());
    let inplace_addr = u64::from_le_bytes(buf[52..60].try_into().unwrap());
    let target_commit_seq = u64::from_le_bytes(buf[60..68].try_into().unwrap());
    // Neither form names the suite.  A tag in the header is the tag of a GCM
    // block that keeps it in the record ([`CIPHER_AES256_GCM_RT`]); without one
    // the block is sealed under the container's suite `alt.content`
    // (`header.cipher`).
    let tag = tag(buf);
    let suite = if tag.is_empty() { alt.content } else { CIPHER_AES256_GCM_RT };

    // Verify byte_len matches the stored length field.
    if length as usize != byte_len {
        return Err(Error::Integrity(format!(
            "evicted block: stored length {length} != expected {byte_len}"
        )));
    }

    // Total buffer size: fixed_header(52) + commits(n×16) + bytes(length) + CRC32(4).
    let total = header_size
        .checked_add(commits_count.saturating_mul(16))
        .and_then(|n| n.checked_add(byte_len))
        .and_then(|n| n.checked_add(4))
        .ok_or_else(|| Error::Integrity("evicted block total size overflow".into()))?;
    if buf.len() < total {
        return Err(Error::Integrity(format!(
            "evicted block buffer too short for commits: have {}, need {total}",
            buf.len()
        )));
    }

    // CRC covers everything except the last 4 bytes.
    let stored_crc = u32::from_le_bytes(buf[total - 4..total].try_into().unwrap());
    let computed_crc = crc32fast::hash(&buf[..total - 4]);
    if stored_crc != computed_crc {
        return Err(Error::Integrity("evicted block: CRC mismatch".into()));
    }

    // Parse commits (starting after the fixed header).
    let mut off = header_size;
    let mut commits = Vec::with_capacity(commits_count);
    for _ in 0..commits_count {
        let mut c = [0u8; 16];
        c.copy_from_slice(&buf[off..off + 16]);
        commits.push(c);
        off += 16;
    }

    // Payload bytes.
    let bytes = buf[off..off + byte_len].to_vec();

    Ok(EvictedBlock {
        uuid,
        frag,
        length,
        old_version,
        commits,
        bytes,
        timestamp,
        inplace_addr,
        target_commit_seq,
        suite,
        tag,
    })
}
