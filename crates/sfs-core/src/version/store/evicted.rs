//! Old versions of fragments in the eviction tail (D-17).
//!
//! Each describes itself, so that a scan of the container finds it without the
//! catalogs.

use super::*;
use crate::retention::ScannedEvictedBlock;

/// 8-byte magic for a self-describing evicted block (D-17 / D-22 scan-recovery).
///
/// Distinct from the container-header magic (`b"sfs\x00v1\x00\x00"`) and the
/// unit-record magic (`b"sfsu\x00r2\x00"`): byte index 3 is `b'e'` here.
///
/// `b4` (format v14) is the only form written: the header names the cipher
/// suite of the block and, for a suite that keeps its tag in the record
/// ([`record_tag_len`]), the tag.  The forms before v14 (`b2`, `b3`) are
/// read by [`crate::alt::tail`].
pub const EVICT_MAGIC: [u8; 8] = *b"sfse\x00b4\x00";

/// Whether `m` (at least 8 bytes) starts a tail block of any form this
/// reader knows (`b4`, or `b2` / `b3` read by [`crate::alt::tail`]).
pub fn is_evict_magic(m: &[u8]) -> bool {
    (m.len() >= 8 && m[..8] == EVICT_MAGIC) || crate::alt::tail::is_known_magic(m)
}

/// Fixed header size of the tail block whose first bytes are `m`: for `b4` the
/// fixed part plus the tag of its suite (`m` must hold the suite, that is
/// [`EVICT_HEADER_SIZE`] bytes).  `None` when `m` starts no known tail block
/// or names a suite [`record_tag_len`] does not know.
pub fn evict_header_size(m: &[u8]) -> Option<usize> {
    if m.len() >= 8 && m[..8] == EVICT_MAGIC {
        let suite = u16::from_le_bytes(m.get(EVICT_HEADER_SIZE - 2..EVICT_HEADER_SIZE)?.try_into().unwrap());
        return Some(EVICT_HEADER_SIZE + record_tag_len(suite)?);
    }
    crate::alt::tail::is_known_magic(m).then(|| crate::alt::tail::header_size(m))
}

/// From the first [`EVICT_HEADER_SIZE`] bytes (or more) of a tail block:
/// its payload length and its encoded length (header, commits, payload,
/// CRC).  `None` when `hdr` does not start a tail block.
pub fn evict_encoded_len(hdr: &[u8]) -> Option<(usize, usize)> {
    if hdr.len() < EVICT_HEADER_SIZE || !is_evict_magic(hdr) {
        return None;
    }
    let byte_len = u32::from_le_bytes(hdr[28..32].try_into().unwrap()) as usize;
    let commits = u32::from_le_bytes(hdr[40..44].try_into().unwrap()) as usize;
    let total = evict_header_size(hdr)?
        .checked_add(commits.checked_mul(16)?)?
        .checked_add(byte_len)?
        .checked_add(4)?;
    Some((byte_len, total))
}

/// The evicted block at `addr` as a scan of the tail lists it, from its header and
/// its commits in `head`; its content is not checked.  `None` when `head` does not
/// start a tail block or holds less than that.
pub(super) fn evicted_head(head: &[u8], addr: BlockAddr) -> Option<ScannedEvictedBlock> {
    let (length, total) = evict_encoded_len(head)?;
    let u64_at = |at: usize| u64::from_le_bytes(head[at..at + 8].try_into().unwrap());
    let u32_at = |at: usize| u32::from_le_bytes(head[at..at + 4].try_into().unwrap());
    let alt = crate::alt::tail::is_known_magic(head);
    let from = evict_header_size(head)?;
    let commits = head.get(from..from.checked_add(16 * u32_at(40) as usize)?)?;
    Some(ScannedEvictedBlock {
        uuid: head[8..24].try_into().unwrap(),
        frag: u32_at(24),
        length: length as u32,
        old_version: u64_at(32),
        commits: commits.chunks_exact(16).map(|c| c.try_into().unwrap()).collect(),
        loc_addr: addr,
        encoded_len: u32::try_from(total).ok()?,
        timestamp: u64_at(44) as i64,
        inplace_addr: u64_at(52),
        target_commit_seq: u64_at(60),
        payload_off: (from + commits.len()) as u32,
        tag: if alt { crate::alt::tail::tag(head) } else { head[EVICT_HEADER_SIZE..from].to_vec() },
        suite: (!alt).then(|| u16::from_le_bytes(head[68..70].try_into().unwrap())),
    })
}

/// First bytes of a tail copy that a failed operation released.
/// Not `EVICT_MAGIC`, so no scan takes the block for a tail block, and not
/// zero, so the open's probe below the committed `tail_low` does not take
/// the range for unused space.
pub(super) const FREED_TAIL_MARK: [u8; 8] = *b"sfse\x00f0\x00";

/// Fixed size of the `b4` evicted-block header up to (but not including) the
/// tag and the dynamic commits portion:
/// `magic(8) + uuid(16) + frag(4) + length(4) + old_version(8) + commits_count(4)
///  + timestamp(8) + inplace_addr(8) + target_commit_seq(8) + suite(2) = 70`.
///
/// The tag follows with [`record_tag_len`]`(suite)` bytes (with suite 4 the
/// nonce in front of it).
pub const EVICT_HEADER_SIZE: usize = 8 + 16 + 4 + 4 + 8 + 4 + 8 + 8 + 8 + 2;

/// The copy of a superseded fragment version in the eviction tail
/// ([`Engine::tail_history_index`]): its payload, its tag, and the suite it is
/// sealed under when the tail block stores it (`b4`).
#[derive(Debug, Clone)]
pub(super) struct TailCopy {
    pub(super) loc: BlockLoc,
    /// The whole tail block.
    pub(super) block: BlockLoc,
    pub(super) tag: Vec<u8>,
    pub(super) suite: Option<CipherSuiteId>,
}

/// A decoded evicted-block header (D-17; v11 in-place-undo extension).
///
/// # Wire format (`b4`)
///
/// Lengths are those of [`EvictedBlock::encode`]; integers are little-endian.
/// A tail block carries no signature and no MAC; the CRC32 is its only check,
/// so no field is "signed".  The content is the sealed block as it was in
/// the live region.  A checkout opens it with the suite and tag stored here
/// and compares the plaintext with the MAC of the record that names the
/// version (`Engine::checkout`; an Altrecord has no MAC, there only a GCM
/// suite authenticates).  `rekey_history` seals it again without comparing:
/// the record keeps its MAC, so a later checkout still tells.  The rollback
/// of an uncommitted overwrite (open, recovery) checks the CRC32 only.
///
/// | Field | Length | Signed |
/// |---|---|---|
/// | `EVICT_MAGIC` (`b"sfse\x00b4\x00"`) | 8 | no (CRC) |
/// | uuid | 16 | no (CRC) |
/// | frag (u32) | 4 | no (CRC) |
/// | length (u32, byte length of `bytes`) | 4 | no (CRC) |
/// | old_version (u64) | 8 | no (CRC) |
/// | commits_count (u32) | 4 | no (CRC) |
/// | timestamp (i64) | 8 | no (CRC) |
/// | inplace_addr (u64) | 8 | no (CRC) |
/// | target_commit_seq (u64) | 8 | no (CRC) |
/// | suite (u16) | 2 | no (CRC) |
/// | tag (`record_tag_len(suite)`: 28 for suite 4, 16 for suite 3, else 0) | 0, 16 or 28 | no (CRC) |
/// | commits | commits_count x 16 | no (CRC) |
/// | bytes | length | no (CRC) |
/// | CRC32 over all bytes before it | 4 | not covered (it is the check) |
///
/// The fixed part before the tag is [`EVICT_HEADER_SIZE`] = 70 bytes.
///
/// The `commits` field records which commit UUIDs had this fragment pinned at
/// eviction time (retention keeps a pinned block).
/// The `timestamp` field is the UTC seconds since the Unix epoch at which this
/// version was written, as far as known (D-3).
///
/// # In-place undo journal (v11, D-17)
///
/// When the superseding write reuses the fragment's **existing** live slot
/// in-place, `inplace_addr` is that slot's byte address and `target_commit_seq`
/// is the `commit_seq` the superseding `publish()` will produce.  These make the
/// tail copy a crash-recovery undo image: on mount, if a tail block carries
/// `inplace_addr != 0` and `target_commit_seq > header.commit_seq`, the
/// superseding commit never landed → the live slot is restored from `bytes`
/// (rollback to the pre-overwrite version).  `inplace_addr == 0` marks a pure
/// history copy (a relocated/appended overwrite whose old slot was not reused),
/// which is never a rollback source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvictedBlock {
    /// UUID of the unit the evicted fragment belongs to.
    pub uuid: Uuid,
    /// Fragment index within the unit's content stream.
    pub frag: FragIndex,
    /// Logical byte length of the evicted plaintext fragment.
    pub length: u32,
    /// The version counter the evicted block had before it was superseded.
    pub old_version: BlockVersion,
    /// Commit UUIDs that had this fragment pinned at eviction time (D-19).
    pub commits: Vec<Uuid>,
    /// The evicted block's stored (ciphertext) bytes.
    pub bytes: Vec<u8>,
    /// UTC seconds since the Unix epoch when this version was written, as far as
    /// the session that replaced it knows ([`Engine::date_content`]) (D-3).
    pub timestamp: i64,
    /// v11 (D-17): byte address of the live slot this block was overwritten
    /// in-place at, or `0` for a pure history copy (relocated/appended overwrite).
    /// A non-zero value makes this tail block a crash-recovery undo image.
    pub inplace_addr: u64,
    /// v11 (D-17): the `commit_seq` the superseding `publish()` will produce.
    /// On mount, `target_commit_seq > header.commit_seq` ⇒ the overwrite is
    /// uncommitted and `inplace_addr` must be rolled back from `bytes`.
    ///
    /// Since rc.3 a history copy (`inplace_addr == 0`) carries it as well:
    /// a copy with `target_commit_seq > header.commit_seq` duplicates a
    /// version that is still live and is dropped on mount.  Blocks written
    /// before carry `0` here.
    pub target_commit_seq: u64,
    /// Cipher suite `bytes` are sealed under.  Whether a tag follows in the
    /// header is decided by the suite alone ([`record_tag_len`]), never by
    /// the content of the tag.
    ///
    /// `b4` stores it.  For a `b2` or `b3` block (no suite stored) it is
    /// derived on reading: [`crate::crypto::CIPHER_AES256_GCM_RT`] with a tag in the header,
    /// else `AltSuites::content` of the container (`header.cipher`).
    /// What a block is read under is always the suite of the record's entry,
    /// not this field.
    pub suite: CipherSuiteId,
    /// The tag of `bytes` ([`crate::unit::FragEntry::tag`]): appended to them
    /// to open the block.  [`record_tag_len`]`(suite)` bytes (zero bytes are a
    /// tag like any other); empty when the sealed form is whole in `bytes`.
    pub tag: Vec<u8>,
}

impl EvictedBlock {
    /// Encode a self-describing evicted block of the form `b4`.
    ///
    /// Format: `EVICT_MAGIC | uuid | frag:u32 LE | length:u32 LE |
    /// old_version:u64 LE | commits_count:u32 LE | timestamp:i64 LE |
    /// inplace_addr:u64 LE | target_commit_seq:u64 LE | suite:u16 LE | tag |
    /// commits(×16) | bytes | CRC32:u32 LE`.
    ///
    /// # Errors
    ///
    /// When `suite` is unknown or `tag` is not [`record_tag_len`]`(suite)`
    /// bytes long (a block that cannot be read back is never written).
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.encode_head(self.bytes.len() + 4)?;
        out.extend_from_slice(&self.bytes);
        let crc = crc32fast::hash(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// What stands before the bytes, in a buffer with room for `more` after it.
    pub(super) fn encode_head(&self, more: usize) -> Result<Vec<u8>> {
        let tag_len = record_tag_len(self.suite)
            .ok_or_else(|| Error::Crypto(format!("tail block with unknown cipher suite {}", self.suite)))?;
        if self.tag.len() != tag_len {
            return Err(Error::Integrity(format!(
                "tail block tag of {} bytes for cipher suite {} (expected {tag_len})",
                self.tag.len(),
                self.suite
            )));
        }
        let mut out = Vec::with_capacity(EVICT_HEADER_SIZE + tag_len + self.commits.len() * 16 + more);
        out.extend_from_slice(&EVICT_MAGIC);
        out.extend_from_slice(&self.uuid);
        out.extend_from_slice(&self.frag.to_le_bytes());
        out.extend_from_slice(&self.length.to_le_bytes());
        out.extend_from_slice(&self.old_version.to_le_bytes());
        out.extend_from_slice(&(self.commits.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.extend_from_slice(&self.inplace_addr.to_le_bytes());
        out.extend_from_slice(&self.target_commit_seq.to_le_bytes());
        out.extend_from_slice(&self.suite.to_le_bytes());
        out.extend_from_slice(&self.tag);
        for c in &self.commits {
            out.extend_from_slice(c);
        }
        Ok(out)
    }

    /// Decode and CRC-validate a self-describing evicted block.
    ///
    /// The one switch for every form: a block with [`EVICT_MAGIC`] (`b4`) is
    /// read here, `b2` and `b3` by [`crate::alt::tail::decode`] (which sets
    /// the suite from `alt`, the container's [`alt_suites`]), any other
    /// head is `Err(Integrity)`.
    ///
    /// `byte_len` must match the `length` field stored in the buffer; callers
    /// may pass the stored value directly (it is cross-checked against the
    /// header field).
    pub fn decode(buf: &[u8], byte_len: usize, alt: AltSuites) -> Result<Self> {
        if buf.len() >= 8 && buf[..8] == EVICT_MAGIC {
            return Self::decode_b4(buf, byte_len);
        }
        if crate::alt::tail::is_known_magic(buf) {
            return crate::alt::tail::decode(buf, byte_len, alt);
        }
        Err(Error::Integrity("evicted block: bad magic".into()))
    }

    fn decode_b4(buf: &[u8], byte_len: usize) -> Result<Self> {
        if buf.len() < EVICT_HEADER_SIZE {
            return Err(Error::Integrity(format!(
                "evicted block buffer too short for the header: have {}, need {EVICT_HEADER_SIZE}",
                buf.len()
            )));
        }
        let suite = u16::from_le_bytes(buf[68..70].try_into().unwrap());
        let tag_len = record_tag_len(suite)
            .ok_or_else(|| Error::Integrity(format!("evicted block: unknown cipher suite {suite}")))?;
        let header_size = EVICT_HEADER_SIZE + tag_len;
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&buf[8..24]);
        let frag = u32::from_le_bytes(buf[24..28].try_into().unwrap());
        let length = u32::from_le_bytes(buf[28..32].try_into().unwrap());
        let old_version = u64::from_le_bytes(buf[32..40].try_into().unwrap());
        let commits_count = u32::from_le_bytes(buf[40..44].try_into().unwrap()) as usize;
        let timestamp = i64::from_le_bytes(buf[44..52].try_into().unwrap());
        let inplace_addr = u64::from_le_bytes(buf[52..60].try_into().unwrap());
        let target_commit_seq = u64::from_le_bytes(buf[60..68].try_into().unwrap());

        if length as usize != byte_len {
            return Err(Error::Integrity(format!(
                "evicted block: stored length {length} != expected {byte_len}"
            )));
        }
        // header + commits(n×16) + bytes(length) + CRC32(4)
        let total = header_size
            .checked_add(commits_count.saturating_mul(16))
            .and_then(|n| n.checked_add(byte_len))
            .and_then(|n| n.checked_add(4))
            .ok_or_else(|| Error::Integrity("evicted block total size overflow".into()))?;
        if buf.len() < total {
            return Err(Error::Integrity(format!(
                "evicted block buffer too short: have {}, need {total}",
                buf.len()
            )));
        }
        let stored_crc = u32::from_le_bytes(buf[total - 4..total].try_into().unwrap());
        if stored_crc != crc32fast::hash(&buf[..total - 4]) {
            return Err(Error::Integrity("evicted block: CRC mismatch".into()));
        }
        let tag = buf[EVICT_HEADER_SIZE..header_size].to_vec();
        let mut off = header_size;
        let mut commits = Vec::with_capacity(commits_count);
        for _ in 0..commits_count {
            let mut c = [0u8; 16];
            c.copy_from_slice(&buf[off..off + 16]);
            commits.push(c);
            off += 16;
        }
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
}

#[cfg(test)]
mod kill_tail_tests {
    use super::*;

    /// A released tail extent shows no tail header in any slot, also when
    /// its write failed and it still holds the headers of older copies
    /// (a rotation failing at the write of a re-sealed tail block
    /// left such copies in a free extent).
    #[test]
    fn killed_extent_hides_every_slot() {
        let mut e = Engine::create_in_memory_with_key([7u8; 32]).unwrap();
        e.create_unit("/a").unwrap();
        e.write("/a", 0, b"x").unwrap();
        let loc = e
            .alloc
            .alloc_aligned(&mut e.backend, 16 * BASE_BLOCK, Region::EvictionTail)
            .unwrap();
        for slot in [3u64, 9] {
            let ev = EvictedBlock {
                uuid: [slot as u8; 16],
                frag: 0,
                length: 16,
                old_version: 1,
                commits: vec![[1u8; 16]],
                bytes: vec![5u8; 16],
                timestamp: 0,
                inplace_addr: 0,
                target_commit_seq: 1,
                suite: CIPHER_AES256_GCM,
                tag: Vec::new(),
            };
            let enc = ev.encode().unwrap();
            let mut block = vec![0u8; round_up_block(enc.len() as u64) as usize];
            block[..enc.len()].copy_from_slice(&enc);
            e.backend.write_at(loc.addr + slot * BASE_BLOCK as u64, &block).unwrap();
        }
        let in_extent = |e: &Engine| {
            let end = e.alloc.wal_reservation_start().unwrap_or_else(|| e.backend.len());
            crate::retention::scan_eviction_tail(&e.backend, e.alloc.tail_low(), end, alt_suites(e.header.cipher))
                .unwrap()
                .into_iter()
                .filter(|b| b.loc_addr >= loc.addr && b.loc_addr < loc.addr + loc.len as u64)
                .count()
        };
        assert_eq!(in_extent(&e), 2, "the older copies are visible before");
        e.kill_tail_blocks(&[loc]).unwrap();
        assert_eq!(in_extent(&e), 0, "a slot of the released extent still reads as a tail block");
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
    }
}
