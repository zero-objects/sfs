//! SaaS peering — ring entries and ring reads.
//!
//! Peers of one container exchange their changes through a ring at the
//! relay.  The relay keeps the entries opaque: it parses only the header and,
//! for kind 2, checks that the entry carries no blocks.  The codec lives here
//! so that client and relay share it.
//!
//! # Entry `SFr1`
//!
//! ```text
//! magic "SFr1" | kind u8 | client_id [16] | body
//!
//! kind 1 (Change), kind 2 (ChangeDirect):
//!   uuid [16] | vv_len u32 | vv | rec_len u32 | projection
//!   | n u32 | n × (frag u32 | version u64 | len u32 | framed_block)
//!   kind 2: n = 0 (the blocks go to the reading client directly)
//! kind 3 (WriterSet): len u32 | blob
//! kind 4 (Grant):     grantee [32] | len u32 | blob
//! ```
//!
//! All integers are little endian.  `vv` is [`VersionVector::to_bytes`], the
//! encoding the `x-sfs-vv` header carries (there hex-encoded).
//! `framed_block` is a block as `frame_block(suite, epoch, ct)` frames it;
//! the codec carries it opaque.
//!
//! # Read answers (`GET …/ring?from=N&wait=S`)
//!
//! ```text
//! 200: ring_id [16] | head u64 | count u32 | count × (seq u64 | len u32 | entry)
//! 410: ring_id [16] | tail u64 | head u64
//! ```
//!
//! `head` is the number of the newest entry (0 for an empty ring), `tail` the
//! number of the oldest entry still held.  Entries are numbered from 1 without
//! gaps.  A `from` above `head` gives 200 with no entries and the current
//! `head`.

use crate::{SyncError, Uuid, VersionVector};

/// Magic of a ring entry.
pub const ENTRY_MAGIC: [u8; 4] = *b"SFr1";

/// Length of the entry header: magic, kind, client id.
pub const ENTRY_HEADER_LEN: usize = 4 + 1 + 16;

/// Length of a 410 (gap) read answer: ring id, tail, head.
pub const GAP_RESPONSE_LEN: usize = 16 + 8 + 8;

/// Kind of a ring entry (the `kind` byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum EntryKind {
    /// A change with its blocks in the entry.
    Change = 1,
    /// A change without blocks: they go to the reading client directly.
    ChangeDirect = 2,
    /// A Writer-Set blob.
    WriterSet = 3,
    /// A key grant for one grantee.
    Grant = 4,
}

impl EntryKind {
    /// The kind for a `kind` byte, `None` for an unknown kind.
    pub fn from_u8(b: u8) -> Option<Self> {
        match b {
            1 => Some(Self::Change),
            2 => Some(Self::ChangeDirect),
            3 => Some(Self::WriterSet),
            4 => Some(Self::Grant),
            _ => None,
        }
    }

    /// The `kind` byte.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Body of a ring entry.
///
/// Kinds 1 and 2 carry [`EntryBody::Change`]; kind 2 has no blocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryBody {
    /// Body of kinds 1 and 2.
    Change {
        /// The unit.
        uuid: Uuid,
        /// Version vector of the record projection.
        vv: VersionVector,
        /// Opaque record projection.
        projection: Vec<u8>,
        /// Blocks as `(frag, version, framed_block)`; empty for kind 2.
        blocks: Vec<(u32, u64, Vec<u8>)>,
    },
    /// Body of kind 3: the Writer-Set blob.
    WriterSet(Vec<u8>),
    /// Body of kind 4.
    Grant {
        /// X25519 public key of the grantee.
        grantee: [u8; 32],
        /// Opaque grant blob.
        blob: Vec<u8>,
    },
}

/// One ring entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingEntry {
    /// Kind of the entry.
    pub kind: EntryKind,
    /// Random id of the posting client.
    pub client_id: [u8; 16],
    /// Body; must match `kind`.
    pub body: EntryBody,
}

/// Answer of a ring read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RingRead {
    /// 200: entries from `from` on (possibly none) and the current head.
    Entries {
        /// Id of the ring (new on every relay start).
        ring_id: [u8; 16],
        /// Number of the newest entry, 0 for an empty ring.
        head: u64,
        /// `(seq, entry)` in ascending, gap-free order.
        entries: Vec<(u64, Vec<u8>)>,
    },
    /// 410: `from` lies below the oldest entry held, or the ring id did not
    /// match.  The client catches up over F7.
    Gap {
        /// Id of the ring the relay holds.
        ring_id: [u8; 16],
        /// Number of the oldest entry held.
        tail: u64,
        /// Number of the newest entry, 0 for an empty ring.
        head: u64,
    },
}

/// Access to a ring at a relay (or an in-memory ring in tests).
pub trait RingTransport {
    /// Append `entry` (an encoded [`RingEntry`]) and return its number.
    ///
    /// An entry over the relay's limit gives [`SyncError::EntryTooLarge`].
    fn post(&mut self, entry: Vec<u8>) -> Result<u64, SyncError>;

    /// Read the entries from number `from` on.
    ///
    /// With `ring_id` set, a ring with another id answers [`RingRead::Gap`].
    /// When no entry from `from` on exists, the relay waits up to
    /// `wait_secs` (capped at 30 s) for one and then answers
    /// [`RingRead::Entries`] with no entries.
    fn read_from(
        &mut self,
        ring_id: Option<[u8; 16]>,
        from: u64,
        wait_secs: u32,
    ) -> Result<RingRead, SyncError>;
}

// ── Encoding ─────────────────────────────────────────────────────────────────

fn push_u32_len(out: &mut Vec<u8>, len: usize) {
    let len = u32::try_from(len).expect("ring entry field is shorter than 4 GiB");
    out.extend_from_slice(&len.to_le_bytes());
}

fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    push_u32_len(out, bytes.len());
    out.extend_from_slice(bytes);
}

/// Encode `e` as an `SFr1` entry.
///
/// The `kind` byte comes from `e.kind`, the body from `e.body`.  Kind and
/// body must match: kinds 1 and 2 carry [`EntryBody::Change`], kind 3
/// [`EntryBody::WriterSet`], kind 4 [`EntryBody::Grant`]; a debug build
/// asserts this.  Kind 2 with blocks is encoded as given; [`decode_entry`]
/// and the relay reject it.
///
/// # Panics
///
/// If a field is 4 GiB or longer (its length does not fit the `u32`
/// prefix); in a debug build also if kind and body do not match.
pub fn encode_entry(e: &RingEntry) -> Vec<u8> {
    debug_assert!(
        matches!(
            (e.kind, &e.body),
            (
                EntryKind::Change | EntryKind::ChangeDirect,
                EntryBody::Change { .. }
            ) | (EntryKind::WriterSet, EntryBody::WriterSet(_))
                | (EntryKind::Grant, EntryBody::Grant { .. })
        ),
        "ring entry kind {:?} does not match its body",
        e.kind
    );
    let mut out = Vec::with_capacity(ENTRY_HEADER_LEN + body_len_hint(&e.body));
    out.extend_from_slice(&ENTRY_MAGIC);
    out.push(e.kind.as_u8());
    out.extend_from_slice(&e.client_id);
    match &e.body {
        EntryBody::Change {
            uuid,
            vv,
            projection,
            blocks,
        } => {
            out.extend_from_slice(uuid);
            push_lp(&mut out, &vv.to_bytes());
            push_lp(&mut out, projection);
            push_u32_len(&mut out, blocks.len());
            for (frag, version, framed) in blocks {
                out.extend_from_slice(&frag.to_le_bytes());
                out.extend_from_slice(&version.to_le_bytes());
                push_lp(&mut out, framed);
            }
        }
        EntryBody::WriterSet(blob) => push_lp(&mut out, blob),
        EntryBody::Grant { grantee, blob } => {
            out.extend_from_slice(grantee);
            push_lp(&mut out, blob);
        }
    }
    out
}

fn body_len_hint(body: &EntryBody) -> usize {
    match body {
        EntryBody::Change {
            projection, blocks, ..
        } => {
            16 + 4
                + 64
                + 4
                + projection.len()
                + 4
                + blocks.iter().map(|(_, _, b)| 16 + b.len()).sum::<usize>()
        }
        EntryBody::WriterSet(blob) => 4 + blob.len(),
        EntryBody::Grant { blob, .. } => 32 + 4 + blob.len(),
    }
}

/// Encode a 200 read answer: `ring_id | head | count | (seq | len | entry)*`.
///
/// # Panics
///
/// If there are 2^32 entries or more, or an entry is 4 GiB or longer.
pub fn encode_entries_response<B: AsRef<[u8]>>(
    ring_id: &[u8; 16],
    head: u64,
    entries: &[(u64, B)],
) -> Vec<u8> {
    let total = 16
        + 8
        + 4
        + entries
            .iter()
            .map(|(_, e)| 12 + e.as_ref().len())
            .sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(ring_id);
    out.extend_from_slice(&head.to_le_bytes());
    push_u32_len(&mut out, entries.len());
    for (seq, entry) in entries {
        out.extend_from_slice(&seq.to_le_bytes());
        push_lp(&mut out, entry.as_ref());
    }
    out
}

/// Encode a 410 read answer: `ring_id | tail | head`.
pub fn encode_gap_response(ring_id: &[u8; 16], tail: u64, head: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(GAP_RESPONSE_LEN);
    out.extend_from_slice(ring_id);
    out.extend_from_slice(&tail.to_le_bytes());
    out.extend_from_slice(&head.to_le_bytes());
    out
}

// ── Decoding ─────────────────────────────────────────────────────────────────

fn malformed(what: &str, msg: impl std::fmt::Display) -> SyncError {
    SyncError::Io(format!("malformed {what}: {msg}"))
}

/// Bounds-checked reader over a byte slice.  Every read fails with
/// [`SyncError::Io`] instead of panicking when the data runs out.  Also
/// reads the ring client's state file (`ring_client`).
pub(crate) struct Cursor<'a> {
    buf: &'a [u8],
    off: usize,
    what: &'static str,
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(buf: &'a [u8], what: &'static str) -> Self {
        Self { buf, off: 0, what }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len() - self.off
    }

    pub(crate) fn take(&mut self, n: usize, field: &str) -> Result<&'a [u8], SyncError> {
        let end = match self.off.checked_add(n) {
            Some(end) if end <= self.buf.len() => end,
            _ => {
                return Err(malformed(
                    self.what,
                    format_args!(
                        "{field} ({n} bytes at offset {}) runs past the end ({} bytes)",
                        self.off,
                        self.buf.len()
                    ),
                ))
            }
        };
        let s = &self.buf[self.off..end];
        self.off = end;
        Ok(s)
    }

    pub(crate) fn array<const N: usize>(&mut self, field: &str) -> Result<[u8; N], SyncError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N, field)?);
        Ok(out)
    }

    pub(crate) fn u32(&mut self, field: &str) -> Result<u32, SyncError> {
        Ok(u32::from_le_bytes(self.array::<4>(field)?))
    }

    pub(crate) fn u64(&mut self, field: &str) -> Result<u64, SyncError> {
        Ok(u64::from_le_bytes(self.array::<8>(field)?))
    }

    /// `len u32 | bytes`.
    pub(crate) fn lp(&mut self, field: &str) -> Result<&'a [u8], SyncError> {
        let len = self.u32(field)? as usize;
        self.take(len, field)
    }

    /// A version vector in the encoding of [`VersionVector::to_bytes`]
    /// (`count u16 | count × 10 bytes`), which delimits itself.
    pub(crate) fn vv(&mut self, field: &str) -> Result<VersionVector, SyncError> {
        let start = self.off;
        let count = u16::from_le_bytes(self.array::<2>(field)?) as usize;
        self.take(count * 10, field)?;
        VersionVector::from_bytes(&self.buf[start..self.off])
            .map_err(|e| malformed(self.what, format_args!("{field}: {e}")))
    }

    /// Fail when bytes are left over.
    pub(crate) fn finish(self) -> Result<(), SyncError> {
        if self.off == self.buf.len() {
            Ok(())
        } else {
            Err(malformed(
                self.what,
                format_args!(
                    "{} trailing bytes after offset {}",
                    self.remaining(),
                    self.off
                ),
            ))
        }
    }
}

/// Parse only the header of an entry: kind and client id.
///
/// Fails for an entry shorter than the header, a wrong magic or an unknown
/// kind.  This is all the relay reads of kinds 1, 3 and 4.
pub fn entry_header(buf: &[u8]) -> Result<(EntryKind, [u8; 16]), SyncError> {
    if buf.len() < ENTRY_HEADER_LEN {
        return Err(malformed(
            "ring entry",
            format_args!(
                "{} bytes are shorter than the {ENTRY_HEADER_LEN}-byte header",
                buf.len()
            ),
        ));
    }
    if buf[..4] != ENTRY_MAGIC {
        return Err(malformed("ring entry", "wrong magic (expected \"SFr1\")"));
    }
    let Some(kind) = EntryKind::from_u8(buf[4]) else {
        return Err(malformed(
            "ring entry",
            format_args!("unknown kind {}", buf[4]),
        ));
    };
    let mut client_id = [0u8; 16];
    client_id.copy_from_slice(&buf[5..ENTRY_HEADER_LEN]);
    Ok((kind, client_id))
}

/// Decode a complete `SFr1` entry.
///
/// Fails, without panicking, for a wrong magic, an unknown kind, a length
/// running past the end, bytes left over at the end, a version vector that
/// does not decode, and kind 2 with a block count other than 0.
pub fn decode_entry(buf: &[u8]) -> Result<RingEntry, SyncError> {
    let (kind, client_id) = entry_header(buf)?;
    let mut c = Cursor::new(&buf[ENTRY_HEADER_LEN..], "ring entry");
    let body = match kind {
        EntryKind::Change | EntryKind::ChangeDirect => {
            let uuid: Uuid = c.array::<16>("uuid")?;
            let vv_bytes = c.lp("version vector")?;
            let vv = VersionVector::from_bytes(vv_bytes)
                .map_err(|e| malformed("ring entry", format_args!("version vector: {e}")))?;
            let projection = c.lp("projection")?.to_vec();
            let n = c.u32("block count")?;
            if kind == EntryKind::ChangeDirect && n != 0 {
                return Err(malformed(
                    "ring entry",
                    format_args!("kind 2 carries {n} blocks (must be 0)"),
                ));
            }
            // Every block takes at least 16 bytes: never reserve more slots
            // than the rest of the buffer can hold.
            let mut blocks = Vec::with_capacity((n as usize).min(c.remaining() / 16));
            for _ in 0..n {
                let frag = c.u32("block frag")?;
                let version = c.u64("block version")?;
                let framed = c.lp("block")?.to_vec();
                blocks.push((frag, version, framed));
            }
            EntryBody::Change {
                uuid,
                vv,
                projection,
                blocks,
            }
        }
        EntryKind::WriterSet => EntryBody::WriterSet(c.lp("writer set")?.to_vec()),
        EntryKind::Grant => {
            let grantee = c.array::<32>("grantee")?;
            let blob = c.lp("grant")?.to_vec();
            EntryBody::Grant { grantee, blob }
        }
    };
    c.finish()?;
    Ok(RingEntry {
        kind,
        client_id,
        body,
    })
}

/// Decode a 200 read answer into [`RingRead::Entries`].
///
/// Besides the framing, checks that the numbers ascend by one and that the
/// last one is at most `head`: a gap inside one answer is an error, never a
/// silent skip.  The entries themselves stay encoded; the caller checks that
/// the first number is the `from` it asked for.
pub fn decode_entries_response(buf: &[u8]) -> Result<RingRead, SyncError> {
    const WHAT: &str = "ring read answer";
    let mut c = Cursor::new(buf, WHAT);
    let ring_id = c.array::<16>("ring id")?;
    let head = c.u64("head")?;
    let count = c.u32("entry count")?;
    // Every entry takes at least 12 bytes.
    let mut entries: Vec<(u64, Vec<u8>)> =
        Vec::with_capacity((count as usize).min(c.remaining() / 12));
    for _ in 0..count {
        let seq = c.u64("entry number")?;
        let entry = c.lp("entry")?.to_vec();
        if let Some(&(prev, _)) = entries.last() {
            if prev.checked_add(1) != Some(seq) {
                return Err(malformed(
                    WHAT,
                    format_args!("entry {seq} follows entry {prev}"),
                ));
            }
        }
        if seq == 0 || seq > head {
            return Err(malformed(
                WHAT,
                format_args!("entry number {seq} outside 1..={head}"),
            ));
        }
        entries.push((seq, entry));
    }
    c.finish()?;
    Ok(RingRead::Entries {
        ring_id,
        head,
        entries,
    })
}

/// Decode a 410 read answer into [`RingRead::Gap`].
pub fn decode_gap_response(buf: &[u8]) -> Result<RingRead, SyncError> {
    let mut c = Cursor::new(buf, "ring gap answer");
    let ring_id = c.array::<16>("ring id")?;
    let tail = c.u64("tail")?;
    let head = c.u64("head")?;
    c.finish()?;
    Ok(RingRead::Gap {
        ring_id,
        tail,
        head,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vv() -> VersionVector {
        let mut vv = VersionVector::new();
        vv.bump(3).unwrap();
        vv.bump(3).unwrap();
        vv.bump(9).unwrap();
        vv
    }

    fn change(kind: EntryKind, blocks: Vec<(u32, u64, Vec<u8>)>) -> RingEntry {
        RingEntry {
            kind,
            client_id: [0xC1; 16],
            body: EntryBody::Change {
                uuid: [0x42; 16],
                vv: vv(),
                projection: b"opaque projection".to_vec(),
                blocks,
            },
        }
    }

    /// One valid entry of every kind.
    fn samples() -> Vec<RingEntry> {
        vec![
            change(
                EntryKind::Change,
                vec![
                    (0, 1, vec![0xAA; 40]),
                    (7, 3, vec![0xBB; 3]),
                    (2, 9, Vec::new()),
                ],
            ),
            change(EntryKind::ChangeDirect, Vec::new()),
            RingEntry {
                kind: EntryKind::WriterSet,
                client_id: [0xC2; 16],
                body: EntryBody::WriterSet(b"writer set blob".to_vec()),
            },
            RingEntry {
                kind: EntryKind::Grant,
                client_id: [0xC3; 16],
                body: EntryBody::Grant {
                    grantee: [0x77; 32],
                    blob: b"grant blob".to_vec(),
                },
            },
        ]
    }

    #[test]
    fn entries_roundtrip() {
        for e in samples() {
            let buf = encode_entry(&e);
            assert_eq!(&buf[..4], b"SFr1");
            assert_eq!(buf[4], e.kind.as_u8());
            assert_eq!(decode_entry(&buf).expect("decode"), e);
            assert_eq!(entry_header(&buf).expect("header"), (e.kind, e.client_id));
        }
    }

    /// The byte layout of F-A3, written out by hand for kind 1.
    #[test]
    fn change_layout_is_f_a3() {
        let e = change(EntryKind::Change, vec![(5, 6, vec![1, 2, 3])]);
        let mut want = Vec::new();
        want.extend_from_slice(b"SFr1");
        want.push(1);
        want.extend_from_slice(&[0xC1; 16]);
        want.extend_from_slice(&[0x42; 16]);
        let vvb = vv().to_bytes();
        want.extend_from_slice(&(vvb.len() as u32).to_le_bytes());
        want.extend_from_slice(&vvb);
        want.extend_from_slice(&17u32.to_le_bytes());
        want.extend_from_slice(b"opaque projection");
        want.extend_from_slice(&1u32.to_le_bytes());
        want.extend_from_slice(&5u32.to_le_bytes());
        want.extend_from_slice(&6u64.to_le_bytes());
        want.extend_from_slice(&3u32.to_le_bytes());
        want.extend_from_slice(&[1, 2, 3]);
        assert_eq!(encode_entry(&e), want);
    }

    /// Kind 3 against fixed bytes.
    #[test]
    fn writer_set_layout_is_fixed() {
        let e = RingEntry {
            kind: EntryKind::WriterSet,
            client_id: [0xC2; 16],
            body: EntryBody::WriterSet(b"ws".to_vec()),
        };
        let want: Vec<u8> = [
            &b"SFr1"[..],
            &[3][..],
            &[0xC2; 16][..],
            &[2, 0, 0, 0][..],
            &b"ws"[..],
        ]
        .concat();
        assert_eq!(encode_entry(&e), want);
        assert_eq!(decode_entry(&want).unwrap(), e);
    }

    /// Kind 4 against fixed bytes.
    #[test]
    fn grant_layout_is_fixed() {
        let e = RingEntry {
            kind: EntryKind::Grant,
            client_id: [0xC3; 16],
            body: EntryBody::Grant {
                grantee: [0x77; 32],
                blob: b"g".to_vec(),
            },
        };
        let want: Vec<u8> = [
            &b"SFr1"[..],
            &[4][..],
            &[0xC3; 16][..],
            &[0x77; 32][..],
            &[1, 0, 0, 0][..],
            &b"g"[..],
        ]
        .concat();
        assert_eq!(encode_entry(&e), want);
        assert_eq!(decode_entry(&want).unwrap(), e);
    }

    /// The 200 read answer against fixed bytes.
    #[test]
    fn entries_response_layout_is_fixed() {
        let ring_id = [0x5A; 16];
        let entries = vec![(4u64, b"four".to_vec()), (5, Vec::new())];
        let want: Vec<u8> = [
            &[0x5A; 16][..],
            &[9, 0, 0, 0, 0, 0, 0, 0][..], // head
            &[2, 0, 0, 0][..],             // count
            &[4, 0, 0, 0, 0, 0, 0, 0][..], // seq
            &[4, 0, 0, 0][..],             // len
            &b"four"[..],
            &[5, 0, 0, 0, 0, 0, 0, 0][..],
            &[0, 0, 0, 0][..],
        ]
        .concat();
        assert_eq!(encode_entries_response(&ring_id, 9, &entries), want);
        assert_eq!(
            decode_entries_response(&want).unwrap(),
            RingRead::Entries {
                ring_id,
                head: 9,
                entries
            }
        );
    }

    /// The 410 read answer against fixed bytes.
    #[test]
    fn gap_response_layout_is_fixed() {
        let ring_id = [0x0F; 16];
        let want: Vec<u8> = [
            &[0x0F; 16][..],
            &[7, 0, 0, 0, 0, 0, 0, 0][..], // tail
            &[2, 1, 0, 0, 0, 0, 0, 0][..], // head = 0x0102
        ]
        .concat();
        assert_eq!(encode_gap_response(&ring_id, 7, 0x0102), want);
        assert_eq!(
            decode_gap_response(&want).unwrap(),
            RingRead::Gap {
                ring_id,
                tail: 7,
                head: 0x0102
            }
        );
    }

    #[test]
    fn wrong_magic_is_rejected() {
        for e in samples() {
            let mut buf = encode_entry(&e);
            buf[3] = b'2';
            assert!(decode_entry(&buf).is_err());
            assert!(entry_header(&buf).is_err());
        }
    }

    #[test]
    fn unknown_kind_is_rejected() {
        let mut buf = encode_entry(&samples()[2]);
        for k in [0u8, 5, 0xFF] {
            buf[4] = k;
            assert!(decode_entry(&buf).is_err(), "kind {k}");
            assert!(entry_header(&buf).is_err(), "kind {k}");
        }
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        for e in samples() {
            let mut buf = encode_entry(&e);
            buf.push(0);
            assert!(decode_entry(&buf).is_err(), "{:?}", e.kind);
            // The header alone stays readable.
            assert!(entry_header(&buf).is_ok());
        }
    }

    #[test]
    fn direct_change_with_blocks_is_rejected() {
        let e = change(EntryKind::ChangeDirect, vec![(0, 1, vec![9; 8])]);
        let err = decode_entry(&encode_entry(&e)).expect_err("kind 2 with n = 1");
        assert!(err.to_string().contains("kind 2"), "{err}");
    }

    #[test]
    fn lengths_past_the_end_are_rejected() {
        // Kind 3: blob length claims one byte more than present.
        let mut buf = encode_entry(&samples()[2]);
        let off = ENTRY_HEADER_LEN;
        let len = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        buf[off..off + 4].copy_from_slice(&(len + 1).to_le_bytes());
        assert!(decode_entry(&buf).is_err());
        // Kind 1: every u32 length set to u32::MAX.
        let base = encode_entry(&samples()[0]);
        let vv_len_off = ENTRY_HEADER_LEN + 16;
        let vv_len = u32::from_le_bytes(base[vv_len_off..vv_len_off + 4].try_into().unwrap());
        let rec_len_off = vv_len_off + 4 + vv_len as usize;
        let rec_len = u32::from_le_bytes(base[rec_len_off..rec_len_off + 4].try_into().unwrap());
        let n_off = rec_len_off + 4 + rec_len as usize;
        let blk_len_off = n_off + 4 + 4 + 8;
        for off in [vv_len_off, rec_len_off, n_off, blk_len_off] {
            let mut buf = base.clone();
            buf[off..off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
            assert!(decode_entry(&buf).is_err(), "u32::MAX at offset {off}");
        }
    }

    /// Fuzz by truncation: every strict prefix of a valid entry is an
    /// error, never a panic.
    #[test]
    fn truncations_are_rejected() {
        for e in samples() {
            let buf = encode_entry(&e);
            for cut in 0..buf.len() {
                assert!(
                    decode_entry(&buf[..cut]).is_err(),
                    "{:?}: prefix of {cut}/{} bytes was accepted",
                    e.kind,
                    buf.len()
                );
            }
        }
    }

    /// Fuzz by mutation: changing any one byte never panics (the result may
    /// be `Ok` where the byte is payload).
    #[test]
    fn byte_mutations_never_panic() {
        for e in samples() {
            let buf = encode_entry(&e);
            for pos in 0..buf.len() {
                for val in [0x00u8, 0x01, 0x7F, 0x80, 0xFF, buf[pos] ^ 0x55] {
                    let mut m = buf.clone();
                    m[pos] = val;
                    let _ = decode_entry(&m);
                    let _ = entry_header(&m);
                }
            }
        }
    }

    #[test]
    fn entries_response_roundtrip() {
        let ring_id = [0x5A; 16];
        let entries = vec![
            (4u64, b"four".to_vec()),
            (5, Vec::new()),
            (6, b"six".to_vec()),
        ];
        let buf = encode_entries_response(&ring_id, 9, &entries);
        assert_eq!(
            decode_entries_response(&buf).expect("decode"),
            RingRead::Entries {
                ring_id,
                head: 9,
                entries
            }
        );
        // Empty list (read past head).
        let empty: &[(u64, Vec<u8>)] = &[];
        let buf = encode_entries_response(&ring_id, 9, empty);
        assert_eq!(buf.len(), 16 + 8 + 4);
        assert_eq!(
            decode_entries_response(&buf).expect("decode"),
            RingRead::Entries {
                ring_id,
                head: 9,
                entries: Vec::new()
            }
        );
    }

    #[test]
    fn entries_response_rejects_gaps_and_numbers_over_head() {
        let ring_id = [1; 16];
        let gap = encode_entries_response(&ring_id, 9, &[(4u64, vec![1]), (6, vec![2])]);
        assert!(decode_entries_response(&gap).is_err());
        let over = encode_entries_response(&ring_id, 4, &[(4u64, vec![1]), (5, vec![2])]);
        assert!(decode_entries_response(&over).is_err());
        let zero = encode_entries_response(&ring_id, 4, &[(0u64, vec![1])]);
        assert!(decode_entries_response(&zero).is_err());
    }

    #[test]
    fn response_truncations_are_rejected() {
        let ring_id = [0x5A; 16];
        let buf =
            encode_entries_response(&ring_id, 3, &[(2u64, b"ab".to_vec()), (3, b"c".to_vec())]);
        for cut in 0..buf.len() {
            assert!(
                decode_entries_response(&buf[..cut]).is_err(),
                "prefix {cut}"
            );
        }
        let mut long = buf.clone();
        long.push(0);
        assert!(decode_entries_response(&long).is_err());
        // A count of u32::MAX with no data behind it.
        let mut huge = encode_entries_response(&ring_id, 3, &[] as &[(u64, Vec<u8>)]);
        huge[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_entries_response(&huge).is_err());
    }

    #[test]
    fn gap_response_roundtrip() {
        let ring_id = [0x0F; 16];
        let buf = encode_gap_response(&ring_id, 7, 12);
        assert_eq!(buf.len(), GAP_RESPONSE_LEN);
        assert_eq!(
            decode_gap_response(&buf).expect("decode"),
            RingRead::Gap {
                ring_id,
                tail: 7,
                head: 12
            }
        );
        for cut in 0..buf.len() {
            assert!(decode_gap_response(&buf[..cut]).is_err());
        }
        let mut long = buf;
        long.push(0);
        assert!(decode_gap_response(&long).is_err());
    }
}
