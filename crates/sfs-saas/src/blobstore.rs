//! `BlobStore` — a durable, append-only key → bytes log.
//!
//! # Why this exists
//!
//! The server's block storage is a **flat, write-once key → ciphertext map**:
//! each `(account, uuid, frag, version)` maps to one immutable ciphertext blob.
//! Backing that with the versioned copy-on-write sfs container made every 4 KiB
//! block a full filesystem unit — a record write plus two directory-tree
//! path-copies plus a retained version — so a single multi-MiB upload (split
//! into thousands of 4 KiB fragments) grew the container into the gigabytes and
//! ran at a few writes per second.  A flat append-only log is the natural
//! structure for immutable blobs: an append is O(1), nothing is ever rewritten,
//! and no history is retained.
//!
//! # On-disk format
//!
//! One file, a sequence of records.  Each record is:
//!
//! ```text
//! [u32 LE payload_len] [payload] [u32 LE crc32(payload)]
//! payload = [u16 LE key_len] [key bytes] [value bytes]
//! ```
//!
//! No record is longer than [`MAX_RECORD`].  The in-memory index (`key →
//! record`) is rebuilt on open from the lengths and keys, without reading the
//! values — the log is the sole source of truth, so the index needs no
//! separate durability.
//!
//! A crash mid-append leaves an incomplete record at the very end: it runs past
//! the end of the file, or ends there and fails its CRC.  Open cuts it off.
//! Anything else that does not decode is damage, not a torn append, and an
//! error: cutting there would drop every record behind it.  The CRC of a value
//! is checked when it is read.
//!
//! # Semantics
//!
//! - **Insert / update:** [`put`](BlobStore::put) appends a record; the index
//!   points at the newest value for a key.  Callers that want insert-once
//!   (blocks) check [`contains_key`](BlobStore::contains_key) first.
//! - **Overwrite:** appending a new record for an existing key leaves the old
//!   record as dead space.  Blocks are overwritten only by the rare re-cipher
//!   refresh, so dead space is negligible; compaction is intentionally omitted.
//! - **Durability:** every `put` fsyncs before returning — a returned `Ok` means
//!   the value is on disk.  A `put` that fails takes back what it wrote; when
//!   that fails too, the log takes no further record until it is opened anew.
//!
//! The store holds arbitrary bytes and knows nothing about encryption; callers
//! seal values before `put` and open them after `get` (see `store.rs`).

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io;
use sfs_core::pio;
use std::path::Path;

/// Longest record, framing included: the largest request body the server takes
/// with the key and the seal around it.
const MAX_RECORD: u64 = 16 * 1024 * 1024 + 128 * 1024;

/// Bytes read per record on open: lengths and key, for every key the server
/// builds.
const HEAD: usize = 512;

/// Where a record lies.
#[derive(Clone, Copy)]
struct Entry {
    /// Offset of the payload.
    at: u64,
    payload_len: u32,
    key_len: u16,
}

impl Entry {
    fn value_len(&self) -> u64 {
        u64::from(self.payload_len) - 2 - u64::from(self.key_len)
    }
}

/// A durable, append-only key → bytes log.
pub struct BlobStore {
    file: File,
    index: HashMap<Vec<u8>, Entry>,
    /// Offset at which the next record is appended (== intact file length).
    append_pos: u64,
    /// A failed append could not be taken back.
    broken: bool,
}

/// What stands at an offset of the log.
enum Record {
    Whole { key: Vec<u8>, entry: Entry, end: u64 },
    /// Incomplete, up to the end of the file.
    Torn,
}

fn damaged(pos: u64, what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("block log damaged at offset {pos}: {what}"))
}

/// Read lengths and key of the record at `pos`, before the end of the file.
fn record_at(file: &File, pos: u64, file_len: u64) -> io::Result<Record> {
    let rest = file_len - pos;
    // Only an append the crash interrupted ends at the end of the file.
    let torn_or = |what: &str| if rest <= MAX_RECORD { Ok(Record::Torn) } else { Err(damaged(pos, what)) };
    let mut head = [0u8; HEAD];
    let got = rest.min(HEAD as u64) as usize;
    if got < 4 + 2 + 4 {
        return Ok(Record::Torn);
    }
    pio::read_exact_at(file, &mut head[..got], pos)?;
    let payload_len = u32::from_le_bytes([head[0], head[1], head[2], head[3]]);
    let key_len = u16::from_le_bytes([head[4], head[5]]);
    let len = 4 + u64::from(payload_len) + 4;
    if payload_len < 2 || len > MAX_RECORD {
        return torn_or("impossible length");
    }
    if len > rest {
        return Ok(Record::Torn);
    }
    let entry = Entry { at: pos + 4, payload_len, key_len };
    // The last record: complete only when its CRC says so.
    if len == rest && read_payload(file, &entry)?.is_none() {
        return Ok(Record::Torn);
    }
    if 2 + u32::from(key_len) > payload_len {
        return Err(damaged(pos, "key longer than the record"));
    }
    let key_end = 6 + usize::from(key_len);
    let key = if key_end <= got {
        head[6..key_end].to_vec()
    } else {
        let mut key = vec![0u8; usize::from(key_len)];
        pio::read_exact_at(file, &mut key, pos + 6)?;
        key
    };
    Ok(Record::Whole { key, entry, end: pos + len })
}

/// The payload of `entry`; `None` when its CRC does not match.
fn read_payload(file: &File, entry: &Entry) -> io::Result<Option<Vec<u8>>> {
    let len = entry.payload_len as usize;
    let mut buf = vec![0u8; len + 4];
    pio::read_exact_at(file, &mut buf, entry.at)?;
    let crc = u32::from_le_bytes([buf[len], buf[len + 1], buf[len + 2], buf[len + 3]]);
    buf.truncate(len);
    Ok((crc32fast::hash(&buf) == crc).then_some(buf))
}

impl BlobStore {
    /// Open (or create) the log at `path`, rebuilding the index from its
    /// records' lengths and keys.
    ///
    /// An incomplete record at the end (a crash during an append) is cut off.
    /// Other damage is [`io::ErrorKind::InvalidData`]; the file stays as it is.
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false) // append-log: preserve existing records, index is rebuilt by scan
            .open(path)?;
        let file_len = file.metadata()?.len();
        let mut index = HashMap::new();
        let mut pos = 0u64;
        while pos < file_len {
            match record_at(&file, pos, file_len)? {
                Record::Whole { key, entry, end } => {
                    index.insert(key, entry); // newest wins
                    pos = end;
                }
                Record::Torn => {
                    file.set_len(pos)?;
                    file.sync_all()?;
                    break;
                }
            }
        }
        Ok(Self { file, index, append_pos: pos, broken: false })
    }

    /// Append `value` under `key`.  Fsyncs before returning (durable on `Ok`).
    ///
    /// If `key` already exists it is overwritten (the newest record wins); the
    /// old record becomes dead space.
    pub fn put(&mut self, key: &[u8], value: &[u8]) -> io::Result<()> {
        if self.broken {
            return Err(io::Error::other("block log: an earlier append failed and could not be taken back"));
        }
        let too_large = || io::Error::new(io::ErrorKind::InvalidInput, "block log: record too large");
        let key_len = u16::try_from(key.len()).map_err(|_| too_large())?;
        let payload_len = 2 + key.len() + value.len();
        if 4 + payload_len as u64 + 4 > MAX_RECORD {
            return Err(too_large());
        }
        let payload_len_u32 = u32::try_from(payload_len).map_err(|_| too_large())?;
        let mut record = Vec::with_capacity(4 + payload_len + 4);
        record.extend_from_slice(&payload_len_u32.to_le_bytes());
        record.extend_from_slice(&key_len.to_le_bytes());
        record.extend_from_slice(key);
        record.extend_from_slice(value);
        // CRC covers the payload (everything after the 4-byte length prefix).
        let crc = crc32fast::hash(&record[4..]);
        record.extend_from_slice(&crc.to_le_bytes());

        let at = self.append_pos;
        if let Err(e) = pio::write_all_at(&self.file, &record, at).and_then(|()| self.file.sync_data()) {
            // A later, shorter record would leave the rest of this one behind it.
            self.broken = self.file.set_len(at).and_then(|()| self.file.sync_data()).is_err();
            return Err(e);
        }
        self.index.insert(key.to_vec(), Entry { at: at + 4, payload_len: payload_len_u32, key_len });
        self.append_pos = at + record.len() as u64;
        Ok(())
    }

    /// Return the value stored under `key`, or `None` if absent.  A record that
    /// fails its CRC is [`io::ErrorKind::InvalidData`].
    pub fn get(&self, key: &[u8]) -> io::Result<Option<Vec<u8>>> {
        self.index.get(key).map(|entry| self.value(entry)).transpose()
    }

    fn value(&self, entry: &Entry) -> io::Result<Vec<u8>> {
        let mut payload = read_payload(&self.file, entry)?.ok_or_else(|| damaged(entry.at - 4, "checksum mismatch"))?;
        Ok(payload.split_off(2 + usize::from(entry.key_len)))
    }

    /// Whether a value is stored under `key`.
    pub fn contains_key(&self, key: &[u8]) -> bool {
        self.index.contains_key(key)
    }

    /// Sum of stored value lengths and the count of keys whose key starts with
    /// `prefix`.  Reads no value data — uses the in-memory index only.
    pub fn sum_len_with_prefix(&self, prefix: &[u8]) -> (u64, u64) {
        let mut bytes = 0u64;
        let mut count = 0u64;
        for (key, entry) in &self.index {
            if key.starts_with(prefix) {
                bytes += entry.value_len();
                count += 1;
            }
        }
        (bytes, count)
    }

    /// Call `f` with every stored `(key, value)` pair.  Reads each value from
    /// disk; used only by the plaintext-absence leak-scan path (hence gated to
    /// the same builds as its sole caller, `EngineStore::contains_bytes`).
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn for_each(&self, mut f: impl FnMut(&[u8], &[u8])) -> io::Result<()> {
        for (key, entry) in &self.index {
            f(key, &self.value(entry)?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    fn tmp() -> (tempfile::TempDir, std::path::PathBuf) {
        let d = tempfile::TempDir::new().unwrap();
        let p = d.path().join("blobs.log");
        (d, p)
    }

    #[test]
    fn put_get_roundtrip() {
        let (_d, p) = tmp();
        let mut s = BlobStore::open(&p).unwrap();
        s.put(b"a", b"hello").unwrap();
        s.put(b"b", b"world").unwrap();
        assert_eq!(s.get(b"a").unwrap().as_deref(), Some(&b"hello"[..]));
        assert_eq!(s.get(b"b").unwrap().as_deref(), Some(&b"world"[..]));
        assert_eq!(s.get(b"missing").unwrap(), None);
        assert!(s.contains_key(b"a"));
        assert!(!s.contains_key(b"missing"));
    }

    #[test]
    fn reopen_rebuilds_index() {
        let (_d, p) = tmp();
        {
            let mut s = BlobStore::open(&p).unwrap();
            for i in 0..100u32 {
                s.put(format!("k{i}").as_bytes(), format!("v{i}").as_bytes()).unwrap();
            }
        }
        let s = BlobStore::open(&p).unwrap();
        for i in 0..100u32 {
            assert_eq!(
                s.get(format!("k{i}").as_bytes()).unwrap(),
                Some(format!("v{i}").into_bytes())
            );
        }
    }

    #[test]
    fn overwrite_newest_wins() {
        let (_d, p) = tmp();
        {
            let mut s = BlobStore::open(&p).unwrap();
            s.put(b"k", b"old").unwrap();
            s.put(b"k", b"new").unwrap();
            assert_eq!(s.get(b"k").unwrap().as_deref(), Some(&b"new"[..]));
        }
        // Survives reopen: the scan replays both records, newest wins.
        let s = BlobStore::open(&p).unwrap();
        assert_eq!(s.get(b"k").unwrap().as_deref(), Some(&b"new"[..]));
    }

    #[test]
    fn torn_tail_is_truncated() {
        let (_d, p) = tmp();
        {
            let mut s = BlobStore::open(&p).unwrap();
            s.put(b"good", b"value").unwrap();
        }
        // Append garbage that looks like the start of a record but is incomplete.
        {
            let mut f = OpenOptions::new().append(true).open(&p).unwrap();
            // A length prefix claiming 1000 payload bytes, but only a few follow.
            f.write_all(&1000u32.to_le_bytes()).unwrap();
            f.write_all(b"partial").unwrap();
        }
        // Recovery must drop the torn tail and keep the intact record.
        let mut s = BlobStore::open(&p).unwrap();
        assert_eq!(s.get(b"good").unwrap().as_deref(), Some(&b"value"[..]));
        // And it can append again after the truncation point.
        s.put(b"after", b"crash").unwrap();
        assert_eq!(s.get(b"after").unwrap().as_deref(), Some(&b"crash"[..]));
    }

    /// Cut at every length, the log opens with the records before the cut and
    /// takes the next one.
    #[test]
    fn every_torn_length_opens() {
        let (_d, p) = tmp();
        {
            let mut s = BlobStore::open(&p).unwrap();
            s.put(b"a", b"first").unwrap();
            s.put(b"b", &[7; 700]).unwrap();
        }
        let whole = std::fs::read(&p).unwrap();
        let second = 4 + 2 + 1 + 5 + 4;
        for cut in second..whole.len() {
            std::fs::write(&p, &whole[..cut]).unwrap();
            let mut s = BlobStore::open(&p).unwrap();
            assert_eq!(std::fs::metadata(&p).unwrap().len(), second as u64, "cut {cut}");
            assert_eq!(s.get(b"a").unwrap().as_deref(), Some(&b"first"[..]));
            assert_eq!(s.get(b"b").unwrap(), None);
            s.put(b"c", b"next").unwrap();
            drop(s);
            let s = BlobStore::open(&p).unwrap();
            assert_eq!(s.get(b"c").unwrap().as_deref(), Some(&b"next"[..]));
        }
        // The full length with bytes that never reached the disk.
        let mut torn = whole.clone();
        let n = torn.len();
        torn[n - 300..].fill(0);
        std::fs::write(&p, &torn).unwrap();
        assert_eq!(BlobStore::open(&p).unwrap().get(b"b").unwrap(), None);
    }

    /// A damaged value is an error when it is read; the records behind it
    /// stay.
    #[test]
    fn damage_is_reported_not_cut() {
        let (_d, p) = tmp();
        {
            let mut s = BlobStore::open(&p).unwrap();
            s.put(b"a", b"first").unwrap();
            s.put(b"b", b"second").unwrap();
        }
        let whole = std::fs::read(&p).unwrap();
        let mut bad = whole.clone();
        bad[8] ^= 1; // in the value of `a`
        std::fs::write(&p, &bad).unwrap();
        let s = BlobStore::open(&p).unwrap();
        assert_eq!(s.get(b"a").unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(s.get(b"b").unwrap().as_deref(), Some(&b"second"[..]));
        drop(s);
        assert_eq!(std::fs::read(&p).unwrap(), bad, "nothing cut");

        // A length that cannot be, with more behind it than one record holds.
        let f = OpenOptions::new().write(true).open(&p).unwrap();
        let grown = whole.len() as u64 + MAX_RECORD + 1;
        f.set_len(grown).unwrap();
        drop(f);
        assert_eq!(BlobStore::open(&p).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidData));
        assert_eq!(std::fs::metadata(&p).unwrap().len(), grown, "nothing cut");
    }

    /// A record longer than any reader takes is not written.
    #[test]
    fn oversized_records_are_refused() {
        let (_d, p) = tmp();
        let mut s = BlobStore::open(&p).unwrap();
        let most = (MAX_RECORD - 4 - 2 - 1 - 4) as usize;
        assert_eq!(s.put(b"k", &vec![0; most + 1]).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        s.put(b"k", &vec![1; most]).unwrap();
        s.put(&[b'x'; 2000], b"long key").unwrap();
        drop(s);
        let s = BlobStore::open(&p).unwrap();
        assert_eq!(s.get(b"k").unwrap().map(|v| v.len()), Some(most));
        assert_eq!(s.get(&[b'x'; 2000]).unwrap().as_deref(), Some(&b"long key"[..]));
    }

    #[test]
    fn sum_len_with_prefix_counts_only_matching() {
        let (_d, p) = tmp();
        let mut s = BlobStore::open(&p).unwrap();
        s.put(b"acct/A/blk/1", b"aaaa").unwrap(); // 4 bytes
        s.put(b"acct/A/blk/2", b"bbbbbb").unwrap(); // 6 bytes
        s.put(b"acct/B/blk/1", b"cc").unwrap(); // 2 bytes, other account
        let (bytes, count) = s.sum_len_with_prefix(b"acct/A/blk/");
        assert_eq!((bytes, count), (10, 2));
    }

    #[test]
    fn zero_len_value_roundtrips() {
        // A zero-length value is representable (payload_len >= 2 for the key_len).
        let (_d, p) = tmp();
        let mut s = BlobStore::open(&p).unwrap();
        s.put(b"k", b"").unwrap();
        assert_eq!(s.get(b"k").unwrap().as_deref(), Some(&b""[..]));
        let s2 = BlobStore::open(&p).unwrap();
        assert_eq!(s2.get(b"k").unwrap().as_deref(), Some(&b""[..]));
    }
}
