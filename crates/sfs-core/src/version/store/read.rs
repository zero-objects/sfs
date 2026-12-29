//! Reading the content of a unit: [`Engine::read`] and [`Engine::read_at`].
//!
//! A fragment is up to 4 MiB, a read through a mount often 4 KiB.  Under a
//! suite without a tag (XTS, NONE) only the bytes asked for are read and
//! opened.  GCM has to check the whole fragment before it may give out a byte
//! of it; the fragments that a read took a part of stay open for a while
//! ([`OpenFragments`]).

use std::collections::VecDeque;
use std::ops::Range;
use std::sync::Arc;

use super::*;
#[allow(unused_imports)]
use crate::bump;
use crate::block::frag_index;
use crate::container::header::BlockAddr;
use crate::crypto::integrity::{FragMac, HOLE_MAC};
use crate::crypto::{tag, BlockCtx, CipherSuiteId, CIPHER_NONE};
use crate::Result;

/// How much of a content a read holds in sealed form at a time.
const WINDOW: usize = 32 * 1024 * 1024;

/// What is worth a job of its own.
const JOB: usize = 128 * 1024;

/// Opened fragments, the longest unused one first, at most [`Self::MAX`] bytes.
///
/// The key is the MAC the record names for the fragment.  It covers unit,
/// fragment, version and plaintext, so an entry is never out of date: no write,
/// rollback, move or key change can give another plaintext the same MAC.
#[derive(Default)]
pub(super) struct OpenFragments {
    entries: VecDeque<(FragMac, Arc<Vec<u8>>)>,
    bytes: usize,
}

impl OpenFragments {
    /// Eight fragments of the largest size a write makes.
    const MAX: usize = 32 * 1024 * 1024;
    /// A smaller fragment is opened again faster than it is worth the room.
    const MIN_FRAGMENT: usize = 64 * 1024;

    fn get(&mut self, mac: &FragMac) -> Option<Arc<Vec<u8>>> {
        let i = self.entries.iter().position(|(m, _)| m == mac)?;
        let entry = self.entries.remove(i)?;
        let bytes = Arc::clone(&entry.1);
        self.entries.push_back(entry);
        Some(bytes)
    }

    /// Keeps `bytes`, unless they are too few or too many, or `mac` names
    /// nothing (a record from before v14 has none).
    pub(super) fn put(&mut self, mac: FragMac, bytes: Arc<Vec<u8>>) {
        if mac == HOLE_MAC
            || !(Self::MIN_FRAGMENT..=Self::MAX / 2).contains(&bytes.len())
            || self.entries.iter().any(|(m, _)| *m == mac)
        {
            return;
        }
        self.bytes += bytes.len();
        self.entries.push_back((mac, bytes));
        while self.bytes > Self::MAX {
            let Some((_, old)) = self.entries.pop_front() else { break };
            self.bytes -= old.len();
        }
    }
}

/// What a read takes from one fragment.
enum Part {
    /// This many zeros: a hole.
    Zeros(usize),
    /// Bytes of an open fragment.
    Open(Arc<Vec<u8>>, Range<usize>),
    /// Bytes still to open.
    Sealed(SealedPart),
}

struct SealedPart {
    suite: CipherSuiteId,
    ctx: BlockCtx,
    /// The sealed bytes: the whole fragment with its tag, or the part of it
    /// from byte `at` on that `take` needs.
    buf: Vec<u8>,
    at: Option<usize>,
    /// The length of the whole sealed fragment.
    sealed_len: usize,
    /// The bytes wanted, counted in `buf` once it is open.  A fragment can be
    /// shorter than its logical length: the rest are zeros.
    take: Range<usize>,
    /// Keep the fragment open under this MAC.
    keep: Option<FragMac>,
}

impl SealedPart {
    fn open(mut self, root_key: &[u8; 32]) -> Result<Self> {
        let cipher = cipher_of(self.suite)?;
        match self.at {
            Some(at) => cipher.open_part(root_key, &self.ctx, self.sealed_len, at, &mut self.buf)?,
            None => cipher.open_in_place(root_key, &self.ctx, &mut self.buf)?,
        }
        bump!(BYTES_READ, self.buf.len());
        Ok(self)
    }
}

/// Appends `take` of `bytes` to `out`, zeros where `bytes` is shorter.
fn append(out: &mut Vec<u8>, bytes: &[u8], take: Range<usize>) {
    let end = take.end.min(bytes.len());
    let len = out.len() + take.len();
    if take.start < end {
        out.extend_from_slice(&bytes[take.start..end]);
    }
    out.resize(len, 0);
}

impl Engine {
    /// Read the full current content of `path` into memory.  A content that
    /// does not fit there is an error; [`Self::read_at`] reads a part.
    ///
    /// A fragment whose block has not arrived in this replica (a sync that
    /// broke off) is `Err(Integrity)`, here and in [`Self::read_at`]; before,
    /// it read as zeros.
    pub fn read(&self, path: &str) -> Result<Vec<u8>> {
        let head = self.head_record_addr(path)?;
        self.read_head(head)
    }

    /// [`Self::read`] for a unit given by its head-record address (a commit
    /// unit has no path).
    pub(super) fn read_head(&self, head: BlockAddr) -> Result<Vec<u8>> {
        let rec = self.read_head_record(head)?;
        // Without a content stream the committed content is empty, but a
        // pending WAL write may still apply.
        let mut out = match &rec.streams[StreamKind::Content as usize] {
            Some(sm) => self.assemble_head_stream(&rec, sm)?,
            None => Vec::new(),
        };
        self.apply_wal_overlay_full(&rec.uuid, &mut out)?;
        Ok(out)
    }

    /// Read up to `len` bytes from `path` starting at byte `offset` (D-5,
    /// D-14).
    ///
    /// # Complexity
    ///
    /// O(1) per unit: the head `UnitRecord` is decoded at most **once** per
    /// call, and the fragments follow from the offset alone:
    /// ```text
    /// start_frag = offset >> fragsize_exp   (integer divide by power-of-two)
    /// ```
    /// There is no per-fragment catalog or record lookup.
    ///
    /// # Absent-stream contract
    ///
    /// A unit whose content stream is absent (e.g. a meta-only directory) or
    /// empty (no fragments yet written) returns `Ok(vec![])`, not an error.
    /// Callers should treat an empty result together with `Ok` as "no content".
    ///
    /// # Past-EOF contract
    ///
    /// If `offset >= unit_size`, returns `Ok(vec![])`.  If `offset + len >
    /// unit_size`, returns only the bytes that exist (`unit_size - offset`
    /// bytes).  The caller is NOT required to know the unit size in advance.
    ///
    /// # Errors
    ///
    /// - [`Error::NotFound`] — `path` does not map to any unit.
    /// - [`Error::Integrity`] — the head record or a block failed a CRC / magic
    ///   check, or the stream geometry is inconsistent.
    /// - [`Error::Crypto`] — decryption of a block failed.
    pub fn read_at(&self, path: &str, offset: u64, len: usize) -> Result<Vec<u8>> {
        let rec = self.cached_head(path)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        let mut out = match &rec.streams[StreamKind::Content as usize] {
            Some(sm) => self.read_range(&rec.uuid, sm, offset, len as u64)?,
            None => Vec::new(),
        };
        // With the `len` that was asked for: a write that waits in the WAL may
        // reach past the end of the committed content, which `out` ends at.
        self.apply_wal_overlay_partial(&rec.uuid, &mut out, offset, len);
        Ok(out)
    }

    /// The bytes of the content stream `sm` of the head record `rec` (the
    /// primary or a strain), without the WAL overlay.
    pub(super) fn assemble_head_stream(&self, rec: &UnitRecord, sm: &StreamMeta) -> Result<Vec<u8>> {
        self.read_range(&rec.uuid, sm, 0, stream_byte_len(sm))
    }

    /// Fragment `f` of the content stream `sm` of the head record `rec` (the
    /// primary or a strain) in its logical length: cut when the block is
    /// longer (D-11 padding, import from another container), with zeros at the
    /// end when it is shorter (`extend` grows a content without sealing its
    /// last fragment again).  `None` for a sparse hole.  A fragment whose
    /// block has not arrived is an error ([`check_arrived`]).
    ///
    /// It opens under its own suite: a record can have several, and
    /// `recipher` never touches the blocks of a strain.
    pub(super) fn head_fragment(&self, rec: &UnitRecord, sm: &StreamMeta, f: usize) -> Result<Option<Vec<u8>>> {
        let frag = &sm.frags[f];
        if is_hole(frag.loc) {
            check_arrived(sm, f)?;
            return Ok(None);
        }
        let suite = cipher_of(frag.suite)?;
        let mut plain = self.read_fragment(suite.as_ref(), &rec.uuid, f as u32, frag.version, frag.loc, &frag.tag)?;
        plain.resize(frag_byte_len(sm, f), 0);
        Ok(Some(plain))
    }

    /// The bytes `[offset, offset + len)` of the content stream `sm` of the
    /// unit `uuid`, cut at the end of the content.
    fn read_range(&self, uuid: &Uuid, sm: &StreamMeta, offset: u64, len: u64) -> Result<Vec<u8>> {
        let size = stream_byte_len(sm);
        let end = size.min(offset.saturating_add(len));
        if offset >= end {
            return Ok(Vec::new());
        }
        let exp = sm.fragsize_exp;
        let mut out = content_buffer(end - offset)?;
        let (first, last) = (frag_index(offset, exp) as usize, frag_index(end - 1, exp) as usize);
        let per_window = (WINDOW >> exp).max(1);
        for from in (first..=last).step_by(per_window) {
            let parts = (from..=last.min(from + per_window - 1))
                .map(|f| {
                    let start = (f as u64) << exp;
                    let stop = start + frag_byte_len(sm, f) as u64;
                    let take = (offset.max(start) - start) as usize..(end.min(stop) - start) as usize;
                    self.fetch(uuid, sm, f, take)
                })
                .collect::<Result<Vec<_>>>()?;
            for part in self.open_parts(parts)? {
                match part {
                    Part::Zeros(n) => out.resize(out.len() + n, 0),
                    Part::Open(bytes, take) => append(&mut out, &bytes, take),
                    Part::Sealed(p) => {
                        append(&mut out, &p.buf, p.take);
                        if let Some(mac) = p.keep {
                            self.open_fragments.lock().unwrap().put(mac, Arc::new(p.buf));
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// The bytes `take` of fragment `f`, read from its block and not opened.
    fn fetch(&self, uuid: &Uuid, sm: &StreamMeta, f: usize, take: Range<usize>) -> Result<Part> {
        let frag = &sm.frags[f];
        if is_hole(frag.loc) {
            check_arrived(sm, f)?;
            return Ok(Part::Zeros(take.len()));
        }
        // Its own suite: a record's fragments can have several.
        let cipher = cipher_of(frag.suite)?;
        let ctx = BlockCtx { uuid: *uuid, frag: f as u32, version: frag.version, key_epoch: self.header.key_epoch };
        let block_len = frag.loc.len as usize;
        let sealed_len = block_len + frag.tag.len();
        // A block can be shorter than the fragment: what is past it are zeros.
        let have = take.start.min(sealed_len)..take.end.min(sealed_len);
        if let Some(part) = cipher.part(sealed_len, have).filter(|part| part.len() < sealed_len) {
            let mut buf = vec![0u8; part.len()];
            if !buf.is_empty() {
                self.backend.read_at(frag.loc.addr + part.start as u64, &mut buf)?;
                bump!(DECRYPT_CALLS, 1);
            }
            let take = take.start - part.start..take.end - part.start;
            return Ok(Part::Sealed(SealedPart {
                suite: frag.suite,
                ctx,
                buf,
                at: Some(part.start),
                sealed_len,
                take,
                keep: None,
            }));
        }
        let whole = take.len() == frag_byte_len(sm, f);
        if cipher.authenticated() && block_len >= OpenFragments::MIN_FRAGMENT {
            if let Some(bytes) = self.open_fragment(&frag.mac) {
                return Ok(Part::Open(bytes, take));
            }
        }
        let mut buf = Vec::with_capacity(sealed_len);
        buf.resize(block_len, 0u8);
        self.backend.read_at(frag.loc.addr, &mut buf)?;
        tag::attach(&mut buf, &frag.tag);
        bump!(DECRYPT_CALLS, 1);
        let keep = (cipher.authenticated() && !whole).then_some(frag.mac);
        Ok(Part::Sealed(SealedPart { suite: frag.suite, ctx, buf, at: None, sealed_len, take, keep }))
    }

    /// The plaintext of the fragment whose record names `mac`, if it is still
    /// open.
    pub(super) fn open_fragment(&self, mac: &FragMac) -> Option<Arc<Vec<u8>>> {
        self.open_fragments.lock().unwrap().get(mac)
    }

    /// Opens the sealed ones of `parts`, on several cores where that is worth
    /// it.  Under NONE there is nothing to do.
    fn open_parts(&self, parts: Vec<Part>) -> Result<Vec<Part>> {
        let work = |p: &Part| match p {
            Part::Sealed(s) if s.suite != CIPHER_NONE => s.buf.len(),
            _ => 0,
        };
        let open = |parts: Vec<Part>, key: &[u8; 32]| -> Result<Vec<Part>> {
            parts
                .into_iter()
                .map(|p| match p {
                    Part::Sealed(s) => s.open(key).map(Part::Sealed),
                    other => Ok(other),
                })
                .collect()
        };
        if parts.len() < 2 || parts.iter().map(work).sum::<usize>() < 2 * JOB {
            return open(parts, &self.root_key);
        }
        let mut jobs: Vec<pool::Job<Result<Vec<Part>>>> = Vec::new();
        let (mut group, mut bytes) = (Vec::new(), 0);
        let mut parts = parts.into_iter().peekable();
        while let Some(p) = parts.next() {
            bytes += work(&p);
            group.push(p);
            if bytes >= JOB || parts.peek().is_none() {
                let (group, key) = (std::mem::take(&mut group), self.root_key);
                bytes = 0;
                jobs.push(Box::new(move || open(group, &key)));
            }
        }
        let opened = pool::run(jobs)?.into_iter().collect::<Result<Vec<_>>>()?;
        Ok(opened.into_iter().flatten().collect())
    }
}

impl Engine {
    /// Length of the content of `path` in bytes, as [`Self::read`] gives it:
    /// with the writes that wait in the WAL.
    pub fn content_len(&self, path: &str) -> Result<u64> {
        let rec = self.cached_head(path)?;
        let committed = rec.streams[StreamKind::Content as usize].as_ref().map_or(0, stream_byte_len);
        Ok(self.len_with_async(&rec.uuid, committed))
    }

    /// The head record of `path`, from the LRU cache when it is still at the
    /// address the catalog names (the common case for a file read in many small
    /// parts).  Only a miss pays the decode of all its fragments.  See
    /// [`RecordCache`] for why this is correct.
    fn cached_head(&self, path: &str) -> Result<std::sync::Arc<UnitRecord>> {
        let uuid = self.uuid_for_path(path)?;
        let head_addr = self.cat_get_uuid(&uuid)?
            .ok_or_else(|| Error::NotFound(format!("no record for path: {path}")))?;
        let cached = self.record_cache.lock().unwrap().get(&uuid, head_addr);
        if let Some(rec) = cached {
            return Ok(rec);
        }
        let rec = std::sync::Arc::new(self.read_head_record(head_addr)?);
        // Observable seam: only the misses count.
        self.unit_record_decode_count.fetch_add(1, Ordering::Relaxed);
        self.record_cache.lock().unwrap().put(uuid, head_addr, rec.clone());
        Ok(rec)
    }

    /// Read everything the unit at `path` holds now, one fragment at a time,
    /// and keep none of it (`fsck`): its metadata, and every block of its
    /// content and of its concurrent strains.  A hole has no block.
    ///
    /// A block under a suite without a tag (XTS, NONE) is compared with the
    /// MAC its record names, and so is the metadata.  A record from before v14
    /// has no MACs: there, damage under such a suite is not found.
    pub fn verify_unit(&self, path: &str) -> Result<()> {
        let rec = self.read_head_record(self.head_record_addr(path)?)?;
        if let Some(sm) = rec.streams[StreamKind::Meta as usize].as_ref().filter(|sm| !sm.frags.is_empty()) {
            let plain = self.read_meta_plaintext(&rec.uuid, sm)?;
            self.check_mac(&rec, StreamKind::Meta, sm, 0, &plain)?;
        }
        self.verify_content(&rec)?;
        for (i, &addr) in rec.concurrent_strains.iter().enumerate() {
            self.read_head_record(addr)
                .and_then(|strain| self.verify_content(&strain))
                .map_err(|e| Error::Integrity(format!("diverged version {}: {e}", i + 2)))?;
        }
        Ok(())
    }

    fn verify_content(&self, rec: &UnitRecord) -> Result<()> {
        use crate::crypto::{CIPHER_NONE, CIPHER_XTS_AES256};
        let Some(sm) = &rec.streams[StreamKind::Content as usize] else { return Ok(()) };
        for f in 0..sm.frags.len() {
            let Some(plain) = self.head_fragment(rec, sm, f)? else { continue };
            if matches!(sm.frags[f].suite, CIPHER_NONE | CIPHER_XTS_AES256) {
                self.check_mac(rec, StreamKind::Content, sm, f, &plain)?;
            }
        }
        Ok(())
    }

    /// `plain` is what the MAC of fragment `f` of `sm` in the record `rec`
    /// covers.  A record from before v14 has no MAC to compare with.
    fn check_mac(&self, rec: &UnitRecord, kind: StreamKind, sm: &StreamMeta, f: usize, plain: &[u8]) -> Result<()> {
        if !matches!(rec.signed, Signed::V14 { .. }) {
            return Ok(());
        }
        let got = self.mac_for(&rec.uuid, kind, f, sm.frags[f].version, plain)?;
        if crate::crypto::integrity::mac_eq(&got, &sm.frags[f].mac) {
            return Ok(());
        }
        let what = match kind {
            StreamKind::Meta => "the metadata does".into(),
            StreamKind::Content => format!("fragment {f} does"),
        };
        Err(Error::Integrity(format!("{what} not match the MAC of its record")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_fragments_stay_within_their_room() {
        let mut open = OpenFragments::default();
        let mib = |n: u8| Arc::new(vec![n; 4 << 20]);
        for n in 1..=8 {
            open.put([n; 32], mib(n));
        }
        assert_eq!(open.bytes, OpenFragments::MAX);
        // 1 was used last, so 2 goes first.
        assert_eq!(open.get(&[1; 32]).unwrap()[0], 1);
        open.put([9; 32], mib(9));
        assert!(open.get(&[2; 32]).is_none());
        assert!(open.get(&[1; 32]).is_some() && open.get(&[9; 32]).is_some());
        assert_eq!(open.bytes, OpenFragments::MAX);

        // Twice the same, no MAC, too small, too large: nothing changes.
        open.put([9; 32], mib(9));
        open.put(HOLE_MAC, mib(0));
        open.put([10; 32], Arc::new(vec![1; 4096]));
        open.put([11; 32], Arc::new(vec![1; OpenFragments::MAX]));
        assert_eq!((open.entries.len(), open.bytes), (8, OpenFragments::MAX));
    }

    #[test]
    fn append_fills_with_zeros() {
        let mut out = vec![9];
        append(&mut out, &[1, 2, 3], 1..5);
        append(&mut out, &[1, 2, 3], 4..6);
        append(&mut out, &[1, 2, 3], 0..2);
        assert_eq!(out, [9, 2, 3, 0, 0, 0, 0, 1, 2]);
    }
}
