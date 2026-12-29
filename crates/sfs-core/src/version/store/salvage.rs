//! Copying what reads of a container into a new one ([`salvage`]).
//!
//! For a container that cannot be repaired in place: it was re-keyed before
//! the key ring existed, so nothing can be written to it any more
//! ([`crate::crypto::key_ring::NEED_NEW_CONTAINER`]), or its header or key
//! ring is lost and the root key of key epoch 0 is not at hand.  The source is
//! only read; its catalogs are rebuilt in RAM when they do not read.
//!
//! The copy has the current content of every file with its metadata, the
//! directories, further names of a file and the records of the database
//! layer.  Diverged versions of a file and files whose name another one has
//! are copied next to it.  It does not have the commits, the older versions,
//! the marks of removed files and what ties the container to its replicas: it
//! is a container of its own, not a replica of the old one.

use super::binding::{is_dir, LOST_FOUND_PREFIX};
use super::*;
use crate::recovery::RecoverReport;
use crate::unit::Binding;
use std::ops::Range;

/// Bytes read and written at once; no smaller than a fragment.
const STEP: u64 = 4 << 20;
/// A run of zeros of this length in the content makes the file one with holes.
const HOLE: usize = 64 << 10;
/// Per header commit of the copy.
const BATCH_BYTES: u64 = 64 << 20;
const BATCH_UNITS: usize = 256;

/// Keys that say something about the container itself.
const NOT_COPIED: [&str; 7] =
    [LOCAL_PREFIX, REMOVED_PREFIX, MERGED_PREFIX, LEGACY_COMMITS_PREFIX, COMMIT_HEAD_KEY, ".sfs/peers/", ".sfs/grants/"];

/// What [`salvage`] copied and what it could not.
#[derive(Debug, Default)]
pub struct SalvageReport {
    /// What the rebuild of the catalogs found; `None` when they read.
    pub rebuilt: Option<RecoverReport>,
    /// Files and database records copied, whole or in part.
    pub files: u64,
    /// Directories copied.
    pub dirs: u64,
    /// Further names of files (hard links).
    pub links: u64,
    /// Bytes of content copied.
    pub bytes: u64,
    /// Where the diverged versions of a file and the files without a place of
    /// their own went.
    pub beside: Vec<String>,
    /// Commits the copy does not have.
    pub commits: u64,
    /// What did not read.
    pub lost: Vec<SalvageLoss>,
    /// Files and directories whose signature was not checked, because the
    /// header, the Writer-Set or the key ring of the source is lost.  Their
    /// content is what somebody with the root key wrote, a writer or not.
    pub unchecked: u64,
}

/// Something of a container that did not read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SalvageLoss {
    /// The path in the copy.
    pub path: String,
    /// The bytes of the content that are zeros in the copy; `None`: the
    /// metadata, a diverged version or the whole file, as `reason` says.
    pub range: Option<Range<u64>>,
    /// The error.
    pub reason: String,
}

fn is_zero(data: &[u8]) -> bool {
    data.iter().all(|&b| b == 0)
}

/// Copies what reads of the container at `src` into a new one.
///
/// `root_key` is the current root key of `src`.  `create` makes the new
/// container for the content suite of the old one (NONE, AES-256-GCM or XTS);
/// it is called once the source reads.  The source is locked against writers
/// and never written.
///
/// # Errors
///
/// When nothing of the source opens with `root_key`, and when the new
/// container cannot be written; that one is not complete then.  What does
/// not read in the source is in the report.
pub fn salvage(
    src: &Path,
    root_key: [u8; 32],
    create: impl FnOnce(CipherSuiteId) -> Result<Engine>,
) -> Result<SalvageReport> {
    let (mut old, rebuilt) = crate::recovery::open_for_copy(src, root_key)?;
    let suite = match write_suite(old.header.content_cipher) {
        CIPHER_AES256_GCM_NT => CIPHER_AES256_GCM,
        other => other,
    };
    let mut new = create(suite)?;
    let mut copy = Copy { report: SalvageReport { rebuilt, ..Default::default() }, batch: (0, 0) };
    new.begin_batch();
    copy.all(&mut old, &mut new)?;
    new.commit_batch()?;
    Ok(copy.report)
}

struct Copy {
    report: SalvageReport,
    /// Units and bytes since the last header commit.
    batch: (usize, u64),
}

impl Copy {
    fn all(&mut self, old: &mut Engine, new: &mut Engine) -> Result<()> {
        if old.sealed.is_none() {
            self.place_the_rest(old)?;
        }
        // Where the first name of a unit went.
        let mut copied: HashMap<Uuid, Vec<u8>> = HashMap::new();
        for (key, uuid) in old.cat_scan_paths(&[])? {
            if key.starts_with(LEGACY_COMMITS_PREFIX.as_bytes()) {
                self.report.commits += 1;
                continue;
            }
            if NOT_COPIED.iter().any(|p| key.starts_with(p.as_bytes())) {
                continue;
            }
            if let Some(first) = copied.get(&uuid) {
                let to = self.place(new, &key, false)?;
                if let (Ok(first), Ok(to)) = (std::str::from_utf8(first), std::str::from_utf8(&to)) {
                    new.link(first, to)?;
                    self.report.links += 1;
                    continue;
                }
            }
            let head = old.cat_get_uuid(&uuid).and_then(|h| h.ok_or_else(|| Error::NotFound("no record".into())));
            let rec = match head.and_then(|head| old.read_head_record(head)) {
                Ok(rec) => rec,
                Err(e) => {
                    self.lose(&path_name(&key), None, format!("the record does not read: {e}"));
                    continue;
                }
            };
            // A commit the rebuild found and no HEAD names.
            if key.starts_with(LOST_FOUND_PREFIX.as_bytes()) && rec.binding.is_none() && old.commit_record(uuid).is_ok() {
                self.report.commits += 1;
                continue;
            }
            if old.header.sign_mode == crate::container::header::SignMode::Unsigned && rec.signature().is_some() {
                self.report.unchecked += 1;
            }
            let to = self.place(new, &key, is_dir(&rec))?;
            self.unit(old, new, &key, &rec, &to)?;
            copied.insert(uuid, to);
        }
        Ok(())
    }

    /// The path in the copy for a unit at `key`: the same, but for one the
    /// copy cannot have.  A directory there already is the same one.
    fn place(&mut self, new: &Engine, key: &[u8], dir: bool) -> Result<Vec<u8>> {
        // The mount shows only what is below the root.
        let mut to = match key.strip_prefix(LOST_FOUND_PREFIX.as_bytes()) {
            Some(rest) => [b"/lost+found/", rest].concat(),
            None => key.to_vec(),
        };
        if !fits(new, &to)? {
            let flat: Vec<u8> = key.iter().map(|&b| if b == b'/' { b'_' } else { b }).collect();
            to = [b"/lost+found/".as_slice(), &flat].concat();
        }
        if !(dir && is_directory(new, &to)?) {
            to = free_path(new, &to)?;
        }
        if to != key {
            self.report.beside.push(path_name(&to));
        }
        Ok(to)
    }

    /// Gives every unit that has a name and no path one under lost+found, and
    /// counts the commits.
    fn place_the_rest(&mut self, old: &mut Engine) -> Result<()> {
        let placed: HashSet<Uuid> = old.cat_scan_paths(&[])?.into_iter().map(|(_, uuid)| uuid).collect();
        for (uuid, head) in old.cat_scan_all()? {
            if placed.contains(&uuid) {
                continue;
            }
            let Ok(rec) = old.read_head_record(head) else {
                self.lose(&hex_uuid(&uuid), None, "the record does not read");
                continue;
            };
            match &rec.binding {
                // Without a name: a commit, or removed before v14.
                None => self.report.commits += u64::from(old.commit_record(uuid).is_ok()),
                Some(b) if b.is_removed() || old.is_merged_directory(&rec, b)? => {}
                Some(_) => old.put_lost_found(&uuid)?,
            }
        }
        Ok(())
    }

    fn unit(&mut self, old: &Engine, new: &mut Engine, key: &[u8], rec: &UnitRecord, to: &[u8]) -> Result<()> {
        let name = path_name(to);
        let (Ok(key), Ok(to)) = (std::str::from_utf8(key), std::str::from_utf8(to)) else {
            // Only the database layer writes such keys: no metadata.
            return self.raw_unit(old, new, key, to);
        };
        let meta = old.read_meta(key).unwrap_or_else(|e| {
            self.lose(&name, None, format!("the metadata does not read: {e}"));
            None
        });
        let Some(sm) = &rec.streams[StreamKind::Content as usize] else {
            return self.directory(new, to, meta.as_deref());
        };
        new.guarded(|e| e.create_unit_inner(to, true, rec.db, meta.as_deref()).map(drop))?;
        self.report.files += 1;
        self.content(old, new, key, to, sm)?;
        for i in 1..=rec.concurrent_strains.len() {
            match old.strain_stream(key.as_bytes(), i) {
                Ok((strain, sm)) => self.strain(old, new, to, i + 1, (rec.db, meta.as_deref()), (&strain, &sm))?,
                Err(e) => self.lose(&name, None, format!("diverged version {} does not read: {e}", i + 1)),
            }
        }
        self.written(new, 0)
    }

    /// Copies diverged version `n` of the file at `to` to one beside it, one
    /// fragment at a time.  Holes stay holes; a fragment that does not read is
    /// one in the copy and in the report.  A version of which nothing reads is
    /// only in the report.
    fn strain(
        &mut self,
        old: &Engine,
        new: &mut Engine,
        to: &str,
        n: usize,
        (db, meta): (Option<crate::unit::DbHead>, Option<&[u8]>),
        (rec, sm): (&UnitRecord, &StreamMeta),
    ) -> Result<()> {
        let mut lost = Vec::new();
        let mut beside: Option<String> = None;
        for f in 0..sm.frags.len() {
            let at = (f as u64) << sm.fragsize_exp;
            match old.head_fragment(rec, sm, f) {
                Ok(None) => {}
                Ok(Some(data)) => {
                    let beside = match &beside {
                        Some(path) => path,
                        None => beside.insert(self.file_beside(new, to, n, (db, meta), stream_byte_len(sm))?),
                    };
                    new.write(beside, at, &data)?;
                    self.report.bytes += data.len() as u64;
                    self.written(new, data.len() as u64)?;
                }
                Err(e) => lost.push((at..at + frag_byte_len(sm, f) as u64, e.to_string())),
            }
        }
        let beside = match (beside, lost.first()) {
            (Some(path), _) => path,
            (None, None) => self.file_beside(new, to, n, (db, meta), stream_byte_len(sm))?,
            (None, Some((_, e))) => {
                let reason = format!("diverged version {n} does not read: {e}");
                self.lose(to, None, reason);
                return Ok(());
            }
        };
        for (range, reason) in lost {
            self.lose(&beside, Some(range), reason);
        }
        Ok(())
    }

    /// Creates the file for diverged version `n` of the one at `to`, `size`
    /// bytes long, and returns its path.
    fn file_beside(
        &mut self,
        new: &mut Engine,
        to: &str,
        n: usize,
        (db, meta): (Option<crate::unit::DbHead>, Option<&[u8]>),
        size: u64,
    ) -> Result<String> {
        let path = path_name(&free_path(new, format!("{to}.version-{n}").as_bytes())?);
        new.guarded(|e| e.create_unit_inner(&path, true, db, meta).map(drop))?;
        if size > 0 {
            new.extend(&path, size)?;
        }
        self.report.beside.push(path.clone());
        Ok(path)
    }

    fn directory(&mut self, new: &mut Engine, to: &str, meta: Option<&[u8]>) -> Result<()> {
        if to == ROOT_DIR_KEY {
            new.guarded(|e| e.ensure_dir_path(to.as_bytes()).map(drop))?;
        }
        self.report.dirs += u64::from(to != ROOT_DIR_KEY);
        // A file below it came first, or the metadata is empty.
        if new.cat_get_path(to.as_bytes())?.is_none() {
            new.guarded(|e| e.create_unit_inner(to, false, None, meta).map(drop))?;
        } else if let Some(meta) = meta {
            new.write_meta(to, meta)?;
        }
        self.written(new, 0)
    }

    fn raw_unit(&mut self, old: &Engine, new: &mut Engine, key: &[u8], to: &[u8]) -> Result<()> {
        match old.read_raw_key(key) {
            Ok(content) => {
                new.create_unit_raw_key(to)?;
                if !content.is_empty() {
                    new.write_raw_key(to, 0, &content)?;
                }
                self.report.files += 1;
                self.report.bytes += content.len() as u64;
                self.written(new, content.len() as u64)
            }
            Err(e) => {
                self.lose(&path_name(to), None, format!("the content does not read: {e}"));
                Ok(())
            }
        }
    }

    /// Copies the content in steps.  Holes stay holes; a fragment that does
    /// not read is one in the copy and in the report.
    fn content(&mut self, old: &Engine, new: &mut Engine, key: &str, to: &str, sm: &StreamMeta) -> Result<()> {
        let frag = 1u64 << sm.fragsize_exp;
        let step = STEP.max(frag);
        // A write waiting in the WAL can reach past the end.
        let size = old.content_len(key)?;
        // The fragment size of the copy, once it is known to have holes.
        let mut holes: Option<usize> = None;
        let mut at = 0;
        while at < size {
            let len = step.min(size - at);
            let mut data = match old.read_at(key, at, len as usize) {
                Ok(data) => data,
                Err(_) => {
                    let mut data = vec![0u8; len as usize];
                    for from in (at..at + len).step_by(frag as usize) {
                        let part = frag.min(at + len - from);
                        match old.read_at(key, from, part as usize) {
                            Ok(read) => data[(from - at) as usize..][..read.len()].copy_from_slice(&read),
                            Err(e) => self.lose(to, Some(from..from + part), e.to_string()),
                        }
                    }
                    data
                }
            };
            data.resize(len as usize, 0);
            if size > len || data.chunks(HOLE).any(is_zero) {
                let frag = match holes {
                    Some(frag) => frag,
                    None => {
                        new.extend(to, size)?;
                        let rec = new.read_record_at(new.head_record_addr(to)?)?;
                        let sm = rec.streams[StreamKind::Content as usize].as_ref();
                        1usize << sm.map_or(MAX_FRAGSIZE_EXP, |sm| sm.fragsize_exp)
                    }
                };
                holes = Some(frag);
                // Neighbouring fragments with content are one write.
                let mut from = 0;
                while from < data.len() {
                    let run: usize = data[from..].chunks(frag).take_while(|c| !is_zero(c)).map(<[u8]>::len).sum();
                    if run > 0 {
                        new.write(to, at + from as u64, &data[from..from + run])?;
                        self.report.bytes += run as u64;
                        self.written(new, run as u64)?;
                    }
                    from += run + frag;
                }
            } else {
                new.write(to, at, &data)?;
                self.report.bytes += len;
                self.written(new, len)?;
            }
            at += len;
        }
        Ok(())
    }

    /// Counts what went into the copy and commits it once it is enough.
    fn written(&mut self, new: &mut Engine, bytes: u64) -> Result<()> {
        self.batch.0 += usize::from(bytes == 0);
        self.batch.1 += bytes;
        if self.batch.0 >= BATCH_UNITS || self.batch.1 >= BATCH_BYTES {
            new.commit_batch()?;
            new.begin_batch();
            self.batch = (0, 0);
        }
        Ok(())
    }

    fn lose(&mut self, path: &str, range: Option<Range<u64>>, reason: impl Into<String>) {
        self.report.lost.push(SalvageLoss { path: path.into(), range, reason: reason.into() });
    }
}

impl Engine {
    /// Whether the unit of `rec` is a directory that is one with another of
    /// the same name.
    fn is_merged_directory(&self, rec: &UnitRecord, b: &Binding) -> Result<bool> {
        let Some(name) = b.names.first() else { return Ok(false) };
        let Some(path) = self.path_of_entry(name, 0)? else { return Ok(false) };
        match self.cat_get_path(&path)? {
            Some(other) => self.same_directory(rec, &other),
            None => Ok(false),
        }
    }

    /// Puts `uuid` under lost+found in the catalog, without a header commit.
    fn put_lost_found(&mut self, uuid: &Uuid) -> Result<()> {
        let key = format!("{LOST_FOUND_PREFIX}{}", hex_uuid(uuid));
        self.key_catalog.put_path(&mut self.backend, &mut self.alloc, key.as_bytes(), uuid)
    }
}

/// Whether `e` can have a unit at `path`: no empty name, no file above it.
fn fits(e: &Engine, path: &[u8]) -> Result<bool> {
    let Some(below) = path.strip_prefix(b"/") else {
        return Ok(!path.is_empty());
    };
    if below.split(|&b| b == b'/').any(|name| name.is_empty() || name.len() > u16::MAX as usize) {
        return Ok(false);
    }
    for (i, _) in path.iter().enumerate().skip(1).filter(|(_, &b)| b == b'/') {
        if e.cat_get_path(&path[..i])?.is_some() && !is_directory(e, &path[..i])? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn is_directory(e: &Engine, path: &[u8]) -> Result<bool> {
    let Some(uuid) = e.cat_get_path(path)? else { return Ok(false) };
    let Some(head) = e.cat_get_uuid(&uuid)? else { return Ok(false) };
    Ok(is_dir(&e.read_head_record(head)?))
}

/// `path`, or the first of `path.2`, `path.3`, … that is free in `e`.
fn free_path(e: &Engine, path: &[u8]) -> Result<Vec<u8>> {
    let mut free = path.to_vec();
    let mut n = 1;
    while e.cat_get_path(&free)?.is_some() {
        n += 1;
        free = [path, format!(".{n}").as_bytes()].concat();
    }
    Ok(free)
}

fn path_name(path: &[u8]) -> String {
    String::from_utf8_lossy(path).into_owned()
}
