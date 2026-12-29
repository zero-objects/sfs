//! The relay's reading client.
//!
//! A server started with `SFS_READER_PATH` keeps a copy of what goes through
//! the rings for every account that switched it on with `PUT /v1/reader`
//! (body one byte, 1 or 0).  While it is on:
//!
//! - every entry posted to a ring of the account goes into the channel's store
//!   first and into the ring only when that succeeded;
//! - the data routes under `/v1/ch/<hex64>/store/…` serve that store with the
//!   channel token (the handlers of `store_routes`).
//!
//! The reading client holds no key: it stores the records, blocks and blobs the
//! clients sealed, like every store.  Data a channel had before the reading
//! client was switched on are not taken over; the clients fill it over F7
//! (`SyncEngine::sync` against `NetTransport::channel_store`, F-A7).
//!
//! # On disk
//!
//! ```text
//! <SFS_READER_PATH>/
//!   empty.sfs                          never written; answers for channels without a store
//!   off/<reader id>                    a copy being deleted; holds the account's name
//!   <reader id>/<ch-…>.sfs, <ch-…>.blk one store per channel
//! ```
//!
//! The reader id ([`ReaderId`]) names one copy: switching the reading client on
//! draws it, switching it off deletes the directory.  `GET /v1/reader` answers
//! it, and a client that filled another copy fills the new one.  The file name
//! is the channel's storage key ([`reader_account_key`]), derived from the
//! account of the channel token's binding and the channel id, never from the
//! path or the body: two accounts that registered the same id share nothing.
//! Requests for different channels do not wait for each other, and one account
//! takes at most `SFS_READER_BYTES`; past it, writes answer 507 until the
//! account switches the reading client off and on again.
//!
//! # Kinds
//!
//! | Kind | Ingest |
//! |------|--------|
//! | 1 Change | `put_record(vv, projection)`, `put_block` per block, `set_vv(vv)` |
//! | 2 ChangeDirect | `put_record(vv, projection)`, `set_vv(vv)`; the blocks came over the store routes |
//! | 3 WriterSet | `put_writer_set` (its downgrade guard refuses with [`SyncError::WriterSetDowngrade`]) |
//! | 4 Grant | `put_key_grant(grantee, blob)`: only a grant v3 signed by the owner of the stored Writer-Set, for its container and not of an earlier key epoch (no key needed); anything else, or none stored, is [`SyncError::GrantRefused`] (409), nothing is stored |
//!
//! `set_vv` follows the push of `SyncEngine::sync`, which records the unit's
//! VV after its record and blocks: `have` and `list_units` of the store then
//! name the state the record holds, and a client's F7 pulls it.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use sha2::{Digest, Sha256};
use sfs_sync::ring::{EntryBody, EntryKind, RingEntry};
use sfs_sync::SyncError;

pub use crate::account::ReaderId;
use crate::config::ReaderConfig;
use crate::server::LockRecover;
use crate::store::{EngineStore, StoreKey};

/// Domain tag of the reading client's storage key.
const READER_KEY_DOMAIN: &[u8] = b"sfs.reader.v1";

/// Stores kept open at most; each holds two files.
const MAX_OPEN: u64 = 128;

/// Stores kept open when the process may have `files` files open: a quarter
/// of them, the rest is for connections and the other stores.
fn max_open(files: u64) -> usize {
    (files / 8).clamp(8, MAX_OPEN) as usize
}

/// Accounts whose switch is kept in memory before the unused ones go.
const MAX_SWITCHES: usize = 4096;

/// The storage key of channel `id` of `account` in the reading client:
///
/// `ch-<hex(SHA-256("sfs.reader.v1" ‖ u32le(len(account)) ‖ account ‖ id))>`
///
/// (lowercase hex).  The length prefix keeps the split between account and
/// id unambiguous.  `account` is the account of the channel token's binding.
///
/// # Panics
///
/// If `account` is 4 GiB or longer (account names are at most 256 bytes).
pub fn reader_account_key(account: &str, id: &[u8; 32]) -> String {
    let len = u32::try_from(account.len()).expect("account names are at most 256 bytes");
    let mut h = Sha256::new();
    h.update(READER_KEY_DOMAIN);
    h.update(len.to_le_bytes());
    h.update(account.as_bytes());
    h.update(id);
    format!("ch-{}", hex::encode(h.finalize()))
}

/// Why the reading client did not serve a request.
#[derive(Debug)]
pub(crate) enum ReaderError {
    /// The account's copy is at `SFS_READER_BYTES`.
    Full,
    /// The store failed or refused.
    Store(SyncError),
}

impl From<SyncError> for ReaderError {
    fn from(e: SyncError) -> Self {
        ReaderError::Store(e)
    }
}

/// What is known of an account's switch.
#[derive(Clone, Copy)]
enum Switch {
    /// Not read from the account container yet.
    Unread,
    Known(Option<ReaderId>),
}

/// What to do with the mark of a copy that is being switched off.
enum Mark {
    /// Another account's, leave it.
    Foreign,
    /// The copy was switched off: delete it and the mark.
    Gone,
    /// The switch was never stored: take away the mark only.
    StillOn,
}

/// The switch of one account.  A request holds it for reading while it uses the
/// account's stores; switching holds it for writing.
pub(crate) struct Gate(RwLock<Switch>);

impl Gate {
    fn read(&self) -> RwLockReadGuard<'_, Switch> {
        self.0.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Switch> {
        self.0.write().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A store and the time of its last use.
struct Slot {
    store: Mutex<Option<EngineStore>>,
    used: AtomicU64,
}

/// The stores in use, by copy and storage key.
#[derive(Default)]
struct Slots {
    map: HashMap<(ReaderId, String), Arc<Slot>>,
    tick: u64,
}

/// The reading client.
pub struct Reader {
    dir: PathBuf,
    key: StoreKey,
    bytes_per_account: u64,
    max_open: usize,
    gates: Mutex<HashMap<String, Arc<Gate>>>,
    slots: Mutex<Slots>,
    /// Bytes on disk per copy, counted at its first use since the start.
    used: Mutex<HashMap<ReaderId, u64>>,
    /// Answers reads of a channel that has no store.  Never written; its
    /// container is open as long as the server runs, which keeps a second
    /// server away from the directory.
    empty: Mutex<EngineStore>,
}

fn io_err(what: &str, path: &Path, e: &io::Error) -> SyncError {
    SyncError::Io(format!("reading client: {what} {}: {e}", path.display()))
}

/// Bytes of the files in `dir`, 0 when there is none.
fn dir_bytes(dir: &Path) -> io::Result<u64> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    entries.map(|entry| Ok(entry?.metadata()?.len())).sum()
}

/// Bytes of the files of the store at `path`, 0 for a missing one.
fn store_bytes(path: &Path) -> io::Result<u64> {
    EngineStore::files(path)
        .iter()
        .map(|file| match fs::metadata(file) {
            Ok(meta) => Ok(meta.len()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        })
        .sum()
}

/// Make the entries of `dir` durable.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    fs::File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

impl Reader {
    /// Open (or create) the reading client's directory.
    pub fn open(cfg: &ReaderConfig) -> crate::Result<Self> {
        let dir = cfg.path.clone();
        if dir.is_file() {
            return Err(SyncError::Io(format!(
                "SFS_READER_PATH names a directory; {} is a file",
                dir.display()
            )));
        }
        let off = dir.join("off");
        fs::create_dir_all(&off).map_err(|e| io_err("create", &off, &e))?;
        let key = StoreKey::derive(&cfg.at_rest)?;
        let empty = EngineStore::open_with(&dir.join("empty.sfs"), &key)?;
        Ok(Self {
            dir,
            key,
            bytes_per_account: cfg.bytes_per_account,
            max_open: max_open(crate::files::open_files()),
            gates: Mutex::new(HashMap::new()),
            slots: Mutex::new(Slots::default()),
            used: Mutex::new(HashMap::new()),
            empty: Mutex::new(empty),
        })
    }

    // ── The switch ───────────────────────────────────────────────────────────

    /// The gate of `account`.
    pub(crate) fn gate(&self, account: &str) -> Arc<Gate> {
        let mut gates = self.gates.lock_recover();
        if let Some(gate) = gates.get(account) {
            return Arc::clone(gate);
        }
        if gates.len() >= MAX_SWITCHES {
            gates.retain(|_, gate| Arc::strong_count(gate) > 1);
        }
        let gate = Arc::new(Gate(RwLock::new(Switch::Unread)));
        gates.insert(account.to_owned(), Arc::clone(&gate));
        gate
    }

    /// Run `f` with the copy behind `gate`, `None` while the switch is off.
    /// The switch stays as it is until `f` returns.  `load` reads it from the
    /// account container; its error is returned, never taken as "off".
    pub(crate) fn with_copy<R>(
        &self,
        gate: &Gate,
        load: impl FnOnce() -> crate::Result<Option<ReaderId>>,
        f: impl FnOnce(Option<AccountCopy<'_>>) -> R,
    ) -> crate::Result<R> {
        let mut switch = gate.read();
        if let Switch::Unread = *switch {
            drop(switch);
            let mut unread = gate.write();
            if let Switch::Unread = *unread {
                *unread = Switch::Known(load()?);
            }
            drop(unread);
            switch = gate.read();
        }
        let id = match *switch {
            Switch::Known(id) => id,
            // Switched in between, and that failed.
            Switch::Unread => return Err(SyncError::Io("reading client: switch unknown".into())),
        };
        Ok(f(id.map(|id| AccountCopy { reader: self, id })))
    }

    /// Switch the reading client of `account` on or off: `store` writes the
    /// switch to the account container.  Waits for the account's running
    /// requests.  Switching off deletes the account's copy before it returns;
    /// a crash in between is made good by [`finish_removals`](Self::finish_removals).
    pub(crate) fn switch(
        &self,
        account: &str,
        gate: &Gate,
        load: impl FnOnce() -> crate::Result<Option<ReaderId>>,
        store: impl FnOnce() -> crate::Result<Option<ReaderId>>,
        on: bool,
    ) -> crate::Result<Option<ReaderId>> {
        let mut switch = gate.write();
        let known = match *switch {
            Switch::Known(id) => id,
            Switch::Unread => load()?,
        };
        *switch = Switch::Unread;
        if on {
            let id = store()?;
            *switch = Switch::Known(id);
            return Ok(id);
        }
        if let Some(id) = known {
            self.mark_removal(&id, account)?;
        }
        store()?;
        *switch = Switch::Known(None);
        self.remove_marked(|_, owner| Ok(if owner == account { Mark::Gone } else { Mark::Foreign }))?;
        Ok(None)
    }

    /// Delete the copies whose switching off a crash interrupted.  `current` is
    /// the id an account's reading client has now: a copy that is still
    /// switched on stays.
    pub(crate) fn finish_removals(
        &self,
        mut current: impl FnMut(&str) -> crate::Result<Option<ReaderId>>,
    ) -> crate::Result<()> {
        self.remove_marked(|id, owner| Ok(if current(owner)? == Some(*id) { Mark::StillOn } else { Mark::Gone }))
    }

    fn mark_removal(&self, id: &ReaderId, account: &str) -> crate::Result<()> {
        let off = self.dir.join("off");
        let path = off.join(hex::encode(id));
        // Renamed when it is whole: a mark without its account would delete a
        // copy that is still switched on.
        let new = path.with_extension("new");
        let write = || {
            let mut file = fs::File::create(&new)?;
            file.write_all(account.as_bytes())?;
            file.sync_all()?;
            fs::rename(&new, &path)?;
            sync_dir(&off)
        };
        write().map_err(|e| io_err("mark", &path, &e))
    }

    /// Handle every mark as `what(id, account)` says.
    fn remove_marked(&self, mut what: impl FnMut(&ReaderId, &str) -> crate::Result<Mark>) -> crate::Result<()> {
        let off = self.dir.join("off");
        let list = |e: &io::Error| io_err("list", &off, e);
        for entry in fs::read_dir(&off).map_err(|e| list(&e))? {
            let mark = entry.map_err(|e| list(&e))?.path();
            if mark.extension().is_some_and(|x| x == "new") {
                continue; // being written, or left by a crash before it counted
            }
            let name = mark.file_name().and_then(|n| n.to_str()).unwrap_or_default();
            let id: ReaderId = hex::decode(name)
                .ok()
                .and_then(|id| id.try_into().ok())
                .ok_or_else(|| SyncError::Io(format!("reading client: {} is no reader id", mark.display())))?;
            let account = match fs::read_to_string(&mark) {
                Ok(account) => account,
                // Another account's removal finished meanwhile.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(io_err("read", &mark, &e)),
            };
            match what(&id, &account)? {
                Mark::Foreign => continue,
                Mark::Gone => self.remove_copy(&id)?,
                Mark::StillOn => {}
            }
            fs::remove_file(&mark).map_err(|e| io_err("remove", &mark, &e))?;
        }
        Ok(())
    }

    /// Close and delete the stores of copy `id`.
    fn remove_copy(&self, id: &ReaderId) -> crate::Result<()> {
        self.slots.lock_recover().map.retain(|(copy, _), _| copy != id);
        self.used.lock_recover().remove(id);
        let dir = self.copy_dir(id);
        match fs::remove_dir_all(&dir) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(io_err("remove", &dir, &e)),
            _ => {}
        }
        sync_dir(&self.dir).map_err(|e| io_err("sync", &self.dir, &e))
    }

    // ── The stores ───────────────────────────────────────────────────────────

    fn copy_dir(&self, id: &ReaderId) -> PathBuf {
        self.dir.join(hex::encode(id))
    }

    /// The slot of the store `key` of copy `id`.  With too many stores open,
    /// the longest unused one is closed.
    fn slot(&self, id: &ReaderId, key: &str) -> Arc<Slot> {
        let mut slots = self.slots.lock_recover();
        slots.tick += 1;
        let tick = slots.tick;
        let at = (*id, key.to_owned());
        if let Some(slot) = slots.map.get(&at) {
            slot.used.store(tick, Ordering::Relaxed);
            return Arc::clone(slot);
        }
        if slots.map.len() >= self.max_open {
            let unused = slots.map.iter().filter(|(_, slot)| Arc::strong_count(slot) == 1);
            let oldest = unused.min_by_key(|(_, slot)| slot.used.load(Ordering::Relaxed));
            if let Some(oldest) = oldest.map(|(at, _)| at.clone()) {
                // Closed under the lock: the next request for it opens the file
                // anew and must find it free.
                slots.map.remove(&oldest);
            }
        }
        let slot = Arc::new(Slot { store: Mutex::new(None), used: AtomicU64::new(tick) });
        slots.map.insert(at, Arc::clone(&slot));
        slot
    }

    /// Bytes copy `id` takes on disk.
    fn used_bytes(&self, id: &ReaderId) -> crate::Result<u64> {
        if let Some(bytes) = self.used.lock_recover().get(id) {
            return Ok(*bytes);
        }
        let dir = self.copy_dir(id);
        let bytes = dir_bytes(&dir).map_err(|e| io_err("measure", &dir, &e))?;
        Ok(*self.used.lock_recover().entry(*id).or_insert(bytes))
    }

    /// Checkpoint the open stores (graceful shutdown; a no-op safety net, see
    /// [`EngineStore::checkpoint`]).
    pub fn checkpoint(&self) -> crate::Result<()> {
        let open: Vec<Arc<Slot>> = self.slots.lock_recover().map.values().cloned().collect();
        let mut result = Ok(());
        for slot in open {
            if let Some(store) = slot.store.lock_recover().as_mut() {
                result = result.and(store.checkpoint());
            }
        }
        result
    }
}

/// The copy of one account, while its reading client is on.
#[derive(Clone, Copy)]
pub(crate) struct AccountCopy<'a> {
    reader: &'a Reader,
    id: ReaderId,
}

impl AccountCopy<'_> {
    /// The copy's id.
    pub(crate) fn id(&self) -> ReaderId {
        self.id
    }

    /// Run `f` on the store under `key` for a read.  A channel without a store
    /// has none after it, either.
    pub(crate) fn read<R>(&self, key: &str, f: impl FnOnce(&mut EngineStore) -> R) -> crate::Result<R> {
        let slot = self.reader.slot(&self.id, key);
        let mut store = slot.store.lock_recover();
        let path = self.path(key);
        if store.is_none() && !path.try_exists().map_err(|e| io_err("look for", &path, &e))? {
            drop(store);
            return Ok(f(&mut self.reader.empty.lock_recover()));
        }
        Ok(f(self.opened(&mut store, &path)?))
    }

    /// Run `f` on the store under `key` for a write of `len` bytes, creating it
    /// when the channel has none.  [`ReaderError::Full`] when the account has no
    /// room for them.
    pub(crate) fn write<R>(
        &self,
        key: &str,
        len: usize,
        f: impl FnOnce(&mut EngineStore) -> R,
    ) -> Result<R, ReaderError> {
        if self.reader.used_bytes(&self.id)?.saturating_add(len as u64) > self.reader.bytes_per_account {
            return Err(ReaderError::Full);
        }
        let slot = self.reader.slot(&self.id, key);
        let mut store = slot.store.lock_recover();
        let path = self.path(key);
        let measure = || store_bytes(&path).map_err(|e| io_err("measure", &path, &e));
        let before = measure()?;
        let out = f(self.opened(&mut store, &path)?);
        let after = measure()?;
        if let Some(used) = self.reader.used.lock_recover().get_mut(&self.id) {
            *used = used.saturating_add(after).saturating_sub(before);
        }
        Ok(out)
    }

    fn path(&self, key: &str) -> PathBuf {
        self.reader.copy_dir(&self.id).join(format!("{key}.sfs"))
    }

    fn opened<'s>(&self, store: &'s mut Option<EngineStore>, path: &Path) -> crate::Result<&'s mut EngineStore> {
        if store.is_none() {
            let dir = self.reader.copy_dir(&self.id);
            if !dir.try_exists().map_err(|e| io_err("look for", &dir, &e))? {
                fs::create_dir_all(&dir)
                    .and_then(|()| sync_dir(&self.reader.dir))
                    .map_err(|e| io_err("create", &dir, &e))?;
            }
            *store = Some(EngineStore::open_with(path, &self.reader.key)?);
        }
        Ok(store.as_mut().expect("opened above"))
    }
}

/// Take `entry` into `store` under `account_key` (see the table in the
/// module documentation).
///
/// Stops at the first failing step and returns its error; steps before it
/// stay (each is idempotent: the frontier rule, write-once blocks, the VV
/// join).  A kind that does not match the body, or kind 2 with blocks, is
/// [`SyncError::Io`].
pub(crate) fn ingest(store: &mut EngineStore, account_key: &str, entry: &RingEntry) -> Result<(), SyncError> {
    match (entry.kind, &entry.body) {
        (
            kind @ (EntryKind::Change | EntryKind::ChangeDirect),
            EntryBody::Change {
                uuid,
                vv,
                projection,
                blocks,
            },
        ) => {
            if kind == EntryKind::ChangeDirect && !blocks.is_empty() {
                return Err(SyncError::Io(format!(
                    "ring entry of kind 2 carries {} blocks (must be 0)",
                    blocks.len()
                )));
            }
            store.put_record(account_key, *uuid, vv.clone(), projection.clone())?;
            for (frag, version, framed) in blocks {
                store.put_block(account_key, *uuid, *frag, *version, framed.clone())?;
            }
            // Invariant: the reading client sets a VV only when it
            // holds every block of that version.  Kind 1 carries them;
            // for kind 2 the sender puts them over the store routes
            // before it posts (sender rule, Aufgabe 6).  Without the VV,
            // `have` would name an older state and a client holding the
            // unit in an older version would not pull this one over F7.
            store.set_vv(account_key, *uuid, vv.clone())
        }
        (EntryKind::WriterSet, EntryBody::WriterSet(blob)) => store.put_writer_set(account_key, blob.clone()),
        (EntryKind::Grant, EntryBody::Grant { grantee, blob }) => {
            store.put_key_grant(account_key, grantee, blob.clone())
        }
        (kind, _) => Err(SyncError::Io(format!(
            "ring entry of kind {} does not carry its body",
            kind.as_u8()
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AtRest, MIN_READER_BYTES};
    use sfs_sync::VersionVector;

    fn vv(n: u64) -> VersionVector {
        let mut vv = VersionVector::new();
        for _ in 0..n {
            vv.bump(7).unwrap();
        }
        vv
    }

    fn change(kind: EntryKind, blocks: Vec<(u32, u64, Vec<u8>)>) -> RingEntry {
        RingEntry {
            kind,
            client_id: [0xC1; 16],
            body: EntryBody::Change {
                uuid: [0x42; 16],
                vv: vv(2),
                projection: b"projection".to_vec(),
                blocks,
            },
        }
    }

    fn open(dir: &Path, bytes_per_account: u64) -> Reader {
        Reader::open(&ReaderConfig { path: dir.to_path_buf(), at_rest: AtRest::None, bytes_per_account }).expect("open")
    }

    /// Switch `account` on or off with `stored` as the account container.
    fn switch(reader: &Reader, account: &str, stored: &Mutex<Option<ReaderId>>, on: Option<ReaderId>) {
        let store = || {
            *stored.lock_recover() = on;
            Ok(on)
        };
        let load = || Ok(*stored.lock_recover());
        reader.switch(account, &reader.gate(account), load, store, on.is_some()).expect("switch");
    }

    fn with<R>(reader: &Reader, account: &str, stored: &Mutex<Option<ReaderId>>, f: impl FnOnce(AccountCopy<'_>) -> R) -> R {
        let load = || Ok(*stored.lock_recover());
        reader.with_copy(&reader.gate(account), load, |copy| f(copy.expect("on"))).expect("switch readable")
    }

    fn put(copy: AccountCopy<'_>, key: &str, version: u64, len: usize) -> Result<(), ReaderError> {
        copy.write(key, len, |store| store.put_block(key, [1; 16], 0, version, vec![0xAB; len]))?.map_err(Into::into)
    }

    fn get(copy: AccountCopy<'_>, key: &str, version: u64) -> Result<Vec<u8>, SyncError> {
        copy.read(key, |store| store.get_block(key, [1; 16], 0, version))?
    }

    /// Known answers (computed with Python `hashlib`:
    /// `sha256(b"sfs.reader.v1" + struct.pack("<I", len(a)) + a + id)`), and
    /// the key differs by account and by id.
    #[test]
    fn reader_key_derives_from_account_and_id() {
        assert_eq!(
            reader_account_key("alice", &[1; 32]),
            "ch-75b12121820aeb5f725729f435928d61fac037b1d498d78ab60d773a8f6e3943"
        );
        assert_eq!(
            reader_account_key("bob", &[1; 32]),
            "ch-08eb1e2cc76fb2bf8f81444edf12692f175d44778aee514caed5c1aef4b9c2de"
        );
        assert_ne!(reader_account_key("alice", &[1; 32]), reader_account_key("alice", &[2; 32]));
        let key = reader_account_key("alice", &[1; 32]);
        assert_eq!(key.len(), 3 + 64);
        assert!(key[3..].bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }

    /// Kind 1 stores record, blocks and VV; kind 2 record and VV.
    #[test]
    fn ingest_change_kinds() {
        let mut store = EngineStore::new_in_memory_tmp();
        let key = reader_account_key("alice", &[1; 32]);
        ingest(&mut store, &key, &change(EntryKind::Change, vec![(0, 3, vec![0xF0; 12])])).expect("kind 1");
        assert_eq!(store.get_records(&key, [0x42; 16]).unwrap(), vec![b"projection".to_vec()]);
        assert_eq!(store.get_block(&key, [0x42; 16], 0, 3).unwrap(), vec![0xF0; 12]);
        assert_eq!(store.have(&key, [0x42; 16]).unwrap(), vv(2));
        let mut direct = change(EntryKind::ChangeDirect, Vec::new());
        if let EntryBody::Change { uuid, vv: v, .. } = &mut direct.body {
            *uuid = [0x43; 16];
            *v = vv(5);
        }
        ingest(&mut store, &key, &direct).expect("kind 2");
        assert_eq!(store.have(&key, [0x43; 16]).unwrap(), vv(5));
        assert!(matches!(store.get_block(&key, [0x43; 16], 0, 1), Err(SyncError::NotFound)));
    }

    /// A kind that does not match its body, and kind 2 with blocks, store
    /// nothing.
    #[test]
    fn ingest_refuses_mismatched_entries() {
        let mut store = EngineStore::new_in_memory_tmp();
        let key = reader_account_key("alice", &[2; 32]);
        let mismatched = RingEntry {
            kind: EntryKind::WriterSet,
            client_id: [0; 16],
            body: EntryBody::Grant {
                grantee: [9; 32],
                blob: b"grant".to_vec(),
            },
        };
        assert!(matches!(ingest(&mut store, &key, &mismatched), Err(SyncError::Io(_))));
        assert!(matches!(
            ingest(&mut store, &key, &change(EntryKind::ChangeDirect, vec![(0, 1, vec![1])])),
            Err(SyncError::Io(_))
        ));
        assert_eq!(store.get_key_grant(&key, &[9; 32]).unwrap(), None);
        assert!(store.list_records(&key).unwrap().is_empty());
    }

    /// A read of a channel without a store creates none; a write does, and the
    /// data are there after a reopen.
    #[test]
    fn stores_are_made_by_writes() {
        let dir = tempfile::TempDir::new().unwrap();
        let stored = Mutex::new(None);
        let id = [7; 16];
        {
            let reader = open(dir.path(), MIN_READER_BYTES);
            switch(&reader, "alice", &stored, Some(id));
            with(&reader, "alice", &stored, |copy| {
                assert!(matches!(get(copy, "ch-a", 1), Err(SyncError::NotFound)));
                assert!(!reader.copy_dir(&id).exists());
                put(copy, "ch-a", 1, 100).unwrap();
                assert_eq!(get(copy, "ch-a", 1).unwrap(), vec![0xAB; 100]);
                assert!(matches!(get(copy, "ch-b", 1), Err(SyncError::NotFound)), "another channel");
            });
            assert_eq!(fs::read_dir(reader.copy_dir(&id)).unwrap().count(), 2, "container and block log");
        }
        let reader = open(dir.path(), MIN_READER_BYTES);
        with(&reader, "alice", &stored, |copy| assert_eq!(get(copy, "ch-a", 1).unwrap(), vec![0xAB; 100]));
    }

    /// Switching off deletes the account's copy, also from a store that is
    /// open; the other accounts keep theirs, and the next copy starts empty.
    #[test]
    fn off_deletes_the_copy() {
        let dir = tempfile::TempDir::new().unwrap();
        let reader = open(dir.path(), MIN_READER_BYTES);
        let (alice, bob) = (Mutex::new(None), Mutex::new(None));
        switch(&reader, "alice", &alice, Some([1; 16]));
        switch(&reader, "bob", &bob, Some([2; 16]));
        with(&reader, "alice", &alice, |copy| put(copy, "ch-a", 1, 100).unwrap());
        with(&reader, "bob", &bob, |copy| put(copy, "ch-b", 1, 100).unwrap());
        switch(&reader, "alice", &alice, None);
        assert!(!reader.copy_dir(&[1; 16]).exists());
        assert_eq!(fs::read_dir(dir.path().join("off")).unwrap().count(), 0);
        reader
            .with_copy(&reader.gate("alice"), || panic!("known"), |copy| assert!(copy.is_none()))
            .unwrap();
        with(&reader, "bob", &bob, |copy| assert_eq!(get(copy, "ch-b", 1).unwrap().len(), 100));
        switch(&reader, "alice", &alice, Some([3; 16]));
        with(&reader, "alice", &alice, |copy| assert!(get(copy, "ch-a", 1).is_err()));
    }

    /// A crash while switching off: after the switch was stored the copy goes
    /// at the next start, before it stays.
    #[test]
    fn interrupted_removals_are_finished() {
        let dir = tempfile::TempDir::new().unwrap();
        let (off, on) = ([1; 16], [2; 16]);
        {
            let reader = open(dir.path(), MIN_READER_BYTES);
            for id in [off, on] {
                put(AccountCopy { reader: &reader, id }, "ch-a", 1, 100).unwrap();
                reader.mark_removal(&id, if id == off { "alice" } else { "bob" }).unwrap();
            }
        }
        let reader = open(dir.path(), MIN_READER_BYTES);
        reader.finish_removals(|account| Ok((account == "bob").then_some(on))).unwrap();
        assert!(!reader.copy_dir(&off).exists());
        assert_eq!(get(AccountCopy { reader: &reader, id: on }, "ch-a", 1).unwrap().len(), 100);
        assert_eq!(fs::read_dir(dir.path().join("off")).unwrap().count(), 0);
    }

    /// A mark a crash left half-written does not count.
    #[test]
    fn a_half_written_mark_deletes_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let reader = open(dir.path(), MIN_READER_BYTES);
        let copy = AccountCopy { reader: &reader, id: [1; 16] };
        put(copy, "ch-a", 1, 100).unwrap();
        fs::write(dir.path().join("off").join(hex::encode([1; 16])).with_extension("new"), b"").unwrap();
        reader.finish_removals(|_| Ok(None)).unwrap();
        assert_eq!(get(copy, "ch-a", 1).unwrap().len(), 100);
    }

    /// An unreadable switch is an error, never "off", and is read again.
    #[test]
    fn an_unreadable_switch_is_an_error() {
        let dir = tempfile::TempDir::new().unwrap();
        let reader = open(dir.path(), MIN_READER_BYTES);
        let gate = reader.gate("alice");
        assert!(reader.with_copy(&gate, || Err(SyncError::Io("broken".into())), |_| ()).is_err());
        reader.with_copy(&gate, || Ok(Some([1; 16])), |copy| assert_eq!(copy.map(|c| c.id()), Some([1; 16]))).unwrap();
    }

    /// One account is held to its share, over all its channels and over a
    /// restart; another one is not affected.
    #[test]
    fn an_account_is_held_to_its_share() {
        const MIB: usize = 1 << 20;
        let dir = tempfile::TempDir::new().unwrap();
        let (alice, bob) = ([1; 16], [2; 16]);
        {
            let reader = open(dir.path(), MIN_READER_BYTES);
            let copy = AccountCopy { reader: &reader, id: alice };
            let mut stored = 0;
            while put(copy, if stored % 2 == 0 { "ch-a" } else { "ch-b" }, stored, 8 * MIB).is_ok() {
                stored += 1;
            }
            assert!((6..8).contains(&stored), "{stored} blocks of 8 MiB in 64 MiB");
            assert!(matches!(put(copy, "ch-c", 1, 8 * MIB), Err(ReaderError::Full)));
            assert_eq!(reader.used_bytes(&alice).unwrap(), dir_bytes(&reader.copy_dir(&alice)).unwrap());
            put(AccountCopy { reader: &reader, id: bob }, "ch-a", 1, 8 * MIB).unwrap();
        }
        let reader = open(dir.path(), MIN_READER_BYTES);
        let copy = AccountCopy { reader: &reader, id: alice };
        assert!(matches!(put(copy, "ch-a", 99, 8 * MIB), Err(ReaderError::Full)));
        assert_eq!(get(copy, "ch-a", 0).unwrap().len(), 8 * MIB, "reads go on");
    }

    #[test]
    fn open_stores_follow_the_limit_on_open_files() {
        // macOS, most Linux systems, a raised limit, none, and one far too low.
        assert_eq!([256, 1024, 65_536, u64::MAX, 20].map(max_open), [32, 128, 128, 128, 8]);
    }

    /// More channels than stores stay open: the longest unused ones are closed
    /// and opened again.
    #[test]
    fn stores_are_closed_and_opened_again() {
        let dir = tempfile::TempDir::new().unwrap();
        let reader = open(dir.path(), u64::MAX);
        let copy = AccountCopy { reader: &reader, id: [1; 16] };
        let channels = reader.max_open as u64 + 5;
        for n in 0..channels {
            put(copy, &format!("ch-{n}"), n, 10).unwrap();
        }
        assert_eq!(reader.slots.lock_recover().map.len(), reader.max_open);
        for n in 0..channels {
            assert_eq!(get(copy, &format!("ch-{n}"), n).unwrap().len(), 10);
        }
        assert_eq!(reader.slots.lock_recover().map.len(), reader.max_open);
    }

    /// A file where the directory should be, and a second server on the same
    /// directory, are refused.
    #[test]
    fn open_refuses_a_file_and_a_directory_in_use() {
        let dir = tempfile::TempDir::new().unwrap();
        let file = dir.path().join("reader.sfs");
        fs::write(&file, b"x").unwrap();
        let cfg = |path: &Path| ReaderConfig {
            path: path.to_path_buf(),
            at_rest: AtRest::None,
            bytes_per_account: MIN_READER_BYTES,
        };
        let e = Reader::open(&cfg(&file)).err().expect("a file").to_string();
        assert!(e.contains("SFS_READER_PATH names a directory"), "{e}");
        let _first = open(&dir.path().join("reader"), MIN_READER_BYTES);
        assert!(Reader::open(&cfg(&dir.path().join("reader"))).is_err());
    }
}
