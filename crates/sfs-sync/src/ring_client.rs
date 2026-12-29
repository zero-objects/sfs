//! SaaS peering — the client of the ring, with its cursor.
//!
//! A [`RingClient`] keeps one replica in step with the other replicas of its
//! container through the ring of the container's channel at the relay:
//!
//! - [`RingClient::publish`] posts the units whose version vector differs
//!   from the one the ring carries (kind 1 with their changed blocks, kind 2
//!   when the entry would exceed the direct limit) and a changed Writer-Set
//!   (kind 3);
//! - [`RingClient::post_grant`] posts a key grant (kind 4);
//! - [`RingClient::pull`] applies the entries of the other replicas from the
//!   cursor on;
//! - [`RingClient::catch_up`] runs F7 against the relay's reading client (a full
//!   sync round) and puts the cursor on the ring's
//!   head.  The caller runs it before `publish` while
//!   [`RingClient::f7_needed`] holds: a pull reported
//!   [`PullReport::needs_f7`] (also a pull of an earlier round, or before a
//!   restart: the need is kept in the state file until a `catch_up`
//!   succeeds), or [`RingClient::note_reader`] saw the relay's reading
//!   client switched on (a new state counts as off before: so a new state
//!   with the reading client on runs F7 before its first `publish`);
//! - [`RingClient::catch_up_from`] runs F7 against another replica of the
//!   channel, while the reading client is off: it takes what this replica lacks
//!   and the other one's place at the ring ([`crate::replica::Standing`]).
//!   [`RingClient::use_of`] says which replica helps, [`RingClient::found`]
//!   makes a place at a ring none of them has.
//!
//! The record and block imports, the Writer-Set reconciliation and the
//! block diff are those of the sync round ([`SyncEngine::sync`]): the
//! signature and MAC checks of `import_record_carrying` and
//! `import_block_at_epoch` apply, and whatever they refuse is reported in
//! [`PullReport::skipped`] while the pull goes on (rule 5).  sfs-core
//! names what is the sender's fault (`RecordRejected`, `BlockRejected`,
//! `BlockUnreadable` for a block from another replica);
//! the pull also passes over entries that do not decode (`EntryUndecodable`),
//! kind-2 entries it cannot complete (`BlocksDirectUnavailable`), change
//! entries whose unit differs from their record's (`RecordRejected`),
//! Writer-Sets that do not open or are of another owner
//! (`WriterSetRejected`) and grants that do not belong to this replica or
//! its container: not signed by the container's owner, or carrying another
//! container's integrity key (`GrantRejected`).  A Writer-Set the ring
//! cannot resolve sets [`PullReport::needs_f7`].  Every other error ends the
//! pull before the entry: errors of this replica (its container, its disk),
//! and `Integrity`/`Crypto` errors sfs-core does not attribute to the
//! incoming data.
//!
//! # State file `SFrs2`
//!
//! ```text
//! magic "SFrs2" | client_id [16] | ring_id [16] (0: none) | cursor u64 | base [16] | ws_epoch u64
//! | n u32 | n × (uuid [16] | vv) | n_pending u32 | n_pending × uuid [16]
//! | n_partial u32 | n_partial × uuid [16] | f7_needed u8 (0|1) | reader u8 (0|1|2)
//! | copy [16] (only when reader is 1 or 2)
//! | n_grant u32 (0: none) | key_epoch u64 | grant [n_grant] (both only when n_grant > 0)
//! ```
//!
//! Only `SFrs2` in this layout is read (`SFrs1`, without `pending`, and
//! `SFrs2` without `partial`, the two flags, the grant or `base` were never
//! published).
//!
//! All integers little endian; `vv` is [`VersionVector::to_bytes`] (the
//! encoding of the `x-sfs-vv` header), which delimits itself.
//!
//! - `client_id`: random, made when the file is created; the ring client
//!   passes over entries carrying it (its own).
//! - `ring_id`, `cursor`: the ring and the number of the last entry this
//!   replica has processed.  A state without ring id takes the id of the
//!   first ring it reads from number 1 on.
//! - `base`: what this replica held in common with others when it took its place
//!   at the ring ([`crate::replica::Standing`]): random in a new state, the
//!   partner's after an F7 against a replica, the id of the copy after one
//!   against the reading client.
//! - `ws_epoch`: the epoch of the Writer-Set last published (or taken from
//!   the ring); `publish` posts the Writer-Set when the container's epoch
//!   differs.
//! - `n × (uuid | vv)`: per unit the version the ring carries as far as
//!   this replica knows: written after a post of the unit, after an entry
//!   that left this replica at exactly the entry's version, and by
//!   `catch_up`.  A unit without one has not gone through the ring from
//!   here; `publish` posts it.
//! - `n_pending × uuid`: units `catch_up` found held here in a version
//!   neither the ring carried nor the partner held, written before its F7.
//!   They never count as carried, also when a later partner holds them (an
//!   F7 that pushed them and then failed); `publish` takes a unit out once
//!   the ring took its entry or carries its version.
//! - `n_partial × uuid`: units the last `publish` without a store posted
//!   without every block of their version.  When the reading client was
//!   switched on after the caller asked for it and before the post, it
//!   recorded the version and lacks the other blocks; the first `catch_up`
//!   after the switch makes these units pending, so they go out again whole.
//! - `f7_needed`: a pull needed F7, or the reading client was switched on;
//!   cleared by a `catch_up` that converged or applied a re-key.
//! - `reader`: the state of the relay's reading client the caller last
//!   noted (`note_reader`): 0 off (also in a new state), 1 on, 2 switched on
//!   and no `catch_up` succeeded since.  While it is 2, the stored versions
//!   and `ws_epoch` do not count as carried in `catch_up` (N1).
//! - `copy`: the id of the copy the reading client keeps.  Switched off and on
//!   again it keeps another one, which starts empty: that counts as switched on,
//!   also when this replica never saw it off.
//! - `key_epoch | grant`: the key grant a kind-4 entry brought for this
//!   replica (sealed for its identity) and the key epoch it carries, until the
//!   Writer-Set of that epoch applies it.  The cursor has passed the entry, so
//!   a restart between the two would lose it otherwise.
//!
//! The file is written to a temporary file next to it, synced, and renamed
//! over the old one; it is read strictly (magic, lengths, no bytes left).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use sfs_core::block::has_seen_dot;
use sfs_core::container::header::SignMode;
use sfs_core::crypto::integrity::NO_CONTAINER;
use sfs_core::crypto::Identity;
use sfs_core::version::store::BindingEvent;
use sfs_core::{Engine, UnitSyncState};

use crate::replica::{standing_of, take_from, units_of, AskReplica, HeldUnit, Standing};
use crate::ring::{decode_entry, encode_entry, Cursor, EntryBody, EntryKind, RingEntry, RingRead, RingTransport};
use crate::{
    frame_block, import_block_into, import_record_carrying_into, open_remote_writer_set, pre_import_state,
    push_record_rejected, reconcile_writer_set, strain_wants, take_name_events, unit_blocks_where, FragGeometry, SkipReason, Skipped,
    SyncEngine, SyncError, SyncOutcome, SyncReport, Transport, UnitState, Uuid, VersionVector,
};

/// Magic of the state file.
pub const STATE_MAGIC: [u8; 5] = *b"SFrs2";

/// Account argument of the [`Transport`] calls on the store and on the F7
/// partner.  A channel store (`NetTransport::channel_store` in sfs-saas)
/// ignores it: the channel token decides.
pub const STORE_ACCOUNT: &str = "channel";

/// `(uuid, frag, version)` of a block.
type BlockKey = (Uuid, u32, u64);

// ── Reports ──────────────────────────────────────────────────────────────────

/// The result of [`RingClient::pull`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PullReport {
    /// Entries of other replicas taken in: a change whose record was
    /// imported (blocks it could not take are in `skipped`), a Writer-Set
    /// this replica holds afterwards, a key grant for this replica.
    pub applied: u64,
    /// Everything the pull left out, as [`SyncReport::skipped`]; the pull
    /// went on with the other entries.
    pub skipped: Vec<Skipped>,
    /// The ring cannot bring this replica up to date; run
    /// [`RingClient::catch_up`].  Set for a gap (410: the relay
    /// restarted, the entries after the cursor were evicted, another ring
    /// id, a head below the cursor), for a kind-2 entry without a store or
    /// with a block the store lacks (`BlocksDirectUnavailable`), for a block
    /// left out (found nowhere: `BlockUnavailable`; or refused:
    /// `BlockRejected`, `BlockUnreadable`, `KeyUnavailable`; all in
    /// `skipped`), for an entry that does not decode (`EntryUndecodable`),
    /// and for a Writer-Set with a leading key epoch this replica did not
    /// take (no grant for it, a grant that does not open, a grant v1).
    /// This pull's need; the client keeps it until a `catch_up` succeeds
    /// ([`RingClient::f7_needed`]).
    pub needs_f7: bool,
    /// A kind-3 entry brought a re-key this replica did not apply (no
    /// identity, no grant for it, a grant that does not open or a grant v1):
    /// it stays at its key epoch.  Set by the pull that met the entry;
    /// `needs_f7` is set with it.
    pub rekey_pending: bool,
    /// A kind-3 entry brought a re-key this replica applied: its root key,
    /// and with it its channel, changed.  The pull stopped after that entry.
    /// The caller joins the channel of `Engine::channel_keys()`; the new
    /// ring answers the old ring id with a gap, and F7 follows.
    pub channel_changed: bool,
    /// What the imports did with names, as [`SyncReport::name_events`].
    pub name_events: Vec<BindingEvent>,
}

/// The result of [`RingClient::publish`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishReport {
    /// Entries the ring took, every kind.
    pub posted: u64,
    /// Of them kind 2: the change went without blocks (to the store first,
    /// when there was one).
    pub direct: u64,
    /// Entries the ring did not take (rule 5); `publish` went on with
    /// the others.  Their units (or the Writer-Set) go out again in the next
    /// `publish`.
    pub skipped: Vec<PublishSkipped>,
    /// The direct limit in effect at the end: the caller's, or the lower one
    /// a 413 of the relay named.  The caller keeps it for the next
    /// `publish`.
    pub direct_limit: u64,
}

/// An entry [`RingClient::publish`] did not get into the ring.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishSkipped {
    /// The kind of the entry.
    pub kind: EntryKind,
    /// The unit of a change (kinds 1 and 2), `None` for the Writer-Set.
    pub uuid: Option<Uuid>,
    /// Why the ring did not take it.
    pub reason: PublishSkipReason,
}

/// Why the ring did not take an entry, see [`PublishSkipped`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishSkipReason {
    /// The relay's reading client refused it ([`SyncError::EntryRefused`]):
    /// 400, 409 or 500.
    Refused {
        /// The HTTP status.
        status: u16,
    },
    /// It exceeds the relay's limit for its kind even without blocks
    /// ([`SyncError::EntryTooLarge`]).
    TooLarge {
        /// The limit the relay named.
        limit: u64,
    },
}

// ── EngineAccess ─────────────────────────────────────────────────────────────

/// Where a round finds its engine.
///
/// A program that has the container for itself passes its `Engine`.  One that
/// serves it to others at the same time passes `&Mutex<Engine>`: the round
/// holds the lock for one step at a time, and not while it waits for the
/// relay.
pub trait EngineAccess {
    /// The engine, for as long as this value lives.
    type Guard<'a>: std::ops::DerefMut<Target = Engine>
    where
        Self: 'a;

    /// The engine, held until the guard goes.
    fn engine(&mut self) -> Self::Guard<'_>;
}

impl EngineAccess for Engine {
    type Guard<'a> = &'a mut Engine;

    fn engine(&mut self) -> &mut Engine {
        self
    }
}

impl EngineAccess for &Mutex<Engine> {
    type Guard<'a>
        = MutexGuard<'a, Engine>
    where
        Self: 'a;

    /// # Panics
    ///
    /// When a thread panicked while it held the engine: its state is unknown.
    fn engine(&mut self) -> MutexGuard<'_, Engine> {
        self.lock().expect("no thread panicked with the engine")
    }
}

// ── RingClient ───────────────────────────────────────────────────────────────

/// The client of one replica at the ring of its channel, with its state
/// file (see the module documentation).
#[derive(Debug)]
pub struct RingClient {
    path: PathBuf,
    client_id: [u8; 16],
    ring_id: Option<[u8; 16]>,
    cursor: u64,
    /// See [`Standing::base`].
    base: [u8; 16],
    ws_epoch: u64,
    vvs: BTreeMap<Uuid, VersionVector>,
    /// Units `catch_up` found not carried before its F7 (see the module
    /// documentation).
    pending: BTreeSet<Uuid>,
    /// Units the last `publish` without a store posted without every block
    /// of their version (see the module documentation).
    partial: BTreeSet<Uuid>,
    /// F7 is needed until a `catch_up` succeeds (K1, see the module
    /// documentation).
    f7_needed: bool,
    /// The state of the relay's reading client last noted.
    reader: ReaderNote,
    /// The key grant (kind 4) for this replica's identity with the highest
    /// key epoch so far, for the next kind-3 entry: `(key_epoch, blob)`.
    grant: Option<(u64, Vec<u8>)>,
    /// What [`Self::put_ahead`] brought: the ring id and the number it was
    /// asked with, and the answer.  Not in the state file.
    ahead: Option<(Option<[u8; 16]>, u64, RingRead)>,
    /// The last pull found the cursor off the ring.  Not in the state file:
    /// the next pull finds it again.
    gap: Option<Gap>,
}

/// A ring the cursor does not lie on: another one than the state's, or one that
/// no longer has the entry after the cursor.
#[derive(Clone, Copy, Debug)]
struct Gap {
    ring_id: [u8; 16],
    /// The number of the oldest entry it holds.
    tail: u64,
}

/// The relay's reading client as last noted ([`RingClient::note_reader`]),
/// with the id of its copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReaderNote {
    Off,
    On([u8; 16]),
    /// Switched on, and no `catch_up` succeeded since: the reading client
    /// may lack what the ring carried before (N1).
    SwitchedOn([u8; 16]),
}

impl ReaderNote {
    /// The id of the copy, `None` while it is off.
    fn copy(self) -> Option<[u8; 16]> {
        match self {
            ReaderNote::Off => None,
            ReaderNote::On(id) | ReaderNote::SwitchedOn(id) => Some(id),
        }
    }

    fn encode(self, out: &mut Vec<u8>) {
        out.push(match self {
            ReaderNote::Off => 0,
            ReaderNote::On(_) => 1,
            ReaderNote::SwitchedOn(_) => 2,
        });
        out.extend(self.copy().into_iter().flatten());
    }
}

fn io(e: sfs_core::Error) -> SyncError {
    SyncError::Io(e.to_string())
}

fn state_err(path: &Path, e: impl std::fmt::Display) -> SyncError {
    SyncError::Io(format!("ring client state {}: {e}", path.display()))
}

impl RingClient {
    /// Open the client with its state file at `state_path`.  Without a file
    /// a new state is written there: a random client id, no ring, cursor 0,
    /// no units.  A file that is not a complete `SFrs2` state is an error.
    ///
    /// # Panics
    ///
    /// When the operating system provides no entropy for the client id.
    pub fn open(state_path: &Path) -> Result<RingClient, SyncError> {
        match std::fs::read(state_path) {
            Ok(bytes) => Self::decode(state_path, &bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let client = RingClient {
                    path: state_path.to_path_buf(),
                    client_id: sfs_core::catalog::new_uuid(),
                    ring_id: None,
                    cursor: 0,
                    base: sfs_core::catalog::new_uuid(),
                    ws_epoch: 0,
                    vvs: BTreeMap::new(),
                    pending: BTreeSet::new(),
                    partial: BTreeSet::new(),
                    f7_needed: false,
                    reader: ReaderNote::Off,
                    grant: None,
                    ahead: None,
                    gap: None,
                };
                client.save()?;
                Ok(client)
            }
            Err(e) => Err(state_err(state_path, e)),
        }
    }

    /// The random id this client's entries carry.
    pub fn client_id(&self) -> [u8; 16] {
        self.client_id
    }

    /// The id of the ring the cursor belongs to; `None` before the first
    /// read or F7.
    pub fn ring_id(&self) -> Option<[u8; 16]> {
        self.ring_id
    }

    /// The number of the last entry this replica processed (0: none).
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// Take an answer of the ring that was read elsewhere, with this client's
    /// [`Self::ring_id`] and from the entry after its [`Self::cursor`] on: the
    /// next [`Self::pull`] begins with it instead of asking the ring.  It is
    /// dropped when the client has moved on since.
    ///
    /// So a program can wait for the ring on a thread of its own, without this
    /// client and without the engine.
    pub fn put_ahead(&mut self, ring_id: Option<[u8; 16]>, from: u64, read: RingRead) {
        self.ahead = Some((ring_id, from, read));
    }

    /// The epoch of the Writer-Set last published or taken from the ring.
    pub fn ws_epoch(&self) -> u64 {
        self.ws_epoch
    }

    /// The version of unit `uuid` the ring carries as far as this replica
    /// knows (see the module documentation).
    pub fn published_vv(&self, uuid: &Uuid) -> Option<&VersionVector> {
        self.vvs.get(uuid)
    }

    /// The units `catch_up` found not carried, until `publish` posts them
    /// (see the module documentation).
    pub fn pending(&self) -> &BTreeSet<Uuid> {
        &self.pending
    }

    /// Whether this replica needs F7: a pull reported
    /// [`PullReport::needs_f7`] (this one or an earlier one, also before a
    /// restart), or [`Self::note_reader`] saw the reading client switched
    /// on.  Kept in the state file until a [`Self::catch_up`] converges or
    /// applies a re-key.
    pub fn f7_needed(&self) -> bool {
        self.f7_needed
    }

    /// The state of the relay's reading client the caller last noted
    /// ([`Self::note_reader`]); `false` in a new state.
    pub fn reader_on(&self) -> bool {
        self.reader != ReaderNote::Off
    }

    /// Note the copy the relay's reading client keeps, as the caller just read
    /// it (`RelayConnection::reader`); `None` while it is off.  When it went on
    /// (a new state counts as off), or keeps another copy than the one noted
    /// before, it lacks what the channel's replicas held before:
    /// [`Self::f7_needed`] is set, and the next `catch_up` against it fills
    /// it.  Until that one succeeds, what the ring carried does not count as
    /// carried (N1, see [`Self::catch_up`]).  The state is saved when it
    /// changed.
    pub fn note_reader(&mut self, copy: Option<[u8; 16]>) -> Result<(), SyncError> {
        if copy == self.reader.copy() {
            return Ok(());
        }
        self.reader = match copy {
            Some(id) => {
                self.f7_needed = true;
                ReaderNote::SwitchedOn(id)
            }
            None => ReaderNote::Off,
        };
        self.save()
    }

    // ── publish ──────────────────────────────────────────────────────────────

    /// Post this replica's changes to `ring`.
    ///
    /// 1. A Writer-Set whose epoch differs from the one last published goes
    ///    first, as kind 3: the entries after it may be sealed under the key
    ///    epoch it brings.  When the ring does not take it (reported in
    ///    [`PublishReport::skipped`]), no unit is posted in this round: the
    ///    units wait for the Writer-Set, their versions stay unwritten.
    ///    This holds for every round in which the relay's reading client
    ///    refuses the set (409: it holds a higher `(key_epoch, epoch)`, or a
    ///    set of another owner as its anchor): the units go out only once
    ///    the set is taken, or the reading client is switched off.
    /// 2. Every unit of `engine.sync_manifest()` whose version vector
    ///    differs from the one the ring carries becomes a kind-1 entry with
    ///    record projection and blocks:
    ///    - with `store` (the relay's reading client is on): `store.have`
    ///      of the unit; when it is not the version the ring carries, all
    ///      blocks of the current version, else the changed ones.  So
    ///      the reading client holds every block of the version it records;
    ///    - without `store`: the blocks of the fragments whose version
    ///      changed against the version the ring carries (the fragment's
    ///      dot is not in that version vector); all, when the ring carries
    ///      no version of the unit.
    /// 3. An entry over `direct_limit` (or one the relay answers with 413:
    ///    the lower limit holds for the rest, [`PublishReport::direct_limit`])
    ///    goes direct: with `store` its blocks first by `put_blocks`, then
    ///    the entry as kind 2; without `store` kind 2 alone, and the
    ///    receivers need F7 against a replica that holds the blocks.
    ///
    /// The version the ring carries is written for a unit only after the
    /// ring took its entry.  A refusal of the relay's reading client (400,
    /// 409, 500) and an entry over the relay's limit even without blocks are
    /// reported in [`PublishReport::skipped`], and the publish goes on
    /// (rule 5); every other error ends it.  The state is saved in
    /// either case.
    ///
    /// A unit for which the ring carries no version from here (a new state,
    /// or a unit made here and not posted yet) is posted with all its
    /// blocks, also after [`Self::catch_up`].
    ///
    /// Before the first entry the directories a container before v14 has
    /// only in its paths become units, as in a sync round
    /// (`Engine::ensure_parent_dirs`): an entry without its directory has no
    /// path at the receiver.
    ///
    /// The engine is held ([`EngineAccess`]) while a unit is read, not while
    /// it is sent.  A unit that changes after the round listed it goes out as
    /// it is when its turn comes.
    pub fn publish<E: EngineAccess>(
        &mut self,
        engine: &mut E,
        ring: &mut dyn RingTransport,
        mut store: Option<&mut dyn Transport>,
        direct_limit: u64,
    ) -> Result<PublishReport, SyncError> {
        let mut report = PublishReport {
            posted: 0,
            direct: 0,
            skipped: Vec::new(),
            direct_limit,
        };
        {
            let mut engine = engine.engine();
            engine.ensure_parent_dirs().map_err(io)?;
            engine.bind_writer_set().map_err(io)?;
        }
        let res = self.publish_entries(engine, ring, &mut store, &mut report);
        self.save_after(res)?;
        Ok(report)
    }

    /// The own entry `seq` needs no read when the cursor stands right before it.
    /// So a publish of more than the ring holds does not take this replica off
    /// it.  (At another ring than the cursor's the next pull finds that out.)
    fn pass_own(&mut self, seq: u64) {
        if self.ring_id.is_some() && self.cursor.checked_add(1) == Some(seq) {
            self.cursor = seq;
        }
    }

    fn publish_entries<E: EngineAccess>(
        &mut self,
        engine: &mut E,
        ring: &mut dyn RingTransport,
        store: &mut Option<&mut dyn Transport>,
        report: &mut PublishReport,
    ) -> Result<(), SyncError> {
        if store.is_none() {
            // The reading client was off after the posts of the publish
            // before this one: it took none of them.
            self.partial.clear();
        }
        let new_set = {
            let engine = engine.engine();
            let header = engine.header();
            let changed = header.sign_mode == SignMode::WriterSet && header.writer_set_epoch != self.ws_epoch;
            changed.then(|| engine.sealed_writer_set_blob()).flatten().map(|blob| (header.writer_set_epoch, blob))
        };
        if let Some((epoch, blob)) = new_set {
            let entry = encode_entry(&RingEntry {
                kind: EntryKind::WriterSet,
                client_id: self.client_id,
                body: EntryBody::WriterSet(blob),
            });
            let Some(seq) = post_reported(ring, entry, EntryKind::WriterSet, None, report)? else {
                // The units may be sealed under the key epoch the
                // Writer-Set brings; they wait for it.
                return Ok(());
            };
            self.pass_own(seq);
            self.ws_epoch = epoch;
        }

        let listed = engine.engine().sync_manifest().map_err(io)?;
        for unit in listed {
            let carried = self.vvs.get(&unit.uuid).cloned();
            if carried.as_ref() == Some(&unit.vv) {
                // The ring carries this version: nothing pending.
                self.pending.remove(&unit.uuid);
                continue;
            }
            // The reading client must hold every block of the version
            // it records.  When it does not record the version the ring
            // carries, it lacks blocks of that version: send all.
            let all = match store.as_deref() {
                Some(s) => {
                    let have = match s.have(STORE_ACCOUNT, unit.uuid) {
                        Ok(vv) => Some(vv),
                        Err(SyncError::NotFound) => None,
                        Err(e) => return Err(e),
                    };
                    have != carried
                }
                None => false,
            };
            // Record and blocks of one state, which may be a later one than
            // the list names.
            let (unit, projection, blocks) = {
                let engine = engine.engine();
                let Some(unit) = engine.unit_sync_state(unit.uuid).map_err(io)? else {
                    continue;
                };
                let projection = engine.export_record(&unit.key).map_err(io)?;
                let frags = 0..unit.frag_versions.len();
                let blocks = unit_blocks_where(&engine, &unit, engine.key_epoch(), frags, |_, version| {
                    all || carried.as_ref().is_none_or(|c| !has_seen_dot(c, version))
                })?;
                (unit, projection, blocks)
            };
            let mut entry = RingEntry {
                kind: EntryKind::Change,
                client_id: self.client_id,
                body: EntryBody::Change {
                    uuid: unit.uuid,
                    vv: unit.vv.clone(),
                    projection,
                    blocks: blocks.into_iter().map(|(_, f, v, b)| (f, v, b)).collect(),
                },
            };

            let encoded = encode_entry(&entry);
            if encoded.len() as u64 <= report.direct_limit {
                match ring.post(encoded) {
                    Ok(seq) => {
                        report.posted += 1;
                        self.pass_own(seq);
                        if store.is_none() && carried.is_some() {
                            self.partial.insert(unit.uuid);
                        }
                        self.vvs.insert(unit.uuid, unit.vv);
                        self.pending.remove(&unit.uuid);
                        continue;
                    }
                    // The relay's direct limit is lower than the caller's:
                    // it holds for the rest; this unit goes direct.
                    Err(SyncError::EntryTooLarge { limit }) => {
                        report.direct_limit = report.direct_limit.min(limit);
                    }
                    Err(SyncError::EntryRefused { status }) => {
                        report.skipped.push(PublishSkipped {
                            kind: EntryKind::Change,
                            uuid: Some(unit.uuid),
                            reason: PublishSkipReason::Refused { status },
                        });
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }

            // Direct: the blocks to the store (when there is one), then the
            // entry without them (kind 2), only after the store took them.
            let EntryBody::Change { blocks, .. } = &mut entry.body else {
                unreachable!("the entry was built as a change");
            };
            let blocks = std::mem::take(blocks);
            if let Some(s) = store.as_deref_mut() {
                if !blocks.is_empty() {
                    s.put_blocks(
                        STORE_ACCOUNT,
                        blocks.into_iter().map(|(f, v, b)| (unit.uuid, f, v, b)).collect(),
                    )?;
                }
            }
            entry.kind = EntryKind::ChangeDirect;
            if let Some(seq) =
                post_reported(ring, encode_entry(&entry), EntryKind::ChangeDirect, Some(unit.uuid), report)?
            {
                report.direct += 1;
                self.pass_own(seq);
                if store.is_none() {
                    self.partial.insert(unit.uuid);
                }
                self.vvs.insert(unit.uuid, unit.vv);
                self.pending.remove(&unit.uuid);
            }
        }
        Ok(())
    }

    /// Post a key grant `blob` for the X25519 public key `grantee` (kind 4).
    /// The owner posts the grants of a re-key before the Writer-Set that
    /// brings it (the next [`Self::publish`]), in the old channel: a member
    /// keeps its grant when it meets it and applies the re-key at the
    /// Writer-Set that follows.
    ///
    /// With the relay's reading client on, the grant goes in only when the
    /// reading client holds a Writer-Set of the owner to check its signature
    /// against: the one before the re-key suffices (the owner does not
    /// change), which the owner's earlier publish or an F7 into the reading
    /// client put there.  A reading client that holds none refuses the grant
    /// with 409 ([`SyncError::EntryRefused`]); the owner publishes first.
    pub fn post_grant(
        &mut self,
        ring: &mut dyn RingTransport,
        grantee: [u8; 32],
        blob: Vec<u8>,
    ) -> Result<(), SyncError> {
        let entry = RingEntry {
            kind: EntryKind::Grant,
            client_id: self.client_id,
            body: EntryBody::Grant { grantee, blob },
        };
        ring.post(encode_entry(&entry)).map(|_| ())
    }

    // ── pull ─────────────────────────────────────────────────────────────────

    /// Apply the entries of the other replicas from the cursor on, in the
    /// order of their numbers; reads until the head (the relay answers at
    /// most 1024 entries per read), the first read waiting up to
    /// `wait_secs` for an entry.
    ///
    /// - Entries carrying this client's id are passed over.  An entry that
    ///   does not decode is passed over as `EntryUndecodable` and sets
    ///   `needs_f7`.
    /// - Kinds 1 and 2: the record goes through `import_record_carrying`,
    ///   the blocks through `import_block_at_epoch`.  What sfs-core refuses
    ///   as the sender's is in [`PullReport::skipped`]: a record without an
    ///   accepted signer, or whose projection does not open, does not decode
    ///   or disagrees with its signed part (`RecordRejected`); a block that
    ///   does not match its MAC (`BlockRejected`) or does not open
    ///   (`BlockUnreadable`).  An entry whose `uuid` is not the unit of its
    ///   record is `RecordRejected` for the entry's `uuid`: its blocks
    ///   are not taken, and the unit the record named (imported by then) is
    ///   completed from this replica and `store` like any other.  The
    ///   entry's outer version vector is not used: a unit counts as carried
    ///   at the version vector of the imported record.  The blocks come from
    ///   the entries, from this replica (a concurrent strain naming a
    ///   version another head here holds) and from `store`; a block of this
    ///   replica that does not open ends the pull.  A block left out (none
    ///   holds it: `BlockUnavailable`, for a kind-2 entry
    ///   `BlocksDirectUnavailable`; or refused) sets `needs_f7`.  A kind-2
    ///   entry without `store` is not applied: `BlocksDirectUnavailable`,
    ///   `needs_f7`.
    /// - Kind 4 for `identity`'s X25519 key, mode WriterSet: the grant is
    ///   opened on receipt with the owner key of the local Writer-Set (grant
    ///   v3).  One that is not signed by that key (a
    ///   removed member's own root key, a grant of another owner) or does
    ///   not open is `GrantRejected`.  One that opens but carries another
    ///   container's integrity key (a grant of the same owner for another
    ///   container: the signature binds the owner, not the container; or
    ///   this replica knows no integrity key to compare with) is
    ///   `GrantRejected` as well.  One that opens and belongs here is
    ///   kept for the next kind 3 when its key epoch is not below the one
    ///   kept (a grant kept before stays otherwise), and counts in
    ///   `applied`.  Mode Unsigned: every grant is `GrantRejected` (no owner
    ///   key).  Mode Signed: no kind 3 applies a grant there, so the
    ///   entry is passed over, neither kept nor counted.
    /// - Kind 3 (WriterSet containers): a blob that does not open, or of
    ///   another owner than the container's, is `WriterSetRejected` (no F7).
    ///   Else `reconcile_writer_set` with the kept grant and `identity`.  A
    ///   re-key applied sets `channel_changed` and ends the pull after the
    ///   entry.  A leading key epoch not taken (without `identity` or grant,
    ///   a grant that does not open, a grant v1 for the re-key, a set that
    ///   does not follow the local one) sets `needs_f7`.  An error of this
    ///   replica (re-keying its content, its disk) ends the pull before the
    ///   entry.
    /// - A gap (410, another ring id, a head below the cursor) ends the pull
    ///   with `needs_f7`.
    ///
    /// The cursor moves past every entry processed; the state is saved after
    /// each read (the changes of one read form one import round), and when
    /// an error ends the pull.  An entry applied again after a crash changes
    /// nothing.  `needs_f7` of this pull is also kept in the state
    /// ([`Self::f7_needed`]) until a `catch_up` succeeds.
    ///
    /// The engine is held ([`EngineAccess`]) while the entries of an answer
    /// are applied, not while the ring is asked.
    pub fn pull<E: EngineAccess>(
        &mut self,
        engine: &mut E,
        ring: &mut dyn RingTransport,
        store: Option<&dyn Transport>,
        wait_secs: u32,
        identity: Option<&Identity>,
    ) -> Result<PullReport, SyncError> {
        let mut report = PullReport::default();
        self.gap = None;
        let res = self.pull_reads(engine, ring, store, wait_secs, identity, &mut report);
        // K1: the need outlives this pull (and a restart) until F7 ran.
        self.f7_needed |= report.needs_f7;
        self.save_after(res)?;
        Ok(report)
    }

    fn pull_reads<E: EngineAccess>(
        &mut self,
        engine: &mut E,
        ring: &mut dyn RingTransport,
        store: Option<&dyn Transport>,
        wait_secs: u32,
        identity: Option<&Identity>,
        report: &mut PullReport,
    ) -> Result<(), SyncError> {
        let mut wait = wait_secs;
        loop {
            let from = self
                .cursor
                .checked_add(1)
                .ok_or_else(|| SyncError::Io("ring cursor at u64::MAX".into()))?;
            let read = match self.ahead.take() {
                Some((ring_id, at, read)) if (ring_id, at) == (self.ring_id, from) => read,
                _ => ring.read_from(self.ring_id, from, wait)?,
            };
            let (ring_id, head, entries) = match read {
                RingRead::Entries { ring_id, head, entries } => (ring_id, head, entries),
                RingRead::Gap { ring_id, tail, .. } => {
                    self.gap = Some(Gap { ring_id, tail });
                    report.needs_f7 = true;
                    return Ok(());
                }
            };
            wait = 0;
            match self.ring_id {
                Some(id) if id == ring_id => {}
                // A state without ring id takes the ring it reads from 1 on.
                None if self.cursor == 0 => self.ring_id = Some(ring_id),
                // Another ring than the cursor's (the relay answers that
                // with 410), or a cursor without ring.
                _ => {
                    self.gap = Some(Gap { ring_id, tail: 1 });
                    report.needs_f7 = true;
                    return Ok(());
                }
            }
            // A head below the cursor: the cursor is not of this ring.
            if head < self.cursor {
                self.gap = Some(Gap { ring_id, tail: 1 });
                report.needs_f7 = true;
                return Ok(());
            }
            match entries.first() {
                None => return Ok(()),
                Some(&(seq, _)) if seq != from => {
                    return Err(SyncError::Io(format!(
                        "the ring answered from entry {seq}, asked from {from}"
                    )))
                }
                Some(_) => {}
            }
            let stopped = self.apply_entries(&mut engine.engine(), entries, store, identity, report)?;
            // N2: the need is saved with the cursor that moved past its
            // entry; a crash after this save must not lose it.
            self.f7_needed |= report.needs_f7;
            self.save()?;
            if stopped || self.cursor >= head {
                return Ok(());
            }
        }
    }

    /// Apply the entries of one read.  Returns `true` when a re-key ended
    /// the pull.
    fn apply_entries(
        &mut self,
        engine: &mut Engine,
        entries: Vec<(u64, Vec<u8>)>,
        store: Option<&dyn Transport>,
        identity: Option<&Identity>,
        report: &mut PullReport,
    ) -> Result<bool, SyncError> {
        let mut seg = Segment::default();
        let done = self.apply_into(engine, entries, store, identity, report, &mut seg);
        // An error left the batch of its import round open.  What was imported
        // stays; the cursor has not passed the round's entries.
        if done.is_err() && std::mem::take(&mut seg.batch) {
            engine.commit_batch().map_err(io)?;
        }
        done
    }

    fn apply_into(
        &mut self,
        engine: &mut Engine,
        entries: Vec<(u64, Vec<u8>)>,
        store: Option<&dyn Transport>,
        identity: Option<&Identity>,
        report: &mut PullReport,
        seg: &mut Segment,
    ) -> Result<bool, SyncError> {
        for (seq, raw) in entries {
            match decode_entry(&raw) {
                // Passed over and reported; F7 brings what it carried.
                Err(_) => {
                    report.skipped.push(entry_skipped(SkipReason::EntryUndecodable));
                    report.needs_f7 = true;
                }
                Ok(entry) if entry.client_id == self.client_id => {}
                // The entry's outer version vector is not used.
                Ok(RingEntry {
                    kind,
                    body: EntryBody::Change { uuid, vv: _, projection, blocks },
                    ..
                }) => seg.take(engine, kind, uuid, &projection, blocks, store.is_some(), report)?,
                Ok(RingEntry { body: EntryBody::WriterSet(blob), .. }) => {
                    // The changes before it are complete under the key epoch
                    // they were sealed under.
                    self.flush(engine, seg, store, report)?;
                    if self.writer_set_entry(engine, blob, identity, report)? {
                        self.cursor = seq;
                        return Ok(true);
                    }
                }
                Ok(RingEntry { body: EntryBody::Grant { grantee, blob }, .. }) => {
                    if let Some(id) = identity.filter(|id| id.x25519_pubkey() == grantee) {
                        self.grant_entry(engine, id, blob, report)?;
                    }
                }
            }
            // Entries of an open import round count when it is complete.
            if seg.is_open() {
                seg.upto = seq;
            } else {
                self.cursor = seq;
            }
        }
        self.flush(engine, seg, store, report)?;
        Ok(false)
    }

    /// A kind-4 entry for `id`: in mode WriterSet opened on receipt with the
    /// owner key of the local Writer-Set, and kept when it carries this
    /// container's integrity key and its key epoch is not below the one
    /// kept.  Mode Unsigned: `GrantRejected`; mode Signed: passed over (see
    /// [`Self::pull`]).
    fn grant_entry(
        &mut self,
        engine: &mut Engine,
        id: &Identity,
        blob: Vec<u8>,
        report: &mut PullReport,
    ) -> Result<(), SyncError> {
        match engine.header().sign_mode {
            // No owner key in mode Unsigned: no grant is accepted.
            SignMode::Unsigned => {
                report.skipped.push(entry_skipped(SkipReason::GrantRejected));
                return Ok(());
            }
            // No kind 3 applies a grant in mode Signed (`writer_set_entry`):
            // passed over, neither kept nor counted.
            SignMode::Signed => return Ok(()),
            SignMode::WriterSet => {}
        }
        // A WriterSet container opened without its set loads it now (a no-op
        // otherwise); an error here is this replica's.
        engine.ensure_writer_set_loaded().map_err(io)?;
        let owner = engine.grant_signer_pubkey().map_err(io)?;
        let grant = match sfs_core::crypto::key_grant::open_key_grant_full(&blob, id, &owner) {
            Ok(grant) => grant,
            // Not signed by the owner (a removed member's own root key, a
            // grant of another owner), damaged, tampered, a grant v1, or not
            // sealed for this identity.
            Err(_) => {
                report.skipped.push(entry_skipped(SkipReason::GrantRejected));
                return Ok(());
            }
        };
        // Signed by this owner for another of its containers: adopting it
        // would fail (`provide_integrity_key`) and end the pull at every
        // kind 3.
        if !engine.integrity_key_matches(&grant.integrity_key).map_err(io)? {
            report.skipped.push(entry_skipped(SkipReason::GrantRejected));
            return Ok(());
        }
        // A grant of an earlier key epoch does not replace a later one.
        if self.grant.as_ref().is_none_or(|(kept, _)| grant.key_epoch >= *kept) {
            self.grant = Some((grant.key_epoch, blob));
            report.applied += 1;
        }
        Ok(())
    }

    /// A kind-3 entry.  Returns `true` when this replica applied a re-key.
    /// Only an error of this replica ends the pull here (see [`Self::pull`]).
    fn writer_set_entry(
        &mut self,
        engine: &mut Engine,
        blob: Vec<u8>,
        identity: Option<&Identity>,
        report: &mut PullReport,
    ) -> Result<bool, SyncError> {
        // As in the sync round: only a WriterSet container keeps one.
        if engine.header().sign_mode != SignMode::WriterSet {
            return Ok(false);
        }
        // A blob that does not open, or of another owner or container than
        // this one, is the entry's fault: reported, the pull goes on.  F7 does
        // not help with it.  A set of the form before v14 names no container;
        // the reconciliation below does not take it.
        let own = engine.container_id().map_err(io)?;
        let foreign = match open_remote_writer_set(&blob) {
            Ok(ws) => {
                ws.owner_pubkey != engine.header().owner_pubkey
                    || (ws.container != NO_CONTAINER && own.is_some_and(|c| c != ws.container))
            }
            Err(_) => true,
        };
        if foreign {
            report.skipped.push(entry_skipped(SkipReason::WriterSetRejected));
            return Ok(false);
        }
        let grant = self.grant.as_ref().map(|(_, blob)| blob.clone());
        let outcome = match reconcile_writer_set(engine, blob.clone(), grant, identity) {
            Ok(outcome) => outcome,
            // Not resolvable from the ring: the grant does not open or is a
            // grant v1 for the re-key, or the set does not follow the local
            // one.  F7 with the identity against a store that holds a grant
            // v3 and the current set for this replica.
            Err(e @ (SyncError::GrantUnreadable(_) | SyncError::GrantV1 { .. } | SyncError::WriterSetDowngrade(_))) => {
                report.needs_f7 = true;
                report.rekey_pending |= !matches!(e, SyncError::WriterSetDowngrade(_));
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        if matches!(outcome, SyncOutcome::RekeyPending | SyncOutcome::Revoked) {
            // A leading key epoch not taken: the entries after it are sealed
            // under a key this replica does not hold.
            report.needs_f7 = true;
            report.rekey_pending = true;
            return Ok(false);
        }
        // Taken (adopted, or already held): the ring carries this epoch.
        if engine.sealed_writer_set_blob().as_deref() == Some(blob.as_slice()) {
            self.ws_epoch = engine.header().writer_set_epoch;
            report.applied += 1;
        }
        if outcome == SyncOutcome::RekeyApplied {
            self.grant = None;
            report.channel_changed = true;
            return Ok(true);
        }
        Ok(false)
    }

    /// Complete the import round of `seg`: placements, the blocks of the
    /// primary strain (the diff of the state before against the state now,
    /// step 4 of a round) and of concurrent strains, name events, the
    /// versions the ring carries, the cursor.
    fn flush(
        &mut self,
        engine: &mut Engine,
        seg: &mut Segment,
        store: Option<&dyn Transport>,
        report: &mut PullReport,
    ) -> Result<(), SyncError> {
        let Some(pre) = seg.pre.take() else {
            return Ok(());
        };
        // Units waiting for their parent, put-off directory removals:
        // one read is one import round.
        engine.finish_import_round().map_err(io)?;
        let key_epoch = engine.key_epoch();
        let post = engine.sync_manifest().map_err(io)?;
        // Units without a name here (an open name conflict) take their blocks
        // now as well: later the ring may no longer hold the entry.
        let unnamed = engine.unnamed_sync_states().map_err(io)?;
        let post_by_uuid: HashMap<Uuid, &UnitSyncState> =
            post.iter().chain(&unnamed).map(|u| (u.uuid, u)).collect();

        // The units the round imported (also the unit of a record whose
        // entry named another one), and those that have a name now and
        // had none before (placed when their parent arrived).
        let mut seen: HashSet<Uuid> = HashSet::new();
        let mut units: Vec<Uuid> = Vec::new();
        for uuid in seg.imported.iter().map(|(u, _)| *u).chain(seg.misnamed.iter().copied()) {
            if seen.insert(uuid) {
                units.push(uuid);
            }
        }
        for u in &post {
            if !pre.contains_key(&u.uuid) && seen.insert(u.uuid) {
                units.push(u.uuid);
            }
        }

        let is_removed = |u: Uuid| post_by_uuid.get(&u).is_some_and(|s| s.removed);
        let before: Vec<UnitState> = units
            .iter()
            .map(|&u| pre_import_state(u, pre.get(&u).or(post_by_uuid.get(&u).copied()), is_removed(u)))
            .collect();
        let now: Vec<UnitState> = units
            .iter()
            .filter_map(|u| {
                post_by_uuid.get(u).map(|s| UnitState {
                    uuid: *u,
                    vv: s.vv.clone(),
                    frag_versions: s.frag_versions.clone(),
                })
            })
            .collect();
        let diff = SyncEngine::diff(&before, &now);
        let keys: Vec<BlockKey> = diff.to_pull.iter().map(|b| (b.uuid, b.frag, b.version)).collect();
        let fetched = fetch_blocks(engine, &seg.carried, &keys, store, key_epoch)?;
        for (&(uuid, frag, version), framed) in keys.iter().zip(fetched) {
            if framed.is_none() && is_removed(uuid) {
                // The sender may have released the content (`Engine::gc`).
                continue;
            }
            let geometry = post_by_uuid.get(&uuid).copied().map(FragGeometry::of_state);
            let direct = seg.direct.contains(&uuid);
            import_fetched(engine, uuid, frag, version, framed, geometry, key_epoch, direct, report)?;
        }

        for uuid in &units {
            if !post_by_uuid.contains_key(uuid) {
                continue;
            }
            for want in strain_wants(engine, *uuid)? {
                let keys: Vec<BlockKey> = want.iter().map(|w| (*uuid, w.frag, w.version)).collect();
                let fetched = fetch_blocks(engine, &seg.carried, &keys, store, key_epoch)?;
                let direct = seg.direct.contains(uuid);
                for (w, framed) in want.iter().zip(fetched) {
                    import_fetched(engine, *uuid, w.frag, w.version, framed, Some(w.geometry), key_epoch, direct, report)?;
                }
            }
        }

        // The round is in the container before the cursor passes its entries.
        if std::mem::take(&mut seg.batch) {
            engine.commit_batch().map_err(io)?;
        }
        engine.settle_commits().map_err(io)?;

        report.name_events.extend(take_name_events(engine, &mut report.skipped));
        // A unit left at exactly the version of an entry's record: the ring
        // carries it, so `publish` does not send it back.  The vector is the
        // imported record's, not the one the entry names outside it.
        for (uuid, vv) in seg.imported.drain(..) {
            if engine.unit_vv(uuid).map_err(io)?.as_ref() == Some(&vv) {
                self.vvs.insert(uuid, vv);
                self.pending.remove(&uuid);
            }
        }
        seg.misnamed.clear();
        seg.direct.clear();
        seg.carried.clear();
        self.cursor = self.cursor.max(seg.upto);
        seg.upto = 0;
        Ok(())
    }

    // ── catch_up ─────────────────────────────────────────────────────────────

    /// A full sync round against `partner` (`SyncEngine::sync`, with
    /// `identity` `SyncEngine::sync_with_identity`), then the cursor on the
    /// ring's head.
    ///
    /// The head (`read_from(None, u64::MAX, 0)`) is read before the round:
    /// an entry posted while the round runs lies above it and comes with the
    /// next pull.  Read after the round, an entry posted between the round's
    /// reads and the head read would be passed over unseen.
    ///
    /// Before the round, the units held here in a version neither the ring
    /// carried (stored version) nor the partner held (`partner.list_units()`,
    /// its version not behind this replica's) join `pending`, and the state
    /// is saved.  A stored version counts only when it belongs to the ring
    /// whose head was read (K2): when the ring id differs from the state's
    /// (a new channel after a re-key, a relay restart, a new state), every
    /// unit the partner did not hold joins `pending`, and the stored
    /// versions of the pending units are dropped.  The same holds for the
    /// first `catch_up` after the reading client was switched on (N1): a
    /// replica that missed an entry of this ring may have run its F7 against
    /// the reading client before this one filled it, and has its cursor on
    /// the head by now.  Only a new entry reaches it.  In both cases a
    /// Writer-Set the partner did not hold (none, or one of a lower epoch)
    /// counts as not published, and the next `publish` posts it first.
    /// When the round converged
    /// (or applied a re-key), the cursor goes to the head, the ring id is
    /// taken, [`Self::f7_needed`] is cleared, and the versions the ring
    /// carries become the manifest's, except for pending units (also those
    /// of an earlier catch_up that failed after its push) and units the
    /// partner refused: they keep their stored version of the same ring (or
    /// none), so `publish` posts them for the replicas that follow the
    /// ring.  A new state on a copy of the container whose units the
    /// partner holds thus posts nothing.  Pending units no longer in the
    /// manifest leave the set.  Likewise `ws_epoch` becomes the container's
    /// Writer-Set epoch, unless the Writer-Set here differed from the one
    /// last published before the round.  With `RekeyPending` the state
    /// stays as it was (with `pending` written before the round), and F7
    /// stays needed.  The caller asks the relay before (`RelayConnection::reader`)
    /// whether F7 against its reading client is possible; its store
    /// routes answer 404 while it is off.
    pub fn catch_up(
        &mut self,
        engine: &mut Engine,
        partner: &mut dyn Transport,
        ring: &mut dyn RingTransport,
        identity: Option<&Identity>,
    ) -> Result<SyncReport, SyncError> {
        let (ring_id, head) = match ring.read_from(None, u64::MAX, 0)? {
            RingRead::Entries { ring_id, head, entries } if entries.is_empty() => (ring_id, head),
            RingRead::Entries { entries, .. } => {
                return Err(SyncError::Io(format!(
                    "the ring answered {} entries for a read past its head",
                    entries.len()
                )))
            }
            RingRead::Gap { .. } => {
                return Err(SyncError::Io("the ring answered a gap for a read past its head".into()))
            }
        };
        // Before the snapshot: a directory this creates is new here, and the
        // ring does not carry it.
        engine.ensure_parent_dirs().map_err(io)?;
        let before: HashMap<Uuid, VersionVector> = engine
            .sync_manifest()
            .map_err(io)?
            .into_iter()
            .map(|u| (u.uuid, u.vv))
            .collect();
        let ws_before = engine.header().writer_set_epoch;
        // K2: the stored versions are those of the ring the cursor belongs
        // to.  Of another ring (a new channel after a re-key, a relay
        // restart) they say nothing about what the ring read now carries.
        // N1: nor do they count while the reading client was not filled
        // since it was switched on: whoever missed an entry of this ring and
        // ran F7 before this replica found neither.
        let switched_on = matches!(self.reader, ReaderNote::SwitchedOn(_));
        let same_ring = self.ring_id == Some(ring_id) && !switched_on;
        // Before F7: the units held here in a version neither this ring
        // carried (stored version) nor the partner held.  Written first: an
        // F7 that pushes them and then fails leaves a partner that holds
        // them, and the next catch_up must not count them as carried.
        let partner_had: HashMap<Uuid, VersionVector> = partner.list_units(STORE_ACCOUNT)?.into_iter().collect();
        for (uuid, local) in &before {
            let carried = same_ring && self.vvs.get(uuid) == Some(local);
            let partner_holds = partner_had.get(uuid).is_some_and(|p| p.dominates(local));
            // Switched on between the caller's question and a post of this
            // replica, the reading client recorded the version and lacks the
            // blocks the entry did not carry; F7 pushes nothing for a version
            // it records.  A stored version other than the local one: that
            // post ended without an answer or before the state was saved.
            let partial = switched_on
                && (self.partial.contains(uuid) || self.vvs.get(uuid).is_some_and(|stored| stored != local));
            if !carried && (!partner_holds || partial) {
                self.pending.insert(*uuid);
            }
        }
        if switched_on {
            self.partial.clear(); // now pending
        }
        if !same_ring {
            // A pending unit keeps no version of the earlier ring: `publish`
            // posts it (with all its blocks), also after an F7 that fails.
            let pending = &self.pending;
            self.vvs.retain(|u, _| !pending.contains(u));
            // Likewise the Writer-Set: posted again unless the partner held
            // it (epoch 0: none published).
            if engine.sealed_writer_set_blob().is_some() {
                let partner_ws = partner.get_writer_set(STORE_ACCOUNT)?;
                let held = partner_ws
                    .is_some_and(|blob| open_remote_writer_set(&blob).is_ok_and(|ws| ws.epoch >= ws_before));
                if !held {
                    self.ws_epoch = 0;
                }
            }
        }
        self.save()?;
        let report = match identity {
            Some(id) => SyncEngine::sync_with_identity(engine, partner, STORE_ACCOUNT, id)?,
            None => SyncEngine::sync(engine, partner, STORE_ACCOUNT)?,
        };
        if !matches!(report.outcome, SyncOutcome::Converged | SyncOutcome::RekeyApplied) {
            return Ok(report);
        }
        let refused: HashSet<Uuid> = report
            .skipped
            .iter()
            .filter(|s| s.refused_by_peer && s.frag.is_none())
            .map(|s| s.uuid)
            .collect();
        let mut vvs = BTreeMap::new();
        let manifest = engine.sync_manifest().map_err(io)?;
        // A pending unit no longer in the manifest (evicted, without a name)
        // is not posted any more: it leaves the set.
        self.pending.retain(|u| manifest.iter().any(|m| m.uuid == *u));
        for unit in manifest {
            // Pending units never count as carried: this round brought them
            // to the partner only (or an earlier one that failed did).  They
            // and the refused ones keep a stored version of this ring only.
            if self.pending.contains(&unit.uuid) || refused.contains(&unit.uuid) {
                if let Some(s) = self.vvs.get(&unit.uuid).filter(|_| same_ring) {
                    vvs.insert(unit.uuid, s.clone());
                }
            } else {
                vvs.insert(unit.uuid, unit.vv);
            }
        }
        self.vvs = vvs;
        if ws_before == self.ws_epoch {
            self.ws_epoch = engine.header().writer_set_epoch;
        }
        self.ring_id = Some(ring_id);
        self.cursor = head;
        self.gap = None;
        self.f7_needed = false;
        // Every replica that ran F7 against this copy holds what it held.
        if let Some(copy) = self.reader.copy() {
            self.base = copy;
        }
        // F7 brought the key epoch the grant is for.
        self.drop_used_grant(engine);
        if let ReaderNote::SwitchedOn(id) = self.reader {
            self.reader = ReaderNote::On(id);
        }
        self.save()?;
        Ok(report)
    }

    // ── F7 against another replica ───────────────────────────────────────────

    /// Where this replica stands at the ring.
    pub fn standing(&self) -> Standing {
        Standing { ring_id: self.ring_id, cursor: self.cursor, base: self.base, f7_needed: self.f7_needed }
    }

    /// Whether the last [`Self::pull`] found the cursor off the ring: the ring
    /// brings nothing until an F7 or [`Self::found`] gives it a place there.
    pub fn off_the_ring(&self) -> bool {
        self.gap.is_some()
    }

    /// The units held here in a version the ring does not carry as far as this
    /// replica knows: the next [`Self::publish`] posts them.
    pub fn open_units(&self, engine: &Engine) -> Result<Vec<Uuid>, SyncError> {
        let units = engine.sync_manifest().map_err(io)?;
        Ok(units.into_iter().filter(|u| self.vvs.get(&u.uuid) != Some(&u.vv)).map(|u| u.uuid).collect())
    }

    /// Whether an F7 against the replica that stands at `other` helps this one,
    /// and how much: the lowest number first, `None` not at all.
    ///
    /// Off the ring, a replica with a place there gives this one its own; one
    /// without still has content ([`Self::found`]).  With an F7 need, one at
    /// this ring without a need has what is missing.  Without a need, one of
    /// another base may hold what this one lacks, and the other way round: one of
    /// the two takes the base of the other.  When both can ask (`both_ask`), that
    /// is the one with the higher base, so that they do not do it at the same
    /// time or in a circle.
    pub fn use_of(&self, other: &Standing, both_ask: bool) -> Option<u8> {
        if let Some(gap) = self.gap {
            return Some(match other.ring_id == Some(gap.ring_id) {
                true => u8::from(other.f7_needed),
                false => 2,
            });
        }
        if self.ring_id.is_none() || other.ring_id != self.ring_id {
            return None;
        }
        match (self.f7_needed, other.f7_needed) {
            (true, false) => Some(0),
            // It may have some of what is missing.
            (true, true) => (other.base == self.base).then_some(1),
            (false, true) => None,
            (false, false) => (other.base != self.base && (!both_ask || other.base < self.base)).then_some(0),
        }
    }

    /// F7 against another replica of the channel: take what it holds and this one
    /// lacks, then its place at the ring.
    ///
    /// Nothing goes to the partner.  Under another base than this replica's it may
    /// lack what the ring carried once: that counts as not carried, and the next
    /// [`Self::publish`] posts it.  A unit the partner holds counts as carried,
    /// except for one the partner has not posted yet itself: it may be gone
    /// before it does.
    ///
    /// The partner's place ([`Standing`]) is read before its units, so it holds at
    /// least what the place says.  This replica holds all of that afterwards, so
    /// the place is right for it too:
    ///
    /// - off the ring, or with an F7 need the partner does not have: the
    ///   partner's, also a lower cursor (the entries after it are read again,
    ///   which changes nothing);
    /// - with a need the partner has as well: the need stays;
    /// - without a need: the partner's base, and the higher cursor;
    /// - of a partner at another ring only the content is taken.
    ///
    /// The engine is held for one step at a time ([`EngineAccess`]).
    pub fn catch_up_from<E: EngineAccess>(
        &mut self,
        engine: &mut E,
        partner: &mut dyn AskReplica,
        identity: Option<&Identity>,
    ) -> Result<SyncReport, SyncError> {
        let theirs = standing_of(partner)?;
        let held = units_of(partner)?;
        let taken = take_from(engine, partner, &held, identity)?;
        if !matches!(taken.report.outcome, SyncOutcome::Converged | SyncOutcome::RekeyApplied) {
            return Ok(taken.report);
        }
        let ring = self.gap.map_or(self.ring_id, |gap| Some(gap.ring_id));
        if ring.is_none() || theirs.ring_id != ring {
            return Ok(taken.report);
        }
        // A block the partner replaced while this replica asked: it comes with the
        // next attempt.
        let whole = !taken.report.skipped.iter().any(|s| matches!(s.reason, SkipReason::BlockUnavailable { .. }));

        let common = self.ring_id == ring && self.base == theirs.base;
        self.note_carried(&engine.engine(), &held, common)?;
        let ws_epoch = engine.engine().header().writer_set_epoch;
        if taken.ws_epoch.is_some_and(|theirs| theirs >= ws_epoch) {
            self.ws_epoch = ws_epoch;
        } else if !common {
            self.ws_epoch = 0;
        }
        if self.gap.is_some() || (self.f7_needed && !theirs.f7_needed) {
            (self.cursor, self.base, self.f7_needed) = (theirs.cursor, theirs.base, theirs.f7_needed);
        } else {
            self.cursor = self.cursor.max(theirs.cursor);
            if !self.f7_needed {
                (self.base, self.f7_needed) = (theirs.base, theirs.f7_needed);
            }
        }
        self.f7_needed |= !whole;
        self.ring_id = ring;
        self.gap = None;
        self.drop_used_grant(&engine.engine());
        self.save()?;
        Ok(taken.report)
    }

    /// The versions that need no post after an F7 against a replica that held
    /// `held`: what it held and has posted, and what this one knew before when the
    /// two had ring and base in `common`.  Otherwise the partner may lack an entry
    /// this replica read or posted: the ring dropped it before the partner's base.
    fn note_carried(&mut self, engine: &Engine, held: &[HeldUnit], common: bool) -> Result<(), SyncError> {
        let held: HashMap<Uuid, &VersionVector> = held.iter().filter(|u| u.posted).map(|u| (u.uuid, &u.vv)).collect();
        if !common {
            self.vvs.clear();
        }
        for unit in engine.sync_manifest().map_err(io)? {
            let Some(theirs) = held.get(&unit.uuid) else { continue };
            if theirs.dominates(&unit.vv) {
                self.pending.remove(&unit.uuid);
                self.vvs.insert(unit.uuid, unit.vv);
            } else if !common {
                // Only what changed since goes out.
                self.vvs.insert(unit.uuid, (*theirs).clone());
            }
        }
        Ok(())
    }

    /// Take a place at a ring where no other replica has one yet, after a restart
    /// of the relay for example: this replica holds what the others that are there
    /// held ([`Self::catch_up_from`] with each of them), and that is a new base.
    /// The others take it from this one.  A replica that is not there now finds
    /// another base when it comes, and runs F7.
    ///
    /// Does nothing unless the last pull found the cursor off the ring.
    pub fn found<E: EngineAccess>(&mut self, engine: &mut E) -> Result<(), SyncError> {
        let Some(gap) = self.gap else { return Ok(()) };
        let engine = engine.engine();
        // Whoever takes this base takes the content with it.
        self.vvs = engine.sync_manifest().map_err(io)?.into_iter().map(|u| (u.uuid, u.vv)).collect();
        self.pending.clear();
        self.ws_epoch = engine.header().writer_set_epoch;
        self.ring_id = Some(gap.ring_id);
        self.cursor = gap.tail.saturating_sub(1);
        self.base = sfs_core::catalog::new_uuid();
        self.f7_needed = false;
        self.gap = None;
        self.save()
    }

    /// Forget the key grant kept for a re-key this replica is past.
    fn drop_used_grant(&mut self, engine: &Engine) {
        if self.grant.as_ref().is_some_and(|(epoch, _)| *epoch <= engine.key_epoch()) {
            self.grant = None;
        }
    }

    // ── state file ───────────────────────────────────────────────────────────

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + 16 + 16 + 8 + 16 + 8 + 4 + self.vvs.len() * 40);
        out.extend_from_slice(&STATE_MAGIC);
        out.extend_from_slice(&self.client_id);
        out.extend_from_slice(&self.ring_id.unwrap_or([0; 16]));
        out.extend_from_slice(&self.cursor.to_le_bytes());
        out.extend_from_slice(&self.base);
        out.extend_from_slice(&self.ws_epoch.to_le_bytes());
        let n = u32::try_from(self.vvs.len()).expect("fewer than 2^32 units");
        out.extend_from_slice(&n.to_le_bytes());
        for (uuid, vv) in &self.vvs {
            out.extend_from_slice(uuid);
            out.extend_from_slice(&vv.to_bytes());
        }
        let n_pending = u32::try_from(self.pending.len()).expect("fewer than 2^32 units");
        out.extend_from_slice(&n_pending.to_le_bytes());
        for uuid in &self.pending {
            out.extend_from_slice(uuid);
        }
        let n_partial = u32::try_from(self.partial.len()).expect("fewer than 2^32 units");
        out.extend_from_slice(&n_partial.to_le_bytes());
        for uuid in &self.partial {
            out.extend_from_slice(uuid);
        }
        out.push(u8::from(self.f7_needed));
        self.reader.encode(&mut out);
        let grant = self.grant.as_ref().map_or(&[][..], |(_, blob)| blob);
        out.extend_from_slice(&u32::try_from(grant.len()).expect("a grant of 222 bytes").to_le_bytes());
        if let Some((key_epoch, blob)) = &self.grant {
            out.extend_from_slice(&key_epoch.to_le_bytes());
            out.extend_from_slice(blob);
        }
        out
    }

    fn decode(path: &Path, bytes: &[u8]) -> Result<RingClient, SyncError> {
        let mut c = Cursor::new(bytes, "ring client state");
        let parse = |c: &mut Cursor<'_>| -> Result<RingClient, SyncError> {
            if c.array::<5>("magic")? != STATE_MAGIC {
                return Err(SyncError::Io("wrong magic (expected \"SFrs2\")".into()));
            }
            let client_id = c.array::<16>("client id")?;
            let ring_id = c.array::<16>("ring id")?;
            let cursor = c.u64("cursor")?;
            let base = c.array::<16>("base")?;
            let ws_epoch = c.u64("writer-set epoch")?;
            let n = c.u32("unit count")?;
            let mut vvs = BTreeMap::new();
            for _ in 0..n {
                let uuid = c.array::<16>("uuid")?;
                let vv = c.vv("version vector")?;
                if vvs.insert(uuid, vv).is_some() {
                    return Err(SyncError::Io(format!("unit {uuid:02x?} listed twice")));
                }
            }
            let pending = state_units(c, "pending")?;
            let partial = state_units(c, "partial")?;
            let f7_needed = state_flag(c, "F7 flag")?;
            let reader = match c.array::<1>("reader state")? {
                [0] => ReaderNote::Off,
                [1] => ReaderNote::On(c.array::<16>("reader copy")?),
                [2] => ReaderNote::SwitchedOn(c.array::<16>("reader copy")?),
                [b] => return Err(SyncError::Io(format!("reader state is {b}, not 0, 1 or 2"))),
            };
            let grant = match c.u32("grant length")? {
                0 => None,
                len => Some((c.u64("key epoch of the grant")?, c.take(len as usize, "grant")?.to_vec())),
            };
            Ok(RingClient {
                path: path.to_path_buf(),
                client_id,
                ring_id: (ring_id != [0; 16]).then_some(ring_id),
                cursor,
                base,
                ws_epoch,
                vvs,
                pending,
                partial,
                f7_needed,
                reader,
                grant,
                ahead: None,
                gap: None,
            })
        };
        let client = parse(&mut c).map_err(|e| state_err(path, e))?;
        c.finish().map_err(|e| state_err(path, e))?;
        Ok(client)
    }

    /// Write the state: a temporary file next to it, synced, renamed over
    /// it (and the directory synced, on Unix).
    fn save(&self) -> Result<(), SyncError> {
        let bytes = self.encode();
        let Some(name) = self.path.file_name() else {
            return Err(state_err(&self.path, "the path names no file"));
        };
        let mut tmp_name = name.to_os_string();
        tmp_name.push(".tmp");
        let tmp = self.path.with_file_name(tmp_name);
        let write = || -> std::io::Result<()> {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.sync_all()?;
            drop(f);
            std::fs::rename(&tmp, &self.path)?;
            #[cfg(unix)]
            {
                let dir = match self.path.parent() {
                    Some(d) if !d.as_os_str().is_empty() => d,
                    _ => Path::new("."),
                };
                File::open(dir)?.sync_all()?;
            }
            Ok(())
        };
        write().map_err(|e| state_err(&self.path, e))
    }

    /// Save the state after a step that may have failed; the step's error
    /// comes first.
    fn save_after(&self, res: Result<(), SyncError>) -> Result<(), SyncError> {
        let saved = self.save();
        match (res, saved) {
            (Ok(()), saved) => saved,
            (Err(e), Ok(())) => Err(e),
            (Err(e), Err(s)) => Err(SyncError::Io(format!("{e}; saving the state failed as well: {s}"))),
        }
    }
}

/// A list of units of the state file: a count and the uuids, none twice.
fn state_units(c: &mut Cursor<'_>, what: &str) -> Result<BTreeSet<Uuid>, SyncError> {
    let n = c.u32(what)?;
    let mut units = BTreeSet::new();
    for _ in 0..n {
        let uuid = c.array::<16>(what)?;
        if !units.insert(uuid) {
            return Err(SyncError::Io(format!("{what} unit {uuid:02x?} listed twice")));
        }
    }
    Ok(units)
}

/// A flag byte of the state file: 0 or 1, anything else is an error.
fn state_flag(c: &mut Cursor<'_>, what: &str) -> Result<bool, SyncError> {
    match c.array::<1>(what)? {
        [0] => Ok(false),
        [1] => Ok(true),
        [b] => Err(SyncError::Io(format!("{what}: {b}, not 0 or 1"))),
    }
}

// ── pull helpers ─────────────────────────────────────────────────────────────

/// The change entries of one import round (the entries of one read, up to
/// a kind-3 entry).
#[derive(Default)]
struct Segment {
    /// The manifest before the round's first import; `Some` while open.
    pre: Option<HashMap<Uuid, UnitSyncState>>,
    /// The blocks the round's kind-1 entries carried.
    carried: HashMap<BlockKey, Vec<u8>>,
    /// `(uuid, vv)` of every change imported, in ring order; `vv` is the
    /// version vector of the imported record.
    imported: Vec<(Uuid, VersionVector)>,
    /// Units imported from an entry that named another unit: their
    /// blocks are fetched like the others', they are not marked carried.
    misnamed: Vec<Uuid>,
    /// Units of the round's kind-2 entries: a block of theirs found nowhere
    /// is `BlocksDirectUnavailable`.
    direct: HashSet<Uuid>,
    /// The number of the last entry the round covers.
    upto: u64,
    /// The round opened a write batch: its imports are one header commit.
    batch: bool,
}

impl Segment {
    fn is_open(&self) -> bool {
        self.pre.is_some()
    }

    /// Import the record of a change entry; keep its blocks for the end of
    /// the round.
    #[allow(clippy::too_many_arguments)]
    fn take(
        &mut self,
        engine: &mut Engine,
        kind: EntryKind,
        uuid: Uuid,
        projection: &[u8],
        blocks: Vec<(u32, u64, Vec<u8>)>,
        have_store: bool,
        report: &mut PullReport,
    ) -> Result<(), SyncError> {
        if kind == EntryKind::ChangeDirect && !have_store {
            // The blocks lie at the reading client only: F7 brings the change.
            report.skipped.push(Skipped {
                uuid,
                frag: None,
                version: None,
                reason: SkipReason::BlocksDirectUnavailable,
                refused_by_peer: false,
            });
            report.needs_f7 = true;
            return Ok(());
        }
        if self.pre.is_none() {
            let manifest = engine.sync_manifest().map_err(io)?;
            self.pre = Some(manifest.into_iter().map(|u| (u.uuid, u)).collect());
            self.batch = !engine.batch_active();
            engine.begin_batch();
        }
        let Some((imported, record_vv)) = import_record_carrying_into(engine, uuid, projection, &mut report.skipped)?
        else {
            return Ok(());
        };
        if imported != uuid {
            // The entry names another unit than its record.  The record
            // passed sfs-core's checks and is imported; the entry is the
            // sender's fault: reported, its blocks (named for the entry's
            // unit) are not taken, and the imported unit is not marked
            // carried.  Its blocks are fetched like any other's.
            push_record_rejected(&mut report.skipped, uuid);
            self.misnamed.push(imported);
            return Ok(());
        }
        report.applied += 1;
        for (frag, version, framed) in blocks {
            self.carried.insert((uuid, frag, version), framed);
        }
        if kind == EntryKind::ChangeDirect {
            self.direct.insert(uuid);
        }
        self.imported.push((uuid, record_vv));
        Ok(())
    }
}

/// A block [`fetch_blocks`] found, and whether it is this replica's own.
struct Fetched {
    framed: Vec<u8>,
    /// Exported from this replica's container (not from a ring entry or
    /// the store): one that does not open is damage here, not the sender's.
    own: bool,
}

/// The framed blocks for `keys`, each from the first place that holds it:
/// the blocks the round's entries carried, this replica (a strain names a
/// version another head here holds; framed under `key_epoch`), `store`.
/// `None` where none does; a store whose routes answer 404 (the reading
/// client is off) holds none.
fn fetch_blocks(
    engine: &Engine,
    carried: &HashMap<BlockKey, Vec<u8>>,
    keys: &[BlockKey],
    store: Option<&dyn Transport>,
    key_epoch: u64,
) -> Result<Vec<Option<Fetched>>, SyncError> {
    let mut out: Vec<Option<Fetched>> = Vec::with_capacity(keys.len());
    let mut ask: Vec<BlockKey> = Vec::new();
    let mut ask_at: Vec<usize> = Vec::new();
    for (i, &(uuid, frag, version)) in keys.iter().enumerate() {
        if let Some(framed) = carried.get(&(uuid, frag, version)) {
            out.push(Some(Fetched { framed: framed.clone(), own: false }));
            continue;
        }
        match engine.export_block(uuid, frag, version) {
            Ok((ct, suite)) => {
                out.push(Some(Fetched { framed: frame_block(suite, key_epoch, &ct), own: true }));
                continue;
            }
            Err(sfs_core::Error::NotFound(_)) => {}
            Err(e) => return Err(io(e)),
        }
        out.push(None);
        ask.push((uuid, frag, version));
        ask_at.push(i);
    }
    if let (Some(store), false) = (store, ask.is_empty()) {
        match store.get_blocks(STORE_ACCOUNT, &ask) {
            Ok(got) if got.len() == ask.len() => {
                for (i, framed) in ask_at.into_iter().zip(got) {
                    out[i] = framed.map(|framed| Fetched { framed, own: false });
                }
            }
            Ok(got) => {
                return Err(SyncError::Io(format!(
                    "the store answered {} blocks for {} keys",
                    got.len(),
                    ask.len()
                )))
            }
            Err(SyncError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}

/// Import a block [`fetch_blocks`] found, or report it unavailable
/// (`BlocksDirectUnavailable` for a unit of a kind-2 entry of the round,
/// `direct`).  A block left out (unavailable, or refused by the import:
/// `BlockRejected`, `BlockUnreadable`, `KeyUnavailable`) stays a hole and
/// needs F7.  A block of this replica that does not open is an error
/// (N1).
#[allow(clippy::too_many_arguments)]
fn import_fetched(
    engine: &mut Engine,
    uuid: Uuid,
    frag: u32,
    version: u64,
    fetched: Option<Fetched>,
    geometry: Option<FragGeometry>,
    key_epoch: u64,
    direct: bool,
    report: &mut PullReport,
) -> Result<(), SyncError> {
    let imported = match fetched {
        Some(Fetched { framed, own }) => {
            import_block_into(engine, uuid, frag, version, &framed, geometry, key_epoch, own, &mut report.skipped)?
                .is_some()
        }
        None if direct => {
            report.skipped.push(Skipped {
                uuid,
                frag: Some(frag),
                version: Some(version),
                reason: SkipReason::BlocksDirectUnavailable,
                refused_by_peer: false,
            });
            false
        }
        None => {
            report.skipped.push(Skipped::block_unavailable(uuid, frag, version));
            false
        }
    };
    if !imported {
        report.needs_f7 = true;
    }
    Ok(())
}

/// A skip entry for a ring entry that names no unit (kinds 3 and 4): the
/// nil UUID.
fn entry_skipped(reason: SkipReason) -> Skipped {
    Skipped {
        uuid: [0; 16],
        frag: None,
        version: None,
        reason,
        refused_by_peer: false,
    }
}

/// Post `entry`; its number when the ring took it.  A refusal of the
/// relay's reading client and an entry over the relay's limit are reported
/// in `report.skipped` (`Ok(None)`); every other error is returned.
fn post_reported(
    ring: &mut dyn RingTransport,
    entry: Vec<u8>,
    kind: EntryKind,
    uuid: Option<Uuid>,
    report: &mut PublishReport,
) -> Result<Option<u64>, SyncError> {
    let reason = match ring.post(entry) {
        Ok(seq) => {
            report.posted += 1;
            return Ok(Some(seq));
        }
        Err(SyncError::EntryRefused { status }) => PublishSkipReason::Refused { status },
        Err(SyncError::EntryTooLarge { limit }) => PublishSkipReason::TooLarge { limit },
        Err(e) => return Err(e),
    };
    report.skipped.push(PublishSkipped { kind, uuid, reason });
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vv(n: u64) -> VersionVector {
        let mut vv = VersionVector::new();
        for _ in 0..n {
            vv.bump(7).unwrap();
        }
        vv
    }

    fn sample(path: &Path) -> RingClient {
        let mut vvs = BTreeMap::new();
        vvs.insert([1; 16], vv(1));
        vvs.insert([2; 16], vv(3));
        RingClient {
            path: path.to_path_buf(),
            client_id: [0xC1; 16],
            ring_id: Some([0x5A; 16]),
            cursor: 42,
            base: [0xBA; 16],
            ws_epoch: 3,
            vvs,
            pending: [[3; 16], [4; 16]].into_iter().collect(),
            partial: [[5; 16], [6; 16]].into_iter().collect(),
            f7_needed: true,
            reader: ReaderNote::Off,
            grant: None,
            ahead: None,
            gap: None,
        }
    }

    /// The layout of the module documentation, written out by hand.
    #[test]
    fn state_layout_is_sfrs2() {
        let dir = tempfile::TempDir::new().unwrap();
        let c = sample(&dir.path().join("s"));
        let mut want = Vec::new();
        want.extend_from_slice(b"SFrs2");
        want.extend_from_slice(&[0xC1; 16]);
        want.extend_from_slice(&[0x5A; 16]);
        want.extend_from_slice(&42u64.to_le_bytes());
        want.extend_from_slice(&[0xBA; 16]);
        want.extend_from_slice(&3u64.to_le_bytes());
        want.extend_from_slice(&2u32.to_le_bytes());
        want.extend_from_slice(&[1; 16]);
        want.extend_from_slice(&vv(1).to_bytes());
        want.extend_from_slice(&[2; 16]);
        want.extend_from_slice(&vv(3).to_bytes());
        want.extend_from_slice(&2u32.to_le_bytes());
        want.extend_from_slice(&[3; 16]);
        want.extend_from_slice(&[4; 16]);
        want.extend_from_slice(&2u32.to_le_bytes());
        want.extend_from_slice(&[5; 16]);
        want.extend_from_slice(&[6; 16]);
        want.push(1); // f7_needed
        want.push(0); // reader: off
        want.extend_from_slice(&0u32.to_le_bytes()); // no grant
        assert_eq!(c.encode(), want);
        want.truncate(want.len() - 5);
        for (note, byte) in [(ReaderNote::On([7; 16]), 1), (ReaderNote::SwitchedOn([7; 16]), 2)] {
            let mut c = sample(&dir.path().join("s"));
            c.reader = note;
            assert_eq!(c.encode(), [&want[..], &[byte], &[7; 16], &[0; 4]].concat(), "{note:?}");
        }
        let mut c = sample(&dir.path().join("s"));
        c.grant = Some((9, vec![8; 222]));
        let grant = [&[0][..], &222u32.to_le_bytes(), &9u64.to_le_bytes(), &[8; 222]].concat();
        assert_eq!(c.encode(), [&want[..], &grant].concat(), "a grant");
    }

    /// Saved and opened again: the same state; no ring id is stored as zeros.
    #[test]
    fn state_roundtrip() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("state");
        let c = sample(&path);
        c.save().unwrap();
        let back = RingClient::open(&path).unwrap();
        assert_eq!(back.encode(), c.encode());
        assert!(!dir.path().join("state.tmp").exists(), "the temporary file is renamed");

        let mut full = sample(&path);
        (full.reader, full.grant) = (ReaderNote::On([7; 16]), Some((9, vec![8; 222])));
        full.save().unwrap();
        let back = RingClient::open(&path).unwrap();
        assert_eq!((back.reader, &back.grant), (full.reader, &full.grant));

        let mut none = sample(&path);
        none.ring_id = None;
        none.save().unwrap();
        assert_eq!(RingClient::open(&path).unwrap().ring_id(), None);
    }

    /// Strict reading: wrong magic, every truncation, a byte left over, a
    /// unit listed twice, a broken version vector.
    #[test]
    fn state_is_read_strictly() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("state");
        let mut state = sample(&path);
        let good = state.encode();
        let check = |bytes: &[u8], what: &str| {
            std::fs::write(&path, bytes).unwrap();
            assert!(RingClient::open(&path).is_err(), "{what} was accepted");
        };
        let mut magic = good.clone();
        magic[4] = b'1';
        check(&magic, "magic SFrs1 (never published)");
        for cut in 0..good.len() {
            check(&good[..cut], &format!("prefix of {cut} bytes"));
        }
        let mut long = good.clone();
        long.push(0);
        check(&long, "a trailing byte");
        state.grant = Some((9, vec![8; 222]));
        let granted = state.encode();
        for cut in good.len() - 4..granted.len() {
            check(&granted[..cut], &format!("prefix of {cut} bytes, with a grant"));
        }
        // n = 2 with the same uuid twice.
        let mut twice = good.clone();
        let second = 5 + 16 + 16 + 8 + 16 + 8 + 4 + 16 + vv(1).to_bytes().len();
        twice[second..second + 16].copy_from_slice(&[1; 16]);
        check(&twice, "a unit listed twice");
        // A version vector entry with sync id 0.
        let mut zero = good.clone();
        let first_vv = 5 + 16 + 16 + 8 + 16 + 8 + 4 + 16;
        zero[first_vv + 4..first_vv + 12].copy_from_slice(&0u64.to_le_bytes());
        check(&zero, "a version vector entry 0");
        // A partial unit listed twice (the 32 bytes before the two flags and
        // the grant's length are the two), a pending one (the two before the partial list).
        let mut partial_twice = good.clone();
        let at = partial_twice.len() - 6 - 16;
        partial_twice[at..at + 16].copy_from_slice(&[5; 16]);
        check(&partial_twice, "a partial unit listed twice");
        let mut pending_twice = good.clone();
        let at = pending_twice.len() - 6 - (4 + 32) - 16;
        pending_twice[at..at + 16].copy_from_slice(&[3; 16]);
        check(&pending_twice, "a pending unit listed twice");
        // The F7 flag other than 0 or 1, the reader state other than 0 to 2.
        for (back, value) in [(6, 2), (5, 3)] {
            let mut bad = good.clone();
            let at = bad.len() - back;
            bad[at] = value;
            check(&bad, &format!("byte {back} from the end is {value}"));
        }
        // The good bytes still open, with their pending units and flags.
        std::fs::write(&path, &good).unwrap();
        let back = RingClient::open(&path).unwrap();
        assert_eq!(back.cursor(), 42);
        assert_eq!(back.pending().iter().copied().collect::<Vec<_>>(), vec![[3; 16], [4; 16]]);
        assert_eq!((back.f7_needed(), back.reader_on()), (true, false));
    }

    /// K2: the reading client switched on sets the F7 need, once per
    /// switch; both survive a reopen.  Another copy than the one noted counts
    /// as switched on.  Switched off, the need set before stays.
    #[test]
    fn reader_switch_sets_f7_need() {
        let (first, second) = (Some([1; 16]), Some([2; 16]));
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("state");
        let mut c = RingClient::open(&path).unwrap();
        assert_eq!((c.f7_needed(), c.reader_on()), (false, false), "a new state");
        c.note_reader(None).unwrap();
        assert!(!c.f7_needed(), "off stays off: no need");
        c.note_reader(first).unwrap();
        assert_eq!((c.f7_needed(), c.reader_on()), (true, true), "switched on");
        let mut c = RingClient::open(&path).unwrap();
        assert_eq!((c.f7_needed(), c.reader_on()), (true, true), "after a reopen");
        assert_eq!(c.reader, ReaderNote::SwitchedOn([1; 16]), "no F7 since the switch, also after a reopen");
        (c.f7_needed, c.reader) = (false, ReaderNote::On([1; 16]));
        c.note_reader(first).unwrap();
        assert!(!c.f7_needed(), "still on: no new need");
        c.note_reader(second).unwrap();
        assert!(c.f7_needed(), "switched off and on by another replica");
        assert_eq!(c.reader, ReaderNote::SwitchedOn([2; 16]));
        c.f7_needed = false;
        c.note_reader(None).unwrap();
        assert!(!c.f7_needed());
        c.f7_needed = true;
        c.note_reader(None).unwrap();
        assert!(c.f7_needed(), "switched off: the need stays");
        let c = RingClient::open(&path).unwrap();
        assert!(!c.reader_on());
    }

    /// A new state gets a random client id and is written at once.
    #[test]
    fn new_state_is_written() {
        let dir = tempfile::TempDir::new().unwrap();
        let (p1, p2) = (dir.path().join("one"), dir.path().join("two"));
        let a = RingClient::open(&p1).unwrap();
        let b = RingClient::open(&p2).unwrap();
        assert_ne!(a.client_id(), b.client_id());
        assert_ne!(a.base, b.base);
        assert_eq!((a.ring_id(), a.cursor(), a.ws_epoch()), (None, 0, 0));
        assert_eq!(RingClient::open(&p1).unwrap().client_id(), a.client_id());
    }
}
