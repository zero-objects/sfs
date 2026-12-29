//! SaaS peering — what a replica takes from another one directly.
//!
//! The ring carries the changes of the replicas; it does not carry blocks over
//! its direct limit, and it forgets.  What is missing then, a replica takes from
//! another one that is there (F7, [`RingClient::catch_up_from`]), over a
//! connection the relay arranged.  This module holds the questions and their
//! answers as bytes, without the connection: [`answer`] on the side that is
//! asked, [`AskReplica`] on the side that asks.
//!
//! The asking replica only takes.  What the other one lacks reaches it through
//! the ring, like every change; so the replica that is asked stays as it is and
//! answers between its own rounds.
//!
//! # Questions
//!
//! One byte and what belongs to it, all integers little endian:
//!
//! | question | bytes | answer |
//! |---|---|---|
//! | standing | `1` | [`Standing`] |
//! | units | `2` | n u32, n × (uuid 16, posted u8, version vector) |
//! | Writer-Set | `3` | nothing, or the sealed set |
//! | key grant | `4`, grantee 32 | nothing, or the sealed grant |
//! | records | `5`, n u32, n × uuid | per unit: k u32, k × (len u32, record) |
//! | blocks | `6`, n u32, n × (uuid, frag u32, version u64) | per block: `0`, or `1` and (len u32, framed block) |
//!
//! `posted`: the ring carries this version as far as the replica that is asked
//! knows.  An answer begins with 0; one that begins with 1 is the text of an
//! error, and a lone 2 says that the replica takes something itself right now
//! ([`BUSY`]).

use std::collections::{HashMap, HashSet};

use sfs_core::container::header::SignMode;
use sfs_core::crypto::Identity;
use sfs_core::Engine;

use crate::ring::Cursor;
use crate::ring_client::{EngineAccess, RingClient, STORE_ACCOUNT};
use crate::{
    batched, import_block_into, import_record_into, part_end, reconcile_writer_set, strain_wants, take_name_events,
    writer_set_key_epoch, EngineTransport, FragGeometry, Skipped, SyncError, SyncOutcome, SyncReport, Transport, Uuid,
    VersionVector, PART_RECORDS,
};

const ASK_STANDING: u8 = 1;
const ASK_UNITS: u8 = 2;
const ASK_WRITER_SET: u8 = 3;
const ASK_KEY_GRANT: u8 = 4;
const ASK_RECORDS: u8 = 5;
const ASK_BLOCKS: u8 = 6;

const OK: u8 = 0;
const FAILED: u8 = 1;

/// The answer of a replica that takes something from another one itself.  It
/// does not wait: the other one may be waiting for it.
pub const BUSY: [u8; 1] = [2];

/// Longest question: 256 units, or the blocks of one part (16384 of them).
pub const MAX_QUESTION: usize = 1 << 20;

/// Most blocks one question names.
const PART_BLOCKS: usize = 16 * 1024;
/// Content of the blocks one question names.
const PART_BYTES: u64 = 8 << 20;

type BlockKey = (Uuid, u32, u64);

// ── Standing ─────────────────────────────────────────────────────────────────

/// Where a replica stands at the ring of its channel.
///
/// It holds what the entries up to `cursor` carried, except for what
/// `f7_needed` stands for, and what the replicas of `base` held when it was
/// made.  Two replicas of one base at one ring therefore differ only in what the
/// ring still has for one of them, or in what one of them is about to post.
/// Without this, the replicas that met after a restart of the relay could agree
/// in two groups, and a change posted to the old ring would stay in one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Standing {
    /// The ring the cursor belongs to; `None` before the first read.
    pub ring_id: Option<[u8; 16]>,
    /// The number of the last entry processed.
    pub cursor: u64,
    /// What the replica held in common with others when it took this standing.
    pub base: [u8; 16],
    /// The ring did not bring everything ([`RingClient::f7_needed`]).
    pub f7_needed: bool,
}

/// Length of an encoded [`Standing`].
pub const STANDING_LEN: usize = 41;

impl Standing {
    /// `ring id 16 (0: none) | cursor u64 | base 16 | f7_needed u8`.
    pub fn encode(&self) -> [u8; STANDING_LEN] {
        let mut out = [0; STANDING_LEN];
        out[..16].copy_from_slice(&self.ring_id.unwrap_or([0; 16]));
        out[16..24].copy_from_slice(&self.cursor.to_le_bytes());
        out[24..40].copy_from_slice(&self.base);
        out[40] = u8::from(self.f7_needed);
        out
    }

    /// Read what [`Self::encode`] wrote.
    pub fn decode(bytes: &[u8]) -> Result<Standing, SyncError> {
        let mut c = Cursor::new(bytes, "standing of a replica");
        let ring_id = c.array::<16>("ring id")?;
        let cursor = c.u64("cursor")?;
        let base = c.array::<16>("base")?;
        let f7_needed = flag(&mut c, "F7 flag")?;
        c.finish()?;
        Ok(Standing { ring_id: (ring_id != [0; 16]).then_some(ring_id), cursor, base, f7_needed })
    }
}

fn flag(c: &mut Cursor<'_>, what: &str) -> Result<bool, SyncError> {
    match c.array::<1>(what)? {
        [0] => Ok(false),
        [1] => Ok(true),
        [b] => Err(SyncError::Io(format!("{what}: {b}, not 0 or 1"))),
    }
}

// ── The side that is asked ───────────────────────────────────────────────────

/// The answer of the replica with `engine` and `state` to `question`.
pub fn answer(engine: &mut Engine, state: &RingClient, question: &[u8]) -> Vec<u8> {
    let mut out = vec![OK];
    if let Err(e) = answer_into(engine, state, question, &mut out) {
        out.clear();
        out.push(FAILED);
        out.extend_from_slice(e.to_string().as_bytes());
    }
    out
}

fn answer_into(engine: &mut Engine, state: &RingClient, question: &[u8], out: &mut Vec<u8>) -> Result<(), SyncError> {
    let mut c = Cursor::new(question, "question of a replica");
    let [kind] = c.array::<1>("kind")?;
    match kind {
        ASK_STANDING => {
            c.finish()?;
            out.extend_from_slice(&state.standing().encode());
        }
        ASK_UNITS => {
            c.finish()?;
            let open: HashSet<Uuid> = state.open_units(engine)?.into_iter().collect();
            let units = EngineTransport::new(engine, STORE_ACCOUNT)?.list_units(STORE_ACCOUNT)?;
            push_len(out, units.len());
            for (uuid, vv) in units {
                out.extend_from_slice(&uuid);
                out.push(u8::from(!open.contains(&uuid)));
                out.extend_from_slice(&vv.to_bytes());
            }
        }
        ASK_WRITER_SET => {
            c.finish()?;
            out.extend(EngineTransport::new(engine, STORE_ACCOUNT)?.get_writer_set(STORE_ACCOUNT)?.into_iter().flatten());
        }
        ASK_KEY_GRANT => {
            let grantee = c.array::<32>("grantee")?;
            c.finish()?;
            let grant = EngineTransport::new(engine, STORE_ACCOUNT)?.get_key_grant(STORE_ACCOUNT, &grantee)?;
            out.extend(grant.into_iter().flatten());
        }
        ASK_RECORDS => {
            let uuids = (0..c.u32("count")?).map(|_| c.array::<16>("uuid")).collect::<Result<Vec<Uuid>, _>>()?;
            c.finish()?;
            let own = EngineTransport::new(engine, STORE_ACCOUNT)?;
            for uuid in uuids {
                let records = own.get_records(STORE_ACCOUNT, uuid)?;
                push_len(out, records.len());
                for record in records {
                    push_bytes(out, &record);
                }
            }
        }
        ASK_BLOCKS => {
            let keys = (0..c.u32("count")?)
                .map(|_| Ok((c.array::<16>("uuid")?, c.u32("fragment")?, c.u64("version")?)))
                .collect::<Result<Vec<BlockKey>, SyncError>>()?;
            c.finish()?;
            let own = EngineTransport::new(engine, STORE_ACCOUNT)?;
            for (uuid, frag, version) in keys {
                match own.get_block(STORE_ACCOUNT, uuid, frag, version) {
                    Ok(block) => {
                        out.push(1);
                        push_bytes(out, &block);
                    }
                    Err(SyncError::NotFound) => out.push(0),
                    Err(e) => return Err(e),
                }
            }
        }
        kind => return Err(SyncError::Io(format!("unknown question {kind}"))),
    }
    Ok(())
}

fn push_len(out: &mut Vec<u8>, len: usize) {
    out.extend_from_slice(&u32::try_from(len).expect("fewer than 2^32").to_le_bytes());
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    push_len(out, bytes.len());
    out.extend_from_slice(bytes);
}

// ── The side that asks ───────────────────────────────────────────────────────

/// A connection to another replica of the channel.
pub trait AskReplica {
    /// Send `question` and wait for the whole answer ([`answer`]).
    fn ask(&mut self, question: &[u8]) -> Result<Vec<u8>, SyncError>;
}

/// The content of the answer to `question`.
fn ask(partner: &mut dyn AskReplica, question: &[u8]) -> Result<Vec<u8>, SyncError> {
    let mut answer = partner.ask(question)?;
    match answer.first() {
        Some(&OK) => {
            answer.remove(0);
            Ok(answer)
        }
        Some(&FAILED) => Err(SyncError::Io(format!("the replica answers: {}", String::from_utf8_lossy(&answer[1..])))),
        _ if answer == BUSY => Err(SyncError::Io("the replica is catching up itself".into())),
        _ => Err(SyncError::Io("an answer without a status".into())),
    }
}

/// Where the replica stands.
pub fn standing_of(partner: &mut dyn AskReplica) -> Result<Standing, SyncError> {
    Standing::decode(&ask(partner, &[ASK_STANDING])?)
}

/// A unit another replica holds.
pub(crate) struct HeldUnit {
    pub(crate) uuid: Uuid,
    /// The join of its head and strains.
    pub(crate) vv: VersionVector,
    /// The ring carries this version, as far as that replica knows.
    pub(crate) posted: bool,
}

pub(crate) fn units_of(partner: &mut dyn AskReplica) -> Result<Vec<HeldUnit>, SyncError> {
    let answer = ask(partner, &[ASK_UNITS])?;
    let mut c = Cursor::new(&answer, "units of a replica");
    let units = (0..c.u32("count")?)
        .map(|_| {
            let uuid = c.array::<16>("uuid")?;
            let posted = flag(&mut c, "posted")?;
            Ok(HeldUnit { uuid, posted, vv: c.vv("version vector")? })
        })
        .collect::<Result<Vec<HeldUnit>, SyncError>>()?;
    c.finish()?;
    Ok(units)
}

fn records_of(partner: &mut dyn AskReplica, uuids: &[Uuid]) -> Result<Vec<(Uuid, Vec<u8>)>, SyncError> {
    let mut question = vec![ASK_RECORDS];
    push_len(&mut question, uuids.len());
    question.extend(uuids.iter().flatten());
    let answer = ask(partner, &question)?;
    let mut c = Cursor::new(&answer, "records of a replica");
    let mut records = Vec::new();
    for &uuid in uuids {
        for _ in 0..c.u32("count")? {
            records.push((uuid, c.lp("record")?.to_vec()));
        }
    }
    c.finish()?;
    Ok(records)
}

fn blocks_of(partner: &mut dyn AskReplica, keys: &[BlockKey]) -> Result<Vec<Option<Vec<u8>>>, SyncError> {
    let mut question = vec![ASK_BLOCKS];
    push_len(&mut question, keys.len());
    for (uuid, frag, version) in keys {
        question.extend_from_slice(uuid);
        question.extend_from_slice(&frag.to_le_bytes());
        question.extend_from_slice(&version.to_le_bytes());
    }
    let answer = ask(partner, &question)?;
    let mut c = Cursor::new(&answer, "blocks of a replica");
    let blocks = keys
        .iter()
        .map(|_| Ok(if flag(&mut c, "block")? { Some(c.lp("block")?.to_vec()) } else { None }))
        .collect::<Result<_, SyncError>>()?;
    c.finish()?;
    Ok(blocks)
}

/// A block a record names and this replica does not hold.
struct Want {
    key: BlockKey,
    geometry: FragGeometry,
    /// Of a removed unit: the other replica may have released it
    /// (`Engine::gc`).
    may_miss: bool,
}

/// What [`take_from`] did.
pub(crate) struct Taken {
    pub(crate) report: SyncReport,
    /// The epoch of the partner's Writer-Set, if it has one.
    pub(crate) ws_epoch: Option<u64>,
}

/// Take from `partner` what this replica lacks of the units in `held`: the
/// Writer-Set, the records, their blocks.
///
/// The engine is held for one step at a time ([`EngineAccess`]) and not while
/// the partner is asked: what is written here meanwhile stays, and a block it
/// made superfluous is not imported.
///
/// The report is that of a sync round ([`crate::SyncEngine::sync`]): what is left
/// out is in it and the rest goes on.  A key epoch this replica cannot follow ends
/// it early (`RekeyPending`, `Revoked`).
pub(crate) fn take_from<E: EngineAccess>(
    engine: &mut E,
    partner: &mut dyn AskReplica,
    held: &[HeldUnit],
    identity: Option<&Identity>,
) -> Result<Taken, SyncError> {
    let mut skipped: Vec<Skipped> = Vec::new();
    let (outcome, ws_epoch) = take_writer_set(engine, partner, identity)?;
    if matches!(outcome, SyncOutcome::RekeyPending | SyncOutcome::Revoked) {
        return Ok(Taken { report: SyncReport::early(outcome), ws_epoch });
    }

    let behind = {
        let mut engine = engine.engine();
        engine.ensure_parent_dirs().map_err(io)?;
        behind(&engine, held)?
    };
    for part in behind.chunks(PART_RECORDS) {
        let records = records_of(partner, part)?;
        batched(&mut engine.engine(), |engine| {
            for (uuid, record) in &records {
                import_record_into(engine, *uuid, record, &mut skipped)?;
            }
            Ok(())
        })?;
    }
    // Units that wait for their directory, and directory removals put off.
    engine.engine().finish_import_round().map_err(io)?;

    let wants = holes(&engine.engine(), held, &behind)?;
    let mut from = 0;
    while from < wants.len() {
        let rest = &wants[from..wants.len().min(from + PART_BLOCKS)];
        let part = &rest[..part_end(0, rest.len(), PART_BYTES, |i| rest[i].geometry.frag_len(rest[i].key.1).into())];
        from += part.len();
        let keys: Vec<BlockKey> = part.iter().map(|w| w.key).collect();
        let blocks = blocks_of(partner, &keys)?;
        batched(&mut engine.engine(), |engine| import_blocks(engine, part, blocks, &mut skipped))?;
    }

    let mut engine = engine.engine();
    engine.settle_commits().map_err(io)?;
    let name_events = take_name_events(&mut engine, &mut skipped);
    Ok(Taken { report: SyncReport { outcome, skipped, name_events }, ws_epoch })
}

fn io(e: sfs_core::Error) -> SyncError {
    SyncError::Io(e.to_string())
}

/// Adopts the partner's Writer-Set where it follows the one here, as the first half
/// of a sync round's reconciliation.  Returns its epoch as well.
fn take_writer_set<E: EngineAccess>(
    engine: &mut E,
    partner: &mut dyn AskReplica,
    identity: Option<&Identity>,
) -> Result<(SyncOutcome, Option<u64>), SyncError> {
    let (sign_mode, key_epoch) = {
        let engine = engine.engine();
        (engine.header().sign_mode, engine.header().key_epoch)
    };
    if sign_mode != SignMode::WriterSet {
        return Ok((SyncOutcome::Converged, None));
    }
    let blob = ask(partner, &[ASK_WRITER_SET])?;
    if blob.is_empty() {
        return Ok((SyncOutcome::Converged, None));
    }
    let epoch = crate::open_remote_writer_set(&blob)?.epoch;
    let grant = match identity {
        Some(id) if writer_set_key_epoch(&blob)? > key_epoch => {
            let grant = ask(partner, &[&[ASK_KEY_GRANT][..], &id.x25519_pubkey()].concat())?;
            (!grant.is_empty()).then_some(grant)
        }
        _ => None,
    };
    let outcome = reconcile_writer_set(&mut engine.engine(), blob, grant, identity)?;
    Ok((outcome, Some(epoch)))
}

/// The units of `held` this replica has in no version, or in one that does not
/// cover the partner's.
fn behind(engine: &Engine, held: &[HeldUnit]) -> Result<Vec<Uuid>, SyncError> {
    let own: HashMap<Uuid, VersionVector> =
        engine.sync_manifest().map_err(io)?.into_iter().map(|u| (u.uuid, u.vv)).collect();
    let mut out = Vec::new();
    for unit in held {
        let known = match own.get(&unit.uuid) {
            Some(vv) => vv.dominates(&unit.vv),
            // Without a name here (an open name conflict).
            None => engine.unit_vv(unit.uuid).map_err(io)?.is_some_and(|vv| vv.dominates(&unit.vv)),
        };
        if !known {
            out.push(unit.uuid);
        }
    }
    Ok(out)
}

/// The blocks missing here of the units in `held`; `taken` are those whose
/// records just came.  The others count as well: an earlier attempt may have
/// ended between a record and its blocks.
fn holes(engine: &Engine, held: &[HeldUnit], taken: &[Uuid]) -> Result<Vec<Want>, SyncError> {
    let taken: HashSet<Uuid> = taken.iter().copied().collect();
    let held: HashSet<Uuid> = held.iter().map(|u| u.uuid).collect();
    let mut units = engine.sync_manifest().map_err(io)?;
    // Units without a name take their blocks now as well.
    units.extend(engine.unnamed_sync_states().map_err(io)?);
    let mut wants = Vec::new();
    for unit in units.iter().filter(|u| held.contains(&u.uuid)) {
        let fresh = taken.contains(&unit.uuid);
        // The holes of a removed unit are what `Engine::gc` left.
        if unit.removed && !fresh {
            continue;
        }
        let geometry = FragGeometry::of_state(unit);
        for (frag, (&version, &here)) in (0u32..).zip(unit.frag_versions.iter().zip(&unit.present)) {
            if version != 0 && !here {
                wants.push(Want { key: (unit.uuid, frag, version), geometry, may_miss: unit.removed });
            }
        }
        if fresh {
            for want in strain_wants(engine, unit.uuid)?.into_iter().flatten() {
                let key = (unit.uuid, want.frag, want.version);
                wants.push(Want { key, geometry: want.geometry, may_miss: false });
            }
        }
    }
    Ok(wants)
}

/// Imports the `blocks` the partner answered for `part`, each only where a head
/// of the unit still names it and has none: a block without that would change
/// the unit (`EngineTransport::put_block`).
fn import_blocks(
    engine: &mut Engine,
    part: &[Want],
    blocks: Vec<Option<Vec<u8>>>,
    skipped: &mut Vec<Skipped>,
) -> Result<(), SyncError> {
    let key_epoch = engine.key_epoch();
    let mut open: HashSet<BlockKey> = HashSet::new();
    for uuid in part.iter().map(|w| w.key.0).collect::<HashSet<Uuid>>() {
        for head in engine.unit_strains_of(uuid).map_err(io)?.unwrap_or_default() {
            for (frag, (&version, &here)) in (0u32..).zip(head.frag_versions.iter().zip(&head.present)) {
                if version != 0 && !here {
                    open.insert((uuid, frag, version));
                }
            }
        }
    }
    for (want, block) in part.iter().zip(blocks) {
        let (uuid, frag, version) = want.key;
        // Two heads can name one block.
        if !open.remove(&want.key) {
            continue;
        }
        match block {
            Some(framed) => {
                let geometry = Some(want.geometry);
                import_block_into(engine, uuid, frag, version, &framed, geometry, key_epoch, false, skipped)?;
            }
            None if want.may_miss => {}
            None => skipped.push(Skipped::block_unavailable(uuid, frag, version)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_standing_is_read_strictly() {
        let standing = Standing { ring_id: Some([1; 16]), cursor: 7, base: [2; 16], f7_needed: true };
        let bytes = standing.encode();
        assert_eq!(Standing::decode(&bytes).unwrap(), standing);
        let none = Standing { ring_id: None, f7_needed: false, ..standing };
        assert_eq!(Standing::decode(&none.encode()).unwrap(), none);
        assert!(Standing::decode(&bytes[..40]).is_err(), "too short");
        assert!(Standing::decode(&[&bytes[..], &[0]].concat()).is_err(), "too long");
        let mut flag = bytes;
        flag[40] = 2;
        assert!(Standing::decode(&flag).is_err(), "a flag of 2");
    }

    /// Status byte, error text, busy.
    #[test]
    fn answers_carry_a_status() {
        struct Says(&'static [u8]);
        impl AskReplica for Says {
            fn ask(&mut self, _: &[u8]) -> Result<Vec<u8>, SyncError> {
                Ok(self.0.to_vec())
            }
        }
        assert_eq!(ask(&mut Says(&[0, 5]), &[]).unwrap(), [5]);
        let error = |bytes| ask(&mut Says(bytes), &[]).unwrap_err().to_string();
        assert!(error(b"\x01no").contains("no"));
        assert!(error(&BUSY).contains("catching up"));
        assert!(error(&[]).contains("status"));
        assert!(error(&[3]).contains("status"));
    }
}
