//! Taking in the record of another replica ([`Engine::import_record`]).
//!
//! The version vectors decide: a record this replica has seen changes nothing, a
//! later one replaces the head, and a concurrent one is merged with it fragment by
//! fragment, or becomes a strain next to it.
//!
//! [`Engine::import_record_streams`] goes through the steps: open and check
//! ([`Engine::open_incoming`]), then one of the ways a head comes about
//! ([`Engine::import_meta_only`], [`Engine::fast_forward`], [`Engine::auto_merge`],
//! [`Engine::strain_split`]), then the metadata ([`Engine::merge_head_meta`]).

use super::*;
use crate::crypto::integrity::{FragMac, HOLE_MAC};
use crate::unit::DbHead;

/// An incoming record, opened and checked ([`Engine::open_incoming`]).  Every
/// field comes from its signed part, but for the metadata in plaintext.
struct Incoming {
    uuid: Uuid,
    /// `None` for a directory or any other unit without content.
    content: Option<IncomingContent>,
    meta: Option<IncomingMeta>,
    /// The signed part as it is (either form, with its signature in a signed
    /// container): a record written from it keeps it, also an Altrecord in an
    /// Unsigned container.
    signed: Signed,
    db: Option<DbHead>,
}

impl Incoming {
    /// Whether the signed part has the v14 form (else it is an Altrecord's).
    fn v14(&self) -> bool {
        matches!(self.signed, Signed::V14 { .. })
    }
}

/// The Content stream of an incoming record.
struct IncomingContent {
    versions: Vec<crate::block::BlockVersion>,
    vv: VersionVector,
    fragsize_exp: u8,
    last_frag_length: u32,
    macs: Vec<FragMac>,
}

impl IncomingContent {
    /// Fragment `i` without its block, which `import_block` brings (it stamps
    /// the true source suite as well).  Its MAC is the author's in the v14 form,
    /// and the block is checked against it on arrival in every sign mode; an
    /// Altrecord has none (its blocks are read without a MAC).
    fn hole(&self, i: usize, v14: bool, suite: CipherSuiteId) -> FragEntry {
        let mut f = FragEntry::hole(suite);
        f.version = self.versions[i];
        f.mac = self.macs.get(i).copied().filter(|_| v14).unwrap_or(HOLE_MAC);
        f
    }
}

/// The head of the unit here before the import.
struct LocalHead {
    addr: BlockAddr,
    rec: UnitRecord,
}

impl LocalHead {
    fn content(&self) -> Option<&StreamMeta> {
        self.rec.streams[StreamKind::Content as usize].as_ref()
    }

    fn meta(&self) -> Option<&StreamMeta> {
        self.rec.streams[StreamKind::Meta as usize].as_ref()
    }

    fn is_alt(&self) -> bool {
        matches!(self.rec.signed, Signed::Alt { .. })
    }
}

/// How the head after the import came about ([`Engine::merge_head_meta`]).
#[derive(Clone, Copy, PartialEq)]
enum HeadOrigin {
    /// The incoming record with its author's signed part.
    Author,
    /// The incoming content, whose author has not seen the local metadata.
    /// `moved`: its version vector is not the one of the old head.
    FastForward { moved: bool },
    /// A merge of both contents, written here.
    Merged,
    /// The local head as it was; the incoming record is a strain next to it.
    Split,
}

/// Which side a fragment of a merge comes from.
#[derive(Clone, Copy, PartialEq)]
enum Win {
    /// Both sides name the same version.
    Same,
    /// The local one: its version vector has seen the incoming version.
    Local,
    /// The incoming one: its version vector has seen the local version.
    Incoming,
    /// Neither side has seen the version of the other.
    Conflict,
}

/// How two concurrent contents meet ([`classify`]).
struct FragMerge {
    wins: Vec<Win>,
    /// Whose length and fragment size hold (`true`: the local ones); `None` if
    /// that is a conflict.
    geometry_from_local: Option<bool>,
}

impl FragMerge {
    fn is_conflict(&self) -> bool {
        self.geometry_from_local.is_none() || self.wins.contains(&Win::Conflict)
    }
}

/// Classifies every fragment over the union of both lengths.
///
/// The classification must give the same merge on both replicas (each sees the
/// other as the incoming side).  Version 0 is a hole or a fragment past the end;
/// `has_seen_dot` counts it as seen by everyone, so a side with 0 always won when
/// it was local and always lost when it was the incoming one: after a truncate on
/// one side and a write on the other, the replicas merged to different bytes
/// without a conflict.  A side with 0 now wins only when its version vector has
/// seen the other side's version (it dropped that one); a side with a version the
/// other has not seen wins.
fn classify(local: Option<&StreamMeta>, local_vv: &VersionVector, inc: &IncomingContent) -> FragMerge {
    use crate::block::has_seen_dot;

    let l_versions: Vec<crate::block::BlockVersion> = local.map(|sm| sm.versions().collect()).unwrap_or_default();
    let (n_local, n_inc) = (l_versions.len(), inc.versions.len());
    let wins: Vec<Win> = (0..n_inc.max(n_local))
        .map(|f| {
            let l_dot = l_versions.get(f).copied().unwrap_or(0);
            let p_dot = inc.versions.get(f).copied().unwrap_or(0);
            if l_dot == p_dot {
                Win::Same
            } else if l_dot == 0 {
                if has_seen_dot(local_vv, p_dot) { Win::Local } else { Win::Incoming }
            } else if p_dot == 0 {
                if has_seen_dot(&inc.vv, l_dot) { Win::Incoming } else { Win::Local }
            } else if has_seen_dot(local_vv, p_dot) {
                Win::Local
            } else if has_seen_dot(&inc.vv, l_dot) {
                Win::Incoming
            } else {
                Win::Conflict
            }
        })
        .collect();

    // The length.  Equal geometry: nothing to decide.  Otherwise every fragment
    // from the last common index on must be won by one side (or be the same), and
    // that side's geometry holds; anything else (both sides changed the end, or
    // the sizes differ while those fragments are all the same) is a conflict.
    //
    // With another fragment size on each side the same index names other bytes:
    // one side must have won all.  Without a fragment that has a version on
    // either side, the length decides, and the larger fragment size holds on
    // both.  Before, the merge kept the local fragment size for fragments of the
    // other side: after a truncate to 0 here and a longer content there, no block
    // fitted.
    let one_side = |part: &[Win]| {
        match (part.contains(&Win::Local), part.contains(&Win::Incoming), part.contains(&Win::Conflict)) {
            (true, false, false) => Some(true),
            (false, true, false) => Some(false),
            _ => None,
        }
    };
    let l_last = local.map_or(0, |sm| sm.last_frag_length);
    let l_exp = local.map_or(inc.fragsize_exp, |sm| sm.fragsize_exp);
    let geometry_from_local = if l_exp != inc.fragsize_exp {
        let len = |n: usize, exp: u8, last: u32| match n {
            0 => 0,
            n => ((n as u64 - 1) << exp) + u64::from(last),
        };
        let same_len = len(n_local, l_exp, l_last) == len(n_inc, inc.fragsize_exp, inc.last_frag_length);
        if same_len && wins.iter().all(|w| *w == Win::Same) {
            Some(l_exp > inc.fragsize_exp)
        } else {
            one_side(&wins)
        }
    } else if n_local == n_inc && l_last == inc.last_frag_length {
        Some(true)
    } else {
        one_side(&wins[n_local.min(n_inc).saturating_sub(1)..])
    };
    FragMerge { wins, geometry_from_local }
}

/// A record of the incoming content `sm` with its author's signed part.
fn author_record(
    inc: &Incoming,
    sm: StreamMeta,
    meta: Option<StreamMeta>,
    local: Option<&LocalHead>,
    concurrent_strains: Vec<BlockAddr>,
    bind_import: &BindingImport,
) -> UnitRecord {
    UnitRecord {
        uuid: inc.uuid,
        streams: [Some(sm), meta],
        parent: local.map(|l| l.addr),
        concurrent_strains,
        signed: inc.signed.clone(),
        db: inc.db,
        superseded: Vec::new(),
        written: Written::default(),
        entries_changed: None,
        binding: bind_import.for_author_record(),
    }
}

impl Engine {
    pub(super) fn import_record_streams(&mut self, opaque: &[u8], bind_import: &mut BindingImport) -> Result<Uuid> {
        let inc = self.open_incoming(opaque, bind_import)?;
        let uuid = inc.uuid;

        // Names and catalog keys are decided after the streams
        // (`apply_incoming_binding`); before, a key bound to another unit was
        // refused here and a uuid under another key was moved to the incoming
        // key.
        let local = match self.cat_get_uuid(&uuid)? {
            Some(addr) => Some(LocalHead { addr, rec: self.read_record_at(addr)? }),
            None => None,
        };
        if let Some(l) = &local {
            bind_import.local_existed = true;
            bind_import.local_before = self.current_binding(&uuid, &l.rec)?;
            bind_import.local_stream_vv = l.content().or(l.meta()).map(|sm| sm.vv.clone()).unwrap_or_default();
        }
        let Some(content) = &inc.content else {
            self.import_meta_only(&inc, local.as_ref(), bind_import)?;
            return Ok(uuid);
        };

        // Three cases based on the VV relationship between the local head and
        // the incoming record:
        //
        //   1. The incoming one dominates — fast-forward: the peer is causally
        //      ahead and its record is taken as it is.  So is one with an equal
        //      VV (a repeated sync changes nothing), and any record of a unit
        //      that is unknown here.
        //   2. The local one dominates — nothing to do.  The names are the
        //      binding step's.
        //   3. Concurrent — per-fragment classification, then an auto-merge
        //      (no conflicting fragment) or a strain split.
        let local_vv = local.as_ref().and_then(LocalHead::content).map(|sm| sm.vv.clone()).unwrap_or_default();
        if local_vv.dominates(&content.vv) && local_vv != content.vv {
            return Ok(uuid);
        }

        // The author's Meta stream is taken as it is only when its VV has seen
        // the local one.  `write_meta` before v14 left the Content VV as it was,
        // so a fast-forward of the content may not have seen a local metadata
        // change made then; `merge_head_meta` merges the metadata of such a
        // head.  Without a Meta stream on either side the empty VVs are equal.
        //
        // A replica that cannot sign a record of its own (Signed without a
        // signing key, a WriterSet non-member) could not publish the merge and
        // could not write it: it takes the author's metadata as they are.
        // Before, `write_unit_record` refused the merge there and every sync
        // round ended.
        let local_meta_vv = local.as_ref().and_then(LocalHead::meta).map(|sm| sm.vv.clone()).unwrap_or_default();
        let meta_verbatim = !self.can_sign_fresh()
            || inc.meta.as_ref().map(|m| m.vv().clone()).unwrap_or_default().dominates(&local_meta_vv);
        // A fast-forward to an Altrecord that takes a fragment without a block
        // here cannot take the v14 form, so the merged metadata could not be
        // written into it; it would keep the author's.  Such an import is
        // classified as concurrent: the merge, which cannot name the MACs of the
        // author's new fragments, keeps both states as strains until a record
        // with the MACs arrives (as for a merge with an input in the old form).
        let ff_needs_block = {
            let local_sm = local.as_ref().and_then(LocalHead::content);
            content.versions.iter().enumerate().any(|(i, &version)| {
                version != 0
                    && !local_sm.and_then(|sm| sm.frags.get(i)).is_some_and(|e| e.version == version && !is_hole(e.loc))
            })
        };
        let meta_split = !meta_verbatim && !inc.v14() && ff_needs_block;

        // Strains a fast-forward took off the head: classified against the new
        // head below.
        let mut reclassify: Vec<BlockAddr> = Vec::new();
        let (addr, origin) = if !(local_vv.concurrent_with(&content.vv) || meta_split) {
            let (addr, strains) = self.fast_forward(&inc, content, local.as_ref(), bind_import)?;
            reclassify = strains;
            let origin = if meta_verbatim {
                HeadOrigin::Author
            } else {
                HeadOrigin::FastForward { moved: local_vv != content.vv }
            };
            (addr, origin)
        } else if let Some(addr) = self.auto_merge(&inc, content, local.as_ref(), &local_vv, bind_import)? {
            (addr, HeadOrigin::Merged)
        } else {
            (self.strain_split(&inc, content, local.as_ref(), bind_import)?, HeadOrigin::Split)
        };
        let addr = self.merge_head_meta(&inc, local.as_ref(), addr, origin)?;

        self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, addr)?;
        // The key → uuid binding is the binding step's.
        self.publish()?;
        let key = bind_import.key.clone();
        for strain_addr in reclassify {
            self.reclassify_strain(&key, uuid, strain_addr)?;
        }
        Ok(uuid)
    }

    /// Opens the envelope of a record, checks its signature and reads its signed
    /// part.  What the binding step needs goes into `bind_import`.
    ///
    /// The projection has the v14 layout, or a layout before v14 brought into
    /// its content ([`crate::alt::projection::to_v14`], which checks the old
    /// unsigned copies against the signed part).  An envelope of an earlier key
    /// epoch opens with the key ring (the unit is written under the current key),
    /// one of a later epoch or without a ring key is `Error::KeyUnavailable`.
    ///
    /// Everything that is wrong with the record itself is the sender's
    /// (`Error::RecordRejected`, SaaS peering, rule 5): it is left out and
    /// reported, and the sync round goes on.  Before, `Error::Integrity` ended
    /// the round.
    fn open_incoming(&mut self, opaque: &[u8], bind_import: &mut BindingImport) -> Result<Incoming> {
        let (uuid, _key_epoch, proj) = self.open_record_projection(opaque)?;
        bind_import.uuid = uuid;
        bind_import.key = proj.key.clone();
        let rejected = || Error::RecordRejected { uuid };
        self.check_record_signature(uuid, &proj.payload, proj.signature)?;

        let crate::unit::SignedPart {
            uuid: signed_uuid,
            streams: [content_part, meta_part],
            binding,
            db,
            signed,
        } = crate::unit::parse_signed_part(&proj.payload, proj.signature).map_err(|_| rejected())?;
        // The signed part names another unit than the envelope (tampered).
        if signed_uuid != uuid {
            return Err(rejected());
        }
        let content = match content_part {
            Some(c) => Some(IncomingContent {
                versions: c.versions,
                vv: VersionVector::from_bytes(&c.vv_bytes).map_err(|_| rejected())?,
                fragsize_exp: c.fragsize_exp,
                last_frag_length: c.last_frag_length,
                macs: c.macs,
            }),
            None => None,
        };

        // The metadata of the projection is the Meta stream the author signed:
        // presence, version, version vector and the geometry the stream gets
        // here.
        let meta = self.meta_from_signed(meta_part.as_ref(), proj.meta).map_err(|_| rejected())?;
        // The metadata must match the MAC its author signed: a key holder
        // without an accepted signature cannot swap it.  A signed part v14 names
        // one in every sign mode; an old one only when it carries MACs.
        if let (Some(s), Some(IncomingMeta::Data { plain, version, .. })) = (&meta_part, &meta) {
            let signed_mac = s.macs.first().copied().unwrap_or(HOLE_MAC);
            if matches!(signed, Signed::V14 { .. }) || signed_mac != HOLE_MAC {
                let got = self.mac_for(&uuid, StreamKind::Meta, 0, *version, plain)?;
                if !crate::crypto::integrity::mac_eq(&got, &signed_mac) {
                    return Err(rejected());
                }
            }
        }

        // The author's binding is the signed one (a v14 record names it; an old
        // signed part may).  Without one the binding step derives one name from
        // the key.
        bind_import.author = binding;
        bind_import.carried_sig = proj.signature;
        bind_import.carried_payload = Some(proj.payload);
        bind_import.incoming_stream_vv = match (&content, &meta) {
            (Some(c), _) => c.vv.clone(),
            (None, Some(m)) => m.vv().clone(),
            (None, None) => VersionVector::default(),
        };
        Ok(Incoming { uuid, content, meta, signed, db })
    }

    /// The signature of an incoming record, by sign mode (fail-closed).
    ///
    /// WriterSet: the signing member is looked up in `writers ∪ removed` and
    /// `WriterSet::accepts` decides (the single rule).  Signed: the container's
    /// writer key (invariants S3).  Unsigned: no signature.  What is signed names
    /// the container (`signed_message`): a record of another container of the same
    /// writer does not verify.  A signature where the sign mode has none, or none
    /// where it needs one, is refused as well.
    fn check_record_signature(&self, uuid: Uuid, payload: &[u8], signature: Option<[u8; 64]>) -> Result<()> {
        use crate::container::header::SignMode;
        let container = self.key_ring.container_id();
        let accepted = match (self.header.sign_mode, signature) {
            (SignMode::Unsigned, None) => true,
            (SignMode::Unsigned, Some(_)) | (_, None) => false,
            (SignMode::Signed, Some(sig)) => {
                crate::crypto::verify(&self.header.writer_pubkey, &signed_message(payload, container), &sig)
            }
            (SignMode::WriterSet, Some(sig)) => {
                let ws = self.writer_set.as_ref().ok_or_else(|| {
                    Error::Integrity(
                        "import_record: WriterSet container has no loaded writer set; reopen the container".into(),
                    )
                })?;
                // A signed part that does not parse (`Signed::from_payload`) is
                // the sender's.
                writerset_accepting_member(ws, payload, container, &sig).is_ok_and(|member| member.is_some())
            }
        };
        if accepted { Ok(()) } else { Err(Error::RecordRejected { uuid }) }
    }

    /// Takes in a unit without a Content stream (a directory or any meta-only
    /// unit) as a meta-only record.  On the content path it would get a bogus
    /// empty Content stream.
    ///
    /// Last-writer-wins on the meta VV, concurrent edits by the larger dot
    /// ([`meta_merge`]).  A newer record is taken as it is, with its author's
    /// signed part (it covers the Meta stream), in every sign mode.  A concurrent
    /// edit gets the join, signed here as the content auto-merge is: without the
    /// join a replica would drop its own dot and reuse it in its next change.
    ///
    /// A replica that cannot sign a record of its own (Signed without a signing
    /// key, a WriterSet non-member) cannot write the join: it takes the record of
    /// the side that wins as its author signed it, until a writer's join arrives
    /// (before, the refused join ended every sync round).
    fn import_meta_only(&mut self, inc: &Incoming, local: Option<&LocalHead>, bind_import: &BindingImport) -> Result<()> {
        let uuid = inc.uuid;
        // Neither a Content nor a Meta stream: nothing to import, the sender's
        // record is damaged (rule 5).
        let meta = inc.meta.as_ref().ok_or(Error::RecordRejected { uuid })?;
        let local_meta = local.and_then(LocalHead::meta);
        let local_meta_vv = local_meta.map(|sm| sm.vv.clone()).unwrap_or_default();

        let as_author = MetaMerge::TakeIncoming(meta.vv().clone());
        let decision = match meta_merge(&local_meta_vv, meta.vv()) {
            // A unit unknown here is taken whatever its VV is: that of a
            // directory without metadata is empty (`mkdir`).
            _ if local.is_none() => MetaMerge::TakeIncoming(meta.vv().clone()),
            MetaMerge::TakeIncoming(_) if !self.can_sign_fresh() => MetaMerge::TakeIncoming(meta.vv().clone()),
            MetaMerge::KeepLocalUnder(_) if !self.can_sign_fresh() => MetaMerge::KeepLocal,
            other => other,
        };
        let verbatim = decision == as_author;
        let merged = match decision {
            MetaMerge::KeepLocal => None,
            MetaMerge::TakeIncoming(_) if verbatim => self.author_meta(uuid, inc.v14(), Some(meta))?,
            MetaMerge::TakeIncoming(vv) => Some(self.stage_incoming_meta(uuid, meta, vv)?),
            MetaMerge::KeepLocalUnder(vv) => match local_meta.cloned() {
                Some(mut sm) => {
                    // The join is written in the v14 form: the local metadata of
                    // an Altrecord gets its MAC.
                    if local.is_some_and(LocalHead::is_alt) {
                        self.stamp_meta_mac(&uuid, &mut sm)?;
                    }
                    sm.vv = vv;
                    Some(sm)
                }
                None => None,
            },
        };
        if let Some(sm) = merged {
            let (signed, db, binding, intent) = if verbatim {
                (inc.signed.clone(), inc.db, bind_import.for_author_record(), RecordSignIntent::Preserve)
            } else {
                (self.unsigned_v14(), local.and_then(|l| l.rec.db), bind_import.for_local_record(), RecordSignIntent::Fresh)
            };
            let rec = UnitRecord {
                uuid,
                streams: [None, Some(sm)],
                parent: local.map(|l| l.addr),
                concurrent_strains: Vec::new(),
                signed,
                db,
                superseded: Vec::new(),
                written: Written::default(),
                entries_changed: local.and_then(|l| l.rec.entries_changed),
                binding,
            };
            let addr = self.write_record(&rec, intent)?;
            self.id_catalog.put_uuid(&mut self.backend, &mut self.alloc, &uuid, addr)?;
        }
        // The key → uuid binding is the binding step's.
        self.publish()
    }

    /// Replaces the head by the incoming record, with the author's signed part.
    /// Returns the new record and the strains taken off the old head, to be
    /// classified against the new one.
    fn fast_forward(
        &mut self,
        inc: &Incoming,
        content: &IncomingContent,
        local: Option<&LocalHead>,
        bind_import: &BindingImport,
    ) -> Result<(BlockAddr, Vec<BlockAddr>)> {
        let uuid = inc.uuid;
        let local_sm = local.and_then(LocalHead::content);

        // A kept block keeps its location, suite and tag (without this a
        // preserved old-suite block would be mislabeled as the current suite);
        // every other fragment is a hole under the current suite.  The MACs are
        // the author's.
        let frags: Vec<FragEntry> = (0..content.versions.len())
            .map(|i| {
                let hole = content.hole(i, inc.v14(), self.header.content_cipher);
                match local_sm.and_then(|sm| sm.frags.get(i)).filter(|e| e.version == hole.version && !is_hole(e.loc)) {
                    Some(kept) => FragEntry { mac: hole.mac, ..kept.clone() },
                    None => hole,
                }
            })
            .collect();
        let pins = self.carry_pins_to(&uuid, local_sm, &content.versions)?;
        let sm = StreamMeta {
            frags,
            vv: content.vv.clone(),
            fragsize_exp: content.fragsize_exp,
            last_frag_length: content.last_frag_length,
            pins,
        };

        // An import whose VV dominates a strain is a resolving update: the strain
        // is dropped.  A kept strain was concurrent with the old head; the new
        // head is another state, and the strain may merge with it.  It is imported
        // again against the new head after this record is written, as if it arrived
        // now (`reclassify_strain`).  Before it stayed a strain: a replica that got
        // the two records in the other order merged them, this one kept the
        // conflict, and since the join of its heads equalled the merge no sync ever
        // changed it (seed 6 of the engine-peer model).
        let mut strains = self.strains_beyond(local, &content.vv)?;
        let mut reclassify = Vec::new();
        if local_sm.map(|sm| sm.vv.clone()).unwrap_or_default() != content.vv {
            reclassify = std::mem::take(&mut strains);
        }

        // The carried signed part covers both streams: the record takes the
        // author's Meta stream as it is (before, it was left out, the signature
        // did not verify and every import of a file with metadata failed in
        // Signed/WriterSet mode).  In every sign mode: in an Unsigned container an
        // Altrecord keeps its form (G3).  `write_meta` in v14 bumps the Content VV
        // too, so the author has seen every local metadata change made in v14; one
        // made before v14 the author's Meta VV may not have seen: then the record
        // is written as the author's and `merge_head_meta` merges the metadata into
        // a v14 record of this replica.
        //
        // Written with `Preserve`: `record_signer` returns the original author
        // cross-replica.  In Unsigned mode the signed part is carried without a
        // signature.  The NoSQL head is the author's as well (C-12: an old
        // projection of an Unsigned container carries none; its signed part is
        // built with the local one, `alt::projection::to_v14`).
        let meta = self.author_meta(uuid, inc.v14(), inc.meta.as_ref())?;
        let rec = author_record(inc, sm, meta, local, strains, bind_import);
        Ok((self.write_record(&rec, RecordSignIntent::Preserve)?, reclassify))
    }

    /// Merges two concurrent contents into one head, written here.  `None` if
    /// they conflict, or this replica cannot write the merge.
    ///
    /// Each fragment keeps the MAC of the side whose version it takes; the
    /// incoming ones are the author's signed ones.  The merge is a v14 record:
    /// a local Altrecord's fragments get the MACs of their blocks, read once.  A
    /// merge that cannot name the MAC of every fragment it takes (the incoming
    /// record in the old form, or unsigned, carries none; a local Altrecord's
    /// fragment has no block yet) is not written: the replica keeps both states as
    /// strains, as for a conflict, until a record with the MACs arrives.
    ///
    /// The same for a replica that cannot sign a record of its own (Signed
    /// without a signing key, a WriterSet non-member): the merge is a new state
    /// and needs a signature.  The replica keeps both authors' records until one
    /// of a writer that has merged them arrives, and drops the strain then.
    /// Before the refused merge ended this and every later sync round of a reader
    /// once two writers had changed a unit concurrently.
    fn auto_merge(
        &mut self,
        inc: &Incoming,
        content: &IncomingContent,
        local: Option<&LocalHead>,
        local_vv: &VersionVector,
        bind_import: &BindingImport,
    ) -> Result<Option<BlockAddr>> {
        let uuid = inc.uuid;
        let local_sm = local.and_then(LocalHead::content);
        let local_alt = local.is_some_and(LocalHead::is_alt);
        let merge = classify(local_sm, local_vv, content);
        if merge.is_conflict() {
            return Ok(None);
        }

        let suite = self.header.content_cipher;
        let local_macs: Vec<Option<FragMac>> = match local_sm {
            Some(sm) if local_alt => self.content_block_macs(&uuid, sm)?,
            Some(sm) => sm.frags.iter().map(|f| Some(f.mac)).collect(),
            None => Vec::new(),
        };
        // Without a conflict one side's geometry holds.
        let from_local = merge.geometry_from_local == Some(true);
        let n_local = local_sm.map_or(0, |sm| sm.frags.len());
        let n = if from_local { n_local } else { content.versions.len() };
        let frags: Vec<FragEntry> = merge
            .wins
            .iter()
            .enumerate()
            .take(n)
            .map(|(f, &win)| {
                let incoming_mac = content.macs.get(f).copied().unwrap_or(HOLE_MAC);
                if win == Win::Incoming {
                    // The block is pulled later.
                    let mut e = FragEntry::hole(suite);
                    e.version = content.versions.get(f).copied().unwrap_or(0);
                    e.mac = incoming_mac;
                    return e;
                }
                // A kept local block keeps its location, suite and tag.
                let mut e = local_sm.and_then(|sm| sm.frags.get(f)).cloned().unwrap_or_else(|| FragEntry::hole(suite));
                e.mac = local_macs.get(f).copied().flatten().unwrap_or(HOLE_MAC);
                if win == Win::Same && e.version != 0 && e.mac == HOLE_MAC {
                    e.mac = incoming_mac;
                }
                e
            })
            .collect();
        if frags.iter().any(|e| e.version != 0 && e.mac == HOLE_MAC) || !self.can_sign_fresh() {
            return Ok(None);
        }
        let versions: Vec<crate::block::BlockVersion> = frags.iter().map(|f| f.version).collect();
        let local_geometry = local_sm.map_or((0, content.fragsize_exp), |sm| (sm.last_frag_length, sm.fragsize_exp));
        let incoming_geometry = (content.last_frag_length, content.fragsize_exp);
        let geometry = if from_local { local_geometry } else { incoming_geometry };

        // The VV is the join of both.  When the merged fragment list (with its
        // geometry) differs from both inputs, the merge is a new state: it gets a
        // local dot so the transport, which reports the join as `have`, pushes it.
        // Before, the merge record had no dot of its own and never reached the
        // other replica; a later conflict was decided against different states on
        // the two sides (zz_syncconv seeds 33 and 38).  A merge equal to one input
        // (on both sides after a mutual merge) takes the join only, so mutual
        // merging ends after one round.
        //
        // A merge with an input in the old form (`Signed::Alt`) always gets a dot
        // of its own.  A replica that holds the local Altrecord without one of its
        // blocks cannot name that MAC and splits instead; it catches up only by a
        // fast-forward to this merge, and the transport pushes a merge only when
        // its version vector has a dot beyond the join it reports as `have`.  Cost
        // when not needed: one more merge point, possibly one more merge round of
        // two v14 merges.
        let is_local = geometry == local_geometry
            && versions.iter().copied().eq(local_sm.into_iter().flat_map(|sm| sm.versions()));
        let is_incoming = geometry == incoming_geometry && versions == content.versions;
        let mut vv = local_vv.join(&content.vv);
        if (!is_local && !is_incoming) || local_alt || !inc.v14() {
            vv.bump(self.local_alias)?;
        }

        // A strain the merge does not dominate stays concurrent with it.
        let concurrent_strains = self.strains_beyond(local, &vv)?;
        let pins = self.carry_pins_to(&uuid, local_sm, &versions)?;
        let (last_frag_length, fragsize_exp) = geometry;
        let rec = UnitRecord {
            uuid,
            // The metadata follows in `merge_head_meta`.
            streams: [Some(StreamMeta { frags, vv, fragsize_exp, last_frag_length, pins }), None],
            parent: local.map(|l| l.addr),
            concurrent_strains,
            signed: self.unsigned_v14(),
            // C-12: a merge of two changes of a KV record stays a KV record.
            // Both sides carry the head it was created with.
            db: local.and_then(|l| l.rec.db).or(inc.db),
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            binding: bind_import.for_local_record(),
        };
        Ok(Some(self.write_record(&rec, RecordSignIntent::Fresh)?))
    }

    /// Keeps the local head and records the incoming one as a strain next to it.
    /// Returns the head, written again with its new list of strains.
    ///
    /// A strain the incoming record strictly dominates is an older state of the
    /// same side (its writer wrote again, or a resolution followed) and is
    /// replaced.  When the head or a strain equals or dominates the incoming
    /// record, that one is stale and nothing is added.  Comparing for equality only
    /// kept every intermediate state of the other side as a strain, so the replicas
    /// ended with different strain sets.
    fn strain_split(
        &mut self,
        inc: &Incoming,
        content: &IncomingContent,
        local: Option<&LocalHead>,
        bind_import: &BindingImport,
    ) -> Result<BlockAddr> {
        let local = local
            .ok_or_else(|| Error::Integrity("import_record strain-split: no existing head for primary".into()))?;
        let mut stale = local.content().map(|sm| sm.vv.clone()).unwrap_or_default() == content.vv;
        let mut strains: Vec<BlockAddr> = Vec::with_capacity(local.rec.concurrent_strains.len() + 1);
        for &addr in &local.rec.concurrent_strains {
            let strain_vv = self.content_vv_at(addr)?;
            if strain_vv.dominates(&content.vv) {
                stale = true;
            }
            if stale || !content.vv.dominates(&strain_vv) {
                strains.push(addr);
            }
        }
        if stale {
            strains = local.rec.concurrent_strains.clone();
        } else {
            let sm = StreamMeta {
                frags: (0..content.versions.len())
                    .map(|i| content.hole(i, inc.v14(), self.header.content_cipher))
                    .collect(),
                vv: content.vv.clone(),
                fragsize_exp: content.fragsize_exp,
                last_frag_length: content.last_frag_length,
                pins: Vec::new(),
            };
            // The strain carries the peer's authored content as it is: written
            // with `Preserve` and attributed to the original author.
            let meta = self.author_meta(inc.uuid, inc.v14(), inc.meta.as_ref())?;
            let strain = author_record(inc, sm, meta, Some(local), Vec::new(), bind_import);
            strains.push(self.write_record(&strain, RecordSignIntent::Preserve)?);
        }

        // The head keeps its author's signature: this rewrite changes only
        // `concurrent_strains`, a replica-local pointer set that is not signed.
        // The signed fields are byte-identical, so `record_signer` keeps
        // attributing the head to its author instead of the local importer.
        let mut head = local.rec.clone();
        head.concurrent_strains = strains;
        self.write_record(&head, RecordSignIntent::Preserve)
    }

    /// Merges the metadata into the head at `addr`, which the import has just
    /// written: a content-bearing unit may also carry a Meta stream (chmod,
    /// xattr), last-writer-wins on its VV ([`meta_merge`], D-4b).  Returns the
    /// address of the head, a new one if its metadata changed.
    ///
    /// A head with its author's signed part ([`HeadOrigin::Author`]) has the
    /// author's streams and is not touched.  Any other head gets the merge; when
    /// its metadata changes it is written as a v14 record (`Fresh`, signed in
    /// Signed/WriterSet mode).
    ///
    /// The local metadata is that of the head before the import: the merge writes
    /// the new one without a Meta stream.  Before it was taken from the new head:
    /// it was always absent, the incoming meta always won (concurrent edits
    /// swapped, a local change older than nothing was lost), and a projection
    /// without meta dropped the local one.
    ///
    /// After a strain split the strain record carries the author's Meta stream in
    /// every sign mode (the projection carries the metadata with the signed part);
    /// before v14 an Unsigned container left it out of the strain.  A replica that
    /// cannot sign a record of its own leaves the local head then as its author
    /// signed it: the incoming metadata is in the strain.
    fn merge_head_meta(
        &mut self,
        inc: &Incoming,
        local: Option<&LocalHead>,
        addr: BlockAddr,
        origin: HeadOrigin,
    ) -> Result<BlockAddr> {
        if origin == HeadOrigin::Author || (origin == HeadOrigin::Split && !self.can_sign_fresh()) {
            return Ok(addr);
        }
        let uuid = inc.uuid;
        let local_meta = local.and_then(LocalHead::meta);
        let local_meta_vv = local_meta.map(|sm| sm.vv.clone()).unwrap_or_default();
        // `incoming_state`: the head is now the incoming record as it is (a
        // fast-forward that takes the incoming metadata too).
        let mut incoming_state = false;
        let mut target = match &inc.meta {
            None => local_meta.cloned(),
            Some(m) => match meta_merge(&local_meta_vv, m.vv()) {
                MetaMerge::KeepLocal => local_meta.cloned(),
                MetaMerge::TakeIncoming(vv) => {
                    incoming_state = matches!(origin, HeadOrigin::FastForward { .. }) && vv == *m.vv();
                    Some(self.stage_incoming_meta(uuid, m, vv)?)
                }
                MetaMerge::KeepLocalUnder(vv) => local_meta.cloned().map(|sm| StreamMeta { vv, ..sm }),
            },
        };

        // A head whose metadata changed here and that is not the incoming record
        // is a state no replica had: it gets a dot of its own, as the auto-merge
        // does.  Without it the head kept the VV of an older record of the same
        // lineage, and importing that record again (equal VV, a fast-forward)
        // brought the old metadata back; in Signed mode it was taken as it is.  A
        // fast-forward that keeps local metadata its author has not seen is such a
        // state too, also with the local metadata as they were: without the dot its
        // Content VV would equal the author's, and the sync, which compares that
        // VV, would never carry the metadata to the author.
        let state = |sm: Option<&StreamMeta>| sm.map(|sm| (sm.versions().collect::<Vec<_>>(), sm.vv.clone()));
        let own_dot = !incoming_state
            && (origin == HeadOrigin::FastForward { moved: true } || state(target.as_ref()) != state(local_meta));
        let head = self.read_record_at(addr)?;
        // An Altrecord with a Content fragment whose block has not arrived cannot
        // take the v14 form here: it stays as it is, and the round goes on.  After
        // a strain split the incoming metadata is in the strain, as for a merge
        // without the MACs; otherwise this import does not apply it to the head.
        let alt_pending = matches!(head.signed, Signed::Alt { .. })
            && head.streams[StreamKind::Content as usize].as_ref().is_some_and(has_pending_block);
        if alt_pending || (head.streams[StreamKind::Meta as usize] == target && !own_dot) {
            return Ok(addr);
        }

        // The rewrite is a v14 record: a local Altrecord kept by a strain split
        // takes the v14 form, and the local metadata of an Altrecord gets its MAC
        // (the incoming one is stamped by `stage_meta_from_import`).
        let mut rec = self.head_for_write(head, true)?;
        if let Some(sm) = target.as_mut() {
            if local.is_some_and(LocalHead::is_alt) && local_meta.is_some_and(|l| l.frags == sm.frags) {
                self.stamp_meta_mac(&uuid, sm)?;
            }
        }
        rec.streams[StreamKind::Meta as usize] = target;
        if own_dot {
            if let Some(sm) = rec.streams[StreamKind::Content as usize].as_mut() {
                sm.vv.bump(self.local_alias)?;
            }
        }
        self.write_record(&rec, RecordSignIntent::Fresh)
    }

    /// The strains of the local head that `vv` does not strictly dominate.
    ///
    /// A strain that does not read fails the import: before, it was dropped like a
    /// dominated one and the conflict it held was lost.
    fn strains_beyond(&self, local: Option<&LocalHead>, vv: &VersionVector) -> Result<Vec<BlockAddr>> {
        let mut kept = Vec::new();
        for &addr in local.map_or(&[][..], |l| &l.rec.concurrent_strains) {
            let strain_vv = self.content_vv_at(addr)?;
            if !vv.dominates(&strain_vv) || *vv == strain_vv {
                kept.push(addr);
            }
        }
        Ok(kept)
    }

    /// The version vector of the content of the record at `addr`.
    fn content_vv_at(&self, addr: BlockAddr) -> Result<VersionVector> {
        let [content, _] = self.read_record_at(addr)?.streams;
        Ok(content.map(|sm| sm.vv).unwrap_or_default())
    }

    /// The signed part of a record this replica writes itself, not signed yet.
    fn unsigned_v14(&self) -> Signed {
        Signed::V14 { write_epoch: self.header.key_epoch, signature: None }
    }

    /// Import the strain record at `strain_addr`, which a fast-forward took
    /// off the head, against the new head: it merges, splits again, or is
    /// dominated, as when it arrives from a peer.  The import leaves the
    /// strain's fragments as holes (to be pulled); the blocks are here, so they
    /// are copied from the old record to every head that now names them.
    fn reclassify_strain(&mut self, key: &[u8], uuid: Uuid, strain_addr: BlockAddr) -> Result<()> {
        let strain = self.read_record_at(strain_addr)?;
        let projection = self.project_record(key, uuid, &strain)?;
        // Streams only: the strain's names are not a change that arrives.
        self.import_record_streams(&projection, &mut BindingImport::default())?;
        let Some(sm) = strain.streams[StreamKind::Content as usize].as_ref() else {
            return Ok(());
        };
        let n = sm.frags.len();
        // Only the record's own blocks: its parent is the primary's head at the
        // time of the split, whose blocks a later write may have overwritten
        // in place (D-17), so the chain below it is no source.
        for f in 0..n {
            let version = sm.frags[f].version;
            let loc = sm.frags[f].loc;
            if version == 0 || is_hole(loc) || !self.head_needs_block(key, f, version)? {
                continue;
            }
            // The whole sealed form, as the sync carries it: the tag kept in
            // the record goes back on.
            let mut ciphertext = vec![0u8; loc.len as usize];
            self.backend.read_at(loc.addr, &mut ciphertext)?;
            crate::crypto::tag::attach(&mut ciphertext, &sm.frags[f].tag);
            let frag_len = if f == n - 1 { sm.last_frag_length } else { 1u32 << sm.fragsize_exp };
            self.import_block_unguarded(uuid, f as u32, version, &ciphertext, frag_len, sm.frags[f].suite)?;
        }
        Ok(())
    }

    /// Whether a head of the unit at `key` (the primary or a strain) names
    /// `version` at fragment `frag` and has no block there.
    fn head_needs_block(&self, key: &[u8], frag: usize, version: crate::block::BlockVersion) -> Result<bool> {
        Ok(self
            .unit_strains(key)?
            .iter()
            .any(|s| s.frag_versions.get(frag) == Some(&version) && !s.present.get(frag).copied().unwrap_or(false)))
    }
}
