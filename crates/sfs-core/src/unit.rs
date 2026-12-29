//! Unit record (format v14) and the two independent versioned streams of a
//! unit.
//!
//! # Design overview
//!
//! A **Unit** is the fundamental named entity in sfs: a file, directory, or
//! other object identified by a 128-bit UUID.  Every unit owns up to **two
//! independent streams**:
//!
//! - Stream 0 — `Content`  (file data)
//! - Stream 1 — `Meta`     (metadata / extended attributes)
//!
//! Any combination of the two streams may be present:
//! - Content-only — regular file with no extended metadata stream
//! - Meta-only    — directory (D-13) or other meta-only object
//! - Both         — full unit
//!
//! Each stream is described by a [`StreamMeta`]: one [`FragEntry`] per
//! fragment, a version vector, the fragment geometry and per-commit pin
//! bitmaps.
//!
//! # Signed part and local part
//!
//! A record has a signed part in one of two forms ([`Signed`]):
//!
//! - **v14 form** ([`Signed::V14`]): a fixed layout without optional tails,
//!   computed from the record's fields ([`UnitRecord::signing_payload`]):
//!   unit id, per present stream the geometry, the version vector and per
//!   fragment its version and MAC, then the binding, the NoSQL head and the
//!   key epoch of the write.
//! - **old form** ([`Signed::Alt`], Altrecord): the signed payload of the
//!   record before v14 ([`crate::alt::record::signing_payload`]), carried
//!   unchanged with its signature.  Its fragments have no MAC
//!   ([`FragEntry::mac`] is [`HOLE_MAC`] and is never read) and it has no
//!   binding (names come from the catalog).
//!
//! The local part is never signed: per fragment its location, suite and tag,
//! the predecessor (`parent`), the concurrent strains, the merge edges
//! (`superseded`), the pins, when the entries of a directory changed here
//! (`entries_changed`) and when the record was written (`written`).
//!
//! The Meta stream never uses the content suite: its fragments carry the
//! metadata suite ([`CIPHER_AES256_GCM`] when Meta blocks are sealed, else
//! NONE) with an empty tag, in records before v14 ([`AltSuites`]) and in
//! records written in v14.
//!
//! # Record layout v14
//!
//! Lengths are those of [`UnitRecord::encode`]; all integers are
//! little-endian.  "Signed" says whether the field is part of the bytes the
//! signature covers (form 1: the table of the next section; form 2: the old
//! payload, which holds the same versions, version vectors, geometry and
//! NoSQL head).
//!
//! | Field | Length | Signed |
//! |---|---|---|
//! | `RECORD_MAGIC` (`b"sfsu\x00r2\x00"`) | 8 | no |
//! | form (1 = v14 signed part, 2 = old signed part) | 1 | no |
//! | uuid | 16 | yes |
//! | stream_flags (bit 0 Content, bit 1 Meta, others 0) | 1 | yes |
//! | per present stream, Content then Meta: |  |  |
//! | - fragsize_exp (Content: 12..=25) | 1 | yes |
//! | - last_frag_length | 4 | yes |
//! | - vv_len, then vv ([`VersionVector::to_bytes`]) | 4 + vv_len | yes |
//! | - frag_count | 4 | yes (form 1: as part of the fragment list) |
//! | - per fragment: version | 8 | yes |
//! | - per fragment: mac (form 1 only; [`HOLE_MAC`] exactly for version 0) | 32 | yes |
//! | - per fragment: addr | 8 | no |
//! | - per fragment: len | 4 | no |
//! | - per fragment: suite (a known suite) | 2 | no |
//! | - per fragment: tag_len (== [`record_tag_len`]; 0 without a block) | 1 | no |
//! | - per fragment: tag | tag_len | no |
//! | - pins_count | 4 | no |
//! | - per pin: commit | 16 | no |
//! | - per pin: bits_len, then bits | 4 + bits_len | no |
//! | binding_flag (form 2: 0) | 1 | yes |
//! | binding ([`Binding::encode_into`]), if flag is 1 | variable | yes |
//! | db_flag | 1 | yes |
//! | db head (store 16, pk 16, kind 1), if flag is 1 | 33 | yes |
//! | form 1: write_epoch | 8 | yes |
//! | form 2: payload_len | 4 | no |
//! | form 2: payload (the old signed part) | payload_len | yes (it is the signed part) |
//! | sig_flag | 1 | no |
//! | signature, if flag is 1 | 64 | no |
//! | parent_flag | 1 | no |
//! | parent, if flag is 1 | 8 | no |
//! | strains_count, then strains (u64 each) | 4 + 8 n | no |
//! | superseded_count, then superseded (u64 each) | 4 + 8 n | no |
//! | entries_changed_flag | 1 | no |
//! | entries_changed (seconds i64, nanoseconds u32), if flag is 1 | 12 | no |
//! | written (`commit` u64, `number` u32) | 12 | no |
//! | crc32 (crc32fast over all bytes before it) | 4 | no |
//!
//! "Signed" in form 2 (old signed part) holds only for what the old payload
//! covers, and as the payload is one opaque field, not per byte: `uuid`,
//! `stream_flags`, `frag_count`, `binding_flag` and `db_flag` are not signed
//! bytes of the record there; the payload carries its own uuid, streams,
//! versions and NoSQL head, [`UnitRecord::decode`] checks the record's values
//! against it, and `binding_flag` is 0 (names come from the catalog).
//!
//! Every field is present in every record; nothing follows the last one.  In
//! form 2 the versions, version vectors, geometry and NoSQL head equal those
//! in the old payload; [`UnitRecord::decode`] checks it.
//!
//! # Signed part v14
//!
//! Computed by [`UnitRecord::signing_payload`]; it is not stored (form 1) but
//! rebuilt from the record's fields.
//!
//! | Field | Length | Signed |
//! |---|---|---|
//! | domain `b"sfsu-v14-sig"` | 12 | yes |
//! | uuid | 16 | yes |
//! | stream_flags | 1 | yes |
//! | per present stream: fragsize_exp | 1 | yes |
//! | per present stream: last_frag_length | 4 | yes |
//! | per present stream: vv_len, then vv | 4 + vv_len | yes |
//! | per present stream: frag_count | 4 | yes |
//! | per present stream, per fragment: version | 8 | yes |
//! | per present stream, per fragment: mac | 32 | yes |
//! | binding_flag, then binding if 1 | 1 + variable | yes |
//! | db_flag, then db head (33) if 1 | 1 + 0 or 33 | yes |
//! | write_epoch | 8 | yes |
//!
//! The signature covers these bytes and the 16 bytes of the container id after
//! them ([`signed_message`]), which are not part of the record.
//!
//! The binding is `names_count u16 | names_count × (parent 16 | name_len u16
//! | name) | vv_len u32 | vv`.
//!
//! # CommitBitmap bit order
//!
//! `bits` is a **packed big-endian bitmap**: bit 7 of `bits[0]` is fragment 0,
//! bit 6 of `bits[0]` is fragment 1, …, bit 0 of `bits[0]` is fragment 7,
//! bit 7 of `bits[1]` is fragment 8, etc.  A set bit means "fragment *i* is
//! unchanged since this commit".  This matches the natural reading order (index
//! 0 at the most significant bit of the first byte) and avoids any external
//! `bitvec` dependency.
//!
//! # Magic distinctness
//!
//! `RECORD_MAGIC = b"sfsu\x00r2\x00"` differs from the container-header magic
//! `b"sfs\x00v1\x00\x00"` at byte index 3 (`u` vs `\x00`) and from the magic
//! of the record before v14 (`b"sfsu\x00r1\x00"`, [`crate::alt::record`]) at
//! byte index 6.

use crate::alt::record::{AltRecord, AltStreamMeta};
use crate::block::{dot_sync_id, BlockVersion};
use crate::container::header::BlockAddr;
use crate::container::segment::BlockLoc;
use crate::crypto::integrity::{FragMac, HOLE_MAC, MAC_LEN};
use crate::crypto::{record_tag_len, CipherSuiteId, CIPHER_AES256_GCM, CIPHER_AES256_GCM_RT};
use crate::version::vector::VersionVector;
use crate::{Error, Result};

/// 16-byte unit identifier re-exported from the catalog trie.
///
/// `Uuid = [u8; 16]` (see `catalog::trie`).
pub type Uuid = [u8; 16];

// ── Magic and domain ─────────────────────────────────────────────────────────

/// 8-byte magic of a serialized record v14 (see the module docs).
pub const RECORD_MAGIC: [u8; 8] = *b"sfsu\x00r2\x00";

/// Domain separator at the start of the signed part v14.
///
/// Not a prefix of the old domain `sfsu-sig` followed by a uuid (whose first
/// byte may be `b'2'`), so no old signed payload reads as a v14 one.
pub const SIGNING_DOMAIN_V14: &[u8; 12] = b"sfsu-v14-sig";

/// `form` byte of a record whose signed part has the v14 form.
const FORM_V14: u8 = 1;

/// `form` byte of a record whose signed part has the old form.
const FORM_ALT: u8 = 2;

/// Valid range for the Content stream's `fragsize_exp` (C-11; matches the
/// kernel driver's `[12, 25]`).  12 = the 4 KiB fragment floor, 25 = a 32 MiB
/// fragment ceiling.  `1 << exp` for `exp >= 64` is a shift overflow and a
/// huge exponent a memory-DoS amplifier, so decoding rejects anything else.
/// The Meta stream legitimately carries 0 and is exempt.
const MIN_FRAGSIZE_EXP: u8 = 12;
const MAX_FRAGSIZE_EXP: u8 = 25;

// ── StreamKind ────────────────────────────────────────────────────────────────

/// Discriminant for the two independent versioned streams of a unit.
///
/// A unit may have either or both streams present (see [`UnitRecord::streams`]).
/// Index into `streams` with `StreamKind::Content as usize` etc.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// Stream 0 — file content / data blocks.
    Content = 0,
    /// Stream 1 — metadata / extended attributes.
    Meta = 1,
}

// ── CommitBitmap ─────────────────────────────────────────────────────────────

/// Per-commit presence bitmap: one bit per fragment, set if the fragment is
/// **unchanged since `commit`** (D-19).
///
/// # Bit order
///
/// `bits` is a **packed big-endian bitmap**:
/// - Fragment 0 → bit 7 of `bits[0]`
/// - Fragment 1 → bit 6 of `bits[0]`
/// - …
/// - Fragment 7 → bit 0 of `bits[0]`
/// - Fragment 8 → bit 7 of `bits[1]`
/// - …
///
/// A set bit means "this fragment was not modified since `commit`".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitBitmap {
    /// UUID of the commit this bitmap refers to.
    pub commit: Uuid,
    /// Packed bitmap bytes.  Length = `ceil(n_frags / 8)`.
    pub bits: Vec<u8>,
}

// ── FragEntry / StreamMeta ───────────────────────────────────────────────────

/// One fragment of a stream.
///
/// `version` and `mac` belong to the signed part of a v14 record; `loc`,
/// `suite` and `tag` to the local part, which defrag, re-cipher and re-key
/// rewrite without touching the signed part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FragEntry {
    /// Version of the fragment (packed `sync_id‖alias` dot); 0 = hole.
    pub version: BlockVersion,

    /// MAC over the fragment's plaintext
    /// ([`crate::crypto::integrity::frag_mac`]); [`HOLE_MAC`] for a hole.
    /// In a record with [`Signed::V14`] every fragment with a version carries
    /// its MAC, in every container mode.
    ///
    /// In a record with [`Signed::Alt`] it is [`HOLE_MAC`] and never read:
    /// the old signed part has no MAC, and the record layout stores none.
    pub mac: FragMac,

    /// Location of the block holding the fragment's (sealed) bytes.
    pub loc: BlockLoc,

    /// Cipher suite the block is sealed under.
    pub suite: CipherSuiteId,

    /// Authentication tag kept in the record instead of the block:
    /// [`crate::crypto::record_tag_len`]`(suite)` bytes.  Under
    /// [`crate::crypto::CIPHER_AES256_GCM_NT`] the nonce stands in front of the
    /// tag.
    pub tag: Vec<u8>,
}

/// Versioning metadata for one stream of a unit.
///
/// The number of fragments `frags.len()` together with `fragsize_exp` and
/// `last_frag_length` defines the stream length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamMeta {
    /// One entry per fragment, in fragment order.  Empty for a new or empty
    /// stream.
    pub frags: Vec<FragEntry>,

    /// Version vector recording which host wrote which version of this stream.
    pub vv: VersionVector,

    /// `2^fragsize_exp` = byte size of each fragment (except the last).
    pub fragsize_exp: u8,

    /// Byte length of the last fragment.  0 when `frags` is empty.
    pub last_frag_length: u32,

    /// Per-commit unchanged bitmaps (D-19).  Empty when no commits have been
    /// pinned against this stream.  Local, not signed.
    pub pins: Vec<CommitBitmap>,
}

impl FragEntry {
    /// A hole (version 0, [`HOLE_MAC`], no block) under `suite`, with an empty
    /// tag: an entry without a block has no tag, and no tag of zeros stands
    /// for that (`check_suite_and_tag`).
    pub fn hole(suite: CipherSuiteId) -> FragEntry {
        FragEntry {
            version: 0,
            mac: HOLE_MAC,
            loc: BlockLoc { addr: 0, len: 0 },
            suite,
            tag: Vec::new(),
        }
    }
}

impl StreamMeta {
    /// The fragment versions, in fragment order.
    pub fn versions(&self) -> impl Iterator<Item = BlockVersion> + '_ {
        self.frags.iter().map(|f| f.version)
    }

    /// The version of the content this stream names, as [`crate::version::store::Engine::history`]
    /// lists it: the highest fragment version, or after a merge, which
    /// combines fragments of both sides under a dot of its own, that dot.
    /// Versions of successive states increase.  (Containers of rc.1 and rc.2:
    /// not where several replicas wrote in turn.)
    pub fn state_version(&self) -> BlockVersion {
        let highest = self.versions().max().unwrap_or(0);
        let merge = self.vv.latest_dot();
        if dot_sync_id(merge) > dot_sync_id(highest) { merge } else { highest }
    }

    /// The commits whose pins still cover every fragment: this content is the
    /// one they recorded.  A size change re-seals the last fragment, so it
    /// ends this as well.
    pub fn unchanged_commits(&self) -> impl Iterator<Item = [u8; 16]> + '_ {
        let n = self.frags.len();
        self.pins.iter().filter(move |p| n > 0 && (0..n).all(|f| bitmap_get_bit(&p.bits, f))).map(|p| p.commit)
    }

    /// Names this state in a commit ([`crate::commit::StateId`]): the first
    /// 8 bytes of the SHA-256 over the versions of the fragments, their size
    /// and the length of the last one.  The same on every replica, and never
    /// all-zero.
    pub fn state_id(&self) -> crate::commit::StateId {
        let mut state = Vec::with_capacity(8 + 8 * self.frags.len());
        state.push(self.fragsize_exp);
        state.extend_from_slice(&self.last_frag_length.to_le_bytes());
        for v in self.versions() {
            state.extend_from_slice(&v.to_le_bytes());
        }
        let hash = crate::catalog::trie::hash128(&state);
        let mut id: crate::commit::StateId = hash[..8].try_into().expect("8 of 16 bytes");
        if id == [0; 8] {
            id[0] = 1;
        }
        id
    }

    /// Whether `commit` is one of [`Self::unchanged_commits`].
    pub fn unchanged_since(&self, commit: &[u8; 16]) -> bool {
        self.unchanged_commits().any(|c| c == *commit)
    }

    /// Fragment `i`.
    ///
    /// # Panics
    ///
    /// When `i >= self.frags.len()`.
    pub fn frag(&self, i: usize) -> &FragEntry {
        &self.frags[i]
    }

    /// Fragment `i`, mutable.
    ///
    /// # Panics
    ///
    /// When `i >= self.frags.len()`.
    pub fn frag_mut(&mut self, i: usize) -> &mut FragEntry {
        &mut self.frags[i]
    }

    /// Grows or shrinks the stream to `n` fragments; new entries are holes
    /// under `suite` ([`FragEntry::hole`]).
    pub fn resize(&mut self, n: usize, suite: CipherSuiteId) {
        self.frags.resize(n, FragEntry::hole(suite));
    }
}

// ── UnitKind / DbHead ────────────────────────────────────────────────────────

/// What surface a unit represents (D-23).
///
/// The default for every file/blob unit is [`UnitKind::Blob`]; a unit created
/// through the NoSQL surface is [`UnitKind::KvRecord`].  The distinction is pure
/// metadata — the block/stream storage is identical.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitKind {
    /// A byte blob / file (the default; what every unit has been until now).
    Blob = 0,
    /// A NoSQL key-value / document record.
    KvRecord = 1,
}

/// NoSQL addressing head carried by a KV-record unit (D-23 Annex A).
///
/// Present only on units created through the NoSQL surface (`db: Some(..)`);
/// `None` for every ordinary file/blob unit.  It is part of the record's logical
/// identity, so it is included in [`UnitRecord::signing_payload`] (a multi-user
/// writer cannot forge which store/pk a record belongs to).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DbHead {
    /// The store (collection/table) this record belongs to — `hash128(store_name)`.
    pub store: [u8; 16],
    /// The record's primary key — a UUID minted for the record.
    pub pk: [u8; 16],
    /// Whether this unit is a blob or a KV record.
    pub kind: UnitKind,
}

// ── Signed ───────────────────────────────────────────────────────────────────

/// The signed part of a record, in one of two forms (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Signed {
    /// v14 form: the signed part is computed from the record's fields
    /// ([`UnitRecord::signing_payload`]).
    V14 {
        /// `header.key_epoch` when the record was written, in every mode.
        write_epoch: u64,
        /// Ed25519 signature over the signed part; `Some` exactly when the
        /// container is signed.
        signature: Option<[u8; 64]>,
    },
    /// Old form (Altrecord): the signed payload of the record before v14,
    /// byte for byte ([`crate::alt::record::signing_payload`]).
    Alt {
        /// The old signed payload, unchanged.
        payload: Vec<u8>,
        /// The signature over `payload`, unchanged; `None` in an unsigned
        /// container.
        signature: Option<[u8; 64]>,
    },
}

impl Signed {
    /// The signed part a carried `payload` with `signature` is, by its form:
    /// [`Signed::V14`] when it starts with [`SIGNING_DOMAIN_V14`] (its
    /// `write_epoch` read by [`parse_signing_payload_v14`]), else
    /// [`Signed::Alt`] with the payload unchanged.  The signature is not
    /// verified here.
    ///
    /// # Errors
    ///
    /// [`Error::Integrity`] when a v14 payload does not parse.
    pub fn from_payload(payload: &[u8], signature: [u8; 64]) -> Result<Signed> {
        if payload.starts_with(SIGNING_DOMAIN_V14) {
            let p = parse_signing_payload_v14(payload)?;
            Ok(Signed::V14 { write_epoch: p.write_epoch, signature: Some(signature) })
        } else {
            Ok(Signed::Alt { payload: payload.to_vec(), signature: Some(signature) })
        }
    }
}

// ── AltSuites ────────────────────────────────────────────────────────────────

/// The suites of the fragments of a record before v14 that the record does
/// not name itself ([`UnitRecord::from_alt`], [`UnitRecord::decode`]).
///
/// The caller fills it from the container header:
/// - `content` = `header.cipher`, the fixed metadata suite.  A Content record
///   before v14 without `content_suite` was written under the suite of the
///   container's creation, which is `header.cipher` (`header.content_cipher`
///   changes on re-cipher and is the wrong fallback).  The engine and the
///   kernel both read such a record this way.
/// - `meta` = [`CIPHER_AES256_GCM`] when the engine seals Meta blocks
///   (`meta_seal_active()`: GCM under the metadata key, `nonce[12] | ct ||
///   tag` in the block, always opened with AES-256-GCM), else
///   [`crate::crypto::CIPHER_NONE`] (plaintext block).  The Meta stream
///   never uses the content suite.
///
/// Records written in v14 give their Meta fragments the suite by the same
/// rule (`meta`, empty tag).
#[derive(Clone, Copy, Debug)]
pub struct AltSuites {
    /// Last fallback for a Content fragment: `frag_suites[i]`, else
    /// `content_suite`, else this.
    pub content: CipherSuiteId,
    /// Suite of every Meta fragment.
    pub meta: CipherSuiteId,
}

// ── Written ──────────────────────────────────────────────────────────────────

/// The place of a record in the order of all records written to a container.
///
/// Recovery without catalogs takes the last record of a unit for its head.
/// Neither the addresses in the records nor their version vectors tell which
/// one that is: freed blocks are used again, so an address can name a later
/// record, and a commit or `Engine::gc` writes a head again without a change.
/// A head names its strains and its predecessor, so it is always written last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Written {
    /// `commit_seq` of the header commit the record was written for.  Above
    /// that of the header: the commit did not take place.  `0` in a record
    /// before v14.
    pub commit: u64,
    /// Number of the record within that commit.
    pub number: u32,
}

// ── UnitRecord ───────────────────────────────────────────────────────────────

/// On-disk record describing one unit (file, directory, …) in an sfs container.
///
/// `streams[StreamKind::Content as usize]` = Content stream (may be `None`).
/// `streams[StreamKind::Meta    as usize]` = Meta stream    (may be `None`).
///
/// Magic and CRC are part of the encoded form ([`Self::encode`],
/// [`Self::decode`]) only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitRecord {
    /// 128-bit UUID identifying this unit.
    pub uuid: Uuid,

    /// Two independent versioned streams.  Index 0 = Content, index 1 = Meta.
    pub streams: [Option<StreamMeta>; 2],

    /// Block address of the previous record of this unit on this replica
    /// (local; `None` for the first record).
    pub parent: Option<BlockAddr>,

    /// Addresses of the concurrent strain head records of this unit (local).
    pub concurrent_strains: Vec<BlockAddr>,

    /// Addresses of the strain head records a merge superseded (local; the
    /// second superseding edge).  In a record before v14 also those of heads
    /// it replaced.
    pub superseded: Vec<BlockAddr>,

    /// For a directory: when a name in it was added or removed on this replica
    /// last, in Unix seconds and nanoseconds (local).  Not part of the
    /// metadata: that is taken over as a whole by the sync, and a new file in
    /// a directory would undo a `chmod` another replica made at the same time.
    pub entries_changed: Option<(i64, u32)>,

    /// When the record was written (local).  Set by the engine as it writes.
    pub written: Written,

    /// NoSQL head; `None` for an ordinary file/blob unit.  Signed.
    pub db: Option<DbHead>,

    /// Names of the unit with their own version vector.
    /// `None` = a unit without a path, and always for [`Signed::Alt`] (its
    /// names come from the catalog); `Some` with no names = removed.  Signed.
    pub binding: Option<Binding>,

    /// The signed part and its signature.
    pub signed: Signed,
}

impl UnitRecord {
    /// Serializes the record in the v14 layout (see the module docs).
    ///
    /// In debug builds it asserts the invariants [`Self::decode`] checks
    /// beyond the layout: every fragment's suite is known and its tag has
    /// [`record_tag_len`] bytes (none for an entry without a block), in a [`Signed::V14`] record a hole carries
    /// [`HOLE_MAC`] and every other fragment a MAC other than it, the
    /// Content `fragsize_exp` lies in `12..=25`, and a
    /// [`Signed::Alt`] record has no binding and the versions, version
    /// vectors, geometry and NoSQL head of its old payload.
    ///
    /// # Panics
    ///
    /// When a fragment's tag is longer than 255 bytes (no suite has one), and
    /// in debug builds when an invariant above does not hold.
    pub fn encode(&self) -> Vec<u8> {
        debug_assert!(
            self.check_invariants("record encode").is_ok(),
            "UnitRecord::encode: {:?}",
            self.check_invariants("record encode")
        );
        self.encode_fields()
    }

    /// [`Self::encode`] without the debug assertions: for tests that need the
    /// bytes of a record [`Self::decode`] refuses (feature `test-hooks`).
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn encode_unchecked(&self) -> Vec<u8> {
        self.encode_fields()
    }

    fn encode_fields(&self) -> Vec<u8> {
        let v14 = matches!(self.signed, Signed::V14 { .. });
        let mut out = Vec::new();
        out.extend_from_slice(&RECORD_MAGIC);
        out.push(if v14 { FORM_V14 } else { FORM_ALT });
        out.extend_from_slice(&self.uuid);
        out.push(stream_flags(&self.streams));
        for sm in self.streams.iter().flatten() {
            push_geometry_and_vv(&mut out, sm);
            push_u32(&mut out, sm.frags.len() as u32);
            for f in &sm.frags {
                push_u64(&mut out, f.version);
                if v14 {
                    out.extend_from_slice(&f.mac);
                }
                push_u64(&mut out, f.loc.addr);
                push_u32(&mut out, f.loc.len);
                out.extend_from_slice(&f.suite.to_le_bytes());
                out.push(u8::try_from(f.tag.len()).expect("fragment tag longer than 255 bytes"));
                out.extend_from_slice(&f.tag);
            }
            push_u32(&mut out, sm.pins.len() as u32);
            for pin in &sm.pins {
                out.extend_from_slice(&pin.commit);
                push_u32(&mut out, pin.bits.len() as u32);
                out.extend_from_slice(&pin.bits);
            }
        }
        push_binding(&mut out, &self.binding);
        push_db(&mut out, &self.db);
        let signature = match &self.signed {
            Signed::V14 { write_epoch, signature } => {
                push_u64(&mut out, *write_epoch);
                signature
            }
            Signed::Alt { payload, signature } => {
                push_u32(&mut out, payload.len() as u32);
                out.extend_from_slice(payload);
                signature
            }
        };
        match signature {
            None => out.push(0),
            Some(sig) => {
                out.push(1);
                out.extend_from_slice(sig);
            }
        }
        match self.parent {
            None => out.push(0),
            Some(addr) => {
                out.push(1);
                push_u64(&mut out, addr);
            }
        }
        push_addrs(&mut out, &self.concurrent_strains);
        push_addrs(&mut out, &self.superseded);
        match self.entries_changed {
            None => out.push(0),
            Some((secs, nsec)) => {
                out.push(1);
                out.extend_from_slice(&secs.to_le_bytes());
                push_u32(&mut out, nsec);
            }
        }
        push_u64(&mut out, self.written.commit);
        push_u32(&mut out, self.written.number);
        let crc = crc32fast::hash(&out);
        push_u32(&mut out, crc);
        out
    }

    /// Deserializes a record.
    ///
    /// - [`RECORD_MAGIC`]: the v14 layout (see the module docs).
    /// - the magic of the record before v14: [`crate::alt::record::decode`],
    ///   then [`Self::from_alt`] with `alt`.
    ///
    /// Returns `Err(Integrity)` — never panics — on any other magic, a CRC
    /// mismatch, truncation, an oversized count, an unknown flag, form or
    /// stream bit, trailing bytes, a Content `fragsize_exp` outside
    /// `12..=25`, an unknown suite, a tag whose length is not
    /// [`crate::crypto::record_tag_len`] of its suite (or not empty for an entry
    /// without a block), a hole with a MAC
    /// other than [`HOLE_MAC`], in form 1 a fragment with a version and
    /// [`HOLE_MAC`], and an old signed part that disagrees with the
    /// record's fields or comes with a binding.
    pub fn decode(buf: &[u8], alt: AltSuites) -> Result<UnitRecord> {
        if buf.starts_with(&RECORD_MAGIC) {
            return decode_v14(buf);
        }
        if crate::alt::record::has_magic(buf) {
            // The old reader checked the layout and the geometry; the old
            // payload is built from the same fields, so it agrees.
            let rec = UnitRecord::from_alt(crate::alt::record::decode(buf)?, alt);
            rec.check_fragments("record")?;
            return Ok(rec);
        }
        Err(Error::Integrity(format!(
            "record decode: bad magic {:02x?}, expected {RECORD_MAGIC:02x?}",
            &buf[..buf.len().min(RECORD_MAGIC.len())]
        )))
    }

    /// Converts a record before v14 into the v14 model; its signed part
    /// becomes [`Signed::Alt`] with `payload` =
    /// [`crate::alt::record::signing_payload`]`(&a)` and `a.signature`.
    ///
    /// - Locations, versions, version vectors, geometry, pins, `parent`,
    ///   strains, `superseded` and `db` are taken over.
    /// - `mac` is [`HOLE_MAC`] for every fragment (never read for
    ///   [`Signed::Alt`]); `binding` is `None` (names come from the catalog).
    /// - Content fragment *i*: suite `frag_suites[i]` if present, else
    ///   `content_suite`, else `alt.content`.  If that suite is
    ///   [`CIPHER_AES256_GCM`] and the fragment has a detached tag other than
    ///   zeros, it becomes [`CIPHER_AES256_GCM_RT`] with that tag; otherwise
    ///   the tag is empty.
    /// - Meta fragment: suite `alt.meta`, empty tag (see [`AltSuites`]).
    ///
    /// # Panics
    ///
    /// When a stream's `locations` is not parallel to its `unit_map`
    /// ([`crate::alt::record::decode`] rejects such a record).
    pub fn from_alt(a: AltRecord, alt: AltSuites) -> UnitRecord {
        let payload = crate::alt::record::signing_payload(&a);
        let AltRecord {
            uuid,
            streams: [content, meta],
            parent,
            concurrent_strains,
            content_suite,
            frag_suites,
            signature,
            db,
            superseded,
            binding: _,
            ws_key_epoch: _,
        } = a;
        let content = content.map(|sm| {
            stream_from_alt(sm, |i, tag| {
                let suite = frag_suites.get(i).copied().or(content_suite).unwrap_or(alt.content);
                match tag {
                    Some(t) if suite == CIPHER_AES256_GCM && *t != crate::alt::NO_TAG => {
                        (CIPHER_AES256_GCM_RT, t.to_vec())
                    }
                    _ => (suite, Vec::new()),
                }
            })
        });
        let meta = meta.map(|sm| stream_from_alt(sm, |_, _| (alt.meta, Vec::new())));
        UnitRecord {
            uuid,
            streams: [content, meta],
            parent,
            concurrent_strains,
            superseded,
            entries_changed: None,
            written: Written::default(),
            db,
            binding: None,
            signed: Signed::Alt { payload, signature },
        }
    }

    /// The bytes the signature covers: for [`Signed::V14`] the fixed layout
    /// `sfsu-v14-sig` (see the module docs), for [`Signed::Alt`] the old
    /// payload.
    pub fn signing_payload(&self) -> Vec<u8> {
        match &self.signed {
            Signed::V14 { write_epoch, .. } => {
                let mut out = Vec::new();
                out.extend_from_slice(SIGNING_DOMAIN_V14);
                out.extend_from_slice(&self.uuid);
                out.push(stream_flags(&self.streams));
                for sm in self.streams.iter().flatten() {
                    push_geometry_and_vv(&mut out, sm);
                    push_u32(&mut out, sm.frags.len() as u32);
                    for f in &sm.frags {
                        push_u64(&mut out, f.version);
                        out.extend_from_slice(&f.mac);
                    }
                }
                push_binding(&mut out, &self.binding);
                push_db(&mut out, &self.db);
                push_u64(&mut out, *write_epoch);
                out
            }
            Signed::Alt { payload, .. } => payload.clone(),
        }
    }

    /// The message [`Self::signature`] covers ([`signed_message`]).
    pub fn signed_message(&self, container: &crate::crypto::integrity::ContainerId) -> Vec<u8> {
        signed_message(&self.signing_payload(), container).into_owned()
    }

    /// The signature of the signed part, if the record has one.
    pub fn signature(&self) -> Option<[u8; 64]> {
        match &self.signed {
            Signed::V14 { signature, .. } | Signed::Alt { signature, .. } => *signature,
        }
    }

    /// The invariants [`Self::decode`] requires of a record in the v14
    /// layout beyond the layout itself: asserted by [`Self::encode`], checked
    /// by the engine before it writes a record, so a record that
    /// `decode` would refuse is never written.  For [`Signed::Alt`] this
    /// includes that the old payload names the record's uuid, streams,
    /// versions, version vectors, geometry and NoSQL head.
    ///
    /// Returns `Err(Integrity)` naming `what` and the first violation.
    pub(crate) fn check_invariants(&self, what: &str) -> Result<()> {
        self.check_fragments(what)?;
        check_content_fragsize(self.streams[0].as_ref().map(|s| s.fragsize_exp), what)?;
        if let Signed::Alt { payload, .. } = &self.signed {
            if self.binding.is_some() {
                return Err(Error::Integrity(format!("{what}: old signed part with a binding")));
            }
            check_alt_payload(self, payload)?;
        }
        Ok(())
    }

    /// Every fragment has a known suite with a tag of its length; in a
    /// [`Signed::V14`] record a hole carries [`HOLE_MAC`] and every fragment
    /// with a version a real MAC ([`check_frag_mac`]).
    fn check_fragments(&self, what: &str) -> Result<()> {
        let v14 = matches!(self.signed, Signed::V14 { .. });
        for f in self.streams.iter().flatten().flat_map(|sm| &sm.frags) {
            check_suite_and_tag(f, what)?;
            if v14 {
                check_frag_mac(f.version, &f.mac, what)?;
            }
        }
        Ok(())
    }
}

/// The stream of a record before v14 in the v14 model; `suite_and_tag(i,
/// detached_tag)` gives suite and tag of fragment `i` (see
/// [`UnitRecord::from_alt`]).
fn stream_from_alt(
    sm: AltStreamMeta,
    suite_and_tag: impl Fn(usize, Option<&crate::alt::FragTag>) -> (CipherSuiteId, Vec<u8>),
) -> StreamMeta {
    assert_eq!(
        sm.unit_map.len(),
        sm.locations.len(),
        "record before v14: locations not parallel to unit_map"
    );
    let frags = sm
        .unit_map
        .iter()
        .zip(&sm.locations)
        .enumerate()
        .map(|(i, (&version, &loc))| {
            let (suite, tag) = suite_and_tag(i, sm.frag_tags.get(i));
            FragEntry { version, mac: HOLE_MAC, loc, suite, tag }
        })
        .collect();
    StreamMeta {
        frags,
        vv: sm.vv,
        fragsize_exp: sm.fragsize_exp,
        last_frag_length: sm.last_frag_length,
        pins: sm.pins,
    }
}

/// The message a record's signature covers: the signed part `payload`
/// ([`UnitRecord::signing_payload`]) and, for the v14 form, the id of the
/// container after it.  The id is neither stored nor sent: a signature made
/// for another container of the same writer does not verify here.
pub fn signed_message<'a>(
    payload: &'a [u8],
    container: &crate::crypto::integrity::ContainerId,
) -> std::borrow::Cow<'a, [u8]> {
    if payload.starts_with(SIGNING_DOMAIN_V14) {
        [payload, container].concat().into()
    } else {
        payload.into()
    }
}

// ── Signed part v14, parsed ──────────────────────────────────────────────────

/// The signed fields of one fragment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedFrag {
    /// Version of the fragment; 0 = hole.
    pub version: BlockVersion,
    /// MAC over the fragment's plaintext; [`HOLE_MAC`] for a hole.
    pub mac: FragMac,
}

/// The signed fields of one stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedStream {
    /// `2^fragsize_exp` = byte size of each fragment (except the last).
    pub fragsize_exp: u8,
    /// Byte length of the last fragment.
    pub last_frag_length: u32,
    /// Version vector of the stream.
    pub vv: VersionVector,
    /// Version and MAC of every fragment, in fragment order.
    pub frags: Vec<SignedFrag>,
}

/// The fields of a signed part v14, parsed by [`parse_signing_payload_v14`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSigningPayload {
    /// The unit id.
    pub uuid: Uuid,
    /// Content (index 0) and Meta (index 1) stream, if present.
    pub streams: [Option<SignedStream>; 2],
    /// The binding, if the record has one.
    pub binding: Option<Binding>,
    /// The NoSQL head, if the record has one.
    pub db: Option<DbHead>,
    /// `header.key_epoch` when the record was written.
    pub write_epoch: u64,
}

/// Parses a signed part v14 ([`UnitRecord::signing_payload`] of a
/// [`Signed::V14`] record) back into its fields.
///
/// The input may be hostile (it travels in a sync projection): every count
/// is bounded by the bytes left before anything is allocated.  Returns
/// `Err(Integrity)` — never panics — on a wrong domain, truncation, an
/// oversized count, an unknown flag or stream bit, a Content `fragsize_exp`
/// outside `12..=25`, a hole with a MAC other than [`HOLE_MAC`], a fragment
/// with a version and [`HOLE_MAC`], and trailing bytes.
pub fn parse_signing_payload_v14(buf: &[u8]) -> Result<ParsedSigningPayload> {
    const WHAT: &str = "signing payload v14";
    let mut r = Reader::new(buf, 0, WHAT);
    if r.take(SIGNING_DOMAIN_V14.len())? != SIGNING_DOMAIN_V14 {
        return Err(Error::Integrity(format!("{WHAT}: bad domain")));
    }
    let uuid = r.array::<16>()?;
    let flags = r.stream_flags()?;
    let mut streams: [Option<SignedStream>; 2] = [None, None];
    for (idx, slot) in streams.iter_mut().enumerate() {
        if flags & (1 << idx) == 0 {
            continue;
        }
        let fragsize_exp = r.u8()?;
        let last_frag_length = r.u32()?;
        let vv = r.vv()?;
        let n = r.count(8 + MAC_LEN, "fragments")?;
        let mut frags = Vec::with_capacity(n);
        for _ in 0..n {
            let f = SignedFrag { version: r.u64()?, mac: r.array::<MAC_LEN>()? };
            check_frag_mac(f.version, &f.mac, WHAT)?;
            frags.push(f);
        }
        *slot = Some(SignedStream { fragsize_exp, last_frag_length, vv, frags });
    }
    check_content_fragsize(streams[0].as_ref().map(|s| s.fragsize_exp), WHAT)?;
    let binding = r.binding_opt()?;
    let db = r.db_opt()?;
    let write_epoch = r.u64()?;
    r.finish()?;
    Ok(ParsedSigningPayload { uuid, streams, binding, db, write_epoch })
}

// ── Signed part of either form, parsed ───────────────────────────────────────

/// The signed fields of one stream of a signed part of either form
/// ([`parse_signed_part`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartStream {
    /// Fragment versions, in fragment order.
    pub versions: Vec<BlockVersion>,
    /// Fragment MACs: in the v14 form one per fragment ([`HOLE_MAC`] for a
    /// hole), in the old form those the payload carries (none, or one per
    /// fragment in the interim form of v13).
    pub macs: Vec<FragMac>,
    /// `VersionVector::to_bytes` of the stream's version vector, as signed.
    pub vv_bytes: Vec<u8>,
    /// `2^fragsize_exp` = byte size of each fragment (except the last).
    pub fragsize_exp: u8,
    /// Byte length of the last fragment.
    pub last_frag_length: u32,
}

/// A signed part of either form, parsed by [`parse_signed_part`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPart {
    /// The unit id.
    pub uuid: Uuid,
    /// Content (index 0) and Meta (index 1) stream, if present.
    pub streams: [Option<PartStream>; 2],
    /// The signed binding, if the signed part has one.
    pub binding: Option<Binding>,
    /// The signed NoSQL head, if the signed part has one.
    pub db: Option<DbHead>,
    /// The signed part with the signature it came with, as a record carries
    /// it: [`Signed::V14`] with the `write_epoch` of the payload, or
    /// [`Signed::Alt`] with the payload unchanged.
    pub signed: Signed,
}

/// Parses a signed part by its form: the v14 layout when `payload` starts
/// with [`SIGNING_DOMAIN_V14`] ([`parse_signing_payload_v14`]), else an old
/// payload ([`crate::alt::record::parse_payload`]).  `signature` is not
/// verified here; it goes into [`SignedPart::signed`] as it is.
///
/// The input may be hostile (it travels in a sync projection):
/// `Err(Integrity)`, never a panic, on any payload either parser refuses.
pub fn parse_signed_part(payload: &[u8], signature: Option<[u8; 64]>) -> Result<SignedPart> {
    if payload.starts_with(SIGNING_DOMAIN_V14) {
        let p = parse_signing_payload_v14(payload)?;
        let stream = |s: Option<SignedStream>| {
            s.map(|s| PartStream {
                versions: s.frags.iter().map(|f| f.version).collect(),
                macs: s.frags.iter().map(|f| f.mac).collect(),
                vv_bytes: s.vv.to_bytes(),
                fragsize_exp: s.fragsize_exp,
                last_frag_length: s.last_frag_length,
            })
        };
        let [content, meta] = p.streams;
        Ok(SignedPart {
            uuid: p.uuid,
            streams: [stream(content), stream(meta)],
            binding: p.binding,
            db: p.db,
            signed: Signed::V14 { write_epoch: p.write_epoch, signature },
        })
    } else {
        let p = crate::alt::record::parse_payload(payload)?;
        let stream = |s: Option<crate::alt::record::AltParsedStream>| {
            s.map(|s| PartStream {
                versions: s.unit_map,
                macs: s.macs,
                vv_bytes: s.vv_bytes,
                fragsize_exp: s.fragsize_exp,
                last_frag_length: s.last_frag_length,
            })
        };
        Ok(SignedPart {
            uuid: p.uuid,
            streams: [stream(p.content), stream(p.meta)],
            binding: p.binding,
            db: p.db,
            signed: Signed::Alt { payload: payload.to_vec(), signature },
        })
    }
}

// ── Record v14: decoding ─────────────────────────────────────────────────────

fn decode_v14(buf: &[u8]) -> Result<UnitRecord> {
    const WHAT: &str = "record v14";
    if buf.len() < RECORD_MAGIC.len() + 4 {
        return Err(Error::Integrity(format!("{WHAT}: buffer too short ({} bytes)", buf.len())));
    }
    let body_end = buf.len() - 4;
    let stored_crc = u32::from_le_bytes(buf[body_end..].try_into().expect("exactly 4 bytes"));
    let computed_crc = crc32fast::hash(&buf[..body_end]);
    if stored_crc != computed_crc {
        return Err(Error::Integrity(format!(
            "{WHAT}: CRC mismatch (stored {stored_crc:#010x}, computed {computed_crc:#010x})"
        )));
    }
    let mut r = Reader::new(&buf[..body_end], RECORD_MAGIC.len(), WHAT);
    let form = r.u8()?;
    if form != FORM_V14 && form != FORM_ALT {
        return Err(Error::Integrity(format!("{WHAT}: unknown form {form}")));
    }
    let v14 = form == FORM_V14;
    let uuid = r.array::<16>()?;
    let flags = r.stream_flags()?;
    let mut streams: [Option<StreamMeta>; 2] = [None, None];
    for (idx, slot) in streams.iter_mut().enumerate() {
        if flags & (1 << idx) != 0 {
            *slot = Some(decode_stream(&mut r, v14)?);
        }
    }
    let binding = r.binding_opt()?;
    let db = r.db_opt()?;
    enum SignedBody {
        WriteEpoch(u64),
        Payload(Vec<u8>),
    }
    let body = if v14 {
        SignedBody::WriteEpoch(r.u64()?)
    } else {
        let n = r.u32()? as usize;
        SignedBody::Payload(r.take(n)?.to_vec())
    };
    let signature = if r.flag("sig_flag")? { Some(r.array::<64>()?) } else { None };
    let parent = if r.flag("parent_flag")? { Some(r.u64()?) } else { None };
    let concurrent_strains = r.addrs("strains")?;
    let superseded = r.addrs("superseded")?;
    let entries_changed = match r.flag("entries_changed_flag")? {
        true => Some((i64::from_le_bytes(r.array::<8>()?), r.u32()?)),
        false => None,
    };
    let written = Written { commit: r.u64()?, number: r.u32()? };
    r.finish()?;
    let signed = match body {
        SignedBody::WriteEpoch(write_epoch) => Signed::V14 { write_epoch, signature },
        SignedBody::Payload(payload) => Signed::Alt { payload, signature },
    };
    let rec = UnitRecord { uuid, streams, parent, concurrent_strains, superseded, entries_changed, written, db, binding, signed };
    rec.check_invariants(WHAT)?;
    Ok(rec)
}

/// One stream of the record layout; `v14` = form 1 (fragments carry a MAC).
fn decode_stream(r: &mut Reader<'_>, v14: bool) -> Result<StreamMeta> {
    let fragsize_exp = r.u8()?;
    let last_frag_length = r.u32()?;
    let vv = r.vv()?;
    // version | [mac] | addr | len | suite | tag_len
    let mac_len = if v14 { MAC_LEN } else { 0 };
    let entry_min = 8 + mac_len + 8 + 4 + 2 + 1;
    let n = r.count(entry_min, "fragments")?;
    let mut frags = Vec::with_capacity(n);
    for _ in 0..n {
        let version = r.u64()?;
        let mac = if v14 { r.array::<MAC_LEN>()? } else { HOLE_MAC };
        let addr = r.u64()?;
        let len = r.u32()?;
        let suite = r.u16()?;
        let tag_len = r.u8()? as usize;
        let tag = r.take(tag_len)?.to_vec();
        frags.push(FragEntry { version, mac, loc: BlockLoc { addr, len }, suite, tag });
    }
    // commit [16] | bits_len u32
    let pins_count = r.count(16 + 4, "pins")?;
    let mut pins = Vec::with_capacity(pins_count);
    for _ in 0..pins_count {
        let commit = r.array::<16>()?;
        let bits_len = r.u32()? as usize;
        let bits = r.take(bits_len)?.to_vec();
        pins.push(CommitBitmap { commit, bits });
    }
    Ok(StreamMeta { frags, vv, fragsize_exp, last_frag_length, pins })
}

/// A suite [`record_tag_len`] knows, with a tag of exactly that length; an
/// entry without a block (`loc` of zeros: a hole, or a fragment whose block
/// is pulled later) has no tag.
fn check_suite_and_tag(f: &FragEntry, what: &str) -> Result<()> {
    let has_block = f.loc.addr != 0 || f.loc.len != 0;
    match record_tag_len(f.suite) {
        None => Err(Error::Integrity(format!("{what}: unknown cipher suite {}", f.suite))),
        Some(_) if !has_block && !f.tag.is_empty() => {
            Err(Error::Integrity(format!("{what}: tag of {} bytes for an entry without a block", f.tag.len())))
        }
        Some(_) if !has_block => Ok(()),
        Some(n) if n != f.tag.len() => Err(Error::Integrity(format!(
            "{what}: tag of {} bytes for cipher suite {} (expected {n})",
            f.tag.len(),
            f.suite
        ))),
        Some(_) => Ok(()),
    }
}

/// The MAC of a fragment of the v14 form: a hole (version 0) carries
/// [`HOLE_MAC`], every other fragment a MAC other than it.  An
/// Altrecord's fragments are not checked: they have no MAC.
fn check_frag_mac(version: BlockVersion, mac: &FragMac, what: &str) -> Result<()> {
    match (version == 0, *mac == HOLE_MAC) {
        (true, false) => Err(Error::Integrity(format!("{what}: hole with a MAC"))),
        (false, true) => Err(Error::Integrity(format!("{what}: fragment version {version} without a MAC"))),
        _ => Ok(()),
    }
}

/// C-11: the Content stream's `fragsize_exp` lies in `12..=25`.
fn check_content_fragsize(exp: Option<u8>, what: &str) -> Result<()> {
    match exp {
        Some(e) if !(MIN_FRAGSIZE_EXP..=MAX_FRAGSIZE_EXP).contains(&e) => Err(Error::Integrity(format!(
            "{what}: content stream fragsize_exp {e} out of range [{MIN_FRAGSIZE_EXP}, {MAX_FRAGSIZE_EXP}]"
        ))),
        _ => Ok(()),
    }
}

/// The old signed part of a form-2 record names the record's uuid, streams,
/// versions, version vectors, geometry and NoSQL head.
fn check_alt_payload(rec: &UnitRecord, payload: &[u8]) -> Result<()> {
    let p = crate::alt::record::parse_payload(payload)?;
    let disagree = |field: &str| -> Result<()> {
        Err(Error::Integrity(format!("record v14: old signed part disagrees with the record ({field})")))
    };
    if p.uuid != rec.uuid {
        return disagree("uuid");
    }
    if p.db != rec.db {
        return disagree("db");
    }
    for (sm, ps) in rec.streams.iter().zip([&p.content, &p.meta]) {
        match (sm, ps) {
            (None, None) => {}
            (Some(sm), Some(ps)) => {
                if ps.unit_map.len() != sm.frags.len()
                    || ps.unit_map.iter().zip(&sm.frags).any(|(v, f)| *v != f.version)
                {
                    return disagree("versions");
                }
                if ps.vv_bytes != sm.vv.to_bytes() {
                    return disagree("version vector");
                }
                if ps.fragsize_exp != sm.fragsize_exp || ps.last_frag_length != sm.last_frag_length {
                    return disagree("geometry");
                }
            }
            _ => return disagree("streams"),
        }
    }
    Ok(())
}

// ── Encoding helpers ─────────────────────────────────────────────────────────

fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}

fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}

/// bit 0 = Content present, bit 1 = Meta present.
fn stream_flags(streams: &[Option<StreamMeta>; 2]) -> u8 {
    u8::from(streams[StreamKind::Content as usize].is_some())
        | (u8::from(streams[StreamKind::Meta as usize].is_some()) << 1)
}

/// `fragsize_exp u8 | last_frag_length u32 LE | vv_len u32 LE | vv`.
fn push_geometry_and_vv(out: &mut Vec<u8>, sm: &StreamMeta) {
    out.push(sm.fragsize_exp);
    push_u32(out, sm.last_frag_length);
    let vv = sm.vv.to_bytes();
    push_u32(out, vv.len() as u32);
    out.extend_from_slice(&vv);
}

/// `binding_flag u8 | [Binding::encode_into]`.
fn push_binding(out: &mut Vec<u8>, binding: &Option<Binding>) {
    match binding {
        None => out.push(0),
        Some(b) => {
            out.push(1);
            b.encode_into(out);
        }
    }
}

/// `db_flag u8 | [store 16 | pk 16 | kind u8]`.
fn push_db(out: &mut Vec<u8>, db: &Option<DbHead>) {
    match db {
        None => out.push(0),
        Some(db) => {
            out.push(1);
            out.extend_from_slice(&db.store);
            out.extend_from_slice(&db.pk);
            out.push(db.kind as u8);
        }
    }
}

/// `count u32 LE | count × u64 LE`.
fn push_addrs(out: &mut Vec<u8>, addrs: &[BlockAddr]) {
    push_u32(out, addrs.len() as u32);
    for &a in addrs {
        push_u64(out, a);
    }
}

// ── Decoding helper ──────────────────────────────────────────────────────────

/// Bounds-checked cursor over a buffer; every error is `Err(Integrity)`
/// naming `what`.
struct Reader<'a> {
    buf: &'a [u8],
    off: usize,
    what: &'static str,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8], off: usize, what: &'static str) -> Self {
        Reader { buf, off, what }
    }

    fn err(&self, msg: String) -> Error {
        Error::Integrity(format!("{}: {msg}", self.what))
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .off
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| self.err(format!("truncated at offset {} (need {n} bytes)", self.off)))?;
        let s = &self.buf[self.off..end];
        self.off = end;
        Ok(s)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().expect("exactly N bytes"))
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.array()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.array()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.array()?))
    }

    /// A flag byte: 0 or 1.
    fn flag(&mut self, name: &str) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(self.err(format!("invalid {name} {other} (expected 0 or 1)"))),
        }
    }

    /// A `u32` count of entries of at least `min_len` bytes each, bounded by
    /// the bytes left before anything is allocated.
    fn count(&mut self, min_len: usize, name: &str) -> Result<usize> {
        let n = self.u32()? as usize;
        if n > (self.buf.len() - self.off) / min_len {
            return Err(self.err(format!("{name} count {n} exceeds buffer")));
        }
        Ok(n)
    }

    /// Stream flags with only bits 0 and 1 defined.
    fn stream_flags(&mut self) -> Result<u8> {
        let flags = self.u8()?;
        if flags & !0b0000_0011 != 0 {
            return Err(self.err(format!("unknown stream flags {flags:#04x} (only bits 0-1 are defined)")));
        }
        Ok(flags)
    }

    /// `vv_len u32 LE | vv`.
    fn vv(&mut self) -> Result<VersionVector> {
        let len = self.u32()? as usize;
        VersionVector::from_bytes(self.take(len)?)
    }

    /// `binding_flag u8 | [Binding]`.
    fn binding_opt(&mut self) -> Result<Option<Binding>> {
        if !self.flag("binding_flag")? {
            return Ok(None);
        }
        let (b, next) = Binding::decode_from(self.buf, self.off, self.buf.len())?;
        self.off = next;
        Ok(Some(b))
    }

    /// `db_flag u8 | [store 16 | pk 16 | kind u8]`.
    fn db_opt(&mut self) -> Result<Option<DbHead>> {
        if !self.flag("db_flag")? {
            return Ok(None);
        }
        let store = self.array::<16>()?;
        let pk = self.array::<16>()?;
        let kind = match self.u8()? {
            0 => UnitKind::Blob,
            1 => UnitKind::KvRecord,
            other => return Err(self.err(format!("invalid db kind {other} (expected 0 or 1)"))),
        };
        Ok(Some(DbHead { store, pk, kind }))
    }

    /// `count u32 LE | count × u64 LE`.
    fn addrs(&mut self, name: &str) -> Result<Vec<BlockAddr>> {
        let n = self.count(8, name)?;
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(self.u64()?);
        }
        Ok(v)
    }

    /// Nothing may follow the last field.
    fn finish(&self) -> Result<()> {
        if self.off != self.buf.len() {
            return Err(self.err(format!("{} trailing bytes", self.buf.len() - self.off)));
        }
        Ok(())
    }
}

// ── Binding ─────────────────────────────────────────────────

/// Parent uuid of a name directly under the root `/`.
pub const ROOT_PARENT: Uuid = [0u8; 16];

/// Parent uuid of a flat key: a key without a leading `/` (`.sfs/…`, raw
/// keys).  Its name is the whole key; it has no parent directories.
pub const FLAT_PARENT: Uuid = [0xFFu8; 16];

/// Upper bound on names one binding may carry (hard links).
pub const MAX_BINDING_NAMES: usize = 4096;

/// One name of a unit: the directory it is in and its name there.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NameEntry {
    /// Uuid of the parent directory, [`ROOT_PARENT`] or [`FLAT_PARENT`].
    pub parent: Uuid,
    /// The name in that directory (no `/` unless the parent is [`FLAT_PARENT`]).
    pub name: Vec<u8>,
}

/// The names of a unit and the version vector of that name list.
///
/// A rename, link, unlink or remove changes the list and bumps `vv` with the
/// local alias.  The sync compares `vv`: the dominating list
/// wins; for concurrent lists the one that arrives later wins on that
/// replica, and the divergence is reported.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Binding {
    /// Sorted, without duplicates.  Empty = removed.
    pub names: Vec<NameEntry>,
    /// Version vector of the name list.
    pub vv: VersionVector,
}

impl Binding {
    /// A binding with one name and a fresh dot of `alias`.
    pub fn new_single(entry: NameEntry, alias: crate::version::vector::HostAlias) -> Self {
        let mut vv = VersionVector::new();
        vv.bump(alias).unwrap();
        Binding { names: vec![entry], vv }
    }

    /// `true` for a tombstone (no names left).
    pub fn is_removed(&self) -> bool {
        self.names.is_empty()
    }

    /// Sorts and deduplicates the names (the canonical form).
    pub fn normalize(&mut self) {
        self.names.sort();
        self.names.dedup();
    }

    /// `bind_names:u16 LE | n × (parent[16] | name_len:u16 LE | name) | vv_len:u32 LE | vv`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.names.len() as u16).to_le_bytes());
        for e in &self.names {
            out.extend_from_slice(&e.parent);
            out.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            out.extend_from_slice(&e.name);
        }
        let vv = self.vv.to_bytes();
        out.extend_from_slice(&(vv.len() as u32).to_le_bytes());
        out.extend_from_slice(&vv);
    }

    /// Inverse of [`Self::encode_into`], reading `buf[off..end]`.  Returns
    /// the binding and the offset after it.  Rejects truncation, unsorted or
    /// duplicate names and names that are empty, too long or carry a `/`
    /// under a directory parent.
    pub fn decode_from(buf: &[u8], mut off: usize, end: usize) -> Result<(Binding, usize)> {
        let bad = |what: &str| Error::Integrity(format!("binding: {what}"));
        let take = |off: usize, n: usize| -> Result<&[u8]> {
            if off.checked_add(n).is_none_or(|e| e > end) {
                return Err(Error::Integrity("binding: truncated".into()));
            }
            Ok(&buf[off..off + n])
        };
        let n = u16::from_le_bytes(take(off, 2)?.try_into().unwrap()) as usize;
        off += 2;
        if n > MAX_BINDING_NAMES {
            return Err(bad("too many names"));
        }
        let mut names: Vec<NameEntry> = Vec::with_capacity(n);
        for _ in 0..n {
            let parent: Uuid = take(off, 16)?.try_into().unwrap();
            off += 16;
            let len = u16::from_le_bytes(take(off, 2)?.try_into().unwrap()) as usize;
            off += 2;
            let name = take(off, len)?.to_vec();
            off += len;
            if name.is_empty() {
                return Err(bad("empty name"));
            }
            if parent != FLAT_PARENT && name.contains(&b'/') {
                return Err(bad("name with '/' under a directory"));
            }
            let e = NameEntry { parent, name };
            if names.last().is_some_and(|last| *last >= e) {
                return Err(bad("names not sorted"));
            }
            names.push(e);
        }
        let vv_len = u32::from_le_bytes(take(off, 4)?.try_into().unwrap()) as usize;
        off += 4;
        let vv = VersionVector::from_bytes(take(off, vv_len)?)?;
        off += vv_len;
        Ok((Binding { names, vv }, off))
    }
}

/// Splits a catalog key into its parent path and its name.
///
/// - `/a/b/c` → `(Some("/a/b"), "c")`
/// - `/a` → `(Some(""), "a")`: the parent is the root
/// - `.sfs/x` (no leading `/`) → `(None, ".sfs/x")`: a flat key
pub fn split_key(key: &[u8]) -> (Option<&[u8]>, &[u8]) {
    if key.first() != Some(&b'/') {
        return (None, key);
    }
    let at = key.iter().rposition(|&b| b == b'/').expect("starts with '/'");
    (Some(&key[..at]), &key[at + 1..])
}

// ── CommitBitmap helpers ──────────────────────────────────────────────────────

/// Set bit `frag` in the bitmap (mark fragment as "unchanged since commit").
///
/// Uses **big-endian bit order**: fragment 0 is bit 7 of byte 0 (MSB first).
/// This matches the [`CommitBitmap`] doc and the natural reading order.
pub fn bitmap_set_bit(bits: &mut Vec<u8>, frag: usize) {
    let byte = frag / 8;
    let bit = 7 - (frag % 8);
    while bits.len() <= byte {
        bits.push(0);
    }
    bits[byte] |= 1 << bit;
}

/// Test bit `frag` in the bitmap.  Returns `false` for any out-of-range frag.
pub fn bitmap_get_bit(bits: &[u8], frag: usize) -> bool {
    let byte = frag / 8;
    let bit = 7 - (frag % 8);
    bits.get(byte).map(|b| b & (1 << bit) != 0).unwrap_or(false)
}

/// Clear bit `frag` in the bitmap (mark fragment as "modified after commit").
pub fn bitmap_clear_bit(bits: &mut [u8], frag: usize) {
    let byte = frag / 8;
    let bit = 7 - (frag % 8);
    if let Some(b) = bits.get_mut(byte) {
        *b &= !(1 << bit);
    }
}

// ─── Unit tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CIPHER_NONE, CIPHER_XTS_AES256};

    /// Header suites of a GCM container: content GCM, Meta blocks sealed.
    const ALT: AltSuites = AltSuites { content: CIPHER_AES256_GCM, meta: CIPHER_AES256_GCM };

    fn make_vv(bumps: &[(u16, u32)]) -> VersionVector {
        let mut vv = VersionVector::new();
        for &(alias, count) in bumps {
            for _ in 0..count {
                vv.bump(alias).unwrap();
            }
        }
        vv
    }

    /// Fragment `i`: even ones under GCM with the tag in the record, odd ones
    /// under XTS.
    fn frag(i: u64) -> FragEntry {
        let suite = if i.is_multiple_of(2) { CIPHER_AES256_GCM_RT } else { CIPHER_XTS_AES256 };
        FragEntry {
            version: i + 1,
            mac: [0x40 + i as u8; 32],
            loc: BlockLoc { addr: 0x2000 + i * 0x1000, len: 4096 },
            suite,
            tag: if suite == CIPHER_AES256_GCM_RT { vec![0x80 + i as u8; 16] } else { Vec::new() },
        }
    }

    fn stream(n: u64, pins: usize, fragsize_exp: u8) -> StreamMeta {
        StreamMeta {
            frags: (0..n).map(frag).collect(),
            vv: make_vv(&[(1, 3)]),
            fragsize_exp,
            last_frag_length: if n == 0 { 0 } else { 1024 },
            pins: (0..pins)
                .map(|i| CommitBitmap { commit: [i as u8; 16], bits: vec![0xA5; (n as usize).div_ceil(8)] })
                .collect(),
        }
    }

    fn record(streams: [Option<StreamMeta>; 2]) -> UnitRecord {
        UnitRecord {
            uuid: [7; 16],
            streams,
            parent: None,
            concurrent_strains: Vec::new(),
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            db: None,
            binding: None,
            signed: Signed::V14 { write_epoch: 0, signature: None },
        }
    }

    fn alt_stream(n: u64) -> AltStreamMeta {
        AltStreamMeta {
            unit_map: (1..=n).collect(),
            locations: (0..n).map(|i| BlockLoc { addr: 0x9000 + i * 0x1000, len: 4096 }).collect(),
            vv: make_vv(&[(2, 1)]),
            fragsize_exp: 12,
            last_frag_length: 77,
            pins: vec![CommitBitmap { commit: [5; 16], bits: vec![0x80] }],
            macs: Vec::new(),
            frag_tags: Vec::new(),
        }
    }

    fn alt_record() -> AltRecord {
        let mut meta = alt_stream(1);
        meta.fragsize_exp = 0;
        AltRecord {
            uuid: [9; 16],
            streams: [Some(alt_stream(3)), Some(meta)],
            parent: Some(0x1000),
            concurrent_strains: vec![0x2000],
            content_suite: Some(CIPHER_AES256_GCM),
            frag_suites: Vec::new(),
            signature: Some([0xEE; 64]),
            db: Some(DbHead { store: [1; 16], pk: [2; 16], kind: UnitKind::KvRecord }),
            superseded: vec![0x3000],
            binding: None,
            ws_key_epoch: None,
        }
    }

    fn refix_crc(buf: &mut [u8]) {
        let body = buf.len() - 4;
        let crc = crc32fast::hash(&buf[..body]);
        buf[body..].copy_from_slice(&crc.to_le_bytes());
    }

    fn integrity_msg(r: Result<UnitRecord>) -> String {
        match r {
            Err(Error::Integrity(m)) => m,
            other => panic!("expected Err(Integrity), got {other:?}"),
        }
    }

    #[test]
    fn record_magic_is_distinct() {
        assert_ne!(RECORD_MAGIC, crate::container::header::MAGIC);
        assert!(!crate::alt::record::has_magic(&RECORD_MAGIC));
    }

    #[test]
    fn roundtrip_stream_combinations() {
        let combos = [
            [Some(stream(4, 0, 12)), None],
            [None, Some(stream(2, 1, 0))],
            [Some(stream(8, 2, 12)), Some(stream(1, 1, 0))],
            [Some(stream(0, 0, 12)), None],
            [None, None],
        ];
        for streams in combos {
            for signed in [
                Signed::V14 { write_epoch: 5, signature: None },
                Signed::V14 { write_epoch: 0, signature: Some([3; 64]) },
            ] {
                let mut r = record(streams.clone());
                r.signed = signed;
                r.parent = Some(0xDEAD);
                r.concurrent_strains = vec![1, 2];
                r.superseded = vec![3];
                assert_eq!(UnitRecord::decode(&r.encode(), ALT).unwrap(), r);
            }
        }
    }

    /// A record before v14, written again in the v14 layout (defrag,
    /// re-cipher), decodes to itself; the header suites play no part.
    #[test]
    fn alt_form_roundtrips_in_v14_layout() {
        let r = UnitRecord::from_alt(alt_record(), ALT);
        let bytes = r.encode();
        assert!(bytes.starts_with(&RECORD_MAGIC));
        let other = AltSuites { content: CIPHER_XTS_AES256, meta: CIPHER_NONE };
        assert_eq!(UnitRecord::decode(&bytes, other).unwrap(), r);
    }

    #[test]
    fn signing_payload_of_alt_form_is_the_old_payload() {
        let a = alt_record();
        let r = UnitRecord::from_alt(a.clone(), ALT);
        assert_eq!(r.signing_payload(), crate::alt::record::signing_payload(&a));
        assert_eq!(r.signature(), a.signature);
    }

    /// Suites and tags of `from_alt`: Content `frag_suites`, else
    /// `content_suite`, else `alt.content`, GCM with a tag becomes suite 3;
    /// Meta always `alt.meta` with an empty tag.
    #[test]
    fn from_alt_suites_and_tags() {
        use crate::alt::NO_TAG;
        let suites = |r: &UnitRecord, s: usize| -> Vec<(CipherSuiteId, Vec<u8>)> {
            r.streams[s].as_ref().unwrap().frags.iter().map(|f| (f.suite, f.tag.clone())).collect()
        };

        let mut a = alt_record();
        a.frag_suites = vec![CIPHER_AES256_GCM, CIPHER_XTS_AES256, CIPHER_AES256_GCM];
        a.streams[0].as_mut().unwrap().frag_tags = vec![[1; 16], [2; 16], NO_TAG];
        a.streams[1].as_mut().unwrap().frag_tags = vec![[3; 16]];
        let r = UnitRecord::from_alt(a.clone(), AltSuites { content: CIPHER_NONE, meta: CIPHER_AES256_GCM });
        assert_eq!(
            suites(&r, 0),
            vec![(CIPHER_AES256_GCM_RT, vec![1; 16]), (CIPHER_XTS_AES256, Vec::new()), (CIPHER_AES256_GCM, Vec::new())]
        );
        assert_eq!(suites(&r, 1), vec![(CIPHER_AES256_GCM, Vec::new())], "Meta: alt.meta, never a tag");
        assert!(r.streams.iter().flatten().flat_map(|s| &s.frags).all(|f| f.mac == HOLE_MAC));
        assert_eq!(r.binding, None);

        // content_suite when frag_suites is empty.
        a.frag_suites = Vec::new();
        a.content_suite = Some(CIPHER_XTS_AES256);
        let r = UnitRecord::from_alt(a.clone(), ALT);
        assert!(suites(&r, 0).iter().all(|s| *s == (CIPHER_XTS_AES256, Vec::new())));

        // alt.content when neither is there; its tag rule applies too.  The
        // Meta stream of a container without sealed Meta blocks is NONE.
        a.content_suite = None;
        let r = UnitRecord::from_alt(a.clone(), AltSuites { content: CIPHER_AES256_GCM, meta: CIPHER_NONE });
        assert_eq!(suites(&r, 0)[0], (CIPHER_AES256_GCM_RT, vec![1; 16]));
        assert_eq!(suites(&r, 1), vec![(CIPHER_NONE, Vec::new())]);

        // Locations, versions, geometry and pins are taken over.
        let sm = r.streams[0].as_ref().unwrap();
        let old = a.streams[0].as_ref().unwrap();
        assert_eq!(sm.frags.iter().map(|f| f.version).collect::<Vec<_>>(), old.unit_map);
        assert_eq!(sm.frags.iter().map(|f| f.loc).collect::<Vec<_>>(), old.locations);
        assert_eq!((&sm.vv, sm.fragsize_exp, sm.last_frag_length, &sm.pins), (&old.vv, 12, 77, &old.pins));
    }

    #[test]
    fn crc_mismatch_is_integrity_error() {
        let mut b = record([Some(stream(4, 0, 12)), None]).encode();
        b[12] ^= 0xFF;
        assert!(integrity_msg(UnitRecord::decode(&b, ALT)).contains("CRC mismatch"));
    }

    #[test]
    fn wrong_magic_is_integrity_error() {
        let mut b = record([None, Some(stream(1, 0, 0))]).encode();
        b[0] = b'X';
        integrity_msg(UnitRecord::decode(&b, ALT));
        integrity_msg(UnitRecord::decode(&[], ALT));
    }

    /// Every prefix is an error, with the CRC as stored and with the CRC
    /// fixed over the prefix.
    #[test]
    fn every_truncation_is_an_error() {
        let mut v14 = record([Some(stream(4, 2, 12)), Some(stream(2, 1, 0))]);
        v14.parent = Some(0x1234);
        v14.binding = Some(Binding::new_single(NameEntry { parent: ROOT_PARENT, name: b"f".to_vec() }, 1));
        let alt = UnitRecord::from_alt(alt_record(), ALT);
        for full in [v14.encode(), alt.encode()] {
            for cut in 0..full.len() {
                assert!(UnitRecord::decode(&full[..cut], ALT).is_err(), "cut {cut}");
                if cut >= RECORD_MAGIC.len() + 4 {
                    let mut fixed = full[..cut].to_vec();
                    refix_crc(&mut fixed);
                    assert!(UnitRecord::decode(&fixed, ALT).is_err(), "cut {cut}, CRC fixed");
                }
            }
        }
    }

    #[test]
    fn huge_fragment_count_with_valid_crc_is_error() {
        let r = record([Some(stream(0, 0, 12)), None]);
        let mut b = r.encode();
        // magic | form | uuid | flags | exp | last | vv_len | vv
        let off = 8 + 1 + 16 + 1 + 1 + 4 + 4 + r.streams[0].as_ref().unwrap().vv.to_bytes().len();
        b[off..off + 4].copy_from_slice(&0x0FFF_FFFFu32.to_le_bytes());
        refix_crc(&mut b);
        assert!(integrity_msg(UnitRecord::decode(&b, ALT)).contains("exceeds buffer"));
    }

    #[test]
    fn unknown_stream_flags_and_form_are_errors() {
        let mut b = record([None, None]).encode();
        b[8 + 1 + 16] = 0b0000_0100;
        refix_crc(&mut b);
        assert!(integrity_msg(UnitRecord::decode(&b, ALT)).contains("unknown stream flags"));

        let mut b = record([None, None]).encode();
        b[8] = 3;
        refix_crc(&mut b);
        assert!(integrity_msg(UnitRecord::decode(&b, ALT)).contains("unknown form"));
    }

    #[test]
    fn trailing_bytes_are_error() {
        let mut b = record([Some(stream(1, 0, 12)), None]).encode();
        let at = b.len() - 4;
        b.insert(at, 0);
        refix_crc(&mut b);
        assert!(integrity_msg(UnitRecord::decode(&b, ALT)).contains("trailing"));
    }

    #[test]
    fn hole_carries_hole_mac() {
        let mut r = record([Some(stream(2, 0, 12)), None]);
        r.streams[0].as_mut().unwrap().frags[1].version = 0;
        assert!(integrity_msg(UnitRecord::decode(&r.encode_unchecked(), ALT)).contains("hole with a MAC"));
        r.streams[0].as_mut().unwrap().frags[1].mac = HOLE_MAC;
        assert_eq!(UnitRecord::decode(&r.encode(), ALT).unwrap(), r);
    }

    #[test]
    fn unknown_suite_is_error() {
        let mut r = record([Some(stream(1, 0, 12)), None]);
        let f = &mut r.streams[0].as_mut().unwrap().frags[0];
        f.suite = 7;
        f.tag = Vec::new();
        assert!(integrity_msg(UnitRecord::decode(&r.encode_unchecked(), ALT)).contains("unknown cipher suite"));
        // The same for a record before v14.
        let mut a = alt_record();
        a.content_suite = Some(0xBEEF);
        let b = crate::alt::record::encode(&a);
        assert!(integrity_msg(UnitRecord::decode(&b, ALT)).contains("unknown cipher suite"));
    }

    #[test]
    fn content_fragsize_out_of_range_is_error() {
        for exp in [0u8, 11, 26, 255] {
            let r = record([Some(stream(1, 0, exp)), None]);
            assert!(integrity_msg(UnitRecord::decode(&r.encode_unchecked(), ALT)).contains("fragsize_exp"));
        }
        let meta = record([None, Some(stream(1, 0, 0))]);
        assert_eq!(UnitRecord::decode(&meta.encode(), ALT).unwrap(), meta);
    }

    /// In the old form the record's versions, vv, geometry and NoSQL head are
    /// those of the old payload, and there is no binding.
    #[test]
    fn alt_form_fields_must_match_the_old_payload() {
        let r = UnitRecord::from_alt(alt_record(), ALT);
        let changes: [fn(&mut UnitRecord); 6] = [
            |r| r.streams[0].as_mut().unwrap().frags[0].version += 1,
            |r| {
                r.streams[1].as_mut().unwrap().vv.bump(4).unwrap();
            },
            |r| r.streams[0].as_mut().unwrap().last_frag_length += 1,
            |r| r.db = None,
            |r| r.uuid[0] ^= 1,
            |r| r.streams[1] = None,
        ];
        for (i, change) in changes.iter().enumerate() {
            let mut bad = r.clone();
            change(&mut bad);
            assert!(integrity_msg(UnitRecord::decode(&bad.encode_unchecked(), ALT)).contains("disagrees"), "change {i}");
        }
        let mut bad = r.clone();
        bad.binding = Some(Binding::default());
        assert!(integrity_msg(UnitRecord::decode(&bad.encode_unchecked(), ALT)).contains("binding"));
        // The local part may change freely.
        let mut ok = r.clone();
        ok.streams[0].as_mut().unwrap().frags[0].loc = BlockLoc { addr: 0x7_0000, len: 1 };
        ok.streams[0].as_mut().unwrap().frags[1].suite = CIPHER_XTS_AES256;
        ok.streams[0].as_mut().unwrap().pins.clear();
        ok.parent = None;
        assert_eq!(UnitRecord::decode(&ok.encode(), ALT).unwrap(), ok);
    }

    /// `encode` asserts in debug builds what `decode` refuses.
    #[test]
    #[cfg(debug_assertions)]
    fn encode_asserts_the_invariants_decode_checks() {
        let bad: [fn(&mut UnitRecord); 5] = [
            |r| r.streams[0].as_mut().unwrap().frags[0].tag.truncate(15),
            |r| r.streams[0].as_mut().unwrap().frags[1].tag = vec![1; 16],
            |r| r.streams[0].as_mut().unwrap().frags[0].version = 0,
            |r| r.streams[0].as_mut().unwrap().frags[1].mac = HOLE_MAC,
            |r| r.streams[0].as_mut().unwrap().fragsize_exp = 30,
        ];
        for (i, change) in bad.iter().enumerate() {
            let mut r = record([Some(stream(2, 0, 12)), None]);
            change(&mut r);
            assert!(std::panic::catch_unwind(|| r.encode()).is_err(), "change {i}");
        }
        let mut alt = UnitRecord::from_alt(alt_record(), ALT);
        alt.binding = Some(Binding::default());
        assert!(std::panic::catch_unwind(|| alt.encode()).is_err(), "Alt with a binding");
        let mut alt = UnitRecord::from_alt(alt_record(), ALT);
        alt.streams[0].as_mut().unwrap().frags[0].version += 1;
        assert!(std::panic::catch_unwind(|| alt.encode()).is_err(), "Alt with a changed version");
    }

    #[test]
    fn stream_meta_helpers() {
        let mut sm = stream(2, 0, 12);
        assert_eq!(sm.versions().collect::<Vec<_>>(), vec![1, 2]);
        assert_eq!(sm.frag(1).suite, CIPHER_XTS_AES256);
        sm.frag_mut(0).version = 9;
        assert_eq!(sm.frags[0].version, 9);
        sm.resize(4, CIPHER_AES256_GCM);
        assert_eq!(sm.frags.len(), 4);
        assert_eq!(sm.frags[3], FragEntry::hole(CIPHER_AES256_GCM));
        assert_eq!((sm.frags[3].version, sm.frags[3].mac, sm.frags[3].tag.len()), (0, HOLE_MAC, 0));
        sm.resize(5, CIPHER_AES256_GCM_RT);
        assert!(sm.frags[4].tag.is_empty(), "a hole has no tag, also under suite 3");
        sm.resize(1, CIPHER_NONE);
        assert_eq!(sm.versions().collect::<Vec<_>>(), vec![9]);
        let mut r = record([Some(sm), None]);
        r.streams[0].as_mut().unwrap().resize(3, CIPHER_AES256_GCM_RT);
        assert_eq!(UnitRecord::decode(&r.encode(), ALT).unwrap(), r, "holes are valid entries");
    }

    /// An entry without a block (`loc` of zeros) has no tag: a record that
    /// keeps one is `Err` in `decode` (and `encode` refuses it in debug builds).
    #[test]
    fn entry_without_block_with_a_tag_is_rejected() {
        let r = record([Some(stream(1, 0, 12)), None]);
        let mut enc = r.encode();
        assert_eq!(UnitRecord::decode(&enc, ALT).unwrap(), r);
        // Entry 0: ... addr(8) len(4) suite(2) tag_len(1) tag(16 x 0x80).
        let tag_at = enc.windows(16).position(|w| w == [0x80u8; 16]).expect("the tag in the record");
        let loc_at = tag_at - 1 - 2 - 4 - 8;
        enc[loc_at..loc_at + 12].fill(0);
        refix_crc(&mut enc);
        let msg = integrity_msg(UnitRecord::decode(&enc, ALT));
        assert!(msg.contains("for an entry without a block"), "tag without a block: {msg}");
    }

    #[test]
    fn signing_domain_v14_is_not_an_old_payload_prefix() {
        assert_eq!(SIGNING_DOMAIN_V14, b"sfsu-v14-sig");
        let mut old = b"sfsu-sig".to_vec();
        old.extend_from_slice(&[b'2'; 16]);
        assert!(!old.starts_with(SIGNING_DOMAIN_V14));
        assert!(parse_signing_payload_v14(&old).is_err());
    }

    #[test]
    fn parse_signing_payload_v14_roundtrips() {
        let mut r = record([Some(stream(3, 1, 12)), Some(stream(1, 0, 0))]);
        r.binding = Some(Binding::new_single(NameEntry { parent: ROOT_PARENT, name: b"n".to_vec() }, 2));
        r.db = Some(DbHead { store: [4; 16], pk: [5; 16], kind: UnitKind::Blob });
        r.signed = Signed::V14 { write_epoch: 9, signature: Some([1; 64]) };
        let payload = r.signing_payload();
        assert!(payload.starts_with(SIGNING_DOMAIN_V14));
        let p = parse_signing_payload_v14(&payload).unwrap();
        assert_eq!((p.uuid, &p.binding, p.db, p.write_epoch), (r.uuid, &r.binding, r.db, 9));
        for (sm, ps) in r.streams.iter().zip(&p.streams) {
            let (sm, ps) = (sm.as_ref().unwrap(), ps.as_ref().unwrap());
            assert_eq!((ps.fragsize_exp, ps.last_frag_length, &ps.vv), (sm.fragsize_exp, sm.last_frag_length, &sm.vv));
            let signed: Vec<SignedFrag> = sm.frags.iter().map(|f| SignedFrag { version: f.version, mac: f.mac }).collect();
            assert_eq!(ps.frags, signed);
        }
        let empty = record([None, None]);
        let p = parse_signing_payload_v14(&empty.signing_payload()).unwrap();
        assert!(p.streams.iter().all(Option::is_none));
    }

    #[test]
    fn parse_signing_payload_v14_hostile_input() {
        let mut r = record([Some(stream(3, 0, 12)), Some(stream(2, 0, 0))]);
        r.binding = Some(Binding::new_single(NameEntry { parent: ROOT_PARENT, name: b"n".to_vec() }, 2));
        let payload = r.signing_payload();
        for cut in 0..payload.len() {
            assert!(parse_signing_payload_v14(&payload[..cut]).is_err(), "cut {cut}");
        }
        let mut bad = payload.clone();
        bad[0] ^= 0xFF;
        assert!(parse_signing_payload_v14(&bad).is_err(), "bad domain");
        // frag_count of the Content stream: domain | uuid | flags | exp | last | vv_len | vv
        let off = SIGNING_DOMAIN_V14.len() + 16 + 1 + 1 + 4 + 4 + r.streams[0].as_ref().unwrap().vv.to_bytes().len();
        let mut huge = payload.clone();
        huge[off..off + 4].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        assert!(parse_signing_payload_v14(&huge).is_err(), "huge count");
        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(parse_signing_payload_v14(&trailing).is_err(), "trailing byte");
        let mut hole = r.clone();
        hole.streams[0].as_mut().unwrap().frags[0].version = 0;
        assert!(parse_signing_payload_v14(&hole.signing_payload()).is_err(), "hole with a MAC");
    }
}
