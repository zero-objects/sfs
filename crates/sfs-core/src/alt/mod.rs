//! Readers of the layouts before v14, in one place.
//!
//! The layouts written until the v14 consolidation (rc.1, rc.2 and the
//! interim form of v13) are read here and nowhere else.  Nothing in this
//! module changes behavior: each function is the code that read the layout
//! before, moved.
//!
//! # Overview
//!
//! Each row names a form the module reads, the code that reads it, and the
//! v14 form it is mapped to.  Nothing outside this module (and the mapping
//! functions it names) reads these forms.
//!
//! | Old form | Where | Read by | Mapped to |
//! |---|---|---|---|
//! | Unit record, magic `sfsu\x00r1\x00`, with the interim fields of v13 (`binding`, `macs`, `frag_tags`, `frag_suites`, `content_suite`, `ws_key_epoch`, payload tails `sfsu-mac`, `sfsu-ke`) | [`record`] | [`record::decode`], [`record::parse_payload`] | [`record::AltRecord`], then [`crate::unit::UnitRecord::from_alt`]: `Signed::Alt` (payload and signature unchanged), no MAC (`HOLE_MAC`), no binding; the suite of a Content fragment is `frag_suites[i]`, else `content_suite`, else the container's suite; it becomes suite 3 with the tag of `frag_tags[i]` only when that suite is `CIPHER_AES256_GCM` and the tag is not `NO_TAG`, otherwise the suite stays and the tag is dropped (`unit.rs`, `from_alt`) |
//! | Record projection, envelope without key epoch (`uuid \| nonce \| ct`, AAD `rec-proj-v1`) and with key epoch (`uuid \| "SFe1" \| key_epoch \| nonce \| ct`, AAD `rec-proj-v2`), plaintext with the trailers `MSx1` and `BDx1` | [`projection`] | [`projection::open`], [`projection::open_keyed`], [`projection::parse`] | [`projection::to_v14`] gives a [`crate::version::projection::RecordProjection`] (v14 envelope `SFp3`, AAD `rec-proj-v3`) with the old signed part carried as it is |
//! | Tail block `b2` (no tag) and `b3` (tag, no suite) | [`tail`] | [`tail::decode`] (through [`crate::version::store::EvictedBlock::decode`]) | [`crate::version::store::EvictedBlock`]: `b2` with the empty tag and the container's suite; `b3` with a tag of zeros likewise, with another tag as suite 3 |
//! | Header slot v12 (183-byte body) and v13 (215-byte body of commit 6451507, 231-byte body with `key_ring`) | [`header`] | [`header::from_wire`], [`header::decode_slot`] | [`crate::container::header::ContainerHeader`] with the fields the slot lacks at their "not recorded" value (`frontier` 0, `changes_root` unknown, `commit_head` and `key_ring` zero for v12); [`header::encode_v12_slot`] writes the v12 slot of a sealed archive |
//! | Writer-Set blob, tag `sfsu-wset`, with or without `removed_at` | [`writerset`] | [`writerset::open`] (through [`crate::version::writerset::WriterSet::open`]) | [`crate::version::writerset::WriterSet`], `removed_at` all 0 where the blob has none; the blob on disk stays until the owner changes the set |
//! | Grant v1, magic `sfsu-grant`, 110 bytes (no integrity key) | [`key`] | [`key::open_grant_v1`], [`key::grant_v1_key_epoch`] | `(root_key, key_epoch)` for a container that is not lifted, in every sign mode (Unsigned included); on v14 [`crate::crypto::key_grant::open_key_grant_full`] refuses it with the remedy |
//! | Key ring versions 1 and 2 (integrity key absent or optional) | [`key`] | [`key::open_ring`] | [`key::AltRing`]; the lift writes the ring in version 3 ([`crate::crypto::key_ring::KeyRing`]) |
//!
//! The lift ([`crate::version::store::Engine::upgrade`], run by every
//! changing operation) brings a container of these forms to v14 in one header
//! commit.  Records, history, the Writer-Set blob and tail blocks are not
//! rewritten by it; they are read through this module until the operation
//! that changes them writes the v14 form.
//!
//! - [`record`]: the unit record with its interim fields and the signed
//!   payload (`UnitRecord` before v14, now `AltRecord`).
//! - [`projection`]: the record-projection envelope (with and without key
//!   epoch) and the plaintext with its trailers.
//! - [`tail`]: tail blocks `b2` and `b3`.
//! - [`header`]: header slots v12 and v13.
//! - [`writerset`]: Writer-Set blobs with the tag `sfsu-wset`.
//! - [`key`]: key-ring blobs of versions 1 and 2 and grant v1.

/// A detached authentication tag of the layouts before v14: the GCM tag of a
/// fragment whose block holds the ciphertext alone (record field `frag_tags`
/// of the interim form of v13, tail block `b3`).
pub type FragTag = [u8; crate::crypto::tag::TAG_LEN];

/// The tag of zeros in the layouts before v14: no detached tag, the block
/// holds the whole sealed form (XTS, NONE, GCM written before the field).
/// In the v14 model it is the empty tag ([`crate::unit::FragEntry::tag`]).
pub const NO_TAG: FragTag = [0u8; crate::crypto::tag::TAG_LEN];

pub mod header;
pub mod key;
pub mod projection;
pub mod record;
pub mod tail;
pub mod writerset;
