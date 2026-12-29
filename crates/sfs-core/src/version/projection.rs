//! Record projection v14: the form in which a unit record travels in the
//! sync ([`crate::version::store::Engine::export_record`],
//! [`crate::version::store::Engine::import_record`]).
//!
//! # Envelope
//!
//! Every envelope names the key epoch it is sealed under, in clear:
//!
//! ```text
//! uuid        [u8; 16]
//! magic       [u8; 4]    b"SFp3"
//! key_epoch   u64 LE
//! GCM:   nonce [u8; 12] | ciphertext || tag
//!        AES-256-GCM under the meta key of the root key of `key_epoch`,
//!        AAD `uuid || "rec-proj-v3" || key_epoch (u64 LE)`
//! other: plaintext
//! ```
//!
//! The envelopes before v14 (without key epoch, and with it since rc.3)
//! and their plaintext are read by [`crate::alt::projection`] alone.
//!
//! # Plaintext
//!
//! A fixed layout without optional tails; all integers little-endian:
//!
//! ```text
//! key_len     u32 | key            the unit's catalog key at the sender
//! form        u8                   1 = signed part v14, 2 = old signed part
//! payload_len u32 | payload        the signed part (`UnitRecord::signing_payload`)
//! sig_flag    u8  | [signature [u8; 64]]
//! meta_flag   u8  | [meta_len u32 | meta]
//! ```
//!
//! - `key`: the names of an Altrecord come from the catalog; the receiver
//!   derives them from this key.  A v14 record names its binding in the
//!   signed part.
//! - `form` agrees with the payload: form 1 exactly when it starts with
//!   [`crate::unit::SIGNING_DOMAIN_V14`].
//! - `sig_flag` is 1 exactly in a signed container (Signed, WriterSet).
//! - `meta_flag` is 1 exactly when the signed part has a Meta stream with a
//!   fragment; `meta` is the metadata in plaintext.  A Meta block is sealed
//!   to its local address, so the receiver seals it anew; its version,
//!   version vector and stored length are in the signed part, and in the
//!   v14 form its MAC.
//!
//! Every other field is read from the signed part: versions, MACs, version
//! vectors and geometry of both streams, binding, NoSQL head and the key
//! epoch of the write.  The plaintext carries no second copy of any of them.

use crate::crypto::AeadAes256Gcm;
use crate::unit::{Uuid, SIGNING_DOMAIN_V14};
use crate::{Error, Result};

/// Envelope magic of the projection v14; the key epoch follows in clear.
pub const MAGIC: [u8; 4] = *b"SFp3";

/// AAD label of the projection v14.
pub const AAD_LABEL: &[u8; 11] = b"rec-proj-v3";

/// `form` byte: the signed part has the v14 form.
const FORM_V14: u8 = 1;

/// `form` byte: the signed part has the old form (Altrecord).
const FORM_ALT: u8 = 2;

/// `uuid | magic | key_epoch`.
const HEAD_LEN: usize = 16 + 4 + 8;

/// AAD of the envelope: `uuid || "rec-proj-v3" || key_epoch (u64 LE)`.
pub fn aad(uuid: &Uuid, key_epoch: u64) -> [u8; 16 + 11 + 8] {
    let mut aad = [0u8; 16 + 11 + 8];
    aad[..16].copy_from_slice(uuid);
    aad[16..27].copy_from_slice(AAD_LABEL);
    aad[27..].copy_from_slice(&key_epoch.to_le_bytes());
    aad
}

/// The key epoch a v14 envelope names in clear; `None` when `opaque` does
/// not start with the v14 head (an envelope before v14).
pub fn key_epoch(opaque: &[u8]) -> Option<u64> {
    if opaque.len() >= HEAD_LEN && opaque[16..20] == MAGIC {
        Some(u64::from_le_bytes(opaque[20..28].try_into().expect("slice is 8 bytes")))
    } else {
        None
    }
}

/// Seals `plaintext` in the v14 envelope of `uuid` at `key_epoch`: with
/// `meta_key` (the meta key of the root key of `key_epoch`) under
/// AES-256-GCM with a fresh random nonce, without in clear.
pub fn seal(uuid: &Uuid, key_epoch: u64, meta_key: Option<&[u8; 32]>, plaintext: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEAD_LEN + 12 + plaintext.len() + 16);
    out.extend_from_slice(uuid);
    out.extend_from_slice(&MAGIC);
    out.extend_from_slice(&key_epoch.to_le_bytes());
    match meta_key {
        Some(k) => {
            let mut nonce = [0u8; 12];
            getrandom::fill(&mut nonce).expect("OS entropy unavailable");
            let ct = AeadAes256Gcm::seal_with_nonce(k, &nonce, &aad(uuid, key_epoch), plaintext);
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
        }
        None => out.extend_from_slice(plaintext),
    }
    out
}

/// Opens a v14 envelope.  `meta_key_of_epoch` gives the meta key of the
/// epoch the envelope names (a GCM container; [`Error::KeyUnavailable`]
/// when the replica holds no key of that epoch); `None` for a container
/// without encryption.  Returns `(uuid, key_epoch, plaintext)`.
///
/// `Err(Integrity)` when `opaque` is not a v14 envelope, is too short, or
/// the GCM tag does not verify.
pub fn open(
    opaque: &[u8],
    meta_key_of_epoch: Option<&dyn Fn(u64) -> Result<[u8; 32]>>,
) -> Result<(Uuid, u64, Vec<u8>)> {
    let key_epoch = key_epoch(opaque)
        .ok_or_else(|| Error::Integrity("record projection: not a v14 envelope".into()))?;
    let uuid: Uuid = opaque[..16].try_into().expect("slice is 16 bytes");
    let body = &opaque[HEAD_LEN..];
    let plain = match meta_key_of_epoch {
        Some(key_of) => {
            let meta_key = key_of(key_epoch)?;
            if body.len() < 12 + 16 {
                return Err(Error::Integrity(
                    "record projection: GCM envelope too short (need nonce and tag)".into(),
                ));
            }
            let nonce: [u8; 12] = body[..12].try_into().expect("slice is 12 bytes");
            AeadAes256Gcm::open_with_nonce(&meta_key, &nonce, &aad(&uuid, key_epoch), &body[12..])?
        }
        None => body.to_vec(),
    };
    Ok((uuid, key_epoch, plain))
}

/// The plaintext of a projection v14 (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordProjection {
    /// The unit's catalog key at the sender.
    pub key: Vec<u8>,
    /// The signed part ([`crate::unit::UnitRecord::signing_payload`]), in
    /// either form.
    pub payload: Vec<u8>,
    /// The signature over `payload`; `Some` exactly in a signed container.
    pub signature: Option<[u8; 64]>,
    /// The metadata in plaintext; `Some` exactly when the signed part has a
    /// Meta stream with a fragment.
    pub meta: Option<Vec<u8>>,
}

impl RecordProjection {
    /// Serializes the plaintext (see the module docs).
    ///
    /// # Panics
    ///
    /// When `key`, `payload` or `meta` is longer than `u32::MAX` bytes.
    pub fn encode(&self) -> Vec<u8> {
        let len = |n: usize| u32::try_from(n).expect("projection field longer than u32::MAX bytes").to_le_bytes();
        let mut out = Vec::with_capacity(
            4 + self.key.len() + 1 + 4 + self.payload.len() + 1 + 64 + 1 + 4 + self.meta.as_ref().map_or(0, Vec::len),
        );
        out.extend_from_slice(&len(self.key.len()));
        out.extend_from_slice(&self.key);
        out.push(if self.payload.starts_with(SIGNING_DOMAIN_V14) { FORM_V14 } else { FORM_ALT });
        out.extend_from_slice(&len(self.payload.len()));
        out.extend_from_slice(&self.payload);
        match &self.signature {
            None => out.push(0),
            Some(sig) => {
                out.push(1);
                out.extend_from_slice(sig);
            }
        }
        match &self.meta {
            None => out.push(0),
            Some(m) => {
                out.push(1);
                out.extend_from_slice(&len(m.len()));
                out.extend_from_slice(m);
            }
        }
        out
    }

    /// Reads the plaintext (see the module docs).
    ///
    /// The input may be hostile (a key holder can seal any plaintext): every
    /// length is checked against the bytes left before it is used.
    /// `Err(Integrity)`, never a panic, on truncation, an unknown form or
    /// flag, a form that disagrees with the payload's domain, and trailing
    /// bytes.  The payload itself is parsed by the importer.
    pub fn decode(buf: &[u8]) -> Result<RecordProjection> {
        let mut r = Cursor { buf, off: 0 };
        let key_len = r.u32("key_len")?;
        let key = r.take(key_len, "key")?.to_vec();
        let form = r.take(1, "form")?[0];
        let payload_len = r.u32("payload_len")?;
        let payload = r.take(payload_len, "payload")?.to_vec();
        let v14 = payload.starts_with(SIGNING_DOMAIN_V14);
        match (form, v14) {
            (FORM_V14, true) | (FORM_ALT, false) => {}
            (FORM_V14 | FORM_ALT, _) => {
                return Err(Error::Integrity(format!(
                    "record projection: form {form} disagrees with the signed part"
                )));
            }
            (other, _) => return Err(Error::Integrity(format!("record projection: unknown form {other}"))),
        }
        let signature = if r.flag("sig_flag")? {
            Some(r.take(64, "signature")?.try_into().expect("slice is 64 bytes"))
        } else {
            None
        };
        let meta = if r.flag("meta_flag")? {
            let meta_len = r.u32("meta_len")?;
            Some(r.take(meta_len, "meta")?.to_vec())
        } else {
            None
        };
        if r.off != buf.len() {
            return Err(Error::Integrity(format!(
                "record projection: {} trailing bytes",
                buf.len() - r.off
            )));
        }
        Ok(RecordProjection { key, payload, signature, meta })
    }
}

/// Bounds-checked cursor over a projection plaintext.
struct Cursor<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize, what: &str) -> Result<&'a [u8]> {
        let end = self
            .off
            .checked_add(n)
            .filter(|&e| e <= self.buf.len())
            .ok_or_else(|| Error::Integrity(format!("record projection: truncated ({what})")))?;
        let s = &self.buf[self.off..end];
        self.off = end;
        Ok(s)
    }

    fn u32(&mut self, what: &str) -> Result<usize> {
        Ok(u32::from_le_bytes(self.take(4, what)?.try_into().expect("slice is 4 bytes")) as usize)
    }

    fn flag(&mut self, what: &str) -> Result<bool> {
        match self.take(1, what)?[0] {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(Error::Integrity(format!("record projection: {what} {other}, expected 0 or 1"))),
        }
    }
}
