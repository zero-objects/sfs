//! Authentication tags of content fragments in the record
//! (format v14).
//!
//! A GCM-sealed fragment is `ciphertext || tag`, 16 bytes longer than its
//! plaintext.  In its block a full fragment of `2^exp` bytes took one block
//! more than `2^exp` (twice the space for units of 4–16 KiB).  Under the suite
//! "GCM, tag in the record" ([`super::CIPHER_AES256_GCM_RT`]) the block holds
//! the ciphertext alone and the record the tag
//! ([`crate::unit::FragEntry::tag`]); a tail copy of the history keeps it in
//! its header.  Over the sync a block still travels as `ciphertext || tag`.
//!
//! Suite 4 ([`super::CIPHER_AES256_GCM_NT`]) keeps its random nonce in front
//! of the tag; `nonce || tag` takes the tag's way everywhere.
//!
//! The length of the tag is a property of the suite
//! ([`super::record_tag_len`]): 28 for [`super::CIPHER_AES256_GCM_NT`], 16 for
//! [`super::CIPHER_AES256_GCM_RT`], 0 for every other suite, whose block holds
//! the whole sealed form.  An empty tag therefore means "nothing to append".

use crate::{Error, Result};

/// Length of a GCM tag.
pub const TAG_LEN: usize = 16;

/// Length of a GCM nonce.
pub const NONCE_LEN: usize = 12;

/// Length of `nonce || tag`, which suite 4 keeps in the record.
pub const NONCE_TAG_LEN: usize = NONCE_LEN + TAG_LEN;

/// Splits the last `tag_len` bytes off `sealed` (`tag_len` =
/// [`super::record_tag_len`] of the fragment's suite).  Returns the bytes for
/// the block and the tag for the record; with `tag_len == 0` the tag is empty
/// and the block is all of `sealed`.
///
/// Returns `Err(Integrity)` when `sealed` is shorter than `tag_len` (a
/// sealed form from a peer that cannot carry the tag of its suite).
pub fn split(sealed: &[u8], tag_len: usize) -> Result<(&[u8], &[u8])> {
    let at = sealed.len().checked_sub(tag_len).ok_or_else(|| {
        Error::Integrity(format!(
            "sealed fragment of {} bytes is shorter than its tag ({tag_len} bytes)",
            sealed.len()
        ))
    })?;
    Ok(sealed.split_at(at))
}

/// [`split`] for an owned buffer.
pub fn detach(mut sealed: Vec<u8>, tag_len: usize) -> Result<(Vec<u8>, Vec<u8>)> {
    let at = split(&sealed, tag_len)?.0.len();
    let tag = sealed.split_off(at);
    Ok((sealed, tag))
}

/// Appends `tag` to the bytes read from a block (nothing for an empty tag).
pub fn attach(block_bytes: &mut Vec<u8>, tag: &[u8]) {
    block_bytes.extend_from_slice(tag);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detach_and_attach() {
        let mut sealed = vec![7u8; 40];
        sealed[39] = 1;
        let (mut ct, tag) = detach(sealed.clone(), TAG_LEN).unwrap();
        assert_eq!((ct.len(), tag.len()), (24, TAG_LEN));
        attach(&mut ct, &tag);
        assert_eq!(ct, sealed);
        assert_eq!(detach(sealed.clone(), 0).unwrap(), (sealed.clone(), Vec::new()), "no tag (XTS, NONE, GCM tag in the block)");
        let mut zero_tag = vec![5u8; 24];
        zero_tag.extend_from_slice(&[0u8; TAG_LEN]);
        assert_eq!(detach(zero_tag, TAG_LEN).unwrap(), (vec![5u8; 24], vec![0u8; TAG_LEN]), "a zero tag is a tag");
        assert_eq!(detach(vec![1u8; 16], TAG_LEN).unwrap(), (Vec::new(), vec![1u8; 16]), "empty ciphertext");
        assert!(detach(vec![1u8; 3], TAG_LEN).is_err(), "shorter than a tag");
        assert!(split(&[1u8; 15], TAG_LEN).is_err(), "shorter than a tag");
    }
}
