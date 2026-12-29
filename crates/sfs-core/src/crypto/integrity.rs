//! Integrity key and fragment MACs.
//!
//! A signed record names a MAC over the plaintext of every fragment of its
//! streams.  A replica that holds the content key but no accepted signing
//! identity can seal blocks that open under the content key; the
//! MAC in the signed payload binds the bytes to the writer's signature, so
//! the other replicas reject such a block.
//!
//! The MAC key does not change with a re-key: it is derived from the root key
//! of key epoch 0, and a re-key or a grant carries it on (`KeyRing`, grant
//! v2).  Re-sealing a block under a new key, another suite or another place
//! keeps its MAC, so the writer's signature stays valid.  Knowing the key
//! gives no power to forge: a block must still match the MAC the writer
//! signed.
//!
//! ```text
//! k_int = HKDF-SHA256(ikm = root_key of key epoch 0,
//!                     salt = "sfs-integrity-salt-v1", info = "sfs-integrity-v1")
//! mac   = HMAC-SHA256(k_int, "sfs-frag-mac-v1" | uuid[16] | stream_kind u8
//!                     | frag u32 LE | version u64 LE | len u32 LE | bytes[len])
//! ```
//!
//! `bytes` are the fragment's plaintext without its trailing zero bytes.
//! Padding (suite minimum, `pad_blocks`) is zeros, and a fragment that was the
//! last one and became a middle one when the unit grew past it keeps its
//! version while its logical length grows by zeros; without the trailing
//! zeros all of these give one MAC.  Reads fill a fragment's logical length
//! with zeros past its stored bytes, so two plaintexts with one MAC read the
//! same.  A hole (version 0) has the MAC [`HOLE_MAC`].

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;

/// Length of a fragment MAC.
pub const MAC_LEN: usize = 32;

/// A fragment MAC.
pub type FragMac = [u8; MAC_LEN];

/// The MAC a hole (version 0) carries.
pub const HOLE_MAC: FragMac = [0u8; MAC_LEN];

const DOMAIN: &[u8] = b"sfs-frag-mac-v1";

/// Derives the integrity key from the root key of key epoch 0.
pub fn derive_integrity_key(epoch0_root_key: &[u8; 32]) -> [u8; 32] {
    use hkdf::Hkdf;
    let hk = Hkdf::<Sha256>::new(Some(b"sfs-integrity-salt-v1"), epoch0_root_key);
    let mut out = [0u8; 32];
    hk.expand(b"sfs-integrity-v1", &mut out)
        .expect("HKDF expand: 32 bytes is always a valid output length");
    out
}

/// Length of a container id.
pub const CONTAINER_ID_LEN: usize = 16;

/// Names a container in what its owner and its writers sign: the Writer-Set,
/// the signed part of a record, a key grant.
pub type ContainerId = [u8; CONTAINER_ID_LEN];

/// No container: a Writer-Set of the form before v14 names none.
pub const NO_CONTAINER: ContainerId = [0u8; CONTAINER_ID_LEN];

const CONTAINER_ID_DOMAIN: &[u8] = b"sfs-container-id-v1";

/// The id of the container with the integrity key `k_int`: the first 16 bytes
/// of `HMAC-SHA256(k_int, "sfs-container-id-v1")`.  All replicas have the
/// same, before and after a re-key; it shows nothing of the key.
///
/// One owner key signs for every container of its owner.  Without the id a
/// Writer-Set, a record or a grant signed for one of them counted in the
/// others: a reader of one container that writes in another could make itself
/// a writer there.
pub fn container_id(k_int: &[u8; 32]) -> ContainerId {
    let mut m = Hmac::<Sha256>::new_from_slice(k_int).expect("HMAC accepts any key length");
    m.update(CONTAINER_ID_DOMAIN);
    let mut out = NO_CONTAINER;
    out.copy_from_slice(&m.finalize().into_bytes()[..CONTAINER_ID_LEN]);
    out
}

/// The MAC of fragment `frag` of stream `stream_kind` of unit `uuid` at
/// `version` over its plaintext `bytes` (padded or not, see the module docs).
pub fn frag_mac(k_int: &[u8; 32], uuid: &[u8; 16], stream_kind: u8, frag: u32, version: u64, bytes: &[u8]) -> FragMac {
    if version == 0 {
        return HOLE_MAC;
    }
    let bytes = &bytes[..bytes.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1)];
    let mut m = Hmac::<Sha256>::new_from_slice(k_int).expect("HMAC accepts any key length");
    m.update(DOMAIN);
    m.update(uuid);
    m.update(&[stream_kind]);
    m.update(&frag.to_le_bytes());
    m.update(&version.to_le_bytes());
    m.update(&(bytes.len() as u32).to_le_bytes());
    m.update(bytes);
    let mut out = [0u8; MAC_LEN];
    out.copy_from_slice(&m.finalize().into_bytes());
    out
}

/// Compares two MACs in constant time.
pub fn mac_eq(a: &FragMac, b: &FragMac) -> bool {
    let mut d = 0u8;
    for i in 0..MAC_LEN {
        d |= a[i] ^ b[i];
    }
    std::hint::black_box(d) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_id_is_fixed() {
        // The kernel driver derives the same (`sfs_sign.c`).
        let hex: String = container_id(&[7; 32]).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "36a3f735de18a966dcdaa467b3c94576");
        assert_ne!(container_id(&[7; 32]), container_id(&[8; 32]));
    }

    #[test]
    fn mac_binds_every_input() {
        let k = derive_integrity_key(&[1; 32]);
        let base = frag_mac(&k, &[2; 16], 0, 3, 4, b"bytes");
        assert_ne!(base, frag_mac(&derive_integrity_key(&[9; 32]), &[2; 16], 0, 3, 4, b"bytes"));
        assert_ne!(base, frag_mac(&k, &[3; 16], 0, 3, 4, b"bytes"));
        assert_ne!(base, frag_mac(&k, &[2; 16], 1, 3, 4, b"bytes"));
        assert_ne!(base, frag_mac(&k, &[2; 16], 0, 4, 4, b"bytes"));
        assert_ne!(base, frag_mac(&k, &[2; 16], 0, 3, 5, b"bytes"));
        assert_ne!(base, frag_mac(&k, &[2; 16], 0, 3, 4, b"bytez"));
        assert_eq!(base, frag_mac(&k, &[2; 16], 0, 3, 4, b"bytes\0\0"), "padding is not part of it");
        assert_ne!(base, frag_mac(&k, &[2; 16], 0, 3, 4, b"bytes\0x"));
        assert_eq!(frag_mac(&k, &[2; 16], 0, 3, 0, b"x"), HOLE_MAC);
        assert!(mac_eq(&base, &frag_mac(&k, &[2; 16], 0, 3, 4, b"bytes")));
    }
}
