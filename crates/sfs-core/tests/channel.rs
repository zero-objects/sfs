//! SaaS peering — channel derivation.

use sfs_core::crypto::channel::{channel_id, channel_response, channel_secret, replica_seed, ChannelKeys};
use sfs_core::crypto::p2p::derive_p2p_auth_key;
use sfs_core::version::store::Engine;
use tempfile::TempDir;

fn unhex(s: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    assert_eq!(s.len(), 64);
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// The derivations are fixed byte for byte (wire format of the relay, and
/// between replicas).
///
/// Generator (python3, HKDF-SHA256 per RFC 5869; salt `None` acts as 32 zero bytes):
///
/// ```python
/// import hashlib, hmac
/// def hkdf32(ikm, info):
///     prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()
///     return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
/// root = bytes([0x11]) * 32
/// nonce = bytes([0x22]) * 32
/// cid = hkdf32(root, b"sfs.channel.id.v1")
/// sec = hkdf32(root, b"sfs.channel.secret.v1")
/// resp = hkdf32(sec, b"sfs.channel.resp.v1" + nonce)
/// seed = hkdf32(root, b"sfs.channel.replica.v1")
/// print(cid.hex(), sec.hex(), resp.hex(), seed.hex())
/// ```
#[test]
fn channel_derivation_is_fixed() {
    let root = [0x11u8; 32];
    let id = channel_id(&root);
    let secret = channel_secret(&root);
    assert_eq!(id, unhex("bb40a695a890f19ca639d3435e5f6316c99a87e75a8192a596315331b4a98df0"));
    assert_eq!(secret, unhex("90e46b231d091e8ecbb55be9b4006eba9399f44ee11f5840e7f9fab0a2605071"));
    assert_eq!(
        channel_response(&secret, &[0x22u8; 32]),
        unhex("6794d67f7780155172ff83ae278f603b4cba5f1e04d11037285d4c9624ff5427")
    );
    assert_eq!(replica_seed(&root), unhex("a31cd3eb030c7d76cb7e499f9c26419da967df69e055aa33a5ac1ed40cc05735"));
    let keys = ChannelKeys::derive(&root, 4);
    assert_eq!((keys.id, keys.secret, keys.replica_seed, keys.key_epoch), (id, secret, replica_seed(&root), 4));
}

#[test]
fn channel_differs_from_p2p() {
    let k = [0x11u8; 32];
    assert_ne!(channel_secret(&k), derive_p2p_auth_key(&k));
    assert_ne!(channel_id(&k), channel_secret(&k));
    // The relay knows the id and the secret.
    assert!(![channel_id(&k), channel_secret(&k), derive_p2p_auth_key(&k)].contains(&replica_seed(&k)));
}

#[test]
fn rotate_changes_channel() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("c.sfs");
    let mut e = Engine::create_with_key(&path, [0x61; 32]).unwrap();
    let before = e.channel_keys().unwrap();
    assert_eq!(before.id, channel_id(&[0x61; 32]));
    e.rotate_root_key(&[0x62; 32]).unwrap();
    let after = e.channel_keys().unwrap();
    assert_ne!(before.id, after.id);
    assert_ne!(before.secret, after.secret);
    assert_eq!(after.key_epoch, before.key_epoch + 1);
    assert_eq!(after.id, channel_id(&[0x62; 32]));
}
