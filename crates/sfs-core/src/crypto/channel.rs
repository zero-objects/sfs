//! SaaS peering — channel derivation.
//!
//! Every peer of one container holds the root key, so every peer derives the
//! same channel without a server-side account secret:
//!
//! ```text
//! channel_id     = HKDF(root_key, "sfs.channel.id.v1")      (public channel name)
//! channel_secret = HKDF(root_key, "sfs.channel.secret.v1")  (access secret)
//! response       = HKDF(secret,   "sfs.channel.resp.v1" ‖ nonce)
//! replica_seed   = HKDF(root_key, "sfs.channel.replica.v1") (Ed25519 seed)
//! ```
//!
//! HKDF-SHA256 with salt `None`.  The relay sees the channel id, the access
//! secret and the challenge transcript, never the root key and never the
//! replica seed: with the key of that seed the replicas of a channel prove to
//! each other, over a connection the relay arranged or passes through, that
//! they hold the root key.  The infos are pairwise distinct and distinct from
//! the P2P domains in [`super::p2p`], so a channel secret is never a P2P auth
//! key.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroize;

pub use super::p2p::ct_eq_32;

fn expand(ikm: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = [0u8; 32];
    hk.expand(info, &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// Derive the channel id (the relay's name for this container) from the root key.
pub fn channel_id(root_key: &[u8; 32]) -> [u8; 32] {
    expand(root_key, b"sfs.channel.id.v1")
}

/// Derive the channel access secret from the root key.
pub fn channel_secret(root_key: &[u8; 32]) -> [u8; 32] {
    expand(root_key, b"sfs.channel.secret.v1")
}

/// Derive the seed of the Ed25519 key the replicas of a channel prove to each
/// other from the root key.
pub fn replica_seed(root_key: &[u8; 32]) -> [u8; 32] {
    expand(root_key, b"sfs.channel.replica.v1")
}

/// Compute the challenge response for `nonce` under the channel `secret`.
///
/// Both sides compute this; the relay compares with [`ct_eq_32`].
pub fn channel_response(secret: &[u8; 32], nonce: &[u8; 32]) -> [u8; 32] {
    let mut info = Vec::with_capacity(19 + 32);
    info.extend_from_slice(b"sfs.channel.resp.v1");
    info.extend_from_slice(nonce);
    expand(secret, &info)
}

/// Channel identity of one container at one key epoch.
///
/// `secret` and `replica_seed` are zeroed on drop.  `Debug` shows the id and
/// the epoch only.
pub struct ChannelKeys {
    /// Public channel id.
    pub id: [u8; 32],
    /// Access secret; never logged.
    pub secret: [u8; 32],
    /// Seed of the key between replicas ([`replica_seed`]); never logged and
    /// never sent, not to the relay either.
    pub replica_seed: [u8; 32],
    /// Key epoch of the root key the channel was derived from.
    pub key_epoch: u64,
}

impl ChannelKeys {
    /// Derive the channel of `root_key` at `key_epoch`.
    pub fn derive(root_key: &[u8; 32], key_epoch: u64) -> Self {
        Self {
            id: channel_id(root_key),
            secret: channel_secret(root_key),
            replica_seed: replica_seed(root_key),
            key_epoch,
        }
    }
}

impl Drop for ChannelKeys {
    fn drop(&mut self) {
        self.secret.zeroize();
        self.replica_seed.zeroize();
    }
}

impl std::fmt::Debug for ChannelKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut id = String::with_capacity(64);
        for b in self.id {
            id.push_str(&format!("{b:02x}"));
        }
        f.debug_struct("ChannelKeys")
            .field("id", &id)
            .field("key_epoch", &self.key_epoch)
            .finish_non_exhaustive()
    }
}
