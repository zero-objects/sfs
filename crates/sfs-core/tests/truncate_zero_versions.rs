//! Truncate to zero keeps the unit's version vector.
//!
//! Before the fix `truncate(path, 0)` replaced the content stream with a
//! fresh one whose version vector was empty.  The next write took dot
//! (alias, 1) again: the block context (uuid, frag, version, key_epoch) of
//! fragments written before, whose ciphertext may still be on disk (GCM nonce
//! and XTS tweak derive from it), and a version at or below the one an
//! earlier commit names, so `read_at_commit` returned the current bytes.
//! The kernel driver already carried the vector (`kernel/sfs_cow.h`).

use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::version::store::Engine;

const KEY: [u8; 32] = [0x6b; 32];

fn scenario(suite: CipherSuiteId) {
    let mut e = Engine::create_in_memory_with_cipher_and_key(suite, KEY).unwrap();
    e.create_unit("/a").unwrap();
    e.write("/a", 0, &[1u8; 10]).unwrap();
    e.truncate("/a", 1).unwrap();
    let c0 = e.commit(&["/a"], "c0", "").unwrap();
    let before = e.history("/a").unwrap();
    e.truncate("/a", 0).unwrap();
    e.write("/a", 0, &[2u8; 8972]).unwrap();

    // Every version after the truncate lies above every version before it.
    let after = e.history("/a").unwrap();
    let newest_before = before.iter().copied().max().unwrap();
    assert!(after[0] > newest_before, "{suite:#x}: version {:#x} after truncate 0, {newest_before:#x} before", after[0]);

    assert_eq!(e.read_at_commit(c0, "/a").unwrap(), [1u8], "{suite:#x}: in the session");
    assert_eq!(e.read("/a").unwrap(), vec![2u8; 8972]);
    let r = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    assert_eq!(r.read_at_commit(c0, "/a").unwrap(), [1u8], "{suite:#x}: after reopen");
    assert_eq!(r.read("/a").unwrap(), vec![2u8; 8972]);
}

#[test]
fn truncate_to_zero_keeps_versions_rising_gcm() {
    scenario(CIPHER_AES256_GCM);
}

#[test]
fn truncate_to_zero_keeps_versions_rising_xts() {
    scenario(CIPHER_XTS_AES256);
}
