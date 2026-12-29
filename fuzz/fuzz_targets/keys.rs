#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_core::crypto::identity::Identity;
use sfs_core::crypto::key_grant::{open_key_grant_full, verify_key_grant};
use sfs_core::crypto::key_ring::KeyRing;

fuzz_target!(|data: &[u8]| {
    let id = Identity::from_seed(&[0x42; 32]);
    let _ = open_key_grant_full(data, &id, &[0x17; 32]);
    let _ = verify_key_grant(data, &[0x17; 32], &[0x17; 32]);
    let _ = KeyRing::open(data, &[7; 32], 1);
});
