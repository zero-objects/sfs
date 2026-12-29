//! `export_block` serves a version only from a head that names it.
//!
//! A write over a fragment overwrites its live slot in place (D-17) when the
//! old version is not pinned.  The record of the old version still names that
//! slot.  `export_block` walked the record chain and served the new version's
//! bytes under the old version: a GCM reader failed authentication, an XTS
//! reader got wrong bytes.

use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::version::store::Engine;
use tempfile::tempdir;

const K: [u8; 32] = [0x41; 32];

fn run(name: &str, suite: CipherSuiteId) {
    let dir = tempdir().unwrap();
    let mut e = Engine::create_with_cipher_and_key(&dir.path().join("e.sfs"), suite, K).unwrap();
    e.create_unit("/f").unwrap();
    e.write("/f", 0, &vec![1u8; 20_000]).unwrap();
    let uuid = e.uuid_for_path("/f").unwrap();
    let v = |e: &Engine| e.sync_manifest().unwrap().into_iter().find(|u| u.uuid == uuid).unwrap().frag_versions;
    let v1 = v(&e)[0];
    e.export_block(uuid, 0, v1).unwrap();
    e.write("/f", 0, &vec![2u8; 20_000]).unwrap();
    let v2 = v(&e)[0];
    assert_ne!(v1, v2);
    e.export_block(uuid, 0, v2).unwrap();
    match e.export_block(uuid, 0, v1) {
        Err(sfs_core::Error::NotFound(_)) => {}
        other => panic!("{name}: export_block of the overwritten version: {:?}", other.map(|(ct, s)| (ct.len(), s))),
    }
}

#[test]
fn an_overwritten_version_is_not_exported() {
    run("gcm", CIPHER_AES256_GCM);
    run("xts", CIPHER_XTS_AES256);
}
