//! Root-key rotation keeps the meta stream readable.
//!
//! A sealed meta block (`nonce ‖ ct ‖ tag` under the meta key derived from the
//! root key, AAD = uuid ‖ address ‖ version) was carried verbatim by
//! `rotate_root_key`, so after the rotation every unit's metadata — file
//! attributes, xattrs, symlink targets in the mount — failed GCM
//! authentication, also after reopening with the new key.  Present in
//! 1.0.0-rc.2.  Found by tests/scenario_model.rs (extended, seed 1).

use sfs_core::version::store::Engine;
use tempfile::tempdir;

const K1: [u8; 32] = [0x71; 32];
const K2: [u8; 32] = [0x72; 32];
const K3: [u8; 32] = [0x73; 32];

#[test]
fn rotation_keeps_meta_readable() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("r.sfs");
    let units = [
        ("/dir", None, b"meta of a meta-only unit".to_vec()),
        ("/file", Some(vec![7u8; 20_000]), b"meta of a file".to_vec()),
        ("/big", Some(vec![9u8; 300_000]), vec![0x5a; 300]),
    ];
    {
        let mut eng = Engine::create_with_key(&file, K1).unwrap();
        for (path, content, meta) in &units {
            eng.create_unit(path).unwrap();
            if let Some(c) = content {
                eng.write(path, 0, c).unwrap();
            }
            eng.write_meta(path, meta).unwrap();
        }
        eng.create_unit("/plain").unwrap();
        eng.rotate_root_key(&K2).unwrap();
        for (path, _, meta) in &units {
            assert_eq!(eng.read_meta(path).unwrap().as_deref(), Some(meta.as_slice()), "{path} after rotation");
        }
        assert_eq!(eng.read_meta("/plain").unwrap(), None);
        // A second rotation in the same session, then a meta write.
        eng.rotate_root_key(&K3).unwrap();
        eng.write_meta("/file", b"after two rotations").unwrap();
    }
    let eng = Engine::open_with_key(&file, K3).unwrap();
    for (path, content, meta) in &units {
        let want: &[u8] = if *path == "/file" { b"after two rotations" } else { meta };
        assert_eq!(eng.read_meta(path).unwrap().as_deref(), Some(want), "{path} after reopen");
        if let Some(c) = content {
            assert_eq!(&eng.read(path).unwrap(), c, "{path} content");
        }
    }
    assert!(Engine::open_with_key(&file, K1).is_err(), "the old key no longer opens");
}
