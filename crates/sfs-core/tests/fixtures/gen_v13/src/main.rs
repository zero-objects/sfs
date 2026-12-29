//! Generates the v13 fixture (`v13.sfs`) with the engine of commit 6451507:
//! unsigned container, GCM, root key `[0x13; 32]`, local alias 1, three
//! units: `/x` = "v13-x", `/y` = "v13-y", and `/z` = `bytes(3, 64 KiB)` (four
//! fragments of 16 KiB) with metadata "v13-zm".  No commit.
//! The output directory is the first argument (default: `..` of the crate).
use std::path::{Path, PathBuf};

use sfs_core::crypto::CIPHER_AES256_GCM;
use sfs_core::version::store::Engine;

/// The pattern of the rc.2 generator (`gen_rc2`).
fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn main() {
    let out: PathBuf = std::env::args_os()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".."));
    let path = out.join("v13.sfs");
    let _ = std::fs::remove_file(&path);
    let mut eng = Engine::create_with_cipher_and_key(&path, CIPHER_AES256_GCM, [0x13; 32]).expect("create");
    eng.set_local_alias(1);
    for (p, data) in [("/x", &b"v13-x"[..]), ("/y", b"v13-y")] {
        eng.create_unit(p).expect("unit");
        eng.write(p, 0, data).expect("write");
    }
    eng.create_unit_with_meta("/z", b"v13-zm").expect("unit /z");
    eng.write("/z", 0, &bytes(3, 64 * 1024)).expect("write /z");
    drop(eng);
    println!("{}", path.display());
}
