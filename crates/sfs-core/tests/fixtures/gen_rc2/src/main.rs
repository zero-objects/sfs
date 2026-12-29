//! Generates the rc.2 fixtures for the readers of the old layouts
//! (`sfs_core::alt`, format consolidation v14):
//!
//! - `signed_rc2.sfs`: WriterSet container, root key `[0xA0; 32]`, owner A
//!   (signing seed `[0x11; 32]`: Ed25519 key `keypair_from_seed`), member B
//!   (identity seed `[0x22; 32]`: signing key `Identity::from_seed(..)
//!   .signing_pubkey()`, joined with a v1 key grant).  Unit `/a` (200 KiB, written by A) and `/b`
//!   (3 MiB, written by B); content `bytes(1, 200 KiB)` and
//!   `bytes(2, 3 MiB)`.  Local alias of A is 1, of B 2.
//! - `projections_rc2.bin`: `export_record` of `/a` and `/b`, one entry per
//!   unit, all integers little-endian:
//!   `uuid[16] | vv_len u32 | vv | len u32 | projection`.
//!   `vv` is `VersionVector::to_bytes()` of `unit_sync_state(uuid).vv`, the
//!   version vector of the content stream (rc.2 encoding: `count u16 | count ×
//!   (alias u16 | sync_id u64)`, sorted by alias).
//! - `rotated_small_rc2.sfs`: a container of its own, unsigned, created with
//!   root key `[0xC0; 32]` (`Engine::create_with_key`, rc.2 default content
//!   cipher), local alias 1, one unit `/s` = `bytes(4, 16 KiB)`; then
//!   `rotate_root_key` to `[0xC1; 32]` (rc.2, D-12).  The container is at key
//!   epoch 1 and opens with `[0xC1; 32]`; rc.2 has no key ring, so the key of
//!   epoch 0 is not in it.  For the lift (format consolidation v14, task 9:
//!   a container without the key of epoch 0 is not lifted).
//! - `rotated_small_rc2.grant_v1`: the key grant v1 (rc.2 `Engine::grant_read`,
//!   magic `sfsu-grant`, 110 bytes) of `rotated_small_rc2.sfs` for the grantee
//!   with identity seed `[0x5A; 32]` (X25519 key `Identity::from_seed(..)
//!   .x25519_pubkey()`): the owner opens the container with `[0xC1; 32]` and
//!   grants it; the grant carries root key `[0xC1; 32]` and key epoch 1.  The
//!   owner opens a copy in a directory of its own, removed afterwards:
//!   `rotated_small_rc2.sfs` keeps its bytes.  For the v1 grantee of a
//!   container that has no integrity key (format consolidation v14).
//!
//! Arguments: the output directory (default: `..` of the crate), then the
//! fixtures to write: `signed` (`signed_rc2.sfs` and `projections_rc2.bin`),
//! `rotated_small` and/or `grant_v1` (reads `rotated_small_rc2.sfs` from the
//! output directory); without any, all of them.  Every run writes new uuids
//! and nonces: write only the fixture that is new, the others keep their
//! bytes.
use std::path::{Path, PathBuf};

use sfs_core::crypto::Identity;
use sfs_core::version::store::Engine;

const ROOT: [u8; 32] = [0xA0; 32];
const SEED_A: [u8; 32] = [0x11; 32];
const SEED_B: [u8; 32] = [0x22; 32];
const ROOT_SMALL: [u8; 32] = [0xC0; 32];
const ROOT_SMALL_ROTATED: [u8; 32] = [0xC1; 32];
const SEED_GRANTEE: [u8; 32] = [0x5A; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn main() {
    let mut args = std::env::args_os().skip(1);
    let out: PathBuf = args
        .next()
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".."));
    let which: Vec<String> = args.map(|a| a.to_string_lossy().into_owned()).collect();
    let wanted = |name: &str| which.is_empty() || which.iter().any(|w| w == name);
    for w in &which {
        assert!(
            w == "signed" || w == "rotated_small" || w == "grant_v1",
            "unknown fixture {w:?} (signed, rotated_small, grant_v1)"
        );
    }
    if wanted("signed") {
        signed(&out);
    }
    if wanted("rotated_small") {
        rotated_small(&out);
    }
    if wanted("grant_v1") {
        grant_v1(&out);
    }
}

fn signed(out: &Path) {
    let path = out.join("signed_rc2.sfs");
    let _ = std::fs::remove_file(&path);

    // A creates the container, adds B, writes /a.
    let mut a = Engine::create_writerset_with_key(&path, ROOT, SEED_A).expect("create");
    a.set_local_alias(1);
    let id_b = Identity::from_seed(&SEED_B);
    a.add_writer(id_b.signing_pubkey()).expect("add_writer");
    let grant = a.grant_read(&id_b.x25519_pubkey()).expect("grant");
    a.create_unit("/a").expect("unit /a");
    a.write("/a", 0, &bytes(1, 200 * 1024)).expect("write /a");
    drop(a);

    // B joins with the grant and writes /b.
    let mut b = Engine::open_with_grant_and_signing(&path, &grant, &SEED_B).expect("open as B");
    b.set_local_alias(2);
    b.create_unit("/b").expect("unit /b");
    b.write("/b", 0, &bytes(2, 3 * 1024 * 1024)).expect("write /b");

    let mut bin = Vec::new();
    for key in ["/a", "/b"] {
        let uuid = b.uuid_for_path(key).expect("uuid");
        let vv = b.unit_sync_state(uuid).expect("state").expect("unit exists").vv.to_bytes();
        let projection = b.export_record(key.as_bytes()).expect("export_record");
        bin.extend_from_slice(&uuid);
        bin.extend_from_slice(&(vv.len() as u32).to_le_bytes());
        bin.extend_from_slice(&vv);
        bin.extend_from_slice(&(projection.len() as u32).to_le_bytes());
        bin.extend_from_slice(&projection);
    }
    drop(b);
    std::fs::write(out.join("projections_rc2.bin"), &bin).expect("write projections");
    println!("{}", path.display());
}

fn rotated_small(out: &Path) {
    let path = out.join("rotated_small_rc2.sfs");
    let _ = std::fs::remove_file(&path);
    let mut e = Engine::create_with_key(&path, ROOT_SMALL).expect("create");
    e.set_local_alias(1);
    e.create_unit("/s").expect("unit /s");
    e.write("/s", 0, &bytes(4, 16 * 1024)).expect("write /s");
    e.rotate_root_key(&ROOT_SMALL_ROTATED).expect("rotate_root_key");
    drop(e);
    println!("{}", path.display());
}

fn grant_v1(out: &Path) {
    let src = out.join("rotated_small_rc2.sfs");
    let work = out.join("gen_rc2_grant_v1.tmp");
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir(&work).expect("work directory");
    let copy = work.join("rotated_small_rc2.sfs");
    std::fs::copy(&src, &copy).expect("copy rotated_small_rc2.sfs");
    let e = Engine::open_with_key(&copy, ROOT_SMALL_ROTATED).expect("open with [0xC1; 32]");
    let grantee = Identity::from_seed(&SEED_GRANTEE);
    let grant = e.grant_read(&grantee.x25519_pubkey()).expect("grant_read");
    drop(e);
    std::fs::remove_dir_all(&work).expect("remove work directory");
    let path = out.join("rotated_small_rc2.grant_v1");
    std::fs::write(&path, &grant).expect("write grant");
    println!("{} ({} bytes)", path.display(), grant.len());
}
