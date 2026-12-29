//! What a long session adds to the container.

use sfs_core::container::backend::BASE_BLOCK;
use sfs_core::version::store::Engine;

const KEY: [u8; 32] = [0x42; 32];
const BLOCK: u64 = BASE_BLOCK as u64;
const PATH: &str = "/a/directory/with/a/long/path/and/a/file/in/it.txt";

/// Bytes the forward region grows by per call of `op`, over 100 calls.
fn per_call(e: &mut Engine, mut op: impl FnMut(&mut Engine, u8)) -> u64 {
    for i in 0..20 {
        op(e, i);
    }
    let before = e.alloc_live_hwm();
    for i in 0..100 {
        op(e, i);
    }
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
    (e.alloc_live_hwm() - before) / 100
}

/// A change adds its record and its data, not the catalog nodes of its path:
/// the replaced ones are free with the commit.  Before, each change added a
/// node pair (8 KiB) per byte of the path.
#[test]
fn a_change_does_not_add_catalog_nodes() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit_with_meta(PATH, b"meta").unwrap();
    e.write(PATH, 0, &[1; 5000]).unwrap();
    let write = per_call(&mut e, |e, i| e.write(PATH, 0, &[i; 100]).unwrap());
    assert!(write <= 2 * BLOCK, "write: {write} bytes");
    let meta = per_call(&mut e, |e, i| e.write_meta(PATH, &[i; 100]).unwrap());
    assert!(meta <= 3 * BLOCK, "write_meta: {meta} bytes");
    let rename = per_call(&mut e, |e, _| {
        e.rename(PATH, "/other").unwrap();
        e.rename("/other", PATH).unwrap();
    });
    assert!(rename <= 6 * BLOCK, "two renames: {rename} bytes");
    let back = Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap();
    assert_eq!(back.read(PATH).unwrap(), e.read(PATH).unwrap());
}

/// From the first commit on a container keeps a change set, a trie of its own.
/// A new unit adds one entry to it; the replaced nodes are free with the
/// publish.  Before, each publish with a new unit left them behind (8 KiB, at
/// the first unit 45 KiB).
#[test]
fn the_change_set_does_not_leave_nodes_behind() {
    let grown = |commit: bool| {
        let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
        e.debug_seed_uuids(1);
        e.create_unit(PATH).unwrap();
        if commit {
            e.commit(&[PATH], "c", "").unwrap();
        }
        let mut n = 0;
        per_call(&mut e, |e, _| {
            n += 1;
            e.create_unit(&format!("/new/{n:04}")).unwrap();
        })
    };
    let (without, with) = (grown(false), grown(true));
    assert!(with <= without + BLOCK, "{without} bytes per unit, {with} with a change set");
}
