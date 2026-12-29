//! `defrag` keeps the Writer-Set blob.
//!
//! The blob is a raw block that only the header names.  Defrag built the free
//! space from the catalogs and the unit records and handed the blob's block to
//! the freelist; the next write overwrote it, and the container no longer
//! opened in WriterSet mode ("writer-set: wrong domain tag").

use sfs_core::version::store::Engine;
use sfs_core::version::writerset::WriterSet;
use tempfile::tempdir;

const ROOT: [u8; 32] = [3; 32];
const OWNER: [u8; 32] = [0x11; 32];

fn fill(e: &mut Engine, prefix: &str, tag: u8) {
    for i in 0..3 {
        let path = format!("{prefix}{i}");
        e.create_unit(&path).unwrap();
        e.write(&path, 0, &vec![tag; 30_000]).unwrap();
    }
}

#[test]
fn defrag_keeps_the_writer_set_blob() {
    for evict_first in [false, true] {
        let dir = tempdir().unwrap();
        let p = dir.path().join("w.sfs");
        let mut e = Engine::create_writerset_with_key(&p, ROOT, OWNER).unwrap();
        e.set_local_alias(1);
        fill(&mut e, "/s/f", 1);
        for i in 0..3 {
            e.write(&format!("/s/f{i}"), 100, &[9u8; 5_000]).unwrap();
        }
        e.truncate("/s/f1", 3_000).unwrap();
        if evict_first {
            e.evict(i64::MAX / 4).unwrap();
        }
        e.defrag().unwrap();
        // Allocations after the defrag reuse its gaps.
        fill(&mut e, "/s/g", 7);
        let blob = e.sealed_writer_set_blob().expect("a WriterSet container has a blob");
        WriterSet::open(&blob).expect("the blob in the session");
        drop(e);
        let e = Engine::open_writerset_with_key(&p, ROOT, OWNER).expect("reopen");
        assert_eq!(e.read("/s/g2").unwrap(), vec![7u8; 30_000]);
    }
}
