//! Many small writes in WAL mode do not let the container grow out of proportion.
use sfs_core::version::store::Engine;
use tempfile::tempdir;
#[test]
fn wal_store_growth_per_small_block() {
    let dir = tempdir().unwrap();
    let p = dir.path().join("s.sfs");
    let mut e = Engine::create(&p).unwrap();
    e.enable_wal().unwrap();
    let blk = vec![7u8; 4096]; // one 4 KiB unit per block, as the server keeps them
    for i in 0..300 {
        let path = format!("/b/{i}");
        e.create_unit(&path).unwrap();
        e.write(&path, 0, &blk).unwrap();
    }
    drop(e);
    let sz = std::fs::metadata(&p).unwrap().len();
    // The WAL region alone is 8 MiB.
    assert!(sz < 200 << 20, "{} MiB for 1.2 MiB of content", sz >> 20);
}
