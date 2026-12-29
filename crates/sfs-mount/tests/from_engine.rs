//! `FsAdapter::from_engine` is public (1.0.0-rc.3): a process that already owns
//! an `Engine` can wrap it without opening the container a second time.

use sfs_core::version::store::Engine;
use sfs_mount::adapter::FsAdapter;
use sfs_mount::inode::InodeTable;

#[test]
fn from_engine_wraps_engine() {
    let dir = tempfile::tempdir().unwrap();
    let eng = Engine::create_with_key(&dir.path().join("c.sfs"), [0x22; 32]).unwrap();
    let adapter = FsAdapter::from_engine(eng, 501, 20);
    adapter.getattr(InodeTable::ROOT_INO).expect("root attr");
}
