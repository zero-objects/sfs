//! The default features need no FUSE or WinFsp library: this file compiles and
//! links on every platform without one, and an adapter works there.

use sfs_mount::inode::InodeTable;
use sfs_mount::FsAdapter;

#[test]
fn an_adapter_works_without_a_mount_library() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("c.sfs");
    let adapter = FsAdapter::create(&file, 7, 8).unwrap();
    let root = adapter.getattr(InodeTable::ROOT_INO).unwrap();
    assert_eq!((root.uid, root.gid), (7, 8));
    drop(adapter);
    FsAdapter::open(&file, 7, 8).unwrap();
}
