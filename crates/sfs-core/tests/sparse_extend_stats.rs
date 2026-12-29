//! What `Engine::extend` writes.  The counters are shared by a whole process, and
//! `cargo test` runs the tests of one file in one: this test has a file of its
//! own.  Beside others it failed now and then.
#![cfg(feature = "stats")]

use sfs_core::version::store::Engine;
use tempfile::tempdir;

#[test]
fn sparse_extend_no_bytes_written_stats() {
    use sfs_core::stats::Stats;

    let dir = tempdir().unwrap();
    let mut e = Engine::create(&dir.path().join("t.sfs")).unwrap();
    e.create_unit("/f").unwrap();

    // Write a small initial payload so a fragsize_exp is established.
    let initial = b"hello sfs";
    e.write("/f", 0, initial).unwrap();

    // Snapshot before the extend.
    let before = Stats::snapshot();

    // Extend to 64 MiB — much more than 256 MiB cap that used to exist.
    let target: u64 = 64 * 1024 * 1024;
    e.extend("/f", target).unwrap();

    let after = Stats::snapshot();
    let delta = after.delta(&before);

    // BYTES_WRITTEN must NOT have grown by anything close to the extension size.
    // The fragment size goes with the size, so the one fragment with content is
    // written anew: 4 MiB at this size.
    let slack: u64 = (4 << 20) + (1 << 20);
    assert!(
        delta.bytes_written < slack,
        "{} bytes written: one fragment at most (extended to {})",
        delta.bytes_written,
        target,
    );
}
