//! Generates the `c1` commit fixture for `tests/commit_paths.rs::c1_commit_still_reads`.
use std::path::Path;

use sfs_core::version::store::Engine;

fn main() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let path = out.join("c1_commit.sfs");
    let _ = std::fs::remove_file(&path);
    let mut eng = Engine::create_with_key(&path, [0x11; 32]).expect("create");
    eng.create_unit_with_meta("/a", b"m1").expect("unit");
    eng.write("/a", 0, b"v1").expect("write");
    let c = eng.commit(&["/a"], "c1 fixture", "written by zero-sfs-core 1.0.0-rc.2").expect("commit");
    drop(eng);
    let hex: String = c.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(out.join("c1_commit.id"), format!("{hex}\n")).expect("id");
    println!("{} {hex}", path.display());
}
