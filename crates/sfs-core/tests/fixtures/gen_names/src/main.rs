//! Generates the rc.2 fixture for the name binding:
//! `/d/f` = "f", `/d/s/g` = "g", `/top` = "t", directory `/e` (mkdir) with
//! meta "me" and `/e/h` = "h".  `/d` and `/d/s` exist only as path prefixes.
//! Key `[0x22; 32]`, local alias 1.
use std::path::Path;

use sfs_core::version::store::Engine;

fn main() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let path = out.join("names_rc2.sfs");
    let _ = std::fs::remove_file(&path);
    let mut eng = Engine::create_with_key(&path, [0x22; 32]).expect("create");
    eng.set_local_alias(1);
    for (p, data) in [("/d/f", &b"f"[..]), ("/d/s/g", b"g"), ("/top", b"t")] {
        eng.create_unit(p).expect("unit");
        eng.write(p, 0, data).expect("write");
    }
    eng.mkdir_with_meta("/e", b"me").expect("mkdir");
    eng.create_unit("/e/h").expect("unit");
    eng.write("/e/h", 0, b"h").expect("write");
    drop(eng);
    println!("{}", path.display());
}
