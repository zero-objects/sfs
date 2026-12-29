//! Generates the rc.2 fixture with old versions nothing authenticates:
//! without encryption, `/f` is 5000 times "1", then "2", then "3"; a commit
//! names the first.
//! Key `[0x22; 32]`, local alias 1.
use std::path::Path;

use sfs_core::crypto::CIPHER_NONE;
use sfs_core::version::store::Engine;

fn main() {
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let path = out.join("old_rc2.sfs");
    let _ = std::fs::remove_file(&path);
    let mut eng = Engine::create_with_cipher_and_key(&path, CIPHER_NONE, [0x22; 32]).expect("create");
    eng.set_local_alias(1);
    eng.create_unit("/f").expect("unit");
    for (i, c) in b"123".iter().enumerate() {
        eng.write_with_timestamp("/f", 0, &[*c; 5000], 1_000 + i as i64).expect("write");
        if i == 0 {
            eng.commit(&["/f"], "c", "").expect("commit");
        }
    }
    drop(eng);
    println!("{}", path.display());
}
