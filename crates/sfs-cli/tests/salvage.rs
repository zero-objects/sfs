//! `sfs salvage`: a container opened with a password, copied by the program.

use std::path::Path;
use std::process::{Command, Output};

use sfs_core::version::store::Engine;

fn sfs(args: &[&Path], password: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sfs"))
        .args(["salvage", "--password"])
        .args(args)
        .env("SFS_PASSWORD", password)
        .output()
        .unwrap()
}

#[test]
fn the_copy_opens_with_the_same_password() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (dir.path().join("old.sfs"), dir.path().join("new.sfs"));
    let salt = sfs_core::crypto::generate_salt().unwrap();
    let key = sfs_core::crypto::derive_root_key(b"secret", &salt).unwrap();
    let mut e = Engine::create_with_cipher_key_and_salt(&old, sfs_core::crypto::CIPHER_AES256_GCM, key, salt).unwrap();
    e.create_unit("/d/f").unwrap();
    e.write("/d/f", 0, &[7; 9000]).unwrap();
    let loc = e.read_record_at(e.head_record_addr("/d/f").unwrap()).unwrap().streams[0].as_ref().unwrap().frags[1].loc;
    drop(e);

    let done = sfs(&[&old, &new], "secret");
    let said = String::from_utf8(done.stdout).unwrap();
    assert_eq!(done.status.code(), Some(0), "{said}");
    assert!(said.contains("1 files, 1 directories"), "{said}");
    assert_eq!(sfs_core::peek_container_salt(&new).unwrap(), Some(salt));
    let e = Engine::open_with_key(&new, key).unwrap();
    assert_eq!(e.read("/d/f").unwrap(), [7; 9000]);
    drop(e);

    // It does not write over a file that is there.
    let kept = std::fs::read(&new).unwrap();
    assert_eq!(sfs(&[&old, &new], "secret").status.code(), Some(1));
    assert!(std::fs::read(&new).unwrap() == kept);
    std::fs::remove_file(&new).unwrap();
    // A wrong password, one argument.
    assert_eq!(sfs(&[&old, &new], "wrong").status.code(), Some(1));
    assert!(!new.exists());
    assert_eq!(sfs(&[&old], "secret").status.code(), Some(2));

    // Damage is named and gives its own exit code.
    let mut raw = std::fs::read(&old).unwrap();
    raw[loc.addr as usize..][..64].fill(0);
    std::fs::write(&old, raw).unwrap();
    let done = sfs(&[&old, &new], "secret");
    let said = String::from_utf8(done.stdout).unwrap();
    assert_eq!(done.status.code(), Some(3), "{said}");
    assert!(said.contains("lost: /d/f bytes 4096..8192"), "{said}");
}

/// The copy of a signed container whose header is lost says that nothing of it
/// was checked.
#[test]
fn unchecked_signatures_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (dir.path().join("old.sfs"), dir.path().join("new.sfs"));
    let salt = sfs_core::crypto::generate_salt().unwrap();
    let key = sfs_core::crypto::derive_root_key(b"secret", &salt).unwrap();
    let key_file = dir.path().join("key");
    std::fs::write(&key_file, key).unwrap();
    let mut e = Engine::create_writerset_with_key(&old, key, [0x11; 32]).unwrap();
    e.create_unit("/f").unwrap();
    e.write("/f", 0, b"text").unwrap();
    drop(e);
    let run = || {
        let _ = std::fs::remove_file(&new);
        let done = Command::new(env!("CARGO_BIN_EXE_sfs"))
            .args(["salvage", "--key-file"])
            .args([&key_file, &old, &new])
            .output()
            .unwrap();
        (done.status.code(), String::from_utf8(done.stdout).unwrap() + &String::from_utf8(done.stderr).unwrap())
    };
    let (code, said) = run();
    assert_eq!(code, Some(0), "{said}");
    assert!(!said.contains("not checked"), "{said}");
    let mut raw = std::fs::read(&old).unwrap();
    raw[..8192].fill(0);
    std::fs::write(&old, raw).unwrap();
    let (code, said) = run();
    assert_eq!(code, Some(3), "{said}");
    assert!(said.contains("not checked: the signatures of 1 files and directories"), "{said}");
    assert_eq!(Engine::open_with_key(&new, key).unwrap().read("/f").unwrap(), b"text");
}
