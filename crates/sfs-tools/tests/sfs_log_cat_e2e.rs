// crates/sfs-tools/tests/sfs_log_cat_e2e.rs
use std::process::Command;
use sfs_core::version::store::Engine;
fn make() -> tempfile::TempPath {
    let tmp = tempfile::Builder::new().suffix(".sfs").tempfile().unwrap().into_temp_path();
    let _ = std::fs::remove_file(&tmp);
    let mut e = Engine::create(&tmp).unwrap();
    e.create_unit("/f").unwrap(); e.write("/f",0,b"v1").unwrap(); e.write("/f",0,b"v2").unwrap();
    drop(e); tmp
}
#[test]
fn cat_current_content() {
    let c = make();
    let out = Command::new(env!("CARGO_BIN_EXE_sfs-cat")).arg(&*c).arg("/f").output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout, b"v2");
}
/// A content of several parts with a hole, and the version before it.
#[test]
fn cat_reads_in_parts() {
    let c = make();
    let mut e = Engine::open(&c).unwrap();
    let content: Vec<u8> = (0..5 << 20).map(|i: u32| (i ^ (i >> 9)) as u8).collect();
    e.write("/f", 0, &content).unwrap();
    let version = e.history("/f").unwrap()[0];
    e.extend("/f", 14 << 20).unwrap();
    drop(e);
    let cat = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_sfs-cat")).args(args).arg(&*c).arg("/f").output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        out.stdout
    };
    assert!(cat(&["--version", &version.to_string()]) == content);
    let mut longer = content;
    longer.resize(14 << 20, 0);
    assert!(cat(&[]) == longer);
}
#[test]
#[allow(clippy::len_zero)]
fn log_lists_versions() {
    let c = make();
    let out = Command::new(env!("CARGO_BIN_EXE_sfs-log")).arg("--json").arg(&*c).arg("/f").output().unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["versions"].as_array().unwrap().len() >= 1);
}
