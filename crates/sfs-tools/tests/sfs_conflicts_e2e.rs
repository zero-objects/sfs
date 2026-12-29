//! `sfs-conflicts` shows the units a sync left without a name and resolves
//! them.  Before, no command did: such a file was in the container and nowhere
//! to be seen.
use std::path::Path;
use std::process::{Command, Output};

use sfs_core::version::store::{Engine, PHASE1_KEY};
use sfs_sync::{LocalTransport, SyncEngine};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sfs-conflicts")).args(args).env_remove("SFS_ROOT_KEY_HEX").output().unwrap()
}

fn out(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

/// Two replicas made a file /n each; B, at `path`, holds A's without a name.
/// Returns the id of A's file.
fn two_files_one_name(path: &Path) -> String {
    let mut a = Engine::create_in_memory_with_key(PHASE1_KEY).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create(path).unwrap();
    b.set_local_alias(2);
    for (e, text) in [(&mut a, &b"of a"[..]), (&mut b, b"of b")] {
        e.create_unit("/n").unwrap();
        e.write("/n", 0, text).unwrap();
    }
    let mut t = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut t, "acct").unwrap();
    SyncEngine::sync(&mut b, &mut t, "acct").unwrap();
    hex::encode(a.uuid_for_path("/n").unwrap())
}

#[test]
fn a_name_conflict_is_listed_and_resolved() {
    let dir = tempfile::tempdir().unwrap();
    for (how, at_n, renamed) in [
        (&["--take-theirs"][..], &b"of a"[..], None),
        (&["--rename", "/n of a"], b"of b", Some(&b"of a"[..])),
        (&["--keep-mine"], b"of b", None),
    ] {
        let file = dir.path().join(how[0]);
        let unit = two_files_one_name(&file);
        let c = file.to_str().unwrap();

        let listed = run(&[c]);
        assert!(listed.status.success() && out(&listed).contains(&unit) && out(&listed).contains("\"/n\""), "{}", out(&listed));
        let json: serde_json::Value = serde_json::from_slice(&run(&["--json", c]).stdout).unwrap();
        assert_eq!(json["conflicts"].as_array().unwrap().len(), 0);
        assert_eq!((json["names"][0]["unit"].as_str(), json["names"][0]["kind"].as_str()), (Some(&unit[..]), Some("name-taken")));

        let args = [&[c, "--unit", &unit][..], how].concat();
        let refused = run(&args);
        assert!(!refused.status.success() && out(&refused).contains("--yes"), "{}", out(&refused));
        let done = run(&[&args[..], &["--yes"]].concat());
        assert!(done.status.success(), "{how:?}: {}", out(&done));
        assert!(out(&run(&[c])).contains("No conflicts."), "{how:?}");
        let e = Engine::open(&file).unwrap();
        assert_eq!(e.read("/n").unwrap(), at_n, "{how:?}");
        assert_eq!(e.read("/n of a").ok().as_deref(), renamed, "{how:?}");
    }
}

#[test]
fn wrong_arguments_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("c.sfs");
    let unit = two_files_one_name(&file);
    let c = file.to_str().unwrap();
    for args in [
        &[c, "--unit", &unit][..],
        &[c, "--keep-mine"],
        &[c, "--unit", &unit, "--keep-mine", "--take-theirs"],
        &[c, "--unit", "xyz", "--keep-mine", "--yes"],
        &[c, "--unit", &"0".repeat(32), "--keep-mine", "--yes"],
        &[c, "/n", "--unit", &unit, "--keep-mine", "--yes"],
    ] {
        assert!(!run(args).status.success(), "{args:?}");
    }
    assert!(out(&run(&[c])).contains(&unit), "nothing was resolved");
}

/// A container that does not read has no list, not an empty one.
#[test]
fn a_damaged_container_is_no_empty_list() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("c.sfs");
    let mut e = Engine::create(&file).unwrap();
    e.create_unit("/f").unwrap();
    e.write("/f", 0, b"text").unwrap();
    drop(e);
    let mut bytes = std::fs::read(&file).unwrap();
    bytes[8192..].fill(0xa5);
    std::fs::write(&file, bytes).unwrap();
    let listed = run(&[file.to_str().unwrap()]);
    assert!(!listed.status.success(), "{}", out(&listed));
}
