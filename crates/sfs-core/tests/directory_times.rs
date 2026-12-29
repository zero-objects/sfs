//! `Engine::entries_changed`: when the names of a directory changed, kept in
//! the local part of its record.

use sfs_core::unit::UnitRecord;
use sfs_core::version::store::{Engine, ROOT_DIR_KEY};

const KEY: [u8; 32] = [0x71; 32];

fn head(e: &Engine, path: &str) -> UnitRecord {
    e.read_record_at(e.head_record_addr(path).unwrap()).unwrap()
}

fn changed(e: &Engine, path: &str) -> Option<(i64, u32)> {
    e.entries_changed(path, &head(e, path))
}

fn reopen(e: &Engine) -> Engine {
    Engine::open_in_memory_with_key(e.snapshot().unwrap(), KEY).unwrap()
}

/// Every operation that adds or removes a name notes it, a write to a file
/// does not; the record keeps names, metadata, signed part and history.
#[test]
fn every_change_of_a_name_is_noted() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    assert!(e.ensure_root_dir().unwrap());
    e.mkdir_with_meta("/d", b"meta").unwrap();
    e.mkdir_with_meta("/other", b"meta").unwrap();
    let uuid = e.uuid_for_path("/d").unwrap();
    assert_eq!(changed(&e, "/d"), None, "an empty directory");
    assert!(changed(&e, ROOT_DIR_KEY).is_some(), "the root has two entries");

    type Change<'a> = (&'a str, &'a dyn Fn(&mut Engine));
    let changes: [Change<'_>; 6] = [
        ("create", &|e| assert!(e.create_unit("/d/f").is_ok())),
        ("link", &|e| e.link("/d/f", "/d/g").unwrap()),
        ("rename", &|e| e.rename("/d/g", "/d/h").unwrap()),
        ("remove", &|e| e.remove("/d/h").unwrap()),
        ("move out", &|e| e.rename("/d/f", "/other/f").unwrap()),
        ("implied directory", &|e| assert!(e.create_unit("/d/sub/f").is_ok())),
    ];
    let mut last = None;
    for (what, change) in changes {
        change(&mut e);
        let now = changed(&e, "/d");
        assert!(now > last, "{what}: {now:?} after {last:?}");
        assert_eq!(changed(&reopen(&e), "/d"), now, "{what}: after a reopen");
        last = now;
    }
    e.write("/d/sub/f", 0, b"x").unwrap();
    e.write_meta("/d", b"meta 2").unwrap();
    assert_eq!(changed(&e, "/d"), last, "content and metadata are no names");
    assert_eq!(e.uuid_for_path("/d").unwrap(), uuid);
    assert_eq!(e.read_meta("/d").unwrap().as_deref(), Some(&b"meta 2"[..]));
    assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
}

/// Many changes in one batch write one record per directory, and one record
/// takes the place of the other: neither grows the container by itself.
#[test]
fn a_batch_writes_the_time_once() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.mkdir_with_meta("/d", b"meta").unwrap();
    e.create_unit("/d/f").unwrap();
    let before = head(&e, "/d");
    e.begin_batch();
    for i in 0..50 {
        e.create_unit(&format!("/d/{i}")).unwrap();
        assert!(changed(&e, "/d") > before.entries_changed, "visible inside the batch");
        assert_eq!(head(&e, "/d"), before, "nothing is written before the commit");
    }
    e.commit_batch().unwrap();
    let after = head(&e, "/d");
    assert!(after.entries_changed > before.entries_changed);
    let local = UnitRecord { entries_changed: before.entries_changed, written: before.written, ..after };
    assert_eq!(local, before, "only the time changed");
}

/// An operation that fails inside a batch leaves no time behind.
#[test]
fn a_failed_change_is_not_noted() {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.mkdir_with_meta("/d", b"meta").unwrap();
    e.create_unit("/d/f").unwrap();
    let before = changed(&e, "/d");
    for batch in [false, true] {
        if batch {
            e.begin_batch();
        }
        for n in 0..4 {
            e.fail_write_after(Some(n));
            assert!(e.rename("/d/f", "/d/g").is_err(), "batch {batch}, write {n}");
            e.fail_write_after(None);
            assert_eq!(changed(&e, "/d"), before, "batch {batch}, write {n}");
        }
        if batch {
            e.commit_batch().unwrap();
        }
        assert_eq!(changed(&reopen(&e), "/d"), before, "batch {batch}");
    }
}

/// The time is local: a replica notes the change when it arrives, both keep
/// the same signed record of the directory, and a `chmod` on one side survives
/// a new file on the other.
#[test]
fn a_new_file_does_not_undo_a_remote_change_of_metadata() {
    let mut a = Engine::create_in_memory_with_key(KEY).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create_in_memory_with_key(KEY).unwrap();
    b.set_local_alias(2);
    a.mkdir_with_meta("/d", b"0755").unwrap();
    b.import_record(&a.export_record(b"/d").unwrap()).unwrap();
    assert_eq!(changed(&b, "/d"), None);

    a.write_meta("/d", b"0700").unwrap();
    b.create_unit("/d/f").unwrap();
    let noted = changed(&b, "/d");
    assert!(noted.is_some());
    b.import_record(&a.export_record(b"/d").unwrap()).unwrap();
    a.import_record(&b.export_record(b"/d/f").unwrap()).unwrap();
    for (who, e) in [("a", &a), ("b", &b)] {
        assert_eq!(e.read_meta("/d").unwrap().as_deref(), Some(&b"0700"[..]), "{who}");
        assert!(changed(e, "/d") >= noted, "{who}");
        assert!(e.uuid_for_path("/d/f").is_ok(), "{who}");
    }
    assert_eq!(head(&a, "/d").signed, head(&b, "/d").signed);
}
