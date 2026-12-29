use sfs_core::inspect;
use sfs_core::version::store::Engine;

fn fresh() -> (Engine, tempfile::TempPath) {
    let tmp = tempfile::Builder::new()
        .suffix(".sfs")
        .tempfile()
        .unwrap()
        .into_temp_path();
    let _ = std::fs::remove_file(&tmp);
    (Engine::create(&tmp).unwrap(), tmp)
}

#[test]
fn unit_list_and_stat() {
    let (mut e, _p) = fresh();
    e.mkdir("/d").unwrap();
    e.create_unit("/d/f").unwrap();
    e.write("/d/f", 0, b"abcdef").unwrap();
    let list = inspect::unit_list(&e).unwrap().items;
    assert!(list.iter().any(|u| u.path == "/d/f" && u.size == 6 && !u.is_dir));
    assert!(list.iter().any(|u| u.path == "/d" && u.is_dir));
    let s = inspect::unit_stat(&e, "/d/f").unwrap().expect("stat /d/f");
    assert_eq!(s.size, 6);
    assert!(s.fragment_count >= 1);
    assert_eq!(inspect::unit_stat(&e, "/nope").unwrap(), None);
}

/// A damaged unit is named with its error; before, the list and the commits
/// left it out, and its history was empty.
#[test]
fn damage_is_named() {
    let mut e = Engine::create_in_memory_with_key([7; 32]).unwrap();
    for f in ["/a", "/b", "/c"] {
        e.create_unit(f).unwrap();
        e.write(f, 0, f.as_bytes()).unwrap();
    }
    let first = e.commit(&["/a"], "first", "").unwrap();
    e.commit(&["/c"], "second", "").unwrap();
    assert_eq!(inspect::commits(&e).unwrap().items.len(), 2);

    let addr = e.head_record_addr("/b").unwrap();
    e.debug_write_raw(addr + 60, &[0xa5; 8]).unwrap();
    let list = inspect::unit_list(&e).unwrap();
    let paths: Vec<&str> = list.items.iter().map(|u| u.path.as_str()).collect();
    assert_eq!(paths, ["/a", "/c"]);
    assert_eq!(list.unreadable.len(), 1);
    assert_eq!(list.unreadable[0].name, "/b");
    assert!(inspect::unit_stat(&e, "/b").is_err());
    assert!(inspect::history(&e, "/b").is_err());
    assert_eq!(inspect::history(&e, "/none").unwrap().len(), 0);

    let mut addrs = (8192..e.alloc_live_hwm()).step_by(8);
    let addr = addrs.find(|&at| e.read_record_at(at).is_ok_and(|r| r.uuid == first)).unwrap();
    e.debug_write_raw(addr + 60, &[0xa5; 8]).unwrap();
    let commits = inspect::commits(&e).unwrap();
    assert_eq!(commits.items.iter().map(|c| c.title.as_str()).collect::<Vec<_>>(), ["second"]);
    let id: String = first.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(commits.unreadable.iter().map(|u| u.name.clone()).collect::<Vec<_>>(), [id]);
}
