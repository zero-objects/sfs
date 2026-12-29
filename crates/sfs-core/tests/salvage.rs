//! Names after a recovery without the key catalog, and the copy of a
//! container that cannot be repaired (`recovery::salvage`).

use std::path::{Path, PathBuf};

use sfs_core::container::backend::{Backend, BASE_BLOCK};
use sfs_core::container::header::ContainerHeader;
use sfs_core::crypto::{CipherSuiteId, CIPHER_AES256_GCM, CIPHER_NONE, CIPHER_XTS_AES256};
use sfs_core::fsck::{repair, RepairOptions};
use sfs_core::recovery::{salvage, scan_recover, SalvageReport};
use sfs_core::unit::StreamKind;
use sfs_core::version::store::{Engine, NameConflictKind, ROOT_DIR_KEY};
use sfs_core::Error;
use tempfile::{tempdir, TempDir};

const KEY: [u8; 32] = [0x6c; 32];
const NEW: [u8; 32] = [0x6d; 32];
/// Current root key of `rotated_small_rc2.sfs`.
const ROTATED: [u8; 32] = [0xC1; 32];

#[derive(Clone, Copy, Debug, PartialEq)]
enum Damage {
    IdCatalog,
    KeyCatalog,
    Catalogs,
    Header,
}

fn damage(path: &Path, key: &[u8; 32], what: Damage) {
    let mut b = Backend::open(path).unwrap();
    let roots = ContainerHeader::load(&b, Some(key)).unwrap().roots;
    let zero = |b: &mut Backend, at| b.write_at(at, &vec![0u8; 2 * BASE_BLOCK as usize]).unwrap();
    match what {
        Damage::IdCatalog => zero(&mut b, roots.id_root),
        Damage::KeyCatalog => zero(&mut b, roots.key_root),
        Damage::Catalogs => {
            zero(&mut b, roots.id_root);
            zero(&mut b, roots.key_root);
        }
        Damage::Header => zero(&mut b, 0),
    }
    b.flush().unwrap();
}

fn bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn put(e: &mut Engine, path: &str, content: &[u8]) {
    e.create_unit_with_meta(path, path.as_bytes()).unwrap();
    if !content.is_empty() {
        e.write(path, 0, content).unwrap();
    }
}

/// Every kind of unit, and names changed after they were made.
fn fill(e: &mut Engine) {
    e.ensure_root_dir().unwrap();
    e.write_meta(ROOT_DIR_KEY, b"root").unwrap();
    e.mkdir_with_meta("/empty", b"an empty one").unwrap();
    e.mkdir_with_meta("/old", b"renamed").unwrap();
    put(e, "/old/a", &bytes(1, 10_000));
    put(e, "/old/sub/b", &bytes(2, 300_000));
    e.rename_prefix("/old", "/new").unwrap();
    put(e, "/none", b"");
    put(e, "/file", &bytes(3, 70_000));
    e.link("/file", "/new/file too").unwrap();
    put(e, "/moved", &bytes(4, 5_000));
    e.commit(&["/file", "/moved"], "one", "").unwrap();
    e.rename("/moved", "/new/sub/moved").unwrap();
    e.commit(&["/file"], "two", "").unwrap();
    put(e, "/gone", &bytes(5, 5_000));
    e.remove("/gone").unwrap();
    // Sparse: 9 MiB with bytes at two places.
    put(e, "/sparse", b"front");
    e.extend("/sparse", 9 << 20).unwrap();
    e.write("/sparse", 7 << 20, b"back").unwrap();
    e.create_kv_unit("rows/1", [7; 16], [8; 16]).unwrap();
    e.write("rows/1", 0, b"a row").unwrap();
}

/// Path, whether a directory, content, metadata, whether a database row.
type UnitState = (String, bool, Vec<u8>, Option<Vec<u8>>, bool);

/// Everything a copy has to have.
fn state(e: &Engine) -> Vec<UnitState> {
    let keys = e.list("").unwrap().into_iter().filter(|p| !p.starts_with(".sfs/local/"));
    keys.map(|p| {
        let dir = e.unit_summary(&p).unwrap().is_dir;
        let content = if dir { Vec::new() } else { e.read(&p).unwrap() };
        let (meta, row) = (e.read_meta(&p).unwrap(), e.unit_db_head(&p).unwrap().is_some());
        (p, dir, content, meta, row)
    })
    .collect()
}

fn copy_to(src: &Path, key: [u8; 32], dst: &Path) -> sfs_core::Result<SalvageReport> {
    salvage(src, key, |suite| Engine::create_with_cipher_and_key(dst, suite, NEW))
}

fn container(dir: &TempDir, suite: CipherSuiteId) -> PathBuf {
    let path = dir.path().join("c.sfs");
    fill(&mut Engine::create_with_cipher_and_key(&path, suite, KEY).unwrap());
    path
}

/// A container whose catalogs or header are gone comes back with every name:
/// further names, renamed directories, metadata, and removed files stay
/// removed.
#[test]
fn recovery_takes_the_names_from_the_records() {
    for what in [Damage::KeyCatalog, Damage::Catalogs, Damage::Header] {
        let dir = tempdir().unwrap();
        let path = container(&dir, CIPHER_AES256_GCM);
        let want = state(&Engine::open_with_key(&path, KEY).unwrap());
        damage(&path, &KEY, what);
        let r = scan_recover(&path, KEY).unwrap();
        assert!(r.units_named_by_record > 0 && r.commit_pass_error.is_none(), "{what:?}: {r:?}");
        let e = Engine::open_with_key(&path, KEY).unwrap();
        // Without a header HEAD is gone, and with it the way to the commits.
        let got: Vec<_> = state(&e).into_iter().filter(|u| !u.0.starts_with(".sfs/lost+found/")).collect();
        assert!(got == want, "{what:?}: {:?}", got.iter().map(|u| &u.0).collect::<Vec<_>>());
        assert_eq!(e.list(".sfs/lost+found/").unwrap().len(), if what == Damage::Header { 2 } else { 0 }, "{what:?}");
        assert_eq!(r.units_relinked_lostfound, if what == Damage::Header { 2 } else { 0 }, "{what:?}: {r:?}");
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{what:?}");
        assert_eq!(e.name_conflicts().unwrap(), [], "{what:?}");
    }
}

/// Two replicas made `/n`: the unit that had the name keeps it through a
/// recovery, and the other one stays an open conflict.
#[test]
fn recovery_keeps_who_has_a_name() {
    for later in [false, true] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("a.sfs");
        let mut a = Engine::create_with_key(&path, KEY).unwrap();
        a.set_local_alias(1);
        let mut b = Engine::create_in_memory_with_key(KEY).unwrap();
        b.set_local_alias(2);
        put(&mut a, "/n", b"of a");
        put(&mut b, "/n", b"of b");
        let theirs = a.import_record(&b.export_record(b"/n").unwrap()).unwrap();
        a.finish_import_round().unwrap();
        if later {
            // The record written last is not the one with the name.
            a.write("/n", 0, b"OF A").unwrap();
        }
        let mine = a.uuid_for_path("/n").unwrap();
        let conflicts = a.name_conflicts().unwrap();
        assert_eq!(conflicts.len(), 1);
        assert_eq!((conflicts[0].uuid, conflicts[0].kind), (theirs, NameConflictKind::NameTaken));
        drop(a);
        damage(&path, &KEY, Damage::Catalogs);
        let r = scan_recover(&path, KEY).unwrap();
        assert_eq!(r.commit_pass_error, None);
        let a = Engine::open_with_key(&path, KEY).unwrap();
        assert_eq!(a.uuid_for_path("/n").unwrap(), mine, "later {later}");
        assert_eq!(a.name_conflicts().unwrap(), conflicts, "later {later}");
    }
}

/// A container that reads is copied whole, under each content suite; the
/// source keeps its bytes.
#[test]
fn a_whole_container_is_copied() {
    for suite in [CIPHER_NONE, CIPHER_AES256_GCM, CIPHER_XTS_AES256] {
        let dir = tempdir().unwrap();
        let path = container(&dir, suite);
        let before = std::fs::read(&path).unwrap();
        let old = Engine::open_with_key(&path, KEY).unwrap();
        let (want, suite_of) = (state(&old), old.header().content_cipher);
        drop(old);
        let new = dir.path().join("new.sfs");
        let r = copy_to(&path, KEY, &new).unwrap();
        assert!(std::fs::read(&path).unwrap() == before, "suite {suite}: the source changed");
        let e = Engine::open_with_key(&new, NEW).unwrap();
        assert!(state(&e) == want, "suite {suite}: {:?}", e.list("").unwrap());
        assert_eq!(e.header().content_cipher, suite_of);
        assert_eq!(e.uuid_for_path("/file").unwrap(), e.uuid_for_path("/new/file too").unwrap());
        assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new());
        assert_eq!((r.lost.as_slice(), r.beside.as_slice()), ([].as_slice(), [].as_slice()));
        assert_eq!((r.files, r.links, r.commits), (7, 1, 2), "{r:?}");
        // /empty, /new, /new/sub
        assert_eq!(r.dirs, 3, "{r:?}");
        assert!(r.rebuilt.is_none());
        // "front", "back" and the last fragment, which `extend` always seals.
        let sparse = e.unit_strains(b"/sparse").unwrap();
        let frags = &sparse[0].frag_versions;
        let with_content = frags.iter().filter(|v| **v != 0).count();
        assert!(with_content == 3 && frags.len() > 30, "suite {suite}: {with_content} of {}", frags.len());
    }
}

/// A container re-keyed at key epoch 1 whose header is lost: `scan_recover`
/// refuses, since the integrity key comes from a key that is not at hand,
/// and leaves the file as it is.  The copy has everything.
#[test]
fn a_rekeyed_container_without_header_is_copied() {
    for suite in [CIPHER_AES256_GCM, CIPHER_NONE] {
        let dir = tempdir().unwrap();
        let path = container(&dir, suite);
        let mut e = Engine::open_with_key(&path, KEY).unwrap();
        e.rotate_root_key(&ROTATED).unwrap();
        put(&mut e, "/after", &bytes(9, 9_000));
        let want = state(&e);
        drop(e);
        damage(&path, &ROTATED, Damage::Header);
        let before = std::fs::read(&path).unwrap();
        match scan_recover(&path, ROTATED) {
            Err(Error::Integrity(m)) => assert!(m.contains("sfs salvage"), "{m}"),
            other => panic!("{other:?}"),
        }
        let new = dir.path().join("new.sfs");
        let r = copy_to(&path, ROTATED, &new).unwrap();
        assert!(std::fs::read(&path).unwrap() == before);
        assert_eq!(r.lost, []);
        assert!(r.rebuilt.as_ref().unwrap().header_recovered_from_backup);
        assert_eq!(r.commits, 2);
        assert!(state(&Engine::open_with_key(&new, NEW).unwrap()) == want, "suite {suite}");
    }
}

/// A signed container without its key ring, its Writer-Set or its header.  The
/// signatures cover the container id, which comes from the integrity key: at
/// key epoch 0 it is derived again.  Otherwise nothing can be verified: the
/// copy has everything and says so, and the container itself is left alone,
/// not made one everybody with the root key writes.
#[test]
fn a_signed_container_is_copied_and_never_repaired_to_an_unsigned_one() {
    use sfs_core::crypto::keypair_from_seed;
    const OWNER: [u8; 32] = [0x11; 32];
    #[derive(Debug, PartialEq)]
    enum Lost {
        Ring,
        WriterSet,
        Header,
    }
    use Lost::*;
    for (writer_set, rekeyed, lost) in [
        (true, false, Ring),
        (true, true, Ring),
        (true, false, WriterSet),
        (true, true, WriterSet),
        (true, false, Header),
        (true, true, Header),
        (false, false, Ring),
        (false, false, Header),
    ] {
        let what = format!("writer_set {writer_set}, rekeyed {rekeyed}, lost {lost:?}");
        let dir = tempdir().unwrap();
        let path = dir.path().join("c.sfs");
        let mut e = if writer_set {
            Engine::create_writerset_with_key(&path, KEY, OWNER).unwrap()
        } else {
            Engine::create_signed_with_key(&path, KEY, OWNER).unwrap()
        };
        fill(&mut e);
        let mut key = KEY;
        if rekeyed {
            e.revoke(&ROTATED, &[], &[]).unwrap();
            key = ROTATED;
        }
        put(&mut e, "/after", &bytes(9, 9_000));
        let want = state(&e);
        let at = |field: [u8; 16]| u64::from_le_bytes(field[..8].try_into().unwrap());
        let at = match lost {
            Ring => Some(at(e.header().key_ring)),
            WriterSet => Some(at(e.header().writer_set.unwrap())),
            Header => None,
        };
        drop(e);
        match at {
            Some(at) => {
                let mut b = Backend::open(&path).unwrap();
                b.write_at(at, &[0u8; 64]).unwrap();
                b.flush().unwrap();
            }
            None => damage(&path, &key, Damage::Header),
        }
        assert!(Engine::open_with_key(&path, key).is_err(), "{what}: damaged");
        let verified = lost == Ring && !rekeyed;

        // The copy: a container of the same owner, made in v14.
        let new = dir.path().join("new.sfs");
        let r = salvage(&path, key, |_| Engine::create_writerset_with_key(&new, NEW, OWNER))
            .unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(r.lost, [], "{what}");
        let units = want.len() as u64 - r.links;
        assert_eq!(r.unchecked, if verified { 0 } else { units }, "{what}");
        let copy = Engine::open_with_key(&new, NEW).unwrap();
        assert!(state(&copy) == want, "{what}");
        assert_eq!(copy.record_signer("/after").unwrap(), Some(keypair_from_seed(&OWNER).0), "{what}");
        assert!(!copy.current_writer_set().unwrap().before_v14, "{what}");

        let before = std::fs::read(&path).unwrap();
        match scan_recover(&path, key) {
            Ok(_) => {
                assert!(verified, "{what}: repaired");
                let e = Engine::open_with_key(&path, key).unwrap();
                assert!(state(&e) == want, "{what}: repaired in place");
                assert_eq!(e.record_signer("/after").unwrap(), Some(keypair_from_seed(&OWNER).0), "{what}");
            }
            Err(Error::Integrity(m)) => {
                assert!(!verified && m.contains("sfs salvage"), "{what}: {m}");
                assert!(std::fs::read(&path).unwrap() == before, "{what}: left as it is");
            }
            Err(e) => panic!("{what}: {e}"),
        }
    }
}

/// A container that was re-keyed by rc.2, so without a key ring, and
/// damaged.  It cannot be repaired; the copy has the file, under its name
/// when the key catalog reads.
#[test]
fn a_damaged_container_rekeyed_by_rc2_is_copied() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rotated_small_rc2.sfs");
    for what in [None, Some(Damage::IdCatalog), Some(Damage::KeyCatalog), Some(Damage::Catalogs), Some(Damage::Header)] {
        let dir = tempdir().unwrap();
        let path = dir.path().join("c.sfs");
        std::fs::copy(&fixture, &path).unwrap();
        if let Some(what) = what {
            damage(&path, &ROTATED, what);
            let before = std::fs::read(&path).unwrap();
            match scan_recover(&path, ROTATED) {
                Err(Error::Integrity(m)) => assert!(m.contains("sfs salvage"), "{what:?}: {m}"),
                other => panic!("{what:?}: {other:?}"),
            }
            assert!(std::fs::read(&path).unwrap() == before, "{what:?}");
        }
        let new = dir.path().join("new.sfs");
        let r = copy_to(&path, ROTATED, &new).unwrap();
        assert_eq!(r.lost, [], "{what:?}");
        let e = Engine::open_with_key(&new, NEW).unwrap();
        assert!(e.is_format_v14());
        let named = matches!(what, None | Some(Damage::IdCatalog));
        let paths: Vec<String> = e
            .list("/")
            .unwrap()
            .into_iter()
            .filter(|p| !e.unit_summary(p).unwrap().is_dir)
            .collect();
        assert_eq!(paths.len(), 1, "{what:?}: {paths:?}");
        assert!(if named { paths[0] == "/s" } else { paths[0].starts_with("/lost+found/") }, "{what:?}: {paths:?}");
        assert_eq!(r.beside.is_empty(), named, "{what:?}");
        assert_eq!(e.read(&paths[0]).unwrap(), bytes(4, 16 * 1024), "{what:?}");
    }
}

/// A block that does not open costs its bytes, damaged metadata costs the
/// metadata; the report names both, and the rest of the file is there.
#[test]
fn what_does_not_read_is_named() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("c.sfs");
    let content = bytes(6, 200_000);
    let mut e = Engine::create_with_key(&path, KEY).unwrap();
    put(&mut e, "/f", &content);
    put(&mut e, "/g", &content);
    let rec = e.read_record_at(e.head_record_addr("/f").unwrap()).unwrap();
    let sm = rec.streams[StreamKind::Content as usize].as_ref().unwrap();
    let frag = 1usize << sm.fragsize_exp;
    assert!(sm.frags.len() > 4);
    let (first, last) = (sm.frags[2].loc, sm.frags.last().unwrap().loc);
    let meta = e.read_record_at(e.head_record_addr("/g").unwrap()).unwrap().streams[StreamKind::Meta as usize]
        .as_ref()
        .unwrap()
        .frags[0]
        .loc;
    for loc in [first, last, meta] {
        e.debug_write_raw(loc.addr, &[0u8; 32]).unwrap();
    }
    drop(e);
    let new = dir.path().join("new.sfs");
    let r = copy_to(&path, KEY, &new).unwrap();
    let tail = (sm.frags.len() - 1) * frag;
    let ranges: Vec<_> = r.lost.iter().map(|l| (l.path.as_str(), l.range.clone())).collect();
    let at = |r: std::ops::Range<usize>| Some(r.start as u64..r.end as u64);
    assert_eq!(ranges, [("/f", at(2 * frag..3 * frag)), ("/f", at(tail..200_000)), ("/g", None)], "{:?}", r.lost);
    let mut want = content.clone();
    want[2 * frag..3 * frag].fill(0);
    want[tail..].fill(0);
    let e = Engine::open_with_key(&new, NEW).unwrap();
    assert!(e.read("/f").unwrap() == want);
    assert!(e.read("/g").unwrap() == content);
    assert_eq!(e.read_meta("/f").unwrap().unwrap(), b"/f");
    assert_eq!(e.read_meta("/g").unwrap(), None);
}

/// Both sides of a diverged file, and a file whose name another one has, are
/// in the copy; a block that never arrived is named.
#[test]
fn conflicts_are_copied_beside() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("a.sfs");
    let mut a = Engine::create_with_key(&path, KEY).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create_in_memory_with_key(KEY).unwrap();
    b.set_local_alias(2);
    let pull = |from: &Engine, to: &mut Engine, key: &str| {
        let uuid = to.import_record(&from.export_record(key.as_bytes()).unwrap()).unwrap();
        for s in to.unit_strains_of(uuid).unwrap().unwrap() {
            for (f, &version) in s.frag_versions.iter().enumerate().filter(|(f, v)| **v != 0 && !s.present[*f]) {
                if let Ok((ct, suite)) = from.export_block(uuid, f as u32, version) {
                    let len = if f + 1 == s.frag_versions.len() { s.last_frag_length } else { 1 << s.fragsize_exp };
                    to.import_block(uuid, f as u32, version, &ct, len, suite).unwrap();
                }
            }
        }
        to.finish_import_round().unwrap();
        uuid
    };
    put(&mut a, "/both", b"base");
    pull(&a, &mut b, "/both");
    a.write("/both", 0, b"of a").unwrap();
    b.write("/both", 0, b"of b").unwrap();
    pull(&b, &mut a, "/both");
    // A long sparse version, and one whose block is still to come.
    for name in ["/sparse", "/half"] {
        put(&mut a, name, b"base");
        pull(&a, &mut b, name);
        a.write(name, 0, b"of a").unwrap();
        b.write(name, 0, b"of b").unwrap();
    }
    b.extend("/sparse", 50 << 30).unwrap();
    pull(&b, &mut a, "/sparse");
    a.import_record(&b.export_record(b"/half").unwrap()).unwrap();
    put(&mut a, "/n", b"mine");
    put(&mut b, "/n", b"theirs");
    let theirs = pull(&b, &mut a, "/n");
    put(&mut b, "/later", b"not here yet");
    a.import_record(&b.export_record(b"/later").unwrap()).unwrap();
    a.finish_import_round().unwrap();
    drop(a);

    let new = dir.path().join("new.sfs");
    let r = copy_to(&path, KEY, &new).unwrap();
    let e = Engine::open_with_key(&new, NEW).unwrap();
    let hex: String = theirs.iter().map(|b| format!("{b:02x}")).collect();
    let lost = format!("/lost+found/{hex}");
    let mut beside = r.beside.clone();
    beside.sort();
    assert_eq!(beside, ["/both.version-2".into(), lost.clone(), "/sparse.version-2".into()]);
    let mut sizes = ["/sparse", "/sparse.version-2"].map(|p| e.unit_summary(p).unwrap().size);
    sizes.sort();
    assert_eq!(sizes, [4, 50 << 30]);
    assert_eq!(e.read("/n").unwrap(), b"mine");
    assert_eq!(e.read(&lost).unwrap(), b"theirs");
    let mut sides = [e.read("/both").unwrap(), e.read("/both.version-2").unwrap()];
    sides.sort();
    assert_eq!(sides, [b"of a".to_vec(), b"of b".to_vec()]);
    assert_eq!(e.read("/later").unwrap(), [0; 12]);
    let mut gone: Vec<_> = r.lost.iter().map(|l| (l.path.as_str(), l.range.clone())).collect();
    gone.sort_by_key(|(path, _)| *path);
    assert_eq!(gone, [("/half", None), ("/later", Some(0..12))], "{:?}", r.lost);
}

/// The wrong key opens nothing: no new container is made.
#[test]
fn the_wrong_key_makes_no_copy() {
    let dir = tempdir().unwrap();
    let path = container(&dir, CIPHER_AES256_GCM);
    let new = dir.path().join("new.sfs");
    match copy_to(&path, NEW, &new) {
        Err(Error::Integrity(m)) => assert!(m.contains("the key is not that of the container"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert!(!new.exists());
}

/// A recovery with the wrong key changes nothing, whether the header is
/// there, one slot of it, or none; the right key recovers afterwards.  Before,
/// it wrote an empty header over the one that was there (the last commit was
/// gone), or over a lost one (the right key found "commit_seq must be ...").
#[test]
fn recovery_with_the_wrong_key_changes_nothing() {
    let slot = |path: &Path, at: u64| {
        let mut b = Backend::open(path).unwrap();
        b.write_at(at, &vec![0u8; BASE_BLOCK as usize]).unwrap();
        b.flush().unwrap();
    };
    for suite in [CIPHER_AES256_GCM, CIPHER_XTS_AES256] {
        // One commit more moves the active header to the other slot.
        for (more, lost) in [(false, 0), (true, 0), (false, 1), (true, 1), (false, 2)] {
            let what = format!("suite {suite}, more {more}, slots lost {lost}");
            let dir = tempdir().unwrap();
            let path = container(&dir, suite);
            let mut e = Engine::open_with_key(&path, KEY).unwrap();
            if more {
                put(&mut e, "/more", b"more");
            }
            e.write("/file", 0, b"the last write").unwrap();
            let (want, active) = (state(&e), e.header().commit_seq);
            drop(e);
            if lost > 0 {
                // The slot of the header before, which is not the active one.
                slot(&path, (active + 1) % 2 * BASE_BLOCK as u64);
            }
            if lost > 1 {
                slot(&path, active % 2 * BASE_BLOCK as u64);
            }
            let before = std::fs::read(&path).unwrap();
            match scan_recover(&path, NEW) {
                Err(Error::Integrity(m)) => {
                    assert!(m.contains("the key is not that of the container"), "{what}: {m}");
                }
                other => panic!("{what}: {other:?}"),
            }
            let opts = RepairOptions { backup_path: Some(dir.path().join("backup")) };
            assert!(repair(&path, NEW, opts).is_err(), "{what}");
            assert!(std::fs::read(&path).unwrap() == before, "{what}: the file changed");
            if lost > 1 {
                scan_recover(&path, KEY).unwrap();
            }
            let e = Engine::open_with_key(&path, KEY).unwrap();
            let got: Vec<_> = state(&e).into_iter().filter(|u| !u.0.starts_with(".sfs/lost+found/")).collect();
            assert!(got == want, "{what}");
        }
    }
}

/// A header of a later format is not a lost one.
#[test]
fn recovery_leaves_a_later_format_alone() {
    let dir = tempdir().unwrap();
    let path = container(&dir, CIPHER_AES256_GCM);
    let mut raw = std::fs::read(&path).unwrap();
    for slot in [0, BASE_BLOCK as usize] {
        raw[slot + 8..slot + 10].copy_from_slice(&15u16.to_le_bytes());
    }
    std::fs::write(&path, &raw).unwrap();
    assert!(matches!(scan_recover(&path, KEY), Err(Error::UnsupportedVersion(15))));
    assert!(std::fs::read(&path).unwrap() == raw);
}
