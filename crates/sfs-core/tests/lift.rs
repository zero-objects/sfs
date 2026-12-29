//! The lift of a container before v14 to format v14 (format consolidation
//! v14, task 9): `Engine::upgrade` and the lift every changing operation
//! runs first.  Every test works on a copy of a fixture of
//! `tests/fixtures/` (generators `gen_v13`, `gen_c1`, `gen_rc2`).

use std::path::{Path, PathBuf};

use sfs_core::container::backend::{Backend, BASE_BLOCK};
use sfs_core::container::header::ContainerHeader;
use sfs_core::crypto::integrity::{derive_integrity_key, NO_CONTAINER};
use sfs_core::crypto::key_ring::KeyRing;
use sfs_core::crypto::{Identity, CIPHER_AES256_GCM, CIPHER_AES256_GCM_NT, CIPHER_XTS_AES256};
use sfs_core::recovery::scan_recover;
use sfs_core::unit::Signed;
use sfs_core::version::store::Engine;
use sfs_core::version::writerset::WriterSet;
use sfs_core::Error;
use tempfile::TempDir;

/// `v13.sfs` (`gen_v13`): root key `[0x13; 32]`, `/x` = "v13-x", `/y` =
/// "v13-y", `/z` = `bytes(3, 64 KiB)` with metadata "v13-zm".
const V13_KEY: [u8; 32] = [0x13; 32];
/// `c1_commit.sfs` (`gen_c1`, v12): root key `[0x11; 32]`, `/a` = "v1" with
/// metadata "m1", one commit whose HEAD is the unit `.sfs/COMMIT_HEAD`; its
/// commitish is in `c1_commit.id`.
const C1_KEY: [u8; 32] = [0x11; 32];
/// `rotated_small_rc2.sfs` (`gen_rc2`): re-keyed `[0xC0; 32]` → `[0xC1; 32]`,
/// key epoch 1, no key ring, `/s` = `bytes(4, 16 KiB)`.
const ROTATED_KEY: [u8; 32] = [0xC1; 32];
/// `signed_rc2.sfs` (`gen_rc2`): root key `[0xA0; 32]`, owner signing seed
/// `[0x11; 32]`, member B with identity seed `[0x22; 32]`; `/a` =
/// `bytes(1, 200 KiB)` by the owner, `/b` = `bytes(2, 3 MiB)` by B.
const SIGNED_KEY: [u8; 32] = [0xA0; 32];
const SIGNED_OWNER: [u8; 32] = [0x11; 32];
const SIGNED_B: [u8; 32] = [0x22; 32];

const COMMIT_HEAD_PATH: &str = ".sfs/COMMIT_HEAD";

/// The pattern of the generators.
fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

/// A copy of fixture `name` in a fresh temporary directory.
fn copy_fixture(name: &str) -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join(name);
    std::fs::copy(fixtures().join(name), &path).unwrap();
    (dir, path)
}

/// The commitish of `c1_commit.id` (32 hex characters).
fn c1_commitish() -> [u8; 16] {
    let hex = std::fs::read_to_string(fixtures().join("c1_commit.id")).unwrap();
    let hex = hex.trim();
    assert_eq!(hex.len(), 32, "c1_commit.id");
    let mut id = [0u8; 16];
    for (i, b) in id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    id
}

/// The key ring the header of the container at `path` names, opened with
/// `root_key` at the header's key epoch (version 3 only).
fn header_ring(path: &Path, e: &Engine, root_key: &[u8; 32]) -> KeyRing {
    let field = e.header().key_ring;
    let addr = u64::from_le_bytes(field[..8].try_into().unwrap()) as usize;
    let len = u64::from_le_bytes(field[8..].try_into().unwrap()) as usize;
    assert!(addr != 0 && len != 0, "the header names a key ring");
    let file = std::fs::read(path).unwrap();
    KeyRing::open(&file[addr..addr + len], root_key, e.header().key_epoch).expect("a key ring of version 3")
}

/// Both header slots of the container at `path`, byte for byte.
fn header_slots(path: &Path) -> Vec<u8> {
    std::fs::read(path).unwrap()[..2 * BASE_BLOCK as usize].to_vec()
}

/// The fields the lift changes, of `h`.
fn lift_fields(h: &ContainerHeader) -> (u16, u64, u16, u64, [u8; 16], [u8; 16]) {
    (h.format_version, h.commit_seq, h.content_cipher, h.frontier, h.commit_head, h.key_ring)
}

/// Overwrites `bytes.len()` bytes of the file at `path` at `offset`.
fn overwrite(path: &Path, offset: u64, bytes: &[u8]) {
    use std::io::{Seek, SeekFrom, Write};
    let mut f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    f.seek(SeekFrom::Start(offset)).unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}

/// Both header slots of the container at `path` zeroed.
fn lose_both_header_slots(path: &Path) {
    overwrite(path, 0, &vec![0u8; 2 * BASE_BLOCK as usize]);
}

/// Both root nodes (primary and backup) of the id catalog of the container
/// at `path` zeroed; the header is read with `key`.
fn destroy_id_catalog(path: &Path, key: &[u8; 32]) {
    let mut b = Backend::open(path).unwrap();
    let h = ContainerHeader::load(&b, Some(key)).unwrap();
    b.write_at(h.roots.id_root, &vec![0u8; 2 * BASE_BLOCK as usize]).unwrap();
    b.flush().unwrap();
}

/// The remedy of a container without the root key of key epoch 0.
fn assert_remedy<T: std::fmt::Debug>(r: sfs_core::Result<T>, what: &str) {
    match r {
        Err(Error::Integrity(m)) => assert!(m.contains("to a new container"), "{what}: {m}"),
        other => panic!("{what}: expected the remedy, got {other:?}"),
    }
}

/// The first write to a copy of `v13.sfs` lifts it: header 14, a key ring
/// of version 3 with the integrity key of the root key of epoch 0, content
/// suite 4; the units it did not write read as before.
#[test]
fn first_write_lifts_v13() {
    let (_dir, path) = copy_fixture("v13.sfs");
    let mut e = Engine::open_with_key(&path, V13_KEY).unwrap();
    assert_eq!(e.header().format_version, 13, "the fixture is v13");
    assert_eq!(e.header().content_cipher, CIPHER_AES256_GCM, "content suite 1 before the lift");
    assert!(!e.is_format_v14());
    e.write("/y", 0, b"v14-y").unwrap();
    assert_eq!(e.header().format_version, 14);
    assert!(e.is_format_v14());
    drop(e);

    let e = Engine::open_with_key(&path, V13_KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.header().content_cipher, CIPHER_AES256_GCM_NT, "content suite 4");
    assert_ne!(e.header().frontier, 0, "the frontier is recorded");
    let ring = header_ring(&path, &e, &V13_KEY);
    assert_eq!(*ring.integrity(), derive_integrity_key(&V13_KEY), "the integrity key of epoch 0");
    assert_eq!(e.read("/x").unwrap(), b"v13-x");
    assert_eq!(e.read("/y").unwrap(), b"v14-y");
    assert_eq!(e.read("/z").unwrap(), bytes(3, 64 * 1024));
    assert_eq!(e.read_meta("/z").unwrap().as_deref(), Some(&b"v13-zm"[..]));
}

/// `upgrade` on a copy of `c1_commit.sfs` (v12, HEAD in the unit
/// `.sfs/COMMIT_HEAD`) moves HEAD into `header.commit_head` and drops the
/// path, in the same header commit.
#[test]
fn lift_moves_commit_head() {
    let c1 = c1_commitish();
    let (_dir, path) = copy_fixture("c1_commit.sfs");
    let mut e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 12, "the fixture is v12");
    assert_eq!(e.header().commit_head, [0u8; 16]);
    assert_eq!(e.list(COMMIT_HEAD_PATH).unwrap(), vec![COMMIT_HEAD_PATH.to_string()]);
    e.upgrade().unwrap();
    assert_eq!(e.header().commit_head, c1);
    assert!(e.list(COMMIT_HEAD_PATH).unwrap().is_empty(), "the path is gone");
    drop(e);

    let mut e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.header().commit_head, c1);
    assert_eq!(e.commit_head().unwrap(), Some(c1));
    assert!(e.list(COMMIT_HEAD_PATH).unwrap().is_empty(), "the path is gone");
    assert_eq!(e.read("/a").unwrap(), b"v1");
    assert_eq!(e.load_commit(c1).unwrap().commitish, c1);
    // The next commit has c1 as its parent.
    e.write("/a", 0, b"v2").unwrap();
    let c2 = e.commit(&["/a"], "c2", "lift").unwrap();
    assert_eq!(e.load_commit(c2).unwrap().parents, vec![c1]);
}

/// Rewrites both header slots of the v12 container at `path` (root key
/// `key`) as v13 slots with `commit_head = head`: the v12 body, `frontier`
/// 0 (not recorded), `changes_root` unknown, `commit_head`, an empty
/// `key_ring`, CRC and MAC as the v13 writer made them.  The unit
/// `.sfs/COMMIT_HEAD` stays in the catalogs.
fn make_v13_slots_with_head(path: &Path, key: &[u8; 32], head: [u8; 16]) {
    const BODY_V12: usize = 183;
    for slot in [0u64, BASE_BLOCK as u64] {
        let file = std::fs::read(path).unwrap();
        let at = slot as usize;
        if u16::from_le_bytes(file[at + 8..at + 10].try_into().unwrap()) != 12 {
            continue;
        }
        let mut body = file[at..at + BODY_V12].to_vec();
        body[8..10].copy_from_slice(&13u16.to_le_bytes());
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&u64::MAX.to_le_bytes());
        body.extend_from_slice(&head);
        body.extend_from_slice(&[0u8; 16]);
        assert_eq!(body.len(), 231);
        let mut wire = body.clone();
        wire.extend_from_slice(&crc32fast::hash(&body).to_le_bytes());
        wire.extend_from_slice(&sfs_core::crypto::header_mac(key, &body));
        overwrite(path, slot, &wire);
    }
}

/// A container before v14 whose header names a HEAD (`commit_head` set)
/// and that still has the path `.sfs/COMMIT_HEAD`: the lift drops the path
/// without reading it and leaves `commit_head` as it is.
#[test]
fn lift_drops_commit_head_path_when_the_header_has_a_head() {
    let head = [0xAB; 16];
    assert_ne!(head, c1_commitish());
    let (_dir, path) = copy_fixture("c1_commit.sfs");
    make_v13_slots_with_head(&path, &C1_KEY, head);

    let mut e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 13, "the fixture is rewritten as v13");
    assert_eq!(e.header().commit_head, head);
    assert_eq!(e.list(COMMIT_HEAD_PATH).unwrap(), vec![COMMIT_HEAD_PATH.to_string()]);
    e.upgrade().unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.header().commit_head, head, "commit_head is unchanged");
    assert!(e.list(COMMIT_HEAD_PATH).unwrap().is_empty(), "the path is gone");
    drop(e);

    let e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.header().commit_head, head);
    assert!(e.list(COMMIT_HEAD_PATH).unwrap().is_empty(), "the path is gone after reopen");
    assert_eq!(e.read("/a").unwrap(), b"v1");
}

/// As above, and the unit `.sfs/COMMIT_HEAD` does not read: its block is
/// damaged.  The header names the HEAD, so the lift does not need the unit
/// and does not fail on it.
#[test]
fn lift_with_a_head_in_the_header_ignores_an_unreadable_commit_head_unit() {
    let head = [0xAB; 16];
    let (_dir, path) = copy_fixture("c1_commit.sfs");
    let loc = {
        let e = Engine::open_read_only(&path, C1_KEY).unwrap();
        let rec = e.read_record_at(e.head_record_addr(COMMIT_HEAD_PATH).unwrap()).unwrap();
        rec.streams[0].as_ref().expect("content").frags[0].loc
    };
    make_v13_slots_with_head(&path, &C1_KEY, head);
    overwrite(&path, loc.addr, &vec![0xA5; loc.len as usize]);

    let mut e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 13);
    assert!(e.read(COMMIT_HEAD_PATH).is_err(), "the unit does not read");
    e.write("/a", 0, b"v2").expect("the first write lifts");
    drop(e);
    let e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.header().commit_head, head);
    assert!(e.list(COMMIT_HEAD_PATH).unwrap().is_empty(), "the path is gone");
    assert_eq!(e.read("/a").unwrap(), b"v2");
}

/// A crash in the lift (the commit suppressed, the existing seams) leaves
/// the container entirely as it was: header 13 or 12 with every field, the
/// path `.sfs/COMMIT_HEAD`, the units.  Without the suppression it is
/// entirely v14.
#[test]
fn crash_in_lift_is_all_or_nothing() {
    // v13: the first write lifts, its commit suppressed.
    let (_dir, path) = copy_fixture("v13.sfs");
    let before = Engine::open_with_key(&path, V13_KEY).unwrap().header().clone();
    let slots = header_slots(&path);
    {
        let mut e = Engine::open_with_key(&path, V13_KEY).unwrap();
        e.write_simulate_crash_before_commit("/y", 0, b"crash").unwrap();
    }
    assert!(header_slots(&path) == slots, "the header slots as before the crash");
    let mut e = Engine::open_with_key(&path, V13_KEY).unwrap();
    assert_eq!(e.header().format_version, 13);
    assert_eq!(lift_fields(e.header()), lift_fields(&before), "the header as before the crash");
    assert_eq!(e.read("/x").unwrap(), b"v13-x");
    assert_eq!(e.read("/y").unwrap(), b"v13-y");
    assert_eq!(e.read("/z").unwrap(), bytes(3, 64 * 1024));
    e.write("/y", 0, b"after").unwrap();
    drop(e);
    let e = Engine::open_with_key(&path, V13_KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.header().content_cipher, CIPHER_AES256_GCM_NT);
    assert_eq!(e.read("/y").unwrap(), b"after");
    assert_eq!(e.read("/x").unwrap(), b"v13-x");
    drop(e);

    // v12 with HEAD in `.sfs/COMMIT_HEAD`: `upgrade` under a suppressed
    // commit.
    let c1 = c1_commitish();
    let (_dir, path) = copy_fixture("c1_commit.sfs");
    let before = Engine::open_with_key(&path, C1_KEY).unwrap().header().clone();
    let slots = header_slots(&path);
    {
        let mut e = Engine::open_with_key(&path, C1_KEY).unwrap();
        e.transaction_simulate_crash_before_commit(|e| e.upgrade()).unwrap();
    }
    assert!(header_slots(&path) == slots, "the header slots as before the crash");
    let mut e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 12);
    assert_eq!(lift_fields(e.header()), lift_fields(&before), "the header as before the crash");
    assert_eq!(e.list(COMMIT_HEAD_PATH).unwrap(), vec![COMMIT_HEAD_PATH.to_string()], "the path is there");
    assert_eq!(e.read("/a").unwrap(), b"v1");
    e.upgrade().unwrap();
    assert_eq!(e.header().commit_seq, before.commit_seq + 1, "the lift is one header commit");
    drop(e);
    let e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.header().commit_seq, before.commit_seq + 1);
    assert_eq!(e.header().commit_head, c1);
    assert!(e.list(COMMIT_HEAD_PATH).unwrap().is_empty(), "the path is gone");
}

/// Scan recovery of a copy of `c1_commit.sfs` (v12, HEAD in the unit
/// `.sfs/COMMIT_HEAD`) whose id catalog is destroyed (both root nodes
/// zeroed): the rebuilt header is v14, HEAD is moved into it and the path
/// is gone, in the same header commit.
#[test]
fn recovery_moves_commit_head() {
    let c1 = c1_commitish();
    let (_dir, path) = copy_fixture("c1_commit.sfs");
    {
        let e = Engine::open_read_only(&path, C1_KEY).unwrap();
        assert_eq!(e.header().format_version, 12, "the fixture is v12");
        assert_eq!(e.header().commit_head, [0u8; 16]);
    }
    destroy_id_catalog(&path, &C1_KEY);
    let report = scan_recover(&path, C1_KEY).unwrap();
    assert!(report.catalog_rebuilt, "{report:?}");
    assert_eq!(report.commit_pass_error, None, "{report:?}");
    assert_eq!(report.commit_head_error, None, "{report:?}");

    let e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.header().commit_head, c1);
    assert_eq!(e.commit_head().unwrap(), Some(c1));
    assert!(e.list(COMMIT_HEAD_PATH).unwrap().is_empty(), "the path is gone");
    assert_eq!(e.read("/a").unwrap(), b"v1");
    assert_eq!(e.load_commit(c1).unwrap().commitish, c1);
}

/// A container re-keyed before the key ring (`rotated_small_rc2.sfs`: key
/// epoch 1, no ring, the root key of epoch 0 is not in it) is not lifted:
/// `write`, `create_unit`, a `write` that places no block and `upgrade` end
/// with the remedy "new container", and the file keeps its bytes after
/// each call.  It stays readable.
#[test]
fn lift_refused_without_epoch0_key() {
    let (_dir, path) = copy_fixture("rotated_small_rc2.sfs");
    let before = std::fs::read(&path).unwrap();
    let unchanged = |what: &str| assert!(std::fs::read(&path).unwrap() == before, "{what} changed the container");

    let mut e = Engine::open_with_key(&path, ROTATED_KEY).unwrap();
    assert_eq!(e.key_epoch(), 1);
    assert!(!e.is_format_v14());
    unchanged("open");

    assert_remedy(e.write("/s", 0, b"x"), "write");
    unchanged("write");
    assert_remedy(e.create_unit("/t"), "create_unit");
    unchanged("create_unit");
    assert_remedy(e.write("/s", 0, &[]), "write without a block");
    unchanged("write without a block");
    assert_remedy(e.upgrade(), "upgrade");
    unchanged("upgrade");

    assert!(!e.is_format_v14());
    assert_eq!(e.read("/s").unwrap(), bytes(4, 16 * 1024));
    drop(e);
    unchanged("drop");
}

/// `upgrade` on a copy of `signed_rc2.sfs` leaves the Writer-Set blob as it
/// is (byte-identical, the header names the same blob), and both head
/// records stay `Signed::Alt` with a valid signature of their author.
#[test]
fn lift_keeps_writerset_blob() {
    let (_dir, path) = copy_fixture("signed_rc2.sfs");
    let mut e = Engine::open_writerset_with_key(&path, SIGNED_KEY, SIGNED_OWNER).unwrap();
    assert!(!e.is_format_v14());
    let blob = e.sealed_writer_set_blob().expect("a Writer-Set blob");
    let field = e.header().writer_set;
    let ws_epoch = e.header().writer_set_epoch;
    e.upgrade().unwrap();
    assert!(e.is_format_v14());
    assert_eq!(e.sealed_writer_set_blob().unwrap(), blob);
    drop(e);

    let e = Engine::open_writerset_with_key(&path, SIGNED_KEY, SIGNED_OWNER).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.header().writer_set, field, "the header names the same blob");
    assert_eq!(e.header().writer_set_epoch, ws_epoch);
    assert_eq!(e.sealed_writer_set_blob().unwrap(), blob, "the blob byte for byte");
    let owner = e.header().owner_pubkey;
    let b = Identity::from_seed(&SIGNED_B).signing_pubkey();
    for (p, signer, content) in [("/a", owner, bytes(1, 200 * 1024)), ("/b", b, bytes(2, 3 * 1024 * 1024))] {
        let rec = e.read_record_at(e.head_record_addr(p).unwrap()).unwrap();
        assert!(matches!(rec.signed, Signed::Alt { .. }), "{p} keeps its old signed part");
        assert_eq!(e.record_signer(p).unwrap(), Some(signer), "{p}: valid signature of its author");
        assert_eq!(e.read(p).unwrap(), content, "{p}");
    }
}

/// Scan recovery of a copy of `c1_commit.sfs` whose `.sfs/COMMIT_HEAD` does
/// not read (its sealed bytes damaged: GCM does not open them) and whose id
/// catalog is destroyed: the catalogs are rebuilt and published, the header
/// is v14, `commit_head` stays empty and the path stays; the reason is in
/// the report (N2).  The units read as before.
#[test]
fn recovery_keeps_an_unreadable_commit_head() {
    let c1 = c1_commitish();
    let (_dir, path) = copy_fixture("c1_commit.sfs");
    let loc = {
        let e = Engine::open_read_only(&path, C1_KEY).unwrap();
        let rec = e.read_record_at(e.head_record_addr(COMMIT_HEAD_PATH).unwrap()).unwrap();
        // Stream 0: Content.
        rec.streams[0].as_ref().expect("content").frags[0].loc
    };
    overwrite(&path, loc.addr, &vec![0xA5; loc.len as usize]);
    destroy_id_catalog(&path, &C1_KEY);

    let report = scan_recover(&path, C1_KEY).unwrap();
    assert!(report.catalog_rebuilt, "{report:?}");
    assert!(report.commit_head_error.is_some(), "the reason is reported: {report:?}");

    let e = Engine::open_with_key(&path, C1_KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(e.commit_head().unwrap(), None, "commit_head stays empty");
    assert_eq!(e.list(COMMIT_HEAD_PATH).unwrap(), vec![COMMIT_HEAD_PATH.to_string()], "the path stays");
    assert_eq!(e.read("/a").unwrap(), b"v1");
    assert_eq!(e.load_commit(c1).unwrap().commitish, c1);
}

/// Scan recovery after both header slots were lost, of a container whose
/// content is XTS (does not authenticate): the first fragment the check of
/// the derived integrity key tries is damaged (it opens to other bytes, its
/// MAC differs), the next one matches.  A mismatch of a fragment that does
/// not authenticate decides nothing; the recovery takes the key (N1).
#[test]
fn lost_header_recovery_passes_a_damaged_xts_fragment() {
    const KEY: [u8; 32] = [0x5c; 32];
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("xts.sfs");
    let frag0 = {
        let mut e = Engine::create_with_cipher_and_key(&path, CIPHER_XTS_AES256, KEY).unwrap();
        e.create_unit("/a").unwrap();
        // Three fragments of 4 KiB, 4 KiB and 1808 bytes.
        e.write("/a", 0, &bytes(5, 10_000)).unwrap();
        let rec = e.read_record_at(e.head_record_addr("/a").unwrap()).unwrap();
        let sm = rec.streams[0].as_ref().expect("content");
        assert!(sm.frags.len() >= 2, "the unit needs a second fragment");
        assert!(sm.frags.iter().all(|f| f.suite == CIPHER_XTS_AES256), "XTS content");
        sm.frags[0].loc
    };
    overwrite(&path, frag0.addr, &vec![0xA5; frag0.len as usize]);
    lose_both_header_slots(&path);

    let report = scan_recover(&path, KEY).unwrap();
    assert!(report.header_recovered_from_backup, "{report:?}");
    let e = Engine::open_with_key(&path, KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(*header_ring(&path, &e, &KEY).integrity(), derive_integrity_key(&KEY));
}

/// Scan recovery after both header slots were lost, of a replica that took
/// a record without its blocks (every fragment has a version and no block,
/// not synced yet): such fragments are skipped, no other candidate is left,
/// and the key is taken as that of key epoch 0 (N1; before, they counted as
/// candidates that do not open and the recovery ended with `Err`).
#[test]
fn lost_header_recovery_skips_fragments_without_block() {
    const KEY: [u8; 32] = [0x5d; 32];
    let dir = TempDir::new().unwrap();
    let (pa, pb) = (dir.path().join("a.sfs"), dir.path().join("b.sfs"));
    {
        let mut a = Engine::create_with_key(&pa, KEY).unwrap();
        a.set_local_alias(1);
        a.create_unit("/x").unwrap();
        a.write("/x", 0, &bytes(6, 10_000)).unwrap();
        let mut b = Engine::create_with_key(&pb, KEY).unwrap();
        b.set_local_alias(2);
        b.import_record(&a.export_record(b"/x").unwrap()).unwrap();
        let rec = b.read_record_at(b.head_record_addr("/x").unwrap()).unwrap();
        let sm = rec.streams[0].as_ref().expect("content");
        assert!(!sm.frags.is_empty());
        assert!(
            sm.frags.iter().all(|f| f.version != 0 && f.loc.addr == 0 && f.loc.len == 0),
            "the replica holds no block of /x"
        );
    }
    lose_both_header_slots(&pb);

    let report = scan_recover(&pb, KEY).unwrap();
    assert!(report.header_recovered_from_backup, "{report:?}");
    let e = Engine::open_with_key(&pb, KEY).unwrap();
    assert_eq!(e.header().format_version, 14);
    assert_eq!(*header_ring(&pb, &e, &KEY).integrity(), derive_integrity_key(&KEY));
}

/// Scan recovery after both header slots were lost, of a container whose
/// first fragment opens (GCM authenticates it) but has another MAC than the
/// derived integrity key gives: the root key is not the one of key epoch 0.
/// Recovery refuses and leaves the file as it is.
#[test]
fn lost_header_recovery_refuses_a_key_the_macs_do_not_match() {
    const KEY: [u8; 32] = [0x5e; 32];
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("mac.sfs");
    {
        let mut e = Engine::create_with_key(&path, KEY).unwrap();
        e.create_unit("/a").unwrap();
        e.write("/a", 0, &bytes(7, 10_000)).unwrap();
        let addr = e.head_record_addr("/a").unwrap();
        let mut rec = e.read_record_at(addr).unwrap();
        let sm = rec.streams[0].as_mut().expect("content");
        assert!(sm.frags.iter().all(|f| f.suite == CIPHER_AES256_GCM_NT), "GCM content");
        for f in &mut sm.frags {
            f.mac[0] ^= 1;
        }
        e.debug_reseal_record_at(addr, &rec).unwrap();
    }
    lose_both_header_slots(&path);
    let before = std::fs::read(&path).unwrap();

    match scan_recover(&path, KEY) {
        Err(Error::Integrity(m)) => {
            assert!(m.contains("does not match the MAC of fragment 0"), "{m}");
            assert!(m.contains("to a new container"), "the remedy: {m}");
        }
        other => panic!("expected the refusal, got {other:?}"),
    }
    assert!(std::fs::read(&path).unwrap() == before, "the file is as it was");
}

/// The Writer-Set of rc.2 names no container.  The owner's engine signs one
/// that does, with the same members, and the member's replica takes it; the
/// set of another container of the owner it does not take, before and after.
#[test]
fn the_owner_binds_an_old_writer_set() {
    let (_o, owner_path) = copy_fixture("signed_rc2.sfs");
    let (_m, member_path) = copy_fixture("signed_rc2.sfs");
    let grant = |o: &Engine| o.grant_read(&Identity::from_seed(&SIGNED_B).x25519_pubkey()).unwrap();
    let mut o = Engine::open_writerset_with_key(&owner_path, SIGNED_KEY, SIGNED_OWNER).unwrap();
    let mut b = Engine::open_with_grant_and_signing(&member_path, &grant(&o), &SIGNED_B).unwrap();
    assert!(!b.bind_writer_set().unwrap(), "only the owner signs a set");
    assert!(!b.is_format_v14(), "nothing written");
    let old = b.current_writer_set().unwrap().clone();
    assert_eq!((old.container, old.before_v14), (NO_CONTAINER, true));

    let (_f, foreign_path) = copy_fixture("signed_rc2.sfs");
    std::fs::remove_file(&foreign_path).unwrap();
    let mut other = Engine::create_writerset_with_key(&foreign_path, [0x44; 32], SIGNED_OWNER).unwrap();
    while other.current_writer_set().unwrap().epoch < old.epoch + 3 {
        other.add_writer(Identity::from_seed(&SIGNED_B).signing_pubkey()).unwrap();
    }
    let foreign = other.sealed_writer_set_blob().unwrap();
    assert!(!b.adopt_writer_set(foreign.clone()).unwrap(), "the set of another container");

    assert!(o.bind_writer_set().unwrap());
    assert!(!o.bind_writer_set().unwrap(), "once");
    let container = o.container_id().unwrap().unwrap();
    let bound = WriterSet { epoch: old.epoch + 1, container, ..old };
    assert_eq!(o.current_writer_set(), Some(&bound));

    assert!(b.adopt_writer_set(o.sealed_writer_set_blob().unwrap()).unwrap());
    assert!(!b.adopt_writer_set(foreign).unwrap());
    let grant = grant(&o);
    drop((o, b));
    for mut e in [
        Engine::open_writerset_with_key(&owner_path, SIGNED_KEY, SIGNED_OWNER).unwrap(),
        Engine::open_with_grant_and_signing(&member_path, &grant, &SIGNED_B).unwrap(),
    ] {
        assert_eq!(e.current_writer_set(), Some(&bound));
        assert_eq!(e.read("/a").unwrap(), bytes(1, 200 * 1024));
        e.write("/a", 0, b"after").unwrap();
        assert_eq!(e.read_at("/a", 0, 5).unwrap(), b"after");
    }
}

/// A record of rc.2 names no container, and its signature does not cover the
/// content.  A container made in v14 has none, so it takes none in; before, a
/// reader could bring one of another container of the same owner in, with
/// blocks of its own.
#[test]
fn a_container_made_in_v14_takes_no_old_record() {
    let (_s, source) = copy_fixture("signed_rc2.sfs");
    let source = Engine::open_writerset_with_key(&source, SIGNED_KEY, SIGNED_OWNER).unwrap();
    let (uuid, plain) = source.debug_unwrap_projection(&source.export_record(b"/a").unwrap()).unwrap();
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create_writerset_with_key(&dir.path().join("a.sfs"), [0x44; 32], SIGNED_OWNER).unwrap();
    match a.import_record(&a.debug_wrap_projection(&uuid, &plain)) {
        Err(Error::RecordRejected { uuid: u }) => assert_eq!(u, uuid),
        other => panic!("{other:?}"),
    }
    assert!(a.uuid_for_path("/a").is_err());
}
