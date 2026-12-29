//! Encrypted RecordProjection export/import integration tests.
//!
//! Verifies the two sync primitives:
//!
//! 1. `export_record(key)` — builds and encrypts a portable `RecordProjection`
//!    (uuid, catalog key and the signed part: geometry, versions, MACs, vv);
//!    returns opaque bytes in which the key is NOT visible in plaintext.
//! 2. `import_record(opaque)` — decrypts, rebuilds the unit under the embedded
//!    key with the given uuid, and inserts key→uuid into the local trie.
//!    After `import_record` + per-fragment `import_block` the replica can read.
//!
//! Tests (a)–(e) below match the plan spec (A0.4).

use sfs_core::version::store::{Engine, NameConflictKind};
use tempfile::tempdir;

// ── Test (a): Basic round-trip ────────────────────────────────────────────────
//
// A creates unit at key "/dir/file" with content "hi".
// export_record("/dir/file") + content export_block for each fragment.
// On B: import_record(opaque) → import_block per fragment.
// B.read("/dir/file") == "hi" AND B.list("") contains the key.

#[test]
fn round_trip_basic() {
    let dir = tempdir().unwrap();
    let path_a = dir.path().join("a.sfs");
    let path_b = dir.path().join("b.sfs");

    // ── Container A: write content ──────────────────────────────────────────
    let plaintext = b"hi";
    let mut eng_a = Engine::create(&path_a).expect("create A");
    eng_a.create_unit("/dir/file").expect("create_unit /dir/file on A");
    eng_a.write("/dir/file", 0, plaintext).expect("write /dir/file on A");

    // Collect metadata for export.
    let uuid_a = eng_a.uuid_for_path("/dir/file").expect("uuid on A");
    let summary_a = eng_a.unit_summary("/dir/file").expect("unit_summary on A");
    let n_frags = summary_a.fragment_count as u32;
    assert!(n_frags >= 1, "should have at least one fragment");

    // Export the record projection (encrypted).
    let opaque = eng_a.export_record(b"/dir/file").expect("export_record on A");

    // Export each fragment's ciphertext from A.
    let frag_version = summary_a.version;
    let (ct_frag0, suite_frag0) = eng_a
        .export_block(uuid_a, 0, frag_version)
        .expect("export_block frag 0 from A");

    // ── Container B: import ─────────────────────────────────────────────────
    let mut eng_b = Engine::create(&path_b).expect("create B");

    // import_record sets up uuid/key binding + stream metadata.  The name
    // is one in the directory's unit, which comes first here.
    let opaque_dir = eng_a.export_record(b"/dir").expect("export_record /dir");
    eng_b.import_record(&opaque_dir).expect("import /dir into B");
    let imported_uuid = eng_b.import_record(&opaque).expect("import_record into B");
    assert_eq!(imported_uuid, uuid_a, "imported uuid must match A's uuid");

    // import_block places ciphertext at (uuid, frag, version).
    let frag_len = plaintext.len() as u32;
    eng_b
        .import_block(uuid_a, 0, frag_version, &ct_frag0, frag_len, suite_frag0)
        .expect("import_block frag 0 into B");

    // ── Verify: read "/dir/file" on B returns original plaintext ────────────
    let read_back = eng_b.read("/dir/file").expect("read /dir/file on B");
    assert_eq!(
        read_back, plaintext,
        "round-trip: read on B must decrypt to original plaintext"
    );

    // Verify list("") contains the key on B.
    let keys = eng_b.list("").expect("list on B");
    let found = keys.iter().any(|k| k == "/dir/file");
    assert!(found, "list on B must include /dir/file; got: {keys:?}");
}

// ── Test (b): Out-of-order import ────────────────────────────────────────────
//
// Fresh B with no units.  import_record for "/dir/file" before that of its
// directory: the unit is here with its content and waits for its parent; the
// directory's record brings the path.

#[test]
fn out_of_order_import() {
    let dir = tempdir().unwrap();
    let path_a = dir.path().join("oo_a.sfs");
    let path_b = dir.path().join("oo_b.sfs");

    let plaintext = b"hi";
    let mut eng_a = Engine::create(&path_a).expect("create A");
    eng_a.create_unit("/dir/file").expect("create_unit");
    eng_a.write("/dir/file", 0, plaintext).expect("write");

    let uuid_a = eng_a.uuid_for_path("/dir/file").expect("uuid on A");
    let summary_a = eng_a.unit_summary("/dir/file").expect("summary on A");
    let frag_version = summary_a.version;

    let opaque = eng_a.export_record(b"/dir/file").expect("export_record on A");
    let (ct_frag0, suite_frag0) = eng_a
        .export_block(uuid_a, 0, frag_version)
        .expect("export_block frag 0");

    // Fresh B — import record FIRST (before any other unit setup).
    let mut eng_b = Engine::create(&path_b).expect("create B");
    let imported_uuid = eng_b.import_record(&opaque).expect("import_record out-of-order");
    assert_eq!(imported_uuid, uuid_a);

    // Now import block and read.
    eng_b
        .import_block(uuid_a, 0, frag_version, &ct_frag0, plaintext.len() as u32, suite_frag0)
        .expect("import_block");
    assert!(eng_b.read("/dir/file").is_err(), "no path before the directory");
    let waiting: Vec<_> = eng_b.name_conflicts().unwrap().into_iter().map(|c| (c.uuid, c.kind)).collect();
    assert_eq!(waiting, vec![(uuid_a, NameConflictKind::AwaitingParent)]);

    let opaque_dir = eng_a.export_record(b"/dir").expect("export_record /dir");
    eng_b.import_record(&opaque_dir).expect("import /dir into B");
    assert_eq!(eng_b.name_conflicts().unwrap(), vec![]);

    let read_back = eng_b.read("/dir/file").expect("read on B");
    assert_eq!(
        read_back, plaintext,
        "out-of-order import: read on B must return original plaintext"
    );
}

// ── Test (c): Ciphertext opacity ─────────────────────────────────────────────
//
// export_record's returned bytes contain NO plaintext key.
// Assert b"/dir/file" is NOT a subslice of the exported bytes for GCM container.

#[test]
fn ciphertext_does_not_contain_plaintext_key() {
    let dir = tempdir().unwrap();
    let path_a = dir.path().join("opaque.sfs");

    let mut eng_a = Engine::create(&path_a).expect("create A");
    eng_a.create_unit("/dir/file").expect("create_unit");
    eng_a.write("/dir/file", 0, b"secret").expect("write");

    let opaque = eng_a.export_record(b"/dir/file").expect("export_record");

    // The key bytes "/dir/file" must NOT appear in the opaque blob as a
    // contiguous subslice (they are encrypted inside the GCM container).
    let key_bytes = b"/dir/file";
    let found = opaque
        .windows(key_bytes.len())
        .any(|w| w == key_bytes);
    assert!(
        !found,
        "export_record must not leak the plaintext key in its output bytes"
    );
}

// ── Test (d): Abstract (non-path) key round-trip ──────────────────────────────
//
// A unit with an abstract key b"\x00\x01app-key\xff" (not a filesystem path)
// round-trips through export_record/import_record (+content) and reads back
// identical content on B.

#[test]
fn abstract_key_round_trip() {
    let dir = tempdir().unwrap();
    let path_a = dir.path().join("abs_a.sfs");
    let path_b = dir.path().join("abs_b.sfs");

    // The abstract key (arbitrary bytes, not a path string).
    let abstract_key: &[u8] = b"\x00\x01app-key\xff";
    let plaintext = b"abstract key content";

    let mut eng_a = Engine::create(&path_a).expect("create A");

    // Use the raw-key API to create the unit.
    eng_a
        .create_unit_raw_key(abstract_key)
        .expect("create_unit_raw_key on A");
    eng_a
        .write_raw_key(abstract_key, 0, plaintext)
        .expect("write_raw_key on A");

    let uuid_a = eng_a
        .uuid_for_raw_key(abstract_key)
        .expect("uuid_for_raw_key on A");
    let summary_a = eng_a
        .unit_summary_raw_key(abstract_key)
        .expect("unit_summary_raw_key on A");
    let frag_version = summary_a.version;

    let opaque = eng_a
        .export_record(abstract_key)
        .expect("export_record on A");
    let (ct_frag0, suite_frag0) = eng_a
        .export_block(uuid_a, 0, frag_version)
        .expect("export_block");

    // B imports record + blocks.
    let mut eng_b = Engine::create(&path_b).expect("create B");
    let imported_uuid = eng_b.import_record(&opaque).expect("import_record on B");
    assert_eq!(imported_uuid, uuid_a);

    eng_b
        .import_block(uuid_a, 0, frag_version, &ct_frag0, plaintext.len() as u32, suite_frag0)
        .expect("import_block on B");

    let read_back = eng_b
        .read_raw_key(abstract_key)
        .expect("read_raw_key on B");
    assert_eq!(
        read_back, plaintext,
        "abstract key round-trip: must read back identical content"
    );
}

// ── Test (e): Tamper detection ────────────────────────────────────────────────
//
// Flip a byte of the exported record bytes → import_record → Err(RecordRejected).

#[test]
fn tampered_record_rejected() {
    let dir = tempdir().unwrap();
    let path_a = dir.path().join("tamper_a.sfs");
    let path_b = dir.path().join("tamper_b.sfs");

    let mut eng_a = Engine::create(&path_a).expect("create A");
    eng_a.create_unit("/secret").expect("create_unit");
    eng_a.write("/secret", 0, b"data").expect("write");

    let mut opaque = eng_a.export_record(b"/secret").expect("export_record");

    // Flip a byte in the ciphertext region (after the first 28 header bytes:
    // uuid[16] + nonce[12]).
    let flip_idx = 30; // well into the ciphertext
    if flip_idx < opaque.len() {
        opaque[flip_idx] ^= 0xff;
    } else {
        // If the blob is shorter than expected, flip the last byte
        let last = opaque.len() - 1;
        opaque[last] ^= 0xff;
    }

    let mut eng_b = Engine::create(&path_b).expect("create B");
    let result = eng_b.import_record(&opaque);
    assert!(
        result.is_err(),
        "import_record of tampered bytes must return Err"
    );
    // A projection that does not open is the sender's (SaaS peering, rule
    // 5; before, Integrity).
    assert!(
        matches!(result.unwrap_err(), sfs_core::Error::RecordRejected { .. }),
        "tampered import_record must return Err(RecordRejected)"
    );
}

// ── Test (f): incremental re-sync preserves unchanged fragments ──────────────
//
// A creates a multi-fragment unit (≥2 frags), full-syncs to B (import_record +
// import_block for every frag), B reads it.  Then A overwrites only ONE fragment
// (new version on that frag only).  Export the UPDATED record projection + ONLY
// the changed fragment's block.  On B: import_record (updated projection) then
// import_block for ONLY the changed frag.  B reads the FULL updated content
// correctly — unchanged frag locations preserved, changed frag updated.

#[test]
fn incremental_resync_preserves_unchanged_frags() {
    use sfs_core::version::store::Engine;

    let dir = tempdir().unwrap();
    let path_a = dir.path().join("ir_a.sfs");
    let path_b = dir.path().join("ir_b.sfs");

    // Fragment size floor is 2^12 = 4096 bytes.
    // Use 2 full fragments + 1 byte to guarantee exactly 3 fragments.
    let frag_size: usize = 4096;
    let total_size = frag_size * 2 + 1; // 8193 bytes → 3 fragments

    // Build initial content: fragment 0 = 0x41, fragment 1 = 0x42, frag 2 = [0x43].
    let mut initial = vec![0x41u8; frag_size];
    initial.extend(vec![0x42u8; frag_size]);
    initial.push(0x43u8);
    assert_eq!(initial.len(), total_size);

    // ── Container A: write multi-fragment unit ───────────────────────────────
    let mut eng_a = Engine::create(&path_a).expect("create A");
    eng_a.create_unit("/multi").expect("create_unit /multi");
    eng_a.write("/multi", 0, &initial).expect("write initial on A");

    let uuid_a = eng_a.uuid_for_path("/multi").expect("uuid A");
    let summary_a = eng_a.unit_summary("/multi").expect("summary A");
    assert!(
        summary_a.fragment_count >= 2,
        "need ≥2 fragments, got {}",
        summary_a.fragment_count
    );
    let n_frags = summary_a.fragment_count as u32;

    // Export record + ALL fragment blocks for the initial full sync.
    // All frags in a single write share the same causal dot (= summary.version).
    let opaque_v1 = eng_a.export_record(b"/multi").expect("export_record v1");
    let initial_frag_ver = eng_a
        .unit_summary("/multi")
        .expect("summary initial")
        .version;
    let mut ct_frags_v1: Vec<Vec<u8>> = Vec::new();
    let mut suite_v1 = sfs_core::crypto::CIPHER_AES256_GCM;
    for fi in 0..n_frags {
        let (ct, suite) = eng_a
            .export_block(uuid_a, fi, initial_frag_ver)
            .expect("export_block initial");
        suite_v1 = suite;
        ct_frags_v1.push(ct);
    }

    // ── Container B: initial full sync ──────────────────────────────────────
    let mut eng_b = Engine::create(&path_b).expect("create B");
    let imported_uuid = eng_b.import_record(&opaque_v1).expect("import_record v1 into B");
    assert_eq!(imported_uuid, uuid_a);
    for fi in 0..n_frags {
        eng_b
            .import_block(uuid_a, fi, initial_frag_ver, &ct_frags_v1[fi as usize], {
                // frag_len: all but last frag are full size; last frag = 1 byte.
                if fi < n_frags - 1 { frag_size as u32 } else { 1u32 }
            }, suite_v1)
            .expect("import_block initial");
    }
    let read_v1 = eng_b.read("/multi").expect("read v1 on B");
    assert_eq!(read_v1, initial, "B initial read must match A initial content");

    // ── A: overwrite ONLY fragment 0 with new content ───────────────────────
    // Write to offset 0 for exactly frag_size bytes → only frag 0 gets a new version.
    let new_frag0 = vec![0xAAu8; frag_size];
    eng_a.write("/multi", 0, &new_frag0).expect("write frag0 update on A");

    let summary_a_v2 = eng_a.unit_summary("/multi").expect("summary A v2");
    // After the write, frag 0's dot is pack_dot(0, 2); frags 1 and 2 stay at
    // pack_dot(0, 1).  summary_a_v2.version = max fragment version = pack_dot(0, 2).
    // Export the UPDATED record projection (new fragment versions).
    let opaque_v2 = eng_a.export_record(b"/multi").expect("export_record v2");
    // Export ONLY frag 0 at its new version.
    let (ct_frag0_v2, suite_frag0_v2) = eng_a
        .export_block(uuid_a, 0, summary_a_v2.version)
        .expect("export_block frag0 v2");

    // ── B: incremental re-sync — import updated projection + only changed frag ──
    eng_b
        .import_record(&opaque_v2)
        .expect("import_record v2 into B");
    // Only import frag 0 (the changed one); frags 1 and 2 must still be readable
    // from their existing locations preserved by FIX 1.
    eng_b
        .import_block(uuid_a, 0, summary_a_v2.version, &ct_frag0_v2, frag_size as u32, suite_frag0_v2)
        .expect("import_block frag0 v2 into B");

    // Build expected final content: frag 0 updated, frag 1 and 2 unchanged.
    let mut expected_v2 = vec![0xAAu8; frag_size];
    expected_v2.extend(vec![0x42u8; frag_size]);
    expected_v2.push(0x43u8);

    let read_v2 = eng_b.read("/multi").expect("read v2 on B");
    assert_eq!(
        read_v2, expected_v2,
        "incremental re-sync: B must read updated frag 0 + preserved frags 1/2"
    );
}

// ── Test (g): import_record moves uuid to new key (rename/move) ──────────────
//
// A creates unit at /old/name, syncs to B (B reads it).  Then export a
// projection with the SAME uuid but key /new/name.  On B import_record the
// moved projection → B reads /new/name == original data AND /old/name is gone.

#[test]
fn import_record_rekey_moves_unit() {
    use sfs_core::version::store::Engine;

    let dir = tempdir().unwrap();
    let path_a = dir.path().join("rk_a.sfs");
    let path_b = dir.path().join("rk_b.sfs");

    let content = b"data";
    let mut eng_a = Engine::create(&path_a).expect("create A");
    eng_a.create_unit("/old/name").expect("create_unit /old/name");
    eng_a.write("/old/name", 0, content).expect("write on A");

    let uuid_a = eng_a.uuid_for_path("/old/name").expect("uuid A");
    let summary_a = eng_a.unit_summary("/old/name").expect("summary A");
    let ver = summary_a.version;
    let n_frags = summary_a.fragment_count as u32;

    // Initial sync: export at /old/name and full import into B.
    let opaque_old = eng_a.export_record(b"/old/name").expect("export_record /old/name");
    let mut ct_frags: Vec<Vec<u8>> = Vec::new();
    let mut suite_frags = sfs_core::crypto::CIPHER_AES256_GCM;
    for fi in 0..n_frags {
        let (ct, suite) = eng_a
            .export_block(uuid_a, fi, ver)
            .expect("export_block");
        suite_frags = suite;
        ct_frags.push(ct);
    }

    let mut eng_b = Engine::create(&path_b).expect("create B");
    let opaque_dir = eng_a.export_record(b"/old").expect("export_record /old");
    eng_b.import_record(&opaque_dir).expect("import /old into B");
    let imported = eng_b.import_record(&opaque_old).expect("import_record /old/name");
    assert_eq!(imported, uuid_a);
    for fi in 0..n_frags {
        eng_b
            .import_block(uuid_a, fi, ver, &ct_frags[fi as usize], {
                if fi < n_frags - 1 { 4096u32 } else { content.len() as u32 }
            }, suite_frags)
            .expect("import_block");
    }
    let read_old = eng_b.read("/old/name").expect("read /old/name on B");
    assert_eq!(read_old, content, "B must read /old/name before move");

    // ── Simulate rename on A: remove /old/name, create /new/name with same content ──
    // Then export from /new/name (same uuid, new key).
    eng_a.rename("/old/name", "/new/name").expect("rename on A");
    let opaque_moved = eng_a.export_record(b"/new/name").expect("export_record /new/name");

    // ── B: import the moved projection (same uuid, key changed to /new/name) ─
    let opaque_dir = eng_a.export_record(b"/new").expect("export_record /new");
    eng_b.import_record(&opaque_dir).expect("import /new into B");
    let moved_uuid = eng_b
        .import_record(&opaque_moved)
        .expect("import_record /new/name into B");
    assert_eq!(moved_uuid, uuid_a, "moved uuid must match original");

    // /new/name must be readable with the original content (locations preserved).
    let read_new = eng_b.read("/new/name").expect("read /new/name on B after move");
    assert_eq!(read_new, content, "B must read /new/name == original content after move");

    // /old/name must be gone from the key catalog.
    let old_result = eng_b.read("/old/name");
    assert!(
        old_result.is_err(),
        "/old/name must not be readable after move to /new/name; got Ok"
    );

    // The uuid must be bound to exactly one key (/new/name).
    let keys = eng_b.list("").expect("list on B");
    let old_present = keys.iter().any(|k| k == "/old/name");
    let new_present = keys.iter().any(|k| k == "/new/name");
    assert!(!old_present, "/old/name must not appear in listing after move");
    assert!(new_present, "/new/name must appear in listing after move");
}

// ── Test (h): a name held by another unit is a name conflict ─────────────────
//
// A creates two distinct units at /foo and /bar with different uuids.
// Full-sync /foo to B.  Then construct an opaque blob for the unit at /bar
// but with /foo as the key (different uuid, same key as existing B entry).
// B keeps its /foo; the other unit is here without a name and listed as
// NameTaken (before, import_record refused it).

#[test]
fn import_record_of_a_taken_name_is_a_conflict() {
    use sfs_core::version::store::Engine;

    let dir = tempdir().unwrap();
    let path_a = dir.path().join("conflict_a.sfs");
    let path_b = dir.path().join("conflict_b.sfs");

    let mut eng_a = Engine::create(&path_a).expect("create A");
    eng_a.create_unit("/foo").expect("create /foo");
    eng_a.write("/foo", 0, b"foo-content").expect("write /foo");
    eng_a.create_unit("/bar").expect("create /bar");
    eng_a.write("/bar", 0, b"bar-content").expect("write /bar");

    let uuid_foo = eng_a.uuid_for_path("/foo").expect("uuid /foo");
    let summary_foo = eng_a.unit_summary("/foo").expect("summary /foo");
    let ver_foo = summary_foo.version;
    let n_foo = summary_foo.fragment_count as u32;

    // Sync /foo to B (full sync).
    let opaque_foo = eng_a.export_record(b"/foo").expect("export_record /foo");
    let mut ct_foo: Vec<Vec<u8>> = Vec::new();
    let mut suite_foo = sfs_core::crypto::CIPHER_AES256_GCM;
    for fi in 0..n_foo {
        let (ct, suite) = eng_a.export_block(uuid_foo, fi, ver_foo).expect("export_block /foo");
        suite_foo = suite;
        ct_foo.push(ct);
    }

    let mut eng_b = Engine::create(&path_b).expect("create B");
    let imported_foo = eng_b.import_record(&opaque_foo).expect("import_record /foo");
    assert_eq!(imported_foo, uuid_foo);
    for fi in 0..n_foo {
        eng_b
            .import_block(uuid_foo, fi, ver_foo, &ct_foo[fi as usize], {
                if fi < n_foo - 1 { 4096u32 } else { b"foo-content".len() as u32 }
            }, suite_foo)
            .expect("import_block /foo");
    }

    // Now export /bar from A — different uuid but we will try to import it as /foo.
    // export_record uses the key embedded in the projection, so the opaque blob for
    // /bar has the /bar key.  To test the guard we need to export_record for /bar
    // and then try to import it — if B already has /foo with a different uuid,
    // and /bar's projection says key=/bar with uuid=uuid_bar, that's not a conflict.
    //
    // The actual conflict: /foo on B is bound to uuid_foo.  Import an opaque blob
    // where key=/foo but uuid=uuid_bar.  We can't easily construct such a blob
    // without forging bytes, so instead we use export_record on /bar (key=/bar,
    // uuid=uuid_bar) and then manually register /bar's uuid as /foo on B first,
    // then try to import another projection for /foo with yet another uuid.
    //
    // Simpler approach: create a second container C with a unit at /foo having a
    // DIFFERENT uuid than B's /foo, export it, and try to import into B.
    let path_c = dir.path().join("conflict_c.sfs");
    let mut eng_c = Engine::create(&path_c).expect("create C");
    eng_c.create_unit("/foo").expect("create /foo on C");
    eng_c.write("/foo", 0, b"different-foo").expect("write /foo on C");
    let uuid_foo_c = eng_c.uuid_for_path("/foo").expect("uuid /foo on C");
    assert_ne!(uuid_foo_c, uuid_foo, "C's /foo uuid must differ from A's");

    let opaque_foo_c = eng_c.export_record(b"/foo").expect("export_record /foo from C");

    // B already has /foo → uuid_foo, which stays.
    assert_eq!(eng_b.import_record(&opaque_foo_c).expect("import C's /foo"), uuid_foo_c);
    assert_eq!(eng_b.uuid_for_path("/foo").unwrap(), uuid_foo);
    assert_eq!(eng_b.read("/foo").unwrap(), b"foo-content");
    let list = eng_b.name_conflicts().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!((list[0].uuid, list[0].kind, list[0].bound_to), (uuid_foo_c, NameConflictKind::NameTaken, Some(uuid_foo)));
}

// ── v14 A strain that does not read fails the import ──────────────────────
//
// B holds A's concurrent change of /f as a strain.  The strain's record is
// damaged on disk (its length field points past the container).  A record
// that fast-forwards B's head (C, a copy of B before the conflict) and one
// that B merges without a conflict (D, a copy of the base that changed
// another fragment) both read B's strains.  Before, a strain that did not
// read was dropped like one the incoming record resolves (`.ok()?`), and the
// conflict was lost without a word.  Now the import fails and B's head keeps
// the strain.

#[test]
fn unreadable_strain_fails_the_import() {
    use std::io::{Seek, SeekFrom, Write};

    const KEY: [u8; 32] = [0x5Eu8; 32];
    let dir = tempdir().unwrap();
    let p = |n: &str| dir.path().join(n);
    let open = |name: &str, alias| {
        let mut e = Engine::open_with_key(&p(name), KEY).expect("open");
        e.set_local_alias(alias);
        e
    };

    // Base: /f with two fragments of 4 KiB.
    {
        let mut a = Engine::create_with_key(&p("a.sfs"), KEY).expect("create A");
        a.set_local_alias(1);
        a.create_unit("/f").unwrap();
        a.write("/f", 0, &[0x11u8; 8192]).unwrap();
    }
    std::fs::copy(p("a.sfs"), p("b.sfs")).unwrap();
    std::fs::copy(p("a.sfs"), p("d.sfs")).unwrap();

    // A and B change fragment 0 concurrently; C continues B's state.
    let mut a = open("a.sfs", 1);
    a.write("/f", 0, b"AAAA").unwrap();
    {
        let mut b = open("b.sfs", 2);
        b.write("/f", 0, b"BBBB").unwrap();
    }
    std::fs::copy(p("b.sfs"), p("c.sfs")).unwrap();
    let c_blob = {
        let mut c = open("c.sfs", 3);
        c.write("/f", 0, b"CCCC").unwrap();
        c.export_record(b"/f").unwrap()
    };
    // D changes fragment 1 only.
    let d_blob = {
        let mut d = open("d.sfs", 4);
        d.write("/f", 4096, b"DDDD").unwrap();
        d.export_record(b"/f").unwrap()
    };

    // B takes A's change: a strain split.
    {
        let mut b = open("b.sfs", 2);
        b.import_record(&a.export_record(b"/f").unwrap()).expect("B imports A's change");
    }
    let (head, strain) = {
        let b = open("b.sfs", 2);
        let head = b.head_record_addr("/f").unwrap();
        let rec = b.read_record_at(head).unwrap();
        assert_eq!(rec.concurrent_strains.len(), 1, "B holds A's change as a strain");
        (head, rec.concurrent_strains[0])
    };
    {
        let mut file = std::fs::OpenOptions::new().write(true).open(p("b.sfs")).unwrap();
        file.seek(SeekFrom::Start(strain)).unwrap();
        file.write_all(&u32::MAX.to_le_bytes()).unwrap();
        file.sync_all().unwrap();
    }

    let mut b = open("b.sfs", 2);
    for (what, blob) in [("fast-forward (C)", &c_blob), ("merge (D)", &d_blob)] {
        match b.import_record(blob) {
            Err(sfs_core::Error::Integrity(m)) => assert!(m.contains("exceeds container"), "{what}: {m}"),
            other => panic!("{what}: a strain that does not read: {other:?}"),
        }
        assert_eq!(b.head_record_addr("/f").unwrap(), head, "{what}: B's head stays");
        let rec = b.read_record_at(head).unwrap();
        assert_eq!(rec.concurrent_strains, vec![strain], "{what}: B's head keeps the strain");
    }
}

/// Every order of `items`.
fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for i in 0..items.len() {
        let mut rest = items.to_vec();
        let first = rest.remove(i);
        for mut p in permutations(&rest) {
            p.insert(0, first.clone());
            out.push(p);
        }
    }
    out
}

/// The records of a tree arrive in any order (a sync sends them by uuid):
/// each unit gets all its paths as soon as their directories are there.  A
/// file whose directory waited for its own directory counted as one in a
/// removed directory and stayed without a path; of a file with two names, the
/// second was forgotten when only the first could be placed.  Also on a
/// replica that cannot sign.
#[test]
fn a_tree_arrives_in_any_order() {
    const ROOT: [u8; 32] = [0x4d; 32];
    let dir = tempdir().unwrap();
    let path = |name: &str| dir.path().join(name);
    for reader in [false, true] {
        let (pa, empty) = (path(&format!("tree_a{reader}.sfs")), path(&format!("tree_e{reader}.sfs")));
        let mut a = if reader {
            Engine::create_writerset_with_key(&pa, ROOT, [0x61; 32]).unwrap()
        } else {
            Engine::create_with_key(&pa, ROOT).unwrap()
        };
        std::fs::copy(&pa, &empty).unwrap();
        a.set_local_alias(1);
        a.create_unit("/d/s/t/g").unwrap();
        a.mkdir("/z").unwrap();
        a.link("/d/s/t/g", "/z/g").unwrap();
        let want = a.list("/").unwrap();
        assert_eq!(want, ["/d", "/d/s", "/d/s/t", "/d/s/t/g", "/z", "/z/g"]);
        let records: Vec<(&str, Vec<u8>)> = ["/d", "/d/s", "/d/s/t", "/d/s/t/g", "/z"]
            .map(|p| (p, a.export_record(p.as_bytes()).unwrap()))
            .to_vec();
        for order in permutations(&records) {
            let names: Vec<&str> = order.iter().map(|(p, _)| *p).collect();
            let pb = path("tree_b.sfs");
            std::fs::copy(&empty, &pb).unwrap();
            let mut b = Engine::open_with_key(&pb, ROOT).unwrap();
            b.set_local_alias(2);
            for (_, record) in &order {
                b.import_record(record).unwrap();
            }
            let paths = |e: &Engine| -> Vec<String> {
                e.list("/").unwrap().into_iter().filter(|p| p.starts_with('/')).collect()
            };
            assert_eq!(b.name_conflicts().unwrap(), vec![], "reader {reader}, {names:?}");
            assert_eq!(paths(&b), want, "reader {reader}, {names:?}");
            b.finish_import_round().unwrap();
            drop(b);
            let b = Engine::open_with_key(&pb, ROOT).unwrap();
            assert_eq!(b.name_conflicts().unwrap(), vec![], "reader {reader}, {names:?}, reopened");
            assert_eq!(paths(&b), want, "reader {reader}, {names:?}, reopened");
        }
    }
}

/// The names that wait for their directory, in a batch: an operation that
/// fails takes its own entries back and leaves those before it, the batch
/// writes the list once, and it is the same after a reopen.
#[test]
fn waiting_names_in_a_batch() {
    const ROOT: [u8; 32] = [0x4e; 32];
    const N: usize = 60;
    let dir = tempdir().unwrap();
    let (pa, pb) = (dir.path().join("a.sfs"), dir.path().join("b.sfs"));
    let mut a = Engine::create_with_key(&pa, ROOT).unwrap();
    std::fs::copy(&pa, &pb).unwrap();
    a.set_local_alias(1);
    let path = |i: usize| format!("/d{}/f{i:02}", i % 3);
    for i in 0..N {
        a.create_unit(&path(i)).unwrap();
    }
    let record = |p: &str| a.export_record(p.as_bytes()).unwrap();
    let uuid = |p: &str| a.uuid_for_path(p).unwrap();
    let mut b = Engine::open_with_key(&pb, ROOT).unwrap();
    b.set_local_alias(2);
    let waiting = |e: &Engine| e.name_conflicts().unwrap().into_iter().map(|c| c.uuid).collect::<Vec<_>>();

    b.begin_batch();
    for i in 0..N - 1 {
        b.import_record(&record(&path(i))).unwrap();
    }
    let all: Vec<[u8; 16]> = (0..N - 1).map(|i| uuid(&path(i))).collect();
    assert_eq!(waiting(&b), all);
    // The last file and a directory, whose entries get their place; then the
    // transaction fails.
    let failed = b.transaction(|b| {
        b.import_record(&record(&path(N - 1)))?;
        b.import_record(&record("/d0"))?;
        assert!(b.read(&path(0)).is_ok());
        assert_eq!(waiting(b).len(), N - N / 3);
        Err::<(), _>(sfs_core::Error::NotFound("on purpose".into()))
    });
    assert!(failed.is_err());
    assert_eq!(waiting(&b), all, "after the failed transaction");
    assert!(b.read(&path(0)).is_err());
    b.commit_batch().unwrap();
    assert!(sfs_core::inspect::history(&b, ".sfs/local/conflicts").unwrap().len() <= 2, "one write per publish");
    drop(b);

    let mut b = Engine::open_with_key(&pb, ROOT).unwrap();
    b.set_local_alias(2);
    assert_eq!(waiting(&b), all, "after a reopen");
    for d in ["/d0", "/d1", "/d2"] {
        b.import_record(&record(d)).unwrap();
    }
    b.import_record(&record(&path(N - 1))).unwrap();
    assert_eq!(b.name_conflicts().unwrap(), vec![]);
    drop(b);
    let b = Engine::open_with_key(&pb, ROOT).unwrap();
    assert_eq!(b.name_conflicts().unwrap(), vec![]);
    assert_eq!(b.list_files("/").unwrap(), a.list_files("/").unwrap());
}

/// What stays on this replica is in no answer about the sync, neither in the
/// list nor for the unit alone.
#[test]
fn local_units_have_no_sync_state() {
    let dir = tempfile::TempDir::new().unwrap();
    let mut e = Engine::create(&dir.path().join("a.sfs")).unwrap();
    for path in ["/shared", ".sfs/local/own"] {
        e.create_unit(path).unwrap();
        e.write(path, 0, b"x").unwrap();
    }
    let (shared, own) = (e.uuid_for_path("/shared").unwrap(), e.uuid_for_path(".sfs/local/own").unwrap());
    assert!(e.unit_sync_state(shared).unwrap().is_some());
    assert!(e.unit_sync_state(own).unwrap().is_none());
    assert!(e.sync_manifest().unwrap().iter().all(|u| u.uuid != own));
}
