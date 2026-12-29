//! Fragment MACs in the signed record.
//!
//! A replica that holds the content key can seal a block that opens under
//! it.  Before, such a replica could replace a writer's block on the sync
//! store and every other replica took it, although it held no accepted
//! signing identity.  Now the signed record names a MAC over every
//! fragment's plaintext under an integrity key that a re-key does not
//! change; an import compares each block with it and leaves a block that
//! does not match out (`SyncReport::skipped`, `SkipReason::BlockRejected`).

use std::path::PathBuf;

use sfs_core::crypto::integrity::{container_id, derive_integrity_key, frag_mac, HOLE_MAC};
use sfs_core::crypto::key_grant::open_key_grant_full;
use sfs_core::crypto::{keypair_from_seed, verify, CipherSuiteId, Identity, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::unit::{Signed, StreamKind};
use sfs_core::version::store::Engine;
use sfs_sync::{EngineTransport, LocalTransport, RankedCap, SkipReason, Skipped, SyncEngine, Transport};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";
const ROOT: [u8; 32] = [3; 32];
const K2: [u8; 32] = [4; 32];
const WRITER: [u8; 32] = [9; 32];
const OTHER: [u8; 32] = [7; 32];
const OWNER: [u8; 32] = [0x11; 32];
const C: [u8; 32] = [0x33; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn version_of(e: &Engine, uuid: [u8; 16], frag: usize) -> u64 {
    e.sync_manifest().unwrap().into_iter().find(|u| u.uuid == uuid).unwrap().frag_versions[frag]
}

/// A replica with the content key and another
/// signing identity seals a block for the writer's `(uuid, frag, version)`
/// and replaces the writer's block on the store.  The other replica leaves
/// it out.
fn forged_block_is_left_out(suite: CipherSuiteId) {
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create_signed_with_key_and_cipher(&dir.path().join("a.sfs"), ROOT, WRITER, suite).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create_signed_with_key_and_cipher(&dir.path().join("b.sfs"), ROOT, WRITER, suite).unwrap();
    b.set_local_alias(2);
    let mut r = Engine::create_signed_with_key_and_cipher(&dir.path().join("r.sfs"), ROOT, OTHER, suite).unwrap();
    r.set_local_alias(1);
    let mut t = LocalTransport::new();
    a.create_unit("/f").unwrap();
    a.write("/f", 0, &[b'A'; 300]).unwrap();
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();
    let uuid = a.uuid_for_path("/f").unwrap();
    let ver = version_of(&a, uuid, 0);

    r.register_unit_uuid("/f", uuid).unwrap();
    r.write("/f", 0, &[b'R'; 300]).unwrap();
    assert_eq!(version_of(&r, uuid, 0), ver, "suite {suite}: the forger needs the writer's version");
    let (ct, s) = r.export_block(uuid, 0, ver).unwrap();
    let mut framed = s.to_le_bytes().to_vec();
    framed.extend_from_slice(&ct);
    t.overwrite_block(ACCOUNT, uuid, 0, ver, framed).unwrap();

    let rep = SyncEngine::sync(&mut b, &mut t, ACCOUNT).unwrap();
    assert_eq!(
        rep.skipped,
        vec![Skipped {
            uuid,
            frag: Some(0),
            version: Some(ver),
            reason: SkipReason::BlockRejected,
            refused_by_peer: false,
        }],
        "suite {suite}"
    );
    if let Ok(d) = b.read("/f") {
        assert_ne!(d, vec![b'R'; 300], "suite {suite}: the forged bytes were taken");
    }
    // The writer's own replica is not touched by it.
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();
    assert_eq!(a.read("/f").unwrap(), vec![b'A'; 300]);
}

#[test]
fn forged_block_is_left_out_gcm() {
    forged_block_is_left_out(CIPHER_AES256_GCM);
}

#[test]
fn forged_block_is_left_out_xts() {
    forged_block_is_left_out(CIPHER_XTS_AES256);
}

/// A pushed block the receiving engine peer refuses (format consolidation
/// v14, rule 5).  The block of fragment 0 of R's `/f` is damaged on R's
/// disk; under XTS it still opens, but not to the bytes whose MAC R's signed
/// record names.  The push does not end the round: `skipped` names exactly
/// that block with `refused_by_peer`, the peer's fragment 0 stays a hole, and
/// the blocks after it and the other unit arrive.  Before, `EngineTransport`
/// turned `Error::BlockRejected` into `SyncError::Io` and the round ended.
#[test]
fn block_refused_by_peer_is_reported() {
    // Both rank XTS first: step 0 re-ciphers nothing (no read of the
    // damaged block before the push).
    let xts_first = || {
        vec![
            RankedCap { suite: CIPHER_XTS_AES256, rank: 1 },
            RankedCap { suite: CIPHER_AES256_GCM, rank: 2 },
        ]
    };
    let dir = TempDir::new().unwrap();
    let (pr, pp) = (dir.path().join("r.sfs"), dir.path().join("p.sfs"));
    let f = bytes(5, 200_000);
    let g = bytes(6, 30_000);
    {
        let mut r = Engine::create_signed_with_key_and_cipher(&pr, ROOT, WRITER, CIPHER_XTS_AES256).unwrap();
        r.set_local_alias(1);
        r.create_unit("/f").unwrap();
        r.write("/f", 0, &f).unwrap();
        r.create_unit("/g").unwrap();
        r.write("/g", 0, &g).unwrap();
    }
    let (uuid, versions, loc0) = {
        let r = Engine::open_signed_with_key(&pr, ROOT, WRITER).unwrap();
        let rec = r.read_record_at(r.head_record_addr("/f").unwrap()).unwrap();
        let sm = rec.streams[StreamKind::Content as usize].as_ref().unwrap();
        assert!(sm.frags.len() >= 2, "/f has more than one fragment");
        (rec.uuid, sm.frags.iter().map(|e| e.version).collect::<Vec<u64>>(), sm.frags[0].loc)
    };
    {
        use std::io::{Seek, SeekFrom, Write};
        let mut file = std::fs::OpenOptions::new().write(true).open(&pr).unwrap();
        file.seek(SeekFrom::Start(loc0.addr)).unwrap();
        file.write_all(&vec![0xA5; loc0.len as usize]).unwrap();
        file.sync_all().unwrap();
    }

    let mut r = Engine::open_signed_with_key(&pr, ROOT, WRITER).unwrap();
    r.set_local_alias(1);
    r.set_ranked_caps_override(xts_first());
    let mut p = Engine::create_signed_with_key_and_cipher(&pp, ROOT, WRITER, CIPHER_XTS_AES256).unwrap();
    p.set_local_alias(2);
    p.set_ranked_caps_override(xts_first());
    let rep = {
        let mut t = EngineTransport::new(&mut p, ACCOUNT).unwrap();
        SyncEngine::sync(&mut r, &mut t, ACCOUNT).expect("the round goes on")
    };
    assert_eq!(
        rep.skipped,
        vec![Skipped {
            uuid,
            frag: Some(0),
            version: Some(versions[0]),
            reason: SkipReason::BlockRejected,
            refused_by_peer: true,
        }]
    );
    assert!(p.export_block(uuid, 0, versions[0]).is_err(), "the peer's fragment 0 stays a hole");
    for (i, &v) in versions.iter().enumerate().skip(1) {
        assert_eq!(
            p.export_block(uuid, i as u32, v).unwrap(),
            r.export_block(uuid, i as u32, v).unwrap(),
            "fragment {i} arrived after the refused one"
        );
    }
    assert_eq!(p.read("/g").unwrap(), g, "the other unit arrived");
}

/// A re-key does not change the integrity key: blocks written before it
/// keep their MAC on a replica at the later epoch, blocks written after it
/// carry a MAC a replica at the later epoch checks.
#[test]
fn macs_survive_a_rekey() {
    let dir = TempDir::new().unwrap();
    let (p1, p2, p3) = (dir.path().join("1.sfs"), dir.path().join("2.sfs"), dir.path().join("3.sfs"));
    let mut old = Engine::create_signed_with_key(&p1, ROOT, WRITER).unwrap();
    old.set_local_alias(1);
    old.create_unit("/x").unwrap();
    old.write("/x", 0, &bytes(1, 90_000)).unwrap();
    drop(old);
    std::fs::copy(&p1, &p2).unwrap();
    let mut old = Engine::open_signed_with_key(&p1, ROOT, WRITER).unwrap();
    old.set_local_alias(1);
    let y = bytes(2, 700_000);
    old.create_unit("/y").unwrap();
    old.write("/y", 0, &y).unwrap();

    let mut new = Engine::open_signed_with_key(&p2, ROOT, WRITER).unwrap();
    new.set_local_alias(2);
    new.rotate_root_key(&K2).unwrap();
    drop(new);
    std::fs::copy(&p2, &p3).unwrap();
    let mut new = Engine::open_signed_with_key(&p2, K2, WRITER).unwrap();
    new.set_local_alias(2);

    let mut t = LocalTransport::new();
    SyncEngine::sync(&mut old, &mut t, ACCOUNT).unwrap();
    let rep = SyncEngine::sync(&mut new, &mut t, ACCOUNT).unwrap();
    assert_eq!(rep.skipped, vec![]);
    assert_eq!(new.read("/y").unwrap(), y);

    let z = bytes(3, 300_000);
    new.create_unit("/z").unwrap();
    new.write("/z", 0, &z).unwrap();
    SyncEngine::sync(&mut new, &mut t, ACCOUNT).unwrap();
    let mut third = Engine::open_signed_with_key(&p3, K2, WRITER).unwrap();
    third.set_local_alias(3);
    let rep = SyncEngine::sync(&mut third, &mut t, ACCOUNT).unwrap();
    assert_eq!(rep.skipped, vec![]);
    assert_eq!(third.read("/z").unwrap(), z);
    assert_eq!(third.read("/y").unwrap(), y);
    drop(third);
    let third = Engine::open_signed_with_key(&p3, K2, WRITER).unwrap();
    assert_eq!(third.read("/z").unwrap(), z, "reopened");
}

/// A grant issued after a re-key is a grant v3 and carries the integrity key
/// of key epoch 0 (the key ring of the owner holds it); a reader that opens a
/// container copy with it takes the writer's blocks.
#[test]
fn reader_granted_after_a_rekey() {
    let xpk = |s: &[u8; 32]| Identity::from_seed(s).x25519_pubkey();
    let dir = TempDir::new().unwrap();
    let (pa, pc) = (dir.path().join("a.sfs"), dir.path().join("c.sfs"));
    let mut a = Engine::create_writerset_with_key(&pa, ROOT, OWNER).unwrap();
    a.set_local_alias(1);
    let x = bytes(4, 200_000);
    a.create_unit("/x").unwrap();
    a.write("/x", 0, &x).unwrap();
    a.revoke(&K2, &[], &[]).unwrap();
    let y = bytes(5, 200_000);
    a.create_unit("/y").unwrap();
    a.write("/y", 0, &y).unwrap();
    let grant = a.grant_read(&xpk(&C)).unwrap();
    let opened = open_key_grant_full(&grant, &Identity::from_seed(&C), &sfs_core::crypto::keypair_from_seed(&OWNER).0).unwrap();
    assert_eq!(opened.key_epoch, 1);
    assert_eq!(opened.integrity_key, derive_integrity_key(&ROOT), "the grant (v3) carries the integrity key of key epoch 0");
    let mut t = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();
    drop(a);
    std::fs::copy(&pa, &pc).unwrap();
    let mut a = Engine::open_writerset_with_key(&pa, K2, OWNER).unwrap();
    a.set_local_alias(1);
    let z = bytes(6, 200_000);
    a.create_unit("/z").unwrap();
    a.write("/z", 0, &z).unwrap();
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();

    let mut c = Engine::open_with_grant(&pc, &grant, &C).unwrap();
    c.set_local_alias(3);
    let rep = SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &Identity::from_seed(&C)).unwrap();
    assert_eq!(rep.skipped, vec![]);
    assert_eq!(c.read("/x").unwrap(), x);
    assert_eq!(c.read("/y").unwrap(), y);
    assert_eq!(c.read("/z").unwrap(), z);
}

/// Schwerpunkt 3: a member writes into a large foreign Altrecord (WriterSet).
///
/// Two copies of `signed_rc2.sfs` (`sfs-core/tests/fixtures/gen_rc2`: root
/// key `[0xA0; 32]`, owner A with signing seed `[0x11; 32]`, member B with
/// identity seed `[0x22; 32]`; `/b` = 3 MiB written by B, an Altrecord).  A
/// writes 4 KiB into `/b`: the first write reads the unit once in full and
/// writes a v14 record with the MAC of every fragment, signed by A.  The
/// second copy, opened as B, takes it without leaving anything out.
#[test]
fn member_write_on_foreign_alt_unit() {
    const ROOT_RC2: [u8; 32] = [0xA0; 32];
    const SEED_A: [u8; 32] = [0x11; 32];
    const SEED_B: [u8; 32] = [0x22; 32];
    const MIB: usize = 1024 * 1024;
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../sfs-core/tests/fixtures/signed_rc2.sfs");
    let dir = TempDir::new().unwrap();
    let (pa, pb) = (dir.path().join("a.sfs"), dir.path().join("b.sfs"));
    std::fs::copy(&fixture, &pa).unwrap();
    std::fs::copy(&fixture, &pb).unwrap();

    let mut a = Engine::open_writerset_with_key(&pa, ROOT_RC2, SEED_A).unwrap();
    a.set_local_alias(1);
    let before = a.read_record_at(a.head_record_addr("/b").unwrap()).unwrap();
    assert!(matches!(before.signed, Signed::Alt { .. }), "/b is B's Altrecord");
    let mut want = bytes(2, 3 * MIB);
    assert_eq!(a.read("/b").unwrap(), want);
    let patch = bytes(9, 4096);
    let at = MIB;
    a.write("/b", at as u64, &patch).unwrap();
    want[at..at + patch.len()].copy_from_slice(&patch);
    let grant = a.grant_read(&Identity::from_seed(&SEED_B).x25519_pubkey()).unwrap();
    let mut t = LocalTransport::new();
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();

    let mut b = Engine::open_with_grant_and_signing(&pb, &grant, &SEED_B).unwrap();
    b.set_local_alias(2);
    let rep = SyncEngine::sync(&mut b, &mut t, ACCOUNT).unwrap();
    assert_eq!(rep.skipped, vec![]);
    assert_eq!(b.read("/b").unwrap(), want, "B reads A's change");

    let rec = b.read_record_at(b.head_record_addr("/b").unwrap()).unwrap();
    match rec.signed {
        Signed::V14 { signature: Some(sig), .. } => {
            assert!(verify(&keypair_from_seed(&SEED_A).0, &rec.signed_message(&container_id(&derive_integrity_key(&ROOT_RC2))), &sig), "signed by A")
        }
        ref other => panic!("B's head of /b: expected the v14 form with a signature, got {other:?}"),
    }
    let k_int = derive_integrity_key(&ROOT_RC2);
    let sm = rec.streams[StreamKind::Content as usize].as_ref().unwrap();
    let fragsize = 1usize << sm.fragsize_exp;
    for (f, e) in sm.frags.iter().enumerate() {
        let (start, end) = (f * fragsize, ((f + 1) * fragsize).min(want.len()));
        assert_ne!(e.mac, HOLE_MAC, "fragment {f} has a MAC");
        assert_eq!(
            e.mac,
            frag_mac(&k_int, &rec.uuid, StreamKind::Content as u8, f as u32, e.version, &want[start..end]),
            "MAC of fragment {f}"
        );
    }
}
