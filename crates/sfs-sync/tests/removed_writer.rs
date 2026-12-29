//! Records of a removed writer.
//!
//! A writer pushes a change, the owner removes that writer (revoke) before
//! it pulled the change.  Before, the owner's sync ended with
//! "WriterSet projection signature not verified by any member" on that
//! record, in every later round.  Now `WriterSet::accepts` decides: a v14
//! record of a removed member counts when its `write_epoch` lies before the
//! member's `removed_at`, an old-form record counts for every member of
//! `writers ∪ removed`; a record no accepted writer signed is left out and
//! reported (`SyncReport::skipped`, `SkipReason::RecordRejected`), and the round goes on.

use sfs_core::crypto::{Identity, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::unit::Signed;
use sfs_core::version::store::Engine;
use sfs_sync::{LocalTransport, RankedCap, SkipReason, Skipped, SyncEngine, Transport};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";
/// `signed_rc2.sfs` (`sfs-core/tests/fixtures/gen_rc2`): root key `[0xA0; 32]`,
/// owner seed `[0x11; 32]`, member B with identity seed `[0x22; 32]`; `/b` is
/// 3 MiB written by B, an Altrecord.  The seeds are those of `OLD`, `OWNER`
/// and `B` below.
const FIXTURE_SIGNED_RC2: &str = "../sfs-core/tests/fixtures/signed_rc2.sfs";
const OWNER: [u8; 32] = [0x11; 32];
const B: [u8; 32] = [0x22; 32];
const C: [u8; 32] = [0x33; 32];
const D: [u8; 32] = [0x44; 32];
const OLD: [u8; 32] = [0xA0; 32];
const NEW: [u8; 32] = [0xB1; 32];

fn spk(s: &[u8; 32]) -> [u8; 32] {
    Identity::from_seed(s).signing_pubkey()
}

fn xpk(s: &[u8; 32]) -> [u8; 32] {
    Identity::from_seed(s).x25519_pubkey()
}

struct Setup {
    _dir: TempDir,
    t: LocalTransport,
    a: Engine,
    b: Engine,
    c: Engine,
    pd: std::path::PathBuf,
}

/// Owner A with writers B and C; `/x` synced; B and C open copies of A's
/// container with their grants.
fn setup() -> Setup {
    let dir = TempDir::new().unwrap();
    let (pa, pb, pc, pd) =
        (dir.path().join("a.sfs"), dir.path().join("b.sfs"), dir.path().join("c.sfs"), dir.path().join("d.sfs"));
    let mut t = LocalTransport::new();
    let mut a = Engine::create_writerset_with_key(&pa, OLD, OWNER).unwrap();
    a.set_local_alias(1);
    a.add_writer(spk(&B)).unwrap();
    a.add_writer(spk(&C)).unwrap();
    a.create_unit("/x").unwrap();
    a.write("/x", 0, &[1u8; 30_000]).unwrap();
    let gb = a.grant_read(&xpk(&B)).unwrap();
    let gc = a.grant_read(&xpk(&C)).unwrap();
    t.put_key_grant(ACCOUNT, &xpk(&B), gb.clone()).unwrap();
    t.put_key_grant(ACCOUNT, &xpk(&C), gc.clone()).unwrap();
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();
    drop(a);
    std::fs::copy(&pa, &pb).unwrap();
    std::fs::copy(&pa, &pc).unwrap();
    let mut a = Engine::open_writerset_with_key(&pa, OLD, OWNER).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::open_with_grant_and_signing(&pb, &gb, &B).unwrap();
    b.set_local_alias(2);
    let mut c = Engine::open_with_grant(&pc, &gc, &C).unwrap();
    c.set_local_alias(3);
    Setup { _dir: dir, t, a, b, c, pd }
}

/// The probe of B pushes `/b`, A removes B before it pulled `/b`.
/// A and C take B's record, for C whether it pulled before the removal or
/// not.
#[test]
fn removed_writers_earlier_record_is_taken() {
    for c_pulled_first in [false, true] {
        let Setup { _dir, mut t, mut a, mut b, mut c, .. } = setup();
        b.create_unit("/b").unwrap();
        b.write("/b", 0, &[2u8; 30_000]).unwrap();
        SyncEngine::sync_with_identity(&mut b, &mut t, ACCOUNT, &Identity::from_seed(&B)).unwrap();
        let idc = Identity::from_seed(&C);
        if c_pulled_first {
            SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &idc).unwrap();
        }
        let grants = a.revoke(&NEW, &[xpk(&C)], &[spk(&B)]).unwrap();
        for (pk, g) in grants {
            t.put_key_grant(ACCOUNT, &pk, g).unwrap();
        }
        let ws = a.current_writer_set().unwrap();
        assert_eq!(ws.removed, vec![spk(&B)]);
        assert_eq!(ws.removed_at, vec![1], "B removed at key epoch 1");

        for round in 0..2 {
            let r = SyncEngine::sync(&mut a, &mut t, ACCOUNT)
                .unwrap_or_else(|e| panic!("[{c_pulled_first}] A round {round}: {e}"));
            assert_eq!(r.skipped, vec![], "[{c_pulled_first}] A round {round}");
        }
        assert_eq!(a.read("/b").unwrap(), vec![2u8; 30_000], "[{c_pulled_first}] A");

        for round in 0..2 {
            let r = SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &idc)
                .unwrap_or_else(|e| panic!("[{c_pulled_first}] C round {round}: {e}"));
            assert_eq!(r.skipped, vec![], "[{c_pulled_first}] C round {round}");
        }
        assert_eq!(c.read("/b").unwrap(), vec![2u8; 30_000], "[{c_pulled_first}] C");
        assert_eq!(c.read("/x").unwrap(), vec![1u8; 30_000], "[{c_pulled_first}] C");
    }
}

/// A record signed by an identity that was never a member is left out and
/// reported; the round goes on and takes the other records.
#[test]
fn record_of_a_non_member_is_left_out() {
    let Setup { _dir, mut t, mut a, mut b, pd, .. } = setup();
    // D: another container under the same root key, owner D.
    let mut d = Engine::create_writerset_with_key(&pd, OLD, D).unwrap();
    d.set_local_alias(4);
    d.create_unit("/d").unwrap();
    d.write("/d", 0, &[4u8; 5_000]).unwrap();
    let du = d.uuid_for_path("/d").unwrap();
    let st = d.unit_sync_state(du).unwrap().unwrap();
    t.put_record(ACCOUNT, du, st.vv.clone(), d.export_record(b"/d").unwrap()).unwrap();

    b.create_unit("/b").unwrap();
    b.write("/b", 0, &[2u8; 30_000]).unwrap();
    SyncEngine::sync_with_identity(&mut b, &mut t, ACCOUNT, &Identity::from_seed(&B)).unwrap();

    let r = SyncEngine::sync(&mut a, &mut t, ACCOUNT).expect("the round goes on");
    assert_eq!(r.skipped, vec![Skipped {
        uuid: du,
        frag: None,
        version: None,
        reason: SkipReason::RecordRejected,
        refused_by_peer: false,
    }]);
    assert!(a.read("/d").is_err(), "D's record was taken");
    assert_eq!(a.read("/b").unwrap(), vec![2u8; 30_000]);
    // A later round reports it again and does not end either.
    let r = SyncEngine::sync(&mut a, &mut t, ACCOUNT).expect("second round");
    assert_eq!(r.skipped, vec![Skipped {
        uuid: du,
        frag: None,
        version: None,
        reason: SkipReason::RecordRejected,
        refused_by_peer: false,
    }]);
}

/// Signed mode (format consolidation v14): a record whose signature does
/// not verify under the container's writer key is left out and reported as
/// in WriterSet mode; the round goes on and takes the other records.  Before,
/// the import failed with `Error::Integrity` and ended every round.
#[test]
fn signed_record_of_another_key_is_left_out() {
    let dir = TempDir::new().unwrap();
    let mut t = LocalTransport::new();
    let mut a = Engine::create_signed_with_key(&dir.path().join("a.sfs"), OLD, OWNER).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::create_signed_with_key(&dir.path().join("b.sfs"), OLD, OWNER).unwrap();
    b.set_local_alias(2);
    // D: same root key, another signing key.
    let mut d = Engine::create_signed_with_key(&dir.path().join("d.sfs"), OLD, D).unwrap();
    d.set_local_alias(4);
    d.create_unit("/d").unwrap();
    d.write("/d", 0, &[4u8; 5_000]).unwrap();
    let du = d.uuid_for_path("/d").unwrap();
    let st = d.unit_sync_state(du).unwrap().unwrap();
    t.put_record(ACCOUNT, du, st.vv.clone(), d.export_record(b"/d").unwrap()).unwrap();

    a.create_unit("/a").unwrap();
    a.write("/a", 0, &[1u8; 30_000]).unwrap();
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).expect("A's round goes on");

    let left_out = vec![Skipped {
        uuid: du,
        frag: None,
        version: None,
        reason: SkipReason::RecordRejected,
        refused_by_peer: false,
    }];
    for round in 0..2 {
        let r = SyncEngine::sync(&mut b, &mut t, ACCOUNT).unwrap_or_else(|e| panic!("B round {round}: {e}"));
        assert_eq!(r.skipped, left_out, "B round {round}");
    }
    assert!(b.read("/d").is_err(), "D's record was not taken");
    assert_eq!(b.read("/a").unwrap(), vec![1u8; 30_000]);
}

/// An Altrecord of B (`/b` of `signed_rc2.sfs`, written before v14): B pushes
/// it, A removes B, A still takes it.  The old form counts every member of
/// `writers ∪ removed`; the removal epoch plays no part for it.
#[test]
fn removed_writers_alt_record_is_taken() {
    let Setup { _dir, mut t, mut a, pd, .. } = setup();
    // A copy of the fixture, opened as B with a grant of the fixture's owner.
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_SIGNED_RC2);
    let (pf, pg) = (pd.with_file_name("f.sfs"), pd.with_file_name("g.sfs"));
    std::fs::copy(&fixture, &pf).unwrap();
    std::fs::copy(&fixture, &pg).unwrap();
    let grant = {
        let mut owner = Engine::open_writerset_with_key(&pg, OLD, OWNER).unwrap();
        // A's container has records before v14, as the fixture.
        while owner.current_writer_set().unwrap().epoch <= a.current_writer_set().unwrap().epoch {
            owner.add_writer(spk(&C)).unwrap();
        }
        assert!(a.adopt_writer_set(owner.sealed_writer_set_blob().unwrap()).unwrap());
        owner.grant_read(&xpk(&B)).unwrap()
    };
    SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap();
    let mut b = Engine::open_with_grant_and_signing(&pf, &grant, &B).unwrap();
    b.set_local_alias(2);
    let rec = b.read_record_at(b.head_record_addr("/b").unwrap()).unwrap();
    assert!(matches!(rec.signed, Signed::Alt { .. }), "/b is B's Altrecord");
    SyncEngine::sync_with_identity(&mut b, &mut t, ACCOUNT, &Identity::from_seed(&B)).unwrap();

    // A removes B before it pulled `/b`.
    let grants = a.revoke(&NEW, &[xpk(&C)], &[spk(&B)]).unwrap();
    for (pk, g) in grants {
        t.put_key_grant(ACCOUNT, &pk, g).unwrap();
    }
    assert_eq!(a.current_writer_set().unwrap().removed, vec![spk(&B)]);

    for round in 0..2 {
        let r = SyncEngine::sync(&mut a, &mut t, ACCOUNT)
            .unwrap_or_else(|e| panic!("A round {round}: {e}"));
        assert_eq!(r.skipped, vec![], "A round {round}");
    }
    let want: Vec<u8> =
        (0..3 * 1024 * 1024).map(|i: usize| 2u8 ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect();
    assert_eq!(a.read("/b").unwrap(), want, "A reads B's Altrecord");
    let rec = a.read_record_at(a.head_record_addr("/b").unwrap()).unwrap();
    assert!(matches!(rec.signed, Signed::Alt { .. }), "A keeps the signed part unchanged");
}

/// The removal of a member from a lifted copy of `signed_rc2.sfs`, whose
/// Writer-Set blob is still the old form (`sfs_core::alt::writerset::TAG`): the owner
/// removes B with a re-key.  The new blob is the v14 form (`sfsu-wse2`),
/// the members removed earlier keep their `removed_at` (zeros of the old
/// form), and B has `removed_at` = the key epoch at its removal.  An
/// Altrecord of B from the same line (`/b`) is still taken by a second
/// lifted replica: its rounds skip nothing, and the record the store holds
/// imports without rejection.
///
/// The fixture's set has no member removed before; the second replica is a
/// copy of the fixture as well, so it holds `/b` already and the round does
/// not pull it: the import of the stored record is checked directly
/// (`WriterSet::accepts` runs before the version comparison).  Both engines
/// rank GCM first, so step 0 of a round re-ciphers nothing (the reader has
/// no signing key) and the test does not depend on the benchmark.
#[test]
fn lifted_removal_keeps_alt_records_of_removed() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_SIGNED_RC2);
    let dir = TempDir::new().unwrap();
    let (pa, pr) = (dir.path().join("a.sfs"), dir.path().join("r.sfs"));
    std::fs::copy(&fixture, &pa).unwrap();
    std::fs::copy(&fixture, &pr).unwrap();
    let mut t = LocalTransport::new();

    // The owner lifts its copy; the Writer-Set blob keeps its old form.
    let gcm_first = vec![
        RankedCap { suite: CIPHER_AES256_GCM, rank: 1 },
        RankedCap { suite: CIPHER_XTS_AES256, rank: 2 },
    ];
    let mut a = Engine::open_writerset_with_key(&pa, OLD, OWNER).unwrap();
    a.set_local_alias(1);
    a.set_ranked_caps_override(gcm_first.clone());
    assert!(!a.is_format_v14(), "the fixture is a container before v14");
    a.upgrade().unwrap();
    assert!(a.is_format_v14());
    let blob = a.sealed_writer_set_blob().unwrap();
    assert!(blob.starts_with(sfs_core::alt::writerset::TAG), "the lift leaves the old blob");
    let before = a.current_writer_set().unwrap().clone();
    assert!(before.writers.contains(&spk(&B)), "B is a member");

    // A second replica: reader C on another copy, lifted.
    let gc = a.grant_read(&xpk(&C)).unwrap();
    let mut r = Engine::open_with_grant(&pr, &gc, &C).unwrap();
    r.set_local_alias(3);
    r.set_ranked_caps_override(gcm_first);
    r.upgrade().unwrap();
    assert!(r.is_format_v14());
    assert!(r.sealed_writer_set_blob().unwrap().starts_with(sfs_core::alt::writerset::TAG));

    // The owner removes B (re-key to epoch 1).
    let grants = a.revoke(&NEW, &[xpk(&C)], &[spk(&B)]).unwrap();
    for (pk, g) in grants {
        t.put_key_grant(ACCOUNT, &pk, g).unwrap();
    }
    assert_eq!(a.key_epoch(), 1);
    let blob = a.sealed_writer_set_blob().unwrap();
    assert!(blob.starts_with(sfs_core::version::writerset::TAG), "the v14 form after the removal");
    let ws = a.current_writer_set().unwrap().clone();
    let n = before.removed.len();
    assert_eq!(ws.removed[..n], before.removed[..], "members removed before stay");
    assert_eq!(ws.removed_at[..n], before.removed_at[..], "their removed_at stays as it was");
    assert_eq!(ws.removed[n..], [spk(&B)]);
    assert_eq!(ws.removed_at[n..], [a.key_epoch()], "B removed at the key epoch of its removal");

    for round in 0..2 {
        let rep = SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap_or_else(|e| panic!("A round {round}: {e}"));
        assert_eq!(rep.skipped, vec![], "A round {round}");
    }
    let idc = Identity::from_seed(&C);
    for round in 0..2 {
        let rep = SyncEngine::sync_with_identity(&mut r, &mut t, ACCOUNT, &idc)
            .unwrap_or_else(|e| panic!("replica round {round}: {e}"));
        assert_eq!(rep.skipped, vec![], "replica round {round}");
    }
    assert_eq!(r.key_epoch(), 1);
    assert_eq!(r.current_writer_set().unwrap().removed_at, ws.removed_at);
    let want: Vec<u8> =
        (0..3 * 1024 * 1024).map(|i: usize| 2u8 ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect();
    assert_eq!(r.read("/b").unwrap(), want, "the replica reads B's Altrecord");
    let rec = r.read_record_at(r.head_record_addr("/b").unwrap()).unwrap();
    assert!(matches!(rec.signed, Signed::Alt { .. }), "/b is B's Altrecord");
    assert_eq!(r.record_signer("/b").unwrap(), Some(spk(&B)));

    // The record of `/b` the store holds: taken, not rejected.
    let bu = r.uuid_for_path("/b").unwrap();
    let stored = t.get_records(ACCOUNT, bu).unwrap();
    assert!(!stored.is_empty(), "the store holds /b");
    for p in stored {
        r.import_record(&p).expect("B's Altrecord is taken after B's removal");
    }
}

/// A member removed before v14 stays removed at an unknown epoch.  The
/// Writer-Set of the fixture is rewritten in its old form with B removed
/// (same length: B's key moves from `writers` to `removed`; signed by the
/// owner).  After the lift the owner adds D and removes D again: B keeps
/// `removed_at` 0 beside D's epoch, B's Altrecord reads, a v14 record of B
/// would not count.
#[test]
fn a_member_removed_before_v14_keeps_the_unknown_epoch() {
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_SIGNED_RC2);
    let dir = TempDir::new().unwrap();
    let pa = dir.path().join("a.sfs");
    std::fs::copy(&fixture, &pa).unwrap();
    let (at, old, ws) = {
        let a = Engine::open_writerset_with_key(&pa, OLD, OWNER).unwrap();
        let field = a.header().writer_set.expect("a Writer-Set");
        let at = u64::from_le_bytes(field[..8].try_into().unwrap()) as usize;
        (at, a.sealed_writer_set_blob().unwrap(), a.current_writer_set().unwrap().clone())
    };
    assert!(ws.removed.is_empty() && ws.writers.contains(&spk(&B)));
    let mut blob = sfs_core::alt::writerset::TAG.to_vec();
    blob.extend_from_slice(&ws.epoch.to_le_bytes());
    blob.extend_from_slice(&ws.key_epoch.to_le_bytes());
    blob.extend_from_slice(&ws.owner_pubkey);
    for list in [ws.writers.iter().copied().filter(|w| *w != spk(&B)).collect::<Vec<_>>(), vec![spk(&B)]] {
        blob.extend_from_slice(&(list.len() as u32).to_le_bytes());
        blob.extend(list.iter().flatten());
    }
    let (_, owner) = sfs_core::crypto::keypair_from_seed(&OWNER);
    let sig = sfs_core::crypto::sign(&owner, &blob);
    blob.extend_from_slice(&sig);
    assert_eq!(blob.len(), old.len(), "the header's length field stays right");
    let mut file = std::fs::read(&pa).unwrap();
    assert!(file[at..at + old.len()] == old[..], "the blob lies in the file as it is");
    file[at..at + blob.len()].copy_from_slice(&blob);
    std::fs::write(&pa, &file).unwrap();

    let mut a = Engine::open_writerset_with_key(&pa, OLD, OWNER).unwrap();
    a.set_local_alias(1);
    let before = a.current_writer_set().unwrap();
    assert_eq!((before.removed.clone(), before.removed_at.clone()), (vec![spk(&B)], vec![0]));
    a.upgrade().unwrap();
    a.add_writer(spk(&D)).unwrap();
    a.revoke(&NEW, &[xpk(&C)], &[spk(&D)]).unwrap();
    drop(a);

    let a = Engine::open_writerset_with_key(&pa, NEW, OWNER).unwrap();
    assert!(a.sealed_writer_set_blob().unwrap().starts_with(sfs_core::version::writerset::TAG), "the v14 form");
    let ws = a.current_writer_set().unwrap();
    assert_eq!((ws.removed.clone(), ws.removed_at.clone()), (vec![spk(&B), spk(&D)], vec![0, 1]));
    assert_eq!(a.record_signer("/b").unwrap(), Some(spk(&B)), "B's Altrecord counts");
    let rec = a.read_record_at(a.head_record_addr("/b").unwrap()).unwrap();
    assert!(ws.accepts(&spk(&B), &rec.signed));
    let v14 = |write_epoch| Signed::V14 { write_epoch, signature: None };
    assert!(!ws.accepts(&spk(&B), &v14(0)), "B: no v14 record counts");
    assert!(ws.accepts(&spk(&D), &v14(0)) && !ws.accepts(&spk(&D), &v14(1)), "D: until its removal");
}
