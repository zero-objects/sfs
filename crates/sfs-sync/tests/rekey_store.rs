//! Sync after a re-key with items under the old key.
//!
//! Before, a replica that held only the new key failed every sync round on
//! a record or block the store still held under the old key: a remaining
//! reader that had not pulled everything before the revoke, and the owner
//! when another writer had pushed under the old key.  Now the transport
//! envelopes name their key epoch, each replica keeps the keys it held in a
//! key ring, and the replica that re-keyed re-seals the store's items in its
//! next round.

use sfs_core::crypto::{CipherSuiteId, Identity, CIPHER_AES256_GCM, CIPHER_XTS_AES256};
use sfs_core::version::store::{projection_key_epoch, Engine};
use sfs_sync::{
    EngineTransport, LocalTransport, RankedCap, Result, SkipReason, Skipped, SyncEngine, SyncError,
    SyncOutcome, SyncReport, Transport, Uuid, VersionVector,
};
use tempfile::TempDir;

const ACCOUNT: &str = "acct";
const OWNER: [u8; 32] = [0x11; 32];
const B: [u8; 32] = [0x22; 32];
const C: [u8; 32] = [0x33; 32];
const OLD: [u8; 32] = [0xA0; 32];
const NEW: [u8; 32] = [0xB1; 32];

fn fill(b: u8, n: usize) -> Vec<u8> {
    vec![b; n]
}
fn spk(s: &[u8; 32]) -> [u8; 32] {
    Identity::from_seed(s).signing_pubkey()
}
fn xpk(s: &[u8; 32]) -> [u8; 32] {
    Identity::from_seed(s).x25519_pubkey()
}

/// Key epoch a stored block frame names (`None`: frame without epoch).
fn frame_epoch(framed: &[u8]) -> Option<u64> {
    let field = u16::from_le_bytes([framed[0], framed[1]]);
    (field & 0x8000 != 0).then(|| u64::from_le_bytes(framed[2..10].try_into().unwrap()))
}

/// Key epochs of every record frontier the store holds and of the blocks
/// `e` names for those units.
fn store_epochs(t: &LocalTransport, e: &Engine) -> Vec<(String, Option<u64>)> {
    let mut out = Vec::new();
    for uuid in t.list_records(ACCOUNT).unwrap() {
        for blob in t.get_records(ACCOUNT, uuid).unwrap() {
            out.push((format!("record {:02x}", uuid[0]), projection_key_epoch(&blob)));
        }
        let Some(st) = e.unit_sync_state(uuid).unwrap() else { continue };
        for (f, &v) in st.frag_versions.iter().enumerate() {
            if v == 0 {
                continue;
            }
            if let Ok(framed) = t.get_block(ACCOUNT, uuid, f as u32, v) {
                out.push((format!("block {:02x}/{f}", uuid[0]), frame_epoch(&framed)));
            }
        }
    }
    out
}

fn assert_store_at(t: &LocalTransport, e: &Engine, epoch: u64, what: &str) {
    let all = store_epochs(t, e);
    assert!(!all.is_empty(), "{what}: store is empty");
    let off: Vec<_> = all.iter().filter(|(_, ep)| *ep != Some(epoch)).collect();
    assert!(off.is_empty(), "{what}: items not at key epoch {epoch}: {off:?}");
}

/// A transport that keeps sealed items but whose owner does not refresh
/// them: models a store the replica that re-keyed has not refreshed yet.
struct NoRefresh<'a>(&'a mut LocalTransport);

impl Transport for NoRefresh<'_> {
    fn have(&self, a: &str, u: Uuid) -> Result<VersionVector> {
        self.0.have(a, u)
    }
    fn list_units(&self, a: &str) -> Result<Vec<(Uuid, VersionVector)>> {
        self.0.list_units(a)
    }
    fn get_block(&self, a: &str, u: Uuid, f: u32, v: u64) -> Result<Vec<u8>> {
        self.0.get_block(a, u, f, v)
    }
    fn put_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> Result<()> {
        self.0.put_block(a, u, f, v, ct)
    }
    fn overwrite_block(&mut self, a: &str, u: Uuid, f: u32, v: u64, ct: Vec<u8>) -> Result<()> {
        self.0.overwrite_block(a, u, f, v, ct)
    }
    fn set_vv(&mut self, a: &str, u: Uuid, vv: VersionVector) -> Result<()> {
        self.0.set_vv(a, u, vv)
    }
    fn put_record(&mut self, a: &str, u: Uuid, vv: VersionVector, p: Vec<u8>) -> Result<()> {
        self.0.put_record(a, u, vv, p)
    }
    fn get_records(&self, a: &str, u: Uuid) -> Result<Vec<Vec<u8>>> {
        self.0.get_records(a, u)
    }
    fn list_records(&self, a: &str) -> Result<Vec<Uuid>> {
        self.0.list_records(a)
    }
    fn publish_caps(&mut self, a: &str, p: &str, r: &[RankedCap]) -> Result<()> {
        self.0.publish_caps(a, p, r)
    }
    fn fetch_caps(&self, a: &str) -> Result<Vec<(String, Vec<RankedCap>)>> {
        self.0.fetch_caps(a)
    }
    fn put_writer_set(&mut self, a: &str, blob: Vec<u8>) -> Result<()> {
        self.0.put_writer_set(a, blob)
    }
    fn get_writer_set(&self, a: &str) -> Result<Option<Vec<u8>>> {
        self.0.get_writer_set(a)
    }
    fn put_key_grant(&mut self, a: &str, g: &[u8; 32], blob: Vec<u8>) -> Result<()> {
        self.0.put_key_grant(a, g, blob)
    }
    fn get_key_grant(&self, a: &str, g: &[u8; 32]) -> Result<Option<Vec<u8>>> {
        self.0.get_key_grant(a, g)
    }
    fn keeps_sealed_items(&self) -> bool {
        false
    }
}

/// WriterSet {A owner, B, C}; `/x` synced; C's container is a copy of A's at
/// that point.  Returns A (reopened), C's path and C's grant under OLD.
fn writer_set_pair(dir: &TempDir, t: &mut LocalTransport) -> (Engine, std::path::PathBuf, Vec<u8>) {
    let (pa, pc) = (dir.path().join("a.sfs"), dir.path().join("c.sfs"));
    let mut a = Engine::create_writerset_with_key(&pa, OLD, OWNER).unwrap();
    a.set_local_alias(1);
    a.add_writer(spk(&B)).unwrap();
    a.add_writer(spk(&C)).unwrap();
    a.create_unit("/x").unwrap();
    a.write("/x", 0, &[1u8; 30_000]).unwrap();
    let grant_c = a.grant_read(&xpk(&C)).unwrap();
    t.put_key_grant(ACCOUNT, &xpk(&C), grant_c.clone()).unwrap();
    SyncEngine::sync(&mut a, t, ACCOUNT).unwrap();
    drop(a);
    std::fs::copy(&pa, &pc).unwrap();
    let mut a = Engine::open_writerset_with_key(&pa, OLD, OWNER).unwrap();
    a.set_local_alias(1);
    (a, pc, grant_c)
}

fn clean(r: &SyncReport, what: &str) {
    assert_eq!(r.skipped, Vec::<Skipped>::new(), "{what}");
}

/// Case 1 of A remaining reader that had not pulled everything
/// before the revoke.  `refresh`: the owner re-seals the store in the round
/// after the revoke; without it the reader opens the old items with its ring.
fn stale_reader(refresh: bool, c_pulled_first: bool) {
    let what = format!("refresh {refresh}, C pulled first {c_pulled_first}");
    let dir = TempDir::new().unwrap();
    let mut t = LocalTransport::new();
    let (mut a, pc, grant_c) = writer_set_pair(&dir, &mut t);
    // /y and a change of /x reach the store under the OLD key.
    a.create_unit("/y").unwrap();
    a.write("/y", 0, &[2u8; 30_000]).unwrap();
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), &what);
    a.write("/x", 0, &[3u8; 30_000]).unwrap();
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), &what);

    let mut c = Engine::open_with_grant(&pc, &grant_c, &C).unwrap();
    c.set_local_alias(3);
    let idc = Identity::from_seed(&C);
    if c_pulled_first {
        clean(&SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &idc).unwrap(), &what);
    }

    let grants = a.revoke(&NEW, &[xpk(&C)], &[spk(&B)]).unwrap();
    for (pk, g) in grants {
        t.put_key_grant(ACCOUNT, &pk, g).unwrap();
    }
    if refresh {
        clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), &what);
        assert!(!a.key_refresh_pending(), "{what}");
        assert_store_at(&t, &a, 1, &what);
    } else {
        clean(&SyncEngine::sync(&mut a, &mut NoRefresh(&mut t), ACCOUNT).unwrap(), &what);
        assert!(a.key_refresh_pending(), "{what}");
    }

    let r = SyncEngine::sync_with_identity(&mut c, &mut NoRefresh(&mut t), ACCOUNT, &idc).unwrap();
    assert_eq!(r.outcome, SyncOutcome::RekeyApplied, "{what}");
    clean(&r, &what);
    assert_eq!(c.key_epoch(), 1, "{what}");
    assert_eq!(c.key_ring_epochs(), vec![0], "{what}");
    assert_eq!(c.read("/x").unwrap(), vec![3u8; 30_000], "{what}: /x");
    assert_eq!(c.read("/y").unwrap(), vec![2u8; 30_000], "{what}: /y");
    let r = SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &idc).unwrap();
    assert_eq!(r.outcome, SyncOutcome::Converged, "{what}");
    clean(&r, &what);
    // C re-keyed as well: its round re-sealed what was left.
    assert!(!c.key_refresh_pending(), "{what}");
    assert_store_at(&t, &c, 1, &what);
    drop(c);
    let c = Engine::open_with_grant(&pc, &t.get_key_grant(ACCOUNT, &xpk(&C)).unwrap().unwrap(), &C).unwrap();
    assert_eq!(c.read("/y").unwrap(), vec![2u8; 30_000], "{what}: /y after reopen");
}

#[test]
fn stale_reader_after_the_owner_refreshed() {
    stale_reader(true, false);
    stale_reader(true, true);
}

#[test]
fn stale_reader_opens_old_items_with_its_ring() {
    stale_reader(false, false);
    stale_reader(false, true);
}

/// Case 2 of The owner revokes while another writer's change under
/// the old key waits in the store.
#[test]
fn owner_pulls_a_change_made_under_the_old_key() {
    let dir = TempDir::new().unwrap();
    let mut t = LocalTransport::new();
    let (mut a, pc, grant_c) = writer_set_pair(&dir, &mut t);
    let mut c = Engine::open_with_grant_and_signing(&pc, &grant_c, &C).unwrap();
    c.set_local_alias(3);
    let idc = Identity::from_seed(&C);
    c.create_unit("/w").unwrap();
    c.write("/w", 0, &[4u8; 30_000]).unwrap();
    c.write("/x", 0, &[5u8; 100]).unwrap();
    clean(&SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &idc).unwrap(), "C push");

    let grants = a.revoke(&NEW, &[xpk(&C)], &[spk(&B)]).unwrap();
    for (pk, g) in grants {
        t.put_key_grant(ACCOUNT, &pk, g).unwrap();
    }
    let mut x = vec![5u8; 100];
    x.extend_from_slice(&[1u8; 29_900]);
    for round in 0..2 {
        let what = format!("A round {round}");
        clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), &what);
        assert_eq!(a.read("/w").unwrap(), vec![4u8; 30_000], "{what}: /w");
        assert_eq!(a.read("/x").unwrap(), x, "{what}: /x");
        assert!(!a.key_refresh_pending(), "{what}");
        assert_store_at(&t, &a, 1, &what);
    }

    let r = SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &idc).unwrap();
    assert_eq!(r.outcome, SyncOutcome::RekeyApplied);
    clean(&r, "C after the revoke");
    assert_eq!(c.read("/w").unwrap(), vec![4u8; 30_000]);
    assert_eq!(c.read("/x").unwrap(), x);
    c.write("/w", 0, &[6u8; 10]).unwrap();
    clean(&SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &idc).unwrap(), "C write");
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), "A pull");
    assert_eq!(&a.read("/w").unwrap()[..12], &[6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 4, 4]);
}

/// Unsigned container: A re-keys and refreshes the store; B, still at the
/// old epoch, leaves the new items out instead of failing, and converges
/// after it applies the same key.
fn unsigned_refresh(suite: CipherSuiteId) {
    let what = format!("suite {suite}");
    let dir = TempDir::new().unwrap();
    let (pa, pb) = (dir.path().join("a.sfs"), dir.path().join("b.sfs"));
    let mut t = LocalTransport::new();
    let mut a = Engine::create_with_cipher_and_key(&pa, suite, OLD).unwrap();
    a.set_local_alias(1);
    a.create_unit("/x").unwrap();
    a.write("/x", 0, &fill(7, 300_000)).unwrap();
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), &what);
    drop(a);
    std::fs::copy(&pa, &pb).unwrap();
    let mut a = Engine::open_with_key(&pa, OLD).unwrap();
    a.set_local_alias(1);
    let mut b = Engine::open_with_key(&pb, OLD).unwrap();
    b.set_local_alias(2);

    a.create_unit("/y").unwrap();
    a.write("/y", 0, &fill(8, 500_000)).unwrap();
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), &what);
    assert_eq!(store_epochs(&t, &a).iter().filter(|(_, e)| *e != Some(0)).count(), 0, "{what}");

    a.rotate_root_key(&NEW).unwrap();
    a.create_unit("/z").unwrap();
    a.write("/z", 0, &fill(9, 70_000)).unwrap();
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), &what);
    assert!(!a.key_refresh_pending(), "{what}");
    assert_store_at(&t, &a, 1, &what);

    let r = SyncEngine::sync(&mut b, &mut t, ACCOUNT).unwrap();
    assert!(!r.skipped.is_empty(), "{what}: B at epoch 0 must leave items out");
    assert!(
        r.skipped.iter().all(|k| k.reason == SkipReason::KeyUnavailable { key_epoch: 1 } && !k.refused_by_peer),
        "{what}: {:?}",
        r.skipped
    );
    assert_eq!(b.read("/x").unwrap(), vec![7u8; 300_000], "{what}");
    assert!(b.read("/y").is_err(), "{what}");

    b.rotate_root_key(&NEW).unwrap();
    clean(&SyncEngine::sync(&mut b, &mut t, ACCOUNT).unwrap(), &what);
    assert_eq!(b.read("/y").unwrap(), vec![8u8; 500_000], "{what}");
    assert_eq!(b.read("/z").unwrap(), vec![9u8; 70_000], "{what}");
    assert_eq!(b.layout_conflicts().unwrap(), Vec::<String>::new(), "{what}");
}

#[test]
fn unsigned_refresh_gcm() {
    unsigned_refresh(CIPHER_AES256_GCM);
}

#[test]
fn unsigned_refresh_xts() {
    unsigned_refresh(CIPHER_XTS_AES256);
}

/// A replica that syncs with two stores re-seals the items in both after a
/// re-key.  Before, the first round after it cleared the mark, and the second
/// store kept items under the old key for good.
#[test]
fn a_second_store_is_refreshed_as_well() {
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create_with_key(&dir.path().join("a.sfs"), OLD).unwrap();
    a.set_local_alias(1);
    let mut stores = [LocalTransport::new(), LocalTransport::new()];
    for p in ["/x", "/y"] {
        a.create_unit(p).unwrap();
        a.write(p, 0, &fill(1, 30_000)).unwrap();
    }
    for t in &mut stores {
        clean(&SyncEngine::sync(&mut a, t, ACCOUNT).unwrap(), "before the re-key");
        assert_store_at(t, &a, 0, "before the re-key");
        assert_eq!(t.sealed_epoch(ACCOUNT).unwrap(), Some(0));
    }
    a.rotate_root_key(&NEW).unwrap();
    for (i, t) in stores.iter_mut().enumerate() {
        clean(&SyncEngine::sync(&mut a, t, ACCOUNT).unwrap(), "after the re-key");
        assert_store_at(t, &a, 1, &format!("store {i}"));
        assert_eq!(t.sealed_epoch(ACCOUNT).unwrap(), Some(1), "store {i}");
    }
    assert!(!a.key_refresh_pending());

    // A lower value does not take the mark back.
    stores[0].set_sealed_epoch(ACCOUNT, 0).unwrap();
    assert_eq!(stores[0].sealed_epoch(ACCOUNT).unwrap(), Some(1));
}

/// An engine peer at the old epoch refuses the re-keyed replica's items;
/// the round goes on and reports them.  Items of the peer under the old key
/// arrive.  After the peer applies the key both directions flow.
#[test]
fn engine_peer_at_the_old_epoch() {
    let dir = TempDir::new().unwrap();
    let mut a = Engine::create_with_key(&dir.path().join("a.sfs"), OLD).unwrap();
    a.set_local_alias(1);
    let mut m = Engine::create_with_key(&dir.path().join("m.sfs"), OLD).unwrap();
    m.set_local_alias(2);
    a.create_unit("/x").unwrap();
    a.write("/x", 0, &[1u8; 40_000]).unwrap();
    {
        let mut t = EngineTransport::new(&mut m, ACCOUNT).unwrap();
        clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), "first");
    }
    assert_eq!(m.read("/x").unwrap(), vec![1u8; 40_000]);

    a.rotate_root_key(&NEW).unwrap();
    a.create_unit("/y").unwrap();
    a.write("/y", 0, &[2u8; 40_000]).unwrap();
    m.create_unit("/m").unwrap();
    m.write("/m", 0, &[3u8; 40_000]).unwrap();
    let r = {
        let mut t = EngineTransport::new(&mut m, ACCOUNT).unwrap();
        SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap()
    };
    let y = a.uuid_for_path("/y").unwrap();
    assert!(
        r.skipped.iter().any(|k| {
            k.uuid == y && k.refused_by_peer && k.reason == SkipReason::KeyUnavailable { key_epoch: 1 }
        }),
        "{:?}",
        r.skipped
    );
    assert!(m.read("/y").is_err());
    assert_eq!(a.read("/m").unwrap(), vec![3u8; 40_000], "the peer's item under the old key");
    // The peer does not need a store refresh: A's mark stays until a store.
    assert!(a.key_refresh_pending());

    m.rotate_root_key(&NEW).unwrap();
    let r = {
        let mut t = EngineTransport::new(&mut m, ACCOUNT).unwrap();
        SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap()
    };
    clean(&r, "after the peer applied the key");
    assert_eq!(m.read("/y").unwrap(), vec![2u8; 40_000]);
    assert_eq!(m.layout_conflicts().unwrap(), Vec::<String>::new());
    assert_eq!(a.layout_conflicts().unwrap(), Vec::<String>::new());
}

/// A grant for this replica that does not open (format consolidation v14,
/// G2): one byte of C's grant v3 flipped (its owner signature no longer
/// verifies).  The round ends
/// with `SyncError::GrantUnreadable` and C stays at key epoch 0; before, it
/// reported `RekeyPending` as if there were no grant.  The intact grant then
/// applies the re-key.  No grant at all stays `RekeyPending` (the removed
/// member in `rekey_moves_members_to_new_channel`, sfs-saas
/// `relay_client_e2e.rs`), a stale grant as well
/// (`grant_v1_does_not_take_over_a_rekey`).
#[test]
fn grant_that_does_not_open_ends_the_round() {
    let dir = TempDir::new().unwrap();
    let mut t = LocalTransport::new();
    let (mut a, pc, grant_c) = writer_set_pair(&dir, &mut t);
    let grants = a.revoke(&NEW, &[xpk(&C)], &[spk(&B)]).unwrap();
    let (_, good) = grants.into_iter().find(|(pk, _)| *pk == xpk(&C)).expect("a grant for C");
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    t.put_key_grant(ACCOUNT, &xpk(&C), bad).unwrap();
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), "A at key epoch 1");

    let mut c = Engine::open_with_grant(&pc, &grant_c, &C).unwrap();
    c.set_local_alias(3);
    let idc = Identity::from_seed(&C);
    match SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &idc) {
        Err(SyncError::GrantUnreadable(_)) => {}
        other => panic!("a grant that does not open: {other:?}"),
    }
    assert_eq!(c.key_epoch(), 0, "C stays at its key epoch");

    t.put_key_grant(ACCOUNT, &xpk(&C), good).unwrap();
    let r = SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &idc).unwrap();
    assert_eq!(r.outcome, SyncOutcome::RekeyApplied);
    assert_eq!(c.key_epoch(), 1);
}

/// A grant v3 whose integrity key is not the container's (format
/// consolidation v14): C has the integrity key already, the grant names
/// another one.  The owner signed it (a grant of another signer is refused
/// before, `grant_that_does_not_open_ends_the_round`).  The round ends with
/// an error and C does not apply the re-key; before, the grant's key was
/// dropped unchecked and the re-key applied.
#[test]
fn grant_with_another_integrity_key_is_refused() {
    let dir = TempDir::new().unwrap();
    let mut t = LocalTransport::new();
    let (mut a, pc, grant_c) = writer_set_pair(&dir, &mut t);
    a.revoke(&NEW, &[], &[spk(&B)]).unwrap();
    assert_eq!(a.key_epoch(), 1);
    let foreign = sfs_core::crypto::key_grant::seal_key_grant_v3(
        &NEW,
        1,
        &[0x77; 32],
        &xpk(&C),
        &sfs_core::crypto::keypair_from_seed(&OWNER).1,
    );
    t.put_key_grant(ACCOUNT, &xpk(&C), foreign).unwrap();
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), "A at key epoch 1");

    let mut c = Engine::open_with_grant(&pc, &grant_c, &C).unwrap();
    c.set_local_alias(3);
    match SyncEngine::sync_with_identity(&mut c, &mut t, ACCOUNT, &Identity::from_seed(&C)) {
        Err(SyncError::Io(m)) => assert!(m.contains("integrity key"), "{m}"),
        other => panic!("a grant with another integrity key: {other:?}"),
    }
    assert_eq!(c.key_epoch(), 0, "C did not apply the re-key");
}

/// A grant v1 in the store does not take over a re-key (format consolidation
/// v14, fix round 1 of task 8, G3(b)).  The grant is the rc.2 one of
/// `sfs-core/tests/fixtures/rotated_small_rc2.grant_v1` (`gen_rc2`: identity
/// seed `[0x5A; 32]`, key epoch 1; its root key is not this container's,
/// which the round never gets to use).
///
/// - For exactly the pulled Writer-Set's key epoch (1) the round ends with
///   `SyncError::GrantV1`, whose message names the remedy, a new grant (v3), for
///   a replica in v14 and one before v14 alike: the grant v1 is opened only
///   to read its key epoch.
/// - After a second re-key (Writer-Set at epoch 2) the same grant is stale:
///   `RekeyPending`.
///
/// The replicas stay at key epoch 0.  The owner works on a copy of
/// `sfs-core/tests/fixtures/signed_rc2.sfs` (rc.2, WriterSet, root key
/// `[0xA0; 32]` = `OLD`, owner signing seed `[0x11; 32]` = `OWNER`, key
/// epoch 0) and makes D a member, which lifts it.
///
/// - Replica D is a copy of that container (v14) with D's signing key, over
///   store `t` without a fixed suite ranking: step 0 of a round re-ciphers
///   when the benchmark ranks XTS first, which D as a member can do; the
///   round ends with `GrantV1` either way.
/// - Replica E is a copy of the fixture (before v14), a reader, over store
///   `t2`, where the owner and E rank GCM first: step 0 re-ciphers nothing
///   (suite 1 and 3 are both written as 3), so E reaches step 0b unlifted
///   and stays so (a round that ends in step 0b changes nothing).
#[test]
fn grant_v1_does_not_take_over_a_rekey() {
    const D: [u8; 32] = [0x5A; 32];
    const NEWER: [u8; 32] = [0xB2; 32];
    fn assert_grant_v1(r: Result<SyncReport>, what: &str) {
        match r {
            Err(e @ SyncError::GrantV1 { key_epoch: 1 }) => {
                assert!(e.to_string().contains("new grant (v3)"), "{what}: {e}");
            }
            Err(e) => panic!("{what}: wrong error {e:?}"),
            Ok(r) => panic!("{what}: a grant v1 for the re-key gave {:?}", r.outcome),
        }
    }
    let grant_v1 = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../sfs-core/tests/fixtures/rotated_small_rc2.grant_v1"
    ))
    .unwrap();
    let fixture = concat!(env!("CARGO_MANIFEST_DIR"), "/../sfs-core/tests/fixtures/signed_rc2.sfs");
    let dir = TempDir::new().unwrap();
    let (pa, pd, pe) = (dir.path().join("a.sfs"), dir.path().join("d.sfs"), dir.path().join("e.sfs"));
    std::fs::copy(fixture, &pa).unwrap();
    std::fs::copy(fixture, &pe).unwrap();
    Engine::open_writerset_with_key(&pa, OLD, OWNER).unwrap().add_writer(spk(&D)).unwrap();
    std::fs::copy(&pa, &pd).unwrap();
    let mut a = Engine::open_writerset_with_key(&pa, OLD, OWNER).unwrap();
    a.set_local_alias(1);
    assert!(a.is_format_v14(), "the owner's first change lifted its copy");
    let grant_d = a.grant_read(&xpk(&D)).unwrap();
    let idd = Identity::from_seed(&D);

    // D in v14, store `t`, the benchmark's ranking.
    let mut t = LocalTransport::new();
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), "first push");
    let mut d = Engine::open_with_grant_and_signing(&pd, &grant_d, &D).unwrap();
    d.set_local_alias(4);
    assert!(d.is_format_v14(), "replica D is in v14");

    // Re-key to epoch 1; the stores hold the grant v1 for D, not the grant v3.
    a.revoke(&NEW, &[xpk(&D)], &[]).unwrap();
    t.put_key_grant(ACCOUNT, &xpk(&D), grant_v1.clone()).unwrap();
    clean(&SyncEngine::sync(&mut a, &mut t, ACCOUNT).unwrap(), "push at epoch 1");
    assert_grant_v1(SyncEngine::sync_with_identity(&mut d, &mut t, ACCOUNT, &idd), "replica in v14");
    assert_eq!(d.key_epoch(), 0);

    // E before v14, store `t2`, GCM ranked first by the owner and E.
    let gcm_first = vec![
        RankedCap { suite: CIPHER_AES256_GCM, rank: 1 },
        RankedCap { suite: CIPHER_XTS_AES256, rank: 2 },
    ];
    a.set_ranked_caps_override(gcm_first.clone());
    let mut t2 = LocalTransport::new();
    t2.put_key_grant(ACCOUNT, &xpk(&D), grant_v1.clone()).unwrap();
    clean(&SyncEngine::sync(&mut a, &mut t2, ACCOUNT).unwrap(), "push at epoch 1 to t2");
    let mut e = Engine::open_with_grant(&pe, &grant_d, &D).unwrap();
    e.set_local_alias(5);
    e.set_ranked_caps_override(gcm_first);
    assert!(!e.is_format_v14(), "replica E is a container before v14");
    assert_grant_v1(SyncEngine::sync_with_identity(&mut e, &mut t2, ACCOUNT, &idd), "replica before v14");
    assert_eq!(e.key_epoch(), 0);
    assert!(!e.is_format_v14(), "the round that ended in step 0b did not lift the replica");

    // A second re-key (epoch 2): the grant v1 (epoch 1) is stale.
    a.revoke(&NEWER, &[xpk(&D)], &[]).unwrap();
    for (store, what) in [(&mut t, "push at epoch 2"), (&mut t2, "push at epoch 2 to t2")] {
        store.put_key_grant(ACCOUNT, &xpk(&D), grant_v1.clone()).unwrap();
        clean(&SyncEngine::sync(&mut a, store, ACCOUNT).unwrap(), what);
    }
    let r = SyncEngine::sync_with_identity(&mut d, &mut t, ACCOUNT, &idd).unwrap();
    assert_eq!(r.outcome, SyncOutcome::RekeyPending);
    assert_eq!(d.key_epoch(), 0);
    let r = SyncEngine::sync_with_identity(&mut e, &mut t2, ACCOUNT, &idd).unwrap();
    assert_eq!(r.outcome, SyncOutcome::RekeyPending);
    assert_eq!(e.key_epoch(), 0);
    assert!(!e.is_format_v14());
}
