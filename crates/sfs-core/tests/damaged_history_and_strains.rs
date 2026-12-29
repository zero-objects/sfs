//! Damaged or forged state is named, not passed on.

use sfs_core::crypto::integrity::derive_integrity_key;
use sfs_core::crypto::key_grant::seal_key_grant_v3;
use sfs_core::crypto::{keypair_from_seed, Identity, CIPHER_XTS_AES256};
use sfs_core::recovery::scan_recover;
use sfs_core::retention::scan_eviction_tail;
use sfs_core::unit::StreamKind;
use sfs_core::version::store::{alt_suites, Engine, EvictedBlock, Resolution};
use sfs_core::Error;

const KEY: [u8; 32] = [0x7d; 32];

fn bytes(tag: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| tag ^ (i as u8).wrapping_mul(17) ^ (i >> 10) as u8).collect()
}

/// A changed tail copy under XTS (its CRC made to match) has no tag to fail.
/// `checkout` returned its bytes; now they are checked against the MAC the
/// version's record names.
#[test]
fn a_changed_tail_copy_fails_the_checkout() {
    let mut e = Engine::create_in_memory_with_cipher_and_key(CIPHER_XTS_AES256, KEY).unwrap();
    e.create_unit("/f").unwrap();
    let (old, new) = (bytes(1, 60_000), bytes(2, 60_000));
    e.write("/f", 0, &old).unwrap();
    let v = e.unit_versions("/f").unwrap().0;
    let c = e.commit(&["/f"], "c", "").unwrap();
    e.write("/f", 0, &new).unwrap();
    assert!(e.checkout("/f", v).unwrap() == old);

    let alt = alt_suites(e.header().cipher);
    let mut snap = e.snapshot().unwrap();
    let mut changed = 0;
    for b in scan_eviction_tail(e.backend(), e.alloc_tail_low(), e.container_len(), alt).unwrap() {
        let at = b.loc_addr as usize;
        let len = u32::from_le_bytes(snap[at + 28..at + 32].try_into().unwrap()) as usize;
        let mut copy = EvictedBlock::decode(&snap[at..], len, alt).unwrap();
        if copy.old_version == v && copy.frag == 0 {
            copy.bytes[100] ^= 1;
            let raw = copy.encode().unwrap();
            snap[at..at + raw.len()].copy_from_slice(&raw);
            changed += 1;
        }
    }
    assert!(changed > 0, "no tail copy of the old version");
    let r = Engine::open_in_memory_with_key(snap, KEY).unwrap();
    assert!(matches!(r.checkout("/f", v), Err(Error::Integrity(_))), "checkout of the changed copy");
    assert!(matches!(r.read_at_commit(c, "/f"), Err(Error::Integrity(_))), "read at the commit");
    assert!(r.read("/f").unwrap() == new, "the head is whole");
}

/// The owner's grant with another integrity key than the container's: the
/// open took the container's and said nothing.
#[test]
fn a_grant_with_another_integrity_key_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("g.sfs");
    let owner = [0x0d; 32];
    let reader = [0x0b; 32];
    let mut e = Engine::create_writerset_with_key(&file, KEY, owner).unwrap();
    e.create_unit("/x").unwrap();
    e.write("/x", 0, b"x").unwrap();
    drop(e);
    let to = Identity::from_seed(&reader).x25519_pubkey();
    let grant = |k: &[u8; 32]| seal_key_grant_v3(&KEY, 0, k, &to, &keypair_from_seed(&owner).1);
    match Engine::open_with_grant(&file, &grant(&[0x55; 32]), &reader) {
        Err(Error::Integrity(m)) => assert!(m.contains("integrity key"), "{m}"),
        Err(e) => panic!("wrong error {e:?}"),
        Ok(_) => panic!("a grant with another integrity key was taken"),
    }
    let e = Engine::open_with_grant(&file, &grant(&derive_integrity_key(&KEY)), &reader).unwrap();
    assert_eq!(e.read("/x").unwrap(), b"x");
}

/// Both header slots lost and the only content block damaged: the error says
/// that the block does not open, not only that no MAC matched.
#[test]
fn recovery_names_the_blocks_that_do_not_open() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("r.sfs");
    let mut e = Engine::create_with_key(&file, KEY).unwrap();
    e.create_unit("/f").unwrap();
    e.write("/f", 0, &bytes(3, 4096)).unwrap();
    let rec = e.read_record_at(e.head_record_addr("/f").unwrap()).unwrap();
    let loc = rec.streams[StreamKind::Content as usize].as_ref().unwrap().frags[0].loc;
    e.debug_write_raw(loc.addr, &[0u8; 64]).unwrap();
    drop(e);
    let mut raw = std::fs::read(&file).unwrap();
    raw[..8192].fill(0);
    std::fs::write(&file, raw).unwrap();
    match scan_recover(&file, KEY) {
        Err(Error::Integrity(m)) => assert!(m.contains("could not be read or opened"), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

/// Imports `/f` from `from` with the blocks the heads in `to` lack.
fn pull(from: &Engine, to: &mut Engine) -> sfs_core::Result<()> {
    let uuid = to.import_record(&from.export_record(b"/f").unwrap())?;
    for s in to.unit_strains_of(uuid)?.unwrap() {
        for (f, &version) in s.frag_versions.iter().enumerate() {
            if version == 0 || s.present[f] {
                continue;
            }
            let Ok((ct, suite)) = from.export_block(uuid, f as u32, version) else { continue };
            let len = if f + 1 == s.frag_versions.len() { s.last_frag_length } else { 1 << s.fragsize_exp };
            to.import_block(uuid, f as u32, version, &ct, len, suite)?;
        }
    }
    Ok(())
}

/// A strain whose record is damaged ends every import and resolution of the
/// unit.  `drop_unreadable_strains` drops it, and the next import brings it
/// back from the replica that has it.
#[test]
fn a_damaged_strain_can_be_dropped() {
    let mut a = Engine::create_in_memory_with_key(KEY).unwrap();
    a.set_local_alias(1);
    a.create_unit("/f").unwrap();
    a.write("/f", 0, b"base").unwrap();
    let mut b = Engine::create_in_memory_with_key(KEY).unwrap();
    b.set_local_alias(2);
    pull(&a, &mut b).unwrap();
    a.write("/f", 0, b"from a").unwrap();
    b.write("/f", 0, b"from b").unwrap();
    pull(&b, &mut a).unwrap();
    assert_eq!(a.unit_strains(b"/f").unwrap().len(), 2);
    assert_eq!(a.drop_unreadable_strains(b"/f").unwrap(), 0, "a whole strain stays");
    assert_eq!(a.unit_strains(b"/f").unwrap().len(), 2);

    let head = a.read_record_at(a.head_record_addr("/f").unwrap()).unwrap();
    a.debug_write_raw(head.concurrent_strains[0] + 32, &[0u8; 32]).unwrap();
    b.write("/f", 0, b"from b, again").unwrap();
    assert!(pull(&b, &mut a).is_err(), "the import needs every strain");
    assert!(a.resolve_conflict(b"/f", Resolution::ChooseStrain(0)).is_err());

    assert_eq!(a.drop_unreadable_strains(b"/f").unwrap(), 1);
    assert_eq!(a.unit_strains(b"/f").unwrap().len(), 1);
    assert_eq!(a.read("/f").unwrap(), b"from a");
    pull(&b, &mut a).unwrap();
    assert_eq!(a.read_strain("/f", 1).unwrap(), b"from b, again");
    a.resolve_conflict(b"/f", Resolution::ChooseStrain(1)).unwrap();
    assert_eq!(a.read("/f").unwrap(), b"from b, again");
}
