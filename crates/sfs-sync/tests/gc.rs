//! Sync with a replica that ran `Engine::gc`: the content of a removed unit is
//! gone there, and that is no gap to fill or to report.

use sfs_core::version::store::{Engine, GcOptions};
use sfs_sync::{LocalTransport, Skipped, SyncEngine};

const KEY: [u8; 32] = [0x42; 32];
const ACCOUNT: &str = "acct";

fn replica(alias: u16) -> Engine {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.set_local_alias(alias);
    e
}

fn data(tag: u8) -> Vec<u8> {
    (0..90_000usize).map(|i| tag ^ (i as u8).wrapping_mul(29) ^ (i >> 11) as u8).collect()
}

fn sync(e: &mut Engine, t: &mut LocalTransport) -> Vec<Skipped> {
    SyncEngine::sync(e, t, ACCOUNT).unwrap().skipped
}

fn release_removed(e: &mut Engine) {
    let options = GcOptions { keep_removed: Some(0), forget_removed: None, strategy: None };
    assert_eq!(e.gc(1_900_000_000, &options).unwrap().units_released, 1);
}

/// The removal reaches replicas that have the content, that have an older
/// one, and that never had the unit; nobody fetches the content back.
#[test]
fn released_content_is_not_fetched_again() {
    let mut store = LocalTransport::default();
    let (mut a, mut b, mut c) = (replica(1), replica(2), replica(3));
    for path in ["/gone", "/stays"] {
        a.create_unit(path).unwrap();
        a.write(path, 0, &data(1)).unwrap();
    }
    let gone = a.uuid_for_path("/gone").unwrap();
    assert_eq!(sync(&mut a, &mut store), []);
    assert_eq!(sync(&mut b, &mut store), []);
    a.write("/gone", 0, &data(2)).unwrap();
    a.remove("/gone").unwrap();
    release_removed(&mut a);
    for round in 0..2 {
        for (who, e) in [("a", &mut a), ("b", &mut b), ("c", &mut c)] {
            assert_eq!(sync(e, &mut store), [], "{who}, round {round}");
            assert!(e.uuid_for_path("/gone").is_err(), "{who}, round {round}");
            assert_eq!(e.read("/stays").unwrap(), data(1), "{who}, round {round}");
            assert_eq!(e.layout_conflicts().unwrap(), Vec::<String>::new(), "{who}, round {round}");
        }
    }
    let state = a.sync_manifest().unwrap().into_iter().find(|u| u.uuid == gone).unwrap();
    assert!(state.removed && state.present.iter().all(|p| !p), "{state:?}");
}

/// A change on another replica brings a removed file back; what the replica
/// that removed it had released comes with it.
#[test]
fn a_unit_that_comes_back_gets_its_content() {
    let mut store = LocalTransport::default();
    let (mut a, mut b) = (replica(1), replica(2));
    a.create_unit("/f").unwrap();
    a.write("/f", 0, &data(1)).unwrap();
    assert_eq!(sync(&mut a, &mut store), []);
    assert_eq!(sync(&mut b, &mut store), []);
    a.remove("/f").unwrap();
    release_removed(&mut a);
    b.write("/f", 0, &[7; 100]).unwrap();
    assert_eq!(sync(&mut b, &mut store), []);
    assert_eq!(sync(&mut a, &mut store), []);
    assert_eq!(a.read("/f").unwrap(), b.read("/f").unwrap());
    assert_eq!(a.layout_conflicts().unwrap(), Vec::<String>::new());
}
