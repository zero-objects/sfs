//! No two contents under one (key, nonce) pair.
//!
//! After a failed operation, a crash or the restore of an older copy the next
//! write assigns the same version to other content.  With the nonce derived
//! from the version, the two images XORed gave the XOR of the two plaintexts.

use std::collections::HashMap;

use sfs_core::crypto::{BlockCtx, CipherRegistry, CIPHER_AES256_GCM_RT};
use sfs_core::version::store::Engine;
use sfs_core::wal::{decode_wal_record, encode_wal_record, WalRecord, WAL_MAGIC};

const KEY: [u8; 32] = [0x6b; 32];
const LEN: usize = 4000;

fn a() -> Vec<u8> {
    (0..LEN).map(|i| (i * 7 % 251) as u8).collect()
}

fn b() -> Vec<u8> {
    (0..LEN).map(|i| (i * 13 % 241) as u8).collect()
}

/// Whether bytes of `one` XOR bytes of `two` (at any 2-byte step) are the XOR
/// of the two contents.
fn same_keystream(one: &[u8], two: &[u8]) -> bool {
    let x: Vec<u8> = a().iter().zip(b()).map(|(a, b)| a ^ b).take(3000).collect();
    let at = |image: &[u8], o: usize| -> [u8; 16] { image[o..o + 16].try_into().unwrap() };
    let mut seen: HashMap<[u8; 16], Vec<usize>> = HashMap::new();
    for o in (0..one.len().saturating_sub(x.len())).step_by(2) {
        let mut k = at(one, o);
        if k != [0; 16] {
            k.iter_mut().zip(&x).for_each(|(k, x)| *k ^= x);
            seen.entry(k).or_default().push(o);
        }
    }
    (0..two.len().saturating_sub(x.len())).step_by(2).any(|o| {
        let starts = seen.get(&at(two, o)).map(Vec::as_slice).unwrap_or_default();
        starts.iter().any(|&s| (0..x.len()).all(|i| one[s + i] ^ two[o + i] == x[i]))
    })
}

fn engine(content: bool) -> Engine {
    let mut e = Engine::create_in_memory_with_key(KEY).unwrap();
    e.create_unit("/a").unwrap();
    if content {
        e.write("/a", 0, &[9u8; LEN]).unwrap();
    }
    e
}

fn reopen(image: &[u8]) -> Engine {
    Engine::open_in_memory_with_key(image.to_vec(), KEY).unwrap()
}

/// The search finds the case: the suite with the derived nonce shows it.
#[test]
fn the_search_finds_a_repeated_nonce() {
    let suite = CipherRegistry::get(CIPHER_AES256_GCM_RT).unwrap();
    let ctx = BlockCtx { uuid: [1; 16], frag: 0, version: 5, key_epoch: 0 };
    let image = |plain: &[u8], at: usize| {
        let mut image = vec![0u8; 20_000];
        let sealed = suite.seal(&KEY, &ctx, plain).unwrap();
        image[at..at + sealed.len()].copy_from_slice(&sealed);
        image
    };
    assert!(same_keystream(&image(&a(), 4096), &image(&b(), 8192)));
}

/// Every write of the operation fails once; then the same session goes on, or
/// the container is opened again as after a crash.
#[test]
fn a_write_after_a_failure_or_a_crash() {
    for content in [false, true] {
        for crash in [false, true] {
            let mut failed = 0;
            for n in 0.. {
                let mut e = engine(content);
                e.fail_write_after(Some(n));
                if e.write("/a", 0, &a()).is_ok() {
                    break;
                }
                failed += 1;
                let before = e.snapshot().unwrap();
                let mut e = if crash { reopen(&before) } else { e };
                e.write("/a", 0, &b()).unwrap();
                assert_eq!(e.read("/a").unwrap(), b());
                assert!(!same_keystream(&before, &e.snapshot().unwrap()), "content {content}, crash {crash}, write {n}");
            }
            assert!(failed > 3, "the operation has several writes: {failed}");
        }
    }
}

/// Two copies of a container go on from the same state, with a write and with
/// an asynchronous one (its WAL sequence number repeats as well).
#[test]
fn two_copies_go_on_from_one_state() {
    for asynchronous in [false, true] {
        let mut e = engine(true);
        if asynchronous {
            e.enable_wal().unwrap();
        }
        let state = e.snapshot().unwrap();
        let go_on = |data: &[u8]| {
            let mut e = reopen(&state);
            if asynchronous {
                e.write_async("/a", 0, data).unwrap();
            } else {
                e.write("/a", 0, data).unwrap();
            }
            let image = e.snapshot().unwrap();
            assert_eq!(reopen(&image).read("/a").unwrap(), data);
            image
        };
        assert!(!same_keystream(&go_on(&a()), &go_on(&b())), "asynchronous {asynchronous}");
    }
}

/// A WAL record before v14 names no suite: it opens under the suite of the
/// header.
#[test]
fn a_wal_record_without_a_suite_is_replayed() {
    let mut e = engine(true);
    e.enable_wal().unwrap();
    e.write_async("/a", 0, &a()).unwrap();
    let suite = e.header().content_cipher;
    let mut image = e.snapshot().unwrap();
    let at = image.windows(8).position(|w| w == WAL_MAGIC).expect("the WAL record");
    let (rec, len) = decode_wal_record(&image, at).unwrap().unwrap();
    assert_eq!(rec.suite, Some(suite));
    let old = encode_wal_record(&WalRecord { suite: None, ..rec });
    image[at..at + len].fill(0);
    image[at..at + old.len()].copy_from_slice(&old);
    assert_eq!(reopen(&image).read("/a").unwrap(), a());
}
