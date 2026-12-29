//! `read_at` against a copy in memory: every suite, every fragment size, holes,
//! ends that were cut or grown, and small writes between the reads.
//!
//! Under XTS and NONE a read opens only the bytes it needs, under GCM a
//! fragment stays open after a read or write took a part of it.  Neither may
//! show in what a read returns.

use sfs_core::crypto::{CIPHER_AES256_GCM, CIPHER_NONE, CIPHER_XTS_AES256};
use sfs_core::version::store::Engine;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn check(e: &Engine, model: &[u8], r: &mut Rng, reads: usize, what: &str) {
    for i in 0..reads {
        let at = r.below(model.len() + 10);
        let len = match i % 4 {
            0 => r.below(40),
            1 => 4096,
            2 => r.below(300_000),
            _ => r.below(model.len() + 1),
        };
        let want = &model[at.min(model.len())..(at + len).min(model.len())];
        let got = e.read_at("/f", at as u64, len).unwrap();
        assert!(got == want, "{what}: {len} bytes at {at} of {}", model.len());
    }
}

#[test]
fn parts_are_what_was_written() {
    let dir = tempfile::tempdir().unwrap();
    for suite in [CIPHER_NONE, CIPHER_XTS_AES256, CIPHER_AES256_GCM] {
        // Fragments of 4 KiB, 16 KiB, 256 KiB and 4 MiB; ends off a block.
        for size in [1usize, 20, 5000, 16 * 1024, 100_003, 3 * 1024 * 1024 + 7, 65 * 1024 * 1024 + 21] {
            let mut r = Rng(size as u64 * 31 + suite as u64 + 1);
            let mut e = Engine::create_with_cipher(&dir.path().join("c.sfs"), suite).unwrap();
            let mut model = r.bytes(size);
            e.create_unit("/f").unwrap();
            e.write("/f", 0, &model).unwrap();
            let what = format!("suite {suite}, {size} bytes");
            let (rounds, reads) = if size > 1 << 24 { (3, 12) } else { (12, 24) };
            check(&e, &model, &mut r, reads, &what);
            for round in 0..rounds {
                match round % 4 {
                    // Small writes, one of them at the end.
                    0 | 2 => {
                        for _ in 0..3 {
                            let at = r.below(model.len() + 1);
                            let n = r.below(9000) + 1;
                            let data = r.bytes(n);
                            e.write("/f", at as u64, &data).unwrap();
                            model.resize(model.len().max(at + data.len()), 0);
                            model[at..at + data.len()].copy_from_slice(&data);
                            check(&e, &model, &mut r, 3, &what);
                        }
                    }
                    // A hole at the end, and bytes behind it.
                    1 => {
                        let grown = model.len() + r.below(1 << 20) + 1;
                        e.extend("/f", grown as u64).unwrap();
                        model.resize(grown, 0);
                    }
                    _ => {
                        let cut = r.below(model.len()) + 1;
                        e.truncate("/f", cut as u64).unwrap();
                        model.truncate(cut);
                    }
                }
                check(&e, &model, &mut r, reads, &what);
            }
            assert!(e.read("/f").unwrap() == model, "{what}: whole");
            // Another suite, and the same again from the file.
            e.recipher(if suite == CIPHER_XTS_AES256 { CIPHER_AES256_GCM } else { CIPHER_XTS_AES256 }).unwrap();
            check(&e, &model, &mut r, reads, &format!("{what}, another suite"));
            drop(e);
            let e = Engine::open(&dir.path().join("c.sfs")).unwrap();
            check(&e, &model, &mut r, reads, &format!("{what}, opened again"));
            drop(e);
            std::fs::remove_file(dir.path().join("c.sfs")).unwrap();
        }
    }
}

/// A fragment stays open under what it holds, not under its place: a write that
/// failed leaves nothing a later read could take for the content.
#[test]
fn a_write_that_failed_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    let mut e = Engine::create_with_cipher(&dir.path().join("c.sfs"), CIPHER_AES256_GCM).unwrap();
    let mut model = Rng(5).bytes(1 << 20);
    e.create_unit("/f").unwrap();
    e.write("/f", 0, &model).unwrap();
    for i in 0..4u8 {
        let failed: sfs_core::Result<()> = e.transaction(|e| {
            e.write("/f", 300_000, &[0xEE; 100])?;
            assert_eq!(e.read_at("/f", 300_000, 100)?, [0xEE; 100]);
            Err(sfs_core::Error::Integrity("on purpose".into()))
        });
        assert!(failed.is_err());
        assert!(e.read_at("/f", 299_990, 200).unwrap() == model[299_990..300_190]);
        // The next write takes the version the failed one had.
        e.write("/f", 300_010, &[i; 10]).unwrap();
        model[300_010..300_020].fill(i);
        assert!(e.read_at("/f", 299_990, 200).unwrap() == model[299_990..300_190]);
    }
    assert!(e.read("/f").unwrap() == model);
}

/// Damage is an error, also for a read of bytes far from it.
#[test]
fn a_part_of_a_damaged_fragment_is_an_error_under_gcm() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("c.sfs");
    let mut e = Engine::create_with_cipher(&path, CIPHER_AES256_GCM).unwrap();
    let model = Rng(9).bytes(512 * 1024);
    e.create_unit("/f").unwrap();
    e.write("/f", 0, &model).unwrap();
    // The second fragment: find its ciphertext in the file.
    let unit = e.sync_manifest().unwrap().remove(0);
    let (sealed, _) = e.export_block(unit.uuid, 1, unit.frag_versions[1]).unwrap();
    drop(e);
    let mut file = std::fs::read(&path).unwrap();
    let at = (0..file.len() - 32).step_by(4096).find(|&at| file[at..at + 32] == sealed[..32]).unwrap();
    file[at + 200_000] ^= 1;
    std::fs::write(&path, file).unwrap();
    let e = Engine::open(&path).unwrap();
    assert!(e.read_at("/f", 0, 4096).unwrap() == model[..4096]);
    assert!(e.read_at("/f", 256 * 1024, 16).is_err());
    assert!(e.read_at("/f", 256 * 1024 - 8, 16).is_err());
    assert!(e.read("/f").is_err());
}
