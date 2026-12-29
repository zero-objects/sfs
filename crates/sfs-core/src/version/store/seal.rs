//! Sealing content fragments: padding, cipher, and the MAC the record names.
//!
//! Since v14 a fragment costs two passes over its bytes, the cipher and the
//! HMAC.  Both are pure functions of the plaintext, so [`Sealer::seal`] runs
//! them on several cores, also for a single large fragment.

use std::sync::Arc;

use super::{cipher_of, pool, write_cipher, Engine, StreamKind, Uuid};
use crate::block::BlockVersion;
use crate::crypto::integrity::{frag_mac, FragMac, HOLE_MAC};
use crate::crypto::{tag, BlockCtx, CipherSuiteId};
use crate::Result;

/// How much plaintext a write holds at a time to seal it on several cores.
const WINDOW: usize = 32 * 1024 * 1024;

/// What is worth a job of its own.
const JOB: usize = 128 * 1024;

/// How many fragments of `2^exp` bytes a write takes at a time.
pub(super) fn window(exp: u8) -> usize {
    (WINDOW >> exp).max(1)
}

/// A content fragment to seal.
pub(super) struct Plain {
    pub frag: usize,
    pub version: BlockVersion,
    /// Its logical bytes, without padding.
    pub bytes: Vec<u8>,
}

/// A sealed fragment.
pub(super) struct Sealed {
    pub frag: usize,
    pub version: BlockVersion,
    /// The logical bytes, as they came.
    pub bytes: Vec<u8>,
    /// The bytes for the block.
    pub block: Vec<u8>,
    /// The tag for the record; empty where the block holds it, or none exists.
    pub tag: Vec<u8>,
    /// The MAC for the record; [`HOLE_MAC`] from a sealer without the
    /// integrity key ([`Sealer::without_mac`]).
    pub mac: FragMac,
}

/// Everything but the plaintext that sealing the fragments of one unit needs.
#[derive(Clone)]
pub(super) struct Sealer {
    uuid: Uuid,
    /// The suite the blocks are sealed under.
    pub suite: CipherSuiteId,
    pub authenticated: bool,
    tag_len: usize,
    root_key: [u8; 32],
    key_epoch: u64,
    integrity: Option<[u8; 32]>,
    /// Shorter plaintexts are sealed with zeros up to this length: the whole
    /// fragment in a container that hides lengths (D-11), else what the suite
    /// takes at least.  The logical length is in the record.
    min_len: usize,
}

/// Block bytes and tag.
type Block = (Vec<u8>, Vec<u8>);

impl Sealer {
    /// For fragments whose record keeps the MACs it has: the same plaintext
    /// under the write suite of `suite`, `root_key` and `key_epoch`.
    pub(super) fn without_mac(uuid: Uuid, suite: CipherSuiteId, root_key: &[u8; 32], key_epoch: u64, min_len: usize) -> Result<Self> {
        let (suite, cipher, tag_len) = write_cipher(suite)?;
        let min_len = min_len.max(cipher.min_plaintext_len());
        let authenticated = cipher.authenticated();
        Ok(Sealer { uuid, suite, authenticated, tag_len, root_key: *root_key, key_epoch, integrity: None, min_len })
    }

    fn block(&self, p: &Plain) -> Result<Block> {
        let ctx = BlockCtx { uuid: self.uuid, frag: p.frag as u32, version: p.version, key_epoch: self.key_epoch };
        let cipher = cipher_of(self.suite)?;
        let sealed = if p.bytes.len() < self.min_len {
            let mut padded = Vec::with_capacity(self.min_len);
            padded.extend_from_slice(&p.bytes);
            padded.resize(self.min_len, 0);
            cipher.seal(&self.root_key, &ctx, &padded)?
        } else {
            cipher.seal(&self.root_key, &ctx, &p.bytes)?
        };
        tag::detach(sealed, self.tag_len)
    }

    fn mac(&self, p: &Plain) -> FragMac {
        self.integrity.map_or(HOLE_MAC, |k| {
            frag_mac(&k, &self.uuid, StreamKind::Content as u8, p.frag as u32, p.version, &p.bytes)
        })
    }

    /// Seals `plains`; the results have their order.
    pub(super) fn seal(&self, plains: Vec<Plain>) -> Result<Vec<Sealed>> {
        type Part = Vec<(Option<Result<Block>>, Option<FragMac>)>;
        let done = |p: Plain, (block, tag): Block, mac| {
            let Plain { frag, version, bytes } = p;
            Sealed { frag, version, bytes, block, tag, mac }
        };
        if plains.iter().map(|p| p.bytes.len()).sum::<usize>() < JOB {
            return plains
                .into_iter()
                .map(|p| {
                    let (block, mac) = (self.block(&p)?, self.mac(&p));
                    Ok(done(p, block, mac))
                })
                .collect();
        }

        let shared = Arc::new((self.clone(), plains));
        let plains = &shared.1;
        let mut jobs: Vec<pool::Job<Part>> = Vec::new();
        // The fragment every part of a job's result belongs to.
        let mut of: Vec<Vec<usize>> = Vec::new();
        let mut at = 0;
        while at < plains.len() {
            let (s, first) = (Arc::clone(&shared), at);
            if plains[at].bytes.len() >= JOB && self.integrity.is_some() {
                let t = Arc::clone(&shared);
                jobs.push(Box::new(move || vec![(None, Some(t.0.mac(&t.1[first])))]));
                jobs.push(Box::new(move || vec![(Some(s.0.block(&s.1[first])), None)]));
                of.extend([vec![at], vec![at]]);
                at += 1;
                continue;
            }
            let mut bytes = 0;
            while at < plains.len() && bytes < JOB {
                bytes += plains[at].bytes.len();
                at += 1;
            }
            let end = at;
            jobs.push(Box::new(move || {
                s.1[first..end].iter().map(|p| (Some(s.0.block(p)), Some(s.0.mac(p)))).collect()
            }));
            of.push((first..end).collect());
        }

        let mut blocks: Vec<Option<Block>> = Vec::new();
        blocks.resize_with(plains.len(), || None);
        let mut macs = vec![HOLE_MAC; plains.len()];
        for (part, frags) in pool::run(jobs)?.into_iter().zip(of) {
            for ((block, mac), i) in part.into_iter().zip(frags) {
                if let Some(block) = block {
                    blocks[i] = Some(block?);
                }
                if let Some(mac) = mac {
                    macs[i] = mac;
                }
            }
        }
        // A job drops its share before its result is sent.
        let (_, plains) = Arc::into_inner(shared).expect("every job is done");
        Ok(plains
            .into_iter()
            .zip(blocks)
            .zip(macs)
            .map(|((p, block), mac)| done(p, block.expect("every fragment has a job that seals it"), mac))
            .collect())
    }
}

impl Engine {
    /// The sealer for content fragments of `2^exp` bytes of the unit `uuid`,
    /// under the write suite of `suite`.
    pub(super) fn sealer(&self, uuid: Uuid, suite: CipherSuiteId, exp: u8) -> Result<Sealer> {
        let full = if self.header.pad_blocks { 1usize << exp } else { 0 };
        let mut s = Sealer::without_mac(uuid, suite, &self.root_key, self.header.key_epoch, full)?;
        s.integrity = Some(self.integrity_key()?);
        Ok(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CipherRegistry, CIPHER_AES256_GCM, CIPHER_NONE, CIPHER_XTS_AES256};

    /// Every fragment gets its own block, tag and MAC, whatever the sizes
    /// make of the jobs.
    #[test]
    fn sealed_fragments_open_and_carry_their_mac() {
        let (root, k_int, uuid) = ([3u8; 32], [4u8; 32], [5u8; 16]);
        let sizes = [0usize, 1, 15, 16, 17, 4096, 70_000, JOB - 1, JOB, JOB + 5, 3 * JOB, 10, 4096, 4096];
        for suite in [CIPHER_NONE, CIPHER_XTS_AES256, CIPHER_AES256_GCM] {
            for min_len in [0, 8192] {
                for take in [1, 3, sizes.len()] {
                    let mut s = Sealer::without_mac(uuid, suite, &root, 7, min_len).unwrap();
                    s.integrity = Some(k_int);
                    let plain = |i: usize| -> Vec<u8> { (0..sizes[i]).map(|b| (b * 7 + i) as u8).collect() };
                    let plains = (0..take).map(|i| Plain { frag: i, version: 100 + i as u64, bytes: plain(i) }).collect();
                    let sealed = s.seal(plains).unwrap();
                    assert_eq!(sealed.len(), take);
                    let cipher = CipherRegistry::get(s.suite).unwrap();
                    for (i, f) in sealed.into_iter().enumerate() {
                        assert_eq!((f.frag, f.version, &f.bytes), (i, 100 + i as u64, &plain(i)));
                        assert_eq!(f.tag.len(), cipher.detached_tag_len());
                        assert_eq!(f.mac, frag_mac(&k_int, &uuid, 0, i as u32, f.version, &plain(i)));
                        let mut buf = f.block;
                        tag::attach(&mut buf, &f.tag);
                        let ctx = BlockCtx { uuid, frag: i as u32, version: f.version, key_epoch: 7 };
                        let opened = cipher.open(&root, &ctx, &buf).unwrap();
                        let mut want = plain(i);
                        want.resize(sizes[i].max(min_len).max(cipher.min_plaintext_len()), 0);
                        assert_eq!(opened, want, "suite {suite}, fragment {i}");
                    }
                }
            }
        }
    }
}
