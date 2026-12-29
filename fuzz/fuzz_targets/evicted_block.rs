#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_core::unit::AltSuites;
use sfs_core::version::store::EvictedBlock;

fuzz_target!(|data: &[u8]| {
    let alt = AltSuites { content: 4, meta: 0 };
    let _ = EvictedBlock::decode(data, data.len(), alt);
});
