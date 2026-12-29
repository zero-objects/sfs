#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_core::alt;
use sfs_core::container::header::SignMode;

fuzz_target!(|data: &[u8]| {
    let _ = alt::record::decode(data);
    let _ = alt::record::parse_payload(data);
    let _ = alt::writerset::open(data);
    let _ = alt::writerset::parse(data);
    let _ = alt::projection::open_unencrypted(data);
    for mode in [SignMode::Unsigned, SignMode::Signed] {
        let _ = alt::projection::parse(data, mode);
        let _ = alt::projection::parse_head(data, mode);
    }
    let _ = alt::key::open_ring(data, &[7; 32], 1);
});
