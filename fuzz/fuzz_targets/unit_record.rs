#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_core::unit::{parse_signed_part, parse_signing_payload_v14, AltSuites, UnitRecord};

fuzz_target!(|data: &[u8]| {
    let alt = AltSuites { content: 4, meta: 0 };
    let _ = UnitRecord::decode(data, alt);
    let _ = parse_signing_payload_v14(data);
    let _ = parse_signed_part(data, Some([7; 64]));
});
