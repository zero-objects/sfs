#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_saas::wire::*;

fuzz_target!(|data: &[u8]| {
    let _ = parse_blobs(data);
    let _ = parse_uuids(data);
    let _ = parse_units(data);
    let _ = parse_register(data);
    let _ = parse_salt_verifier(data);
    let _ = parse_credential_update(data);
    let _ = parse_step1(data);
    let _ = parse_step1_resp(data);
    let _ = parse_step2(data);
    let _ = parse_step2_resp(data);
    let _ = parse_ranked_caps(data);
    let _ = parse_put_caps(data);
    let _ = parse_caps_list(data);
    let _ = parse_block_puts(data);
    let _ = parse_block_keys(data);
    let _ = parse_refusal(data);
});
