#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_sync::ring::{decode_entries_response, decode_entry, decode_gap_response, entry_header};

fuzz_target!(|data: &[u8]| {
    let _ = entry_header(data);
    let _ = decode_entry(data);
    let _ = decode_entries_response(data);
    let _ = decode_gap_response(data);
});
