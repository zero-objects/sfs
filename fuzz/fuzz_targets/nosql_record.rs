#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_nosql::record::parse_slotted_dir;
use sfs_nosql::{value::Value, Record};

fuzz_target!(|data: &[u8]| {
    let _ = Record::decode_content("fuzz", [0; 16], data);
    let _ = parse_slotted_dir(data);
    let _ = Value::decode(data, 0);
});
