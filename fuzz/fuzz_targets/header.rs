#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_core::container::header::{peek_container_salt_bytes, ContainerHeader};
use sfs_core::wal::decode_wal_record;

fuzz_target!(|data: &[u8]| {
    let _ = ContainerHeader::from_wire(data, None);
    let _ = ContainerHeader::from_wire(data, Some(&[7; 32]));
    let _ = peek_container_salt_bytes(data);
    let _ = decode_wal_record(data, 0);
});
