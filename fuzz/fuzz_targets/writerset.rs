#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_core::version::projection::RecordProjection;
use sfs_core::version::vector::VersionVector;
use sfs_core::version::writerset::WriterSet;

fuzz_target!(|data: &[u8]| {
    let _ = WriterSet::open(data);
    let _ = RecordProjection::decode(data);
    let _ = VersionVector::from_bytes(data);
});
