#![no_main]
use libfuzzer_sys::fuzz_target;
use sfs_core::commit::CommitRecord;

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = CommitRecord::decode(data) {
        assert_eq!(CommitRecord::decode(&record.encode()).unwrap(), record);
    }
});
