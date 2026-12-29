//! Container-level structures: the on-disk layout, superblock, and cluster management.

pub mod alloc;
pub mod backend;
pub mod claim;
pub mod defrag;
pub mod header;
pub mod segment;
