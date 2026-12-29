//! Version subsystem: on-disk format versioning, migration helpers, and compatibility guards.

pub(crate) mod changes;
pub mod projection;
pub mod store;
pub mod vector;
pub mod writerset;

pub use writerset::WriterSet;
