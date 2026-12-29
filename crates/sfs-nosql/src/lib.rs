//! sfs-nosql — NoSQL (KV / document) surface over the sfs engine (D-23 Annex A).
//!
//! This crate is a **projection**: it stores records as ordinary sfs units
//! (tagged with a [`DbHead`](sfs_core::unit::DbHead) via the engine's `db`
//! field) and builds the document/KV semantics — typed values, records, a `Db`
//! API, secondary indexes, and queries — entirely on top of the existing
//! engine primitives (streams, trie/keyspace, MVCC, commit).  The core engine
//! stays surface-agnostic; all it knows of this one is the optional `db`
//! head.
//!
//! - [`value`]: typed value model + `type:value` codec.
//! - [`record`]: `Record { store, pk, props }` ⇄ unit content.
//! - [`db`]: `put`/`get`/`patch`/`delete` over the engine, and atomic changesets.
//! - [`index`]: secondary `(store, property, value) -> pk` index.
//! - [`query`]: equality + range queries.
#![forbid(unsafe_code)]

pub mod db;
pub mod index;
pub mod query;
pub mod record;
pub mod value;

pub use db::{Db, DbError};
pub use query::Query;
pub use record::{Record, RecordError};
pub use value::{Value, ValueError};
