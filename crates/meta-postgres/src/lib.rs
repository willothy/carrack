//! Metadata in Postgres, for deployments that run several Carrack replicas.
//!
//! Every replica connects to the same database. Writes run in transactions at
//! the default isolation (read committed); row locks from upserts serialize
//! writers on one package, and the `audit_chains` row lock serializes
//! appends to each audit chain, so the hash chain stays linear however many
//! replicas write at once.

#[macro_use]
mod rows;
mod store;

pub use store::PostgresMeta;
