//! Metadata in an embedded Turso database.
//!
//! One connection serializes writes; a few more serve reads. The database is
//! a local file, so it needs a persistent volume.

mod rows;
mod store;

pub use store::TursoMeta;
