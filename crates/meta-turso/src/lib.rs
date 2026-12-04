//! Metadata in an embedded Turso database.
//!
//! One connection serializes writes; a few more serve reads. The database is
//! a local file, so it needs a persistent volume, unless it is synced to a
//! remote Turso database ([`TursoSync`]), which every write is pushed to
//! before it returns and which refills an empty disk on startup.

mod rows;
mod store;

pub use store::{TursoMeta, TursoSync};
