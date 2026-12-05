//! Metadata in an embedded Turso database.
//!
//! One connection serializes writes; a few more serve reads. The database is
//! a local file, so it needs a persistent volume, unless it is synced to a
//! remote Turso database ([`TursoSync`]) or logged to object storage
//! ([`BucketLog`]); either way every write reaches the remote before it
//! returns, and an empty disk is refilled from it on startup.

mod log;
mod rows;
mod store;

pub use log::BucketLog;
pub use store::{AuthToken, TursoMeta, TursoSync};
