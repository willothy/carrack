//! Metadata in an embedded Turso database.
//!
//! One connection serializes writes; a few more serve reads. Durability
//! beyond the local disk comes from [`replicate`], which ships consistent
//! snapshots to the bucket and restores them on an empty disk.

pub mod replicate;
mod rows;
mod store;

pub use store::TursoMeta;
