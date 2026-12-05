//! Format-independent core of Gantry.
//!
//! Every registry format (OCI, npm, cargo) is a thin protocol layer over the
//! same model: an org owns registries, a registry holds packages of one format,
//! a package has versions and tags, and versions reference content-addressed
//! blobs in object storage. Authentication, authorization, and audit logging
//! live here so every format enforces them the same way.

pub mod audit;
pub mod auth;
pub mod blob;
pub mod client_ip;
pub mod digest;
pub mod encryption;
pub mod error;
pub mod format;
pub mod gc;
pub mod identity;
pub mod limits;
pub mod meta;
pub mod model;
pub mod scim;
pub mod search;
pub mod security;
pub mod service;
pub mod session_keys;
pub mod signing;
pub mod upstream;
pub mod webhook;

pub use digest::Digest;
pub use error::{Error, Result};
pub use gantry_outbound as outbound;
pub use service::{Ctx, Gantry};

// throwaway filter test
