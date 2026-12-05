//! Configuration for the Carrack binaries: settings layered from flags,
//! environment variables, and a TOML file; secret settings that may name a
//! file or variable and reload when their file changes; and the encryption
//! keyring, with data keys wrapped by a KMS.

pub mod file;
pub mod keyring;
pub mod kms;
pub mod secret;

pub use file::{Layout, Loaded, Origin, Section};
pub use secret::{Secret, SecretRef};
