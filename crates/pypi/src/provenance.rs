//! Where PEP 740 attestations will be handled.
//!
//! twine (`--attestations`) and uv publish send an `attestations` form field
//! with the upload: a JSON array of attestation objects, each a Sigstore
//! bundle over the file's digest. PyPI verifies them against the project's
//! trusted publishers and serves them from its Integrity API, linked from
//! the simple index's `provenance` key (`data-provenance` in HTML).
//!
//! Carrack accepts the field and stores nothing yet. Implementing PEP 740
//! here means: verify each bundle against the registry's trust policies
//! (the identities `POST /auth/oidc/exchange` already accepts) with the
//! Sigstore verification `carrack-oci` has; store the provenance object as a
//! blob the version references; add `provenance` (a URL) to
//! [`crate::simple::File`]; and serve `/integrity/{project}/{version}/{filename}/provenance`.

use crate::{PypiError, Result};

/// Checks that an `attestations` field is a JSON array, then drops it: see
/// the module documentation.
pub fn accept(attestations: Option<&str>) -> Result<()> {
    let Some(attestations) = attestations else { return Ok(()) };
    match serde_json::from_str::<serde_json::Value>(attestations) {
        Ok(serde_json::Value::Array(_)) => {
            tracing::info!("ignoring PEP 740 attestations: Carrack does not verify or serve them yet");
            Ok(())
        }
        _ => Err(PypiError::invalid("the attestations field must be a JSON array (PEP 740)")),
    }
}
