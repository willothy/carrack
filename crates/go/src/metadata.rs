//! What a version's metadata holds: everything the proxy protocol serves
//! besides the zip, and what go.sum records for it.

use carrack_core::Digest;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::gomod::{self, Retraction};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Metadata {
    /// The `.info` document: `Version` and `Time`, and for cached versions
    /// whatever else the upstream sent (`Origin`).
    pub info: Value,
    /// The `.mod` file, a blob the version references.
    pub go_mod: Digest,
    /// The zip's `h1:` hash, as go.sum records it.
    pub hash: String,
    /// The go.mod file's `h1:` hash (`<version>/go.mod` in go.sum).
    pub go_mod_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go: Option<String>,
    /// The module directive's `// Deprecated:` notice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<String>,
    /// The versions this version's go.mod retracts. The go command applies
    /// the retractions of the latest version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retract: Vec<Retraction>,
}

impl Metadata {
    pub fn new(info: Value, go_mod: &[u8], go_mod_digest: Digest, hash: String) -> Self {
        let parsed = gomod::parse(&String::from_utf8_lossy(go_mod));
        Self {
            info,
            go_mod: go_mod_digest,
            hash,
            go_mod_hash: crate::modzip::hash_go_mod(go_mod),
            go: parsed.go,
            deprecated: parsed.deprecated,
            retract: parsed.retract,
        }
    }

    pub fn of(version: &carrack_core::model::Version) -> Option<Self> {
        serde_json::from_value(version.metadata.clone()).ok()
    }
}
