//! Signature policies for OCI registries: which signatures a manifest needs
//! before it is served, and the cached verdicts that keep the check off the
//! pull path. Verification itself lives in `carrack-oci`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Digest, Error, Result};

/// A registry's signature policy. A registry without one serves everything.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignaturePolicy {
    pub mode: SignatureMode,
    /// Only repositories whose names match this glob (`*` matches anything)
    /// need signatures. Defaults to every repository.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repositories: Option<String>,
    /// Public keys (cosign key pairs) whose signatures are trusted. Several
    /// keys let a new key take over before the old one is removed.
    #[serde(default)]
    pub keys: Vec<TrustedKey>,
    /// Keyless signers: Fulcio certificates for these identities, logged in
    /// a transparency log the trusted root names.
    #[serde(default)]
    pub identities: Vec<TrustedIdentity>,
    /// A Sigstore `trusted_root.json` for keyless signatures, replacing the
    /// server's (a private Sigstore deployment).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_root: Option<Value>,
    /// Set by the server on every save. Verdicts are cached per revision, so
    /// changing the policy re-evaluates every manifest.
    #[serde(default)]
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureMode {
    /// Manifests without a trusted signature are refused.
    Enforce,
    /// Everything is served; violations are recorded.
    Audit,
}

impl SignatureMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Audit => "audit",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    pub name: String,
    /// A PEM `PUBLIC KEY` (ECDSA P-256 or P-384, RSA, or Ed25519), as
    /// `cosign generate-key-pair` writes to `cosign.pub`.
    pub pem: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedIdentity {
    /// The OIDC issuer the certificate names, such as
    /// `https://token.actions.githubusercontent.com`.
    pub issuer: String,
    /// The exact subject (an email or a workflow URI).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// A regular expression the whole subject must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_regex: Option<String>,
}

impl SignaturePolicy {
    /// Structural checks; `carrack-oci` also parses the keys, regexes, and
    /// trusted root.
    pub fn validate(&self) -> Result<()> {
        if self.keys.is_empty() && self.identities.is_empty() {
            return Err(Error::invalid("a signature policy needs at least one key or identity"));
        }
        if self.repositories.as_deref().is_some_and(str::is_empty) {
            return Err(Error::invalid("repositories must not be empty; leave it out to cover every repository"));
        }
        let mut names: Vec<&str> = self.keys.iter().map(|k| k.name.as_str()).collect();
        names.sort_unstable();
        if names.iter().any(|n| n.is_empty()) || names.windows(2).any(|w| w[0] == w[1]) {
            return Err(Error::invalid("every key needs a unique, non-empty name"));
        }
        for identity in &self.identities {
            if identity.issuer.is_empty() {
                return Err(Error::invalid("an identity needs an issuer"));
            }
            if identity.subject.is_some() == identity.subject_regex.is_some() {
                return Err(Error::invalid("an identity needs exactly one of subject and subject_regex"));
            }
        }
        Ok(())
    }

    /// Whether the policy covers the repository (package) `name`.
    pub fn covers(&self, name: &str) -> bool {
        self.repositories.as_deref().is_none_or(|glob| crate::auth::glob_match(glob, name))
    }
}

/// What checking a manifest against a policy found.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictStatus {
    /// A trusted signature covers the manifest or an index listing it.
    Signed,
    /// No signature was found.
    Unsigned,
    /// Signatures were found, but none verifies against the policy.
    Invalid,
    /// The manifest is itself a signature, attestation, or other referrer.
    Exempt,
}

impl VerdictStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Signed => "signed",
            Self::Unsigned => "unsigned",
            Self::Invalid => "invalid",
            Self::Exempt => "exempt",
        }
    }

    /// Whether a manifest with this verdict may be served under enforcement.
    pub fn allowed(self) -> bool {
        matches!(self, Self::Signed | Self::Exempt)
    }
}

impl std::str::FromStr for VerdictStatus {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "signed" => Ok(Self::Signed),
            "unsigned" => Ok(Self::Unsigned),
            "invalid" => Ok(Self::Invalid),
            "exempt" => Ok(Self::Exempt),
            other => Err(Error::Database(format!("unknown verdict status {other:?}"))),
        }
    }
}

/// The cached result of checking one manifest of a package against one
/// revision of its registry's policy.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignatureVerdict {
    pub registry_id: String,
    pub package_id: String,
    pub version_id: String,
    pub digest: Digest,
    /// The policy revision the verdict was reached under.
    pub revision: String,
    pub status: VerdictStatus,
    /// Which signature and trust matched, or why none did.
    pub details: Value,
    pub checked_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy(value: serde_json::Value) -> Result<SignaturePolicy> {
        let policy: SignaturePolicy = serde_json::from_value(value).map_err(Error::invalid)?;
        policy.validate().map(|()| policy)
    }

    #[test]
    fn validation() {
        let key = serde_json::json!({ "name": "ci", "pem": "-----BEGIN PUBLIC KEY-----" });
        assert!(policy(serde_json::json!({ "mode": "enforce", "keys": [key] })).is_ok());
        assert!(policy(serde_json::json!({ "mode": "enforce" })).is_err());
        assert!(policy(serde_json::json!({ "mode": "sometimes", "keys": [key] })).is_err());
        assert!(policy(serde_json::json!({ "mode": "audit", "keys": [key, key] })).is_err());
        let both = serde_json::json!({ "issuer": "https://x", "subject": "a", "subject_regex": "a" });
        assert!(policy(serde_json::json!({ "mode": "audit", "identities": [both] })).is_err());
        let neither = serde_json::json!({ "issuer": "https://x" });
        assert!(policy(serde_json::json!({ "mode": "audit", "identities": [neither] })).is_err());
        let scoped = policy(serde_json::json!({ "mode": "audit", "keys": [key], "repositories": "prod/*" })).unwrap();
        assert!(scoped.covers("prod/api") && !scoped.covers("dev/api"));
    }
}
