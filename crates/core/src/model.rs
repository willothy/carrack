use std::{fmt, str::FromStr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Digest, Error, Result, gc::Period};

pub fn new_id() -> String {
    ulid::Ulid::new().to_string().to_lowercase()
}

/// Slugs name orgs and registries in URLs: lowercase alphanumerics and inner dashes.
pub fn validate_slug(kind: &str, slug: &str) -> Result<()> {
    let bytes = slug.as_bytes();
    let valid = (1..=63).contains(&bytes.len())
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        && bytes.first() != Some(&b'-')
        && bytes.last() != Some(&b'-');
    if valid {
        Ok(())
    } else {
        Err(Error::invalid(format!("{kind} {slug:?} must be 1-63 lowercase letters, digits, or inner dashes")))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RegistryFormat {
    Oci,
    Npm,
    Cargo,
}

impl RegistryFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oci => "oci",
            Self::Npm => "npm",
            Self::Cargo => "cargo",
        }
    }
}

impl FromStr for RegistryFormat {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "oci" => Ok(Self::Oci),
            "npm" => Ok(Self::Npm),
            "cargo" => Ok(Self::Cargo),
            other => Err(Error::invalid(format!("unknown registry format {other:?}"))),
        }
    }
}

impl fmt::Display for RegistryFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Visibility {
    #[default]
    Private,
    Public,
}

impl Visibility {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Private => "private",
            Self::Public => "public",
        }
    }
}

impl FromStr for Visibility {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "private" => Ok(Self::Private),
            "public" => Ok(Self::Public),
            other => Err(Error::invalid(format!("unknown visibility {other:?}"))),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct Org {
    pub id: String,
    pub slug: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Registry {
    pub id: String,
    pub org_id: String,
    pub slug: String,
    pub format: RegistryFormat,
    pub visibility: Visibility,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    /// Set for a pull-through cache: the registry serves what its upstream
    /// has, caching it, and refuses publishes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<Upstream>,
}

/// The registry a pull-through cache fetches from: an OCI registry's base URL
/// (`https://registry-1.docker.io`), an npm registry
/// (`https://registry.npmjs.org`), or a cargo sparse index
/// (`https://index.crates.io`).
#[derive(Clone, Debug, Serialize)]
pub struct Upstream {
    pub url: String,
    pub username: Option<String>,
    /// The password or token, sealed with `GANTRY_ENCRYPTION_KEY` and bound
    /// to the registry id. Responses only say whether one is set.
    #[serde(rename = "has_password", serialize_with = "is_set")]
    pub password: Option<Vec<u8>>,
    /// How long tags, packuments, and index files are served from the cache
    /// before they are revalidated with the upstream.
    pub ttl: Period,
}

fn is_set<S: serde::Serializer>(value: &Option<Vec<u8>>, serializer: S) -> std::result::Result<S::Ok, S::Error> {
    serializer.serialize_bool(value.is_some())
}

#[derive(Clone, Debug, Serialize)]
pub struct Package {
    pub id: String,
    pub registry_id: String,
    pub name: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One published version of a package. `version` is the format's identifier
/// (a semver string for npm and cargo, the manifest digest for OCI), and
/// `metadata` holds the format-specific document the protocol layer needs.
#[derive(Clone, Debug, Serialize)]
pub struct Version {
    pub id: String,
    pub package_id: String,
    pub version: String,
    pub digest: Option<Digest>,
    pub size: i64,
    pub metadata: Value,
    pub yanked: bool,
    pub created_at: DateTime<Utc>,
    pub created_by: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Tag {
    pub name: String,
    pub version_id: String,
    pub version: String,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize)]
pub struct BlobLink {
    pub digest: Digest,
    pub size: i64,
    pub media_type: Option<String>,
}

/// An in-progress chunked upload. Parts live in object storage under the
/// upload id until the upload is finalized into a content-addressed blob.
#[derive(Clone, Debug)]
pub struct Upload {
    pub id: String,
    pub registry_id: String,
    pub package_name: String,
    pub size: i64,
    pub parts: i64,
    pub created_at: DateTime<Utc>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RefKind {
    /// Content the version is built from, such as an OCI layer or a tarball.
    Blob,
    /// Another version this one aggregates, such as an image index entry.
    Manifest,
    /// The version this one is attached to, such as a signature's image.
    Subject,
}

impl RefKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blob => "blob",
            Self::Manifest => "manifest",
            Self::Subject => "subject",
        }
    }
}

#[derive(Clone, Debug)]
pub struct VersionRef {
    pub kind: RefKind,
    pub digest: Digest,
}

/// A request to record a version, creating the package if it is new.
#[derive(Clone, Debug)]
pub struct Publish {
    pub registry_id: String,
    pub package_name: String,
    pub version: String,
    pub digest: Option<Digest>,
    pub size: i64,
    pub metadata: Value,
    pub refs: Vec<VersionRef>,
    pub tags: Vec<String>,
    pub created_by: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Published {
    pub package: Package,
    pub version: Version,
    /// False when an identical version already existed and only tags moved.
    pub created: bool,
}
