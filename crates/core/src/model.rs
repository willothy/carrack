use std::{
    collections::{HashMap, HashSet},
    fmt,
    str::FromStr,
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Digest, Error, Result, gc::Period};

pub fn new_id() -> String {
    ulid::Ulid::new().to_string().to_lowercase()
}

/// Org slugs the dashboard uses as its own top-level paths (`/orgs`,
/// `/sign-in`, ...), so no org can take them.
pub const RESERVED_ORG_SLUGS: &[&str] =
    &["admin", "api", "auth", "cloud", "carrack", "new", "orgs", "self-host", "settings", "sign-in", "sso", "www"];

/// Slugs name orgs and registries in URLs: lowercase alphanumerics and inner
/// dashes. Orgs may not take a reserved slug.
pub fn validate_slug(kind: &str, slug: &str) -> Result<()> {
    if kind == "org" && RESERVED_ORG_SLUGS.contains(&slug) {
        return Err(Error::invalid(format!("org {slug:?} is reserved")));
    }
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
    Pypi,
    Maven,
    Go,
    #[serde(rename = "luarocks")]
    LuaRocks,
}

impl RegistryFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oci => "oci",
            Self::Npm => "npm",
            Self::Cargo => "cargo",
            Self::Pypi => "pypi",
            Self::Maven => "maven",
            Self::Go => "go",
            Self::LuaRocks => "luarocks",
        }
    }

    /// Whether deleting `version` from a hosted registry of this format
    /// keeps its number from being published again: every npm, cargo, Go,
    /// and LuaRocks version (and PyPI filename), and Maven releases (snapshots
    /// are mutable by design).
    pub fn tombstones(self, version: &str) -> bool {
        match self {
            Self::Npm | Self::Cargo | Self::Pypi | Self::Go | Self::LuaRocks => true,
            Self::Maven => !is_maven_snapshot(version),
            Self::Oci => false,
        }
    }
}

/// Whether a Maven version is a snapshot: `1.0-SNAPSHOT`, or one build of
/// it, `1.0-20261205.123456-1` (Maven's own test for either).
pub fn is_maven_snapshot(version: &str) -> bool {
    version.ends_with("-SNAPSHOT") || maven_snapshot_base(version).is_some()
}

/// The snapshot a timestamped Maven build belongs to:
/// `1.0-20261205.123456-1` is a build of `1.0-SNAPSHOT`.
pub fn maven_snapshot_base(version: &str) -> Option<String> {
    let (rest, build) = version.rsplit_once('-')?;
    let (base, timestamp) = rest.rsplit_once('-')?;
    let (date, time) = timestamp.split_once('.')?;
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    let valid = digits(date, 8) && digits(time, 6) && !build.is_empty() && build.bytes().all(|b| b.is_ascii_digit());
    valid.then(|| format!("{base}-SNAPSHOT"))
}

impl FromStr for RegistryFormat {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "oci" => Ok(Self::Oci),
            "npm" => Ok(Self::Npm),
            "cargo" => Ok(Self::Cargo),
            "pypi" => Ok(Self::Pypi),
            "maven" => Ok(Self::Maven),
            "go" => Ok(Self::Go),
            "luarocks" => Ok(Self::LuaRocks),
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
/// (`https://registry.npmjs.org`), a cargo sparse index
/// (`https://index.crates.io`), a Python simple index
/// (`https://pypi.org/simple`), or a Go module proxy (`https://proxy.golang.org`).
#[derive(Clone, Debug, Serialize)]
pub struct Upstream {
    pub url: String,
    pub username: Option<String>,
    /// The password or token, sealed with `CARRACK_ENCRYPTION_KEY` and bound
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

/// A deleted version number of a hosted npm, cargo, or Go registry (a filename for
/// PyPI, a release for Maven; see [`RegistryFormat::tombstones`]), which may
/// never be published again, kept by registry and package name so it outlives the
/// package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct VersionTombstone {
    pub version: String,
    pub deleted_at: DateTime<Utc>,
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

/// One reference of a version with what is stored for it: the blob's size
/// when it has a row, and the media type the package linked it with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionBlob {
    pub version_id: String,
    pub kind: RefKind,
    pub digest: Digest,
    pub size: Option<i64>,
    pub media_type: Option<String>,
}

/// The bytes each version of a package takes in storage, by version id: its
/// own artifact, the blobs it references, and the versions it aggregates (an
/// image index's manifests, recursively), counting each digest once. A
/// referrer's subject is not part of it. A version without a digest of its own
/// (a Maven version, whose files are its references) is its references; its
/// `size`, their sum, is not counted again.
pub fn total_sizes(versions: &[Version], refs: &[VersionBlob]) -> HashMap<String, i64> {
    let by_digest: HashMap<&str, &Version> =
        versions.iter().filter_map(|v| v.digest.as_ref().map(|d| (d.as_str(), v))).collect();
    let mut refs_of: HashMap<&str, Vec<&VersionBlob>> = HashMap::new();
    for r in refs {
        refs_of.entry(r.version_id.as_str()).or_default().push(r);
    }
    let mut totals = HashMap::new();
    for version in versions {
        let mut sizes: HashMap<&str, i64> = HashMap::new();
        let mut seen = HashSet::new();
        let mut stack = vec![version];
        let mut undigested = 0;
        while let Some(v) = stack.pop() {
            if !seen.insert(v.id.as_str()) {
                continue;
            }
            match &v.digest {
                Some(digest) => {
                    sizes.insert(digest.as_str(), v.size);
                }
                None if refs_of.contains_key(v.id.as_str()) => {}
                None => undigested += v.size,
            }
            for r in refs_of.get(v.id.as_str()).into_iter().flatten() {
                match (r.kind, by_digest.get(r.digest.as_str())) {
                    (RefKind::Manifest, Some(child)) => stack.push(child),
                    (RefKind::Subject, _) => {}
                    _ => {
                        sizes.entry(r.digest.as_str()).or_insert(r.size.unwrap_or(0));
                    }
                }
            }
        }
        totals.insert(version.id.clone(), undigested + sizes.values().sum::<i64>());
    }
    totals
}

#[derive(Clone, Debug)]
pub struct VersionRef {
    pub kind: RefKind,
    pub digest: Digest,
}

/// A change to the files of a version whose format publishes them one at a
/// time (Maven): the metadata it is made against, its new metadata and size,
/// and the references it gains and loses. See `MetaStore::update_version`.
#[derive(Clone, Debug)]
pub struct VersionUpdate {
    /// The version's metadata as the caller read it; the update applies only
    /// while it is still that.
    pub expected: Value,
    pub metadata: Value,
    pub size: i64,
    pub add: Vec<VersionRef>,
    pub remove: Vec<VersionRef>,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn orgs_cannot_take_reserved_slugs() {
        for slug in [
            "orgs",
            "self-host",
            "sign-in",
            "sso",
            "cloud",
            "api",
            "auth",
            "admin",
            "settings",
            "new",
            "www",
            "carrack",
        ] {
            assert!(validate_slug("org", slug).is_err(), "{slug}");
            assert!(validate_slug("registry", slug).is_ok(), "{slug} is only reserved for orgs");
        }
        assert!(validate_slug("org", "acme").is_ok());
        assert!(validate_slug("org", "-acme").is_err());
    }

    fn version(id: &str, digest: &[u8], size: i64) -> Version {
        Version {
            id: id.into(),
            package_id: "p".into(),
            version: id.into(),
            digest: Some(Digest::sha256(digest)),
            size,
            metadata: Value::Null,
            yanked: false,
            created_at: Utc::now(),
            created_by: None,
        }
    }

    fn blob(version_id: &str, kind: RefKind, digest: &[u8], size: Option<i64>) -> VersionBlob {
        VersionBlob { version_id: version_id.into(), kind, digest: Digest::sha256(digest), size, media_type: None }
    }

    #[test]
    fn total_sizes_count_each_digest_once() {
        let versions = [
            version("amd64", b"amd64", 10),
            version("arm64", b"arm64", 20),
            version("index", b"index", 5),
            version("sig", b"sig", 3),
        ];
        let refs = [
            blob("amd64", RefKind::Blob, b"config-a", Some(100)),
            blob("amd64", RefKind::Blob, b"base", Some(1000)),
            blob("arm64", RefKind::Blob, b"config-b", Some(200)),
            blob("arm64", RefKind::Blob, b"base", Some(1000)),
            blob("arm64", RefKind::Blob, b"missing", None),
            blob("index", RefKind::Manifest, b"amd64", Some(10)),
            blob("index", RefKind::Manifest, b"arm64", Some(20)),
            blob("index", RefKind::Manifest, b"gone", Some(7)),
            blob("sig", RefKind::Subject, b"index", Some(5)),
            blob("sig", RefKind::Blob, b"sig-layer", Some(30)),
        ];
        let totals = total_sizes(&versions, &refs);
        assert_eq!(totals["amd64"], 10 + 100 + 1000);
        assert_eq!(totals["arm64"], 20 + 200 + 1000);
        assert_eq!(totals["index"], 5 + 10 + 100 + 20 + 200 + 1000 + 7);
        assert_eq!(totals["sig"], 3 + 30);
    }

    #[test]
    fn undigested_versions_are_their_references() {
        let mut files = version("files", b"", 300);
        files.digest = None;
        let mut empty = version("empty", b"", 9);
        empty.digest = None;
        let refs = [blob("files", RefKind::Blob, b"jar", Some(200)), blob("files", RefKind::Blob, b"pom", Some(100))];
        let totals = total_sizes(&[files, empty], &refs);
        assert_eq!(totals["files"], 300);
        assert_eq!(totals["empty"], 9);
    }

    #[test]
    fn maven_snapshots_and_tombstones() {
        assert_eq!(maven_snapshot_base("1.0-20261205.123456-1").as_deref(), Some("1.0-SNAPSHOT"));
        assert_eq!(maven_snapshot_base("2.1-rc-1-20261205.123456-17").as_deref(), Some("2.1-rc-1-SNAPSHOT"));
        for release in ["1.0", "1.0-1", "1.0-2026120.123456-1", "1.0-20261205.123456-", "1.0-20261205-123456-1"] {
            assert_eq!(maven_snapshot_base(release), None, "{release}");
            assert!(RegistryFormat::Maven.tombstones(release), "{release}");
        }
        for snapshot in ["1.0-SNAPSHOT", "1.0-20261205.123456-1"] {
            assert!(is_maven_snapshot(snapshot));
            assert!(!RegistryFormat::Maven.tombstones(snapshot), "{snapshot}");
        }
        assert!(RegistryFormat::Npm.tombstones("1.0.0-SNAPSHOT"));
        assert!(!RegistryFormat::Oci.tombstones("sha256:ab"));
    }
}
