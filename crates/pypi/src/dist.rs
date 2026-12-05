//! What Carrack stores for each file: one file is one version, keyed by its
//! filename, whose metadata is a [`Dist`].

use carrack_core::{
    Digest, Result,
    meta::MetaStore,
    model::{Package, Version},
};
use serde::{Deserialize, Serialize};

use crate::pep440;

/// The metadata of a version: the file and the release it belongs to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Dist {
    /// The project name as uploaded; the package is named by its normalized form.
    pub name: String,
    /// The release, as the upload named it.
    pub version: String,
    pub filename: String,
    /// `bdist_wheel` or `sdist`.
    pub packagetype: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requires_python: Option<String>,
    /// The file's SHA-256, also the version's digest.
    pub sha256: String,
    /// The SHA-256 of the wheel's METADATA (PEP 658), a blob the version
    /// references; for a pull-through cache, the upstream's hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_metadata: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Why the release was yanked (PEP 592), while it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub yanked_reason: Option<String>,
}

impl Dist {
    pub fn of(version: &Version) -> Option<Self> {
        serde_json::from_value(version.metadata.clone()).ok()
    }

    pub fn release(&self) -> Option<pep440::Version> {
        pep440::Version::parse(&self.version)
    }
}

/// The versions (files) of a package that belong to `release`, oldest first.
pub async fn release_files(
    meta: &dyn MetaStore,
    package: &Package,
    release: &pep440::Version,
) -> Result<Vec<(Version, Dist)>> {
    let mut files: Vec<(Version, Dist)> = meta
        .list_versions(&package.id)
        .await?
        .into_iter()
        .filter_map(|version| Dist::of(&version).map(|dist| (version, dist)))
        .filter(|(_, dist)| dist.release().is_some_and(|r| &r == release))
        .collect();
    files.sort_by(|(a, _), (b, _)| a.created_at.cmp(&b.created_at).then_with(|| a.id.cmp(&b.id)));
    Ok(files)
}

/// The digest of the release's oldest file, which a new file of the release
/// names as its `subject`, so retention keeps or deletes a release whole
/// and `keep_latest` counts releases rather than files.
pub async fn release_root(
    meta: &dyn MetaStore,
    package: Option<&Package>,
    release: &pep440::Version,
) -> Result<Option<Digest>> {
    let Some(package) = package else { return Ok(None) };
    Ok(release_files(meta, package, release).await?.into_iter().find_map(|(version, _)| version.digest))
}
