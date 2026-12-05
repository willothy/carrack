//! Recording a file into its version, for deploys and for pull-through
//! caches. Maven sends a version's files one request at a time, so the first
//! file publishes the version and later ones join it
//! (`MetaStore::update_version`), each under a lease on the version so
//! concurrent uploads do not lose each other's files.

use std::time::Duration;

use carrack_core::{
    Carrack,
    audit::AuditRecord,
    model::{
        Publish, RefKind, Registry, Version, VersionRef, VersionUpdate, is_maven_snapshot, maven_snapshot_base, new_id,
    },
};
use chrono::TimeDelta;
use serde_json::{Value, json};

use crate::{
    MavenError, Result,
    files::{Files, StoredFile},
};

/// What recording a file did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded {
    /// The file published its version.
    Published,
    /// The file joined an existing version.
    Added,
    /// The file replaced a snapshot's file of the same name.
    Replaced,
    /// The version already had this file with this content.
    Unchanged,
}

/// The file to record and who records it.
pub struct NewFile<'a> {
    pub registry: &'a Registry,
    pub package: &'a str,
    pub version: &'a str,
    pub name: &'a str,
    pub file: StoredFile,
    pub created_by: Option<String>,
    /// Builds the audit record for an action (`version.publish` or
    /// `file.publish`, or the `.cache` pair for caches) and its details.
    pub audit: &'a (dyn Fn(&str, Value) -> AuditRecord + Send + Sync),
    /// Audit actions: `publish` for deploys, `cache` for caches.
    pub verb: &'a str,
}

fn snapshot_of(version: &str) -> String {
    maven_snapshot_base(version).unwrap_or_else(|| version.to_owned())
}

/// Whether a new snapshot version becomes its snapshot's newest, which the
/// snapshot's tag names: a build numbered above every other build, or a
/// non-unique snapshot without builds.
fn newest_build(version: &str, versions: &[Version]) -> bool {
    let snapshot = snapshot_of(version);
    let number = |v: &str| v.rsplit_once('-').and_then(|(_, n)| n.parse::<u64>().ok());
    let builds: Vec<u64> = versions
        .iter()
        .filter(|v| v.version != snapshot && maven_snapshot_base(&v.version).as_deref() == Some(snapshot.as_str()))
        .filter_map(|v| number(&v.version))
        .collect();
    match maven_snapshot_base(version) {
        Some(_) => number(version).is_some_and(|n| builds.iter().all(|b| *b < n)),
        None => builds.is_empty(),
    }
}

/// Runs `f` holding the lease on one version, waiting up to ten seconds for it.
async fn with_lease<T>(carrack: &Carrack, name: String, f: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    let holder = new_id();
    let mut waited = Duration::ZERO;
    while !carrack.meta.acquire_lease(&name, &holder, TimeDelta::seconds(60)).await? {
        if waited >= Duration::from_secs(10) {
            return Err(MavenError::conflict("another upload to this version is in progress; retry"));
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
        waited += Duration::from_millis(25);
    }
    let result = f.await;
    if let Err(err) = carrack.meta.release_lease(&name, &holder).await {
        tracing::warn!(lease = name, error = %err, "failed to release a lease");
    }
    result
}

/// Records `new.file` as `new.name` in its version. Releases are immutable:
/// a file whose name the release has with other content is a conflict, while
/// a snapshot's file is replaced. The caller has written and linked the blob.
pub async fn record(carrack: &Carrack, new: NewFile<'_>) -> Result<Recorded> {
    let lease = format!("maven/{}/{}@{}", new.registry.id, new.package, new.version);
    with_lease(carrack, lease, async {
        let meta = &carrack.meta;
        let package = meta.package(&new.registry.id, new.package).await?;
        let existing = match &package {
            Some(package) => meta.version(&package.id, new.version).await?,
            None => None,
        };
        let digest = new.file.digest();
        let Some(version) = existing else {
            let mut files = Files::default();
            files.files.insert(new.name.to_owned(), new.file.clone());
            let snapshot = match (is_maven_snapshot(new.version), &package) {
                (false, _) => None,
                (true, None) => Some(snapshot_of(new.version)),
                (true, Some(package)) => {
                    let versions = meta.list_versions(&package.id).await?;
                    newest_build(new.version, &versions).then(|| snapshot_of(new.version))
                }
            };
            let publish = Publish {
                registry_id: new.registry.id.clone(),
                package_name: new.package.to_owned(),
                version: new.version.to_owned(),
                digest: None,
                size: new.file.size,
                metadata: json!(files),
                refs: vec![VersionRef { kind: RefKind::Blob, digest }],
                tags: snapshot.iter().cloned().collect(),
                created_by: new.created_by.clone(),
            };
            let details = json!({ "file": new.name, "size": new.file.size, "tags": publish.tags });
            let audit = (new.audit)(&format!("version.{}", new.verb), details);
            let published = meta.publish(&publish, &audit).await?;
            if !published.created {
                return Err(MavenError::conflict(format!(
                    "{}@{} changed during the upload; retry",
                    new.package, new.version
                )));
            }
            return Ok(Recorded::Published);
        };
        let mut files = Files::of(&version.metadata);
        let mut remove = Vec::new();
        let recorded = match files.files.get(new.name) {
            Some(old) if old.sha256 == new.file.sha256 => return Ok(Recorded::Unchanged),
            Some(_) if !is_maven_snapshot(new.version) => {
                return Err(MavenError::conflict(format!(
                    "{}@{} is a release, and its {} cannot be replaced; deploy a new version",
                    new.package, new.version, new.name
                )));
            }
            Some(old) => {
                let shared = files.files.iter().any(|(name, f)| name != new.name && f.sha256 == old.sha256);
                if !shared {
                    remove.push(VersionRef { kind: RefKind::Blob, digest: old.digest() });
                }
                Recorded::Replaced
            }
            None => Recorded::Added,
        };
        files.files.insert(new.name.to_owned(), new.file.clone());
        let update = VersionUpdate {
            metadata: json!(files),
            size: files.size(),
            add: vec![VersionRef { kind: RefKind::Blob, digest: digest.clone() }],
            remove,
        };
        let details = json!({
            "file": new.name,
            "size": new.file.size,
            "sha256": new.file.sha256,
            "replaced": recorded == Recorded::Replaced,
        });
        meta.update_version(&version.id, &update, &(new.audit)(&format!("file.{}", new.verb), details)).await?;
        Ok(recorded)
    })
    .await
}
