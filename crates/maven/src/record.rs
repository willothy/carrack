//! Recording a file into its version, for deploys and for pull-through
//! caches. Maven sends a version's files one request at a time, so the first
//! file publishes the version and later ones join it
//! (`MetaStore::update_version`, a compare-and-swap), each under a lease on
//! the artifact version so concurrent uploads do not lose each other's files.

use std::time::Duration;

use carrack_core::{
    Carrack,
    audit::AuditRecord,
    model::{
        Publish, RefKind, Registry, Version, VersionRef, VersionUpdate, is_maven_snapshot, maven_snapshot_base, new_id,
    },
};
use chrono::{TimeDelta, Utc};
use serde_json::{Value, json};

use crate::{
    MavenError, Result,
    files::{Files, StoredFile},
    metadata::dir_of,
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
    /// A file every deploy sends once (the POM, Gradle module metadata, the
    /// main artifact) rather than a classifier artifact or a signature.
    pub primary: bool,
    pub created_by: Option<String>,
    /// Builds the audit record for an action (`version.publish` or
    /// `file.publish`, or the `.cache` pair for caches) and its details.
    pub audit: &'a (dyn Fn(&str, Value) -> AuditRecord + Send + Sync),
    /// Audit actions: `publish` for deploys, `cache` for caches.
    pub verb: &'a str,
}

/// How long after a release's first file the token that deployed it may still
/// add the files a deploy sends once (POM, module, main artifact). Later, a
/// release only gains classifier artifacts and signatures.
fn deploy_window() -> TimeDelta {
    TimeDelta::minutes(10)
}

/// The lease one artifact version's uploads share: a release, or a
/// snapshot with all its builds, so the newest build is decided under it.
fn lease(registry: &Registry, package: &str, version: &str) -> String {
    format!("maven/{}/{package}@{}", registry.id, dir_of(version))
}

/// Whether a new snapshot version becomes its snapshot's newest, which the
/// snapshot's tag names: a build numbered above every other build, or a
/// non-unique snapshot without builds.
fn newest_build(version: &str, versions: &[Version]) -> bool {
    let snapshot = dir_of(version);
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

/// Runs `f` holding a lease, waiting up to ten seconds for it.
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

/// How many times a change made against metadata that moved meanwhile (a
/// lease that lapsed) is read and made again before giving up.
const ATTEMPTS: usize = 3;

/// Records `new.file` as `new.name` in its version. Releases are immutable:
/// a file whose name the release has with other content is a conflict, and
/// once its deploy is over a release only gains classifier artifacts and
/// signatures. A snapshot's file is replaced. The caller has written and
/// linked the blob.
pub async fn record(carrack: &Carrack, new: NewFile<'_>) -> Result<Recorded> {
    with_lease(carrack, lease(new.registry, new.package, new.version), async {
        for _ in 0..ATTEMPTS {
            if let Some(recorded) = attempt(carrack, &new).await? {
                return Ok(recorded);
            }
        }
        Err(MavenError::conflict(format!("{}@{} changed during the upload; retry", new.package, new.version)))
    })
    .await
}

/// One try at `record`; `None` when the version changed under it.
async fn attempt(carrack: &Carrack, new: &NewFile<'_>) -> Result<Option<Recorded>> {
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
            (true, None) => Some(dir_of(new.version)),
            (true, Some(package)) => {
                let versions = meta.list_versions(&package.id).await?;
                newest_build(new.version, &versions).then(|| dir_of(new.version))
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
        return Ok(published.created.then_some(Recorded::Published));
    };
    let release = !is_maven_snapshot(new.version);
    let mut files = Files::of(&version.metadata);
    let mut remove = Vec::new();
    let recorded = match files.files.get(new.name) {
        Some(old) if old.sha256 == new.file.sha256 => return Ok(Some(Recorded::Unchanged)),
        Some(_) if release => {
            return Err(MavenError::conflict(format!(
                "{}@{} is a release, and its {} cannot be replaced; deploy a new version",
                new.package, new.version, new.name
            )));
        }
        Some(old) => {
            let shared = files.files.iter().any(|(name, f)| name != new.name && f.sha256 == old.sha256);
            if !shared {
                // A client may be downloading the old file right now: its
                // link counts as fresh for the grace period once unreferenced.
                meta.touch_blob_links(&version.package_id, std::slice::from_ref(&old.digest())).await?;
                remove.push(VersionRef { kind: RefKind::Blob, digest: old.digest() });
            }
            Recorded::Replaced
        }
        None => {
            let deploying = version.created_by == new.created_by && Utc::now() - version.created_at < deploy_window();
            if release && new.verb == "publish" && new.primary && !deploying && !files.files.is_empty() {
                return Err(MavenError::conflict(format!(
                    "{}@{} is a published release: it can gain classifier artifacts (-sources, -javadoc, ...) and \
                     .asc signatures, but not {}; deploy a new version",
                    new.package, new.version, new.name
                )));
            }
            Recorded::Added
        }
    };
    files.files.insert(new.name.to_owned(), new.file.clone());
    let update = VersionUpdate {
        expected: version.metadata.clone(),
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
    let audit = (new.audit)(&format!("file.{}", new.verb), details);
    Ok(meta.update_version(&version.id, &update, &audit).await?.then_some(recorded))
}

/// Removes the file `name` from a version (its blob ref goes with it unless
/// another file of the version shares it), as a deploy whose checksum file
/// disagreed. Returns whether the version had it.
pub async fn remove(
    carrack: &Carrack,
    registry: &Registry,
    package: &str,
    version: &str,
    name: &str,
    audit: AuditRecord,
) -> Result<bool> {
    with_lease(carrack, lease(registry, package, version), async {
        let meta = &carrack.meta;
        for _ in 0..ATTEMPTS {
            let Some(found) = meta.package(&registry.id, package).await? else { return Ok(false) };
            let Some(stored) = meta.version(&found.id, version).await? else { return Ok(false) };
            let mut files = Files::of(&stored.metadata);
            let Some(old) = files.files.remove(name) else { return Ok(false) };
            let shared = files.files.values().any(|f| f.sha256 == old.sha256);
            let update = VersionUpdate {
                expected: stored.metadata.clone(),
                metadata: json!(files),
                size: files.size(),
                add: Vec::new(),
                remove: if shared {
                    Vec::new()
                } else {
                    vec![VersionRef { kind: RefKind::Blob, digest: old.digest() }]
                },
            };
            if meta.update_version(&stored.id, &update, &audit).await? {
                return Ok(true);
            }
        }
        Err(MavenError::conflict(format!("{package}@{version} changed while removing {name}; retry")))
    })
    .await
}
