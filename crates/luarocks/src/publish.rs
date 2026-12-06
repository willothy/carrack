//! Recording rockspecs, rocks, and signatures. A version is one rockspec
//! revision (`1.0-1`): its digest is the rockspec, and every rock and
//! signature uploaded for it later is a ref and an entry in its metadata's
//! `files`, keyed by architecture (`rockspec`, `src`, `linux-x86_64`, and
//! `.asc` for signatures). Files are immutable once uploaded.

use std::{collections::BTreeMap, sync::Arc};

use bytes::Bytes;
use carrack_core::{
    Carrack, Digest, Error,
    audit::AuditRecord,
    digest::Algorithm,
    model::{BlobLink, Publish, RefKind, Registry, Version, VersionRef, VersionUpdate},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    LuaRocksError, Result,
    names::{RockFile, file_name},
    rockspec::Rockspec,
    vers,
};

/// The largest rock Carrack takes; binary rocks carry compiled libraries.
pub const MAX_ROCK: usize = 64 * 1024 * 1024;
/// The largest signature (`.asc`) Carrack takes.
pub const MAX_SIGNATURE: usize = 64 * 1024;
/// How often an upload rereads a version that changed under it.
const SWAP_ATTEMPTS: usize = 20;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredFile {
    pub digest: Digest,
    pub size: i64,
}

/// A version's metadata: what its rockspec says, and its files.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VersionMeta {
    pub package: String,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    pub files: BTreeMap<String, StoredFile>,
}

impl VersionMeta {
    pub fn of(version: &Version) -> Option<Self> {
        serde_json::from_value(version.metadata.clone()).ok()
    }

    /// The architectures a manifest lists: the rockspec first, then rocks.
    pub fn arches(&self) -> Vec<String> {
        let mut arches: Vec<String> = self.files.keys().filter(|k| !k.ends_with(".asc")).cloned().collect();
        arches.sort_by_key(|a| (a != "rockspec", a.clone()));
        arches
    }
}

pub fn media_type(key: &str) -> &'static str {
    match key {
        "rockspec" => "text/x-rockspec",
        key if key.ends_with(".asc") => "application/pgp-signature",
        _ => "application/zip",
    }
}

/// Who a write is recorded as: audit events and the version's publisher.
pub struct Writer<'a> {
    pub audit: &'a (dyn Fn(&RockFile, Value) -> AuditRecord + Send + Sync),
    pub created_by: Option<String>,
}

/// Records a rockspec as a new version. Uploading the same rockspec again
/// changes nothing; different content under a published (or deleted)
/// version is refused, as revisions exist so versions never change.
pub async fn rockspec(
    carrack: &Arc<Carrack>,
    registry: &Registry,
    text: Bytes,
    spec: &Rockspec,
    writer: &Writer<'_>,
) -> Result<(Version, bool)> {
    let (name, number) = (spec.name(), spec.version());
    let digest = Digest::sha256(&text);
    let meta = &carrack.meta;
    let hosted = registry.upstream.is_none();
    if let Some(package) = meta.package(&registry.id, &name).await? {
        if let Some(existing) = meta.version(&package.id, &number).await? {
            if existing.digest.as_ref() == Some(&digest) {
                return Ok((existing, false));
            }
            return Err(republish(&name, &number));
        }
        // A cache keeps whatever its upstream publishes.
        if hosted
            && let Some(other) =
                meta.list_versions(&package.id).await?.into_iter().find(|v| vers::same(&v.version, &number))
        {
            return Err(LuaRocksError::conflict(format!(
                "{name} {number} is the same version to luarocks as the existing {}; upload a new revision instead",
                other.version
            )));
        }
    }
    if hosted
        && let Some(deleted) =
            meta.version_tombstones(&registry.id, &name).await?.into_iter().find(|t| vers::same(&t.version, &number))
    {
        return Err(LuaRocksError::conflict(format!(
            "{name} {} was deleted on {}; a deleted version cannot be uploaded again (nor one luarocks cannot tell \
             from it), so upload a new revision instead",
            deleted.version,
            deleted.deleted_at.format("%Y-%m-%dT%H:%M:%SZ")
        )));
    }
    let size = text.len() as i64;
    carrack.blobs.put_bytes(text, Algorithm::Sha256).await?;
    let link = BlobLink { digest: digest.clone(), size, media_type: Some(media_type("rockspec").to_owned()) };
    carrack.link_blob(registry, &name, &link).await?;
    let file = RockFile { name: name.clone(), version: number.clone(), key: "rockspec".to_owned() };
    let metadata = VersionMeta {
        package: spec.package.clone(),
        dependencies: spec.dependencies.clone(),
        summary: spec.summary.clone(),
        homepage: spec.homepage.clone(),
        license: spec.license.clone(),
        files: BTreeMap::from([("rockspec".to_owned(), StoredFile { digest: digest.clone(), size })]),
    };
    let publish = Publish {
        registry_id: registry.id.clone(),
        package_name: name.clone(),
        version: number.clone(),
        digest: Some(digest),
        size,
        metadata: json!(metadata),
        refs: Vec::new(),
        tags: Vec::new(),
        created_by: writer.created_by.clone(),
    };
    let published = match meta.publish(&publish, &(writer.audit)(&file, json!({ "size": size }))).await {
        Err(Error::Conflict(_)) => return Err(republish(&name, &number)),
        published => published?,
    };
    Ok((published.version, published.created))
}

fn republish(name: &str, number: &str) -> LuaRocksError {
    LuaRocksError::conflict(format!(
        "{name} {number} already exists with a different rockspec; published versions cannot be replaced, so \
         increment the revision (the number after the last `-`)"
    ))
}

/// Adds a rock or signature to a version. The same file again changes
/// nothing; a different file under the same name is refused. Returns
/// whether it was added. Concurrent uploads to one version each
/// compare-and-swap the metadata they read (`MetaStore::update_version`), and
/// the loser reads again, so neither loses the other's file.
pub async fn add_file(
    carrack: &Arc<Carrack>,
    registry: &Registry,
    version: &Version,
    file: &RockFile,
    content: Bytes,
    writer: &Writer<'_>,
) -> Result<bool> {
    let digest = Digest::sha256(&content);
    let size = content.len() as i64;
    carrack.blobs.put_bytes(content, Algorithm::Sha256).await?;
    let link = BlobLink { digest: digest.clone(), size, media_type: Some(media_type(&file.key).to_owned()) };
    carrack.link_blob(registry, &file.name, &link).await?;
    let stored = StoredFile { digest: digest.clone(), size };
    let arch = file.key.strip_suffix(".asc").unwrap_or(&file.key);
    for _ in 0..SWAP_ATTEMPTS {
        let current = carrack
            .meta
            .version(&version.package_id, &version.version)
            .await?
            .ok_or_else(|| LuaRocksError::not_found(format!("{} {}", file.name, file.version)))?;
        let mut metadata = VersionMeta::of(&current)
            .ok_or_else(|| Error::internal(format!("{} {} has unreadable metadata", file.name, file.version)))?;
        match metadata.files.get(&file.key) {
            Some(existing) if *existing == stored => return Ok(false),
            Some(_) => {
                return Err(LuaRocksError::conflict(format!(
                    "{} already exists with different content; uploaded files cannot be replaced, so upload a new \
                     revision",
                    file_name(&file.name, &file.version, &file.key)
                )));
            }
            None => {}
        }
        metadata.files.insert(file.key.clone(), stored.clone());
        let update = VersionUpdate {
            expected: current.metadata.clone(),
            metadata: json!(metadata),
            size: current.size,
            add: vec![VersionRef { kind: RefKind::Blob, digest: digest.clone() }],
            remove: Vec::new(),
        };
        let audit = (writer.audit)(file, json!({ "size": size, "arch": arch }));
        if carrack.meta.update_version(&current.id, &update, &audit).await? {
            return Ok(true);
        }
    }
    Err(LuaRocksError::conflict(format!("{} {} kept changing during the upload; retry", file.name, file.version)))
}
