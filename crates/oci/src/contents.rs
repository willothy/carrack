//! What a manifest is made of, for the management API: an image's config and
//! layers with their sizes and media types, an index's per-platform manifests,
//! and the bytes all of it takes in storage.

use std::collections::HashMap;

use carrack_core::{
    Carrack, Digest, Error, Result,
    model::{Package, Version, total_sizes},
};
use serde::Serialize;
use serde_json::Value;

#[derive(Clone, Debug, Serialize)]
pub struct Contents {
    /// The manifest, the blobs it references, and for an index the manifests
    /// it lists and their blobs, each digest counted once.
    pub total_size: i64,
    /// An image manifest's config and layers, in manifest order.
    pub blobs: Vec<BlobEntry>,
    /// An image index's manifests, in index order.
    pub manifests: Vec<ManifestEntry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BlobRole {
    Config,
    Layer,
}

#[derive(Clone, Debug, Serialize)]
pub struct BlobEntry {
    pub digest: String,
    pub role: BlobRole,
    pub media_type: Option<String>,
    /// The stored size, or the manifest's declared size for a blob this
    /// registry does not hold (a foreign or non-distributable layer).
    pub size: i64,
    pub stored: bool,
    pub annotations: Option<Value>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ManifestEntry {
    pub digest: String,
    pub media_type: Option<String>,
    pub platform: Option<Value>,
    /// The manifest's own size.
    pub size: i64,
    /// The manifest's total size, when it is a version of this package.
    pub total_size: Option<i64>,
    pub annotations: Option<Value>,
}

fn text(descriptor: &Value, key: &str) -> Option<String> {
    descriptor.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// Reads `version`'s manifest from the bucket and describes it. Sizes come
/// from the metadata store where Carrack holds the blob.
pub async fn contents(carrack: &Carrack, package: &Package, version: &Version) -> Result<Contents> {
    let versions = carrack.meta.list_versions(&package.id).await?;
    let refs = carrack.meta.version_blobs(&package.id).await?;
    let totals = total_sizes(&versions, &refs);
    let stored: HashMap<&str, i64> = refs.iter().filter_map(|r| Some((r.digest.as_str(), r.size?))).collect();
    let doc: Value = match &version.digest {
        Some(digest) => serde_json::from_slice(&carrack.blobs.read(digest).await?)
            .map_err(|e| Error::internal(format!("manifest {digest} is not JSON: {e}")))?,
        None => Value::Null,
    };

    let config = doc.get("config").map(|d| (BlobRole::Config, d));
    let layers = doc.get("layers").and_then(Value::as_array).into_iter().flatten().map(|d| (BlobRole::Layer, d));
    let blobs = config
        .into_iter()
        .chain(layers)
        .filter_map(|(role, descriptor)| {
            let digest = text(descriptor, "digest")?;
            let declared = descriptor.get("size").and_then(Value::as_i64).unwrap_or(0);
            let size = stored.get(digest.as_str()).copied();
            Some(BlobEntry {
                role,
                media_type: text(descriptor, "mediaType"),
                size: size.unwrap_or(declared),
                stored: size.is_some(),
                annotations: descriptor.get("annotations").cloned(),
                digest,
            })
        })
        .collect();

    let by_digest: HashMap<&str, &Version> =
        versions.iter().filter_map(|v| Some((v.digest.as_ref().map(Digest::as_str)?, v))).collect();
    let manifests = doc
        .get("manifests")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|descriptor| {
            let digest = text(descriptor, "digest")?;
            let child = by_digest.get(digest.as_str());
            Some(ManifestEntry {
                media_type: text(descriptor, "mediaType"),
                platform: descriptor.get("platform").cloned(),
                size: child.map_or_else(|| descriptor.get("size").and_then(Value::as_i64).unwrap_or(0), |v| v.size),
                total_size: child.and_then(|v| totals.get(&v.id).copied()),
                annotations: descriptor.get("annotations").cloned(),
                digest,
            })
        })
        .collect();

    Ok(Contents { total_size: totals.get(&version.id).copied().unwrap_or(version.size), blobs, manifests })
}
