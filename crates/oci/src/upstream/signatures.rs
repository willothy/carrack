//! Signatures of cached images, fetched from the upstream so a cache can
//! apply its registry's signature policy: the referrers the upstream lists
//! (or its referrers tag, `sha256-<hex>`, when it has no referrers API) and
//! the legacy `sha256-<hex>.sig` tag. They are cached like any manifest, so
//! clients pulling through the cache can verify them too.

use std::sync::Arc;

use gantry_core::{
    Digest, Error, Gantry, Result,
    digest::Hasher,
    model::{BlobLink, Registry},
    outbound,
};
use reqwest::{Method, StatusCode, header};
use serde_json::Value;

use super::{MANIFEST_ACCEPT, Remote};
use crate::{
    INDEX_MEDIA_TYPE,
    names::RepoName,
    signatures::{BUNDLE_PREFIX, LAYER_LIMIT, SIMPLE_SIGNING, signature_tag},
};

/// The artifact type of a legacy signature manifest pushed as a referrer.
const LEGACY_REFERRER: &str = "application/vnd.dev.cosign.artifact.sig.v1+json";
const SIGN_PREDICATE: &str = "https://sigstore.dev/cosign/sign/v1";

/// Caches the upstream's signatures of `digest` in `package` of the cache
/// `registry`. Concurrent calls for one manifest share one fetch.
pub(crate) async fn sync_signatures(
    gantry: &Arc<Gantry>,
    registry: &Registry,
    package: &str,
    digest: &Digest,
) -> Result<()> {
    let org = gantry.meta.org_by_id(&registry.org_id).await?.ok_or_else(|| Error::not_found("org"))?;
    let full = format!("{}/{}/{package}", org.slug, registry.slug);
    let name = RepoName { full: &full, org: &org.slug, registry: &registry.slug, package };
    let remote = Remote::new(gantry, registry, &name)?;
    let key = format!("{}/signatures/{package}@{digest}", registry.id);
    let digest = digest.clone();
    let (_, sync) = gantry.upstream.single_flight(key, move || async move { remote.sync_signatures(digest).await });
    sync.await
}

impl Remote {
    async fn sync_signatures(self, digest: Digest) -> Result<()> {
        let mut wanted: Vec<(Digest, Option<String>)> = Vec::new();
        let index = match self.index(&format!("referrers/{digest}")).await? {
            Some(index) => Some(index),
            None => self.index(&format!("manifests/{}-{}", digest.algorithm().name(), digest.hex())).await?,
        };
        for descriptor in index.iter().flat_map(|i| i.get("manifests").and_then(Value::as_array)).flatten() {
            let artifact_type = descriptor.get("artifactType").and_then(Value::as_str).unwrap_or_default();
            let predicate =
                descriptor.pointer("/annotations/dev.sigstore.bundle.predicateType").and_then(Value::as_str);
            let signature = artifact_type == LEGACY_REFERRER
                || (artifact_type.starts_with(BUNDLE_PREFIX) && predicate.is_none_or(|p| p == SIGN_PREDICATE));
            if let Some(found) = descriptor.get("digest").and_then(Value::as_str).and_then(|d| d.parse().ok())
                && signature
            {
                wanted.push((found, None));
            }
        }
        let tag = signature_tag(&digest);
        let response = self.send(Method::HEAD, &format!("manifests/{tag}"), Some(MANIFEST_ACCEPT)).await?;
        if response.status().is_success() {
            let announced = response.headers().get("docker-content-digest").and_then(|v| v.to_str().ok());
            match announced.and_then(|d| d.parse::<Digest>().ok()) {
                Some(found) => wanted.push((found, Some(tag))),
                None => {
                    let version = self.fetch_manifest(tag.clone(), None, Some(tag)).await?;
                    wanted.extend(version.digest.map(|d| (d, None)));
                }
            }
        }
        for (manifest, tag) in wanted {
            let version = match self.cached(&manifest).await? {
                Some(version) => {
                    if let Some(tag) = &tag {
                        self.retag(tag, &version).await?;
                    }
                    version
                }
                None => self.fetch_manifest(manifest.to_string(), Some(manifest.clone()), tag).await?,
            };
            let document: Value = serde_json::from_slice(&self.gantry.blobs.read(&manifest).await?)
                .map_err(|e| Error::upstream(format!("{manifest} is not JSON: {e}")))?;
            for layer in document.get("layers").and_then(Value::as_array).into_iter().flatten() {
                let media_type = layer.get("mediaType").and_then(Value::as_str).unwrap_or_default();
                let size = layer.get("size").and_then(Value::as_i64).unwrap_or_default();
                let Some(layer) = layer.get("digest").and_then(Value::as_str).and_then(|d| d.parse::<Digest>().ok())
                else {
                    continue;
                };
                if (media_type == SIMPLE_SIGNING || media_type.starts_with(BUNDLE_PREFIX))
                    && size <= LAYER_LIMIT
                    && self.gantry.meta.package_blob(&version.package_id, &layer).await?.is_none()
                {
                    self.fetch_small_blob(&layer, media_type).await?;
                }
            }
        }
        Ok(())
    }

    /// An image index the upstream serves at `path`, or `None` when it has
    /// none there (or no referrers API).
    async fn index(&self, path: &str) -> Result<Option<Value>> {
        let response = self.send(Method::GET, path, Some(INDEX_MEDIA_TYPE)).await?;
        let is_index = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|t| t.starts_with(INDEX_MEDIA_TYPE));
        if !response.status().is_success() || !is_index {
            return Ok(None);
        }
        let bytes = response.bytes().await.map_err(|err| Error::upstream(outbound::describe(err)))?;
        Ok(serde_json::from_slice(&bytes).ok())
    }

    /// Fetches a signature layer into memory, checks its digest, stores it,
    /// and links it to the package.
    async fn fetch_small_blob(&self, digest: &Digest, media_type: &str) -> Result<()> {
        let response = self.send(Method::GET, &format!("blobs/{digest}"), None).await?;
        match response.status() {
            StatusCode::NOT_FOUND => return Err(Error::not_found(format!("blob {digest}"))),
            status if !status.is_success() => {
                return Err(Error::upstream(format!("{}@{digest}: the upstream answered {status}", self.repository)));
            }
            _ => {}
        }
        let bytes = response.bytes().await.map_err(|err| Error::upstream(outbound::describe(err)))?;
        if bytes.len() as i64 > LAYER_LIMIT {
            return Err(Error::upstream(format!("signature layer {digest} is larger than {LAYER_LIMIT} bytes")));
        }
        let mut hasher = Hasher::new(digest.algorithm());
        hasher.update(&bytes);
        let actual = hasher.finish();
        if &actual != digest {
            return Err(Error::upstream(format!("the upstream sent {actual} for blob {digest}; refusing to cache it")));
        }
        let size = bytes.len() as i64;
        self.gantry.blobs.put_bytes(bytes, digest.algorithm()).await?;
        let link = BlobLink { digest: digest.clone(), size, media_type: Some(media_type.to_owned()) };
        self.gantry.link_blob(&self.registry, &self.package, &link).await?;
        Ok(())
    }
}
