//! Manifests from the upstream: by digest once, by tag revalidated.

use axum::{
    http::{HeaderValue, StatusCode},
    response::Response,
};
use carrack_core::{
    Digest, Error, Result,
    audit::{Actor, AuditRecord},
    digest::{Algorithm, Hasher},
    model::{BlobLink, Publish, RefKind, Version},
    upstream::{CACHE_HEADER, CacheStatus, UpstreamEntry},
};
use chrono::Utc;
use reqwest::Method;
use serde_json::{Value, json};

use super::{MANIFEST_ACCEPT, Remote, read_capped};
use crate::{
    Handler, OciError, Reference,
    manifests::{MANIFEST_LIMIT, manifest_metadata, manifest_refs},
};

/// Upstream 404s are unknown manifests; everything else keeps its meaning.
fn unknown_manifest(err: Error) -> OciError {
    match err {
        Error::NotFound(_) => OciError::manifest_unknown(),
        err => err.into(),
    }
}

impl Handler<'_> {
    pub(crate) async fn proxy_manifest(&self, reference: Reference<'_>, head: bool) -> crate::Result<Response> {
        let by_digest = matches!(reference, Reference::Digest(_));
        let (version, status) = match reference {
            Reference::Digest(digest) => self.manifest_by_digest(digest).await?,
            Reference::Tag(tag) => self.manifest_by_tag(tag).await?,
        };
        if !head {
            let package = self.package().await?.ok_or_else(OciError::manifest_unknown)?;
            self.check_signature(&package, &version, by_digest).await?;
        }
        let mut response = self.manifest_response(&version, head).await?;
        response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static(status.as_str()));
        Ok(response)
    }

    async fn manifest_by_digest(&self, digest: Digest) -> crate::Result<(Version, CacheStatus)> {
        if let Some(package) = self.package().await?
            && let Some(version) = self.carrack.meta.version(&package.id, digest.as_str()).await?
        {
            return Ok((version, CacheStatus::Hit));
        }
        let remote = Remote::new(self.carrack, &self.repo.registry, &self.repo.name)?;
        let key = format!("{}/manifest/{}@{digest}", self.repo.registry.id, self.repo.name.package);
        let (_, fetch) = self.carrack.upstream.single_flight(key, move || async move {
            remote.fetch_manifest(digest.to_string(), Some(digest), None).await
        });
        Ok((fetch.await.map_err(unknown_manifest)?, CacheStatus::Miss))
    }

    async fn manifest_by_tag(&self, tag: &str) -> crate::Result<(Version, CacheStatus)> {
        let package = self.package().await?;
        let cached = match &package {
            Some(package) => match self.carrack.meta.tag(&package.id, tag).await? {
                Some(tag) => self.carrack.meta.version(&package.id, &tag.version).await?,
                None => None,
            },
            None => None,
        };
        let key = format!("oci/tags/{}:{tag}", self.repo.name.package);
        let entry = self.carrack.meta.upstream_entry(&self.repo.registry.id, &key).await?;
        let ttl = self.repo.registry.upstream.as_ref().map(|u| u.ttl.0).unwrap_or_default();
        if let (Some(version), Some(entry)) = (&cached, &entry)
            && version.digest.as_ref() == Some(&entry.digest)
            && Utc::now() - entry.fetched_at < ttl
        {
            return Ok((version.clone(), CacheStatus::Hit));
        }
        let remote = Remote::new(self.carrack, &self.repo.registry, &self.repo.name)?;
        let flight = format!("{}/tag/{}:{tag}", self.repo.registry.id, self.repo.name.package);
        let tag = tag.to_owned();
        let (_, revalidate) =
            self.carrack.upstream.single_flight(flight, move || async move { remote.revalidate_tag(tag, key).await });
        match (revalidate.await, cached) {
            (Ok(version), cached) => {
                let unchanged = cached.is_some_and(|c| c.digest == version.digest);
                Ok((version, if unchanged { CacheStatus::Revalidated } else { CacheStatus::Miss }))
            }
            (Err(Error::Upstream(message)), Some(cached)) => {
                tracing::warn!(repository = self.repo.name.full, error = %message, "upstream unavailable; serving a stale tag");
                Ok((cached, CacheStatus::Stale))
            }
            (Err(err), _) => Err(unknown_manifest(err)),
        }
    }
}

impl Remote {
    /// Resolves the tag upstream with a `HEAD` (which Docker Hub does not
    /// count against pull limits), fetches the manifest if it is new, points
    /// the tag at it, and records when the tag was last confirmed.
    async fn revalidate_tag(self, tag: String, key: String) -> Result<Version> {
        let response = self.send(Method::HEAD, &format!("manifests/{tag}"), Some(MANIFEST_ACCEPT)).await?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(Error::not_found(format!("{}:{tag}", self.repository)));
        }
        if !status.is_success() {
            return Err(Error::upstream(format!("{}:{tag}: the upstream answered {status}", self.repository)));
        }
        tracing::info!(repository = self.full, tag, "revalidated a tag with the upstream");
        let digest = response
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<Digest>().ok());
        let version = match digest {
            Some(digest) => match self.cached(&digest).await? {
                Some(version) => {
                    self.retag(&tag, &version).await?;
                    version
                }
                None => self.fetch_manifest(digest.to_string(), Some(digest), Some(tag)).await?,
            },
            None => self.fetch_manifest(tag.clone(), None, Some(tag)).await?,
        };
        let digest = version.digest.clone().ok_or_else(|| Error::internal("a cached manifest has no digest"))?;
        let entry = UpstreamEntry {
            registry_id: self.registry.id.clone(),
            key,
            digest,
            size: version.size,
            etag: None,
            fetched_at: Utc::now(),
        };
        self.carrack.meta.put_upstream_entry(&entry).await?;
        Ok(version)
    }

    pub(super) async fn cached(&self, digest: &Digest) -> Result<Option<Version>> {
        match self.carrack.meta.package(&self.registry.id, &self.package).await? {
            Some(package) => self.carrack.meta.version(&package.id, digest.as_str()).await,
            None => Ok(None),
        }
    }

    fn audit(&self, action: &str, digest: &Digest, details: Value) -> AuditRecord {
        AuditRecord {
            org_id: Some(self.registry.org_id.clone()),
            actor: Actor::system(),
            action: action.to_owned(),
            target: format!("{}@{digest}", self.full),
            details,
            ip: None,
            user_agent: None,
        }
    }

    /// Points `tag` at a version already cached, if it points elsewhere.
    pub(super) async fn retag(&self, tag: &str, version: &Version) -> Result<()> {
        let current = self.carrack.meta.tag(&version.package_id, tag).await?;
        if current.is_some_and(|t| t.version_id == version.id) {
            return Ok(());
        }
        let digest = version.digest.clone().ok_or_else(|| Error::internal("a cached manifest has no digest"))?;
        let upstream = format!("{}/{}", self.base, self.repository);
        let audit = self.audit("tag.cache", &digest, json!({ "upstream": upstream, "tag": tag }));
        let publish = Publish {
            registry_id: self.registry.id.clone(),
            package_name: self.package.clone(),
            version: version.version.clone(),
            digest: Some(digest),
            size: version.size,
            metadata: version.metadata.clone(),
            refs: Vec::new(),
            tags: vec![tag.to_owned()],
            created_by: None,
        };
        self.carrack.meta.publish(&publish, &audit).await?;
        Ok(())
    }

    /// Fetches a manifest by tag or digest, refuses it unless it hashes to
    /// the digest asked for (and the one the upstream announced), and
    /// records it as a version, tagged `tag` if given.
    pub(super) async fn fetch_manifest(
        &self,
        reference: String,
        expected: Option<Digest>,
        tag: Option<String>,
    ) -> Result<Version> {
        let response = self.send(Method::GET, &format!("manifests/{reference}"), Some(MANIFEST_ACCEPT)).await?;
        let status = response.status();
        if status == StatusCode::NOT_FOUND {
            return Err(Error::not_found(format!("{}:{reference}", self.repository)));
        }
        if !status.is_success() {
            return Err(Error::upstream(format!("{}:{reference}: the upstream answered {status}", self.repository)));
        }
        let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
        let (announced, content_type) = (header("docker-content-digest"), header("content-type"));
        let bytes = read_capped(response, MANIFEST_LIMIT, &format!("{}:{reference}", self.repository)).await?;
        let algorithm = expected.as_ref().map_or(Algorithm::Sha256, Digest::algorithm);
        let mut hasher = Hasher::new(algorithm);
        hasher.update(&bytes);
        let digest = hasher.finish();
        let announced = announced.and_then(|d| d.parse::<Digest>().ok()).filter(|d| d.algorithm() == algorithm);
        if let Some(claimed) = expected.iter().chain(announced.iter()).find(|d| **d != digest) {
            return Err(Error::upstream(format!(
                "{}:{reference}: the upstream sent a manifest whose digest is {digest}, not {claimed}; refusing to cache it",
                self.repository
            )));
        }
        tracing::info!(repository = self.full, upstream = self.repository, %digest, "fetched a manifest from the upstream");
        let doc: Value = serde_json::from_slice(&bytes)
            .map_err(|err| Error::upstream(format!("{}:{reference} is not JSON: {err}", self.repository)))?;
        let media_type = doc
            .get("mediaType")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .or(content_type)
            .ok_or_else(|| Error::upstream(format!("{}:{reference} has no media type", self.repository)))?;
        if HeaderValue::from_str(&media_type).is_err() {
            return Err(Error::upstream(format!("{}:{reference} has an invalid media type", self.repository)));
        }
        // An index is cached before the platform manifests clients go on to
        // pull, so it refers only to those already cached.
        let mut refs = Vec::new();
        for reference in manifest_refs(&doc).map_err(|err| Error::upstream(err.message))? {
            if reference.kind != RefKind::Manifest || self.cached(&reference.digest).await?.is_some() {
                refs.push(reference);
            }
        }
        let size = bytes.len() as i64;
        self.carrack.blobs.put_bytes(bytes, algorithm).await?;
        let link = BlobLink { digest: digest.clone(), size, media_type: Some(media_type.clone()) };
        self.carrack.link_blob(&self.registry, &self.package, &link).await?;
        let upstream = format!("{}/{}", self.base, self.repository);
        let details = json!({ "upstream": upstream, "tag": tag, "media_type": media_type, "size": size });
        let publish = Publish {
            registry_id: self.registry.id.clone(),
            package_name: self.package.clone(),
            version: digest.to_string(),
            digest: Some(digest.clone()),
            size,
            metadata: manifest_metadata(&doc, &media_type),
            refs,
            tags: tag.into_iter().collect(),
            created_by: None,
        };
        Ok(self.carrack.meta.publish(&publish, &self.audit("version.cache", &digest, details)).await?.version)
    }
}
