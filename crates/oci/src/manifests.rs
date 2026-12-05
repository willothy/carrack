use axum::{
    body::{Body, to_bytes},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::{
    Digest,
    digest::{Algorithm, Hasher},
    model::{BlobLink, Publish, RefKind, Version, VersionRef},
};
use serde_json::{Value, json};

use crate::{Handler, INDEX_MEDIA_TYPE, OciError, Reference, Result, names, signatures::artifact_tag_subject};

/// The largest manifest read from an upstream; pushes are limited by
/// `CARRACK_MANIFEST_BODY_LIMIT`.
pub(crate) const MANIFEST_LIMIT: usize = 4 * 1024 * 1024;

/// The content a manifest points at: config and layers, index entries, and its subject.
pub(crate) fn manifest_refs(doc: &Value) -> Result<Vec<VersionRef>> {
    let config = doc.get("config").map(|d| (RefKind::Blob, d));
    let layers = doc.get("layers").and_then(Value::as_array).into_iter().flatten().map(|d| (RefKind::Blob, d));
    let manifests =
        doc.get("manifests").and_then(Value::as_array).into_iter().flatten().map(|d| (RefKind::Manifest, d));
    let subject = doc.get("subject").map(|d| (RefKind::Subject, d));
    config
        .into_iter()
        .chain(layers)
        .chain(manifests)
        .chain(subject)
        .filter_map(|(kind, descriptor)| descriptor.get("digest").and_then(Value::as_str).map(|d| (kind, d)))
        .map(|(kind, digest)| {
            let digest =
                digest.parse().map_err(|_| OciError::manifest_invalid(format!("invalid digest {digest:?}")))?;
            Ok(VersionRef { kind, digest })
        })
        .collect()
}

/// Layers that registries are not expected to hold: non-distributable
/// layers and layers fetched from external `urls`.
fn external_layers(doc: &Value) -> Vec<&str> {
    doc.get("layers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|layer| {
            let media_type = layer.get("mediaType").and_then(Value::as_str).unwrap_or_default();
            layer.get("urls").is_some() || media_type.contains("nondistributable") || media_type.contains(".foreign.")
        })
        .filter_map(|layer| layer.get("digest").and_then(Value::as_str))
        .collect()
}

/// The version metadata recorded for a manifest: what referrers and
/// responses need without reading the manifest back.
pub(crate) fn manifest_metadata(doc: &Value, media_type: &str) -> Value {
    let subject = doc.get("subject").and_then(|s| s.get("digest")).and_then(Value::as_str);
    let artifact_type = doc
        .get("artifactType")
        .or_else(|| doc.get("config").and_then(|c| c.get("mediaType")))
        .cloned()
        .unwrap_or(Value::Null);
    json!({
        "mediaType": media_type,
        "artifactType": artifact_type,
        "annotations": doc.get("annotations").cloned().unwrap_or(Value::Null),
        "subject": subject,
    })
}

impl Handler<'_> {
    pub(crate) async fn get_manifest(&self, reference: Reference<'_>, head: bool) -> Result<Response> {
        if self.repo.registry.upstream.is_some() {
            return self.proxy_manifest(reference, head).await;
        }
        let package = self.package().await?.ok_or_else(OciError::manifest_unknown)?;
        let by_digest = matches!(reference, Reference::Digest(_));
        let version = match reference {
            Reference::Digest(digest) => self.carrack.meta.version(&package.id, digest.as_str()).await?,
            Reference::Tag(tag) => match self.carrack.meta.tag(&package.id, tag).await? {
                Some(tag) => self.carrack.meta.version(&package.id, &tag.version).await?,
                None => None,
            },
        };
        let version = version.ok_or_else(OciError::manifest_unknown)?;
        if !head {
            self.check_signature(&package, &version, by_digest).await?;
        }
        self.manifest_response(&version, head).await
    }

    pub(crate) async fn manifest_response(&self, version: &Version, head: bool) -> Result<Response> {
        let digest = version.digest.clone().ok_or_else(OciError::manifest_unknown)?;
        let media_type = version.metadata.get("mediaType").and_then(Value::as_str).unwrap_or(INDEX_MEDIA_TYPE);
        let body = if head { Body::empty() } else { Body::from(self.carrack.blobs.read(&digest).await?) };
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, media_type)
            .header(header::CONTENT_LENGTH, version.size)
            .header("docker-content-digest", digest.as_str())
            .body(body)
            .expect("valid response"))
    }

    pub(crate) async fn put_manifest(&self, reference: Reference<'_>, body: Body) -> Result<Response> {
        let limit = self.carrack.body_limits.manifest;
        let bytes = to_bytes(body, limit).await.map_err(|_| {
            OciError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "SIZE_INVALID",
                format!("manifest exceeds {} KiB", limit >> 10),
            )
        })?;
        let doc: Value = serde_json::from_slice(&bytes)
            .map_err(|e| OciError::manifest_invalid(format!("manifest is not JSON: {e}")))?;
        let media_type = doc
            .get("mediaType")
            .and_then(Value::as_str)
            .or_else(|| self.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()))
            .ok_or_else(|| OciError::manifest_invalid("manifest has no media type"))?
            .to_owned();
        // The media type is the Content-Type the manifest is served with.
        if HeaderValue::from_str(&media_type).is_err() {
            return Err(OciError::manifest_invalid(format!("invalid media type {media_type:?}")));
        }
        let algorithm = match &reference {
            Reference::Digest(expected) => expected.algorithm(),
            Reference::Tag(_) => Algorithm::Sha256,
        };
        let mut hasher = Hasher::new(algorithm);
        hasher.update(&bytes);
        let digest = hasher.finish();
        let tag = match reference {
            Reference::Digest(expected) if expected != digest => {
                return Err(OciError::digest_invalid(format!("manifest digest is {digest}, not {expected}")));
            }
            Reference::Digest(_) => None,
            Reference::Tag(tag) if names::valid_tag(tag) => Some(tag.to_owned()),
            Reference::Tag(tag) => return Err(OciError::manifest_invalid(format!("invalid tag {tag:?}"))),
        };

        let refs = manifest_refs(&doc)?;
        let external = external_layers(&doc);
        let package = self.package().await?;
        // Touching the links restarts their garbage collection grace period, so
        // they cannot be collected between this check and the publish.
        let blobs: Vec<Digest> = refs
            .iter()
            .filter(|r| r.kind == RefKind::Blob && !external.contains(&r.digest.as_str()))
            .map(|r| r.digest.clone())
            .collect();
        let linked = match &package {
            Some(p) => self.carrack.meta.touch_blob_links(&p.id, &blobs).await?,
            None => Vec::new(),
        };
        for reference in &refs {
            let known = match (&package, reference.kind) {
                (_, RefKind::Subject) => true,
                (_, RefKind::Blob) => !blobs.contains(&reference.digest) || linked.contains(&reference.digest),
                (None, RefKind::Manifest) => false,
                (Some(p), RefKind::Manifest) => {
                    self.carrack.meta.version(&p.id, reference.digest.as_str()).await?.is_some()
                }
            };
            if !known {
                return Err(OciError::manifest_blob_unknown(&reference.digest));
            }
        }

        let size = bytes.len() as i64;
        self.carrack.blobs.put_bytes(bytes, algorithm).await?;
        let link = BlobLink { digest: digest.clone(), size, media_type: Some(media_type.clone()) };
        self.carrack.link_blob(&self.repo.registry, self.repo.name.package, &link).await?;

        let subject = doc.get("subject").and_then(|s| s.get("digest")).and_then(Value::as_str).map(str::to_owned);
        let metadata = manifest_metadata(&doc, &media_type);
        let audit = self.audit(
            "version.publish",
            &format!("@{digest}"),
            json!({ "tag": tag, "media_type": media_type, "size": size }),
        );
        let publish = Publish {
            registry_id: self.repo.registry.id.clone(),
            package_name: self.repo.name.package.to_owned(),
            version: digest.to_string(),
            digest: Some(digest.clone()),
            size,
            metadata,
            refs,
            tags: tag.clone().into_iter().collect(),
            created_by: self.ctx.actor_id(),
        };
        let published = self.carrack.meta.publish(&publish, &audit).await?;
        let signed = subject.as_deref().and_then(|s| s.parse::<Digest>().ok());
        if let Some(signed) = signed.or_else(|| tag.as_deref().and_then(artifact_tag_subject)) {
            self.signatures_changed(&published.package, Some(&signed)).await;
        }

        let mut response = Response::builder()
            .status(StatusCode::CREATED)
            .header(header::LOCATION, self.location(&format!("/manifests/{digest}")))
            .header("docker-content-digest", digest.as_str());
        if let Some(subject) = subject {
            response = response.header("oci-subject", subject);
        }
        Ok(response.body(Body::empty()).expect("valid response"))
    }

    /// Deleting by digest removes the version and its tags; by tag, only the tag.
    pub(crate) async fn delete_manifest(&self, reference: Reference<'_>) -> Result<Response> {
        let package = self.package().await?.ok_or_else(OciError::manifest_unknown)?;
        match reference {
            Reference::Digest(digest) => {
                let version: Option<_> = self.carrack.meta.version(&package.id, digest.as_str()).await?;
                let version = version.ok_or_else(OciError::manifest_unknown)?;
                let audit = self.audit("version.delete", &format!("@{digest}"), json!({}));
                self.carrack.meta.delete_version(&version.id, &audit).await?;
            }
            Reference::Tag(tag) => {
                let audit = self.audit("tag.delete", &format!(":{tag}"), json!({}));
                if !self.carrack.meta.delete_tag(&package.id, tag, &audit).await? {
                    return Err(OciError::manifest_unknown());
                }
            }
        }
        self.signatures_changed(&package, None).await;
        Ok(StatusCode::ACCEPTED.into_response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs_and_external_layers() {
        let d = |c: &str| format!("sha256:{}", c.repeat(64));
        let doc = json!({
            "config": { "digest": d("a") },
            "layers": [{ "digest": d("b") }, { "digest": d("c"), "urls": ["https://example.com"] }],
            "subject": { "digest": d("e") },
        });
        let refs = manifest_refs(&doc).unwrap();
        let kinds: Vec<_> = refs.iter().map(|r| (r.kind, r.digest.as_str().to_owned())).collect();
        assert_eq!(
            kinds,
            [(RefKind::Blob, d("a")), (RefKind::Blob, d("b")), (RefKind::Blob, d("c")), (RefKind::Subject, d("e"))]
        );
        assert_eq!(external_layers(&doc), [d("c").as_str()]);
        assert!(manifest_refs(&json!({ "config": { "digest": "nope" } })).is_err());
    }
}
