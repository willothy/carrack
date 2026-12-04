//! OCI Distribution v1.1 on Gantry's package model.
//!
//! A repository `<org>/<registry>/<name>` maps to package `<name>` in an
//! OCI registry; each manifest is a version keyed by its digest, tags are
//! tags, and layers are blobs linked to the package. Pushes authenticate
//! through the standard bearer-token handshake at `/v2/token` or with Basic
//! credentials carrying a Gantry token.

mod error;
mod names;

use std::{collections::HashMap, ops::Range, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::{Body, to_bytes},
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{any, get},
};
use gantry_core::{
    Ctx, Digest, Gantry,
    auth::{Action, Principal},
    digest::{Algorithm, Hasher},
    format::Format,
    model::{BlobLink, Publish, RefKind, Registry, RegistryFormat, Upload, VersionRef, new_id},
};
use serde_json::{Value, json};

pub use error::OciError;
use names::{RepoName, Route};

const MANIFEST_LIMIT: usize = 4 * 1024 * 1024;
const SESSION_TTL: Duration = Duration::from_secs(900);
const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

pub struct Oci;

impl Format for Oci {
    fn format(&self) -> RegistryFormat {
        RegistryFormat::Oci
    }

    fn router(&self, gantry: Arc<Gantry>) -> Router {
        Router::new()
            .route("/v2/token", get(token))
            .route("/v2/", any(base))
            .route("/v2", any(base))
            .route("/v2/{*path}", any(dispatch))
            .with_state(gantry)
    }
}

type Result<T, E = OciError> = std::result::Result<T, E>;

fn service(gantry: &Gantry) -> String {
    gantry.config.public_url.host_str().unwrap_or("gantry").to_owned()
}

fn challenge(gantry: &Gantry, scope: Option<&str>) -> HeaderValue {
    let realm = gantry.config.public_url.join("v2/token").map(|u| u.to_string()).unwrap_or_default();
    let mut value = format!("Bearer realm=\"{realm}\",service=\"{}\"", service(gantry));
    if let Some(scope) = scope {
        value.push_str(&format!(",scope=\"{scope}\""));
    }
    HeaderValue::from_str(&value).expect("challenge is a valid header")
}

fn finish(gantry: &Gantry, scope: Option<&str>, result: Result<Response>) -> Response {
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    let headers = response.headers_mut();
    headers.insert("docker-distribution-api-version", HeaderValue::from_static("registry/2.0"));
    if response.status() == StatusCode::UNAUTHORIZED {
        response.headers_mut().insert(header::WWW_AUTHENTICATE, challenge(gantry, scope));
    }
    response
}

/// `/v2/` tells clients the API exists and whether their credentials work.
async fn base(State(gantry): State<Arc<Gantry>>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let result = if parts.headers.contains_key(header::AUTHORIZATION) {
        gantry
            .context(&parts.headers, &parts.extensions)
            .await
            .map(|_| Json(json!({})).into_response())
            .map_err(OciError::from)
    } else {
        Err(OciError::unauthorized())
    };
    finish(&gantry, None, result)
}

/// The token endpoint of the Docker bearer handshake. Credentials are a
/// Gantry token in Basic auth; no credentials yields an anonymous session.
async fn token(State(gantry): State<Arc<Gantry>>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let result = async {
        let ctx = gantry.context(&parts.headers, &parts.extensions).await?;
        let token = gantry.sessions.issue(ctx.principal.token().map(|t| t.id.as_str()), SESSION_TTL);
        Ok(Json(json!({
            "token": token,
            "access_token": token,
            "expires_in": SESSION_TTL.as_secs(),
            "issued_at": chrono::Utc::now().to_rfc3339(),
        }))
        .into_response())
    }
    .await;
    finish(&gantry, None, result)
}

/// The resolved target of a repository request.
struct Repo<'a> {
    name: RepoName<'a>,
    registry: Registry,
}

impl Repo<'_> {
    fn target(&self, suffix: &str) -> String {
        format!("{}{suffix}", self.name.full)
    }
}

async fn dispatch(State(gantry): State<Arc<Gantry>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts.uri.path().strip_prefix("/v2/").unwrap_or_default().to_owned();
    let query: HashMap<String, String> =
        parts.uri.query().map(|q| url::form_urlencoded::parse(q.as_bytes()).into_owned().collect()).unwrap_or_default();
    let Some(route) = names::route(&path) else {
        return finish(&gantry, None, Err(OciError::new(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "unknown endpoint")));
    };
    let name = match &route {
        Route::Manifest(n, _)
        | Route::Blob(n, _)
        | Route::StartUpload(n)
        | Route::Upload(n, _)
        | Route::Tags(n)
        | Route::Referrers(n, _) => *n,
    };
    let method = parts.method.clone();
    let push = !matches!(method, Method::GET | Method::HEAD);
    let scope = format!("repository:{name}:{}", if push { "pull,push" } else { "pull" });
    let result = async {
        let ctx = gantry.context(&parts.headers, &parts.extensions).await?;
        let action = match (&method, &route) {
            (&Method::GET | &Method::HEAD, _) => Action::Read,
            (&Method::DELETE, Route::Manifest(..) | Route::Blob(..)) => Action::Delete,
            _ => Action::Write,
        };
        let repo = authorize(&gantry, &ctx, name, action).await?;
        let h = Handler { gantry: &gantry, ctx: &ctx, repo: &repo, headers: &parts.headers, query: &query };
        match (method, route) {
            (Method::GET, Route::Manifest(_, reference)) => h.get_manifest(reference, false).await,
            (Method::HEAD, Route::Manifest(_, reference)) => h.get_manifest(reference, true).await,
            (Method::PUT, Route::Manifest(_, reference)) => h.put_manifest(reference, body).await,
            (Method::DELETE, Route::Manifest(_, reference)) => h.delete_manifest(reference).await,
            (Method::GET, Route::Blob(_, digest)) => h.get_blob(digest, false).await,
            (Method::HEAD, Route::Blob(_, digest)) => h.get_blob(digest, true).await,
            (Method::DELETE, Route::Blob(_, digest)) => h.delete_blob(digest).await,
            (Method::POST, Route::StartUpload(_)) => h.start_upload(body).await,
            (Method::GET, Route::Upload(_, id)) => h.upload_status(id).await,
            (Method::PATCH, Route::Upload(_, id)) => h.patch_upload(id, body).await,
            (Method::PUT, Route::Upload(_, id)) => h.finish_upload(id, body).await,
            (Method::DELETE, Route::Upload(_, id)) => h.cancel_upload(id).await,
            (Method::GET, Route::Tags(_)) => h.list_tags().await,
            (Method::GET, Route::Referrers(_, digest)) => h.referrers(digest).await,
            _ => Err(OciError::unsupported()),
        }
    }
    .await;
    finish(&gantry, Some(&scope), result)
}

fn deny(principal: &Principal) -> OciError {
    match principal {
        Principal::Anonymous => OciError::unauthorized(),
        Principal::Token(_) => OciError::denied(),
    }
}

async fn authorize<'a>(gantry: &Gantry, ctx: &Ctx, name: &'a str, action: Action) -> Result<Repo<'a>> {
    let name = names::split(name).ok_or_else(|| OciError::name_invalid(format!("invalid repository name {name:?}")))?;
    let registry = match gantry.resolve(name.org, name.registry).await {
        Ok((_, registry)) if registry.format == RegistryFormat::Oci => registry,
        Ok(_) | Err(gantry_core::Error::NotFound(_)) => {
            return Err(match ctx.principal {
                Principal::Anonymous => OciError::unauthorized(),
                Principal::Token(_) => OciError::name_unknown(),
            });
        }
        Err(err) => return Err(err.into()),
    };
    if !ctx.principal.can(&registry, Some(name.package), action) {
        return Err(deny(&ctx.principal));
    }
    Ok(Repo { name, registry })
}

fn parse_digest(value: &str) -> Result<Digest> {
    value.parse().map_err(|_| OciError::digest_invalid(format!("invalid digest {value:?}")))
}

fn header_str(headers: &HeaderMap, name: header::HeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Parses `bytes=start-end` (inclusive) into an exclusive range.
fn parse_range(value: &str, size: u64) -> Option<Range<u64>> {
    let (start, end) = value.strip_prefix("bytes=")?.split_once('-')?;
    let start: u64 = start.parse().ok()?;
    let end: u64 =
        if end.is_empty() { size.checked_sub(1)? } else { end.parse::<u64>().ok()?.min(size.checked_sub(1)?) };
    (start <= end).then_some(start..end + 1)
}

fn upload_range(size: i64) -> String {
    format!("0-{}", (size - 1).max(0))
}

fn manifest_refs(doc: &Value) -> Result<Vec<VersionRef>> {
    let mut refs = Vec::new();
    let mut push = |kind, value: Option<&Value>| -> Result<()> {
        if let Some(digest) = value.and_then(|d| d.get("digest")).and_then(Value::as_str) {
            refs.push(VersionRef {
                kind,
                digest: parse_digest(digest)
                    .map_err(|_| OciError::manifest_invalid(format!("invalid digest {digest:?}")))?,
            });
        }
        Ok(())
    };
    push(RefKind::Blob, doc.get("config"))?;
    for layer in doc.get("layers").and_then(Value::as_array).into_iter().flatten() {
        push(RefKind::Blob, Some(layer))?;
    }
    for manifest in doc.get("manifests").and_then(Value::as_array).into_iter().flatten() {
        push(RefKind::Manifest, Some(manifest))?;
    }
    push(RefKind::Subject, doc.get("subject"))?;
    Ok(refs)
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

struct Handler<'a> {
    gantry: &'a Gantry,
    ctx: &'a Ctx,
    repo: &'a Repo<'a>,
    headers: &'a HeaderMap,
    query: &'a HashMap<String, String>,
}

impl Handler<'_> {
    fn location(&self, suffix: &str) -> HeaderValue {
        HeaderValue::from_str(&format!("/v2/{}{suffix}", self.repo.name.full)).expect("location is a valid header")
    }

    fn audit(&self, action: &str, target: String, details: Value) -> gantry_core::audit::AuditRecord {
        self.ctx.audit(Some(&self.repo.registry.org_id), action, target, details)
    }

    async fn package(&self) -> Result<Option<gantry_core::model::Package>> {
        Ok(self.gantry.meta.package(&self.repo.registry.id, self.repo.name.package).await?)
    }

    async fn get_manifest(&self, reference: &str, head: bool) -> Result<Response> {
        let package = self.package().await?.ok_or_else(OciError::manifest_unknown)?;
        let version = if reference.contains(':') {
            let digest = parse_digest(reference)?;
            self.gantry.meta.version(&package.id, digest.as_str()).await?
        } else {
            match self.gantry.meta.tag(&package.id, reference).await? {
                Some(tag) => self.gantry.meta.version(&package.id, &tag.version).await?,
                None => None,
            }
        };
        let version = version.ok_or_else(OciError::manifest_unknown)?;
        let digest = version.digest.clone().ok_or_else(OciError::manifest_unknown)?;
        let media_type = version.metadata.get("mediaType").and_then(Value::as_str).unwrap_or(INDEX_MEDIA_TYPE);
        let body = if head { Body::empty() } else { Body::from(self.gantry.blobs.read(&digest).await?) };
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, media_type)
            .header(header::CONTENT_LENGTH, version.size)
            .header("docker-content-digest", digest.as_str())
            .body(body)
            .expect("valid response"))
    }

    async fn put_manifest(&self, reference: &str, body: Body) -> Result<Response> {
        let bytes = to_bytes(body, MANIFEST_LIMIT)
            .await
            .map_err(|_| OciError::new(StatusCode::PAYLOAD_TOO_LARGE, "SIZE_INVALID", "manifest exceeds 4 MiB"))?;
        let doc: Value = serde_json::from_slice(&bytes)
            .map_err(|e| OciError::manifest_invalid(format!("manifest is not JSON: {e}")))?;
        let media_type = doc
            .get("mediaType")
            .and_then(Value::as_str)
            .or_else(|| header_str(self.headers, header::CONTENT_TYPE))
            .ok_or_else(|| OciError::manifest_invalid("manifest has no media type"))?
            .to_owned();
        let algorithm = if reference.contains(':') { parse_digest(reference)?.algorithm() } else { Algorithm::Sha256 };
        let digest = {
            let mut hasher = Hasher::new(algorithm);
            hasher.update(&bytes);
            hasher.finish()
        };
        let tag = if reference.contains(':') {
            if parse_digest(reference)? != digest {
                return Err(OciError::digest_invalid(format!("manifest digest is {digest}, not {reference}")));
            }
            None
        } else if names::valid_tag(reference) {
            Some(reference.to_owned())
        } else {
            return Err(OciError::manifest_invalid(format!("invalid tag {reference:?}")));
        };

        let refs = manifest_refs(&doc)?;
        let external = external_layers(&doc);
        let package = self.package().await?;
        for reference in &refs {
            let known = match (&package, reference.kind) {
                (_, RefKind::Subject) => true,
                (_, RefKind::Blob) if external.contains(&reference.digest.as_str()) => true,
                (None, _) => false,
                (Some(p), RefKind::Blob) => self.gantry.meta.package_blob(&p.id, &reference.digest).await?.is_some(),
                (Some(p), RefKind::Manifest) => {
                    self.gantry.meta.version(&p.id, reference.digest.as_str()).await?.is_some()
                }
            };
            if !known {
                return Err(OciError::manifest_blob_unknown(&reference.digest));
            }
        }

        let size = bytes.len() as i64;
        self.gantry.blobs.put_bytes(bytes, algorithm).await?;
        let link = BlobLink { digest: digest.clone(), size, media_type: Some(media_type.clone()) };
        self.gantry.meta.link_blob(&self.repo.registry.id, self.repo.name.package, &link).await?;

        let subject = doc.get("subject").and_then(|s| s.get("digest")).and_then(Value::as_str).map(str::to_owned);
        let artifact_type = doc
            .get("artifactType")
            .or_else(|| doc.get("config").and_then(|c| c.get("mediaType")))
            .cloned()
            .unwrap_or(Value::Null);
        let metadata = json!({
            "mediaType": media_type,
            "artifactType": artifact_type,
            "annotations": doc.get("annotations").cloned().unwrap_or(Value::Null),
            "subject": subject,
        });
        let audit = self.audit(
            "version.publish",
            self.repo.target(&format!("@{digest}")),
            json!({ "tag": tag, "media_type": media_type, "size": size }),
        );
        self.gantry
            .meta
            .publish(
                &Publish {
                    registry_id: self.repo.registry.id.clone(),
                    package_name: self.repo.name.package.to_owned(),
                    version: digest.to_string(),
                    digest: Some(digest.clone()),
                    size,
                    metadata,
                    refs,
                    tags: tag.into_iter().collect(),
                    created_by: self.ctx.actor_id(),
                },
                &audit,
            )
            .await?;

        let mut response = Response::builder()
            .status(StatusCode::CREATED)
            .header(header::LOCATION, self.location(&format!("/manifests/{digest}")))
            .header("docker-content-digest", digest.as_str());
        if let Some(subject) = subject {
            response = response.header("oci-subject", subject);
        }
        Ok(response.body(Body::empty()).expect("valid response"))
    }

    async fn delete_manifest(&self, reference: &str) -> Result<Response> {
        let package = self.package().await?.ok_or_else(OciError::manifest_unknown)?;
        if reference.contains(':') {
            let digest = parse_digest(reference)?;
            let version =
                self.gantry.meta.version(&package.id, digest.as_str()).await?.ok_or_else(OciError::manifest_unknown)?;
            let audit = self.audit("version.delete", self.repo.target(&format!("@{digest}")), json!({}));
            self.gantry.meta.delete_version(&version.id, &audit).await?;
        } else {
            let audit = self.audit("tag.delete", self.repo.target(&format!(":{reference}")), json!({}));
            if !self.gantry.meta.delete_tag(&package.id, reference, &audit).await? {
                return Err(OciError::manifest_unknown());
            }
        }
        Ok(StatusCode::ACCEPTED.into_response())
    }

    async fn get_blob(&self, digest: &str, head: bool) -> Result<Response> {
        let digest = parse_digest(digest)?;
        let package = self.package().await?.ok_or_else(OciError::blob_unknown)?;
        let link = self.gantry.meta.package_blob(&package.id, &digest).await?.ok_or_else(OciError::blob_unknown)?;
        let size = link.size as u64;
        let range = header_str(self.headers, header::RANGE).and_then(|r| parse_range(r, size));
        let response = Response::builder()
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::ACCEPT_RANGES, "bytes")
            .header("docker-content-digest", digest.as_str());
        if head {
            return Ok(response.header(header::CONTENT_LENGTH, size).body(Body::empty()).expect("valid response"));
        }
        let read = self.gantry.blobs.get(&digest, range.clone()).await.map_err(|err| match err {
            gantry_core::Error::NotFound(_) => OciError::blob_unknown(),
            err => err.into(),
        })?;
        let response = match range {
            Some(_) => response.status(StatusCode::PARTIAL_CONTENT).header(
                header::CONTENT_RANGE,
                format!("bytes {}-{}/{}", read.range.start, read.range.end - 1, read.size),
            ),
            None => response.status(StatusCode::OK),
        };
        Ok(response
            .header(header::CONTENT_LENGTH, read.range.end - read.range.start)
            .body(Body::from_stream(read.stream))
            .expect("valid response"))
    }

    async fn delete_blob(&self, digest: &str) -> Result<Response> {
        let digest = parse_digest(digest)?;
        let package = self.package().await?.ok_or_else(OciError::blob_unknown)?;
        let audit = self.audit("blob.delete", self.repo.target(&format!("@{digest}")), json!({}));
        if !self.gantry.meta.unlink_blob(&package.id, &digest, &audit).await? {
            return Err(OciError::blob_unknown());
        }
        Ok(StatusCode::ACCEPTED.into_response())
    }

    fn blob_created(&self, digest: &Digest) -> Response {
        Response::builder()
            .status(StatusCode::CREATED)
            .header(header::LOCATION, self.location(&format!("/blobs/{digest}")))
            .header("docker-content-digest", digest.as_str())
            .header(header::CONTENT_LENGTH, 0)
            .body(Body::empty())
            .expect("valid response")
    }

    fn upload_accepted(&self, status: StatusCode, id: &str, size: i64) -> Response {
        Response::builder()
            .status(status)
            .header(header::LOCATION, self.location(&format!("/blobs/uploads/{id}")))
            .header(header::RANGE, upload_range(size))
            .header("docker-upload-uuid", id)
            .header(header::CONTENT_LENGTH, 0)
            .body(Body::empty())
            .expect("valid response")
    }

    async fn link(&self, digest: &Digest, size: i64) -> Result<()> {
        let link = BlobLink { digest: digest.clone(), size, media_type: None };
        self.gantry.meta.link_blob(&self.repo.registry.id, self.repo.name.package, &link).await?;
        Ok(())
    }

    /// Links a blob from another repository the caller can read, if it exists there.
    async fn try_mount(&self, digest: &Digest, from: &str) -> Result<bool> {
        let Some(source) = names::split(from) else {
            return Ok(false);
        };
        let Ok((_, registry)) = self.gantry.resolve(source.org, source.registry).await else {
            return Ok(false);
        };
        if registry.format != RegistryFormat::Oci
            || !self.ctx.principal.can(&registry, Some(source.package), Action::Read)
        {
            return Ok(false);
        }
        let Some(package) = self.gantry.meta.package(&registry.id, source.package).await? else {
            return Ok(false);
        };
        let Some(link) = self.gantry.meta.package_blob(&package.id, digest).await? else {
            return Ok(false);
        };
        self.gantry.meta.link_blob(&self.repo.registry.id, self.repo.name.package, &link).await?;
        Ok(true)
    }

    async fn start_upload(&self, body: Body) -> Result<Response> {
        if let (Some(mount), Some(from)) = (self.query.get("mount"), self.query.get("from")) {
            let digest = parse_digest(mount)?;
            if self.try_mount(&digest, from).await? {
                return Ok(self.blob_created(&digest));
            }
        }
        let id = new_id();
        if let Some(digest) = self.query.get("digest") {
            let digest = parse_digest(digest)?;
            let written = self.gantry.blobs.write_part(&id, 0, 0, body.into_data_stream()).await?;
            let parts = i64::from(written > 0);
            if let Err(err) = self.gantry.blobs.finalize(&id, parts, written, &digest).await {
                self.gantry.blobs.discard_upload(&id, parts).await?;
                return Err(err.into());
            }
            self.link(&digest, written as i64).await?;
            return Ok(self.blob_created(&digest));
        }
        let upload = Upload {
            id: id.clone(),
            registry_id: self.repo.registry.id.clone(),
            package_name: self.repo.name.package.to_owned(),
            size: 0,
            parts: 0,
            created_at: chrono::Utc::now(),
        };
        self.gantry.meta.create_upload(&upload).await?;
        Ok(self.upload_accepted(StatusCode::ACCEPTED, &id, 0))
    }

    async fn upload(&self, id: &str) -> Result<Upload> {
        match self.gantry.meta.upload(id).await? {
            Some(upload)
                if upload.registry_id == self.repo.registry.id && upload.package_name == self.repo.name.package =>
            {
                Ok(upload)
            }
            _ => Err(OciError::upload_unknown()),
        }
    }

    async fn upload_status(&self, id: &str) -> Result<Response> {
        let upload = self.upload(id).await?;
        Ok(self.upload_accepted(StatusCode::NO_CONTENT, id, upload.size))
    }

    /// Appends a chunk. A `Content-Range` must start where the upload ends.
    async fn append(&self, upload: &Upload, body: Body) -> Result<Upload> {
        if let Some(range) = header_str(self.headers, header::CONTENT_RANGE) {
            let start = range.trim_start_matches("bytes ").split('-').next().and_then(|s| s.parse::<i64>().ok());
            if start != Some(upload.size) {
                return Err(OciError::new(
                    StatusCode::RANGE_NOT_SATISFIABLE,
                    "BLOB_UPLOAD_INVALID",
                    format!("chunk must start at byte {}", upload.size),
                ));
            }
        }
        let written =
            self.gantry.blobs.write_part(&upload.id, upload.parts, upload.size as u64, body.into_data_stream()).await?;
        if written == 0 {
            return Ok(upload.clone());
        }
        let updated = Upload { size: upload.size + written as i64, parts: upload.parts + 1, ..upload.clone() };
        self.gantry.meta.update_upload(&updated.id, updated.size, updated.parts).await?;
        Ok(updated)
    }

    async fn patch_upload(&self, id: &str, body: Body) -> Result<Response> {
        let upload = self.upload(id).await?;
        let upload = self.append(&upload, body).await?;
        Ok(self.upload_accepted(StatusCode::ACCEPTED, id, upload.size))
    }

    async fn finish_upload(&self, id: &str, body: Body) -> Result<Response> {
        let digest = self
            .query
            .get("digest")
            .ok_or_else(|| OciError::digest_invalid("digest query parameter is required"))
            .and_then(|d| parse_digest(d))?;
        let upload = self.upload(id).await?;
        let upload = self.append(&upload, body).await?;
        self.gantry.blobs.finalize(&upload.id, upload.parts, upload.size as u64, &digest).await?;
        self.link(&digest, upload.size).await?;
        self.gantry.meta.delete_upload(&upload.id).await?;
        Ok(self.blob_created(&digest))
    }

    async fn cancel_upload(&self, id: &str) -> Result<Response> {
        let upload = self.upload(id).await?;
        self.gantry.blobs.discard_upload(&upload.id, upload.parts).await?;
        self.gantry.meta.delete_upload(&upload.id).await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    async fn list_tags(&self) -> Result<Response> {
        let package = self.package().await?.ok_or_else(OciError::name_unknown)?;
        let limit = self.query.get("n").and_then(|n| n.parse::<usize>().ok()).unwrap_or(1000).min(10_000);
        let last = self.query.get("last").map(String::as_str);
        let mut tags =
            if limit == 0 { Vec::new() } else { self.gantry.meta.list_tags(&package.id, last, limit + 1).await? };
        let more = tags.len() > limit;
        tags.truncate(limit);
        let names: Vec<&str> = tags.iter().map(|t| t.name.as_str()).collect();
        let mut response = Json(json!({ "name": self.repo.name.full, "tags": names })).into_response();
        if more && let Some(last) = names.last() {
            let link = format!("</v2/{}/tags/list?n={limit}&last={last}>; rel=\"next\"", self.repo.name.full);
            response.headers_mut().insert(header::LINK, HeaderValue::from_str(&link).expect("valid link"));
        }
        Ok(response)
    }

    async fn referrers(&self, digest: &str) -> Result<Response> {
        let subject = parse_digest(digest)
            .map_err(|_| OciError::new(StatusCode::BAD_REQUEST, "DIGEST_INVALID", "invalid digest"))?;
        let filter = self.query.get("artifactType");
        let versions = match self.package().await? {
            Some(package) => self.gantry.meta.referrers(&package.id, &subject).await?,
            None => Vec::new(),
        };
        let manifests: Vec<Value> = versions
            .iter()
            .filter(|v| {
                filter.is_none_or(|f| v.metadata.get("artifactType").and_then(Value::as_str) == Some(f.as_str()))
            })
            .map(|v| {
                let mut descriptor = json!({
                    "mediaType": v.metadata.get("mediaType"),
                    "digest": v.digest,
                    "size": v.size,
                });
                for field in ["artifactType", "annotations"] {
                    if let Some(value) = v.metadata.get(field).filter(|value| !value.is_null()) {
                        descriptor[field] = value.clone();
                    }
                }
                descriptor
            })
            .collect();
        let body = json!({ "schemaVersion": 2, "mediaType": INDEX_MEDIA_TYPE, "manifests": manifests });
        let mut response = Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, INDEX_MEDIA_TYPE);
        if filter.is_some() {
            response = response.header("oci-filters-applied", "artifactType");
        }
        Ok(response.body(Body::from(body.to_string())).expect("valid response"))
    }
}
