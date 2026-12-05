//! Pull-through caching of another Maven repository (Maven Central,
//! `https://repo1.maven.org/maven2`).
//!
//! Metadata files are documents, cached with the registry's TTL and served as
//! the upstream wrote them. Files are fetched the first time they are asked
//! for, checked against the upstream's `.sha1` (or `.sha256`) as they stream,
//! and recorded into their version like a deploy. Non-unique snapshot files
//! (`lib-1.0-SNAPSHOT.jar`) change upstream, so they are documents too.

use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::Response,
};
use bytes::Bytes;
use carrack_core::{
    Carrack, Digest, Error,
    audit::{Actor, AuditRecord},
    digest::Algorithm,
    model::{BlobLink, Registry, RegistryFormat, is_maven_snapshot},
    outbound,
    upstream::{self, CacheStatus, Document, Fetched, Source},
};
use futures::{StreamExt, TryStreamExt};
use serde_json::{Value, json};

use crate::{
    MavenError, Result,
    access::Access,
    download::{self, cached, text},
    files::{FileName, Files, Hashes, content_type, parse_checksum},
    path::{Checksum, Coordinates},
    record::{NewFile, record},
};

/// A GET of `path` below the upstream, with its credentials as Basic auth.
fn request(carrack: &Carrack, registry: &Registry, path: &str) -> Result<reqwest::RequestBuilder, Error> {
    let upstream = registry.upstream.as_ref().ok_or_else(|| Error::internal("not a pull-through cache"))?;
    let url = format!("{}/{path}", upstream.url.trim_end_matches('/'));
    let request = carrack.upstream.http.get(&url).map_err(Error::upstream)?;
    Ok(match carrack.upstream.credentials(registry)? {
        Some(credentials) => request.basic_auth(credentials.username.unwrap_or_default(), Some(credentials.password)),
        None => request,
    })
}

/// A document below the upstream, from the cache within the TTL.
async fn cached_document(access: &Access, key: String, path: &str) -> Result<Option<Document>, Error> {
    let (carrack, registry, path) = (access.carrack.clone(), access.registry.clone(), path.to_owned());
    upstream::document(&access.carrack, &access.registry, &key, move |_| request(&carrack, &registry, &path)).await
}

/// Metadata from the upstream. With the upstream down and nothing cached,
/// it is generated from what the cache holds.
pub async fn metadata(
    access: &Access,
    coordinates: &Coordinates,
    path: &str,
    snapshot: Option<&str>,
) -> Result<Option<Document>> {
    match cached_document(access, format!("meta/{path}"), path).await {
        Ok(document) => Ok(document),
        Err(Error::Upstream(message)) => {
            tracing::warn!(path, error = %message, "upstream unavailable; serving metadata of the cached versions");
            match download::generate(access, coordinates, snapshot).await? {
                Some(xml) => Ok(Some(Document { body: Bytes::from(xml), status: CacheStatus::Stale })),
                None => Err(Error::Upstream(message).into()),
            }
        }
        Err(err) => Err(err.into()),
    }
}

/// The upstream's checksum of `path`, or `None` when it publishes none.
async fn upstream_checksum(
    carrack: &Carrack,
    registry: &Registry,
    path: &str,
    checksum: Checksum,
) -> Result<Option<String>, Error> {
    let request = request(carrack, registry, &format!("{path}.{}", checksum.extension()))?;
    let response = upstream::send(RegistryFormat::Maven, request).await?;
    match response.status() {
        StatusCode::NOT_FOUND | StatusCode::GONE => return Ok(None),
        status if !status.is_success() => return Err(Error::upstream(format!("{} answered {status}", response.url()))),
        _ => {}
    }
    let url = response.url().clone();
    let body =
        response.bytes().await.map_err(|err| Error::upstream(format!("reading {url}: {}", outbound::describe(err))))?;
    parse_checksum(&body, checksum)
        .map(Some)
        .ok_or_else(|| Error::upstream(format!("{url} is not a {} checksum", checksum.extension())))
}

/// The checksum a fetched file must match: the upstream's SHA-1, or its
/// SHA-256 when it publishes no SHA-1.
async fn expected_checksum(
    carrack: &Carrack,
    registry: &Registry,
    path: &str,
) -> Result<Option<(Checksum, String)>, Error> {
    if let Some(sha1) = upstream_checksum(carrack, registry, path, Checksum::Sha1).await? {
        return Ok(Some((Checksum::Sha1, sha1)));
    }
    let sha256 = upstream_checksum(carrack, registry, path, Checksum::Sha256).await?;
    if sha256.is_none() {
        tracing::warn!(path, "the upstream publishes no checksum for this file; caching it unverified");
    }
    Ok(sha256.map(|sha256| (Checksum::Sha256, sha256)))
}

/// Serves a file the cache does not hold yet, or its checksum.
pub async fn file(
    access: &Access,
    coordinates: &Coordinates,
    dir: &str,
    file: &str,
    name: &FileName,
    checksum: Option<Checksum>,
) -> Result<Response> {
    let path = format!("{}/{dir}/{file}", coordinates.dir());
    if name.version == dir && is_maven_snapshot(dir) {
        let full = match checksum {
            Some(checksum) => format!("{path}.{}", checksum.extension()),
            None => path.clone(),
        };
        let document = cached_document(access, format!("file/{full}"), &full)
            .await?
            .ok_or_else(|| MavenError::not_found(&full))?;
        let response = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, content_type(&full))
            .body(Body::from(document.body))
            .expect("valid response");
        return Ok(cached(response, document.status));
    }
    if let Some(checksum) = checksum {
        // A client asking for a checksum first (Gradle does) gets the
        // upstream's without fetching the file.
        let value = upstream_checksum(&access.carrack, &access.registry, &path, checksum)
            .await?
            .ok_or_else(|| MavenError::not_found(&path))?;
        return Ok(cached(text(value), CacheStatus::Miss));
    }
    // The checksum is read inside the shared fetch, so concurrent requests
    // for the file make one round of upstream requests between them.
    let hashes: Arc<Mutex<Hashes>> = Arc::default();
    let expected: Arc<Mutex<Option<(Checksum, String)>>> = Arc::default();
    let (carrack, registry, path_) = (access.carrack.clone(), access.registry.clone(), path.clone());
    let (hashing, expecting) = (hashes.clone(), expected.clone());
    let open = move || async move {
        *expecting.lock().expect("checksum poisoned") = expected_checksum(&carrack, &registry, &path_).await?;
        let response = upstream::send(RegistryFormat::Maven, request(&carrack, &registry, &path_)?).await?;
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::GONE => Err(Error::not_found(path_)),
            status if status.is_success() => Ok(Source {
                size: response.content_length(),
                body: response
                    .bytes_stream()
                    .map_err(|err| Error::upstream(outbound::describe(err)))
                    .inspect_ok(move |chunk| hashing.lock().expect("hashes poisoned").update(chunk))
                    .boxed(),
            }),
            status => Err(Error::upstream(format!("{} answered {status}", response.url()))),
        }
    };
    let (checked, shown) = (hashes.clone(), path.clone());
    let check = move |digest: &Digest, size: u64| {
        let Some((checksum, wanted)) = expected.lock().expect("checksum poisoned").take() else { return Ok(()) };
        let file = checked.lock().expect("hashes poisoned").clone().finish(digest, size);
        match file.checksum(checksum) == wanted {
            true => Ok(()),
            false => Err(Error::upstream(format!(
                "the upstream sent {shown} with {} {}, not its published {wanted}; refusing to cache it",
                checksum.extension(),
                file.checksum(checksum)
            ))),
        }
    };
    let (carrack, registry) = (access.carrack.clone(), access.registry.clone());
    let (package, version, file_name) = (coordinates.package(), name.version.clone(), file.to_owned());
    let org_target = format!("{}/{}/{}@{}", access.org, access.registry.slug, coordinates.package(), name.version);
    let recorded = hashes.clone();
    let save = move |digest: Digest, size: u64| async move {
        let stored = recorded.lock().expect("hashes poisoned").clone().finish(&digest, size);
        let link = BlobLink { digest, size: size as i64, media_type: Some(content_type(&file_name).to_owned()) };
        carrack.link_blob(&registry, &package, &link).await?;
        let upstream = registry.upstream.as_ref().map(|u| u.url.clone());
        let audit = |action: &str, details: Value| AuditRecord {
            org_id: Some(registry.org_id.clone()),
            actor: Actor::system(),
            action: action.to_owned(),
            target: org_target.clone(),
            details: json!({ "upstream": upstream, "details": details }),
            ip: None,
            user_agent: None,
        };
        let new = NewFile {
            registry: &registry,
            package: &package,
            version: &version,
            name: &file_name,
            file: stored,
            created_by: None,
            audit: &audit,
            verb: "cache",
        };
        record(&carrack, new).await.map(drop).map_err(|err| Error::conflict(err.message))
    };
    let key = format!("{}/file/{path}", access.registry.id);
    match upstream::fetch_blob(&access.carrack, key, Algorithm::Sha256, open, check, save).await? {
        Fetched::Streaming { size, body } => {
            let mut response =
                Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, content_type(file));
            if let Some(size) = size {
                response = response.header(header::CONTENT_LENGTH, size);
            }
            Ok(cached(response.body(Body::from_stream(body)).expect("valid response"), CacheStatus::Miss))
        }
        Fetched::Stored => {
            let package = access.carrack.meta.package(&access.registry.id, &coordinates.package()).await?;
            let version = match package {
                Some(package) => access.carrack.meta.version(&package.id, &name.version).await?,
                None => None,
            };
            let stored = version
                .and_then(|v| Files::of(&v.metadata).files.remove(file))
                .ok_or_else(|| MavenError::not_found(&path))?;
            Ok(cached(download::serve(access, &stored, file, None).await?, CacheStatus::Miss))
        }
    }
}
