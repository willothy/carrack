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
use futures::StreamExt;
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

/// The largest `maven-metadata.xml` read from an upstream.
const METADATA_LIMIT: usize = 16 << 20;

/// The largest checksum file read from an upstream: a hex digest, and
/// perhaps a file name after it.
const CHECKSUM_LIMIT: usize = 4 << 10;

/// Metadata below the upstream, from the cache within the TTL.
async fn cached_metadata(access: &Access, path: &str) -> Result<Option<Document>, Error> {
    let (carrack, registry, path_) = (access.carrack.clone(), access.registry.clone(), path.to_owned());
    let key = format!("meta/{path}");
    let fetch = move |_: &carrack_core::outbound::Client| request(&carrack, &registry, &path_);
    upstream::document_capped(&access.carrack, &access.registry, &key, METADATA_LIMIT, fetch).await
}

/// Metadata from the upstream. With the upstream down and nothing cached,
/// it is generated from what the cache holds.
pub async fn metadata(
    access: &Access,
    coordinates: &Coordinates,
    path: &str,
    snapshot: Option<&str>,
) -> Result<Option<Document>> {
    match cached_metadata(access, path).await {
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
    let body = upstream::read_capped(response, CHECKSUM_LIMIT).await?;
    parse_checksum(&body, checksum)
        .map(Some)
        .ok_or_else(|| Error::upstream(format!("{url} is not a {} checksum", checksum.extension())))
}

/// Every checksum a fetched file must match: each of the SHA-1, SHA-256,
/// and SHA-512 the upstream publishes. A file with none of them is refused
/// (MD5 alone does not count), so nothing is cached unverified.
async fn expected_checksums(
    carrack: &Carrack,
    registry: &Registry,
    path: &str,
) -> Result<Vec<(Checksum, String)>, Error> {
    let (sha1, sha256, sha512) = futures::try_join!(
        upstream_checksum(carrack, registry, path, Checksum::Sha1),
        upstream_checksum(carrack, registry, path, Checksum::Sha256),
        upstream_checksum(carrack, registry, path, Checksum::Sha512),
    )?;
    let expected: Vec<(Checksum, String)> =
        [(Checksum::Sha1, sha1), (Checksum::Sha256, sha256), (Checksum::Sha512, sha512)]
            .into_iter()
            .filter_map(|(checksum, value)| value.map(|value| (checksum, value)))
            .collect();
    if expected.is_empty() {
        return Err(Error::upstream(format!(
            "the upstream publishes no SHA-1, SHA-256, or SHA-512 for {path}; refusing to cache it unverified"
        )));
    }
    Ok(expected)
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
        // A non-unique snapshot file changes in place upstream, so there is
        // nothing to verify it against; clients resolve snapshots through
        // their metadata to timestamped builds, which are cached.
        return Err(MavenError::not_found(format!(
            "{path}: caches hold timestamped snapshot builds; resolve {dir} through its maven-metadata.xml"
        )));
    }
    if let Some(checksum) = checksum {
        // A client asking for a checksum first (Gradle does) gets the
        // upstream's without fetching the file.
        let value = upstream_checksum(&access.carrack, &access.registry, &path, checksum)
            .await?
            .ok_or_else(|| MavenError::not_found(&path))?;
        return Ok(cached(text(value), CacheStatus::Miss));
    }
    // The checksums are read inside the shared fetch, so concurrent requests
    // for the file make one round of upstream requests between them.
    let hashes: Arc<Mutex<Hashes>> = Arc::default();
    let expected: Arc<Mutex<Vec<(Checksum, String)>>> = Arc::default();
    let limit = access.carrack.body_limits.maven_file;
    let (carrack, registry, path_) = (access.carrack.clone(), access.registry.clone(), path.clone());
    let (hashing, expecting) = (hashes.clone(), expected.clone());
    let open = move || async move {
        let response = upstream::send(RegistryFormat::Maven, request(&carrack, &registry, &path_)?).await?;
        let size = response.content_length();
        let shown = path_.clone();
        let too_large =
            move || Error::upstream(format!("{shown} is larger than CARRACK_MAVEN_FILE_LIMIT ({limit} bytes)"));
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::GONE => Err(Error::not_found(path_)),
            _ if size.is_some_and(|size| size > limit) => Err(too_large()),
            status if status.is_success() => {
                // Only for a file that exists: one without checksums is refused, a missing one is a 404.
                *expecting.lock().expect("checksum poisoned") = expected_checksums(&carrack, &registry, &path_).await?;
                let mut read = 0u64;
                let body = response.bytes_stream().map(move |chunk| {
                    let chunk = chunk.map_err(|err| Error::upstream(outbound::describe(err)))?;
                    read += chunk.len() as u64;
                    if read > limit {
                        return Err(too_large());
                    }
                    hashing.lock().expect("hashes poisoned").update(&chunk);
                    Ok(chunk)
                });
                Ok(Source { size, body: body.boxed() })
            }
            status => Err(Error::upstream(format!("{} answered {status}", response.url()))),
        }
    };
    let (checked, shown) = (hashes.clone(), path.clone());
    let check = move |digest: &Digest, size: u64| {
        let file = checked.lock().expect("hashes poisoned").clone().finish(digest, size);
        let expected = std::mem::take(&mut *expected.lock().expect("checksum poisoned"));
        match expected.iter().find(|(checksum, wanted)| file.checksum(*checksum) != wanted) {
            None => Ok(()),
            Some((checksum, wanted)) => Err(Error::upstream(format!(
                "the upstream sent {shown} with {} {}, not its published {wanted}; refusing to cache it",
                checksum.extension(),
                file.checksum(*checksum)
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
