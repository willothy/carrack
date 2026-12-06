//! Reads: files and their checksums, and the generated metadata.

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::Response,
};
use bytes::Bytes;
use carrack_core::{
    auth::Action,
    model::{Version, is_maven_snapshot},
    upstream::{CACHE_HEADER, CacheStatus},
};

use crate::{
    MavenError, Result,
    access::Access,
    files::{CONTENT_TYPE, FileName, Files, StoredFile, checksum_of},
    metadata,
    path::{Checksum, Coordinates, METADATA, Target},
    upstream,
};

pub async fn get(access: &Access, target: Target, checksum: Option<Checksum>) -> Result<Response> {
    match target {
        Target::ArtifactMetadata(coordinates) => {
            access.authorize(Some(&coordinates.package()), Action::Read)?;
            let path = format!("{}/{METADATA}", coordinates.dir());
            document(access, &coordinates, &path, None, checksum).await
        }
        Target::SnapshotMetadata(coordinates, dir) => {
            access.authorize(Some(&coordinates.package()), Action::Read)?;
            let path = format!("{}/{dir}/{METADATA}", coordinates.dir());
            document(access, &coordinates, &path, Some(&dir), checksum).await
        }
        Target::File { coordinates, dir, file } => {
            access.authorize(Some(&coordinates.package()), Action::Read)?;
            let not_found = || MavenError::not_found(format!("{}/{dir}/{file}", coordinates.dir()));
            let name = FileName::parse(&coordinates.artifact, &dir, &file).map_err(|_| not_found())?;
            if let Some(stored) = find(access, &coordinates, &dir, &file, &name).await? {
                let response = serve(access, &stored, checksum).await?;
                return Ok(match access.registry.upstream {
                    Some(_) => cached(response, CacheStatus::Hit),
                    None => response,
                });
            }
            if access.registry.upstream.is_some() {
                return upstream::file(access, &coordinates, &dir, &file, &name, checksum).await;
            }
            Err(not_found())
        }
    }
}

/// The versions of a package, or none when it does not exist.
pub async fn versions(access: &Access, coordinates: &Coordinates) -> Result<Vec<Version>> {
    match access.carrack.meta.package(&access.registry.id, &coordinates.package()).await? {
        Some(package) => Ok(access.carrack.meta.list_versions(&package.id).await?),
        None => Ok(Vec::new()),
    }
}

/// Finds a stored file. A non-unique snapshot name (`lib-1.0-SNAPSHOT.jar`)
/// that was never deployed as such resolves to the newest build's file, as
/// the snapshot's metadata would.
async fn find(
    access: &Access,
    coordinates: &Coordinates,
    dir: &str,
    file: &str,
    name: &FileName,
) -> Result<Option<StoredFile>> {
    let meta = &access.carrack.meta;
    let Some(package) = meta.package(&access.registry.id, &coordinates.package()).await? else {
        return Ok(None);
    };
    if let Some(version) = meta.version(&package.id, &name.version).await?
        && let Some(stored) = Files::of(&version.metadata).files.remove(file)
    {
        return Ok(Some(stored));
    }
    if name.version != dir || !is_maven_snapshot(dir) {
        return Ok(None);
    }
    let tail = &file[coordinates.artifact.len() + 1 + dir.len()..];
    let mut builds: Vec<Version> =
        meta.list_versions(&package.id).await?.into_iter().filter(|v| metadata::dir_of(&v.version) == dir).collect();
    builds.reverse();
    Ok(builds.into_iter().find_map(|build| {
        Files::of(&build.metadata).files.remove(&format!("{}-{}{tail}", coordinates.artifact, build.version))
    }))
}

/// Serves a stored file, or its checksum. Files redirect to a presigned URL
/// when the store presigns downloads.
pub async fn serve(access: &Access, stored: &StoredFile, checksum: Option<Checksum>) -> Result<Response> {
    if let Some(checksum) = checksum {
        return Ok(text(stored.checksum(checksum).to_owned()));
    }
    let digest = stored.digest();
    if let Some(url) = access.carrack.blobs.download_url(&digest).await {
        return Ok(Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(header::LOCATION, url.as_str())
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .expect("valid response"));
    }
    let read = access.carrack.blobs.get(&digest, None).await?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, CONTENT_TYPE)
        .header(header::CONTENT_LENGTH, read.size)
        .header(header::LAST_MODIFIED, stored.updated_at.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
        .header(header::ETAG, format!("\"{}\"", stored.sha1))
        .header("x-checksum-sha1", &stored.sha1)
        .header("x-checksum-sha256", &stored.sha256)
        .body(Body::from_stream(read.stream))
        .expect("valid response"))
}

pub fn text(body: String) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain")
        .body(Body::from(body))
        .expect("valid response")
}

/// Serves metadata, generated from the versions (or for a cache, the
/// upstream's), or one of its checksums, computed over the same bytes.
async fn document(
    access: &Access,
    coordinates: &Coordinates,
    path: &str,
    snapshot: Option<&str>,
    checksum: Option<Checksum>,
) -> Result<Response> {
    let (body, status) = match access.registry.upstream {
        Some(_) => match upstream::metadata(access, coordinates, path, snapshot).await? {
            Some(document) => (document.body, Some(document.status)),
            None => return Err(MavenError::not_found(path)),
        },
        None => (
            Bytes::from(generate(access, coordinates, snapshot).await?.ok_or_else(|| MavenError::not_found(path))?),
            None,
        ),
    };
    let mut response = match checksum {
        Some(checksum) => text(checksum_of(&body, checksum)),
        None => Response::builder()
            .status(StatusCode::OK)
            // An upstream's document is served as bytes; Carrack's own is escaped XML.
            .header(header::CONTENT_TYPE, if status.is_some() { CONTENT_TYPE } else { "application/xml" })
            .body(Body::from(body))
            .expect("valid response"),
    };
    if let Some(status) = status {
        response.headers_mut().insert(CACHE_HEADER, status.as_str().parse().expect("a valid header"));
    }
    Ok(response)
}

/// Metadata generated from what this registry holds.
pub async fn generate(access: &Access, coordinates: &Coordinates, snapshot: Option<&str>) -> Result<Option<String>> {
    let versions = versions(access, coordinates).await?;
    Ok(match snapshot {
        Some(dir) => metadata::snapshot(coordinates, dir, &versions),
        None => metadata::artifact(coordinates, &versions),
    })
}

/// Marks a response as served from the cache.
pub fn cached(mut response: Response, status: CacheStatus) -> Response {
    response.headers_mut().insert(CACHE_HEADER, status.as_str().parse().expect("a valid header"));
    response
}
