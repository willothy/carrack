//! Downloads: distribution files and their METADATA (PEP 658).

use axum::{
    body::Body,
    extract::Path,
    http::{StatusCode, header},
    response::Response,
};
use carrack_core::{Digest, auth::Action};
use serde::Deserialize;

use crate::{PypiError, Result, dist::Dist, names, registry::Access, upstream};

#[derive(Deserialize)]
pub struct FilePath {
    project: String,
    filename: String,
}

/// `/files/{project}/{filename}`, and `{filename}.metadata` for a wheel's
/// METADATA. Yanked files stay downloadable, as PEP 592 requires.
pub async fn download(access: Access, Path(path): Path<FilePath>) -> Result<Response> {
    let project = names::normalize(&path.project);
    access.authorize(Some(&project), Action::Read)?;
    if let Some(filename) = path.filename.strip_suffix(".metadata") {
        return metadata(&access, &project, filename).await;
    }
    let meta = &access.carrack.meta;
    let version = match meta.package(&access.registry.id, &project).await? {
        Some(package) => meta.version(&package.id, &path.filename).await?,
        None => None,
    };
    match version.and_then(|v| v.digest) {
        Some(digest) => serve(&access, &digest).await,
        None if access.registry.upstream.is_some() => upstream::download(&access, &project, &path.filename).await,
        None => Err(PypiError::not_found(format!("file {} of project {project}", path.filename))),
    }
}

async fn metadata(access: &Access, project: &str, filename: &str) -> Result<Response> {
    if access.registry.upstream.is_some() {
        return upstream::metadata(access, project, filename).await;
    }
    let missing = || PypiError::not_found(format!("metadata of {filename} in project {project}"));
    let meta = &access.carrack.meta;
    let package = meta.package(&access.registry.id, project).await?.ok_or_else(missing)?;
    let version = meta.version(&package.id, filename).await?.ok_or_else(missing)?;
    let hash = Dist::of(&version).and_then(|d| d.core_metadata).ok_or_else(missing)?;
    let digest: Digest = format!("sha256:{hash}").parse()?;
    let body = access.carrack.blobs.read(&digest).await?;
    Ok(metadata_response(body))
}

pub(crate) fn metadata_response(body: bytes::Bytes) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, body.len())
        .body(Body::from(body))
        .expect("valid response")
}

/// Redirects to a presigned URL when the store presigns downloads, and
/// otherwise streams the file. The caller has authorized the read.
pub(crate) async fn serve(access: &Access, digest: &Digest) -> Result<Response> {
    if let Some(url) = access.carrack.blobs.download_url(digest).await {
        return Ok(Response::builder()
            .status(StatusCode::TEMPORARY_REDIRECT)
            .header(header::LOCATION, url.as_str())
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .expect("valid response"));
    }
    let read = access.carrack.blobs.get(digest, None).await?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, read.size)
        .body(Body::from_stream(read.stream))
        .expect("valid response"))
}
