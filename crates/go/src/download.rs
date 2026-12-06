//! `@v/<version>.info`, `.mod`, and `.zip` for versions a registry has.

use axum::{
    Json,
    body::Body,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::{
    Digest,
    auth::Action,
    model::Version,
    upstream::{CACHE_HEADER, CacheStatus},
};

use crate::{GoError, Result, access::Access, metadata::Metadata, upstream};

/// Which file of a module version a request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum File {
    Info,
    Mod,
    Zip,
}

fn metadata(version: &Version) -> Result<Metadata> {
    Metadata::of(version).ok_or_else(|| GoError::new(StatusCode::INTERNAL_SERVER_ERROR, "version metadata is damaged"))
}

pub fn info_of(version: &Version) -> Result<Response> {
    Ok(Json(metadata(version)?.info).into_response())
}

pub async fn get(access: &Access, module: &str, version: &str, file: File) -> Result<Response> {
    access.authorize(Some(module), Action::Read)?;
    let Some(found) = access.version(module, version).await? else {
        if access.registry.upstream.is_some() {
            return upstream::get(access, module, version, file).await;
        }
        return Err(missing(access, module, version).await?);
    };
    let mut response = match file {
        File::Info => info_of(&found)?,
        File::Mod => go_mod(access, &metadata(&found)?.go_mod).await?,
        File::Zip => {
            let digest =
                found.digest.as_ref().ok_or_else(|| GoError::not_found(format!("not found: {module}@{version}")))?;
            zip(access, digest).await?
        }
    };
    if access.registry.upstream.is_some() {
        response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static(CacheStatus::Hit.as_str()));
    }
    Ok(response)
}

/// A version this registry does not have. For a module it has (or had), 403:
/// 404 and 410 would send the go command on to the next GOPROXY entry, where
/// anyone who registered the same path publicly could answer with their own
/// code. Only modules this registry has never seen get 404.
async fn missing(access: &Access, module: &str, version: &str) -> Result<GoError> {
    let tombstones = access.carrack.meta.version_tombstones(&access.registry.id, module).await?;
    let place = format!("{}/{}", access.org, access.registry.slug);
    if let Some(deleted) = tombstones.iter().find(|t| t.version == version) {
        return Ok(GoError::new(
            StatusCode::FORBIDDEN,
            format!(
                "gone: {module}@{version} was deleted from {place} on {}; {place} owns {module}, so no other proxy is asked",
                deleted.deleted_at.format("%Y-%m-%dT%H:%M:%SZ")
            ),
        ));
    }
    if !tombstones.is_empty() || access.package(module).await?.is_some() {
        return Ok(GoError::new(
            StatusCode::FORBIDDEN,
            format!(
                "not found: {module}@{version} is not in {place}; {place} owns {module}, so no other proxy is asked"
            ),
        ));
    }
    Ok(GoError::not_found(format!("not found: {module}@{version}")))
}

pub async fn go_mod(access: &Access, digest: &Digest) -> Result<Response> {
    let body = access.carrack.blobs.read(digest).await?;
    Ok(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response())
}

/// Redirects to a presigned URL when the store presigns downloads, and
/// otherwise streams the zip. The caller has authorized the read.
pub async fn zip(access: &Access, digest: &Digest) -> Result<Response> {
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
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::CONTENT_LENGTH, read.size)
        .body(Body::from_stream(read.stream))
        .expect("valid response"))
}
