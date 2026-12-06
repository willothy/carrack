//! Serving manifests, rockspecs, rocks, and signatures.

use axum::{
    body::Body,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use carrack_core::{Digest, auth::Action};

use crate::{
    LuaRocksError, Result, manifest,
    names::{Form, RockFile},
    publish::{VersionMeta, media_type},
    registry::Access,
    upstream,
};

pub async fn manifest(access: &Access, lua: Option<&str>, form: Form, headers: &HeaderMap) -> Result<Response> {
    access.authorize(None, Action::Read)?;
    if access.registry.upstream.is_some() && access.reads_every_package() {
        return upstream::manifest(access, lua, form, headers).await;
    }
    // A cache's upstream manifest cannot be narrowed to the caller's grants,
    // so a caller who may read only some packages gets the cached ones.
    Ok(manifest::respond(&access.manifest(lua, form).await?, form, headers))
}

pub async fn file(access: &Access, file: &RockFile) -> Result<Response> {
    access.authorize(Some(&file.name), Action::Read)?;
    let stored = match access.version(&file.name, &file.version).await? {
        Some((_, version)) => VersionMeta::of(&version).and_then(|m| m.files.get(&file.key).cloned()),
        None => None,
    };
    match stored {
        Some(stored) => serve(access, &stored.digest, &file.key).await,
        None if access.registry.upstream.is_some() => upstream::file(access, file).await,
        None => Err(LuaRocksError::not_found(file.file_name())),
    }
}

/// Redirects to a presigned URL when the store presigns downloads, and
/// otherwise streams the file. The redirect is a 302: LuaRocks' own HTTP
/// client follows only 301 and 302.
pub async fn serve(access: &Access, digest: &Digest, key: &str) -> Result<Response> {
    if let Some(url) = access.carrack().blobs.download_url(digest).await {
        return Ok(Response::builder()
            .status(StatusCode::FOUND)
            .header(header::LOCATION, url.as_str())
            .header(header::CACHE_CONTROL, "no-store")
            .body(Body::empty())
            .expect("valid response"));
    }
    let read = access.carrack().blobs.get(digest, None).await?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, media_type(key))
        .header(header::CONTENT_LENGTH, read.size)
        .body(Body::from_stream(read.stream))
        .expect("valid response"))
}
