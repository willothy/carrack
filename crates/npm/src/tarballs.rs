//! Tarball downloads and the tarball delete that ends `npm unpublish name@version`.

use axum::{
    Json,
    body::Body,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::{
    auth::Action,
    upstream::{CACHE_HEADER, CacheStatus},
};
use serde_json::json;

use crate::{Handler, NpmError, Result, names};

impl Handler<'_> {
    /// Pull-through caches fetch tarballs they do not have yet.
    pub(crate) async fn get_tarball(&self, name: &str, file: &str) -> Result<Response> {
        if self.registry.upstream.is_none() {
            return self.cached_tarball(name, file).await;
        }
        match self.cached_tarball(name, file).await {
            Err(err) if err.status == StatusCode::NOT_FOUND => {
                let version = names::version_from_file(name, file).ok_or_else(|| NpmError::not_found(file))?;
                self.proxy_tarball(name, version).await
            }
            Ok(mut response) => {
                response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static(CacheStatus::Hit.as_str()));
                Ok(response)
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) async fn cached_tarball(&self, name: &str, file: &str) -> Result<Response> {
        let package = self.package(name).await?;
        let version = names::version_from_file(name, file).ok_or_else(|| NpmError::not_found(file))?;
        let version =
            self.carrack.meta.version(&package.id, version).await?.ok_or_else(|| NpmError::not_found(file))?;
        let digest = version.digest.ok_or_else(|| NpmError::not_found(file))?;
        self.carrack.meta.package_blob(&package.id, &digest).await?.ok_or_else(|| NpmError::not_found(file))?;
        if let Some(url) = self.carrack.blobs.download_url(&digest).await {
            return Ok(Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(header::LOCATION, url.as_str())
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::empty())
                .expect("valid response"));
        }
        let read = self.carrack.blobs.get(&digest, None).await?;
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::CONTENT_LENGTH, read.size)
            .body(Body::from_stream(read.stream))
            .expect("valid response"))
    }

    /// npm deletes the tarball after removing its version from the document,
    /// so this usually finds nothing left to do. Deleting a tarball whose
    /// version still exists unpublishes that version.
    pub(crate) async fn delete_tarball(&self, name: &str, file: &str, rev: Option<&str>) -> Result<Response> {
        self.require(name, Action::Delete)?;
        let version = names::version_from_file(name, file).ok_or_else(|| NpmError::not_found(file))?;
        self.edit(name, rev, async |current| match current.versions.iter().find(|v| v.version == version) {
            Some(found) => self.unpublish_version(name, &current.package, found).await,
            None => Ok(()),
        })
        .await?;
        Ok(Json(json!({ "ok": true })).into_response())
    }
}
