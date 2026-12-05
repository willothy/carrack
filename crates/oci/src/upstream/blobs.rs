//! Blobs from the upstream: streamed to the first client while they are
//! written to the blob store, and linked once their digest verifies.

use axum::{
    body::Body,
    http::{HeaderValue, StatusCode, header},
    response::Response,
};
use carrack_core::{
    Digest, Error,
    model::BlobLink,
    outbound,
    upstream::{self, CACHE_HEADER, CacheStatus, Fetched, Source},
};
use futures::{StreamExt, TryStreamExt};
use reqwest::Method;

use super::Remote;
use crate::{Handler, OciError};

fn unknown_blob(err: Error) -> OciError {
    match err {
        Error::NotFound(_) => OciError::blob_unknown(),
        err => err.into(),
    }
}

impl Handler<'_> {
    /// A blob this repository has not cached yet. `HEAD` asks the upstream
    /// without fetching; content another repository already stored is linked
    /// once the upstream confirms it has it; anything else is fetched.
    pub(crate) async fn proxy_blob(&self, digest: &Digest, head: bool) -> crate::Result<Response> {
        let remote = Remote::new(self.carrack, &self.repo.registry, &self.repo.name)?;
        let stored = self.carrack.blobs.size(digest).await?;
        if head || stored.is_some() {
            let size = remote.head_blob(digest).await.map_err(unknown_blob)?;
            let Some(stored) = stored else {
                let mut response = Response::builder()
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header("docker-content-digest", digest.as_str())
                    .header(CACHE_HEADER, CacheStatus::Miss.as_str());
                if let Some(size) = size {
                    response = response.header(header::CONTENT_LENGTH, size);
                }
                return Ok(response.body(Body::empty()).expect("valid response"));
            };
            let link = BlobLink { digest: digest.clone(), size: stored as i64, media_type: None };
            self.carrack.link_blob(&self.repo.registry, self.repo.name.package, &link).await?;
            return self.cached_blob(digest, stored, head).await;
        }

        let key = format!("{}/blob/{}@{digest}", self.repo.registry.id, self.repo.name.package);
        let (expected, wanted) = (digest.clone(), digest.clone());
        let (carrack, registry, package) =
            (self.carrack.clone(), self.repo.registry.clone(), self.repo.name.package.to_owned());
        let fetched = upstream::fetch_blob(
            self.carrack,
            key,
            digest.algorithm(),
            move || async move { remote.open_blob(&wanted).await },
            move |actual, _| match actual == &expected {
                true => Ok(()),
                false => Err(Error::upstream(format!(
                    "the upstream sent content whose digest is {actual} for blob {expected}; refusing to cache it"
                ))),
            },
            move |digest, size| async move {
                let link = BlobLink { digest, size: size as i64, media_type: None };
                carrack.link_blob(&registry, &package, &link).await.map(drop)
            },
        )
        .await
        .map_err(unknown_blob)?;
        match fetched {
            Fetched::Streaming { size, body } => {
                let mut response = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header("docker-content-digest", digest.as_str())
                    .header(CACHE_HEADER, CacheStatus::Miss.as_str());
                if let Some(size) = size {
                    response = response.header(header::CONTENT_LENGTH, size);
                }
                Ok(response.body(Body::from_stream(body)).expect("valid response"))
            }
            Fetched::Stored => {
                let size = self.carrack.blobs.size(digest).await?.ok_or_else(OciError::blob_unknown)?;
                self.cached_blob(digest, size, false).await
            }
        }
    }

    async fn cached_blob(&self, digest: &Digest, size: u64, head: bool) -> crate::Result<Response> {
        let mut response = self.serve_blob(digest, size, head).await?;
        response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static(CacheStatus::Miss.as_str()));
        Ok(response)
    }
}

impl Remote {
    /// The blob's size, if the upstream has it.
    async fn head_blob(&self, digest: &Digest) -> carrack_core::Result<Option<u64>> {
        let response = self.send(Method::HEAD, &format!("blobs/{digest}"), None).await?;
        match response.status() {
            StatusCode::NOT_FOUND => Err(Error::not_found(format!("blob {digest}"))),
            status if status.is_success() => Ok(response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.parse().ok())),
            status => Err(Error::upstream(format!("{}@{digest}: the upstream answered {status}", self.repository))),
        }
    }

    async fn open_blob(&self, digest: &Digest) -> carrack_core::Result<Source> {
        let response = self.send(Method::GET, &format!("blobs/{digest}"), None).await?;
        match response.status() {
            StatusCode::NOT_FOUND => Err(Error::not_found(format!("blob {digest}"))),
            status if status.is_success() => Ok(Source {
                size: response.content_length(),
                body: response.bytes_stream().map_err(|err| Error::upstream(outbound::describe(err))).boxed(),
            }),
            status => Err(Error::upstream(format!("{}@{digest}: the upstream answered {status}", self.repository))),
        }
    }
}
