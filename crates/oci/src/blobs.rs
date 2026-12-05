use std::ops::Range;

use axum::{
    body::Body,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::Digest;
use serde_json::json;

use crate::{Handler, OciError, Result};

/// Parses `bytes=start-end` (inclusive) into an exclusive range within `size`.
fn parse_range(value: &str, size: u64) -> Option<Range<u64>> {
    let (start, end) = value.strip_prefix("bytes=")?.split_once('-')?;
    let start: u64 = start.parse().ok()?;
    let last = size.checked_sub(1)?;
    let end = if end.is_empty() { last } else { end.parse::<u64>().ok()?.min(last) };
    (start <= end).then_some(start..end + 1)
}

impl Handler<'_> {
    pub(crate) async fn get_blob(&self, digest: &Digest, head: bool) -> Result<Response> {
        let link = match self.package().await? {
            Some(package) => self.carrack.meta.package_blob(&package.id, digest).await?,
            None => None,
        };
        let link = match link {
            Some(link) => link,
            None if self.repo.registry.upstream.is_some() => return self.proxy_blob(digest, head).await,
            None => return Err(OciError::blob_unknown()),
        };
        // A manifest is linked as a blob too: serve its bytes here only as
        // the manifest routes would.
        if !head
            && self.carrack.meta.signature_policy(&self.repo.registry.id).await?.is_some()
            && let Some(package) = self.package().await?
            && let Some(version) = self.carrack.meta.version(&package.id, digest.as_str()).await?
        {
            self.check_signature(&package, &version, true).await?;
        }
        self.serve_blob(digest, link.size as u64, head).await
    }

    /// Serves a blob this repository links, honoring a `Range` header. A
    /// whole-blob GET is redirected to a presigned URL when the store
    /// presigns downloads; `HEAD` and ranges are always answered here.
    pub(crate) async fn serve_blob(&self, digest: &Digest, size: u64, head: bool) -> Result<Response> {
        let response = Response::builder()
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(header::ACCEPT_RANGES, "bytes")
            .header("docker-content-digest", digest.as_str());
        if head {
            return Ok(response.header(header::CONTENT_LENGTH, size).body(Body::empty()).expect("valid response"));
        }
        if !self.headers.contains_key(header::RANGE)
            && let Some(url) = self.carrack.blobs.download_url(digest).await
        {
            return Ok(Response::builder()
                .status(StatusCode::TEMPORARY_REDIRECT)
                .header(header::LOCATION, url.as_str())
                .header(header::CACHE_CONTROL, "no-store")
                .header("docker-content-digest", digest.as_str())
                .body(Body::empty())
                .expect("valid response"));
        }
        let range = self.headers.get(header::RANGE).and_then(|v| v.to_str().ok()).and_then(|r| parse_range(r, size));
        let read = self.carrack.blobs.get(digest, range.clone()).await.map_err(|err| match err {
            carrack_core::Error::NotFound(_) => OciError::blob_unknown(),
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

    /// Unlinks the blob from this repository; the content stays for others.
    pub(crate) async fn delete_blob(&self, digest: &Digest) -> Result<Response> {
        let package = self.package().await?.ok_or_else(OciError::blob_unknown)?;
        let audit = self.audit("blob.delete", &format!("@{digest}"), json!({}));
        if !self.carrack.meta.unlink_blob(&package.id, digest, &audit).await? {
            return Err(OciError::blob_unknown());
        }
        Ok(StatusCode::ACCEPTED.into_response())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-4", 10), Some(0..5));
        assert_eq!(parse_range("bytes=5-", 10), Some(5..10));
        assert_eq!(parse_range("bytes=5-100", 10), Some(5..10));
        assert_eq!(parse_range("bytes=7-3", 10), None);
        assert_eq!(parse_range("bytes=0-0", 0), None);
        assert_eq!(parse_range("items=0-1", 10), None);
    }
}
