//! Response headers for every registry route (OCI, npm, cargo, PyPI, Go, Maven),
//! so content a client published can never act as a page of the registry's
//! origin, whatever type a format serves it as: browsers must not sniff a
//! type, and a downloaded file is sandboxed and saved rather than shown.
//! Documents the formats generate (JSON, HTML indexes, XML metadata,
//! checksums) are not downloads. The management API is not covered: its
//! routes are not registry routes.

use axum::{
    extract::Request,
    http::{HeaderMap, HeaderValue, header},
    middleware::Next,
    response::Response,
};

/// Whether a response carries a file rather than a document the format
/// generated: anything not JSON, HTML, XML, or plain text.
fn is_download(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let essence = content_type.split(';').next().unwrap_or_default().trim().to_ascii_lowercase();
    let document = essence.ends_with("json")
        || essence.ends_with("+xml")
        || matches!(essence.as_str(), "text/html" | "text/plain" | "application/xml");
    !document
}

pub async fn harden(request: Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let downloads = response.status().is_success() && is_download(response.headers());
    let headers = response.headers_mut();
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    if downloads {
        headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static("sandbox"));
        headers.entry(header::CONTENT_DISPOSITION).or_insert(HeaderValue::from_static("attachment"));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn downloads_are_files_not_documents() {
        let with = |value: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, value.parse().unwrap());
            is_download(&headers)
        };
        for file in ["application/octet-stream", "application/gzip", "application/vnd.oci.image.layer.v1.tar+gzip"] {
            assert!(with(file), "{file}");
        }
        for document in [
            "application/json",
            "application/vnd.oci.image.manifest.v1+json",
            "application/vnd.pypi.simple.v1+json",
            "text/html; charset=utf-8",
            "text/plain",
            "application/xml",
        ] {
            assert!(!with(document), "{document}");
        }
        assert!(is_download(&HeaderMap::new()));
    }
}
