use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::Error;
use serde_json::json;

/// An error in the OCI distribution spec's JSON shape.
#[derive(Debug)]
pub struct OciError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl OciError {
    pub fn new(status: StatusCode, code: &'static str, message: impl Into<String>) -> Self {
        Self { status, code, message: message.into() }
    }

    pub fn blob_unknown() -> Self {
        Self::new(StatusCode::NOT_FOUND, "BLOB_UNKNOWN", "blob unknown to registry")
    }

    pub fn upload_unknown() -> Self {
        Self::new(StatusCode::NOT_FOUND, "BLOB_UPLOAD_UNKNOWN", "blob upload unknown to registry")
    }

    pub fn manifest_unknown() -> Self {
        Self::new(StatusCode::NOT_FOUND, "MANIFEST_UNKNOWN", "manifest unknown")
    }

    pub fn name_unknown() -> Self {
        Self::new(StatusCode::NOT_FOUND, "NAME_UNKNOWN", "repository name not known to registry")
    }

    pub fn name_invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "NAME_INVALID", message)
    }

    pub fn digest_invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "DIGEST_INVALID", message)
    }

    pub fn manifest_invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "MANIFEST_INVALID", message)
    }

    pub fn manifest_blob_unknown(digest: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "MANIFEST_BLOB_UNKNOWN", format!("manifest references unknown {digest}"))
    }

    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "UNAUTHORIZED", "authentication required")
    }

    pub fn denied() -> Self {
        Self::new(StatusCode::FORBIDDEN, "DENIED", "requested access to the resource is denied")
    }

    /// Every upload slot on this server is taken (`CARRACK_UPLOAD_CONCURRENCY`):
    /// 503 with `Retry-After`, which clients retry (docker gives up on 429).
    pub fn uploads_busy() -> Self {
        Self::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "UNAVAILABLE",
            "too many uploads in progress on this server; retry shortly",
        )
    }

    pub fn unsupported() -> Self {
        Self::new(StatusCode::METHOD_NOT_ALLOWED, "UNSUPPORTED", "the operation is unsupported")
    }
}

impl From<Error> for OciError {
    fn from(err: Error) -> Self {
        match err {
            Error::NotFound(what) => Self::new(StatusCode::NOT_FOUND, "NAME_UNKNOWN", format!("{what} not found")),
            Error::Invalid(message) => Self::new(StatusCode::BAD_REQUEST, "UNSUPPORTED", message),
            Error::DigestMismatch { .. } => Self::digest_invalid(err.to_string()),
            Error::Conflict(message) => Self::new(StatusCode::CONFLICT, "DENIED", message),
            Error::Unauthenticated => Self::unauthorized(),
            Error::Forbidden(message) => Self::new(StatusCode::FORBIDDEN, "DENIED", message),
            Error::Upstream(_) => Self::new(StatusCode::BAD_GATEWAY, "UNAVAILABLE", err.to_string()),
            Error::Storage(_) | Error::Database(_) | Error::Internal(_) => {
                tracing::error!(error = %err, "registry request failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "UNKNOWN", "internal error")
            }
        }
    }
}

impl IntoResponse for OciError {
    fn into_response(self) -> Response {
        let body = json!({ "errors": [{ "code": self.code, "message": self.message, "detail": null }] });
        let mut response = (self.status, Json(body)).into_response();
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}
