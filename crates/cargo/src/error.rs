use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::Error;
use serde_json::json;

/// An error in the shape cargo prints: `{"errors":[{"detail":"..."}]}`.
#[derive(Debug)]
pub struct CargoError {
    pub status: StatusCode,
    pub detail: String,
}

impl CargoError {
    pub fn new(status: StatusCode, detail: impl Into<String>) -> Self {
        Self { status, detail: detail.into() }
    }

    pub fn invalid(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, detail)
    }

    pub fn not_found(what: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::NOT_FOUND, format!("{what} does not exist"))
    }

    pub fn conflict(detail: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, detail)
    }

    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "authentication required: run `cargo login --registry <name>` with a Carrack token",
        )
    }

    /// Every upload slot on this server is taken (`CARRACK_UPLOAD_CONCURRENCY`):
    /// 503 with `Retry-After`, which clients retry (docker gives up on 429).
    pub fn uploads_busy() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "too many uploads in progress on this server; retry shortly")
    }
}

impl From<Error> for CargoError {
    fn from(err: Error) -> Self {
        match err {
            Error::NotFound(what) => Self::not_found(what),
            Error::Invalid(message) => Self::invalid(message),
            Error::DigestMismatch { .. } => Self::invalid(err.to_string()),
            Error::Conflict(message) => Self::conflict(message),
            Error::Unauthenticated => Self::unauthorized(),
            Error::Forbidden(message) => Self::new(StatusCode::FORBIDDEN, message),
            Error::Upstream(_) => Self::new(StatusCode::BAD_GATEWAY, err.to_string()),
            Error::Storage(_) | Error::Database(_) | Error::Internal(_) => {
                tracing::error!(error = %err, "cargo request failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

impl IntoResponse for CargoError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(json!({ "errors": [{ "detail": self.detail }] }))).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Cargo"));
        }
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}
