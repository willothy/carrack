use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::Error;
use serde_json::json;

/// An error as npm expects it: a status and a JSON `error` message, which
/// the CLI prints after the status line.
#[derive(Debug)]
pub struct NpmError {
    pub status: StatusCode,
    pub message: String,
}

impl NpmError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    pub fn not_found(what: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::NOT_FOUND, format!("{what} not found"))
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "authentication required: set _authToken to a Carrack token in .npmrc")
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    /// Every upload slot on this server is taken (`CARRACK_UPLOAD_CONCURRENCY`):
    /// 503 with `Retry-After`, which clients retry (docker gives up on 429).
    pub fn uploads_busy() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "too many uploads in progress on this server; retry shortly")
    }
}

impl From<Error> for NpmError {
    fn from(err: Error) -> Self {
        match err {
            Error::NotFound(what) => Self::not_found(what),
            Error::Invalid(message) => Self::invalid(message),
            Error::DigestMismatch { .. } => Self::invalid(err.to_string()),
            Error::Conflict(message) => Self::new(StatusCode::CONFLICT, message),
            Error::Unauthenticated => Self::new(StatusCode::UNAUTHORIZED, "invalid or expired token"),
            Error::Forbidden(message) => Self::forbidden(message),
            Error::Upstream(_) => Self::new(StatusCode::BAD_GATEWAY, err.to_string()),
            Error::Storage(_) | Error::Database(_) | Error::Internal(_) => {
                tracing::error!(error = %err, "npm request failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

impl IntoResponse for NpmError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(json!({ "error": self.message }))).into_response();
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}
