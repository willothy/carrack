use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::Error;

/// An error as Maven clients see it: a status and a plain-text message. mvn and
/// Gradle print the status; the message is for people reading curl output and
/// the server log.
#[derive(Debug)]
pub struct MavenError {
    pub status: StatusCode,
    pub message: String,
}

impl MavenError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn not_found(what: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::NOT_FOUND, format!("{what} not found"))
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    /// Maven and Gradle send credentials only after a `Basic` challenge.
    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "authentication required: use a Carrack token as the password (any username)",
        )
    }

    /// Every upload slot on this server is taken (`CARRACK_UPLOAD_CONCURRENCY`):
    /// 503 with `Retry-After`, which clients retry.
    pub fn uploads_busy() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "too many uploads in progress on this server; retry shortly")
    }
}

impl From<Error> for MavenError {
    fn from(err: Error) -> Self {
        match err {
            Error::NotFound(what) => Self::not_found(what),
            Error::Invalid(message) => Self::invalid(message),
            Error::DigestMismatch { .. } => Self::invalid(err.to_string()),
            Error::Conflict(message) => Self::conflict(message),
            Error::Unauthenticated => Self::new(StatusCode::UNAUTHORIZED, "invalid or expired token"),
            Error::Forbidden(message) => Self::forbidden(message),
            Error::Upstream(_) => Self::new(StatusCode::BAD_GATEWAY, err.to_string()),
            Error::Storage(_) | Error::Database(_) | Error::Internal(_) => {
                tracing::error!(error = %err, "maven request failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

impl IntoResponse for MavenError {
    fn into_response(self) -> Response {
        let mut response = (self.status, format!("{}\n", self.message)).into_response();
        let headers = response.headers_mut();
        if self.status == StatusCode::UNAUTHORIZED {
            headers.insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"Carrack\""));
        }
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            headers.insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}
