use axum::{
    Json,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::Error;
use serde_json::json;

/// An error in the shape luarocks.org's API answers with, which
/// `luarocks upload` prints: `{"errors": ["..."]}`. Downloads use it too;
/// the client only reads their status.
#[derive(Debug)]
pub struct LuaRocksError {
    pub status: StatusCode,
    pub message: String,
}

impl LuaRocksError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn not_found(what: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::NOT_FOUND, format!("{what} does not exist"))
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    /// What luarocks.org answers for an unknown key; `luarocks upload` adds a
    /// hint to pass `--api-key`.
    pub fn invalid_key() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "Invalid key")
    }

    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "authentication required: put a Carrack token in the server URL (https://token:<token>@host/...)",
        )
    }

    /// Every upload slot on this server is taken (`CARRACK_UPLOAD_CONCURRENCY`).
    pub fn uploads_busy() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "too many uploads in progress on this server; retry shortly")
    }
}

impl From<Error> for LuaRocksError {
    fn from(err: Error) -> Self {
        match err {
            Error::NotFound(what) => Self::not_found(what),
            Error::Invalid(message) => Self::invalid(message),
            Error::DigestMismatch { .. } => Self::invalid(err.to_string()),
            Error::Conflict(message) => Self::conflict(message),
            Error::Unauthenticated => Self::unauthorized(),
            Error::Forbidden(message) => Self::forbidden(message),
            Error::Upstream(_) => Self::new(StatusCode::BAD_GATEWAY, err.to_string()),
            Error::Storage(_) | Error::Database(_) | Error::Internal(_) => {
                tracing::error!(error = %err, "luarocks request failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

impl IntoResponse for LuaRocksError {
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(json!({ "errors": [self.message] }))).into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"Carrack\""));
        }
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}
