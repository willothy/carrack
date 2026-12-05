//! Errors of the JSON API, in the registry server's shape:
//! `{ "error": { "code", "message" } }`.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use carrack_core::Error;
use serde_json::json;

pub struct ApiError(pub Error);

impl From<Error> for ApiError {
    fn from(err: Error) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match &self.0 {
            Error::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Error::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            Error::Invalid(_) | Error::DigestMismatch { .. } => (StatusCode::BAD_REQUEST, "invalid"),
            Error::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            Error::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            Error::Upstream(_) => (StatusCode::BAD_GATEWAY, "upstream"),
            Error::Storage(_) | Error::Database(_) | Error::Internal(_) => {
                tracing::error!(error = %self.0, "cloud request failed");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal")
            }
        };
        let message =
            if status == StatusCode::INTERNAL_SERVER_ERROR { "internal error".to_owned() } else { self.0.to_string() };
        (status, Json(json!({ "error": { "code": code, "message": message } }))).into_response()
    }
}
