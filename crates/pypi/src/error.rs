use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::Error;

/// An error as Python clients show it: the message is the body (pip, uv,
/// and poetry print it) and, as on PyPI, the HTTP reason phrase (what twine
/// prints).
#[derive(Debug)]
pub struct PypiError {
    pub status: StatusCode,
    pub message: String,
}

impl PypiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn not_found(what: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::NOT_FOUND, format!("{what} does not exist"))
    }

    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "authentication required: use the username __token__ and a Carrack token as the password",
        )
    }

    /// Every upload slot on this server is taken (`CARRACK_UPLOAD_CONCURRENCY`).
    pub fn uploads_busy() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "too many uploads in progress on this server; retry shortly")
    }
}

impl From<Error> for PypiError {
    fn from(err: Error) -> Self {
        match err {
            Error::NotFound(what) => Self::not_found(what),
            Error::Invalid(message) => Self::invalid(message),
            Error::DigestMismatch { .. } => Self::invalid(err.to_string()),
            Error::Conflict(message) => Self::new(StatusCode::CONFLICT, message),
            Error::Unauthenticated => Self::unauthorized(),
            Error::Forbidden(message) => Self::new(StatusCode::FORBIDDEN, message),
            Error::Upstream(_) => Self::new(StatusCode::BAD_GATEWAY, err.to_string()),
            Error::Storage(_) | Error::Database(_) | Error::Internal(_) => {
                tracing::error!(error = %err, "pypi request failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

impl IntoResponse for PypiError {
    fn into_response(self) -> Response {
        let reason: String =
            self.message.chars().map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { ' ' }).take(200).collect();
        let mut response =
            (self.status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], self.message + "\n").into_response();
        if let Ok(reason) = hyper::ext::ReasonPhrase::try_from(reason.trim().as_bytes().to_vec()) {
            response.extensions_mut().insert(reason);
        }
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
