use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use carrack_core::Error;

/// An error as the go command prints it: a plain text body, which it shows
/// under `server response:`. 404 and 410 tell it to try the next proxy in
/// `GOPROXY`; any other status stops it.
#[derive(Debug)]
pub struct GoError {
    pub status: StatusCode,
    pub message: String,
}

impl GoError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into() }
    }

    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn unauthorized() -> Self {
        Self::new(
            StatusCode::UNAUTHORIZED,
            "authentication required: put a Carrack token in ~/.netrc (machine <host> login <anything> password \
             <token>) or GOAUTH",
        )
    }

    /// Every upload slot on this server is taken (`CARRACK_UPLOAD_CONCURRENCY`).
    pub fn uploads_busy() -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, "too many uploads in progress on this server; retry shortly")
    }
}

impl From<Error> for GoError {
    fn from(err: Error) -> Self {
        match err {
            Error::NotFound(what) => Self::not_found(format!("not found: {what}")),
            Error::Invalid(message) => Self::invalid(message),
            Error::DigestMismatch { .. } => Self::invalid(err.to_string()),
            Error::Conflict(message) => Self::conflict(message),
            Error::Unauthenticated => Self::unauthorized(),
            Error::Forbidden(message) => Self::new(StatusCode::FORBIDDEN, message),
            Error::Upstream(_) => Self::new(StatusCode::BAD_GATEWAY, err.to_string()),
            Error::Storage(_) | Error::Database(_) | Error::Internal(_) => {
                tracing::error!(error = %err, "go request failed");
                Self::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
            }
        }
    }
}

impl IntoResponse for GoError {
    fn into_response(self) -> Response {
        let mut response =
            (self.status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], self.message + "\n").into_response();
        if self.status == StatusCode::UNAUTHORIZED {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Basic realm=\"carrack\""));
        }
        if self.status == StatusCode::SERVICE_UNAVAILABLE {
            response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
        }
        response
    }
}
