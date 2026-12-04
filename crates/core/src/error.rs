use std::fmt::Display;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    Invalid(String),
    #[error("digest mismatch: expected {expected}, computed {actual}")]
    DigestMismatch { expected: String, actual: String },
    #[error("authentication required")]
    Unauthenticated,
    #[error("{0}")]
    Forbidden(String),
    #[error("storage error: {0}")]
    Storage(#[from] object_store::Error),
    #[error("database error: {0}")]
    Database(String),
    #[error("{0}")]
    Internal(String),
    /// A pull-through cache's upstream failed, or sent content that does not
    /// verify, and nothing cached can answer instead.
    #[error("upstream: {0}")]
    Upstream(String),
}

impl Error {
    pub fn not_found(what: impl Display) -> Self {
        Self::NotFound(what.to_string())
    }

    pub fn invalid(msg: impl Display) -> Self {
        Self::Invalid(msg.to_string())
    }

    pub fn conflict(msg: impl Display) -> Self {
        Self::Conflict(msg.to_string())
    }

    pub fn forbidden(msg: impl Display) -> Self {
        Self::Forbidden(msg.to_string())
    }

    pub fn internal(msg: impl Display) -> Self {
        Self::Internal(msg.to_string())
    }

    pub fn upstream(msg: impl Display) -> Self {
        Self::Upstream(msg.to_string())
    }
}
