pub type Result<T, E = OidcError> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// The provider could not be reached or described itself wrongly.
    #[error("identity provider {issuer}: {message}")]
    Provider { issuer: String, message: String },
    /// A token was refused. The message says why, never what the token was.
    #[error("{0}")]
    Rejected(String),
}

impl OidcError {
    pub(crate) fn provider(issuer: &str, message: impl std::fmt::Display) -> Self {
        Self::Provider { issuer: issuer.to_owned(), message: message.to_string() }
    }

    pub(crate) fn rejected(message: impl std::fmt::Display) -> Self {
        Self::Rejected(message.to_string())
    }
}
