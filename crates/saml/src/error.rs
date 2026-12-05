use thiserror::Error;

pub type Result<T, E = SamlError> = std::result::Result<T, E>;

/// Why a document was refused. Messages name the rule that failed and never
/// repeat the document.
#[derive(Debug, Error)]
pub enum SamlError {
    #[error("malformed SAML: {0}")]
    Malformed(String),
    #[error("the SAML signature is not valid: {0}")]
    Signature(String),
    #[error("the assertion was refused: {0}")]
    Refused(String),
    #[error("the identity provider did not sign in the user ({0})")]
    Status(String),
    #[error("invalid certificate: {0}")]
    Certificate(String),
    #[error("invalid IdP metadata: {0}")]
    Metadata(String),
    #[error("cannot fetch IdP metadata: {0}")]
    Fetch(String),
}

impl SamlError {
    pub(crate) fn malformed(message: impl Into<String>) -> Self {
        Self::Malformed(message.into())
    }

    pub(crate) fn refused(message: impl Into<String>) -> Self {
        Self::Refused(message.into())
    }

    pub(crate) fn signature(message: impl Into<String>) -> Self {
        Self::Signature(message.into())
    }
}
