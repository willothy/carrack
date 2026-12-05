//! `/.well-known/openid-configuration`.

use serde::{Deserialize, Serialize};

use crate::{OidcError, Result};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Metadata {
    pub issuer: String,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_uri: String,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

pub async fn fetch(http: &carrack_outbound::Client, issuer: &str) -> Result<Metadata> {
    let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
    let response = http
        .get(&url)
        .map_err(|e| OidcError::provider(issuer, e))?
        .send()
        .await
        .map_err(|e| OidcError::provider(issuer, carrack_outbound::describe(e)))?;
    if !response.status().is_success() {
        return Err(OidcError::provider(issuer, format!("discovery returned {}", response.status())));
    }
    let metadata: Metadata = response.json().await.map_err(|e| OidcError::provider(issuer, e))?;
    if metadata.issuer != issuer {
        return Err(OidcError::provider(issuer, format!("discovery names a different issuer, {:?}", metadata.issuer)));
    }
    Ok(metadata)
}
