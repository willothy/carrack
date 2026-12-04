//! The authorization code flow toward the identity provider, with PKCE.

use serde::Deserialize;
use url::{Url, form_urlencoded::byte_serialize};

use crate::{Oidc, OidcError, Result, pkce_challenge};

/// Where to send the browser to sign in.
pub struct AuthorizationRequest<'a> {
    pub client_id: &'a str,
    pub redirect_uri: &'a str,
    pub scopes: &'a [String],
    pub state: &'a str,
    pub nonce: &'a str,
    /// The PKCE verifier; only its challenge leaves Gantry.
    pub verifier: &'a str,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenError {
    error: String,
    error_description: Option<String>,
}

impl Oidc {
    pub async fn authorization_url(&self, issuer: &str, request: &AuthorizationRequest<'_>) -> Result<Url> {
        let metadata = self.metadata(issuer).await?;
        let endpoint = metadata
            .authorization_endpoint
            .ok_or_else(|| OidcError::provider(issuer, "discovery has no authorization_endpoint"))?;
        let mut url = Url::parse(&endpoint).map_err(|e| OidcError::provider(issuer, e))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", request.client_id)
            .append_pair("redirect_uri", request.redirect_uri)
            .append_pair("scope", &request.scopes.join(" "))
            .append_pair("state", request.state)
            .append_pair("nonce", request.nonce)
            .append_pair("code_challenge", &pkce_challenge(request.verifier))
            .append_pair("code_challenge_method", "S256");
        Ok(url)
    }

    /// Redeems an authorization code and returns the unverified ID token.
    pub async fn exchange_code(
        &self,
        issuer: &str,
        (client_id, client_secret): (&str, &str),
        code: &str,
        redirect_uri: &str,
        verifier: &str,
    ) -> Result<String> {
        let metadata = self.metadata(issuer).await?;
        let endpoint =
            metadata.token_endpoint.ok_or_else(|| OidcError::provider(issuer, "discovery has no token_endpoint"))?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
            ("client_id", client_id),
        ];
        let methods = &metadata.token_endpoint_auth_methods_supported;
        let basic = methods.is_empty() || methods.iter().any(|m| m == "client_secret_basic");
        let mut request = self.http.post(&endpoint).map_err(|e| OidcError::provider(issuer, e))?;
        if basic {
            let encode = |s: &str| byte_serialize(s.as_bytes()).collect::<String>();
            request = request.basic_auth(encode(client_id), Some(encode(client_secret)));
        } else {
            form.push(("client_secret", client_secret));
        }
        let response =
            request.form(&form).send().await.map_err(|e| OidcError::provider(issuer, gantry_outbound::describe(e)))?;
        let status = response.status();
        let body = response.bytes().await.map_err(|e| OidcError::provider(issuer, e))?;
        if !status.is_success() {
            let message = match serde_json::from_slice::<TokenError>(&body) {
                Ok(err) => format!("{}: {}", err.error, err.error_description.unwrap_or_default()),
                Err(_) => format!("the token endpoint returned {status}"),
            };
            return Err(OidcError::provider(issuer, message));
        }
        let tokens: TokenResponse = serde_json::from_slice(&body).map_err(|e| OidcError::provider(issuer, e))?;
        tokens.id_token.ok_or_else(|| OidcError::provider(issuer, "the token response has no id_token"))
    }
}
