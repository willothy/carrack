//! Carrack Cloud as an OpenID Connect provider. Clients are the dashboard
//! (`carrack-dashboard`, public, PKCE), the hosted registry server, and each
//! linked registry server (confidential). First-party clients need no
//! consent screen: signing in is the consent.

pub mod assertion;
mod authorize;
pub mod clients;
mod token;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use serde_json::{Value, json};

use crate::{Cloud, accounts, error::ApiError, keys};

/// Routes browsers call cross-origin (CORS is added by the caller).
pub fn token_router() -> Router<Arc<Cloud>> {
    Router::new().route("/oauth/token", post(token::token)).route("/oauth/revoke", post(token::revoke))
}

pub fn router() -> Router<Arc<Cloud>> {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/oauth/jwks", get(jwks))
        .route("/oauth/authorize", get(authorize::authorize))
        .route("/oauth/userinfo", get(userinfo).post(userinfo))
}

async fn discovery(State(cloud): State<Arc<Cloud>>) -> Json<Value> {
    let issuer = &cloud.issuer;
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth/authorize"),
        "token_endpoint": format!("{issuer}/oauth/token"),
        "userinfo_endpoint": format!("{issuer}/oauth/userinfo"),
        "revocation_endpoint": format!("{issuer}/oauth/revoke"),
        "jwks_uri": format!("{issuer}/oauth/jwks"),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "email", "profile", "cloud"],
        "token_endpoint_auth_methods_supported": ["private_key_jwt", "client_secret_basic", "client_secret_post", "none"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256", "RS256"],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "email", "email_verified", "name", "picture", "companies", "sso_domains", "amr", "sid"],
    }))
}

async fn jwks(State(cloud): State<Arc<Cloud>>) -> Result<Response, ApiError> {
    let keys = keys::jwks(&cloud).await?;
    Ok(([("cache-control", "public, max-age=300")], Json(keys)).into_response())
}

/// Who the access token's user is, as the ID token says it.
async fn userinfo(State(cloud): State<Arc<Cloud>>, headers: HeaderMap) -> Result<Response, ApiError> {
    let token = match accounts::bearer(&headers) {
        Some(value) => accounts::api_token(&cloud, value).await?,
        None => None,
    };
    let Some(token) = token else {
        let challenge = [("www-authenticate", "Bearer error=\"invalid_token\"")];
        return Ok((StatusCode::UNAUTHORIZED, challenge, Json(json!({ "error": "invalid_token" }))).into_response());
    };
    Ok(Json(token::user_claims(&token.user, &token.companies)).into_response())
}
