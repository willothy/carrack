//! Starting a sign-in: `GET /auth/{org}/login` sends the browser to the
//! org's IdP, and `GET /auth/{org}/sso` says whether there is one.

use axum::{
    Json,
    extract::{Path, Query, State},
    response::{IntoResponse, Redirect, Response},
};
use chrono::{Duration, Utc};
use gantry_core::{Error, auth::hash_secret, identity::SsoState};
use gantry_oidc::{AuthorizationRequest, random_secret};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use super::{back_to, callback_url};
use crate::{Settings, api::ApiState, api::error::ApiError};

/// How long the browser may spend at the IdP.
const SIGN_IN_TTL: Duration = Duration::minutes(10);

/// Whether the sign-in page should offer SSO. Unknown orgs say no, so this
/// does not reveal which orgs exist.
pub async fn enabled(State(state): State<ApiState>, Path(org): Path<String>) -> Result<Json<Value>, ApiError> {
    let enabled = match state.gantry.meta.org_by_slug(&org).await? {
        Some(org) => state.gantry.meta.sso_connection(&org.id).await?.is_some(),
        None => false,
    };
    Ok(Json(json!({ "enabled": enabled })))
}

#[derive(Deserialize)]
pub struct LoginParams {
    redirect_uri: String,
    state: String,
    code_challenge: String,
    code_challenge_method: Option<String>,
}

/// Only dashboards in `GANTRY_DASHBOARD_ORIGINS` may receive sign-in codes.
fn allowed_redirect(settings: &Settings, redirect_uri: &str) -> Result<Url, ApiError> {
    let url = Url::parse(redirect_uri).map_err(|_| Error::invalid("redirect_uri is not a URL"))?;
    let allowed = url.fragment().is_none()
        && url.username().is_empty()
        && settings.dashboard_origins.iter().any(|origin| origin.origin() == url.origin());
    if !allowed {
        return Err(Error::invalid("redirect_uri is not on an origin in GANTRY_DASHBOARD_ORIGINS").into());
    }
    Ok(url)
}

/// An S256 challenge is 32 bytes of SHA-256 in unpadded base64url.
fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 43 && challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Problems with the redirect URI or state are answered here, since there is
/// nowhere safe to send them; everything after goes back to the dashboard.
pub async fn start(
    State(state): State<ApiState>,
    Path(org): Path<String>,
    Query(params): Query<LoginParams>,
) -> Result<Response, ApiError> {
    let redirect_uri = allowed_redirect(&state.settings, &params.redirect_uri)?;
    if params.state.is_empty() || params.state.len() > 512 {
        return Err(Error::invalid("state must be 1 to 512 characters").into());
    }
    let fail = |code: &str, description: &str| {
        Ok(back_to(&redirect_uri, &[("error", code), ("error_description", description), ("state", &params.state)]))
    };
    if params.code_challenge_method.as_deref() != Some("S256") || !valid_challenge(&params.code_challenge) {
        return fail("invalid_request", "an S256 code_challenge is required");
    }
    let connection = match state.gantry.meta.org_by_slug(&org).await? {
        Some(org) => state.gantry.meta.sso_connection(&org.id).await?,
        None => None,
    };
    let Some(connection) = connection else {
        return fail("sso_not_configured", "this org has no SSO connection");
    };

    let (idp_state, nonce, verifier) = (random_secret(), random_secret(), random_secret());
    let callback = callback_url(&state.gantry);
    let request = AuthorizationRequest {
        client_id: &connection.client_id,
        redirect_uri: &callback,
        scopes: &connection.scopes,
        state: &idp_state,
        nonce: &nonce,
        verifier: &verifier,
    };
    let url = match state.oidc.authorization_url(&connection.issuer, &request).await {
        Ok(url) => url,
        Err(err) => {
            tracing::warn!(org, error = %err, "cannot start SSO sign-in");
            return fail("temporarily_unavailable", "the identity provider is unreachable");
        }
    };
    let pending = SsoState {
        id: hash_secret(&idp_state),
        org_id: connection.org_id,
        nonce,
        idp_verifier: verifier,
        redirect_uri: redirect_uri.to_string(),
        client_state: params.state,
        code_challenge: params.code_challenge,
        expires_at: Utc::now() + SIGN_IN_TTL,
    };
    state.gantry.meta.create_sso_state(&pending).await?;
    Ok(Redirect::to(url.as_str()).into_response())
}
