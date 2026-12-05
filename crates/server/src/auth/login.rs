//! Starting a sign-in: `GET /auth/{org}/login` sends the browser to the
//! org's IdP (or, in cloud mode, to Carrack Cloud), `GET /auth/login` to
//! Carrack Cloud without naming an org, and `GET /auth/{org}/sso` and
//! `GET /auth/sso` say whether there is somewhere to send it.

use axum::{
    Json,
    extract::{Path, Query, State},
    http::header,
    response::{IntoResponse, Redirect, Response},
};
use carrack_core::{Error, identity::SsoState};
use carrack_oidc::{AuthorizationRequest, Oidc, random_secret};
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use super::{back_to, bind_browser, bound_id, callback_url};
use crate::{api::ApiState, api::error::ApiError};

/// How long the browser may spend at the IdP.
pub(super) const SIGN_IN_TTL: Duration = Duration::minutes(10);

/// Whether the sign-in page should offer SSO. Unknown orgs say no, so this
/// does not reveal which orgs exist. In cloud mode every org signs in
/// through Carrack Cloud.
pub async fn enabled(State(state): State<ApiState>, Path(org): Path<String>) -> Result<Json<Value>, ApiError> {
    if state.settings.cloud.is_some() {
        return Ok(cloud_enabled(&state));
    }
    let enabled = match state.carrack.meta.org_by_slug(&org).await? {
        Some(org) => {
            state.carrack.meta.sso_connection(&org.id).await?.is_some()
                || state.carrack.meta.saml_connection(&org.id).await?.is_some()
        }
        None => false,
    };
    Ok(Json(json!({ "enabled": enabled })))
}

/// `GET /auth/sso`: whether the server signs in without naming an org.
pub async fn enabled_any(State(state): State<ApiState>) -> Json<Value> {
    match state.settings.cloud {
        Some(_) => cloud_enabled(&state),
        None => Json(json!({ "enabled": false })),
    }
}

fn cloud_enabled(state: &ApiState) -> Json<Value> {
    let enabled = state.settings.cloud.as_ref().is_some_and(|cloud| cloud.client().is_some());
    Json(json!({ "enabled": enabled, "provider": "carrack-cloud" }))
}

#[derive(Deserialize)]
pub struct LoginParams {
    redirect_uri: String,
    state: String,
    code_challenge: String,
    code_challenge_method: Option<String>,
}

/// Only dashboards in `CARRACK_DASHBOARD_ORIGINS` (or the tenant's dashboard)
/// may receive sign-in codes.
pub(crate) fn allowed_redirect(state: &ApiState, redirect_uri: &str) -> Result<Url, ApiError> {
    let url = Url::parse(redirect_uri).map_err(|_| Error::invalid("redirect_uri is not a URL"))?;
    let allowed = url.fragment().is_none() && url.username().is_empty() && state.settings.allows_origin(&url.origin());
    if !allowed {
        return Err(Error::invalid("redirect_uri is not on an origin in CARRACK_DASHBOARD_ORIGINS").into());
    }
    Ok(url)
}

/// An S256 challenge is 32 bytes of SHA-256 in unpadded base64url.
fn valid_challenge(challenge: &str) -> bool {
    challenge.len() == 43 && challenge.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Where the IdP is and who Carrack is to it, for one sign-in.
struct Upstream<'a> {
    oidc: &'a Oidc,
    issuer: String,
    client_id: String,
    scopes: Vec<String>,
    org_id: Option<String>,
}

/// Problems with the redirect URI or state are answered here, since there is
/// nowhere safe to send them; everything after goes back to the dashboard.
pub async fn start(
    State(state): State<ApiState>,
    Path(org): Path<String>,
    Query(params): Query<LoginParams>,
) -> Result<Response, ApiError> {
    begin(&state, Some(&org), params).await
}

/// `GET /auth/login`: signs in through Carrack Cloud for every org at once.
pub async fn start_any(State(state): State<ApiState>, Query(params): Query<LoginParams>) -> Result<Response, ApiError> {
    if state.settings.cloud.is_none() {
        return Err(Error::not_found("this server signs in per org, at /auth/{org}/login").into());
    }
    begin(&state, None, params).await
}

async fn begin(state: &ApiState, org: Option<&str>, params: LoginParams) -> Result<Response, ApiError> {
    let redirect_uri = allowed_redirect(state, &params.redirect_uri)?;
    if params.state.is_empty() || params.state.len() > 512 {
        return Err(Error::invalid("state must be 1 to 512 characters").into());
    }
    let fail = |code: &str, description: &str| {
        Ok(back_to(&redirect_uri, &[("error", code), ("error_description", description), ("state", &params.state)]))
    };
    if params.code_challenge_method.as_deref() != Some("S256") || !valid_challenge(&params.code_challenge) {
        return fail("invalid_request", "an S256 code_challenge is required");
    }
    let upstream = match (&state.settings.cloud, org) {
        (Some(cloud), _) => match cloud.client() {
            Some(client) => Upstream {
                oidc: &cloud.oidc,
                issuer: client.issuer,
                client_id: client.client_id,
                scopes: ["openid", "email", "profile"].map(str::to_owned).to_vec(),
                org_id: None,
            },
            None => return fail("temporarily_unavailable", "this server has not registered with Carrack Cloud yet"),
        },
        (None, Some(org)) => {
            let org = state.carrack.meta.org_by_slug(org).await?;
            let connection = match &org {
                Some(org) => state.carrack.meta.sso_connection(&org.id).await?,
                None => None,
            };
            if connection.is_none()
                && let Some(org) = &org
                && let Some(saml) = state.carrack.meta.saml_connection(&org.id).await?
            {
                let (client_state, challenge) = (params.state.clone(), params.code_challenge.clone());
                let (binding, cookie) = bind_browser(&state.carrack);
                let started =
                    super::saml::start(state, org, &saml, &redirect_uri, client_state, challenge, Some(&binding)).await;
                return match started {
                    Ok(url) => Ok(([(header::SET_COOKIE, cookie)], Redirect::to(url.as_str())).into_response()),
                    Err(err) => {
                        tracing::warn!(org = org.slug, error = %err, "cannot start SAML sign-in");
                        fail("server_error", "the sign-in could not be started")
                    }
                };
            }
            let Some(connection) = connection else {
                return fail("sso_not_configured", "this org has no SSO connection");
            };
            Upstream {
                oidc: &state.oidc,
                issuer: connection.issuer,
                client_id: connection.client_id,
                scopes: connection.scopes,
                org_id: Some(connection.org_id),
            }
        }
        (None, None) => return fail("sso_not_configured", "this server signs in per org"),
    };

    let (idp_state, nonce, verifier) = (random_secret(), random_secret(), random_secret());
    let callback = callback_url(&state.carrack);
    let request = AuthorizationRequest {
        client_id: &upstream.client_id,
        redirect_uri: &callback,
        scopes: &upstream.scopes,
        state: &idp_state,
        nonce: &nonce,
        verifier: &verifier,
    };
    let url = match upstream.oidc.authorization_url(&upstream.issuer, &request).await {
        Ok(url) => url,
        Err(err) => {
            tracing::warn!(error = %err, "cannot start SSO sign-in");
            return fail("temporarily_unavailable", "the identity provider is unreachable");
        }
    };
    let (binding, cookie) = bind_browser(&state.carrack);
    let pending = SsoState {
        id: bound_id(&idp_state, &binding),
        org_id: upstream.org_id,
        nonce,
        idp_verifier: verifier,
        redirect_uri: redirect_uri.to_string(),
        client_state: params.state,
        code_challenge: params.code_challenge,
        test: false,
        expires_at: Utc::now() + SIGN_IN_TTL,
    };
    state.carrack.meta.create_sso_state(&pending).await?;
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(url.as_str())).into_response())
}
