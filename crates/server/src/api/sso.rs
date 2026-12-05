//! An org's SSO connection: OIDC or SAML (see `saml`). The OIDC client
//! secret is encrypted with `CARRACK_ENCRYPTION_KEY` and never returned.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use carrack_core::{
    Ctx, Error,
    identity::{Role, SsoConnection},
    model::Org,
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiState, auth::Auth, error::ApiError, member_org, saml, validate_issuer};
use crate::auth::callback_url;

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/orgs/{org}/sso", get(show).put(put).delete(remove))
}

#[derive(Serialize)]
struct SsoView {
    protocol: &'static str,
    issuer: String,
    client_id: String,
    scopes: Vec<String>,
    groups_claim: Option<String>,
    allowed_domains: Vec<String>,
    default_role: Role,
    /// What to register at the IdP as the redirect URI.
    redirect_uri: String,
}

fn view(state: &ApiState, connection: SsoConnection) -> SsoView {
    SsoView {
        protocol: "oidc",
        issuer: connection.issuer,
        client_id: connection.client_id,
        scopes: connection.scopes,
        groups_claim: connection.groups_claim,
        allowed_domains: connection.allowed_domains,
        default_role: connection.default_role,
        redirect_uri: callback_url(&state.carrack),
    }
}

/// The org's connection: OIDC or SAML, told apart by `protocol`.
async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let meta = &state.carrack.meta;
    if let Some(connection) = meta.sso_connection(&org.id).await? {
        return Ok(Json(json!(view(&state, connection))));
    }
    if let Some(connection) = meta.saml_connection(&org.id).await? {
        return Ok(Json(json!(saml::view(&state, &org, connection))));
    }
    Err(Error::not_found(format!("SSO connection for {}", org.slug)).into())
}

#[derive(Deserialize)]
struct PutSso {
    issuer: String,
    client_id: String,
    /// Required unless the issuer and client are unchanged.
    client_secret: Option<String>,
    scopes: Option<Vec<String>>,
    groups_claim: Option<String>,
    #[serde(default)]
    allowed_domains: Vec<String>,
    default_role: Option<Role>,
}

/// Creates or replaces the org's one SSO connection: SAML with
/// `"protocol": "saml"`, else OIDC.
async fn put(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<Value>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    if state.settings.cloud.is_some() {
        return Err(Error::conflict("per-org SSO is disabled: this server signs in through Carrack Cloud").into());
    }
    match body.get("protocol").and_then(Value::as_str).unwrap_or("oidc") {
        "oidc" => {
            let body = serde_json::from_value(body).map_err(|e| Error::invalid(e.to_string()))?;
            Ok(Json(json!(put_oidc(&state, &ctx, org, body).await?)))
        }
        "saml" => {
            let body = serde_json::from_value(body).map_err(|e| Error::invalid(e.to_string()))?;
            Ok(Json(json!(saml::put(&state, &ctx, org, body).await?)))
        }
        other => Err(Error::invalid(format!("unknown protocol {other:?}; use oidc or saml")).into()),
    }
}

/// Creates or replaces the OIDC connection after checking the issuer's
/// discovery document, so a typo fails here rather than at the next sign-in.
async fn put_oidc(state: &ApiState, ctx: &Ctx, org: Org, body: PutSso) -> Result<SsoView, ApiError> {
    let key = state
        .settings
        .encryption_key
        .as_ref()
        .ok_or_else(|| Error::invalid("configuring SSO needs CARRACK_ENCRYPTION_KEY on the server"))?;
    let issuer = body.issuer.trim().to_owned();
    validate_issuer(state, &issuer).await?;
    if body.client_id.trim().is_empty() {
        return Err(Error::invalid("client_id is required").into());
    }
    let metadata = state.oidc.metadata(&issuer).await.map_err(Error::invalid)?;
    for url in [Some(&metadata.jwks_uri), metadata.token_endpoint.as_ref()].into_iter().flatten() {
        state.carrack.outbound.check_url(url).await.map_err(Error::invalid)?;
    }
    let scopes = body.scopes.unwrap_or_else(|| ["openid", "email", "profile"].map(str::to_owned).to_vec());
    if !scopes.iter().any(|s| s == "openid") {
        return Err(Error::invalid("scopes must include openid").into());
    }

    let existing = state.carrack.meta.sso_connection(&org.id).await?;
    let secret_changed = body.client_secret.as_ref().is_some_and(|s| !s.is_empty());
    let client_secret = match (body.client_secret, &existing) {
        (Some(secret), _) if !secret.is_empty() => key.encrypt(&org.id, secret.as_bytes())?,
        (_, Some(existing)) if existing.issuer == issuer && existing.client_id == body.client_id => {
            existing.client_secret.clone()
        }
        _ => return Err(Error::invalid("client_secret is required").into()),
    };
    let now = Utc::now();
    let connection = SsoConnection {
        org_id: org.id.clone(),
        issuer,
        client_id: body.client_id,
        client_secret,
        scopes,
        groups_claim: body.groups_claim.map(|c| c.trim().to_owned()).filter(|c| !c.is_empty()),
        allowed_domains: body
            .allowed_domains
            .iter()
            .map(|d| d.trim().trim_start_matches('@').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect(),
        default_role: body.default_role.unwrap_or(Role::Member),
        created_at: existing.map_or(now, |e| e.created_at),
        updated_at: now,
    };
    let details = json!({
        "issuer": connection.issuer,
        "client_id": connection.client_id,
        "scopes": connection.scopes,
        "groups_claim": connection.groups_claim,
        "allowed_domains": connection.allowed_domains,
        "default_role": connection.default_role,
        "secret_changed": secret_changed,
    });
    let audit = ctx.audit(Some(&org.id), "sso.update", &org.slug, details);
    state.carrack.meta.put_sso_connection(&connection, &audit).await?;
    Ok(view(state, connection))
}

async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let meta = &state.carrack.meta;
    let audit = ctx.audit(Some(&org.id), "sso.delete", &org.slug, json!({}));
    if !meta.delete_sso_connection(&org.id, &audit).await? && !meta.delete_saml_connection(&org.id, &audit).await? {
        return Err(Error::not_found(format!("SSO connection for {}", org.slug)).into());
    }
    Ok(StatusCode::NO_CONTENT)
}
