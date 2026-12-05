//! The org's SCIM settings: the endpoint URL to give the IdP, the bearer
//! token (shown once, rotated by creating another), and the last changes the
//! IdP made. Org administrators only.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use carrack_core::{
    Error,
    audit::AuditQuery,
    auth::{Token, TokenKind},
    service::NewToken,
};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::{Value, json};

use super::{ApiState, auth::Auth, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/scim", get(show))
        .route("/api/v1/orgs/{org}/scim/token", post(rotate).delete(disable))
}

#[derive(Serialize)]
struct TokenInfo {
    id: String,
    created_at: DateTime<Utc>,
    created_by: Option<String>,
    last_used_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
struct Activity {
    at: DateTime<Utc>,
    action: String,
    target: String,
    details: Value,
}

#[derive(Serialize)]
struct Settings {
    /// The base URL to configure at the IdP.
    endpoint_url: String,
    /// Where the IdP's requests arrive: this server, or Carrack Cloud, which
    /// relays them here.
    served_by: &'static str,
    token: Option<TokenInfo>,
    /// The newest change a SCIM token made in the org.
    last_activity: Option<Activity>,
}

#[derive(Serialize)]
struct Created {
    #[serde(flatten)]
    settings: Settings,
    /// The bearer token; it is never shown again.
    secret: String,
}

fn info(token: &Token) -> TokenInfo {
    TokenInfo {
        id: token.id.clone(),
        created_at: token.created_at,
        created_by: token.created_by.clone(),
        last_used_at: token.last_used_at,
    }
}

async fn scim_tokens(state: &ApiState, org_id: &str) -> Result<Vec<Token>, ApiError> {
    let tokens = state.carrack.meta.list_tokens(Some(org_id)).await?;
    Ok(tokens.into_iter().filter(|t| t.kind == TokenKind::Scim).collect())
}

async fn settings(state: &ApiState, org_id: &str, slug: &str) -> Result<Settings, ApiError> {
    let tokens = scim_tokens(state, org_id).await?;
    let mut activity = None;
    for token in &tokens {
        let query = AuditQuery {
            org_id: Some(org_id.to_owned()),
            actor: Some(token.id.clone()),
            limit: 1,
            ..Default::default()
        };
        if let Some(event) = state.carrack.meta.list_audit(&query).await?.into_iter().next()
            && activity.as_ref().is_none_or(|a: &Activity| a.at < event.at)
        {
            activity =
                Some(Activity { at: event.at, action: event.action, target: event.target, details: event.details });
        }
    }
    Ok(Settings {
        endpoint_url: crate::scim::base_url(state, slug),
        served_by: if state.settings.cloud.is_some() { "carrack-cloud" } else { "server" },
        token: tokens.iter().filter(|t| t.revoked_at.is_none()).max_by_key(|t| t.created_at).map(info),
        last_activity: activity,
    })
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Settings>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    Ok(Json(settings(&state, &org.id, &org.slug).await?))
}

/// Creates a SCIM token and revokes any previous one.
async fn rotate(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<(StatusCode, Json<Created>), ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let previous = scim_tokens(&state, &org.id).await?;
    let new = NewToken {
        kind: TokenKind::Scim,
        org_id: Some(org.id.clone()),
        user_id: None,
        name: "SCIM".to_owned(),
        description: Some("SCIM provisioning".to_owned()),
        grants: Vec::new(),
        instance_admin: false,
        allowed_cidrs: Vec::new(),
        expires_at: None,
    };
    let (token, secret) = state.carrack.issue_token(&ctx, new).await?;
    for old in previous.iter().filter(|t| t.revoked_at.is_none()) {
        let details = json!({ "kind": TokenKind::Scim, "reason": "scim.rotate", "replaced_by": token.id });
        state.carrack.meta.revoke_token(&old.id, &ctx.audit(Some(&org.id), "token.revoke", &old.id, details)).await?;
    }
    let settings = settings(&state, &org.id, &org.slug).await?;
    Ok((StatusCode::CREATED, Json(Created { settings, secret })))
}

/// Revokes the SCIM token, turning provisioning off.
async fn disable(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let live: Vec<Token> = scim_tokens(&state, &org.id).await?.into_iter().filter(|t| t.revoked_at.is_none()).collect();
    if live.is_empty() {
        return Err(Error::not_found("SCIM token").into());
    }
    for token in live {
        let details = json!({ "kind": TokenKind::Scim, "reason": "scim.disable" });
        state
            .carrack
            .meta
            .revoke_token(&token.id, &ctx.audit(Some(&org.id), "token.revoke", &token.id, details))
            .await?;
    }
    Ok(StatusCode::NO_CONTENT)
}
