use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use chrono::{DateTime, Utc};
use gantry_core::{
    Error,
    auth::{Grant, Token, TokenKind},
    service::NewToken,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/me", get(me))
        .route("/api/v1/orgs/{org}/tokens", get(list).post(create))
        .route("/api/v1/orgs/{org}/tokens/{token}", delete(revoke))
}

/// The token making the request.
async fn me(Auth(ctx): Auth) -> Json<Token> {
    Json(ctx.principal.token().expect("authenticated").clone())
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<Token>>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    Ok(Json(state.gantry.meta.list_tokens(Some(&org.id)).await?))
}

#[derive(Deserialize)]
struct CreateToken {
    name: String,
    description: Option<String>,
    grants: Vec<Grant>,
    #[serde(default)]
    allowed_cidrs: Vec<IpNet>,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
struct CreatedToken {
    token: Token,
    /// Shown once; only a hash is stored.
    secret: String,
}

async fn create(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<CreateToken>,
) -> Result<(StatusCode, Json<CreatedToken>), ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    if body.name.trim().is_empty() {
        return Err(Error::invalid("token name is required").into());
    }
    if body.grants.is_empty() || body.grants.iter().any(|g| g.actions.is_empty()) {
        return Err(Error::invalid("a token needs at least one grant, and every grant at least one action").into());
    }
    if body.expires_at.is_some_and(|at| at <= Utc::now()) {
        return Err(Error::invalid("expires_at is in the past").into());
    }
    let new = NewToken {
        kind: TokenKind::Api,
        org_id: Some(org.id),
        user_id: None,
        name: body.name,
        description: body.description,
        grants: body.grants,
        instance_admin: false,
        allowed_cidrs: body.allowed_cidrs,
        expires_at: body.expires_at,
    };
    let (token, secret) = state.gantry.issue_token(&ctx, new).await?;
    Ok((StatusCode::CREATED, Json(CreatedToken { token, secret })))
}

/// Org administrators can revoke any token in the org; any token can revoke itself.
async fn revoke(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, token_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let own = ctx.principal.token().is_some_and(|t| t.id == token_id);
    let org = member_org(&state, &ctx, &org, !own).await?;
    let token = match state.gantry.meta.token(&token_id).await? {
        Some((token, _)) if token.org_id.as_deref() == Some(org.id.as_str()) => token,
        _ => return Err(Error::not_found(format!("token {token_id}")).into()),
    };
    let audit = ctx.audit(Some(&org.id), "token.revoke", &token.id, json!({ "name": token.name }));
    state.gantry.meta.revoke_token(&token.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}
