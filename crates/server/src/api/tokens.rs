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

use super::{ApiState, auth::Auth, error::ApiError, member_org, validate_grants};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/tokens", get(list).post(create))
        .route("/api/v1/orgs/{org}/tokens/{token}", delete(revoke))
}

/// Org administrators see every token in the org; members see the tokens
/// bound to them. Sign-in sessions are not listed.
async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<Token>>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let admin = ctx.principal.is_org_admin(&org.id);
    let user_id = ctx.principal.user().map(|u| u.id.as_str());
    if !admin && user_id.is_none() {
        return Err(Error::forbidden("listing org tokens needs an org administrator").into());
    }
    let tokens = state.gantry.meta.list_tokens(Some(&org.id)).await?;
    Ok(Json(
        tokens
            .into_iter()
            .filter(|t| {
                !matches!(t.kind, TokenKind::Session | TokenKind::Scim) && (admin || t.user_id.as_deref() == user_id)
            })
            .collect(),
    ))
}

#[derive(Deserialize)]
struct CreateToken {
    name: String,
    description: Option<String>,
    grants: Vec<Grant>,
    #[serde(default)]
    allowed_cidrs: Vec<IpNet>,
    expires_at: Option<DateTime<Utc>>,
    /// Bind the token to the signed-in caller. Defaults to true for users;
    /// only org administrators may create tokens owned by the org instead.
    user_bound: Option<bool>,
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
    let org = member_org(&state, &ctx, &org, false).await?;
    let user = ctx.principal.user();
    let user_id = match body.user_bound.unwrap_or(user.is_some()) {
        true => Some(user.ok_or_else(|| Error::invalid("user_bound needs a signed-in user"))?.id.clone()),
        false if ctx.principal.is_org_admin(&org.id) => None,
        false => return Err(Error::forbidden("creating org-owned tokens needs an org administrator").into()),
    };
    if body.name.trim().is_empty() {
        return Err(Error::invalid("token name is required").into());
    }
    if body.grants.is_empty() {
        return Err(Error::invalid("a token needs at least one grant").into());
    }
    validate_grants(&body.grants)?;
    if body.expires_at.is_some_and(|at| at <= Utc::now()) {
        return Err(Error::invalid("expires_at is in the past").into());
    }
    let new = NewToken {
        kind: TokenKind::Api,
        org_id: Some(org.id),
        user_id,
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

/// Org administrators can revoke any token in the org; anyone can revoke the
/// token they are using and the tokens bound to them.
async fn revoke(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, token_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let token = match state.gantry.meta.token(&token_id).await? {
        Some((token, _)) if token.org_id.as_deref() == Some(org.id.as_str()) => token,
        _ => return Err(Error::not_found(format!("token {token_id}")).into()),
    };
    let caller = ctx.principal.token().is_some_and(|t| t.id == token.id);
    let owner = ctx.principal.user().is_some_and(|u| token.user_id.as_deref() == Some(u.id.as_str()));
    if !caller && !owner && !ctx.principal.is_org_admin(&org.id) {
        return Err(Error::forbidden("revoking this token needs an org administrator").into());
    }
    let audit = ctx.audit(Some(&org.id), "token.revoke", &token.id, json!({ "name": token.name }));
    state.gantry.meta.revoke_token(&token.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}
