use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post},
};
use carrack_core::{
    Error,
    auth::{Grant, Token, TokenKind},
    service::NewToken,
};
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org, validate_grants};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/tokens", get(list).post(create))
        .route("/api/v1/orgs/{org}/tokens/{token}", delete(revoke))
        .route("/api/v1/orgs/{org}/tokens/{token}/sso", post(authorize_sso))
}

#[derive(Serialize)]
struct TokenView {
    #[serde(flatten)]
    token: Token,
    /// A user-bound token that the org's SSO enforcement refuses, or would
    /// refuse once turned on, until its owner authorizes it through the
    /// org's SSO.
    needs_sso_authorization: bool,
}

impl TokenView {
    async fn new(state: &ApiState, org_id: &str, token: Token) -> Result<Self, ApiError> {
        let needs_sso_authorization = match (&token.user_id, token.kind) {
            (Some(user_id), TokenKind::Api) => match state.carrack.meta.user(user_id).await? {
                Some(user) => state.carrack.sso_required(org_id, &token, &user, &mut None).await?,
                None => false,
            },
            _ => false,
        };
        Ok(Self { token, needs_sso_authorization })
    }
}

/// Org administrators see every token in the org; members see the tokens
/// bound to them. Sign-in sessions are not listed.
async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<TokenView>>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let admin = ctx.principal.is_org_admin(&org.id);
    let user_id = ctx.principal.user().map(|u| u.id.as_str());
    if !admin && user_id.is_none() {
        return Err(Error::forbidden("listing org tokens needs an org administrator").into());
    }
    let mut views = Vec::new();
    for token in state.carrack.meta.list_tokens(Some(&org.id)).await? {
        if !matches!(token.kind, TokenKind::Session | TokenKind::Scim) && (admin || token.user_id.as_deref() == user_id)
        {
            views.push(TokenView::new(&state, &org.id, token).await?);
        }
    }
    Ok(Json(views))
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
    let (token, secret) = state.carrack.issue_token(&ctx, new).await?;
    if token.user_id.is_some()
        && let Some(caller) = ctx.principal.token()
        && let Some(sign_in) = state.carrack.meta.session_sign_in(&caller.id).await?
    {
        state.carrack.meta.put_session_sign_in(&token.id, &sign_in).await?;
    }
    Ok((StatusCode::CREATED, Json(CreatedToken { token, secret })))
}

/// Authorizes the caller's own user-bound token for the org's SSO, the way
/// back in for a token that enforcement refuses: the token takes on the
/// sign-in of the caller's session, which must have come through the org's
/// SSO.
async fn authorize_sso(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, token_id)): Path<(String, String)>,
) -> Result<Json<TokenView>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let token = match state.carrack.meta.token(&token_id).await? {
        Some((token, _)) if token.org_id.as_deref() == Some(org.id.as_str()) && token.kind == TokenKind::Api => token,
        _ => return Err(Error::not_found(format!("token {token_id}")).into()),
    };
    let (Some(caller), Some(user)) = (ctx.principal.token(), ctx.principal.user()) else {
        return Err(Error::forbidden("authorizing a token for SSO needs a signed-in user").into());
    };
    if token.user_id.as_deref() != Some(user.id.as_str()) {
        return Err(Error::forbidden("only the token's owner can authorize it for SSO").into());
    }
    if caller.kind != TokenKind::Session {
        return Err(Error::forbidden("authorize tokens for SSO from a sign-in session, not with another token").into());
    }
    if state.carrack.sso_required(&org.id, caller, user, &mut None).await? {
        return Err(Error::forbidden(format!(
            "this session did not sign in through {}'s SSO; sign in through it, then authorize the token",
            org.slug
        ))
        .into());
    }
    if let Some(sign_in) = state.carrack.meta.session_sign_in(&caller.id).await? {
        state.carrack.meta.put_session_sign_in(&token.id, &sign_in).await?;
    }
    let audit = ctx.audit(Some(&org.id), "token.sso_authorize", &token.id, json!({ "name": token.name }));
    state.carrack.meta.record_audit(&audit).await?;
    Ok(Json(TokenView::new(&state, &org.id, token).await?))
}

/// Org administrators can revoke any token in the org; anyone can revoke the
/// token they are using and the tokens bound to them.
async fn revoke(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, token_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let token = match state.carrack.meta.token(&token_id).await? {
        Some((token, _)) if token.org_id.as_deref() == Some(org.id.as_str()) => token,
        _ => return Err(Error::not_found(format!("token {token_id}")).into()),
    };
    let caller = ctx.principal.token().is_some_and(|t| t.id == token.id);
    let owner = ctx.principal.user().is_some_and(|u| token.user_id.as_deref() == Some(u.id.as_str()));
    if !caller && !owner && !ctx.principal.is_org_admin(&org.id) {
        return Err(Error::forbidden("revoking this token needs an org administrator").into());
    }
    let audit = ctx.audit(Some(&org.id), "token.revoke", &token.id, json!({ "name": token.name }));
    state.carrack.meta.revoke_token(&token.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}
