//! Dashboard sessions: `POST /auth/token` redeems a sign-in code for a
//! session, `POST /auth/token/inspect` says whom an IdP-initiated code signs
//! in, and `POST /auth/logout` revokes the calling session.

use axum::{Json, extract::State, http::StatusCode};
use carrack_core::{
    Error,
    audit::{Actor, AuditRecord},
    auth::{TokenKind, hash_secret},
    service::NewToken,
};
use carrack_oidc::pkce_challenge;
use chrono::{Duration, Utc};
use serde::Deserialize;
use serde_json::{Value, json};

use super::Client;
use crate::api::{ApiState, auth::Auth, error::ApiError};

const SESSION_TTL: Duration = Duration::hours(12);

#[derive(Deserialize)]
pub struct Redeem {
    code: String,
    /// Required unless the code came from an IdP-initiated SAML sign-in,
    /// which no dashboard started.
    code_verifier: Option<String>,
}

#[derive(Deserialize)]
pub struct Inspect {
    code: String,
}

/// Whom an IdP-initiated sign-in code would sign in, and to which org,
/// without redeeming it, so the dashboard can ask "Continue as X to Y?"
/// first: a link carrying someone else's code would otherwise sign the
/// browser in as them. Codes a dashboard started (with PKCE) are refused;
/// the code stays redeemable until it expires.
pub async fn inspect(State(state): State<ApiState>, Json(body): Json<Inspect>) -> Result<Json<Value>, ApiError> {
    let meta = &state.carrack.meta;
    let unknown = || Error::invalid("the code is invalid, expired, or already used");
    let code = meta.take_sso_code(&hash_secret(&body.code)).await?.ok_or_else(unknown)?;
    meta.create_sso_code(&code).await?;
    if !code.code_challenge.is_empty() {
        return Err(Error::invalid("only IdP-initiated sign-in codes can be inspected").into());
    }
    let user = meta.user(&code.user_id).await?.ok_or_else(unknown)?;
    let org = match &code.org_id {
        Some(org_id) => meta.org_by_id(org_id).await?,
        None => None,
    };
    Ok(Json(
        json!({ "user": { "email": user.email, "name": user.name }, "org": org.map(|o| json!({ "slug": o.slug, "name": o.name })) }),
    ))
}

pub async fn redeem(
    State(state): State<ApiState>,
    Client(ctx): Client,
    Json(body): Json<Redeem>,
) -> Result<Json<Value>, ApiError> {
    let meta = &state.carrack.meta;
    let code = meta
        .take_sso_code(&hash_secret(&body.code))
        .await?
        .ok_or_else(|| Error::invalid("the code is invalid, expired, or already used"))?;
    if !code.code_challenge.is_empty() {
        let verifier = body.code_verifier.unwrap_or_default();
        if !(43..=128).contains(&verifier.len()) || pkce_challenge(&verifier) != code.code_challenge {
            return Err(Error::invalid("code_verifier does not match the sign-in's code_challenge").into());
        }
    }
    let user = meta.user(&code.user_id).await?.ok_or_else(|| Error::invalid("the signed-in user no longer exists"))?;
    let expires_at = Utc::now() + SESSION_TTL;
    let new = NewToken {
        kind: TokenKind::Session,
        org_id: code.org_id.clone(),
        user_id: Some(user.id.clone()),
        name: user.email.clone(),
        description: Some(if code.org_id.is_some() { "SSO session" } else { "Carrack Cloud session" }.to_owned()),
        grants: Vec::new(),
        instance_admin: false,
        allowed_cidrs: Vec::new(),
        expires_at: Some(expires_at),
    };
    let audit = AuditRecord {
        actor: Actor::user(&user),
        ..ctx.audit(code.org_id.as_deref(), "auth.login", "", json!({ "email": user.email, "expires_at": expires_at }))
    };
    let (token, session) = state.carrack.mint_token(new, Some(user.id.clone()), audit).await?;
    if let Some(sign_in) = &code.sign_in {
        meta.put_session_sign_in(&token.id, sign_in).await?;
    }
    Ok(Json(json!({ "token": session, "expires_at": expires_at, "user": user })))
}

pub async fn logout(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<StatusCode, ApiError> {
    let token = ctx.principal.token().expect("the Auth extractor rejects anonymous callers");
    if token.kind != TokenKind::Session {
        return Err(Error::invalid("logout ends sign-in sessions; revoke API tokens through the tokens API").into());
    }
    let audit = ctx.audit(token.org_id.as_deref(), "auth.logout", &token.id, json!({}));
    state.carrack.meta.revoke_token(&token.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}
