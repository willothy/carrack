//! First-run setup. A server that starts with an empty database and no
//! administrator (and no `CARRACK_BOOTSTRAP_TOKEN`) logs a one-time setup
//! token, valid for an hour. Redeeming it at `/setup` creates the first
//! instance administrator token and spends every setup token.

use axum::{
    Form, Json, Router,
    extract::{FromRequest, Request, State},
    http::{StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::get,
};
use carrack_core::{
    Carrack, Ctx, Error,
    audit::{Actor, AuditRecord},
    auth::{Principal, TokenKind, parse_token, secret_matches},
    service::NewToken,
};
use chrono::{TimeDelta, Utc};
use serde::Deserialize;
use serde_json::json;

use crate::api::{ApiState, error::ApiError};

/// How long a setup token, and the first administrator claim, are valid.
const SETUP_TTL: TimeDelta = TimeDelta::hours(1);

/// The name of the one-time claim setup hands out with the administrator
/// token: a setup-kind token, so it authenticates nothing, which the first
/// person to sign in through SSO redeems at `POST /api/v1/instance/claim`
/// to become an instance administrator.
pub(crate) const FIRST_ADMIN_CLAIM: &str = "first-admin";

pub(crate) fn router(state: ApiState) -> Router {
    Router::new().route("/setup", get(page).post(redeem)).with_state(state)
}

/// Mints and returns a setup token when the server is empty: no instance
/// administrator token was ever created (a revoked bootstrap token counts),
/// and no org has members (`CARRACK_DEFAULT_ORG` may have created one).
/// Otherwise `None`.
pub async fn issue_if_needed(carrack: &Carrack) -> carrack_core::Result<Option<String>> {
    let now = Utc::now();
    if carrack.meta.list_tokens(None).await?.iter().any(|t| t.instance_admin) {
        return Ok(None);
    }
    for org in carrack.meta.list_orgs().await? {
        if !carrack.meta.list_members(&org.id).await?.is_empty() {
            return Ok(None);
        }
    }
    let new = NewToken {
        kind: TokenKind::Setup,
        org_id: None,
        user_id: None,
        name: "setup".to_owned(),
        description: Some("One-time first-run setup token".to_owned()),
        grants: Vec::new(),
        instance_admin: false,
        allowed_cidrs: Vec::new(),
        expires_at: Some(now + SETUP_TTL),
    };
    let audit = AuditRecord {
        org_id: None,
        actor: Actor::system(),
        action: "setup.token".to_owned(),
        target: String::new(),
        details: json!({ "expires_at": new.expires_at }),
        ip: None,
        user_agent: None,
    };
    let (_, full) = carrack.mint_token(new, None, audit).await?;
    Ok(Some(full))
}

#[derive(Deserialize)]
struct Redeem {
    token: String,
    /// The administrator token's name.
    name: Option<String>,
}

async fn page() -> Html<String> {
    Html(layout(
        r#"<p>Enter the one-time setup token from the server's log to create the first administrator token.</p>
<form method="post" action="/setup">
<label>Setup token <input name="token" type="password" autocomplete="off" required></label>
<label>Token name <input name="name" value="admin"></label>
<button type="submit">Create administrator token</button>
</form>"#,
    ))
}

fn layout(body: &str) -> String {
    format!(
        r#"<!doctype html><html><head><meta charset="utf-8"><title>Carrack setup</title>
<style>body{{font:16px system-ui,sans-serif;max-width:40rem;margin:4rem auto;padding:0 1rem}}label{{display:block;margin:1rem 0}}input{{display:block;width:100%;padding:.4rem;font:inherit}}code{{word-break:break-all}}</style>
</head><body><h1>Carrack setup</h1>{body}</body></html>"#
    )
}

/// `POST /setup` with JSON or a form: spends the setup token and returns a
/// new instance administrator token, as JSON or a page showing it once.
async fn redeem(State(state): State<ApiState>, request: Request) -> Result<Response, ApiError> {
    let json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/json"));
    let ctx = Ctx {
        principal: Principal::Anonymous,
        ip: state.carrack.client_ip(request.headers(), request.extensions()),
        user_agent: request.headers().get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned),
    };
    let body = if json {
        Json::<Redeem>::from_request(request, &()).await.map_err(|e| Error::invalid(e.body_text()))?.0
    } else {
        Form::<Redeem>::from_request(request, &()).await.map_err(|e| Error::invalid(e.body_text()))?.0
    };
    let (token, secret) = create_admin(&state.carrack, &ctx, &body).await?;
    let claim = create_claim(&state.carrack).await?;
    tracing::info!(token = token, "setup created the first administrator token");
    if json {
        let created = json!({ "id": token, "token": secret, "admin_claim": claim });
        return Ok((StatusCode::CREATED, Json(created)).into_response());
    }
    let shown = format!(
        "<p>Your administrator token, shown only this once:</p><p><code>{secret}</code></p>\
         <p>Use it as a bearer token with the management API, then create narrower tokens for everyday use.</p>"
    );
    Ok((StatusCode::CREATED, Html(layout(&shown))).into_response())
}

/// The one-time claim that makes the first person to sign in through SSO an
/// instance administrator (see [`FIRST_ADMIN_CLAIM`]).
async fn create_claim(carrack: &Carrack) -> Result<String, Error> {
    let new = NewToken {
        kind: TokenKind::Setup,
        org_id: None,
        user_id: None,
        name: FIRST_ADMIN_CLAIM.to_owned(),
        description: Some("Makes the first person to sign in an instance administrator".to_owned()),
        grants: Vec::new(),
        instance_admin: false,
        allowed_cidrs: Vec::new(),
        expires_at: Some(Utc::now() + SETUP_TTL),
    };
    let audit = AuditRecord {
        org_id: None,
        actor: Actor::system(),
        action: "setup.claim_issued".to_owned(),
        target: String::new(),
        details: json!({ "expires_at": new.expires_at }),
        ip: None,
        user_agent: None,
    };
    Ok(carrack.mint_token(new, None, audit).await?.1)
}

async fn create_admin(carrack: &Carrack, ctx: &Ctx, body: &Redeem) -> Result<(String, String), Error> {
    let (id, secret) = parse_token(body.token.trim()).ok_or(Error::Unauthenticated)?;
    let (token, hash) = carrack.meta.token(id).await?.ok_or(Error::Unauthenticated)?;
    // The first-administrator claim is a setup-kind token too, but it only
    // makes the person who signs in with it an administrator.
    if token.kind != TokenKind::Setup
        || token.name == FIRST_ADMIN_CLAIM
        || !secret_matches(secret, &hash)
        || !token.is_usable(Utc::now(), None)
    {
        return Err(Error::Unauthenticated);
    }
    let spend = ctx.audit(None, "setup.complete", id, json!({}));
    // Revoking is the single use: of two requests, one revokes it.
    if !carrack.meta.revoke_token(id, &spend).await? {
        return Err(Error::Unauthenticated);
    }
    let name = body.name.as_deref().map(str::trim).filter(|n| !n.is_empty()).unwrap_or("admin").to_owned();
    let new = NewToken {
        kind: TokenKind::Api,
        org_id: None,
        user_id: None,
        name,
        description: Some("Created by first-run setup".to_owned()),
        grants: Vec::new(),
        instance_admin: true,
        allowed_cidrs: Vec::new(),
        expires_at: None,
    };
    let audit =
        ctx.audit(None, "token.create", "", json!({ "name": new.name, "instance_admin": true, "source": "setup" }));
    let (admin, full) = carrack.mint_token(new, None, audit).await?;
    // Other replicas may have logged setup tokens of their own.
    for other in carrack.meta.list_tokens(None).await? {
        if other.kind == TokenKind::Setup && other.revoked_at.is_none() {
            carrack.meta.revoke_token(&other.id, &ctx.audit(None, "setup.complete", &other.id, json!({}))).await?;
        }
    }
    Ok((admin.id, full))
}
