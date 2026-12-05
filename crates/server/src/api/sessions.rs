//! `/api/v1/me/sessions`: the signed-in user's sessions on this server, for
//! the dashboard's account settings, and signing them out.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post},
};
use carrack_core::{
    Ctx, Error,
    auth::{Token, TokenKind},
};
use chrono::Utc;
use serde_json::{Value, json};

use super::{ApiState, auth::Auth, error::ApiError};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/me/sessions", get(list))
        .route("/api/v1/me/sessions/revoke-others", post(revoke_others))
        .route("/api/v1/me/sessions/{id}", delete(revoke))
}

/// The caller's live sessions, and the session the caller is.
async fn sessions(state: &ApiState, ctx: &Ctx) -> Result<(Vec<Token>, String), ApiError> {
    let token = ctx.principal.token().ok_or(Error::Unauthenticated)?;
    let user = ctx.principal.user().ok_or_else(|| Error::forbidden("sessions belong to people; sign in"))?;
    let now = Utc::now();
    let live = state
        .carrack
        .meta
        .user_tokens(&user.id)
        .await?
        .into_iter()
        .filter(|t| t.kind == TokenKind::Session && t.is_usable(now, None))
        .collect();
    Ok((live, token.id.clone()))
}

async fn list(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<Json<Vec<Value>>, ApiError> {
    let (live, current) = sessions(&state, &ctx).await?;
    let meta = &state.carrack.meta;
    let mut views = Vec::with_capacity(live.len());
    for session in live.into_iter().rev() {
        let org = match &session.org_id {
            Some(id) => meta.org_by_id(id).await?.map(|org| org.slug),
            None => None,
        };
        views.push(json!({
            "id": session.id,
            "created_at": session.created_at,
            "last_used_at": session.last_used_at,
            "expires_at": session.expires_at,
            "ip": Value::Null,
            "user_agent": Value::Null,
            "org": org,
            "method": Value::Null,
            "amr": [],
            "current": session.id == current,
        }));
    }
    Ok(Json(views))
}

async fn revoke_one(state: &ApiState, ctx: &Ctx, session: &Token) -> Result<bool, ApiError> {
    let audit =
        ctx.audit(session.org_id.as_deref(), "token.revoke", &session.id, json!({ "reason": "session.revoke" }));
    Ok(state.carrack.meta.revoke_token(&session.id, &audit).await?)
}

/// Signs out one of the caller's other sessions.
async fn revoke(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let (live, _) = sessions(&state, &ctx).await?;
    let session = live.iter().find(|s| s.id == id).ok_or_else(|| Error::NotFound("no such session".into()))?;
    revoke_one(&state, &ctx, session).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Signs out every session of the caller but this one.
async fn revoke_others(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<Json<Value>, ApiError> {
    let (live, current) = sessions(&state, &ctx).await?;
    let mut revoked = 0;
    for session in live.iter().filter(|s| s.id != current) {
        revoked += u32::from(revoke_one(&state, &ctx, session).await?);
    }
    Ok(Json(json!({ "revoked": revoked })))
}
