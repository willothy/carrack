//! `/api/v1/instance/...`: who administers the server. Instance
//! administrators are users holding the role (their sessions act as
//! instance administrators) or instance administrator tokens, which stay for
//! the CLI and automation. The first person signs in through SSO and
//! redeems the one-time claim first-run setup hands out.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{post, put},
};
use carrack_core::{
    Ctx, Error,
    auth::{TokenKind, parse_token, secret_matches},
    identity::Role,
    security::{AdminRevoke, InstanceAdmin},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    ApiState,
    auth::Auth,
    avatars::{self, UserView},
    error::ApiError,
};
use crate::setup::FIRST_ADMIN_CLAIM;

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/instance/admins", axum::routing::get(list))
        .route("/api/v1/instance/admins/{user}", put(grant).delete(revoke))
        .route("/api/v1/instance/claim", post(claim))
}

fn instance_admin(ctx: &Ctx) -> Result<(), ApiError> {
    if !ctx.principal.is_instance_admin() {
        return Err(Error::forbidden("this needs an instance administrator").into());
    }
    Ok(())
}

/// An instance administrator, with their avatar seed.
#[derive(Serialize)]
struct AdminView {
    user: UserView,
    granted_at: DateTime<Utc>,
    granted_by: Option<String>,
}

async fn admins(state: &ApiState) -> Result<Vec<AdminView>, ApiError> {
    let admins = state.carrack.meta.instance_admins().await?;
    let seeds = avatars::seeds(state, admins.iter().map(|a| a.user.id.clone()).collect()).await?;
    Ok(admins
        .into_iter()
        .map(|a: InstanceAdmin| AdminView {
            user: avatars::view(a.user, &seeds),
            granted_at: a.granted_at,
            granted_by: a.granted_by,
        })
        .collect())
}

async fn list(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<Json<Vec<AdminView>>, ApiError> {
    instance_admin(&ctx)?;
    Ok(Json(admins(&state).await?))
}

async fn find(state: &ApiState, user_id: &str) -> Result<AdminView, ApiError> {
    Ok(admins(state)
        .await?
        .into_iter()
        .find(|a| a.user.user.id == user_id)
        .ok_or_else(|| Error::NotFound("no such administrator".into()))?)
}

/// `PUT .../admins/{user}`: grants the role. Granting it again is a no-op.
async fn grant(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(user_id): Path<String>,
) -> Result<(StatusCode, Json<AdminView>), ApiError> {
    instance_admin(&ctx)?;
    let meta = &state.carrack.meta;
    let user = meta.user(&user_id).await?.ok_or_else(|| Error::NotFound(format!("user {user_id}")))?;
    let by = ctx.principal.user().map(|u| u.id.clone()).or_else(|| ctx.actor_id());
    let audit = ctx.audit(None, "instance_admin.grant", &user.id, json!({ "email": user.email }));
    let granted = meta.grant_instance_admin(&user.id, by.as_deref(), &audit).await?;
    let status = if granted { StatusCode::CREATED } else { StatusCode::OK };
    Ok((status, Json(find(&state, &user.id).await?)))
}

/// `DELETE .../admins/{user}`: revokes the role. The last person holding it
/// keeps it, so the dashboard's instance pages stay reachable; tokens are
/// not people.
async fn revoke(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(user_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    instance_admin(&ctx)?;
    let meta = &state.carrack.meta;
    let email = meta.user(&user_id).await?.map(|u| u.email);
    let audit = ctx.audit(None, "instance_admin.revoke", &user_id, json!({ "email": email }));
    match meta.revoke_instance_admin_unless_last(&user_id, &audit).await? {
        AdminRevoke::Revoked => Ok(StatusCode::NO_CONTENT),
        AdminRevoke::NotAdmin => Err(Error::NotFound("no such administrator".into()).into()),
        AdminRevoke::Last => {
            Err(Error::Conflict("grant someone else the role before revoking the last one".into()).into())
        }
    }
}

#[derive(Deserialize)]
struct Claim {
    claim: String,
}

/// `POST .../claim`: the signed-in person redeems first-run setup's one-time
/// claim and becomes an instance administrator, and an administrator of the
/// org whose SSO signed them in.
async fn claim(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Json(body): Json<Claim>,
) -> Result<(StatusCode, Json<AdminView>), ApiError> {
    let token = ctx.principal.token().ok_or(Error::Unauthenticated)?;
    let user = ctx.principal.user().ok_or_else(|| Error::forbidden("sign in through single sign-on to claim"))?;
    if token.kind != TokenKind::Session {
        return Err(Error::forbidden("sign in through single sign-on to claim").into());
    }
    let meta = &state.carrack.meta;
    let refused = || Error::forbidden("this claim is invalid, expired, or already used");
    let (id, secret) = parse_token(body.claim.trim()).ok_or_else(refused)?;
    let (stored, hash) = meta.token(id).await?.ok_or_else(refused)?;
    if stored.kind != TokenKind::Setup
        || stored.name != FIRST_ADMIN_CLAIM
        || !secret_matches(secret, &hash)
        || !stored.is_usable(Utc::now(), None)
    {
        return Err(refused().into());
    }
    // Revoking is the single use: of two requests, one revokes it.
    if !meta.revoke_token(id, &ctx.audit(None, "setup.claim", id, json!({ "user": user.id }))).await? {
        return Err(refused().into());
    }
    let audit = ctx.audit(None, "instance_admin.grant", &user.id, json!({ "email": user.email, "source": "setup" }));
    meta.grant_instance_admin(&user.id, None, &audit).await?;
    if let Some(org_id) = &token.org_id {
        let audit = ctx.audit(Some(org_id), "member.update", &user.id, json!({ "role": "admin", "source": "setup" }));
        meta.set_membership(org_id, &user.id, Role::Admin, &audit).await?;
    }
    Ok((StatusCode::CREATED, Json(find(&state, &user.id).await?)))
}
