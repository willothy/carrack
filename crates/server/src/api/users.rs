//! Users across the whole server, for instance administrators: list them,
//! suspend or reactivate an account everywhere, or delete it.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
};
use carrack_core::{Ctx, Error, identity::Role, model::Org};
use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::json;

use super::{
    ApiState,
    auth::Auth,
    avatars::{self, UserView},
    error::ApiError,
};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/users", get(list))
        .route("/api/v1/users/{user}", get(show).delete(remove))
        .route("/api/v1/users/{user}/suspend", post(suspend))
        .route("/api/v1/users/{user}/reactivate", post(reactivate))
}

fn instance_admin(ctx: &Ctx) -> Result<(), ApiError> {
    if ctx.principal.is_instance_admin() {
        Ok(())
    } else {
        Err(Error::forbidden("managing users needs an instance administrator token").into())
    }
}

#[derive(Serialize)]
struct OrgMembership {
    org: Org,
    role: Role,
    created_at: DateTime<Utc>,
    suspended_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
struct UserDetail {
    #[serde(flatten)]
    user: UserView,
    memberships: Vec<OrgMembership>,
}

async fn list(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<Json<Vec<UserView>>, ApiError> {
    instance_admin(&ctx)?;
    Ok(Json(avatars::views(&state, state.carrack.meta.list_users().await?).await?))
}

async fn detail(state: &ApiState, user_id: &str) -> Result<UserDetail, ApiError> {
    let meta = &state.carrack.meta;
    let user = meta.user(user_id).await?.ok_or_else(|| Error::not_found(format!("user {user_id}")))?;
    let mut memberships = Vec::new();
    for membership in meta.user_memberships(user_id).await? {
        if let Some(org) = meta.org_by_id(&membership.org_id).await? {
            memberships.push(OrgMembership {
                org,
                role: membership.role,
                created_at: membership.created_at,
                suspended_at: membership.suspended_at,
            });
        }
    }
    let user = avatars::views(state, vec![user]).await?.remove(0);
    Ok(UserDetail { user, memberships })
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(user_id): Path<String>,
) -> Result<Json<UserDetail>, ApiError> {
    instance_admin(&ctx)?;
    Ok(Json(detail(&state, &user_id).await?))
}

async fn set_suspended(
    state: &ApiState,
    ctx: &Ctx,
    user_id: &str,
    suspended: bool,
) -> Result<Json<UserDetail>, ApiError> {
    instance_admin(ctx)?;
    let user = state.carrack.meta.user(user_id).await?.ok_or_else(|| Error::not_found(format!("user {user_id}")))?;
    let action = if suspended { "user.suspend" } else { "user.reactivate" };
    let audit = ctx.audit(None, action, user_id, json!({ "email": user.email }));
    if !state.carrack.meta.set_user_suspended(user_id, suspended, &audit).await? {
        return Err(Error::not_found(format!("user {user_id}")).into());
    }
    Ok(Json(detail(state, user_id).await?))
}

/// Suspends a user everywhere: every session and user-bound token they hold
/// is revoked, and they cannot sign in or use any credential until
/// reactivated. Memberships, roles, and teams are kept.
async fn suspend(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(user_id): Path<String>,
) -> Result<Json<UserDetail>, ApiError> {
    set_suspended(&state, &ctx, &user_id, true).await
}

/// Lets a suspended user sign in again. Revoked tokens stay revoked.
async fn reactivate(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(user_id): Path<String>,
) -> Result<Json<UserDetail>, ApiError> {
    set_suspended(&state, &ctx, &user_id, false).await
}

/// Deletes a user: their memberships, teams, and identities go, their tokens
/// are revoked, and signing in again makes a new user.
async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(user_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    instance_admin(&ctx)?;
    let user = state.carrack.meta.user(&user_id).await?.ok_or_else(|| Error::not_found(format!("user {user_id}")))?;
    let audit = ctx.audit(None, "user.delete", &user_id, json!({ "email": user.email }));
    if !state.carrack.meta.delete_user(&user_id, &audit).await? {
        return Err(Error::not_found(format!("user {user_id}")).into());
    }
    Ok(StatusCode::NO_CONTENT)
}
