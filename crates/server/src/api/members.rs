//! Org members and their roles. Users join by signing in through the org's
//! SSO; administrators can also add existing users and change roles.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, put},
};
use chrono::{DateTime, Utc};
use gantry_core::{
    Error,
    identity::{Role, User},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/members", get(list))
        .route("/api/v1/orgs/{org}/members/{user}", put(set).delete(remove))
}

#[derive(Serialize)]
struct Member {
    user: User,
    role: Role,
    created_at: DateTime<Utc>,
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<Member>>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let members = state.gantry.meta.list_members(&org.id).await?;
    Ok(Json(members.into_iter().map(|(m, user)| Member { user, role: m.role, created_at: m.created_at }).collect()))
}

#[derive(Deserialize)]
struct SetMember {
    role: Role,
}

/// Adds an existing user to the org or changes their role.
async fn set(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, user_id)): Path<(String, String)>,
    Json(body): Json<SetMember>,
) -> Result<Json<Member>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let meta = &state.gantry.meta;
    let user = meta.user(&user_id).await?.ok_or_else(|| Error::not_found(format!("user {user_id}")))?;
    let existing = meta.membership(&org.id, &user.id).await?;
    let action = if existing.is_some() { "member.update" } else { "member.add" };
    let details = json!({ "email": user.email, "role": body.role, "previous_role": existing.as_ref().map(|m| m.role) });
    meta.set_membership(&org.id, &user.id, body.role, &ctx.audit(Some(&org.id), action, &user.id, details)).await?;
    let created_at = existing.map_or_else(Utc::now, |m| m.created_at);
    Ok(Json(Member { user, role: body.role, created_at }))
}

/// Removes a member and their team memberships. Their sessions and
/// user-bound tokens lose access to the org at once.
async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, user_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let audit = ctx.audit(Some(&org.id), "member.remove", &user_id, json!({}));
    if !state.gantry.meta.remove_membership(&org.id, &user_id, &audit).await? {
        return Err(Error::not_found(format!("member {user_id}")).into());
    }
    Ok(StatusCode::NO_CONTENT)
}
