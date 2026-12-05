//! Org members and their roles. Users join by signing in through the org's
//! SSO, by invitation, or through SCIM; administrators can also add existing
//! users, change roles, and suspend, reactivate, or remove members.

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post, put},
};
use carrack_core::{
    Ctx, Error,
    identity::Role,
    model::Org,
    scim::{ScimMember, ScimMemberFilter},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    ApiState,
    auth::Auth,
    avatars::{self, UserView},
    error::ApiError,
    member_org,
};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/members", get(list))
        .route("/api/v1/orgs/{org}/members/{user}", put(set).delete(remove))
        .route("/api/v1/orgs/{org}/members/{user}/suspend", post(suspend))
        .route("/api/v1/orgs/{org}/members/{user}/reactivate", post(reactivate))
}

/// What the org's SCIM client set on a member.
#[derive(Serialize)]
struct ScimInfo {
    user_name: String,
    external_id: Option<String>,
}

#[derive(Serialize)]
struct Member {
    user: UserView,
    role: Role,
    created_at: DateTime<Utc>,
    /// Set while the member is suspended in this org (see also
    /// `user.suspended_at`, an instance-wide suspension).
    suspended_at: Option<DateTime<Utc>>,
    /// Provisioned by SCIM and not signed in yet.
    pending: bool,
    scim: Option<ScimInfo>,
}

impl Member {
    fn new(member: ScimMember, seeds: &HashMap<String, String>) -> Self {
        Self {
            role: member.membership.role,
            created_at: member.membership.created_at,
            suspended_at: member.membership.suspended_at,
            pending: !member.linked,
            scim: member.scim.map(|s| ScimInfo { user_name: s.user_name, external_id: s.external_id }),
            user: avatars::view(member.user, seeds),
        }
    }
}

/// `members`, with their users' avatar seeds.
async fn members(state: &ApiState, members: Vec<ScimMember>) -> Result<Vec<Member>, ApiError> {
    let seeds = avatars::seeds(state, members.iter().map(|m| m.user.id.clone()).collect()).await?;
    Ok(members.into_iter().map(|m| Member::new(m, &seeds)).collect())
}

async fn find(state: &ApiState, org: &Org, user_id: &str) -> Result<Member, ApiError> {
    let found = state.carrack.meta.scim_members(&org.id, &ScimMemberFilter::UserId(user_id.to_owned())).await?;
    Ok(members(state, found).await?.into_iter().next().ok_or_else(|| Error::not_found(format!("member {user_id}")))?)
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<Member>>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let mut members = members(&state, state.carrack.meta.scim_members(&org.id, &ScimMemberFilter::All).await?).await?;
    members.sort_by(|a, b| (&a.user.user.email, &a.user.user.id).cmp(&(&b.user.user.email, &b.user.user.id)));
    Ok(Json(members))
}

#[derive(Deserialize)]
struct SetMember {
    role: Role,
}

/// Adds an existing user to the org or changes their role. A pending user
/// (provisioned by another org's SCIM, not signed in yet) belongs to that org
/// alone and cannot be added; once they sign in they can.
async fn set(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, user_id)): Path<(String, String)>,
    Json(body): Json<SetMember>,
) -> Result<Json<Member>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let meta = &state.carrack.meta;
    let user = meta.user(&user_id).await?.ok_or_else(|| Error::not_found(format!("user {user_id}")))?;
    let existing = meta.membership(&org.id, &user.id).await?;
    if existing.is_none()
        && meta.users_by_email(&user.email).await?.iter().any(|(u, issuers)| u.id == user.id && issuers.is_empty())
    {
        return Err(Error::conflict(format!("user {user_id} has not signed in yet")).into());
    }
    let action = if existing.is_some() { "member.update" } else { "member.add" };
    let details = json!({ "email": user.email, "role": body.role, "previous_role": existing.as_ref().map(|m| m.role) });
    meta.set_membership(&org.id, &user.id, body.role, &ctx.audit(Some(&org.id), action, &user.id, details)).await?;
    Ok(Json(find(&state, &org, &user.id).await?))
}

/// Removes a member, their team memberships, and their SCIM record, and
/// revokes their sessions and user-bound tokens in the org.
async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, user_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let email = state.carrack.meta.user(&user_id).await?.map(|u| u.email);
    let audit = ctx.audit(Some(&org.id), "member.remove", &user_id, json!({ "email": email }));
    if !state.carrack.meta.remove_membership(&org.id, &user_id, &audit).await? {
        return Err(Error::not_found(format!("member {user_id}")).into());
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn set_suspended(
    state: &ApiState,
    ctx: &Ctx,
    org: &str,
    user_id: &str,
    suspended: bool,
) -> Result<Json<Member>, ApiError> {
    let org = member_org(state, ctx, org, true).await?;
    if suspended && ctx.principal.user().is_some_and(|u| u.id == user_id) {
        return Err(Error::invalid("you cannot suspend yourself").into());
    }
    let member = find(state, &org, user_id).await?;
    let action = if suspended { "member.suspend" } else { "member.reactivate" };
    let details = json!({ "email": member.user.user.email, "source": "api" });
    if !state
        .carrack
        .meta
        .set_member_suspended(&org.id, user_id, suspended, &ctx.audit(Some(&org.id), action, user_id, details))
        .await?
    {
        return Err(Error::not_found(format!("member {user_id}")).into());
    }
    Ok(Json(find(state, &org, user_id).await?))
}

/// Suspends a member: they keep their role and teams, but their sessions and
/// user-bound tokens in the org are revoked and they have no access until
/// reactivated.
async fn suspend(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, user_id)): Path<(String, String)>,
) -> Result<Json<Member>, ApiError> {
    set_suspended(&state, &ctx, &org, &user_id, true).await
}

/// Restores a suspended member's access. Revoked tokens stay revoked.
async fn reactivate(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, user_id)): Path<(String, String)>,
) -> Result<Json<Member>, ApiError> {
    set_suspended(&state, &ctx, &org, &user_id, false).await
}
