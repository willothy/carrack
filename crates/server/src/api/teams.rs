//! Teams: groups of members that share grants, optionally synced from an
//! IdP group at every sign-in.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{get, put},
};
use carrack_core::{
    Error,
    auth::Grant,
    identity::{Team, TeamMember, TeamSource},
    model::{new_id, validate_slug},
};
use chrono::Utc;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;

use super::{
    ApiState,
    auth::Auth,
    avatars::{self, UserView},
    error::ApiError,
    member_org, validate_grants,
};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/teams", get(list).post(create))
        .route("/api/v1/orgs/{org}/teams/{team}", get(show).patch(update).delete(remove))
        .route("/api/v1/orgs/{org}/teams/{team}/members/{user}", put(add_member).delete(remove_member))
}

#[derive(Serialize)]
struct TeamView {
    #[serde(flatten)]
    team: Team,
    members: Vec<TeamMemberView>,
}

/// A user, plus how they joined the team.
#[derive(Serialize)]
struct TeamMemberView {
    #[serde(flatten)]
    user: UserView,
    source: TeamSource,
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<Team>>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    Ok(Json(state.carrack.meta.list_teams(&org.id).await?))
}

#[derive(Deserialize)]
struct CreateTeam {
    slug: String,
    name: Option<String>,
    idp_group: Option<String>,
    #[serde(default)]
    grants: Vec<Grant>,
}

fn idp_group(group: Option<String>) -> Option<String> {
    group.map(|g| g.trim().to_owned()).filter(|g| !g.is_empty())
}

async fn create(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<CreateTeam>,
) -> Result<(StatusCode, Json<Team>), ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    validate_slug("team", &body.slug)?;
    validate_grants(&body.grants)?;
    let now = Utc::now();
    let team = Team {
        id: new_id(),
        org_id: org.id.clone(),
        name: body.name.unwrap_or_else(|| body.slug.clone()),
        slug: body.slug,
        idp_group: idp_group(body.idp_group),
        grants: body.grants,
        created_at: now,
        updated_at: now,
    };
    let details = json!({ "name": team.name, "idp_group": team.idp_group, "grants": team.grants });
    let audit = ctx.audit(Some(&org.id), "team.create", format!("{}/{}", org.slug, team.slug), details);
    state.carrack.meta.create_team(&team, &audit).await?;
    Ok((StatusCode::CREATED, Json(team)))
}

async fn find(state: &ApiState, org_id: &str, slug: &str) -> Result<Team, ApiError> {
    Ok(state.carrack.meta.team(org_id, slug).await?.ok_or_else(|| Error::not_found(format!("team {slug}")))?)
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, team)): Path<(String, String)>,
) -> Result<Json<TeamView>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let team = find(&state, &org.id, &team).await?;
    let members = state.carrack.meta.team_members(&team.id).await?;
    let seeds = avatars::seeds(&state, members.iter().map(|m| m.user.id.clone()).collect()).await?;
    let members = members
        .into_iter()
        .map(|m: TeamMember| TeamMemberView { user: avatars::view(m.user, &seeds), source: m.source })
        .collect();
    Ok(Json(TeamView { team, members }))
}

/// Distinguishes `"idp_group": null` (clear it) from a missing field (keep it).
fn present<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
struct UpdateTeam {
    name: Option<String>,
    #[serde(default, deserialize_with = "present")]
    idp_group: Option<Option<String>>,
    grants: Option<Vec<Grant>>,
}

async fn update(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, team)): Path<(String, String)>,
    Json(body): Json<UpdateTeam>,
) -> Result<Json<Team>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let mut team = find(&state, &org.id, &team).await?;
    if let Some(name) = body.name {
        team.name = name;
    }
    if let Some(group) = body.idp_group {
        team.idp_group = idp_group(group);
    }
    if let Some(grants) = body.grants {
        validate_grants(&grants)?;
        team.grants = grants;
    }
    team.updated_at = Utc::now();
    let details = json!({ "name": team.name, "idp_group": team.idp_group, "grants": team.grants });
    let audit = ctx.audit(Some(&org.id), "team.update", format!("{}/{}", org.slug, team.slug), details);
    state.carrack.meta.update_team(&team, &audit).await?;
    Ok(Json(team))
}

async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, team)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let team = find(&state, &org.id, &team).await?;
    let audit = ctx.audit(Some(&org.id), "team.delete", format!("{}/{}", org.slug, team.slug), json!({}));
    state.carrack.meta.delete_team(&team.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// Adds an org member to a team by hand. Sign-ins never remove manual members.
async fn add_member(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, team, user_id)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let team = find(&state, &org.id, &team).await?;
    if state.carrack.meta.membership(&org.id, &user_id).await?.is_none() {
        return Err(Error::invalid(format!("user {user_id} is not a member of {}", org.slug)).into());
    }
    let target = format!("{}/{}", org.slug, team.slug);
    let audit = ctx.audit(
        Some(&org.id),
        "team.member.add",
        target,
        json!({ "user_id": user_id, "source": TeamSource::Manual }),
    );
    state.carrack.meta.add_team_member(&team.id, &user_id, TeamSource::Manual, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_member(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, team, user_id)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let team = find(&state, &org.id, &team).await?;
    let target = format!("{}/{}", org.slug, team.slug);
    let audit = ctx.audit(Some(&org.id), "team.member.remove", target, json!({ "user_id": user_id }));
    if !state.carrack.meta.remove_team_member(&team.id, &user_id, &audit).await? {
        return Err(Error::not_found(format!("team member {user_id}")).into());
    }
    Ok(StatusCode::NO_CONTENT)
}
