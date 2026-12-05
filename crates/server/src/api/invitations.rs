//! Invitations: an org administrator offers membership to an email address,
//! and the person accepts it once signed in with that verified email.
//!
//! An email is trusted for an invitation when the session came from Carrack
//! Cloud (which verifies every address it hands out) or from the inviting
//! org's own SSO connection. A session from another org's IdP is not: that
//! org's administrators control what email it asserts. Sign-ins through an
//! org's SSO also accept its pending invitation on the spot.

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get, post},
};
use carrack_core::{
    Ctx, Error,
    auth::{Credential, TokenKind},
    identity::{Invitation, Role, User},
    model::{Org, new_id},
};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org};

/// How long an invitation stays open.
const INVITATION_TTL: Duration = Duration::days(7);

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/invitations", get(list).post(create))
        .route("/api/v1/orgs/{org}/invitations/{id}", delete(remove))
        .route("/api/v1/invitations", get(mine))
        .route("/api/v1/invitations/{id}/accept", post(accept))
}

#[derive(Serialize)]
struct InvitationView {
    id: String,
    email: String,
    role: Role,
    teams: Vec<String>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    invited_by: Option<User>,
}

async fn view(state: &ApiState, invitation: Invitation) -> Result<InvitationView, ApiError> {
    let invited_by = match &invitation.invited_by {
        Some(id) => state.carrack.meta.user(id).await?,
        None => None,
    };
    Ok(InvitationView {
        id: invitation.id,
        email: invitation.email,
        role: invitation.role,
        teams: invitation.teams,
        created_at: invitation.created_at,
        expires_at: invitation.expires_at,
        invited_by,
    })
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<InvitationView>>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let mut views = Vec::new();
    for invitation in state.carrack.meta.list_invitations(&org.id).await? {
        views.push(view(&state, invitation).await?);
    }
    Ok(Json(views))
}

#[derive(Deserialize)]
struct CreateInvitation {
    email: String,
    #[serde(default = "member")]
    role: Role,
    #[serde(default)]
    teams: Vec<String>,
}

fn member() -> Role {
    Role::Member
}

/// A plausible address: one `@`, something on each side, a dot in the
/// domain, and no whitespace.
fn valid_email(email: &str) -> bool {
    match email.split_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !domain.contains('@')
                && !email.chars().any(char::is_whitespace)
        }
        None => false,
    }
}

async fn create(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<CreateInvitation>,
) -> Result<(StatusCode, Json<InvitationView>), ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let meta = &state.carrack.meta;
    let email = body.email.trim().to_ascii_lowercase();
    if !valid_email(&email) {
        return Err(Error::invalid(format!("{:?} is not an email address", body.email)).into());
    }
    for slug in &body.teams {
        if meta.team(&org.id, slug).await?.is_none() {
            return Err(Error::invalid(format!("team {slug} does not exist")).into());
        }
    }
    let now = Utc::now();
    // An expired invitation for the same address gives way to the new one.
    for stale in meta.list_invitations(&org.id).await?.into_iter().filter(|i| i.email == email && i.expires_at <= now) {
        let audit =
            ctx.audit(Some(&org.id), "invitation.delete", &stale.id, json!({ "email": email, "reason": "expired" }));
        meta.delete_invitation(&stale.id, &audit).await?;
    }
    let invitation = Invitation {
        id: new_id(),
        org_id: org.id.clone(),
        email,
        role: body.role,
        teams: body.teams,
        created_at: now,
        expires_at: now + INVITATION_TTL,
        invited_by: ctx.principal.user().map(|u| u.id.clone()),
    };
    let details = json!({ "email": invitation.email, "role": invitation.role, "teams": invitation.teams });
    meta.create_invitation(&invitation, &ctx.audit(Some(&org.id), "invitation.create", &invitation.id, details))
        .await?;
    Ok((StatusCode::CREATED, Json(view(&state, invitation).await?)))
}

async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let meta = &state.carrack.meta;
    let invitation = meta.invitation(&id).await?.filter(|i| i.org_id == org.id);
    let invitation = invitation.ok_or_else(|| Error::not_found(format!("invitation {id}")))?;
    let audit = ctx.audit(Some(&org.id), "invitation.delete", &id, json!({ "email": invitation.email }));
    meta.delete_invitation(&id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The signed-in user and their credential, for invitations to them.
fn invitee(ctx: &Ctx) -> Result<(&Credential, &User), ApiError> {
    let credential = ctx.principal.credential().expect("the Auth extractor rejects anonymous callers");
    match (&credential.token.kind, ctx.principal.user()) {
        (TokenKind::Session, Some(user)) => Ok((credential, user)),
        _ => Err(Error::forbidden("invitations are for people signed in to a session, not API tokens").into()),
    }
}

/// Whether the session's email is trustworthy for an invitation to `org_id`.
fn trusted_for(credential: &Credential, org_id: &str) -> bool {
    credential.is_server_wide() || credential.token.org_id.as_deref() == Some(org_id)
}

#[derive(Serialize)]
struct MyInvitation {
    id: String,
    org: Org,
    role: Role,
    teams: Vec<String>,
    created_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    invited_by: Option<User>,
}

/// Open invitations to the signed-in user's email.
async fn mine(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<Json<Vec<MyInvitation>>, ApiError> {
    let (credential, user) = invitee(&ctx)?;
    let meta = &state.carrack.meta;
    let now = Utc::now();
    let mut views = Vec::new();
    for invitation in meta.invitations_for_email(&user.email).await? {
        if invitation.expires_at <= now || !trusted_for(credential, &invitation.org_id) {
            continue;
        }
        let Some(org) = meta.org_by_id(&invitation.org_id).await? else { continue };
        let view = view(&state, invitation).await?;
        views.push(MyInvitation {
            id: view.id,
            org,
            role: view.role,
            teams: view.teams,
            created_at: view.created_at,
            expires_at: view.expires_at,
            invited_by: view.invited_by,
        });
    }
    Ok(Json(views))
}

#[derive(Serialize)]
struct Accepted {
    org: Org,
    role: Role,
}

async fn accept(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(id): Path<String>,
) -> Result<Json<Accepted>, ApiError> {
    let (credential, user) = invitee(&ctx)?;
    let meta = &state.carrack.meta;
    let not_found = || Error::not_found(format!("invitation {id}"));
    let invitation = meta.invitation(&id).await?.ok_or_else(not_found)?;
    if invitation.email != user.email.to_ascii_lowercase() || !trusted_for(credential, &invitation.org_id) {
        return Err(not_found().into());
    }
    let org = meta.org_by_id(&invitation.org_id).await?.ok_or_else(not_found)?;
    let details =
        json!({ "invitation_id": id, "email": user.email, "role": invitation.role, "teams": invitation.teams });
    let audit = ctx.audit(Some(&org.id), "invitation.accept", &user.id, details);
    let role = meta.accept_invitation(&id, &user.id, &audit).await?.ok_or_else(not_found)?;
    Ok(Json(Accepted { org, role }))
}
