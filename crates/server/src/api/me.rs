//! `GET /api/v1/me`: who the caller is and which orgs they belong to.

use axum::{Json, Router, extract::State, routing::get};
use carrack_core::{Error, auth::TokenKind, identity::Role, model::Org, security::SecurityBlock};
use serde::Serialize;
use serde_json::{Value, json};

use super::{ApiState, auth::Auth, avatars, error::ApiError};

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/me", get(me))
}

#[derive(Serialize)]
struct MembershipView {
    org: Org,
    role: Role,
    /// The org enforces SSO and this session did not sign in through it, so
    /// it cannot act there.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    sso_required: bool,
    /// The org's sign-in rules keep this session out, and why.
    #[serde(skip_serializing_if = "Option::is_none")]
    blocked: Option<SecurityBlock>,
    /// Set while the member is suspended in the org: they have no access there.
    suspended_at: Option<chrono::DateTime<chrono::Utc>>,
}

/// Sessions describe the user, every org they belong to, and the org the
/// session acts in. Tokens describe themselves, their owner if they are
/// bound to one, and the org they act in.
async fn me(State(state): State<ApiState>, Auth(ctx): Auth) -> Result<Json<Value>, ApiError> {
    let token = ctx.principal.token().expect("the Auth extractor rejects anonymous callers");
    let meta = &state.carrack.meta;
    if token.kind == TokenKind::Session {
        let user = ctx.principal.user().ok_or(Error::Unauthenticated)?;
        let mut memberships = Vec::new();
        let mut sign_in = None;
        for membership in meta.user_memberships(&user.id).await? {
            if let Some(org) = meta.org_by_id(&membership.org_id).await? {
                let sso_required = state.carrack.sso_blocks(&org.id, token, user, &mut sign_in).await?;
                let blocked = state.carrack.org_security_blocks(&org.id, token, &mut sign_in).await?;
                memberships.push(MembershipView {
                    org,
                    role: membership.role,
                    sso_required,
                    blocked,
                    suspended_at: membership.suspended_at,
                });
            }
        }
        let org = match &token.org_id {
            Some(id) => meta.org_by_id(id).await?,
            None => None,
        };
        let user = avatars::views(&state, vec![user.clone()]).await?.remove(0);
        return Ok(Json(json!({
            "kind": "user",
            "user": user,
            "memberships": memberships,
            "session": { "org": org, "expires_at": token.expires_at },
            "instance_admin": token.instance_admin,
        })));
    }
    let orgs = match &token.org_id {
        _ if token.instance_admin => meta.list_orgs().await?,
        Some(id) if ctx.principal.is_member(id) => meta.org_by_id(id).await?.into_iter().collect(),
        _ => Vec::new(),
    };
    let memberships: Vec<MembershipView> = orgs
        .into_iter()
        .map(|org| {
            let role = if ctx.principal.is_org_admin(&org.id) { Role::Admin } else { Role::Member };
            MembershipView { org, role, sso_required: false, blocked: None, suspended_at: None }
        })
        .collect();
    Ok(Json(json!({ "kind": "token", "token": token, "user": ctx.principal.user(), "memberships": memberships })))
}
