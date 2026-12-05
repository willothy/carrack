//! SSO enforcement: with it on, people whose email is at one of the org's
//! verified domains reach the org only through its SSO, and their sessions
//! signed in any other way stop working in it (see
//! `Gantry::sso_blocks`). Opt-in per org, and audited.

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::get,
};
use chrono::Utc;
use gantry_core::{Error, identity::SsoPolicy, model::Org};
use serde::Deserialize;
use serde_json::{Value, json};

use super::{ApiState, auth::Auth, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/orgs/{org}/sso/enforcement", get(show).put(put))
}

/// The policy with what it applies to: the verified domains, and the SSO
/// that satisfies it (the org's connection, or Gantry Cloud in cloud mode).
async fn describe(state: &ApiState, org: &Org, policy: Option<SsoPolicy>) -> Result<Value, ApiError> {
    let meta = &state.gantry.meta;
    let domains: Vec<String> = meta
        .verified_domains(&org.id)
        .await?
        .into_iter()
        .filter(|d| d.verified_at.is_some())
        .map(|d| d.domain)
        .collect();
    let provider = if state.settings.cloud.is_some() {
        Some("gantry-cloud")
    } else if meta.sso_connection(&org.id).await?.is_some() {
        Some("oidc")
    } else if meta.saml_connection(&org.id).await?.is_some() {
        Some("saml")
    } else {
        None
    };
    Ok(json!({
        "enforced": policy.as_ref().is_some_and(|p| p.enforced),
        "updated_at": policy.as_ref().map(|p| p.updated_at),
        "updated_by": policy.and_then(|p| p.updated_by),
        "domains": domains,
        "provider": provider,
    }))
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let policy = state.gantry.meta.sso_policy(&org.id).await?;
    Ok(Json(describe(&state, &org, policy).await?))
}

#[derive(Deserialize)]
struct PutEnforcement {
    enforced: bool,
}

/// Turning enforcement on needs a verified domain and, on a server without
/// cloud mode, an SSO connection. It is refused to an administrator whose
/// own session it would shut out, so nobody locks themselves out by
/// accident.
async fn put(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<PutEnforcement>,
) -> Result<Json<Value>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let current = describe(&state, &org, None).await?;
    if body.enforced {
        if current["domains"].as_array().is_none_or(Vec::is_empty) {
            return Err(Error::invalid("enforcing SSO needs a verified domain").into());
        }
        if current["provider"].is_null() {
            return Err(Error::invalid("enforcing SSO needs an SSO connection").into());
        }
        if let (Some(token), Some(user)) = (ctx.principal.token(), ctx.principal.user())
            && token.kind == gantry_core::auth::TokenKind::Session
            && state.gantry.sso_required(&org.id, token, user, &mut None).await?
        {
            return Err(Error::conflict(
                "your session did not sign in through SSO, so enforcing it would lock you out; sign in through SSO first",
            )
            .into());
        }
    }
    let policy = SsoPolicy {
        org_id: org.id.clone(),
        enforced: body.enforced,
        updated_at: Utc::now(),
        updated_by: ctx.principal.user().map(|u| u.email.clone()),
    };
    let details = json!({ "enforced": body.enforced, "domains": current["domains"], "provider": current["provider"] });
    let audit = ctx.audit(Some(&org.id), "sso.enforcement.update", &org.slug, details);
    state.gantry.meta.put_sso_policy(&policy, &audit).await?;
    Ok(Json(describe(&state, &org, Some(policy)).await?))
}
