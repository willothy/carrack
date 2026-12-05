//! `/api/v1/orgs/{org}/security`: how people must have signed in to Carrack
//! Cloud to act in the org (require two-factor authentication, allowed
//! sign-in methods), on servers in cloud mode. See `Carrack::security_blocks`
//! for how sessions are held to it.

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::get,
};
use carrack_core::{Error, security::OrgSecurity};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org};

/// Sign-in methods an org may allow.
pub(crate) const METHODS: &[&str] = &["github", "google", "email", "sso"];

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/orgs/{org}/security", get(show).put(put))
}

#[derive(Serialize)]
struct SecurityView {
    require_two_factor: bool,
    allowed_methods: Option<Vec<String>>,
    updated_at: Option<DateTime<Utc>>,
    updated_by: Option<String>,
}

fn view(security: Option<OrgSecurity>) -> SecurityView {
    match security {
        Some(s) => SecurityView {
            require_two_factor: s.require_two_factor,
            allowed_methods: s.allowed_methods,
            updated_at: Some(s.updated_at),
            updated_by: s.updated_by,
        },
        None => SecurityView { require_two_factor: false, allowed_methods: None, updated_at: None, updated_by: None },
    }
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<SecurityView>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    Ok(Json(view(state.carrack.meta.org_security(&org.id).await?)))
}

#[derive(Deserialize)]
struct PutSecurity {
    require_two_factor: bool,
    /// `None` allows every method.
    allowed_methods: Option<Vec<String>>,
}

async fn put(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<PutSecurity>,
) -> Result<Json<SecurityView>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    if state.settings.cloud.is_none() {
        return Err(Error::invalid(
            "sign-in rules apply to Carrack Cloud sign-ins; on a self-hosted server, set them in the org's identity provider",
        )
        .into());
    }
    let allowed_methods = match body.allowed_methods {
        None => None,
        Some(methods) => {
            let mut methods: Vec<String> = methods.iter().map(|m| m.trim().to_ascii_lowercase()).collect();
            methods.sort();
            methods.dedup();
            if let Some(unknown) = methods.iter().find(|m| !METHODS.contains(&m.as_str())) {
                return Err(
                    Error::invalid(format!("unknown sign-in method {unknown:?}; use {}", METHODS.join(", "))).into()
                );
            }
            if methods.is_empty() {
                return Err(Error::invalid("allow at least one sign-in method").into());
            }
            Some(methods)
        }
    };
    let security = OrgSecurity {
        org_id: org.id.clone(),
        require_two_factor: body.require_two_factor,
        allowed_methods,
        updated_at: Utc::now(),
        updated_by: ctx.principal.user().map(|u| u.id.clone()).or_else(|| ctx.actor_id()),
    };
    // Rules that would keep out the session saving them are refused: an
    // administrator cannot lock themselves out by accident.
    if let Some(token) = ctx.principal.token()
        && state.carrack.security_blocks(&security, token, &mut None).await?.is_some()
    {
        return Err(Error::invalid(
            "these rules would keep you out: allow the way you signed in, or sign in an allowed way first",
        )
        .into());
    }
    let details = json!({
        "require_two_factor": security.require_two_factor,
        "allowed_methods": security.allowed_methods,
    });
    let audit = ctx.audit(Some(&org.id), "org.security.update", &org.slug, details);
    state.carrack.meta.put_org_security(&security, &audit).await?;
    Ok(Json(view(Some(security))))
}
