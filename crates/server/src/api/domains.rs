//! Auto-join domains: people whose verified email is at one of the org's
//! domains join it with the domain's role when they sign in. In cloud mode
//! that is any sign-in through Carrack Cloud; with per-org SSO, a sign-in
//! through this org's connection (the domain's role replaces the default).

use axum::{
    Json, Router,
    extract::{Path, State},
    routing::get,
};
use carrack_core::{Error, identity::AutoJoinDomain};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/orgs/{org}/domains", get(show).put(put))
}

#[derive(Serialize, Deserialize)]
struct Domains {
    domains: Vec<AutoJoinDomain>,
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Domains>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    Ok(Json(Domains { domains: state.carrack.meta.org_domains(&org.id).await? }))
}

/// A DNS name of at least two labels of letters, digits, and inner hyphens.
pub(super) fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').count() >= 2
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Replaces the list.
async fn put(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<Domains>,
) -> Result<Json<Domains>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let mut domains: Vec<AutoJoinDomain> = Vec::new();
    for entry in body.domains {
        let domain = entry.domain.trim().trim_start_matches('@').to_ascii_lowercase();
        if !valid_domain(&domain) {
            return Err(Error::invalid(format!("{:?} is not a domain name", entry.domain)).into());
        }
        if domains.iter().any(|d| d.domain == domain) {
            return Err(Error::invalid(format!("{domain} is listed twice")).into());
        }
        domains.push(AutoJoinDomain { domain, role: entry.role });
    }
    domains.sort_by(|a, b| a.domain.cmp(&b.domain));
    let audit = ctx.audit(Some(&org.id), "domains.update", &org.slug, json!({ "domains": domains }));
    state.carrack.meta.put_org_domains(&org.id, &domains, &audit).await?;
    Ok(Json(Domains { domains }))
}
