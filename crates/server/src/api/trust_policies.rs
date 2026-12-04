//! Trust policies for trusted publishing: which CI workloads may exchange
//! their OIDC token for a short-lived Gantry token, and with which grants.

use std::collections::BTreeMap;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use chrono::Utc;
use gantry_core::{Error, auth::Grant, identity::TrustPolicy, model::new_id};
use serde::Deserialize;
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org, validate_grants, validate_issuer};

const DEFAULT_TTL_SECONDS: i64 = 900;
const MAX_TTL_SECONDS: i64 = 3600;

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/trust-policies", get(list).post(create))
        .route("/api/v1/orgs/{org}/trust-policies/{policy}", delete(remove))
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<TrustPolicy>>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    Ok(Json(state.gantry.meta.list_trust_policies(&org.id).await?))
}

#[derive(Deserialize)]
struct CreatePolicy {
    name: String,
    issuer: String,
    audience: Option<String>,
    claims: BTreeMap<String, String>,
    grants: Vec<Grant>,
    ttl_seconds: Option<i64>,
}

async fn create(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<CreatePolicy>,
) -> Result<(StatusCode, Json<TrustPolicy>), ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    if body.name.trim().is_empty() {
        return Err(Error::invalid("name is required").into());
    }
    validate_issuer(&body.issuer)?;
    // Without a claim that narrows things down, any workload of the issuer
    // (any GitHub repository, say) could publish.
    if !body.claims.values().any(|pattern| pattern.chars().any(|c| c != '*')) {
        return Err(Error::invalid("claims must restrict at least one claim to something narrower than *").into());
    }
    if body.grants.is_empty() {
        return Err(Error::invalid("a trust policy needs at least one grant").into());
    }
    validate_grants(&body.grants)?;
    let ttl_seconds = body.ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    if !(60..=MAX_TTL_SECONDS).contains(&ttl_seconds) {
        return Err(Error::invalid(format!("ttl_seconds must be between 60 and {MAX_TTL_SECONDS}")).into());
    }
    let policy = TrustPolicy {
        id: new_id(),
        org_id: org.id.clone(),
        name: body.name,
        issuer: body.issuer,
        audience: body.audience.filter(|a| !a.is_empty()),
        claims: body.claims,
        grants: body.grants,
        ttl_seconds,
        created_at: Utc::now(),
        created_by: ctx.actor_id(),
    };
    let details = json!({
        "id": policy.id,
        "issuer": policy.issuer,
        "audience": policy.audience,
        "claims": policy.claims,
        "grants": policy.grants,
        "ttl_seconds": policy.ttl_seconds,
    });
    let audit = ctx.audit(Some(&org.id), "trust_policy.create", &policy.name, details);
    state.gantry.meta.create_trust_policy(&policy, &audit).await?;
    Ok((StatusCode::CREATED, Json(policy)))
}

async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let policy = state
        .gantry
        .meta
        .trust_policy(&org.id, &id)
        .await?
        .ok_or_else(|| Error::not_found(format!("trust policy {id}")))?;
    let audit = ctx.audit(Some(&org.id), "trust_policy.delete", &policy.name, json!({ "id": policy.id }));
    state.gantry.meta.delete_trust_policy(&policy.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}
