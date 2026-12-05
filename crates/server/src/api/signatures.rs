//! A registry's signature policy (see `carrack_core::signing`) and the
//! violations recorded under it.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use carrack_core::{
    Ctx, Error,
    model::{Org, Registry, RegistryFormat, new_id},
    signing::{SignaturePolicy, SignatureVerdict, VerdictStatus},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{ApiState, auth::Auth, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    let policy = "/api/v1/orgs/{org}/registries/{registry}/signature-policy";
    Router::new()
        .route(policy, get(show).put(put).delete(delete))
        .route(&format!("{policy}/violations"), get(violations))
}

/// Resolves an OCI registry in an org the caller administers.
async fn administered_registry(
    state: &ApiState,
    ctx: &Ctx,
    org: &str,
    registry: &str,
) -> Result<(Org, Registry), ApiError> {
    let org = member_org(state, ctx, org, true).await?;
    let registry = state
        .carrack
        .meta
        .registry(&org.id, registry)
        .await?
        .ok_or_else(|| Error::not_found(format!("registry {}/{registry}", org.slug)))?;
    if registry.format != RegistryFormat::Oci {
        return Err(Error::invalid("signature policies apply to OCI registries only").into());
    }
    Ok((org, registry))
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<Json<SignaturePolicy>, ApiError> {
    let (org, registry) = administered_registry(&state, &ctx, &org, &registry).await?;
    let policy = state.carrack.meta.signature_policy(&registry.id).await?;
    Ok(Json(policy.ok_or_else(|| Error::not_found(format!("signature policy for {}/{}", org.slug, registry.slug)))?))
}

/// What the audit event records of a policy: everything but the trusted
/// root's contents.
fn summary(policy: &SignaturePolicy) -> Value {
    json!({
        "mode": policy.mode.as_str(),
        "repositories": policy.repositories,
        "keys": policy.keys.iter().map(|k| &k.name).collect::<Vec<_>>(),
        "identities": policy.identities,
        "trusted_root": policy.trusted_root.is_some(),
        "revision": policy.revision,
    })
}

async fn put(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
    Json(mut policy): Json<SignaturePolicy>,
) -> Result<Json<SignaturePolicy>, ApiError> {
    let (org, registry) = administered_registry(&state, &ctx, &org, &registry).await?;
    state.settings.signatures.validate(&policy)?;
    policy.revision = new_id();
    // Stored to the millisecond, so the answer matches what reads return.
    policy.updated_at = DateTime::from_timestamp_millis(Utc::now().timestamp_millis());
    let target = format!("{}/{}", org.slug, registry.slug);
    let audit = ctx.audit(Some(&org.id), "signature_policy.update", target, summary(&policy));
    state.carrack.meta.put_signature_policy(&registry.id, &policy, &audit).await?;
    Ok(Json(policy))
}

async fn delete(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry) = administered_registry(&state, &ctx, &org, &registry).await?;
    let target = format!("{}/{}", org.slug, registry.slug);
    let audit = ctx.audit(Some(&org.id), "signature_policy.delete", target, json!({}));
    if !state.carrack.meta.delete_signature_policy(&registry.id, &audit).await? {
        return Err(Error::not_found(format!("signature policy for {}/{}", org.slug, registry.slug)).into());
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct ViolationParams {
    limit: Option<usize>,
}

#[derive(Serialize)]
struct Violation {
    package: String,
    digest: String,
    status: VerdictStatus,
    details: Value,
    checked_at: DateTime<Utc>,
}

#[derive(Serialize)]
struct Violations {
    revision: String,
    mode: &'static str,
    violations: Vec<Violation>,
}

/// Manifests checked under the current policy revision that have no trusted
/// signature: what enforcing would refuse, or (enforcing) has refused.
async fn violations(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
    Query(params): Query<ViolationParams>,
) -> Result<Json<Violations>, ApiError> {
    let (org, registry) = administered_registry(&state, &ctx, &org, &registry).await?;
    let policy = state
        .carrack
        .meta
        .signature_policy(&registry.id)
        .await?
        .ok_or_else(|| Error::not_found(format!("signature policy for {}/{}", org.slug, registry.slug)))?;
    let limit = params.limit.unwrap_or(100).clamp(1, 1000);
    let found = state.carrack.meta.signature_violations(&registry.id, &policy.revision, limit).await?;
    let violations = found
        .into_iter()
        .map(|(package, v)| Violation {
            package,
            digest: v.digest.to_string(),
            status: v.status,
            details: v.details,
            checked_at: v.checked_at,
        })
        .collect();
    Ok(Json(Violations { revision: policy.revision, mode: policy.mode.as_str(), violations }))
}

/// How a version fares under its registry's signature policy, as listings
/// show it.
#[derive(Serialize)]
pub(super) struct SignatureState {
    status: VerdictStatus,
    /// Whether the policy would refuse it (it is served anyway in audit mode).
    violating: bool,
    mode: &'static str,
    details: Value,
    checked_at: DateTime<Utc>,
}

impl SignatureState {
    pub(super) fn new(policy: &SignaturePolicy, verdict: SignatureVerdict) -> Self {
        Self {
            violating: !verdict.status.allowed(),
            status: verdict.status,
            mode: policy.mode.as_str(),
            details: verdict.details,
            checked_at: verdict.checked_at,
        }
    }
}
