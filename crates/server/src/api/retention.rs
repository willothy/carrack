//! A registry's retention policy, and running it on demand.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::{get, post},
};
use carrack_core::{
    Ctx, Error,
    gc::{self, GcReport, GcTrigger, RetentionPolicy, RetentionPreview, RunRequest, Scope},
    model::{Org, Registry},
};
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, gc::RunParams, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/registries/{registry}/retention", get(show).put(put))
        .route("/api/v1/orgs/{org}/registries/{registry}/retention/run", post(run))
        .route("/api/v1/orgs/{org}/registries/{registry}/retention/preview", post(preview))
}

/// Resolves a registry in an org the caller administers.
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
    Ok((org, registry))
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<Json<RetentionPolicy>, ApiError> {
    let (org, registry) = administered_registry(&state, &ctx, &org, &registry).await?;
    let policy = state.carrack.meta.retention_policy(&registry.id).await?;
    Ok(Json(policy.ok_or_else(|| Error::not_found(format!("retention policy for {}/{}", org.slug, registry.slug)))?))
}

async fn put(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
    Json(policy): Json<RetentionPolicy>,
) -> Result<Json<RetentionPolicy>, ApiError> {
    let (org, registry) = administered_registry(&state, &ctx, &org, &registry).await?;
    policy.validate(registry.format)?;
    let audit = ctx.audit(Some(&org.id), "retention.update", format!("{}/{}", org.slug, registry.slug), json!(policy));
    state.carrack.meta.put_retention_policy(&registry.id, &policy, &audit).await?;
    Ok(Json(policy))
}

/// Applies the registry's policy now, enabled or not. Blobs the deleted
/// versions leave unreferenced are freed by the next garbage collection.
async fn run(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
    Query(params): Query<RunParams>,
) -> Result<Json<GcReport>, ApiError> {
    let (org, registry) = administered_registry(&state, &ctx, &org, &registry).await?;
    let request = RunRequest {
        scope: Scope::Registry(org, Box::new(registry)),
        trigger: GcTrigger::Api,
        requested_by: ctx.actor_id(),
        dry_run: params.dry_run,
    };
    Ok(Json(state.collector.run(request).await?))
}

/// What a policy, saved or not, would delete now. Reads only: nothing is
/// deleted, recorded, or audited, and no lease is taken.
async fn preview(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
    Json(policy): Json<RetentionPolicy>,
) -> Result<Json<RetentionPreview>, ApiError> {
    let (_, registry) = administered_registry(&state, &ctx, &org, &registry).await?;
    policy.validate(registry.format)?;
    Ok(Json(gc::preview(&state.carrack, &registry, &policy, 500).await?))
}
