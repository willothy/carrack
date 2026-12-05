//! Instance-wide garbage collection: running it and its history.

use axum::{
    Json, Router,
    extract::{Query, State},
    routing::{get, post},
};
use carrack_core::{
    Ctx, Error,
    gc::{GcReport, GcRun, GcTrigger, RunRequest, Scope},
};
use serde::Deserialize;

use super::{ApiState, auth::Auth, error::ApiError};

pub(super) fn routes() -> Router<ApiState> {
    Router::new().route("/api/v1/gc", post(run)).route("/api/v1/gc/runs", get(runs))
}

#[derive(Deserialize)]
pub(super) struct RunParams {
    #[serde(default)]
    pub dry_run: bool,
}

fn instance_admin(ctx: &Ctx) -> Result<(), ApiError> {
    if !ctx.principal.is_instance_admin() {
        return Err(Error::forbidden("garbage collection needs an instance administrator token").into());
    }
    Ok(())
}

/// Runs retention for every registry with an enabled policy, then sweeps
/// uploads, unreferenced blobs, and orphaned objects. 409 while another run
/// holds the lease.
async fn run(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Query(params): Query<RunParams>,
) -> Result<Json<GcReport>, ApiError> {
    instance_admin(&ctx)?;
    let request = RunRequest {
        scope: Scope::Instance,
        trigger: GcTrigger::Api,
        requested_by: ctx.actor_id(),
        dry_run: params.dry_run,
    };
    Ok(Json(state.collector.run(request).await?))
}

#[derive(Deserialize)]
struct RunsParams {
    before: Option<String>,
    limit: Option<usize>,
}

/// Garbage collection and retention runs, newest first.
async fn runs(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Query(params): Query<RunsParams>,
) -> Result<Json<Vec<GcRun>>, ApiError> {
    instance_admin(&ctx)?;
    let limit = params.limit.unwrap_or(50).clamp(1, 500);
    Ok(Json(state.carrack.meta.list_gc_runs(params.before.as_deref(), limit).await?))
}
