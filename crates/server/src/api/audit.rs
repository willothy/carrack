use axum::{
    Json, Router,
    extract::{Path, Query, State},
    routing::get,
};
use chrono::{DateTime, Utc};
use gantry_core::{
    Error,
    audit::{AuditEvent, AuditQuery, ChainVerification, GENESIS_HASH, verify_events},
};
use serde::Deserialize;

use super::{ApiState, auth::Auth, error::ApiError, member_org};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/audit", get(instance_events))
        .route("/api/v1/orgs/{org}/audit", get(org_events))
        .route("/api/v1/orgs/{org}/audit/verify", get(verify))
}

#[derive(Deserialize)]
struct AuditParams {
    before: Option<i64>,
    action: Option<String>,
    /// Actions starting with this, such as `token.`.
    action_prefix: Option<String>,
    /// An actor id (user, token, or workload subject) or name (email, token
    /// name, or issuer).
    actor: Option<String>,
    /// Targets starting with this, such as `acme/containers/`.
    target_prefix: Option<String>,
    /// RFC 3339 times: events at or after `since` and before `until`.
    since: Option<DateTime<Utc>>,
    until: Option<DateTime<Utc>>,
    limit: Option<usize>,
}

impl AuditParams {
    fn query(self, org_id: Option<String>) -> AuditQuery {
        let nonempty = |value: Option<String>| value.filter(|v| !v.is_empty());
        AuditQuery {
            org_id,
            before: self.before,
            action: nonempty(self.action),
            action_prefix: nonempty(self.action_prefix),
            actor: nonempty(self.actor),
            target_prefix: nonempty(self.target_prefix),
            since: self.since,
            until: self.until,
            limit: self.limit.unwrap_or(100).clamp(1, 1000),
            ..Default::default()
        }
    }
}

/// Events outside any org, such as org creation.
async fn instance_events(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Query(params): Query<AuditParams>,
) -> Result<Json<Vec<AuditEvent>>, ApiError> {
    if !ctx.principal.is_instance_admin() {
        return Err(Error::forbidden("the instance audit log needs an instance administrator token").into());
    }
    Ok(Json(state.gantry.meta.list_audit(&params.query(None)).await?))
}

async fn org_events(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Query(params): Query<AuditParams>,
) -> Result<Json<Vec<AuditEvent>>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    Ok(Json(state.gantry.meta.list_audit(&params.query(Some(org.id))).await?))
}

/// Recomputes the org's whole hash chain from the first event.
async fn verify(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<ChainVerification>, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let mut head = GENESIS_HASH.to_owned();
    let mut after = None;
    let mut events = 0;
    loop {
        let query =
            AuditQuery { org_id: Some(org.id.clone()), after, limit: 1000, ascending: true, ..Default::default() };
        let page = state.gantry.meta.list_audit(&query).await?;
        let Some(last) = page.last() else { break };
        after = Some(last.seq);
        match verify_events(&page, head) {
            Ok(next) => head = next,
            Err(seq) => {
                let verified = events + page.iter().take_while(|e| e.seq < seq).count();
                return Ok(Json(ChainVerification { events: verified, head: String::new(), broken_at: Some(seq) }));
            }
        }
        events += page.len();
    }
    Ok(Json(ChainVerification { events, head, broken_at: None }))
}
