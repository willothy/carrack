//! `npm audit`: the bulk advisories endpoint npm asks first, and the quick
//! audit it falls back to. A pull-through cache passes both to its upstream,
//! which knows the advisories of the packages it serves. A hosted registry
//! has no advisory database, so it answers that nothing is vulnerable, which
//! keeps `npm audit` and `npm install` quiet instead of failing.

use axum::{
    Json,
    body::{Body, to_bytes},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use carrack_core::auth::Action;
use serde_json::json;

use crate::{Handler, NpmError, Result};

/// npm sends a lockfile's worth of packages, gzipped.
const BODY_LIMIT: usize = 64 * 1024 * 1024;

pub const ADVISORIES: &str = "-/npm/v1/security/advisories/bulk";
pub const QUICK_AUDIT: &str = "-/npm/v1/security/audits/quick";

impl Handler<'_> {
    /// `path` is the endpoint, [`ADVISORIES`] or [`QUICK_AUDIT`].
    pub(crate) async fn audit_packages(&self, path: &str, body: Body) -> Result<Response> {
        self.require_registry(Action::Read)?;
        let body = to_bytes(body, BODY_LIMIT)
            .await
            .map_err(|_| NpmError::new(StatusCode::PAYLOAD_TOO_LARGE, "audit request exceeds 64 MiB"))?;
        if self.registry.upstream.is_some() {
            return self.proxy_audit(path, body).await;
        }
        if path == ADVISORIES {
            return Ok(Json(json!({})).into_response());
        }
        Ok(Json(json!({
            "actions": [],
            "advisories": {},
            "muted": [],
            "metadata": {
                "vulnerabilities": { "info": 0, "low": 0, "moderate": 0, "high": 0, "critical": 0 },
                "dependencies": 0,
                "devDependencies": 0,
                "optionalDependencies": 0,
                "totalDependencies": 0,
            },
        }))
        .into_response())
    }
}
