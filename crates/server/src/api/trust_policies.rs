//! Trust policies for trusted publishing: which CI workloads may exchange
//! their OIDC token for a short-lived Carrack token, and with which grants.

use std::collections::BTreeMap;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::{delete, get},
};
use carrack_core::{Error, auth::Grant, identity::TrustPolicy, model::new_id};
use chrono::Utc;
use serde::Deserialize;
use serde_json::json;

use super::{ApiState, auth::Auth, error::ApiError, member_org, validate_grants, validate_issuer};

const GITHUB_ACTIONS: &str = "https://token.actions.githubusercontent.com";
const GITLAB: &str = "https://gitlab.com";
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
    Ok(Json(state.carrack.meta.list_trust_policies(&org.id).await?))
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
    validate_issuer(&state, &body.issuer).await?;
    pins_workload(&body.issuer, &body.claims).map_err(Error::invalid)?;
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
    state.carrack.meta.create_trust_policy(&policy, &audit).await?;
    Ok((StatusCode::CREATED, Json(policy)))
}

/// Whether the part of `pattern` after `prefix` and before the first `/` is
/// literal: the owner of a repository, the top-level namespace of a project.
fn literal_owner(pattern: &str, prefix: &str) -> bool {
    pattern
        .strip_prefix(prefix)
        .and_then(|rest| rest.split('/').next())
        .is_some_and(|owner| !owner.is_empty() && !owner.contains('*'))
}

/// A policy must pin whose workloads it trusts. Matching only a branch, or an
/// owner wildcard like `*/*`, would let every repository on a shared CI
/// provider publish.
fn pins_workload(issuer: &str, claims: &BTreeMap<String, String>) -> Result<(), &'static str> {
    let pinned_by = |rules: &[(&str, &str)]| {
        rules.iter().any(|(claim, prefix)| claims.get(*claim).is_some_and(|pattern| literal_owner(pattern, prefix)))
    };
    if issuer == GITHUB_ACTIONS || issuer.strip_prefix(GITHUB_ACTIONS).is_some_and(|rest| rest.starts_with('/')) {
        let rules = [
            ("repository_owner_id", ""),
            ("repository_id", ""),
            ("repository_owner", ""),
            ("repository", ""),
            ("job_workflow_ref", ""),
            ("sub", "repo:"),
        ];
        return pinned_by(&rules).then_some(()).ok_or(
            "a GitHub Actions trust policy must pin the repository owner: set repository_owner_id or \
             repository_id (preferred, since names can be re-registered after a rename), or repository_owner, \
             repository, job_workflow_ref, or sub (repo:<owner>/...) with a literal owner",
        );
    }
    if issuer == GITLAB {
        let rules = [
            ("namespace_id", ""),
            ("project_id", ""),
            ("namespace_path", ""),
            ("project_path", ""),
            ("sub", "project_path:"),
        ];
        return pinned_by(&rules).then_some(()).ok_or(
            "a GitLab trust policy must pin the top-level namespace: set namespace_id or project_id (preferred, \
             since paths can be re-registered after a rename), or namespace_path, project_path, or sub \
             (project_path:<namespace>/...) with a literal top-level namespace",
        );
    }
    let literal_sub = claims.get("sub").is_some_and(|pattern| pattern.split('*').any(|part| !part.is_empty()));
    literal_sub
        .then_some(())
        .ok_or("a trust policy must pin the workload's sub claim with a pattern that has literal text")
}

async fn remove(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    let policy = state
        .carrack
        .meta
        .trust_policy(&org.id, &id)
        .await?
        .ok_or_else(|| Error::not_found(format!("trust policy {id}")))?;
    let audit = ctx.audit(Some(&org.id), "trust_policy.delete", &policy.name, json!({ "id": policy.id }));
    state.carrack.meta.delete_trust_policy(&policy.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(issuer: &str, claims: &[(&str, &str)]) -> bool {
        pins_workload(issuer, &claims.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()).is_ok()
    }

    #[test]
    fn github_policies_pin_the_owner() {
        for refused in [
            &[("ref", "refs/heads/main")][..],
            &[("repository", "*/*"), ("ref", "refs/heads/main")],
            &[("repository", "ac*/widgets")],
            &[("repository_owner", "*")],
            &[("repository_id", "*")],
            &[("sub", "repo:*")],
            &[("sub", "repo:*/widgets:ref:refs/heads/main")],
            &[("sub", "acme/widgets")],
            &[("job_workflow_ref", "*/workflows/.github/workflows/release.yml@*")],
        ] {
            assert!(!check(GITHUB_ACTIONS, refused), "{refused:?}");
        }
        for accepted in [
            &[("repository_owner_id", "123456")][..],
            &[("repository_id", "987"), ("ref", "refs/heads/main")],
            &[("repository_owner", "acme")],
            &[("repository", "acme/*")],
            &[("repository", "acme/widgets"), ("ref", "refs/heads/main")],
            &[("sub", "repo:acme/widgets:ref:refs/heads/main")],
            &[("sub", "repo:acme/*")],
            &[("job_workflow_ref", "acme/workflows/.github/workflows/release.yml@*")],
        ] {
            assert!(check(GITHUB_ACTIONS, accepted), "{accepted:?}");
        }
        let enterprise = format!("{GITHUB_ACTIONS}/acme-enterprise");
        assert!(!check(&enterprise, &[("ref", "refs/heads/main")]));
        assert!(check(&enterprise, &[("repository", "acme/widgets")]));
    }

    #[test]
    fn gitlab_policies_pin_the_namespace() {
        for refused in [&[("ref", "main")][..], &[("project_path", "*/widgets")], &[("sub", "project_path:*")]] {
            assert!(!check(GITLAB, refused), "{refused:?}");
        }
        for accepted in [
            &[("namespace_id", "42")][..],
            &[("project_id", "7")],
            &[("namespace_path", "acme")],
            &[("project_path", "acme/*")],
            &[("sub", "project_path:acme/widgets:ref_type:branch:ref:main")],
        ] {
            assert!(check(GITLAB, accepted), "{accepted:?}");
        }
    }

    #[test]
    fn other_issuers_pin_the_subject() {
        let issuer = "https://ci.example.com";
        assert!(!check(issuer, &[("repository", "acme/widgets")]));
        assert!(!check(issuer, &[("sub", "*")]));
        assert!(!check(issuer, &[("sub", "**")]));
        assert!(check(issuer, &[("sub", "pipeline:acme/*")]));
    }
}
