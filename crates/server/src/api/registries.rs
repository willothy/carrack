use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use carrack_core::{
    Ctx, Error,
    auth::{Action, Grant},
    gc::Period,
    model::{Org, Registry, RegistryFormat, Upstream, Visibility, new_id, validate_slug},
};
use chrono::{TimeDelta, Utc};
use serde::Deserialize;
use serde_json::json;
use url::Url;

use super::{ApiState, auth::Auth, error::ApiError, member_org, readable_registry};

pub(super) fn routes() -> Router<ApiState> {
    Router::new()
        .route("/api/v1/orgs/{org}/registries", get(list).post(create))
        .route("/api/v1/orgs/{org}/registries/{registry}", get(show).delete(delete))
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> Result<Json<Vec<Registry>>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let registries = state.carrack.meta.list_registries(&org.id).await?;
    Ok(Json(registries.into_iter().filter(|r| ctx.principal.can(r, None, Action::Read)).collect()))
}

#[derive(Deserialize)]
struct CreateRegistry {
    slug: String,
    format: RegistryFormat,
    #[serde(default)]
    visibility: Visibility,
    description: Option<String>,
    upstream: Option<CreateUpstream>,
}

/// Makes the registry a pull-through cache of `url`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateUpstream {
    url: String,
    username: Option<String>,
    password: Option<String>,
    ttl: Option<Period>,
}

/// How long cached tags, packuments, and index files are served before they
/// are revalidated, unless the registry sets its own.
const DEFAULT_TTL: TimeDelta = TimeDelta::minutes(5);

async fn upstream(state: &ApiState, registry_id: &str, body: CreateUpstream) -> Result<Upstream, Error> {
    let url: Url =
        body.url.parse().map_err(|err| Error::invalid(format!("upstream url {:?} is not a URL: {err}", body.url)))?;
    if !matches!(url.scheme(), "http" | "https") || url.query().is_some() || url.fragment().is_some() {
        return Err(Error::invalid("the upstream url must be an http or https URL without a query or fragment"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::invalid("put upstream credentials in username and password, not in the url"));
    }
    if body.username.is_some() && body.password.is_none() {
        return Err(Error::invalid("an upstream username needs a password"));
    }
    state.carrack.outbound.check_url(url.as_str()).await.map_err(Error::invalid)?;
    let ttl = body.ttl.unwrap_or(Period(DEFAULT_TTL));
    if ttl.0 < TimeDelta::zero() {
        return Err(Error::invalid("the upstream ttl cannot be negative"));
    }
    let password = body.password.map(|password| state.carrack.upstream.seal(registry_id, &password)).transpose()?;
    Ok(Upstream { url: url.as_str().trim_end_matches('/').to_owned(), username: body.username, password, ttl })
}

async fn create(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<CreateRegistry>,
) -> Result<(StatusCode, Json<Registry>), ApiError> {
    let org = member_org(&state, &ctx, &org, true).await?;
    validate_slug("registry", &body.slug)?;
    if !state.formats.contains(&body.format) {
        return Err(Error::invalid(format!("this server does not serve {} registries yet", body.format)).into());
    }
    let id = new_id();
    let upstream = match body.upstream {
        Some(upstream) => Some(self::upstream(&state, &id, upstream).await?),
        None => None,
    };
    let registry = Registry {
        id,
        org_id: org.id.clone(),
        slug: body.slug,
        format: body.format,
        visibility: body.visibility,
        description: body.description,
        created_at: Utc::now(),
        upstream,
    };
    let audit = ctx.audit(
        Some(&org.id),
        "registry.create",
        format!("{}/{}", org.slug, registry.slug),
        json!({ "format": registry.format, "visibility": registry.visibility, "upstream": registry.upstream }),
    );
    state.carrack.meta.create_registry(&registry, &audit).await?;
    Ok((StatusCode::CREATED, Json(registry)))
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<Json<Registry>, ApiError> {
    Ok(Json(readable_registry(&state, &ctx, &org, &registry).await?.1))
}

/// Deletes a registry: its packages, versions, tags, cache entries, and
/// policies go with it, and garbage collection frees the blobs no other
/// registry uses. Grants name registries by glob, so a new registry with the
/// same name would inherit every grant that names this one exactly; those
/// are cleaned up: tokens with such a grant are revoked, teams lose the
/// grant, trust policies with one are deleted, and webhooks filtered to the
/// registry are disabled. The sweep runs before the delete, so a crash
/// midway leaves the registry and less access, never the other way round,
/// and once more after it, for grants made while it ran. Wildcard grants
/// (`*`, `js-*`) are left alone: they are meant to cover registries that do
/// not exist yet.
async fn delete(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry) = readable_registry(&state, &ctx, &org, &registry).await?;
    if !ctx.principal.is_org_admin(&org.id) {
        return Err(Error::forbidden("deleting a registry needs an org administrator token").into());
    }
    let target = format!("{}/{}", org.slug, registry.slug);
    let swept = sweep(&state, &ctx, &org, &registry.slug, &target).await?;
    let details = json!({
        "revoked_tokens": swept.tokens, "teams": swept.teams, "trust_policies": swept.trust_policies,
        "disabled_webhooks": swept.webhooks,
    });
    state
        .carrack
        .meta
        .delete_registry(&registry.id, &ctx.audit(Some(&org.id), "registry.delete", target.clone(), details))
        .await?;
    sweep(&state, &ctx, &org, &registry.slug, &target).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// What one sweep of a deleted registry's exact-name grants changed.
struct Swept {
    tokens: u32,
    teams: u32,
    trust_policies: u32,
    webhooks: u32,
}

/// Cleans up every grant that names the registry `slug` exactly (see
/// `delete`). Running it again changes only what appeared since.
async fn sweep(state: &ApiState, ctx: &Ctx, org: &Org, slug: &str, target: &str) -> Result<Swept, ApiError> {
    let meta = &state.carrack.meta;
    let names = |grants: &[Grant]| grants.iter().any(|g| g.registries == slug);
    let why = json!({ "reason": "registry.delete", "registry": target });
    let mut swept = Swept { tokens: 0, teams: 0, trust_policies: 0, webhooks: 0 };
    for token in meta.list_tokens(Some(&org.id)).await? {
        if token.revoked_at.is_none() && names(&token.grants) {
            let details = json!({ "name": token.name, "reason": "registry.delete", "registry": target });
            swept.tokens += u32::from(
                meta.revoke_token(&token.id, &ctx.audit(Some(&org.id), "token.revoke", &token.id, details)).await?,
            );
        }
    }
    for mut team in meta.list_teams(&org.id).await? {
        if names(&team.grants) {
            team.grants.retain(|g| g.registries != slug);
            team.updated_at = Utc::now();
            let audit = ctx.audit(Some(&org.id), "team.update", format!("{}/{}", org.slug, team.slug), why.clone());
            meta.update_team(&team, &audit).await?;
            swept.teams += 1;
        }
    }
    for policy in meta.list_trust_policies(&org.id).await? {
        if names(&policy.grants) {
            let details = json!({ "id": policy.id, "reason": "registry.delete", "registry": target });
            meta.delete_trust_policy(
                &policy.id,
                &ctx.audit(Some(&org.id), "trust_policy.delete", &policy.name, details),
            )
            .await?;
            swept.trust_policies += 1;
        }
    }
    for mut webhook in meta.list_webhooks(&org.id).await? {
        let filtered = webhook.filter.as_deref().and_then(|f| f.split('/').next()) == Some(slug);
        if filtered && webhook.enabled {
            webhook.enabled = false;
            webhook.disabled_reason = Some("registry_deleted".to_owned());
            meta.update_webhook(&webhook, &ctx.audit(Some(&org.id), "webhook.disable", &webhook.id, why.clone()))
                .await?;
            swept.webhooks += 1;
        }
    }
    Ok(swept)
}
