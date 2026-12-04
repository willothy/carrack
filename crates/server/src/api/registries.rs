use axum::{
    Json, Router,
    extract::{Path, State},
    http::StatusCode,
    routing::get,
};
use chrono::{TimeDelta, Utc};
use gantry_core::{
    Error,
    auth::Action,
    gc::Period,
    model::{Registry, RegistryFormat, Upstream, Visibility, new_id, validate_slug},
};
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
    let registries = state.gantry.meta.list_registries(&org.id).await?;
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
    state.gantry.outbound.check_url(url.as_str()).await.map_err(Error::invalid)?;
    let ttl = body.ttl.unwrap_or(Period(DEFAULT_TTL));
    if ttl.0 < TimeDelta::zero() {
        return Err(Error::invalid("the upstream ttl cannot be negative"));
    }
    let password = body.password.map(|password| state.gantry.upstream.seal(registry_id, &password)).transpose()?;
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
    state.gantry.meta.create_registry(&registry, &audit).await?;
    Ok((StatusCode::CREATED, Json(registry)))
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<Json<Registry>, ApiError> {
    Ok(Json(readable_registry(&state, &ctx, &org, &registry).await?.1))
}

async fn delete(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry) = readable_registry(&state, &ctx, &org, &registry).await?;
    if !ctx.principal.is_org_admin(&org.id) {
        return Err(Error::forbidden("deleting a registry needs an org administrator token").into());
    }
    let audit = ctx.audit(Some(&org.id), "registry.delete", format!("{}/{}", org.slug, registry.slug), json!({}));
    state.gantry.meta.delete_registry(&registry.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}
