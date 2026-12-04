//! Packages, their versions, and their tags.

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use gantry_core::{
    Error,
    auth::Action,
    model::{Package, Tag, Version},
};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{ApiState, auth::Auth, authorized_package, error::ApiError, readable_registry};

pub(super) fn routes() -> Router<ApiState> {
    let package = "/api/v1/orgs/{org}/registries/{registry}/packages/{package}";
    Router::new()
        .route("/api/v1/orgs/{org}/registries/{registry}/packages", get(list))
        .route(package, get(show).delete(delete))
        .route(&format!("{package}/versions"), get(list_versions))
        .route(&format!("{package}/versions/{{version}}"), get(show_version).delete(delete_version))
        .route(&format!("{package}/tags"), get(list_tags))
}

#[derive(Deserialize)]
struct Page {
    after: Option<String>,
    limit: Option<usize>,
}

#[derive(Serialize)]
struct PackagePage {
    packages: Vec<Package>,
    next: Option<String>,
}

async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> Result<Json<PackagePage>, ApiError> {
    let (_, registry) = readable_registry(&state, &ctx, &org, &registry).await?;
    let limit = page.limit.unwrap_or(100).clamp(1, 1000);
    let mut packages = state.gantry.meta.list_packages(&registry.id, page.after.as_deref(), limit + 1).await?;
    let next = (packages.len() > limit).then(|| packages[limit - 1].name.clone());
    packages.truncate(limit);
    packages.retain(|p| ctx.principal.can(&registry, Some(&p.name), Action::Read));
    Ok(Json(PackagePage { packages, next }))
}

async fn show(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(path): Path<(String, String, String)>,
) -> Result<Json<Package>, ApiError> {
    Ok(Json(authorized_package(&state, &ctx, path, Action::Read).await?.2))
}

async fn delete(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(path): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry, package) = authorized_package(&state, &ctx, path, Action::Delete).await?;
    let target = format!("{}/{}/{}", org.slug, registry.slug, package.name);
    let audit = ctx.audit(Some(&org.id), "package.delete", target, json!({}));
    state.gantry.meta.delete_package(&package.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_versions(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(path): Path<(String, String, String)>,
) -> Result<Json<Vec<Version>>, ApiError> {
    let (_, _, package) = authorized_package(&state, &ctx, path, Action::Read).await?;
    Ok(Json(state.gantry.meta.list_versions(&package.id).await?))
}

async fn show_version(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry, package, version)): Path<(String, String, String, String)>,
) -> Result<Json<Version>, ApiError> {
    let (_, _, package) = authorized_package(&state, &ctx, (org, registry, package), Action::Read).await?;
    let found = state.gantry.meta.version(&package.id, &version).await?;
    Ok(Json(found.ok_or_else(|| Error::not_found(format!("version {version}")))?))
}

async fn delete_version(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry, package, version)): Path<(String, String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry, package) = authorized_package(&state, &ctx, (org, registry, package), Action::Delete).await?;
    let found = state
        .gantry
        .meta
        .version(&package.id, &version)
        .await?
        .ok_or_else(|| Error::not_found(format!("version {version}")))?;
    let target = format!("{}/{}/{}@{}", org.slug, registry.slug, package.name, found.version);
    let audit = ctx.audit(Some(&org.id), "version.delete", target, json!({}));
    state.gantry.meta.delete_version(&found.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_tags(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(path): Path<(String, String, String)>,
) -> Result<Json<Vec<Tag>>, ApiError> {
    let (_, _, package) = authorized_package(&state, &ctx, path, Action::Read).await?;
    Ok(Json(state.gantry.meta.list_tags(&package.id, None, 10_000).await?))
}
