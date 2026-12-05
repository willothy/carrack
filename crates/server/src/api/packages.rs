//! Packages, their versions, and their tags, and package search.

use std::collections::HashMap;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    routing::get,
};
use carrack_core::{
    Ctx, Error,
    auth::Action,
    model::{Package, Registry, RegistryFormat, Tag, Version, total_sizes},
    search::PackageCursor,
    signing::SignaturePolicy,
};
use carrack_oci::contents::{BlobEntry, ManifestEntry};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::{
    ApiState, auth::Auth, authorized_package, error::ApiError, member_org, readable_registry,
    signatures::SignatureState,
};

pub(super) fn routes() -> Router<ApiState> {
    let package = "/api/v1/orgs/{org}/registries/{registry}/packages/{package}";
    Router::new()
        .route("/api/v1/orgs/{org}/packages", get(search_org))
        .route("/api/v1/orgs/{org}/registries/{registry}/packages", get(list))
        .route(package, get(show).delete(delete))
        .route(&format!("{package}/versions"), get(list_versions))
        .route(&format!("{package}/versions/{{version}}"), get(show_version).delete(delete_version))
        .route(&format!("{package}/tags"), get(list_tags))
}

#[derive(Deserialize)]
struct Page {
    /// A name substring to search for, ignoring case and treating `-` and `_`
    /// alike.
    q: Option<String>,
    after: Option<String>,
    limit: Option<usize>,
}

impl Page {
    fn limit(&self) -> usize {
        self.limit.unwrap_or(100).clamp(1, 1000)
    }

    fn query(&self) -> Option<&str> {
        self.q.as_deref().map(str::trim).filter(|q| !q.is_empty())
    }

    /// Search pages continue after `<package id>:<name>`, since names repeat
    /// across registries.
    fn cursor(&self) -> Result<Option<PackageCursor>, ApiError> {
        let Some(after) = &self.after else { return Ok(None) };
        let (id, name) = after.split_once(':').ok_or_else(|| Error::invalid("invalid search cursor"))?;
        Ok(Some(PackageCursor { name: name.to_owned(), id: id.to_owned() }))
    }
}

/// A package in a listing, with its registry and newest version.
#[derive(Serialize)]
struct PackageSummary {
    #[serde(flatten)]
    package: Package,
    registry: String,
    format: RegistryFormat,
    /// The most recently published version.
    latest_version: Option<String>,
    latest_published_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
struct PackagePage {
    packages: Vec<PackageSummary>,
    next: Option<String>,
}

/// Keeps the packages the caller may read, adds their latest versions, and
/// sets `next` from the unfiltered page.
async fn summarize(
    state: &ApiState,
    ctx: &Ctx,
    registries: &[Registry],
    mut packages: Vec<Package>,
    limit: usize,
    next: impl Fn(&Package) -> String,
) -> Result<PackagePage, ApiError> {
    let next = (packages.len() > limit).then(|| next(&packages[limit - 1]));
    packages.truncate(limit);
    let registries: HashMap<&str, &Registry> = registries.iter().map(|r| (r.id.as_str(), r)).collect();
    packages.retain(|p| {
        registries.get(p.registry_id.as_str()).is_some_and(|r| ctx.principal.can(r, Some(&p.name), Action::Read))
    });
    let ids: Vec<String> = packages.iter().map(|p| p.id.clone()).collect();
    let latest: HashMap<String, Version> =
        state.carrack.meta.latest_versions(&ids).await?.into_iter().map(|v| (v.package_id.clone(), v)).collect();
    let packages = packages
        .into_iter()
        .map(|package| {
            let registry = registries[package.registry_id.as_str()];
            let latest = latest.get(&package.id);
            PackageSummary {
                registry: registry.slug.clone(),
                format: registry.format,
                latest_version: latest.map(|v| v.version.clone()),
                latest_published_at: latest.map(|v| v.created_at),
                package,
            }
        })
        .collect();
    Ok(PackagePage { packages, next })
}

/// Packages by name, or with `q`, the packages whose names contain it.
async fn list(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> Result<Json<PackagePage>, ApiError> {
    let (_, registry) = readable_registry(&state, &ctx, &org, &registry).await?;
    let limit = page.limit();
    let meta = &state.carrack.meta;
    let registries = [registry];
    let page = match page.query() {
        Some(query) => {
            let ids = [registries[0].id.clone()];
            let found = meta.search_packages(&ids, query, page.cursor()?.as_ref(), limit + 1).await?;
            summarize(&state, &ctx, &registries, found, limit, |p| format!("{}:{}", p.id, p.name)).await?
        }
        None => {
            let found = meta.list_packages(&registries[0].id, page.after.as_deref(), limit + 1).await?;
            summarize(&state, &ctx, &registries, found, limit, |p| p.name.clone()).await?
        }
    };
    Ok(Json(page))
}

/// Packages whose names contain `q` across every registry of the org the
/// caller can read.
async fn search_org(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Query(page): Query<Page>,
) -> Result<Json<PackagePage>, ApiError> {
    let org = member_org(&state, &ctx, &org, false).await?;
    let query = page.query().ok_or_else(|| Error::invalid("search needs a query `q`"))?;
    let mut registries = state.carrack.meta.list_registries(&org.id).await?;
    registries.retain(|r| ctx.principal.can(r, None, Action::Read));
    let ids: Vec<String> = registries.iter().map(|r| r.id.clone()).collect();
    let limit = page.limit();
    let found = state.carrack.meta.search_packages(&ids, query, page.cursor()?.as_ref(), limit + 1).await?;
    Ok(Json(summarize(&state, &ctx, &registries, found, limit, |p| format!("{}:{}", p.id, p.name)).await?))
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
    state.carrack.meta.delete_package(&package.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A version with the bytes it takes in storage: its own artifact, the blobs
/// it references, and for an OCI index its manifests, each blob once.
#[derive(Serialize)]
struct VersionSummary {
    #[serde(flatten)]
    version: Version,
    total_size: i64,
    /// OCI only, under a signature policy covering the package.
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<SignatureState>,
}

#[derive(Serialize)]
struct VersionDetail {
    #[serde(flatten)]
    version: Version,
    total_size: i64,
    /// OCI only: an image's config and layers.
    #[serde(skip_serializing_if = "Option::is_none")]
    blobs: Option<Vec<BlobEntry>>,
    /// OCI only: an index's manifests, with their platforms.
    #[serde(skip_serializing_if = "Option::is_none")]
    manifests: Option<Vec<ManifestEntry>>,
    /// OCI only, under a signature policy covering the package.
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<SignatureState>,
}

/// The signature policy that covers a package, if any.
async fn covering_policy(
    state: &ApiState,
    registry: &Registry,
    package: &Package,
) -> Result<Option<SignaturePolicy>, ApiError> {
    if registry.format != RegistryFormat::Oci {
        return Ok(None);
    }
    let policy = state.carrack.meta.signature_policy(&registry.id).await?;
    Ok(policy.filter(|p| p.covers(&package.name)))
}

/// Verdicts a listing checks when none is cached; the rest show none until
/// they are pulled or listed again.
const LISTING_CHECKS: usize = 50;

async fn list_versions(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(path): Path<(String, String, String)>,
) -> Result<Json<Vec<VersionSummary>>, ApiError> {
    let (_, registry, package) = authorized_package(&state, &ctx, path, Action::Read).await?;
    let versions = state.carrack.meta.list_versions(&package.id).await?;
    let totals = total_sizes(&versions, &state.carrack.meta.version_blobs(&package.id).await?);
    let policy = covering_policy(&state, &registry, &package).await?;
    let mut verdicts = match &policy {
        Some(policy) => {
            let signatures = &state.settings.signatures;
            signatures.verdicts(&state.carrack, &registry, policy, &package, &versions, LISTING_CHECKS).await?
        }
        None => HashMap::new(),
    };
    let summaries = versions
        .into_iter()
        .map(|version| VersionSummary {
            total_size: totals.get(&version.id).copied().unwrap_or(version.size),
            signature: policy.as_ref().zip(verdicts.remove(&version.id)).map(|(p, v)| SignatureState::new(p, v)),
            version,
        })
        .collect();
    Ok(Json(summaries))
}

async fn show_version(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry, package, version)): Path<(String, String, String, String)>,
) -> Result<Json<VersionDetail>, ApiError> {
    let (_, registry, package) = authorized_package(&state, &ctx, (org, registry, package), Action::Read).await?;
    let meta = &state.carrack.meta;
    let found =
        meta.version(&package.id, &version).await?.ok_or_else(|| Error::not_found(format!("version {version}")))?;
    if registry.format == RegistryFormat::Oci {
        let contents = carrack_oci::contents::contents(&state.carrack, &package, &found).await?;
        let signature = match covering_policy(&state, &registry, &package).await? {
            Some(policy) => {
                let signatures = &state.settings.signatures;
                let verdict = signatures.verdict(&state.carrack, &registry, &policy, &package, &found).await?;
                Some(SignatureState::new(&policy, verdict))
            }
            None => None,
        };
        return Ok(Json(VersionDetail {
            version: found,
            total_size: contents.total_size,
            blobs: Some(contents.blobs),
            manifests: Some(contents.manifests),
            signature,
        }));
    }
    let totals = total_sizes(std::slice::from_ref(&found), &meta.version_blobs(&package.id).await?);
    let total_size = totals.get(&found.id).copied().unwrap_or(found.size);
    Ok(Json(VersionDetail { version: found, total_size, blobs: None, manifests: None, signature: None }))
}

async fn delete_version(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry, package, version)): Path<(String, String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry, package) = authorized_package(&state, &ctx, (org, registry, package), Action::Delete).await?;
    let found = state
        .carrack
        .meta
        .version(&package.id, &version)
        .await?
        .ok_or_else(|| Error::not_found(format!("version {version}")))?;
    let target = format!("{}/{}/{}@{}", org.slug, registry.slug, package.name, found.version);
    let audit = ctx.audit(Some(&org.id), "version.delete", target, json!({}));
    state.carrack.meta.delete_version(&found.id, &audit).await?;
    if registry.format == RegistryFormat::Oci {
        // The version may have been a signature another manifest's cached
        // verdict relies on.
        state.carrack.meta.delete_signature_verdicts(&package.id, None).await?;
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn list_tags(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(path): Path<(String, String, String)>,
) -> Result<Json<Vec<Tag>>, ApiError> {
    let (_, _, package) = authorized_package(&state, &ctx, path, Action::Read).await?;
    Ok(Json(state.carrack.meta.list_tags(&package.id, None, 10_000).await?))
}
