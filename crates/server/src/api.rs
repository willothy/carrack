//! The management API used by the dashboard and automation, under `/api/v1`.

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{FromRequestParts, Path, Query, State},
    http::{StatusCode, request::Parts},
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::{DateTime, Utc};
use gantry_core::{
    Ctx, Error, Gantry,
    audit::{AuditEvent, AuditQuery, ChainVerification, GENESIS_HASH, verify_events},
    auth::{Action, Grant, Token},
    model::{Org, Package, Registry, RegistryFormat, Visibility, new_id, validate_slug},
    service::NewToken,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Clone)]
struct ApiState {
    gantry: Arc<Gantry>,
    formats: Arc<Vec<RegistryFormat>>,
}

pub fn router(gantry: Arc<Gantry>, formats: Vec<RegistryFormat>) -> Router {
    let package = "/api/v1/orgs/{org}/registries/{registry}/packages/{package}";
    Router::new()
        .route("/api/v1/me", get(me))
        .route("/api/v1/audit", get(instance_audit))
        .route("/api/v1/orgs", get(list_orgs).post(create_org))
        .route("/api/v1/orgs/{org}", get(get_org))
        .route("/api/v1/orgs/{org}/registries", get(list_registries).post(create_registry))
        .route("/api/v1/orgs/{org}/registries/{registry}", get(get_registry).delete(delete_registry))
        .route("/api/v1/orgs/{org}/registries/{registry}/packages", get(list_packages))
        .route(package, get(get_package).delete(delete_package))
        .route(&format!("{package}/versions"), get(list_versions))
        .route(&format!("{package}/versions/{{version}}"), get(get_version).delete(delete_version))
        .route(&format!("{package}/tags"), get(list_tags))
        .route("/api/v1/orgs/{org}/tokens", get(list_tokens).post(create_token))
        .route("/api/v1/orgs/{org}/tokens/{token}", axum::routing::delete(revoke_token))
        .route("/api/v1/orgs/{org}/audit", get(org_audit))
        .route("/api/v1/orgs/{org}/audit/verify", get(verify_org_audit))
        .with_state(ApiState { gantry, formats: Arc::new(formats) })
}

pub struct ApiError(Error);

impl From<Error> for ApiError {
    fn from(err: Error) -> Self {
        Self(err)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match &self.0 {
            Error::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            Error::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
            Error::Invalid(_) | Error::DigestMismatch { .. } => (StatusCode::BAD_REQUEST, "invalid"),
            Error::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated"),
            Error::Forbidden(_) => (StatusCode::FORBIDDEN, "forbidden"),
            Error::Storage(_) | Error::Database(_) | Error::Internal(_) => {
                tracing::error!(error = %self.0, "management API request failed");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal")
            }
        };
        let message =
            if status == StatusCode::INTERNAL_SERVER_ERROR { "internal error".to_owned() } else { self.0.to_string() };
        (status, Json(json!({ "error": { "code": code, "message": message } }))).into_response()
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

/// An authenticated caller. Anonymous callers are rejected: the management
/// API never serves public content without credentials.
struct Auth(Ctx);

impl FromRequestParts<ApiState> for Auth {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &ApiState) -> Result<Self, Self::Rejection> {
        let ctx = state.gantry.context(&parts.headers, &parts.extensions).await?;
        if ctx.principal.token().is_none() {
            return Err(Error::Unauthenticated.into());
        }
        Ok(Self(ctx))
    }
}

fn require(allowed: bool) -> Result<(), ApiError> {
    if allowed { Ok(()) } else { Err(Error::forbidden("this token is not allowed to do that").into()) }
}

/// Resolves an org the caller belongs to. Other orgs look like they do not
/// exist.
async fn member_org(state: &ApiState, ctx: &Ctx, slug: &str) -> Result<Org, ApiError> {
    let org = state.gantry.meta.org_by_slug(slug).await?;
    let token = ctx.principal.token().expect("authenticated");
    match org {
        Some(org) if token.instance_admin || token.org_id.as_deref() == Some(org.id.as_str()) => Ok(org),
        _ => Err(Error::not_found(format!("org {slug}")).into()),
    }
}

async fn registry_for(state: &ApiState, ctx: &Ctx, org: &str, registry: &str) -> Result<(Org, Registry), ApiError> {
    let org = member_org(state, ctx, org).await?;
    let registry = state
        .gantry
        .meta
        .registry(&org.id, registry)
        .await?
        .ok_or_else(|| Error::not_found(format!("registry {}/{registry}", org.slug)))?;
    require(ctx.principal.can(&registry, None, Action::Read))?;
    Ok((org, registry))
}

async fn package_for(
    state: &ApiState,
    ctx: &Ctx,
    (org, registry, package): (String, String, String),
    action: Action,
) -> Result<(Org, Registry, Package), ApiError> {
    let (org, registry) = registry_for(state, ctx, &org, &registry).await?;
    require(ctx.principal.can(&registry, Some(&package), action))?;
    let found = state
        .gantry
        .meta
        .package(&registry.id, &package)
        .await?
        .ok_or_else(|| Error::not_found(format!("package {package}")))?;
    Ok((org, registry, found))
}

async fn me(Auth(ctx): Auth) -> ApiResult<Token> {
    Ok(Json(ctx.principal.token().expect("authenticated").clone()))
}

async fn list_orgs(State(state): State<ApiState>, Auth(ctx): Auth) -> ApiResult<Vec<Org>> {
    let token = ctx.principal.token().expect("authenticated");
    if token.instance_admin {
        return Ok(Json(state.gantry.meta.list_orgs().await?));
    }
    let org = match &token.org_id {
        Some(id) => state.gantry.meta.org_by_id(id).await?,
        None => None,
    };
    Ok(Json(org.into_iter().collect()))
}

#[derive(Deserialize)]
struct CreateOrg {
    slug: String,
    name: Option<String>,
}

async fn create_org(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Json(body): Json<CreateOrg>,
) -> Result<(StatusCode, Json<Org>), ApiError> {
    require(ctx.principal.is_instance_admin())?;
    let org = state.gantry.create_org(&ctx, &body.slug, body.name).await?;
    Ok((StatusCode::CREATED, Json(org)))
}

async fn get_org(State(state): State<ApiState>, Auth(ctx): Auth, Path(org): Path<String>) -> ApiResult<Org> {
    Ok(Json(member_org(&state, &ctx, &org).await?))
}

async fn list_registries(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> ApiResult<Vec<Registry>> {
    let org = member_org(&state, &ctx, &org).await?;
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
}

async fn create_registry(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<CreateRegistry>,
) -> Result<(StatusCode, Json<Registry>), ApiError> {
    let org = member_org(&state, &ctx, &org).await?;
    require(ctx.principal.is_org_admin(&org.id))?;
    validate_slug("registry", &body.slug)?;
    if !state.formats.contains(&body.format) {
        return Err(Error::invalid(format!("this server does not serve {} registries yet", body.format)).into());
    }
    let registry = Registry {
        id: new_id(),
        org_id: org.id.clone(),
        slug: body.slug,
        format: body.format,
        visibility: body.visibility,
        description: body.description,
        created_at: Utc::now(),
    };
    let audit = ctx.audit(
        Some(&org.id),
        "registry.create",
        format!("{}/{}", org.slug, registry.slug),
        json!({ "format": registry.format, "visibility": registry.visibility }),
    );
    state.gantry.meta.create_registry(&registry, &audit).await?;
    Ok((StatusCode::CREATED, Json(registry)))
}

async fn get_registry(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> ApiResult<Registry> {
    Ok(Json(registry_for(&state, &ctx, &org, &registry).await?.1))
}

async fn delete_registry(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry) = registry_for(&state, &ctx, &org, &registry).await?;
    require(ctx.principal.is_org_admin(&org.id))?;
    let audit = ctx.audit(Some(&org.id), "registry.delete", format!("{}/{}", org.slug, registry.slug), json!({}));
    state.gantry.meta.delete_registry(&registry.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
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

async fn list_packages(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry)): Path<(String, String)>,
    Query(page): Query<Page>,
) -> ApiResult<PackagePage> {
    let (_, registry) = registry_for(&state, &ctx, &org, &registry).await?;
    let limit = page.limit.unwrap_or(100).clamp(1, 1000);
    let mut packages = state.gantry.meta.list_packages(&registry.id, page.after.as_deref(), limit + 1).await?;
    let next = (packages.len() > limit).then(|| packages[limit - 1].name.clone());
    packages.truncate(limit);
    packages.retain(|p| ctx.principal.can(&registry, Some(&p.name), Action::Read));
    Ok(Json(PackagePage { packages, next }))
}

async fn get_package(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<Package> {
    Ok(Json(package_for(&state, &ctx, path, Action::Read).await?.2))
}

async fn delete_package(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(path): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry, package) = package_for(&state, &ctx, path, Action::Delete).await?;
    let target = format!("{}/{}/{}", org.slug, registry.slug, package.name);
    let audit = ctx.audit(Some(&org.id), "package.delete", target, json!({}));
    state.gantry.meta.delete_package(&package.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn list_versions(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(path): Path<(String, String, String)>,
) -> ApiResult<Vec<gantry_core::model::Version>> {
    let (_, _, package) = package_for(&state, &ctx, path, Action::Read).await?;
    Ok(Json(state.gantry.meta.list_versions(&package.id).await?))
}

async fn get_version(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry, package, version)): Path<(String, String, String, String)>,
) -> ApiResult<gantry_core::model::Version> {
    let (_, _, package) = package_for(&state, &ctx, (org, registry, package), Action::Read).await?;
    let version = state
        .gantry
        .meta
        .version(&package.id, &version)
        .await?
        .ok_or_else(|| Error::not_found(format!("version {version}")))?;
    Ok(Json(version))
}

async fn delete_version(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, registry, package, version)): Path<(String, String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (org, registry, package) = package_for(&state, &ctx, (org, registry, package), Action::Delete).await?;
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
) -> ApiResult<Vec<gantry_core::model::Tag>> {
    let (_, _, package) = package_for(&state, &ctx, path, Action::Read).await?;
    Ok(Json(state.gantry.meta.list_tags(&package.id, None, 10_000).await?))
}

async fn list_tokens(State(state): State<ApiState>, Auth(ctx): Auth, Path(org): Path<String>) -> ApiResult<Vec<Token>> {
    let org = member_org(&state, &ctx, &org).await?;
    require(ctx.principal.is_org_admin(&org.id))?;
    Ok(Json(state.gantry.meta.list_tokens(Some(&org.id)).await?))
}

#[derive(Deserialize)]
struct CreateToken {
    name: String,
    description: Option<String>,
    grants: Vec<Grant>,
    #[serde(default)]
    allowed_cidrs: Vec<IpNet>,
    expires_at: Option<DateTime<Utc>>,
}

#[derive(Serialize)]
struct CreatedToken {
    token: Token,
    /// Shown once; only a hash is stored.
    secret: String,
}

async fn create_token(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Json(body): Json<CreateToken>,
) -> Result<(StatusCode, Json<CreatedToken>), ApiError> {
    let org = member_org(&state, &ctx, &org).await?;
    require(ctx.principal.is_org_admin(&org.id))?;
    if body.name.trim().is_empty() {
        return Err(Error::invalid("token name is required").into());
    }
    if body.grants.is_empty() || body.grants.iter().any(|g| g.actions.is_empty()) {
        return Err(Error::invalid("a token needs at least one grant, and every grant at least one action").into());
    }
    if body.expires_at.is_some_and(|at| at <= Utc::now()) {
        return Err(Error::invalid("expires_at is in the past").into());
    }
    let (token, secret) = state
        .gantry
        .issue_token(
            &ctx,
            NewToken {
                org_id: Some(org.id),
                name: body.name,
                description: body.description,
                grants: body.grants,
                instance_admin: false,
                allowed_cidrs: body.allowed_cidrs,
                expires_at: body.expires_at,
            },
        )
        .await?;
    Ok((StatusCode::CREATED, Json(CreatedToken { token, secret })))
}

async fn revoke_token(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path((org, token_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let org = member_org(&state, &ctx, &org).await?;
    let own = ctx.principal.token().is_some_and(|t| t.id == token_id);
    require(own || ctx.principal.is_org_admin(&org.id))?;
    let (token, _) =
        state.gantry.meta.token(&token_id).await?.ok_or_else(|| Error::not_found(format!("token {token_id}")))?;
    if token.org_id.as_deref() != Some(org.id.as_str()) {
        return Err(Error::not_found(format!("token {token_id}")).into());
    }
    let audit = ctx.audit(Some(&org.id), "token.revoke", &token.id, json!({ "name": token.name }));
    state.gantry.meta.revoke_token(&token.id, &audit).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AuditParams {
    before: Option<i64>,
    action: Option<String>,
    limit: Option<usize>,
}

async fn audit_page(state: &ApiState, org_id: Option<String>, params: AuditParams) -> ApiResult<Vec<AuditEvent>> {
    let query = AuditQuery {
        org_id,
        before: params.before,
        action: params.action,
        limit: params.limit.unwrap_or(100).clamp(1, 1000),
        ..Default::default()
    };
    Ok(Json(state.gantry.meta.list_audit(&query).await?))
}

async fn instance_audit(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Query(params): Query<AuditParams>,
) -> ApiResult<Vec<AuditEvent>> {
    require(ctx.principal.is_instance_admin())?;
    audit_page(&state, None, params).await
}

async fn org_audit(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
    Query(params): Query<AuditParams>,
) -> ApiResult<Vec<AuditEvent>> {
    let org = member_org(&state, &ctx, &org).await?;
    require(ctx.principal.is_org_admin(&org.id))?;
    audit_page(&state, Some(org.id), params).await
}

/// Recomputes the org's whole hash chain from the first event.
async fn verify_org_audit(
    State(state): State<ApiState>,
    Auth(ctx): Auth,
    Path(org): Path<String>,
) -> ApiResult<ChainVerification> {
    let org = member_org(&state, &ctx, &org).await?;
    require(ctx.principal.is_org_admin(&org.id))?;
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
                return Ok(Json(ChainVerification {
                    events: events + page.iter().take_while(|e| e.seq < seq).count(),
                    head: String::new(),
                    broken_at: Some(seq),
                }));
            }
        }
        events += page.len();
    }
    Ok(Json(ChainVerification { events, head, broken_at: None }))
}
