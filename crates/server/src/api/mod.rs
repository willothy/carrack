//! The management API used by the dashboard and automation, under `/api/v1`.

mod audit;
mod auth;
mod error;
mod orgs;
mod packages;
mod registries;
mod tokens;

use std::sync::Arc;

use axum::Router;
use gantry_core::{
    Ctx, Error, Gantry,
    auth::Action,
    model::{Org, Package, Registry, RegistryFormat},
};

use self::error::ApiError;

#[derive(Clone)]
struct ApiState {
    gantry: Arc<Gantry>,
    formats: Arc<Vec<RegistryFormat>>,
}

pub fn router(gantry: Arc<Gantry>, formats: Vec<RegistryFormat>) -> Router {
    Router::new()
        .merge(orgs::routes())
        .merge(registries::routes())
        .merge(packages::routes())
        .merge(tokens::routes())
        .merge(audit::routes())
        .with_state(ApiState { gantry, formats: Arc::new(formats) })
}

/// Resolves an org the caller belongs to; other orgs look like they do not
/// exist. With `admin`, the caller must also administer it.
async fn member_org(state: &ApiState, ctx: &Ctx, slug: &str, admin: bool) -> Result<Org, ApiError> {
    let token = ctx.principal.token().expect("the Auth extractor rejects anonymous callers");
    let org = match state.gantry.meta.org_by_slug(slug).await? {
        Some(org) if token.instance_admin || token.org_id.as_deref() == Some(org.id.as_str()) => org,
        _ => return Err(Error::not_found(format!("org {slug}")).into()),
    };
    if admin && !ctx.principal.is_org_admin(&org.id) {
        return Err(Error::forbidden("administering this org needs an admin grant on all registries").into());
    }
    Ok(org)
}

/// Resolves a registry the caller can read.
async fn readable_registry(
    state: &ApiState,
    ctx: &Ctx,
    org: &str,
    registry: &str,
) -> Result<(Org, Registry), ApiError> {
    let org = member_org(state, ctx, org, false).await?;
    let registry = state
        .gantry
        .meta
        .registry(&org.id, registry)
        .await?
        .ok_or_else(|| Error::not_found(format!("registry {}/{registry}", org.slug)))?;
    if !ctx.principal.can(&registry, None, Action::Read) {
        return Err(Error::not_found(format!("registry {}/{}", org.slug, registry.slug)).into());
    }
    Ok((org, registry))
}

/// Resolves a package the caller may perform `action` on.
async fn authorized_package(
    state: &ApiState,
    ctx: &Ctx,
    (org, registry, package): (String, String, String),
    action: Action,
) -> Result<(Org, Registry, Package), ApiError> {
    let (org, registry) = readable_registry(state, ctx, &org, &registry).await?;
    if !ctx.principal.can(&registry, Some(&package), action) {
        return Err(Error::forbidden(format!("this token cannot {action:?} {package}")).into());
    }
    let found = state
        .gantry
        .meta
        .package(&registry.id, &package)
        .await?
        .ok_or_else(|| Error::not_found(format!("package {package}")))?;
    Ok((org, registry, found))
}
