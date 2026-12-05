//! The management API used by the dashboard and automation, under `/api/v1`.

mod audit;
pub(crate) mod auth;
mod avatars;
mod domains;
pub(crate) mod error;
mod gc;
mod instance;
mod invitations;
mod keys;
mod me;
mod members;
mod org_security;
mod orgs;
mod packages;
mod registries;
mod retention;
mod saml;
mod scim;
mod sessions;
mod signatures;
mod sso;
mod sso_domains;
mod sso_enforcement;
mod teams;
mod tokens;
mod trust_policies;
mod users;
mod webhooks;

use std::sync::Arc;

use axum::Router;
use carrack_core::{
    Carrack, Ctx, Error,
    auth::{Action, Grant},
    gc::Collector,
    model::{Org, Package, Registry, RegistryFormat},
};
use carrack_oidc::Oidc;

use self::error::ApiError;
use crate::Settings;

#[derive(Clone)]
pub(crate) struct ApiState {
    pub carrack: Arc<Carrack>,
    pub formats: Arc<Vec<RegistryFormat>>,
    pub oidc: Arc<Oidc>,
    pub collector: Arc<Collector>,
    pub settings: Arc<Settings>,
    pub webhooks: Arc<crate::webhooks::Deliverer>,
}

pub(crate) fn router(state: ApiState) -> Router {
    Router::new()
        .merge(me::routes())
        .merge(sessions::routes())
        .merge(orgs::routes())
        .merge(org_security::routes())
        .merge(registries::routes())
        .merge(packages::routes())
        .merge(tokens::routes())
        .merge(members::routes())
        .merge(users::routes())
        .merge(scim::routes())
        .merge(invitations::routes())
        .merge(domains::routes())
        .merge(teams::routes())
        .merge(sso::routes())
        .merge(saml::routes())
        .merge(sso_domains::routes())
        .merge(sso_enforcement::routes())
        .merge(trust_policies::routes())
        .merge(audit::routes())
        .merge(gc::routes())
        .merge(instance::routes())
        .merge(keys::routes())
        .merge(retention::routes())
        .merge(signatures::routes())
        .merge(webhooks::routes())
        .route("/api/{*rest}", axum::routing::any(unknown_endpoint))
        .with_state(state)
}

/// Resolves an org the caller belongs to; other orgs look like they do not
/// exist. With `admin`, the caller must also administer it.
async fn member_org(state: &ApiState, ctx: &Ctx, slug: &str, admin: bool) -> Result<Org, ApiError> {
    let org = match state.carrack.meta.org_by_slug(slug).await? {
        Some(org) if ctx.principal.is_member(&org.id) => org,
        _ => return Err(Error::not_found(format!("org {slug}")).into()),
    };
    if admin && !ctx.principal.is_org_admin(&org.id) {
        return Err(Error::forbidden("administering this org needs an org administrator").into());
    }
    Ok(org)
}

/// Grants on tokens, teams, and trust policies each need at least one action.
fn validate_grants(grants: &[Grant]) -> Result<(), ApiError> {
    if grants.iter().any(|g| g.actions.is_empty()) {
        return Err(Error::invalid("every grant needs at least one action").into());
    }
    Ok(())
}

/// Issuers of SSO connections and trust policies are fetched over HTTP(S).
/// An issuer must be an http(s) URL Carrack may reach (see `carrack_outbound`).
async fn validate_issuer(state: &ApiState, issuer: &str) -> Result<(), ApiError> {
    match url::Url::parse(issuer) {
        Ok(url) if matches!(url.scheme(), "https" | "http") => {
            state.carrack.outbound.check_url(issuer).await.map_err(Error::invalid)?;
            Ok(())
        }
        _ => Err(Error::invalid("issuer must be an http(s) URL").into()),
    }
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
        .carrack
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
        .carrack
        .meta
        .package(&registry.id, &package)
        .await?
        .ok_or_else(|| Error::not_found(format!("package {package}")))?;
    Ok((org, registry, found))
}

/// A bare 404 for API paths no route serves, inside the CORS layer, so a
/// dashboard newer than its server can tell a missing endpoint (no JSON
/// body, unlike a missing resource) from an unreachable server.
async fn unknown_endpoint() -> axum::http::StatusCode {
    axum::http::StatusCode::NOT_FOUND
}
