//! The npm registry protocol on Carrack's package model.
//!
//! A registry is mounted at `/npm/<org>/<registry>/`, which is what users put
//! in `.npmrc`. Each npm package is a package, each published version is a
//! version whose metadata is the version manifest npm sent, dist-tags are
//! tags, and tarballs are blobs linked to the package. Deprecation edits the
//! version metadata; unpublishing deletes the version and keeps its number
//! taken.

mod access;
mod auth;
mod dist_tags;
mod error;
mod integrity;
mod names;
mod packument;
mod publish;
mod search;
mod security;
mod tarballs;
mod upstream;

use std::{collections::HashMap, sync::Arc};

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
};
use carrack_core::{
    Carrack, Ctx,
    audit::AuditRecord,
    auth::{Action, Principal},
    format::{Format, MatchedRoute},
    model::{Package, Registry, RegistryFormat},
};
use serde_json::{Value, json};

pub use error::NpmError;
use names::Route;

/// More dist-tags than any real package carries; packuments list them all.
const TAG_LIMIT: usize = 10_000;

type Result<T, E = NpmError> = std::result::Result<T, E>;

pub struct Npm;

impl Format for Npm {
    fn format(&self) -> RegistryFormat {
        RegistryFormat::Npm
    }

    fn router(&self, carrack: Arc<Carrack>) -> Router {
        Router::new().route("/npm/{org}/{registry}/{*path}", any(dispatch)).with_state(carrack)
    }
}

async fn dispatch(State(carrack): State<Arc<Carrack>>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let mut path = parts.uri.path().strip_prefix("/npm/").unwrap_or_default().splitn(3, '/');
    let (org, registry, rest) =
        (path.next().unwrap_or_default(), path.next().unwrap_or_default(), path.next().unwrap_or_default());
    let query: HashMap<String, String> =
        parts.uri.query().map(|q| url::form_urlencoded::parse(q.as_bytes()).into_owned().collect()).unwrap_or_default();
    let route = names::route(rest);
    let template = route.as_ref().ok().map(Route::template);
    let result = async {
        let route = route?;
        let ctx = carrack.context(&parts.headers, &parts.extensions).await?;
        let registry = auth::registry(&carrack, &ctx, org, registry).await?;
        let h =
            Handler { carrack: &carrack, ctx: &ctx, org, registry: &registry, headers: &parts.headers, query: &query };
        if let Some(name) = route.package() {
            h.require(name, Action::Read)?;
        }
        if let Some(upstream) = &registry.upstream
            && parts.method != Method::GET
            && route.package().is_some()
        {
            return Err(NpmError::forbidden(format!(
                "{org}/{} is a read-only pull-through cache of {}; publish to a hosted registry",
                registry.slug, upstream.url
            )));
        }
        let proxy = registry.upstream.is_some();
        match (&parts.method, route) {
            (_, Route::Ping) => Ok(Json(json!({})).into_response()),
            (&Method::GET, Route::Login) => Err(access::owners(&h)),
            (_, Route::Login) => Err(auth::login_unsupported(&carrack, org, &registry)),
            (&Method::GET, Route::Whoami) => h.whoami(),
            (&Method::GET, Route::Search) => h.search().await,
            (&Method::POST, Route::Advisories) => h.audit_packages(security::ADVISORIES, body).await,
            (&Method::POST, Route::QuickAudit) => h.audit_packages(security::QUICK_AUDIT, body).await,
            (&Method::GET, Route::Visibility(name)) => h.visibility(&name).await,
            (_, Route::Visibility(_) | Route::Access) => Err(access::access(&h)),
            (_, Route::Stars) => Err(access::stars()),
            // `npm owner ls` reads the maintainers of the package document.
            (&Method::GET, Route::Packument(..)) if parts.headers.get("npm-command").is_some_and(|c| c == "owner") => {
                Err(access::owners(&h))
            }
            (&Method::GET, Route::Packument(name, _)) if proxy => h.proxy_packument(&name, h.wants_abbreviated()).await,
            (&Method::GET, Route::Version(name, spec)) if proxy => h.proxy_version(&name, &spec).await,
            (&Method::GET, Route::DistTags(name, None)) if proxy => h.proxy_dist_tags(&name).await,
            (&Method::GET, Route::Packument(name, _)) => h.get_packument(&name).await,
            (&Method::PUT, Route::Packument(name, rev)) => {
                let _slot = carrack.uploads.try_acquire(RegistryFormat::Npm).ok_or_else(NpmError::uploads_busy)?;
                h.put_packument(&name, rev.as_deref(), body).await
            }
            (&Method::DELETE, Route::Packument(name, rev)) => h.delete_package(&name, rev.as_deref()).await,
            (&Method::GET, Route::Version(name, spec)) => h.get_version(&name, &spec).await,
            (&Method::GET, Route::Tarball(name, file, _)) => h.get_tarball(&name, &file).await,
            (&Method::DELETE, Route::Tarball(name, file, rev)) => h.delete_tarball(&name, &file, rev.as_deref()).await,
            (&Method::GET, Route::DistTags(name, None)) => h.list_dist_tags(&name).await,
            (&Method::PUT, Route::DistTags(name, Some(tag))) => h.put_dist_tag(&name, &tag, body).await,
            (&Method::DELETE, Route::DistTags(name, Some(tag))) => h.delete_dist_tag(&name, &tag).await,
            _ => Err(NpmError::new(StatusCode::METHOD_NOT_ALLOWED, "unsupported method for this endpoint")),
        }
    }
    .await;
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    if let Some(template) = template {
        response.extensions_mut().insert(MatchedRoute(template));
    }
    response
}

/// A request against one npm registry. Each route module adds its handlers
/// to this type.
struct Handler<'a> {
    carrack: &'a Arc<Carrack>,
    ctx: &'a Ctx,
    org: &'a str,
    registry: &'a Registry,
    headers: &'a HeaderMap,
    query: &'a HashMap<String, String>,
}

impl Handler<'_> {
    /// Anonymous callers get 401 so npm asks for credentials; known callers get 403.
    fn require(&self, name: &str, action: Action) -> Result<()> {
        self.allow(Some(name), action, name)
    }

    /// For registry-wide requests (search, audits): reading needs a read
    /// grant on any of the registry's packages.
    fn require_registry(&self, action: Action) -> Result<()> {
        self.allow(None, action, &format!("{}/{}", self.org, self.registry.slug))
    }

    fn allow(&self, package: Option<&str>, action: Action, what: &str) -> Result<()> {
        if self.ctx.principal.can(self.registry, package, action) {
            return Ok(());
        }
        Err(match self.ctx.principal {
            Principal::Anonymous => NpmError::unauthorized(),
            Principal::Token(_) => NpmError::forbidden(format!("this token cannot {action:?} {what}")),
        })
    }

    fn audit(&self, action: &str, target: &str, details: Value) -> AuditRecord {
        let target = format!("{}/{}/{target}", self.org, self.registry.slug);
        self.ctx.audit(Some(&self.registry.org_id), action, target, details)
    }

    async fn package(&self, name: &str) -> Result<Package> {
        self.carrack.meta.package(&self.registry.id, name).await?.ok_or_else(|| NpmError::not_found(name))
    }

    fn tarball_url(&self, name: &str, version: &str) -> String {
        let base = self.carrack.config.public_url.as_str().trim_end_matches('/');
        format!("{base}/npm/{}/{}/{name}/-/{}", self.org, self.registry.slug, names::tarball_file(name, version))
    }
}
