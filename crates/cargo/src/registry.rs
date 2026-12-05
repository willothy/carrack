//! Resolving the registry a request targets and authorizing the caller.

use std::sync::Arc;

use axum::{
    extract::{FromRequestParts, Path},
    http::{StatusCode, request::Parts},
};
use carrack_core::{
    Carrack, Ctx, Error,
    audit::AuditRecord,
    auth::Action,
    model::{Package, Registry, RegistryFormat, Version},
};
use serde::Deserialize;
use serde_json::Value;

use crate::{CargoError, Result};

#[derive(Deserialize)]
struct RegistryPath {
    org: String,
    registry: String,
}

/// The `{name}/{version}` segments of download and yank routes.
#[derive(Deserialize)]
pub struct CrateVersion {
    pub name: String,
    pub version: String,
}

/// An authenticated request against one cargo registry.
pub struct Access {
    pub carrack: Arc<Carrack>,
    pub ctx: Ctx,
    pub org: String,
    pub registry: Registry,
}

impl FromRequestParts<Arc<Carrack>> for Access {
    type Rejection = CargoError;

    /// Anonymous callers get 401 for registries that do not exist, so cargo
    /// retries with its token instead of learning which registries exist.
    async fn from_request_parts(parts: &mut Parts, carrack: &Arc<Carrack>) -> Result<Self> {
        let Path(path) = Path::<RegistryPath>::from_request_parts(parts, carrack)
            .await
            .map_err(|err| CargoError::invalid(err.body_text()))?;
        let ctx = carrack.context(&parts.headers, &parts.extensions).await?;
        let anonymous = ctx.principal.token().is_none();
        let registry = match carrack.resolve(&path.org, &path.registry).await {
            Ok((_, registry)) if registry.format == RegistryFormat::Cargo => registry,
            Ok(_) | Err(Error::NotFound(_)) if anonymous => return Err(CargoError::unauthorized()),
            Ok(_) | Err(Error::NotFound(_)) => {
                return Err(CargoError::not_found(format!("cargo registry {}/{}", path.org, path.registry)));
            }
            Err(err) => return Err(err.into()),
        };
        Ok(Self { carrack: carrack.clone(), ctx, org: path.org, registry })
    }
}

impl Access {
    /// Anonymous callers get 401 so cargo sends its token; known callers 403.
    /// Pull-through caches refuse every change.
    pub fn authorize(&self, package: Option<&str>, action: Action) -> Result<()> {
        if self.ctx.principal.can(&self.registry, package, action) {
            return match &self.registry.upstream {
                Some(upstream) if action != Action::Read => Err(CargoError::new(
                    StatusCode::FORBIDDEN,
                    format!(
                        "{}/{} is a read-only pull-through cache of {}; publish to a hosted registry",
                        self.org, self.registry.slug, upstream.url
                    ),
                )),
                _ => Ok(()),
            };
        }
        if self.ctx.principal.token().is_none() {
            return Err(CargoError::unauthorized());
        }
        let target = match package {
            Some(package) => format!("crate `{package}` in {}/{}", self.org, self.registry.slug),
            None => format!("registry {}/{}", self.org, self.registry.slug),
        };
        let action = format!("{action:?}").to_lowercase();
        Err(CargoError::new(StatusCode::FORBIDDEN, format!("this token cannot {action} {target}")))
    }

    /// Finds a crate by name the way crates.io does, ignoring case and treating
    /// `-` and `_` alike, and checks the caller may perform `action` on it.
    pub async fn find_crate(&self, name: &str, action: Action) -> Result<Package> {
        let package = self.carrack.meta.package_by_folded_name(&self.registry.id, name).await?;
        self.authorize(Some(package.as_ref().map_or(name, |p| p.name.as_str())), action)?;
        package.ok_or_else(|| CargoError::not_found(format!("crate `{name}`")))
    }

    pub async fn find_version(&self, path: &CrateVersion, action: Action) -> Result<(Package, Version)> {
        let package = self.find_crate(&path.name, action).await?;
        let version = self
            .carrack
            .meta
            .version(&package.id, &path.version)
            .await?
            .ok_or_else(|| CargoError::not_found(format!("crate `{}@{}`", package.name, path.version)))?;
        Ok((package, version))
    }

    /// The registry's base URL, which is also the `api` URL in config.json.
    pub fn base_url(&self) -> String {
        let public = self.carrack.config.public_url.as_str().trim_end_matches('/');
        format!("{public}/cargo/{}/{}", self.org, self.registry.slug)
    }

    pub fn audit(&self, action: &str, name: &str, version: &str, details: Value) -> AuditRecord {
        let target = format!("{}/{}/{name}@{version}", self.org, self.registry.slug);
        self.ctx.audit(Some(&self.registry.org_id), action, target, details)
    }
}
