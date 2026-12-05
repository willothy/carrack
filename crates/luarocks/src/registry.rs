//! Resolving the registry a request targets and authorizing the caller.

use std::sync::Arc;

use carrack_core::{
    Carrack, Ctx, Error,
    audit::AuditRecord,
    auth::Action,
    model::{Package, Registry, RegistryFormat, Version, validate_slug},
};
use serde_json::Value;

use crate::{LuaRocksError, Result, Server, names::RockFile};

/// An authenticated request against one LuaRocks registry.
pub struct Access {
    pub server: Arc<Server>,
    pub ctx: Ctx,
    pub org: String,
    pub registry: Registry,
}

impl Access {
    /// Anonymous callers get 401 for registries that do not exist, so a
    /// client asks for credentials instead of learning which registries exist.
    pub async fn resolve(server: &Arc<Server>, org: &str, slug: &str, ctx: Ctx) -> Result<Self> {
        let anonymous = ctx.principal.token().is_none();
        // Only slugs can name a registry; anything else is not looked up.
        let slugs = validate_slug("registry", org).and(validate_slug("registry", slug));
        let resolved = match slugs {
            Ok(()) => server.carrack.resolve(org, slug).await,
            Err(_) => Err(Error::not_found(format!("registry {org}/{slug}"))),
        };
        let registry = match resolved {
            Ok((_, registry)) if registry.format == RegistryFormat::LuaRocks => registry,
            Ok(_) | Err(Error::NotFound(_)) if anonymous => return Err(LuaRocksError::unauthorized()),
            Ok(_) | Err(Error::NotFound(_)) => {
                return Err(LuaRocksError::not_found(format!("LuaRocks registry {org}/{slug}")));
            }
            Err(err) => return Err(err.into()),
        };
        Ok(Self { server: server.clone(), ctx, org: org.to_owned(), registry })
    }

    pub fn carrack(&self) -> &Arc<Carrack> {
        &self.server.carrack
    }

    /// Anonymous callers get 401 so clients send credentials; known callers
    /// 403. Pull-through caches refuse every change.
    pub fn authorize(&self, package: Option<&str>, action: Action) -> Result<()> {
        if self.ctx.principal.can(&self.registry, package, action) {
            return match &self.registry.upstream {
                Some(upstream) if action != Action::Read => Err(LuaRocksError::forbidden(format!(
                    "{}/{} is a read-only pull-through cache of {}; upload to a hosted registry",
                    self.org, self.registry.slug, upstream.url
                ))),
                _ => Ok(()),
            };
        }
        if self.ctx.principal.token().is_none() {
            return Err(LuaRocksError::unauthorized());
        }
        let target = match package {
            Some(package) => format!("rock `{package}` in {}/{}", self.org, self.registry.slug),
            None => format!("registry {}/{}", self.org, self.registry.slug),
        };
        let action = format!("{action:?}").to_lowercase();
        Err(LuaRocksError::forbidden(format!("this token cannot {action} {target}")))
    }

    pub async fn package(&self, name: &str) -> Result<Option<Package>> {
        Ok(self.carrack().meta.package(&self.registry.id, name).await?)
    }

    pub async fn version(&self, name: &str, version: &str) -> Result<Option<(Package, Version)>> {
        let Some(package) = self.package(name).await? else { return Ok(None) };
        let found = self.carrack().meta.version(&package.id, version).await?;
        Ok(found.map(|v| (package, v)))
    }

    /// The registry's URL, which clients use as the rocks server.
    pub fn base_url(&self) -> String {
        let public = self.carrack().config.public_url.as_str().trim_end_matches('/');
        format!("{public}/luarocks/{}/{}", self.org, self.registry.slug)
    }

    pub fn target(&self, name: &str, version: &str) -> String {
        format!("{}/{}/{name}@{version}", self.org, self.registry.slug)
    }

    pub fn audit(&self, action: &str, file: &RockFile, details: Value) -> AuditRecord {
        let mut details = details;
        details["file"] = Value::String(file.file_name());
        self.ctx.audit(Some(&self.registry.org_id), action, self.target(&file.name, &file.version), details)
    }
}
