//! Resolving the registry a request targets and authorizing the caller.

use std::sync::Arc;

use carrack_core::{
    Carrack, Ctx, Error,
    audit::AuditRecord,
    auth::Action,
    model::{Package, Registry, RegistryFormat, Version, validate_slug},
};
use serde_json::Value;

use crate::{
    LuaRocksError, Result, Server,
    manifest::Rendered,
    names::{Form, RockFile},
};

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
    /// A token or session must belong to the registry's org, even for a
    /// public registry: another org's key is refused before anything else.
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
        if ctx.principal.token().is_some() && !ctx.principal.is_member(&registry.org_id) {
            return Err(LuaRocksError::forbidden(format!("this token is not for {org}/{slug}")));
        }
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

    /// Whether the caller may upload here at all, checked before an upload's
    /// body is read or a slot is taken, when its package is not known yet: a
    /// key of this org (`resolve` checked that), on a hosted registry. The
    /// package's own grant is checked as soon as the package is known.
    pub fn authorize_upload(&self) -> Result<()> {
        if self.ctx.principal.token().is_none() {
            return Err(LuaRocksError::unauthorized());
        }
        if self.registry.upstream.is_some() {
            return self.authorize(None, Action::Write);
        }
        Ok(())
    }

    /// Whether the caller may read every package here, so that a listing
    /// needs no filtering.
    pub fn reads_every_package(&self) -> bool {
        self.ctx.principal.can_every_package(&self.registry, Action::Read)
    }

    /// The registry's manifest of the packages the caller may read.
    pub async fn manifest(&self, lua: Option<&str>, form: Form) -> Result<Rendered> {
        let every = self.reads_every_package();
        let readable = |name: &str| every || self.ctx.principal.can(&self.registry, Some(name), Action::Read);
        self.server.manifests.get(self.carrack(), &self.org, &self.registry, lua, form, readable).await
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
