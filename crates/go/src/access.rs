//! Resolving the registry a request targets and authorizing the caller.

use std::sync::Arc;

use axum::http::{StatusCode, request::Parts};
use carrack_core::{
    Carrack, Ctx, Error,
    audit::AuditRecord,
    auth::{Action, Principal},
    model::{Package, Registry, RegistryFormat, Version},
};
use serde_json::Value;

use crate::{GoConfig, GoError, Result};

/// An authenticated request against one Go registry.
pub struct Access {
    pub carrack: Arc<Carrack>,
    pub config: Arc<GoConfig>,
    pub ctx: Ctx,
    pub org: String,
    pub registry: Registry,
}

impl Access {
    /// Anonymous callers get 401 for registries that do not exist, so they
    /// learn nothing about which do; the go command then names the netrc
    /// entry it needs.
    pub async fn new(
        carrack: &Arc<Carrack>,
        config: &Arc<GoConfig>,
        parts: &Parts,
        org: &str,
        registry: &str,
    ) -> Result<Self> {
        let ctx = carrack.context(&parts.headers, &parts.extensions).await?;
        let anonymous = ctx.principal.token().is_none();
        let registry = match carrack.resolve(org, registry).await {
            Ok((_, found)) if found.format == RegistryFormat::Go => found,
            Ok(_) | Err(Error::NotFound(_)) if anonymous => return Err(GoError::unauthorized()),
            Ok(_) | Err(Error::NotFound(_)) => {
                return Err(GoError::not_found(format!("not found: Go registry {org}/{registry}")));
            }
            Err(err) => return Err(err.into()),
        };
        Ok(Self { carrack: carrack.clone(), config: config.clone(), ctx, org: org.to_owned(), registry })
    }

    /// Anonymous callers get 401 so the go command sends credentials; known
    /// callers 403. Pull-through caches refuse every change.
    /// `module` is `None` for requests about the registry rather than one
    /// module (the checksum database it passes through).
    pub fn authorize(&self, module: Option<&str>, action: Action) -> Result<()> {
        if self.ctx.principal.can(&self.registry, module, action) {
            return match &self.registry.upstream {
                Some(upstream) if action != Action::Read => Err(GoError::new(
                    StatusCode::FORBIDDEN,
                    format!(
                        "{}/{} is a read-only pull-through cache of {}; publish to a hosted registry",
                        self.org, self.registry.slug, upstream.url
                    ),
                )),
                _ => Ok(()),
            };
        }
        let action = format!("{action:?}").to_lowercase();
        let target = match module {
            Some(module) => format!("module {module} in {}/{}", self.org, self.registry.slug),
            None => format!("registry {}/{}", self.org, self.registry.slug),
        };
        Err(match self.ctx.principal {
            Principal::Anonymous => GoError::unauthorized(),
            Principal::Token(_) => GoError::new(StatusCode::FORBIDDEN, format!("this token cannot {action} {target}")),
        })
    }

    pub async fn package(&self, module: &str) -> Result<Option<Package>> {
        Ok(self.carrack.meta.package(&self.registry.id, module).await?)
    }

    /// The stored version of a module, if this registry has it.
    pub async fn version(&self, module: &str, version: &str) -> Result<Option<Version>> {
        match self.package(module).await? {
            Some(package) => Ok(self.carrack.meta.version(&package.id, version).await?),
            None => Ok(None),
        }
    }

    pub fn audit(&self, action: &str, module: &str, version: &str, details: Value) -> AuditRecord {
        let target = format!("{}/{}/{module}@{version}", self.org, self.registry.slug);
        self.ctx.audit(Some(&self.registry.org_id), action, target, details)
    }
}
