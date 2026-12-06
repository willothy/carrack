//! Resolving a Maven registry and authorizing requests against it.

use std::sync::Arc;

use carrack_core::{
    Carrack, Ctx, Error,
    audit::AuditRecord,
    auth::{Action, Principal},
    model::{Registry, RegistryFormat},
};
use serde_json::Value;

use crate::{MavenError, Result};

/// A request against one Maven registry.
pub struct Access {
    pub carrack: Arc<Carrack>,
    pub ctx: Ctx,
    pub org: String,
    pub registry: Registry,
}

impl Access {
    /// Resolves the registry. Anonymous callers get 401 for registries that
    /// do not exist, so probing does not reveal which private ones do, and so
    /// Maven and Gradle answer the challenge with their credentials.
    pub async fn resolve(carrack: Arc<Carrack>, ctx: Ctx, org: &str, slug: &str) -> Result<Self> {
        let registry = match carrack.resolve(org, slug).await {
            Ok((_, registry)) if registry.format == RegistryFormat::Maven => registry,
            Ok(_) | Err(Error::NotFound(_)) => {
                return Err(match ctx.principal {
                    Principal::Anonymous => MavenError::unauthorized(),
                    Principal::Token(_) => MavenError::not_found(format!("maven registry {org}/{slug}")),
                });
            }
            Err(err) => return Err(err.into()),
        };
        Ok(Self { carrack, ctx, org: org.to_owned(), registry })
    }

    /// Anonymous callers get 401 so the client sends its credentials; known
    /// callers 403. Pull-through caches refuse every change.
    pub fn authorize(&self, package: Option<&str>, action: Action) -> Result<()> {
        if self.ctx.principal.can(&self.registry, package, action) {
            return match &self.registry.upstream {
                Some(upstream) if action != Action::Read => Err(MavenError::forbidden(format!(
                    "{}/{} is a read-only pull-through cache of {}; deploy to a hosted registry",
                    self.org, self.registry.slug, upstream.url
                ))),
                _ => Ok(()),
            };
        }
        if self.ctx.principal.token().is_none() {
            return Err(MavenError::unauthorized());
        }
        let target = match package {
            Some(package) => format!("{package} in {}/{}", self.org, self.registry.slug),
            None => format!("{}/{}", self.org, self.registry.slug),
        };
        let action = format!("{action:?}").to_lowercase();
        Err(MavenError::forbidden(format!("this token cannot {action} {target}")))
    }

    /// Whether the caller may read the package, for filtering listings.
    pub fn reads(&self, package: &str) -> bool {
        self.ctx.principal.can(&self.registry, Some(package), Action::Read)
    }

    pub fn audit(&self, action: &str, target: &str, details: Value) -> AuditRecord {
        let target = format!("{}/{}/{target}", self.org, self.registry.slug);
        self.ctx.audit(Some(&self.registry.org_id), action, target, details)
    }
}
