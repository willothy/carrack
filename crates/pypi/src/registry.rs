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
    model::{Package, Registry, RegistryFormat},
};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use serde_json::Value;

use crate::{PypiError, Result, names};

/// Everything but unreserved characters is escaped in file URLs.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

#[derive(Deserialize)]
struct RegistryPath {
    org: String,
    registry: String,
}

/// An authenticated request against one PyPI registry.
pub struct Access {
    pub carrack: Arc<Carrack>,
    pub ctx: Ctx,
    pub org: String,
    pub registry: Registry,
}

impl FromRequestParts<Arc<Carrack>> for Access {
    type Rejection = PypiError;

    /// Anonymous callers get 401 for registries that do not exist, so
    /// clients retry with credentials instead of learning which exist.
    async fn from_request_parts(parts: &mut Parts, carrack: &Arc<Carrack>) -> Result<Self> {
        let Path(path) = Path::<RegistryPath>::from_request_parts(parts, carrack)
            .await
            .map_err(|err| PypiError::invalid(err.body_text()))?;
        let ctx = carrack.context(&parts.headers, &parts.extensions).await?;
        let anonymous = ctx.principal.token().is_none();
        let registry = match carrack.resolve(&path.org, &path.registry).await {
            Ok((_, registry)) if registry.format == RegistryFormat::Pypi => registry,
            Ok(_) | Err(Error::NotFound(_)) if anonymous => return Err(PypiError::unauthorized()),
            Ok(_) | Err(Error::NotFound(_)) => {
                return Err(PypiError::not_found(format!("PyPI registry {}/{}", path.org, path.registry)));
            }
            Err(err) => return Err(err.into()),
        };
        Ok(Self { carrack: carrack.clone(), ctx, org: path.org, registry })
    }
}

impl Access {
    /// Anonymous callers get 401 so clients send credentials; known callers
    /// 403. Pull-through caches refuse every change.
    pub fn authorize(&self, project: Option<&str>, action: Action) -> Result<()> {
        if self.ctx.principal.can(&self.registry, project, action) {
            return match &self.registry.upstream {
                Some(upstream) if action != Action::Read => Err(PypiError::new(
                    StatusCode::FORBIDDEN,
                    format!(
                        "{}/{} is a read-only pull-through cache of {}; upload to a hosted registry",
                        self.org, self.registry.slug, upstream.url
                    ),
                )),
                _ => Ok(()),
            };
        }
        if self.ctx.principal.token().is_none() {
            return Err(PypiError::unauthorized());
        }
        let target = match project {
            Some(project) => format!("project {project} in {}/{}", self.org, self.registry.slug),
            None => format!("registry {}/{}", self.org, self.registry.slug),
        };
        let action = format!("{action:?}").to_lowercase();
        Err(PypiError::new(StatusCode::FORBIDDEN, format!("this token cannot {action} {target}")))
    }

    /// The package of a project, by any spelling of its name, after checking
    /// the caller may perform `action` on it.
    pub async fn find_project(&self, project: &str, action: Action) -> Result<Package> {
        let name = names::normalize(project);
        self.authorize(Some(&name), action)?;
        self.carrack
            .meta
            .package(&self.registry.id, &name)
            .await?
            .ok_or_else(|| PypiError::not_found(format!("project {name}")))
    }

    /// The registry's base URL: `/simple/` and `/legacy/` are below it.
    pub fn base_url(&self) -> String {
        let public = self.carrack.config.public_url.as_str().trim_end_matches('/');
        format!("{public}/pypi/{}/{}", self.org, self.registry.slug)
    }

    /// Where Carrack serves a file of a project.
    pub fn file_url(&self, project: &str, filename: &str) -> String {
        format!("{}/files/{project}/{}", self.base_url(), utf8_percent_encode(filename, PATH_SEGMENT))
    }

    pub fn audit(&self, action: &str, project: &str, filename: &str, details: Value) -> AuditRecord {
        let target = format!("{}/{}/{project}@{filename}", self.org, self.registry.slug);
        self.ctx.audit(Some(&self.registry.org_id), action, target, details)
    }
}
