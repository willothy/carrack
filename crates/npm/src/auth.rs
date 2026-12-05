//! Registry resolution, `whoami`, and the refusal of `npm login`.

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use carrack_core::{
    Carrack, Ctx,
    auth::Principal,
    model::{Registry, RegistryFormat},
};
use serde_json::json;

use crate::{Handler, NpmError, Result};

/// Resolves an npm registry. Anonymous callers get 401 for registries that do
/// not exist, so probing does not reveal which private registries do.
pub async fn registry(carrack: &Carrack, ctx: &Ctx, org: &str, slug: &str) -> Result<Registry> {
    match carrack.resolve(org, slug).await {
        Ok((_, registry)) if registry.format == RegistryFormat::Npm => Ok(registry),
        Ok(_) | Err(carrack_core::Error::NotFound(_)) => Err(match ctx.principal {
            Principal::Anonymous => NpmError::unauthorized(),
            Principal::Token(_) => NpmError::not_found(format!("npm registry {org}/{slug}")),
        }),
        Err(err) => Err(err.into()),
    }
}

/// Tokens come from the management API, so `npm login` and `npm adduser`
/// (both the web and the legacy flow) get an error that says what to do instead.
pub fn login_unsupported(carrack: &Carrack, org: &str, registry: &Registry) -> NpmError {
    let url = &carrack.config.public_url;
    let host = url.as_str().trim_start_matches(url.scheme()).trim_start_matches("://").trim_end_matches('/');
    NpmError::new(
        StatusCode::NOT_IMPLEMENTED,
        format!(
            "Carrack does not support npm login; create a token with the Carrack management API and add \
             //{host}/npm/{org}/{}/:_authToken=<token> to .npmrc",
            registry.slug
        ),
    )
}

impl Handler<'_> {
    pub(crate) fn whoami(&self) -> Result<Response> {
        let token = self.ctx.principal.token().ok_or_else(NpmError::unauthorized)?;
        Ok(Json(json!({ "username": token.name })).into_response())
    }
}
