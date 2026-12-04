//! The `/v2/` ping, the Docker bearer-token handshake, and per-repository
//! authorization.

use std::{sync::Arc, time::Duration};

use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use gantry_core::{
    Ctx, Gantry,
    auth::{Action, Principal},
    model::{Registry, RegistryFormat},
};
use serde_json::json;

use crate::{OciError, Result, finish, names};

const SESSION_TTL: Duration = Duration::from_secs(900);

/// The resolved target of a repository request.
pub struct Repo<'a> {
    pub name: names::RepoName<'a>,
    pub registry: Registry,
}

pub fn challenge(gantry: &Gantry, scope: Option<&str>) -> HeaderValue {
    let url = &gantry.config.public_url;
    let realm = url.join("v2/token").map(|u| u.to_string()).unwrap_or_default();
    let mut value = format!("Bearer realm=\"{realm}\",service=\"{}\"", url.host_str().unwrap_or("gantry"));
    if let Some(scope) = scope {
        value.push_str(&format!(",scope=\"{scope}\""));
    }
    HeaderValue::from_str(&value).expect("challenge is a valid header")
}

/// `/v2/` tells clients the API exists and whether their credentials work.
pub async fn base(State(gantry): State<Arc<Gantry>>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let result = if parts.headers.contains_key(header::AUTHORIZATION) {
        match gantry.context(&parts.headers, &parts.extensions).await {
            Ok(_) => Ok(Json(json!({})).into_response()),
            Err(err) => Err(err.into()),
        }
    } else {
        Err(OciError::unauthorized())
    };
    finish(&gantry, None, result)
}

/// The token endpoint of the Docker bearer handshake. Credentials are a
/// Gantry token in Basic auth; no credentials yields an anonymous session.
pub async fn token(State(gantry): State<Arc<Gantry>>, request: Request) -> Response {
    let (parts, _) = request.into_parts();
    let result = match gantry.context(&parts.headers, &parts.extensions).await {
        Ok(ctx) => {
            let token = gantry.sessions.issue(ctx.principal.token().map(|t| t.id.as_str()), SESSION_TTL);
            Ok(Json(json!({
                "token": token,
                "access_token": token,
                "expires_in": SESSION_TTL.as_secs(),
                "issued_at": chrono::Utc::now().to_rfc3339(),
            }))
            .into_response())
        }
        Err(err) => Err(err.into()),
    };
    finish(&gantry, None, result)
}

/// Resolves a repository and checks the caller may perform `action` on it.
/// Anonymous callers get 401 so clients run the token handshake; known
/// callers get 403, or 404 for registries that do not exist.
pub async fn authorize<'a>(gantry: &Gantry, ctx: &Ctx, name: &'a str, action: Action) -> Result<Repo<'a>> {
    let name = names::split(name).ok_or_else(|| OciError::name_invalid(format!("invalid repository name {name:?}")))?;
    let anonymous = matches!(ctx.principal, Principal::Anonymous);
    let registry = match gantry.resolve(name.org, name.registry).await {
        Ok((_, registry)) if registry.format == RegistryFormat::Oci => registry,
        Ok(_) | Err(gantry_core::Error::NotFound(_)) => {
            return Err(if anonymous { OciError::unauthorized() } else { OciError::name_unknown() });
        }
        Err(err) => return Err(err.into()),
    };
    if !ctx.principal.can(&registry, Some(name.package), action) {
        return Err(if anonymous { OciError::unauthorized() } else { OciError::denied() });
    }
    Ok(Repo { name, registry })
}
