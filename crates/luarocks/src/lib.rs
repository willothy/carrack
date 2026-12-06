//! A LuaRocks rocks server on Carrack's package model.
//!
//! Registry `<org>/<registry>` is served under `/luarocks/<org>/<registry>/`,
//! the URL clients use as a rocks server: manifests (`manifest`,
//! `manifest-<lua>`, and their `.zip` and `.json` forms), rockspecs, and
//! rocks at their luarocks.org file names, luarocks.org's upload API under
//! `api/`, and a plain `PUT` of any file. A rock (lowercased package name) is
//! a package and each rockspec revision a version, whose rocks and
//! signatures are added to it as they are uploaded (see [`publish`]).
//! Manifests are kept up to date from the audit log (see [`manifest`]).

mod api;
mod download;
mod error;
mod lua;
mod manifest;
mod names;
mod publish;
mod registry;
mod rock;
mod rockspec;
mod upload;
mod upstream;
mod vers;

use std::{borrow::Cow, collections::HashMap, sync::Arc};

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::Method,
    response::{IntoResponse, Response},
    routing::any,
};
use carrack_core::{
    Carrack,
    format::{Format, MatchedRoute},
    model::RegistryFormat,
};

pub use error::LuaRocksError;
use names::File;
use registry::Access;

type Result<T, E = LuaRocksError> = std::result::Result<T, E>;

pub struct LuaRocks;

/// What the routes share: Carrack, and each registry's manifest on this
/// replica.
pub struct Server {
    carrack: Arc<Carrack>,
    manifests: manifest::Manifests,
}

impl Format for LuaRocks {
    fn format(&self) -> RegistryFormat {
        RegistryFormat::LuaRocks
    }

    fn router(&self, carrack: Arc<Carrack>) -> Router {
        let server = Arc::new(Server { carrack, manifests: manifest::Manifests::default() });
        Router::new()
            .route("/luarocks/{org}/{registry}/{*path}", any(dispatch))
            // Rocks are read whole (`publish::MAX_ROCK`); multipart uploads add their framing.
            .layer(DefaultBodyLimit::max(publish::MAX_ROCK + 64 * 1024))
            .with_state(server)
    }
}

/// The request path with the upload API's key replaced, for logs:
/// `/luarocks/acme/rocks/api/1/<key>/upload` keeps the key out of them.
pub fn redact_path(path: &str) -> Cow<'_, str> {
    let parts: Vec<&str> = path.splitn(8, '/').collect();
    match parts.as_slice() {
        ["", "luarocks", _, _, "api", "1", key, ..] if *key != "bearer" => {
            let mut parts = parts.clone();
            parts[6] = "<key>";
            Cow::Owned(parts.join("/"))
        }
        _ => Cow::Borrowed(path),
    }
}

async fn dispatch(State(server): State<Arc<Server>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    let mut segments = path.strip_prefix("/luarocks/").unwrap_or_default().splitn(3, '/');
    let (org, registry, rest) =
        (segments.next().unwrap_or_default(), segments.next().unwrap_or_default(), segments.next().unwrap_or_default());
    let query: HashMap<String, String> = request
        .uri()
        .query()
        .map(|q| url::form_urlencoded::parse(q.as_bytes()).into_owned().collect())
        .unwrap_or_default();
    let method = request.method().clone();
    let api: Vec<&str> = rest.strip_prefix("api/").map(|a| a.split('/').collect()).unwrap_or_default();
    let (template, result) = match api.as_slice() {
        ["tool_version"] => {
            ("/luarocks/{org}/{registry}/api/tool_version", Ok(api::tool_version(&query).into_response()))
        }
        ["1", key, method_path @ ..] if !method_path.is_empty() => {
            let template = match method_path {
                ["status"] => "/luarocks/{org}/{registry}/api/1/{key}/status",
                ["check_rockspec"] => "/luarocks/{org}/{registry}/api/1/{key}/check_rockspec",
                ["upload"] => "/luarocks/{org}/{registry}/api/1/{key}/upload",
                ["upload_rock", _] => "/luarocks/{org}/{registry}/api/1/{key}/upload_rock/{id}",
                _ => "/luarocks/{org}/{registry}/api/1/{key}/{method}",
            };
            let result = async {
                let ip = server.carrack.client_ip(request.headers(), request.extensions());
                let access = api::access(&server, org, registry, key, request.headers(), ip).await?;
                match (method_path, &method) {
                    (["status"], _) => Ok(api::status(&access).into_response()),
                    (["check_rockspec"], _) => Ok(api::check_rockspec(&access, &query).await?.into_response()),
                    (["upload"], &Method::POST) => Ok(api::upload_rockspec(&access, request).await?.into_response()),
                    (["upload_rock", id], &Method::POST) => {
                        let id = (*id).to_owned();
                        Ok(api::upload_rock(&access, &id, request).await?.into_response())
                    }
                    _ => Err(LuaRocksError::not_found(format!("API method {}", method_path.join("/")))),
                }
            }
            .await;
            (template, result)
        }
        _ => {
            let file = names::parse(rest);
            let template = match &file {
                Some(File::Manifest { .. }) => "/luarocks/{org}/{registry}/{manifest}",
                Some(File::Rock(f)) if f.key == "rockspec" => "/luarocks/{org}/{registry}/{rockspec}",
                Some(File::Rock(f)) if f.is_signature() => "/luarocks/{org}/{registry}/{signature}",
                Some(File::Rock(_)) => "/luarocks/{org}/{registry}/{rock}",
                None => "/luarocks/{org}/{registry}/{file}",
            };
            let result = async {
                let ctx = server.carrack.context(request.headers(), request.extensions()).await?;
                let access = Access::resolve(&server, org, registry, ctx).await?;
                let Some(file) = file else {
                    return Err(LuaRocksError::not_found(format!("{rest:?} in {org}/{registry}")));
                };
                match (&method, file) {
                    (&Method::GET | &Method::HEAD, File::Manifest { lua, form }) => {
                        download::manifest(&access, lua.as_deref(), form, request.headers()).await
                    }
                    (&Method::GET | &Method::HEAD, File::Rock(file)) => download::file(&access, &file).await,
                    (&Method::PUT, file) => {
                        let status = upload::put(&access, file, request.into_body()).await?;
                        Ok((status, axum::Json(serde_json::json!({ "ok": true }))).into_response())
                    }
                    _ => Err(LuaRocksError::new(
                        axum::http::StatusCode::METHOD_NOT_ALLOWED,
                        "unsupported method; delete versions through the management API",
                    )),
                }
            }
            .await;
            (template, result)
        }
    };
    let mut response = result.unwrap_or_else(IntoResponse::into_response);
    response.extensions_mut().insert(MatchedRoute(template));
    response
}

#[cfg(test)]
mod tests {
    use super::redact_path;

    #[test]
    fn redacts_keys() {
        assert_eq!(
            redact_path("/luarocks/acme/rocks/api/1/cks_secret/upload"),
            "/luarocks/acme/rocks/api/1/<key>/upload"
        );
        assert_eq!(
            redact_path("/luarocks/acme/rocks/api/1/cks_secret/upload_rock/12"),
            "/luarocks/acme/rocks/api/1/<key>/upload_rock/12"
        );
        assert_eq!(redact_path("/luarocks/acme/rocks/api/1/bearer/status"), "/luarocks/acme/rocks/api/1/bearer/status");
        assert_eq!(redact_path("/luarocks/acme/rocks/manifest"), "/luarocks/acme/rocks/manifest");
        assert_eq!(redact_path("/npm/acme/js/api/1/x/y"), "/npm/acme/js/api/1/x/y");
    }
}
