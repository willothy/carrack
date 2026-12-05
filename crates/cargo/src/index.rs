//! The sparse index: `config.json` and one file of JSON lines per crate.

use axum::{
    Json,
    body::Body,
    extract::Path,
    http::{HeaderMap, StatusCode, header},
    response::Response,
};
use carrack_core::{
    Digest,
    auth::Action,
    model::{Version, Visibility},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{CargoError, Result, names, registry::Access, upstream};

#[derive(Deserialize)]
pub struct IndexPath {
    path: String,
}

/// `dl` has no `{crate}` markers, so cargo appends `/{crate}/{version}/download`.
/// Private registries set `auth-required` so cargo sends its token on index
/// and download requests too.
pub async fn config(access: Access) -> Result<Json<Value>> {
    access.authorize(None, Action::Read)?;
    let base = access.base_url();
    let mut config = json!({ "dl": format!("{base}/api/v1/crates"), "api": base });
    if access.registry.visibility == Visibility::Private {
        config["auth-required"] = Value::Bool(true);
    }
    Ok(Json(config))
}

/// One line per version in publish order, with the current yank state.
/// Pull-through caches serve their upstream's file.
pub async fn file(access: Access, Path(IndexPath { path }): Path<IndexPath>, headers: HeaderMap) -> Result<Response> {
    let name = path.rsplit('/').next().unwrap_or_default();
    if names::validate(name).is_err() || names::index_path(name) != path {
        return Err(CargoError::not_found(format!("index file {path}")));
    }
    if access.registry.upstream.is_some() {
        return upstream::index_file(&access, name, &path, &headers).await;
    }
    let package = access.find_crate(name, Action::Read).await?;
    let versions = access.carrack.meta.list_versions(&package.id).await?;
    if versions.is_empty() {
        return Err(CargoError::not_found(format!("crate `{name}`")));
    }
    Ok(respond(lines(versions), &headers))
}

pub fn lines(versions: Vec<Version>) -> String {
    let mut body = String::new();
    for version in versions {
        let mut entry = version.metadata;
        entry["yanked"] = Value::Bool(version.yanked);
        body.push_str(&entry.to_string());
        body.push('\n');
    }
    body
}

/// An index file with an `ETag`, or 304 when cargo already has it.
pub fn respond(body: String, headers: &HeaderMap) -> Response {
    let etag = format!("\"{}\"", Digest::sha256(body.as_bytes()).hex());
    let response = Response::builder().header(header::ETAG, &etag);
    if headers.get(header::IF_NONE_MATCH).is_some_and(|value| value.as_bytes() == etag.as_bytes()) {
        return response.status(StatusCode::NOT_MODIFIED).body(Body::empty()).expect("valid response");
    }
    response
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::from(body))
        .expect("valid response")
}
