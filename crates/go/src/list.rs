//! `@v/list` and `@latest`: the versions a registry has for a module.

use axum::{
    Json,
    http::{HeaderValue, header},
    response::{IntoResponse, Response},
};
use carrack_core::{auth::Action, model::Version, upstream::CACHE_HEADER};

use crate::{GoError, Result, access::Access, download, metadata::Metadata, upstream, version};

/// Tagged versions, oldest first, one per line. Pseudo-versions are left
/// out: the go command lists only tags and asks `@latest` when there are none.
pub fn body(versions: &[Version]) -> String {
    let mut tagged: Vec<&str> =
        versions.iter().map(|v| v.version.as_str()).filter(|v| !version::is_pseudo(v)).collect();
    tagged.sort_by(|a, b| version::compare(a, b));
    tagged.into_iter().map(|v| format!("{v}\n")).collect()
}

/// The version `@latest` answers with: the highest release, else the
/// highest pre-release, else the newest pseudo-version.
pub fn latest(versions: &[Version]) -> Option<&Version> {
    let rank = |v: &Version| match version::parse(&v.version) {
        Some(_) if version::is_pseudo(&v.version) => 0,
        Some(parsed) if parsed.pre.is_empty() => 2,
        Some(_) => 1,
        None => -1,
    };
    versions
        .iter()
        .filter(|v| rank(v) >= 0)
        .max_by(|a, b| rank(a).cmp(&rank(b)).then_with(|| version::compare(&a.version, &b.version)))
}

pub fn text(body: String) -> Response {
    ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response()
}

async fn versions(access: &Access, module: &str) -> Result<Option<Vec<Version>>> {
    match access.package(module).await? {
        Some(package) => Ok(Some(access.carrack.meta.list_versions(&package.id).await?)),
        None => Ok(None),
    }
}

pub async fn list(access: &Access, module: &str) -> Result<Response> {
    access.authorize(Some(module), Action::Read)?;
    if access.registry.upstream.is_some() {
        return upstream::list(access, module).await;
    }
    match versions(access, module).await? {
        Some(versions) => Ok(text(body(&versions))),
        None => Err(GoError::not_found(format!("not found: module {module}"))),
    }
}

pub async fn latest_info(access: &Access, module: &str) -> Result<Response> {
    access.authorize(Some(module), Action::Read)?;
    if access.registry.upstream.is_some() {
        return upstream::latest(access, module).await;
    }
    let versions = versions(access, module).await?.unwrap_or_default();
    let found = latest(&versions).ok_or_else(|| GoError::not_found(format!("not found: module {module}")))?;
    download::info_of(found)
}

/// Serves versions cached so far when the upstream cannot be reached.
pub async fn stale(access: &Access, module: &str, latest_only: bool) -> Result<Option<Response>> {
    let versions = versions(access, module).await?.unwrap_or_default();
    if versions.is_empty() {
        return Ok(None);
    }
    let mut response = match latest_only {
        false => text(body(&versions)),
        true => match latest(&versions).and_then(Metadata::of) {
            Some(metadata) => Json(metadata.info).into_response(),
            None => return Ok(None),
        },
    };
    response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static("stale"));
    Ok(Some(response))
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use serde_json::Value;

    use super::*;

    fn versions(numbers: &[&str]) -> Vec<Version> {
        numbers
            .iter()
            .map(|n| Version {
                id: n.to_string(),
                package_id: "p".into(),
                version: n.to_string(),
                digest: None,
                size: 0,
                metadata: Value::Null,
                yanked: false,
                created_at: Utc::now(),
                created_by: None,
            })
            .collect()
    }

    #[test]
    fn lists_tags_in_order() {
        let all = versions(&["v1.10.0", "v0.0.0-20261205120000-abcdef123456", "v1.2.0", "v1.2.0-rc.1"]);
        assert_eq!(body(&all), "v1.2.0-rc.1\nv1.2.0\nv1.10.0\n");
        assert_eq!(latest(&all).unwrap().version, "v1.10.0");
    }

    #[test]
    fn latest_prefers_releases_then_prereleases_then_pseudo_versions() {
        let pre = versions(&["v1.0.0-rc.1", "v0.0.0-20261205120000-abcdef123456"]);
        assert_eq!(latest(&pre).unwrap().version, "v1.0.0-rc.1");
        let pseudo = versions(&["v0.0.0-20261205120000-abcdef123456", "v0.0.0-20261206120000-bbbbbbbbbbbb"]);
        assert_eq!(latest(&pseudo).unwrap().version, "v0.0.0-20261206120000-bbbbbbbbbbbb");
        assert_eq!(body(&pseudo), "");
        assert!(latest(&[]).is_none());
    }
}
