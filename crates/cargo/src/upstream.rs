//! Pull-through caching of another cargo sparse registry
//! (`https://index.crates.io`).
//!
//! Index files are documents cached with the registry's TTL and served as
//! the upstream wrote them; `config.json` stays Gantry's own, so downloads
//! come back here. A `.crate` is fetched from the upstream's `dl` the first
//! time it is downloaded, checked against the index line's `cksum`, and
//! recorded as an ordinary version whose metadata is that line.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use futures::{StreamExt, TryStreamExt};
use gantry_core::{
    Digest, Error, Gantry,
    audit::{Actor, AuditRecord},
    auth::Action,
    digest::Algorithm,
    model::{BlobLink, Publish, RefKind, Registry, VersionRef},
    outbound,
    upstream::{self, CACHE_HEADER, CacheStatus, Document, Fetched, Source},
};
use serde_json::Value;
use url::Url;

use crate::{CargoError, Result, names, registry::Access};

/// Fetches `path` below the upstream index, sending the registry's token
/// (cargo's bare `Authorization` header) when it has one.
async fn upstream_document(gantry: &Arc<Gantry>, registry: &Registry, path: &str) -> Result<Option<Document>, Error> {
    let upstream = registry.upstream.as_ref().ok_or_else(|| Error::internal("not a pull-through cache"))?;
    let url = format!("{}/{path}", upstream.url.trim_end_matches('/'));
    let credentials = gantry.upstream.credentials(registry)?;
    upstream::document(gantry, registry, &format!("index/{path}"), move |http| {
        let request = http.get(&url).map_err(Error::upstream)?;
        Ok(match credentials {
            Some(credentials) => request.header(header::AUTHORIZATION, credentials.password),
            None => request,
        })
    })
    .await
}

fn with_status(mut response: Response, status: CacheStatus) -> Response {
    response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static(status.as_str()));
    response
}

/// Serves an index file. With the upstream down and nothing cached for the
/// crate, the versions cached so far are served instead.
pub async fn index_file(access: &Access, name: &str, path: &str, headers: &HeaderMap) -> Result<Response> {
    access.authorize(Some(name), Action::Read)?;
    let document = match upstream_document(&access.gantry, &access.registry, path).await {
        Ok(Some(document)) => document,
        Ok(None) => return Err(CargoError::not_found(format!("crate `{name}`"))),
        Err(Error::Upstream(message)) => {
            tracing::warn!(krate = name, error = %message, "upstream unavailable; serving the cached versions");
            let package = access.gantry.meta.package_by_folded_name(&access.registry.id, name).await?;
            let versions = match &package {
                Some(package) => access.gantry.meta.list_versions(&package.id).await?,
                None => Vec::new(),
            };
            if versions.is_empty() {
                return Err(Error::Upstream(message).into());
            }
            let body = crate::index::lines(versions);
            return Ok(with_status(crate::index::respond(body, headers), CacheStatus::Stale));
        }
        Err(err) => return Err(err.into()),
    };
    let body = String::from_utf8(document.body.to_vec())
        .map_err(|_| Error::upstream(format!("the index file of `{name}` is not UTF-8")))?;
    Ok(with_status(crate::index::respond(body, headers), document.status))
}

/// The index line of `name@version` from the cached or upstream index file.
async fn index_line(access: &Access, name: &str, version: &str) -> Result<Value> {
    let path = names::index_path(name);
    let document = upstream_document(&access.gantry, &access.registry, &path)
        .await?
        .ok_or_else(|| CargoError::not_found(format!("crate `{name}`")))?;
    document
        .body
        .split(|b| *b == b'\n')
        .filter_map(|line| serde_json::from_slice::<Value>(line).ok())
        .find(|line| line.get("vers").and_then(Value::as_str) == Some(version))
        .ok_or_else(|| CargoError::not_found(format!("crate `{name}@{version}`")))
}

/// The `.crate` URL from the upstream's `dl` template, as cargo builds it.
fn download_url(dl: &str, name: &str, version: &str, cksum: &str) -> String {
    let markers = ["{crate}", "{version}", "{prefix}", "{lowerprefix}", "{sha256-checksum}"];
    if !markers.iter().any(|m| dl.contains(m)) {
        return format!("{}/{name}/{version}/download", dl.trim_end_matches('/'));
    }
    let prefix = match name.len() {
        1 => "1".to_owned(),
        2 => "2".to_owned(),
        3 => format!("3/{}", &name[..1]),
        _ => format!("{}/{}", &name[..2], &name[2..4]),
    };
    dl.replace("{crate}", name)
        .replace("{version}", version)
        .replace("{lowerprefix}", &prefix.to_ascii_lowercase())
        .replace("{prefix}", &prefix)
        .replace("{sha256-checksum}", cksum)
}

/// Fetches a `.crate` the cache does not have yet.
pub async fn download(access: &Access, name: &str, version: &str) -> Result<Response> {
    access.authorize(Some(name), Action::Read)?;
    let mut line = index_line(access, name, version).await?;
    let name = line.get("name").and_then(Value::as_str).unwrap_or(name).to_owned();
    let cksum = line.get("cksum").and_then(Value::as_str).unwrap_or_default().to_owned();
    let expected: Digest = format!("sha256:{cksum}")
        .parse()
        .map_err(|_| Error::upstream(format!("the index line of `{name}@{version}` has no valid cksum")))?;
    let config = upstream_document(&access.gantry, &access.registry, "config.json")
        .await?
        .ok_or_else(|| Error::upstream("the upstream index has no config.json"))?;
    let config: Value = serde_json::from_slice(&config.body)
        .map_err(|err| Error::upstream(format!("the upstream's config.json is not JSON: {err}")))?;
    let dl = config
        .get("dl")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::upstream("the upstream's config.json has no dl"))?;
    let url: Url = download_url(dl, &name, version, &cksum)
        .parse()
        .map_err(|_| Error::upstream(format!("the upstream's dl {dl:?} does not make a URL")))?;
    // The token goes only to the index's own origin, as cargo sends it.
    let index: Option<Url> = access.registry.upstream.as_ref().and_then(|u| u.url.parse().ok());
    let token = match index.is_some_and(|index| index.origin() == url.origin()) {
        true => access.gantry.upstream.credentials(&access.registry)?.map(|c| c.password),
        false => None,
    };
    if let Some(fields) = line.as_object_mut() {
        fields.remove("yanked");
    }

    let http = access.gantry.upstream.http.clone();
    let open = move || async move {
        let mut request = http.get(url.as_str()).map_err(Error::upstream)?;
        if let Some(token) = token {
            request = request.header(header::AUTHORIZATION, token);
        }
        let response = request.send().await.map_err(|err| Error::upstream(outbound::describe(err)))?;
        match response.status() {
            StatusCode::NOT_FOUND => Err(Error::not_found(format!("{url}"))),
            status if status.is_success() => Ok(Source {
                size: response.content_length(),
                body: response.bytes_stream().map_err(|err| Error::upstream(outbound::describe(err))).boxed(),
            }),
            status => Err(Error::upstream(format!("{url} answered {status}"))),
        }
    };
    let wanted = expected.clone();
    let check = move |actual: &Digest, _: u64| match actual == &wanted {
        true => Ok(()),
        false => Err(Error::upstream(format!(
            "the upstream sent a .crate whose checksum is {actual}, not the index's {wanted}; refusing to cache it"
        ))),
    };
    let (gantry, registry) = (access.gantry.clone(), access.registry.clone());
    let target = format!("{}/{}/{name}@{version}", access.org, access.registry.slug);
    let (package, number) = (name.clone(), version.to_owned());
    let record = move |digest: Digest, size: u64| async move {
        let size = size as i64;
        let link = BlobLink { digest: digest.clone(), size, media_type: Some("application/gzip".to_owned()) };
        gantry.link_blob(&registry, &package, &link).await?;
        let audit = AuditRecord {
            org_id: Some(registry.org_id.clone()),
            actor: Actor::system(),
            action: "version.cache".to_owned(),
            target,
            details: serde_json::json!({ "upstream": registry.upstream.as_ref().map(|u| &u.url), "size": size }),
            ip: None,
            user_agent: None,
        };
        let publish = Publish {
            registry_id: registry.id.clone(),
            package_name: package,
            version: number,
            digest: Some(digest.clone()),
            size,
            metadata: line,
            refs: vec![VersionRef { kind: RefKind::Blob, digest }],
            tags: Vec::new(),
            created_by: None,
        };
        gantry.meta.publish(&publish, &audit).await.map(drop)
    };
    let key = format!("{}/crate/{}@{version}", access.registry.id, name.to_ascii_lowercase());
    match upstream::fetch_blob(&access.gantry, key, Algorithm::Sha256, open, check, record).await? {
        Fetched::Streaming { size, body } => {
            let mut response = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/gzip")
                .header(CACHE_HEADER, CacheStatus::Miss.as_str());
            if let Some(size) = size {
                response = response.header(header::CONTENT_LENGTH, size);
            }
            Ok(response.body(Body::from_stream(body)).expect("valid response"))
        }
        Fetched::Stored => {
            let read = access.gantry.blobs.get(&expected, None).await?;
            Ok(Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/gzip")
                .header(header::CONTENT_LENGTH, read.size)
                .header(CACHE_HEADER, CacheStatus::Miss.as_str())
                .body(Body::from_stream(read.stream))
                .expect("valid response"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn download_urls() {
        assert_eq!(
            download_url("https://static.crates.io/crates", "serde", "1.0.0", "ab"),
            "https://static.crates.io/crates/serde/1.0.0/download"
        );
        assert_eq!(
            download_url(
                "https://dl.example/{prefix}/{lowerprefix}/{crate}-{version}.crate?c={sha256-checksum}",
                "Abcd",
                "2.0.0",
                "ff"
            ),
            "https://dl.example/Ab/cd/ab/cd/Abcd-2.0.0.crate?c=ff"
        );
        assert_eq!(download_url("https://dl.example/{prefix}/{crate}", "ab", "1.0.0", ""), "https://dl.example/2/ab");
        assert_eq!(
            download_url("https://dl.example/{prefix}/{crate}", "Xyz", "1.0.0", ""),
            "https://dl.example/3/X/Xyz"
        );
    }
}
