//! Pull-through caching of another module proxy (`https://proxy.golang.org`).
//!
//! `@v/list` and `@latest` change upstream, so they are documents cached
//! with the registry's TTL. A version's `.info` and `.mod` never change and
//! are kept as upstream entries the first time they are asked for: the go
//! command reads go.mod files of many versions it never downloads. A zip
//! becomes an ordinary version the first time it is downloaded. go.mod
//! files and zips are checked against the checksum database before anyone
//! is served them; an upstream 404 or 410 is passed on with its message, so
//! the go command moves to the next proxy as it would have.

use axum::{
    body::Body,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use carrack_core::{
    Digest, Error,
    audit::{Actor, AuditRecord},
    digest::Algorithm,
    model::{BlobLink, Publish, RefKind, RegistryFormat, VersionRef},
    outbound,
    upstream::{self, CACHE_HEADER, CacheStatus, Fetched, Source, UpstreamEntry},
};
use chrono::Utc;
use futures::StreamExt;
use serde_json::{Value, json};

use crate::{
    GoError, Result,
    access::Access,
    checksum,
    download::{self, File},
    list,
    metadata::Metadata,
    modzip, path, version,
};

/// The largest `.info` or `.mod` a cache reads: the go command's go.mod limit.
const MAX_SMALL_FILE: usize = 16 << 20;
/// The largest `@v/list` or `@latest` a cache reads.
const MAX_DOCUMENT: u64 = 4 << 20;

fn with_status(mut response: Response, status: CacheStatus) -> Response {
    response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static(status.as_str()));
    response
}

/// `<upstream>/<escaped module>/<rest>`.
fn url(access: &Access, module: &str, rest: &str) -> Result<String> {
    let upstream = access.registry.upstream.as_ref().ok_or_else(|| Error::internal("not a pull-through cache"))?;
    Ok(format!("{}/{}/{rest}", upstream.url.trim_end_matches('/'), path::escape(module)))
}

/// A GET to the upstream, with the registry's credentials as Basic auth.
fn request(access: &Access, url: &str) -> std::result::Result<reqwest::RequestBuilder, Error> {
    let credentials = access.carrack.upstream.credentials(&access.registry)?;
    let request = access.carrack.upstream.http.get(url).map_err(Error::upstream)?;
    Ok(match credentials {
        Some(c) => request.basic_auth(c.username.unwrap_or_default(), Some(c.password)),
        None => request,
    })
}

/// The upstream's 404 or 410 with its message, which the go command shows.
fn missing(status: StatusCode, body: &[u8]) -> GoError {
    let message = String::from_utf8_lossy(body).trim().to_owned();
    GoError::new(status, if message.is_empty() { status.to_string() } else { message })
}

/// Serves a mutable document (`@v/list`, `@latest`) from the cache or the
/// upstream; with the upstream down and nothing cached, what was cached of
/// the module so far.
async fn document(access: &Access, module: &str, rest: &str, latest: bool) -> Result<Response> {
    let url = url(access, module, rest)?;
    let builder = request(access, &url)?;
    let key = format!("{}/{module}", if latest { "latest" } else { "list" });
    match upstream::document_within(&access.carrack, &access.registry, &key, MAX_DOCUMENT, move |_| Ok(builder)).await {
        Ok(Some(document)) => {
            let response = match latest {
                true => ([(header::CONTENT_TYPE, "application/json")], document.body).into_response(),
                false => ([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], document.body).into_response(),
            };
            Ok(with_status(response, document.status))
        }
        Ok(None) => Err(GoError::not_found(format!("not found: {url}"))),
        Err(Error::Upstream(message)) => {
            tracing::warn!(module, error = %message, "upstream unavailable; serving the cached versions");
            list::stale(access, module, latest).await?.ok_or_else(|| Error::Upstream(message).into())
        }
        Err(err) => Err(err.into()),
    }
}

/// Modules in `CARRACK_GO_PRIVATE` are never asked of the upstream: a public
/// module at a private path must not be able to stand in for the real one.
fn refuse_private(access: &Access, module: &str) -> Result<()> {
    match checksum::matches_prefix(&access.config.private, module) {
        true => Err(GoError::not_found(format!(
            "not found: {module} is private (CARRACK_GO_PRIVATE), so {}/{} does not ask its upstream",
            access.org, access.registry.slug
        ))),
        false => Ok(()),
    }
}

pub async fn list(access: &Access, module: &str) -> Result<Response> {
    refuse_private(access, module)?;
    document(access, module, "@v/list", false).await
}

pub async fn latest(access: &Access, module: &str) -> Result<Response> {
    refuse_private(access, module)?;
    document(access, module, "@latest", true).await
}

/// A version's `.info` or `.mod` from its upstream entry, or fetched and,
/// for `.mod`, checked against the checksum database. Only canonical
/// versions are kept: `.info` for a branch or commit moves.
async fn small_file(access: &Access, module: &str, number: &str, file: File) -> Result<(Bytes, CacheStatus)> {
    let (kind, extension) = if file == File::Info { ("info", "info") } else { ("mod", "mod") };
    let key = format!("{kind}/{module}@{number}");
    let carrack = &access.carrack;
    let canonical = version::check(module, number).is_ok();
    if canonical && let Some(entry) = carrack.meta.upstream_entry(&access.registry.id, &key).await? {
        match carrack.blobs.read(&entry.digest).await {
            Ok(body) => return Ok((body, CacheStatus::Hit)),
            Err(Error::NotFound(_)) => {}
            Err(err) => return Err(err.into()),
        }
    }
    let url = url(access, module, &format!("@v/{}.{extension}", path::escape(number)))?;
    let response = upstream::send(RegistryFormat::Go, request(access, &url)?).await?;
    let status = response.status();
    let body = checksum::read_capped(response, MAX_SMALL_FILE).await?;
    match status {
        StatusCode::NOT_FOUND | StatusCode::GONE => return Err(missing(status, &body)),
        status if !status.is_success() => return Err(Error::upstream(format!("{url} answered {status}")).into()),
        _ => {}
    }
    if !canonical {
        return Ok((body, CacheStatus::Miss));
    }
    match file {
        File::Info => {
            let info: Value = serde_json::from_slice(&body)
                .map_err(|err| Error::upstream(format!("{url} is not a version's .info: {err}")))?;
            if info.get("Version").and_then(Value::as_str) != Some(number) {
                return Err(Error::upstream(format!("{url} describes another version")).into());
            }
        }
        _ => {
            if let Some(sums) = checksum::sums(access, module, number).await? {
                let actual = modzip::hash_go_mod(&body);
                if sums.go_mod.as_deref() != Some(actual.as_str()) {
                    return Err(Error::upstream(format!(
                        "{module}@{number}/go.mod: checksum mismatch: the upstream sent {actual}, the checksum \
                         database has {}; refusing to cache it",
                        sums.go_mod.as_deref().unwrap_or("no go.mod line")
                    ))
                    .into());
                }
            }
        }
    }
    let digest = carrack.blobs.put_bytes(body.clone(), Algorithm::Sha256).await?;
    let entry = UpstreamEntry {
        registry_id: access.registry.id.clone(),
        key,
        digest,
        size: body.len() as i64,
        etag: None,
        fetched_at: Utc::now(),
    };
    carrack.meta.put_upstream_entry(&entry).await?;
    // A sweep may have collected an identical, unreferenced object between
    // the write and the entry; now that the entry holds it, put it back.
    carrack.blobs.put_bytes(body.clone(), Algorithm::Sha256).await?;
    Ok((body, CacheStatus::Miss))
}

/// A file of a version this cache has not stored as a version yet.
pub async fn get(access: &Access, module: &str, number: &str, file: File) -> Result<Response> {
    refuse_private(access, module)?;
    match file {
        File::Info => {
            let (body, status) = small_file(access, module, number, file).await?;
            Ok(with_status(([(header::CONTENT_TYPE, "application/json")], body).into_response(), status))
        }
        File::Mod => {
            let (body, status) = small_file(access, module, number, file).await?;
            Ok(with_status(([(header::CONTENT_TYPE, "text/plain; charset=utf-8")], body).into_response(), status))
        }
        File::Zip => zip(access, module, number).await,
    }
}

/// Fetches a zip the cache does not have, checks it against the module zip
/// rules and the checksum database, and records it as a version whose
/// metadata holds the upstream's `.info` and the go.mod it verified.
async fn zip(access: &Access, module: &str, number: &str) -> Result<Response> {
    version::check(module, number).map_err(|err| GoError::not_found(format!("not found: {err}")))?;
    let (info, _) = small_file(access, module, number, File::Info).await?;
    let (go_mod, _) = small_file(access, module, number, File::Mod).await?;
    let expected = checksum::sums(access, module, number).await?.map(|sums| sums.zip);
    let info: Value = serde_json::from_slice(&info).unwrap_or_else(|_| json!({ "Version": number }));
    let url = url(access, module, &format!("@v/{}.zip", path::escape(number)))?;

    let builder = request(access, &url)?;
    let open = move || async move {
        let response = upstream::send(RegistryFormat::Go, builder).await?;
        match response.status() {
            status @ (StatusCode::NOT_FOUND | StatusCode::GONE) => Err(Error::not_found(format!("{url} ({status})"))),
            status if status.is_success() => {
                if response.content_length().is_some_and(|size| size > modzip::MAX_ZIP as u64) {
                    return Err(Error::upstream(format!("{url} is over {} MiB", modzip::MAX_ZIP >> 20)));
                }
                let response_size = response.content_length();
                // Stops the transfer the moment it passes the limit, whatever Content-Length said.
                let mut total = 0usize;
                let body = response.bytes_stream().map(move |chunk| {
                    let chunk = chunk.map_err(|err| Error::upstream(outbound::describe(err)))?;
                    total += chunk.len();
                    match total <= modzip::MAX_ZIP {
                        true => Ok(chunk),
                        false => Err(Error::upstream(format!("the zip is over {} MiB", modzip::MAX_ZIP >> 20))),
                    }
                });
                Ok(Source { size: response_size, body: body.boxed() })
            }
            status => Err(Error::upstream(format!("{url} answered {status}"))),
        }
    };
    let check = |_: &Digest, size: u64| match size as usize <= modzip::MAX_ZIP {
        true => Ok(()),
        false => Err(Error::upstream(format!("the upstream sent a zip over {} MiB", modzip::MAX_ZIP >> 20))),
    };
    let (carrack, registry) = (access.carrack.clone(), access.registry.clone());
    let target = format!("{}/{}/{module}@{number}", access.org, access.registry.slug);
    let (module_, number_) = (module.to_owned(), number.to_owned());
    let record = move |digest: Digest, size: u64| async move {
        let data = carrack.blobs.read(&digest).await?;
        let (m, n) = (module_.clone(), number_.clone());
        let checked = tokio::task::spawn_blocking(move || modzip::check(&m, &n, &data))
            .await
            .map_err(|err| Error::internal(format!("checking a module zip failed: {err}")))?
            .map_err(|err| Error::upstream(format!("{module_}@{number_}: the upstream sent an invalid zip: {err}")))?;
        if let Some(expected) = &expected
            && expected.as_deref() != Some(checked.hash.as_str())
        {
            return Err(Error::upstream(format!(
                "{module_}@{number_}: checksum mismatch: the upstream sent {}, the checksum database has {}; \
                 refusing to cache it",
                checked.hash,
                expected.as_deref().unwrap_or("no line for the zip")
            )));
        }
        let go_mod_digest = carrack.blobs.put_bytes(go_mod.clone(), Algorithm::Sha256).await?;
        let links = [
            (digest.clone(), size as i64, "application/zip"),
            (go_mod_digest.clone(), go_mod.len() as i64, "text/plain; charset=utf-8"),
        ];
        for (digest, size, media_type) in links {
            let link = BlobLink { digest, size, media_type: Some(media_type.to_owned()) };
            carrack.link_blob(&registry, &module_, &link).await?;
        }
        let metadata = Metadata::new(info, &go_mod, go_mod_digest.clone(), checked.hash.clone());
        let audit = AuditRecord {
            org_id: Some(registry.org_id.clone()),
            actor: Actor::system(),
            action: "version.cache".to_owned(),
            target,
            details: json!({ "upstream": registry.upstream.as_ref().map(|u| &u.url), "size": size, "h1": checked.hash }),
            ip: None,
            user_agent: None,
        };
        let publish = Publish {
            registry_id: registry.id.clone(),
            package_name: module_,
            version: number_,
            digest: Some(digest.clone()),
            size: size as i64,
            metadata: json!(metadata),
            refs: vec![
                VersionRef { kind: RefKind::Blob, digest },
                VersionRef { kind: RefKind::Blob, digest: go_mod_digest },
            ],
            tags: Vec::new(),
            created_by: None,
        };
        carrack.meta.publish(&publish, &audit).await.map(drop)
    };
    let key = format!("{}/zip/{module}@{number}", access.registry.id);
    let fetched = match upstream::fetch_blob(&access.carrack, key, Algorithm::Sha256, open, check, record).await {
        Err(Error::NotFound(what)) => return Err(GoError::not_found(format!("not found: {what}"))),
        fetched => fetched?,
    };
    match fetched {
        Fetched::Streaming { size, body } => {
            let mut response = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/zip")
                .header(CACHE_HEADER, CacheStatus::Miss.as_str());
            if let Some(size) = size {
                response = response.header(header::CONTENT_LENGTH, size);
            }
            Ok(response.body(Body::from_stream(body)).expect("valid response"))
        }
        Fetched::Stored => {
            let stored = access.version(module, number).await?.and_then(|v| v.digest);
            let digest = stored.ok_or_else(|| GoError::not_found(format!("not found: {module}@{number}")))?;
            Ok(with_status(download::zip(access, &digest).await?, CacheStatus::Miss))
        }
    }
}
