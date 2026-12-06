//! Pull-through caching of another rocks server (`https://luarocks.org`).
//!
//! Manifests are documents cached with the registry's TTL and served as the
//! upstream wrote them; they hold no URLs, so clients fetch rocks from the
//! cache. The first request for a file of a version fetches the version's
//! rockspec and records it as an ordinary version, then fetches the file
//! itself and adds it. luarocks.org publishes no checksums, so a cached file
//! is what the upstream sent the first time (a rock must hold its version's
//! rockspec), and it never changes after that.

use std::sync::Arc;

use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use bytes::Bytes;
use carrack_core::{
    Carrack, Error,
    audit::{Actor, AuditRecord},
    auth::Action,
    digest::Algorithm,
    limits::cpu_bound,
    model::{Registry, RegistryFormat, Version},
    outbound,
    upstream::{self, CACHE_HEADER, CacheStatus, Document, Fetched, Source},
};
use futures::{StreamExt, TryStreamExt, stream::BoxStream};
use serde_json::{Value, json};

use crate::{
    LuaRocksError, Result, download, manifest,
    names::{Form, RockFile},
    publish::{self, MAX_ROCK, MAX_SIGNATURE, Writer},
    registry::Access,
    rock,
    rockspec::Rockspec,
};

/// The largest upstream manifest Carrack takes: luarocks.org's full manifest is
/// about 5 MB unzipped.
const MAX_MANIFEST: u64 = 64 * 1024 * 1024;

fn upstream_url(registry: &Registry, file: &str) -> Result<String, Error> {
    let upstream = registry.upstream.as_ref().ok_or_else(|| Error::internal("not a pull-through cache"))?;
    Ok(format!("{}/{file}", upstream.url.trim_end_matches('/')))
}

fn request(carrack: &Arc<Carrack>, registry: &Registry, url: &str) -> Result<reqwest::RequestBuilder, Error> {
    let request = carrack.upstream.http.get(url).map_err(Error::upstream)?;
    Ok(match carrack.upstream.credentials(registry)? {
        Some(credentials) => {
            request.basic_auth(credentials.username.unwrap_or_else(|| "token".to_owned()), Some(credentials.password))
        }
        None => request,
    })
}

async fn document(carrack: &Arc<Carrack>, registry: &Registry, file: &str) -> Result<Option<Document>, Error> {
    let url = upstream_url(registry, file)?;
    let built = request(carrack, registry, &url);
    upstream::document_within(carrack, registry, &format!("file/{file}"), MAX_MANIFEST, move |_| built).await
}

/// The response body, failing as soon as it passes `limit` bytes, whatever
/// the upstream's `Content-Length` said.
fn capped(response: reqwest::Response, limit: u64, url: String) -> BoxStream<'static, Result<Bytes, Error>> {
    let mut seen = 0u64;
    response
        .bytes_stream()
        .map(move |chunk| {
            let chunk = chunk.map_err(|err| Error::upstream(outbound::describe(err)))?;
            seen += chunk.len() as u64;
            match seen > limit {
                true => Err(Error::upstream(format!("{url} is larger than {limit} bytes; refusing to cache it"))),
                false => Ok(chunk),
            }
        })
        .boxed()
}

fn with_status(mut response: Response, status: CacheStatus) -> Response {
    response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static(status.as_str()));
    response
}

/// Serves the upstream's manifest. With the upstream down and nothing
/// cached, the manifest of the versions cached so far is served instead.
pub async fn manifest(access: &Access, lua: Option<&str>, form: Form, headers: &HeaderMap) -> Result<Response> {
    let file = match (lua, form) {
        (Some(lua), Form::Lua) => format!("manifest-{lua}"),
        (Some(lua), Form::Zip) => format!("manifest-{lua}.zip"),
        (Some(lua), Form::Json) => format!("manifest-{lua}.json"),
        (None, Form::Lua) => "manifest".to_owned(),
        (None, Form::Zip) => "manifest.zip".to_owned(),
        (None, Form::Json) => "manifest.json".to_owned(),
    };
    let document = match document(access.carrack(), &access.registry, &file).await {
        Ok(Some(document)) => document,
        Ok(None) => return Err(LuaRocksError::not_found(file)),
        Err(Error::Upstream(message)) => {
            tracing::warn!(file, error = %message, "upstream unavailable; serving a manifest of the cached rocks");
            let rendered = access.manifest(lua, form).await?;
            return Ok(with_status(manifest::respond(&rendered, form, headers), CacheStatus::Stale));
        }
        Err(err) => return Err(err.into()),
    };
    let etag = format!("\"{}\"", carrack_core::Digest::sha256(&document.body).hex());
    let response = Response::builder().header(header::ETAG, &etag).header(CACHE_HEADER, document.status.as_str());
    if headers.get(header::IF_NONE_MATCH).is_some_and(|tag| tag.as_bytes() == etag.as_bytes()) {
        return Ok(response.status(StatusCode::NOT_MODIFIED).body(Body::empty()).expect("valid response"));
    }
    Ok(response
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, manifest::content_type(form))
        .body(Body::from(document.body))
        .expect("valid response"))
}

fn writer_audit(registry: &Registry, org: &str) -> impl Fn(&RockFile, Value) -> AuditRecord + Send + Sync + 'static {
    let (org_id, slug, org) = (registry.org_id.clone(), registry.slug.clone(), org.to_owned());
    let upstream = registry.upstream.as_ref().map(|u| u.url.clone());
    move |file: &RockFile, details: Value| {
        let mut details = details;
        details["upstream"] = json!(upstream);
        details["file"] = json!(file.file_name());
        AuditRecord {
            org_id: Some(org_id.clone()),
            actor: Actor::system(),
            action: "version.cache".to_owned(),
            target: format!("{org}/{slug}/{}@{}", file.name, file.version),
            details,
            ip: None,
            user_agent: None,
        }
    }
}

/// Fetches the version's rockspec the first time a file of it is asked
/// for and records the version.
async fn cached_version(access: &Access, name: &str, number: &str) -> Result<Version> {
    if let Some((_, version)) = access.version(name, number).await? {
        return Ok(version);
    }
    let (carrack, registry, org) = (access.carrack().clone(), access.registry.clone(), access.org.clone());
    let file = RockFile { name: name.to_owned(), version: number.to_owned(), key: "rockspec".to_owned() };
    let key = format!("{}/rockspec/{name}@{number}", registry.id);
    let (_, flight) = access.carrack().upstream.single_flight(key, move || async move {
        let url = upstream_url(&registry, &file.file_name())?;
        let response = upstream::send(RegistryFormat::LuaRocks, request(&carrack, &registry, &url)?).await?;
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::GONE => return Err(Error::not_found(file.file_name())),
            status if !status.is_success() => return Err(Error::upstream(format!("{url} answered {status}"))),
            _ => {}
        }
        let limit = crate::lua::MAX_SOURCE as u64;
        if response.content_length().is_some_and(|size| size > limit) {
            return Err(Error::upstream(format!("{url} is too large for a rockspec")));
        }
        let text: Vec<Bytes> = capped(response, limit, url.clone()).try_collect().await?;
        let text = Bytes::from(text.concat());
        let source = text.clone();
        let spec = cpu_bound(move || Rockspec::parse(&source))
            .await?
            .map_err(|err| Error::upstream(format!("{url}: {err}")))?;
        if spec.name() != file.name || spec.version() != file.version {
            return Err(Error::upstream(format!("{url} is the rockspec of {} {}", spec.name(), spec.version())));
        }
        let audit = writer_audit(&registry, &org);
        let writer = Writer { audit: &audit, created_by: None };
        publish::rockspec(&carrack, &registry, text, &spec, &writer).await.map_err(|err| match err.status {
            StatusCode::NOT_FOUND => Error::not_found(err.message),
            StatusCode::CONFLICT => Error::conflict(err.message),
            _ => Error::upstream(err.message),
        })?;
        Ok(())
    });
    flight.await?;
    let (_, version) =
        access.version(name, number).await?.ok_or_else(|| LuaRocksError::not_found(format!("{name} {number}")))?;
    Ok(version)
}

/// Fetches a file the cache does not have yet.
pub async fn file(access: &Access, file: &RockFile) -> Result<Response> {
    access.authorize(Some(&file.name), Action::Read)?;
    let version = cached_version(access, &file.name, &file.version).await?;
    if file.key == "rockspec" {
        let response = match crate::publish::VersionMeta::of(&version).and_then(|m| m.files.get("rockspec").cloned()) {
            Some(stored) => download::serve(access, &stored.digest, &file.key).await?,
            None => return Err(LuaRocksError::not_found(file.file_name())),
        };
        return Ok(with_status(response, CacheStatus::Miss));
    }
    let url = upstream_url(&access.registry, &file.file_name())?;
    let limit = if file.is_signature() { MAX_SIGNATURE } else { MAX_ROCK } as u64;
    let request = request(access.carrack(), &access.registry, &url)?;
    let open = move || async move {
        let response = upstream::send(RegistryFormat::LuaRocks, request).await?;
        match response.status() {
            StatusCode::NOT_FOUND | StatusCode::GONE => Err(Error::not_found(url)),
            status if status.is_success() => match response.content_length() {
                Some(size) if size > limit => Err(Error::upstream(format!("{url} is larger than {limit} bytes"))),
                size => Ok(Source { size, body: capped(response, limit, url) }),
            },
            status => Err(Error::upstream(format!("{url} answered {status}"))),
        }
    };
    let check = move |_: &carrack_core::Digest, size: u64| match size <= limit {
        true => Ok(()),
        false => Err(Error::upstream(format!("the upstream sent more than {limit} bytes; refusing to cache it"))),
    };
    let (carrack, registry, org, wanted) =
        (access.carrack().clone(), access.registry.clone(), access.org.clone(), file.clone());
    let record = move |digest: carrack_core::Digest, _size: u64| async move {
        let content = carrack.blobs.read(&digest).await?;
        if !wanted.is_signature() {
            let (rock, name, number) = (content.clone(), wanted.name.clone(), wanted.version.clone());
            let (text, _) = cpu_bound(move || rock::rockspec(&rock, &name, &number))
                .await?
                .map_err(|err| Error::upstream(format!("refusing to cache {}: {err}", wanted.file_name())))?;
            if version.digest != Some(carrack_core::Digest::sha256(&text)) {
                return Err(Error::upstream(format!(
                    "refusing to cache {}: it holds a different rockspec than the cached {} {}",
                    wanted.file_name(),
                    wanted.name,
                    wanted.version
                )));
            }
        }
        let audit = writer_audit(&registry, &org);
        let writer = Writer { audit: &audit, created_by: None };
        publish::add_file(&carrack, &registry, &version, &wanted, content, &writer).await.map(drop).map_err(|err| {
            match err.status {
                StatusCode::CONFLICT => Error::conflict(err.message),
                _ => Error::internal(err.message),
            }
        })
    };
    let key = format!("{}/file/{}", access.registry.id, file.file_name());
    match upstream::fetch_blob(access.carrack(), key, Algorithm::Sha256, open, check, record).await? {
        Fetched::Streaming { size, body } => {
            let mut response = Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, publish::media_type(&file.key))
                .header(CACHE_HEADER, CacheStatus::Miss.as_str());
            if let Some(size) = size {
                response = response.header(header::CONTENT_LENGTH, size);
            }
            Ok(response.body(Body::from_stream(body)).expect("valid response"))
        }
        Fetched::Stored => {
            let (_, version) = access
                .version(&file.name, &file.version)
                .await?
                .ok_or_else(|| LuaRocksError::not_found(file.file_name()))?;
            let stored = crate::publish::VersionMeta::of(&version)
                .and_then(|m| m.files.get(&file.key).cloned())
                .ok_or_else(|| LuaRocksError::not_found(file.file_name()))?;
            Ok(with_status(download::serve(access, &stored.digest, &file.key).await?, CacheStatus::Miss))
        }
    }
}
