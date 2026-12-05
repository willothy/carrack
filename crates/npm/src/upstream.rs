//! Pull-through caching of another npm registry (`https://registry.npmjs.org`).
//!
//! Packuments are documents cached with the registry's TTL, in the form the
//! client asked for (abbreviated for installs, full otherwise), and served
//! with every tarball URL rewritten to point at Gantry. A tarball is fetched
//! the first time it is downloaded, checked against the `shasum` and
//! `integrity` the packument declares, and recorded as an ordinary version.

use std::sync::{Arc, Mutex};

use axum::{
    body::Body,
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use gantry_core::{
    Error,
    audit::{Actor, AuditRecord},
    auth::Action,
    digest::Algorithm,
    model::{BlobLink, Publish, RefKind, VersionRef},
    outbound,
    upstream::{self, CACHE_HEADER, CacheStatus, Credentials, Document, Fetched, Source},
};
use serde_json::{Value, json};
use url::Url;

use crate::{Handler, NpmError, Result, integrity::Integrity, names, packument::ABBREVIATED};

fn authorize(request: reqwest::RequestBuilder, credentials: &Credentials) -> reqwest::RequestBuilder {
    match &credentials.username {
        Some(username) => request.basic_auth(username, Some(&credentials.password)),
        None => request.bearer_auth(&credentials.password),
    }
}

fn with_status(mut response: Response, status: CacheStatus) -> Response {
    response.headers_mut().insert(CACHE_HEADER, HeaderValue::from_static(status.as_str()));
    response
}

impl Handler<'_> {
    fn upstream_url(&self) -> Result<Url> {
        let upstream = self.registry.upstream.as_ref().ok_or_else(|| NpmError::not_found("upstream"))?;
        Ok(upstream.url.parse().map_err(|_| Error::internal("an upstream url does not parse"))?)
    }

    /// The package's document from the cache or the upstream.
    async fn upstream_packument(&self, name: &str, abbreviated: bool) -> Result<Option<Document>, Error> {
        let base = self.upstream_url().map_err(|err| Error::internal(err.message))?;
        let url = format!("{}/{}", base.as_str().trim_end_matches('/'), name.replace('/', "%2f"));
        let credentials = self.gantry.upstream.credentials(self.registry)?;
        let (key, accept) = match abbreviated {
            true => (format!("packuments/abbreviated/{name}"), ABBREVIATED),
            false => (format!("packuments/full/{name}"), "application/json"),
        };
        upstream::document(self.gantry, self.registry, &key, move |http| {
            let request = http.get(&url).map_err(Error::upstream)?.header(header::ACCEPT, accept);
            Ok(match &credentials {
                Some(credentials) => authorize(request, credentials),
                None => request,
            })
        })
        .await
    }

    /// The upstream's packument with tarballs pointing at Gantry. With the
    /// upstream down and nothing cached for the package, the versions
    /// cached so far are served as a packument of their own.
    pub(crate) async fn proxy_packument(&self, name: &str, abbreviated: bool) -> Result<Response> {
        let document = match self.upstream_packument(name, abbreviated).await {
            Ok(Some(document)) => document,
            Ok(None) => return Err(NpmError::not_found(name)),
            Err(Error::Upstream(message)) => {
                tracing::warn!(package = name, error = %message, "upstream unavailable; serving the cached versions");
                return match self.get_packument(name).await {
                    Ok(response) => Ok(with_status(response, CacheStatus::Stale)),
                    Err(_) => Err(Error::Upstream(message).into()),
                };
            }
            Err(err) => return Err(err.into()),
        };
        let mut packument: Value = serde_json::from_slice(&document.body)
            .map_err(|err| Error::upstream(format!("the packument of {name} is not JSON: {err}")))?;
        if let Some(versions) = packument.get_mut("versions").and_then(Value::as_object_mut) {
            for (version, manifest) in versions {
                if let Some(dist) = manifest.get_mut("dist").and_then(Value::as_object_mut) {
                    dist.insert("tarball".into(), json!(self.tarball_url(name, version)));
                }
            }
        }
        let content_type = if abbreviated { ABBREVIATED } else { "application/json" };
        let body = Body::from(serde_json::to_vec(&packument).map_err(|err| Error::internal(err.to_string()))?);
        let response = ([(header::CONTENT_TYPE, content_type)], body).into_response();
        Ok(with_status(response, document.status))
    }

    /// One version of the upstream's packument, by number or dist-tag, with
    /// its tarball pointing at Gantry.
    pub(crate) async fn proxy_version(&self, name: &str, spec: &str) -> Result<Response> {
        let document = match self.upstream_packument(name, false).await {
            Ok(Some(document)) => document,
            Ok(None) => return Err(NpmError::not_found(name)),
            Err(Error::Upstream(message)) => {
                tracing::warn!(package = name, error = %message, "upstream unavailable; serving the cached versions");
                return self.get_version(name, spec).await.map(|response| with_status(response, CacheStatus::Stale));
            }
            Err(err) => return Err(err.into()),
        };
        let packument: Value = serde_json::from_slice(&document.body)
            .map_err(|err| Error::upstream(format!("the packument of {name} is not JSON: {err}")))?;
        let version =
            packument.get("dist-tags").and_then(|tags| tags.get(spec)).and_then(Value::as_str).unwrap_or(spec);
        let mut manifest = packument
            .get("versions")
            .and_then(|versions| versions.get(version))
            .cloned()
            .ok_or_else(|| NpmError::not_found(format!("{name}@{spec}")))?;
        if let Some(dist) = manifest.get_mut("dist").and_then(Value::as_object_mut) {
            dist.insert("tarball".into(), json!(self.tarball_url(name, version)));
        }
        Ok(with_status(axum::Json(manifest).into_response(), document.status))
    }

    /// Sends a request the upstream answers itself (search, audits), with
    /// the upstream's credentials. `path` is relative to the upstream's URL.
    fn ask_upstream(&self, method: Method, path: &str) -> Result<reqwest::RequestBuilder> {
        let url = format!("{}/{path}", self.upstream_url()?.as_str().trim_end_matches('/'));
        let request = self.gantry.upstream.http.request(method, &url).map_err(Error::upstream)?;
        Ok(match self.gantry.upstream.credentials(self.registry)? {
            Some(credentials) => authorize(request, &credentials),
            None => request,
        })
    }

    /// `npm search` against the upstream, dropping results the caller's
    /// grants do not let it read.
    pub(crate) async fn proxy_search(&self) -> Result<Response> {
        let query = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(self.query.iter()).finish();
        let request = self.ask_upstream(Method::GET, &format!("-/v1/search?{query}"))?;
        let response = request.send().await.map_err(|err| Error::upstream(outbound::describe(err)))?;
        if !response.status().is_success() {
            return Err(Error::upstream(format!("the upstream answered the search with {}", response.status())).into());
        }
        let mut results: Value = response.json().await.map_err(|err| {
            Error::upstream(format!("the upstream's search results are not JSON: {}", outbound::describe(err)))
        })?;
        if let Some(objects) = results.get_mut("objects").and_then(Value::as_array_mut) {
            objects.retain(|object| {
                object["package"]["name"]
                    .as_str()
                    .is_some_and(|name| self.ctx.principal.can(self.registry, Some(name), Action::Read))
            });
        }
        Ok(axum::Json(results).into_response())
    }

    /// Passes an audit request (gzipped, as npm sends it) to the upstream and
    /// returns its answer as it came.
    pub(crate) async fn proxy_audit(&self, path: &str, body: Bytes) -> Result<Response> {
        let mut request = self.ask_upstream(Method::POST, path)?.body(body);
        for name in [header::CONTENT_TYPE, header::CONTENT_ENCODING] {
            if let Some(value) = self.headers.get(&name) {
                request = request.header(name, value.clone());
            }
        }
        let response = request.send().await.map_err(|err| Error::upstream(outbound::describe(err)))?;
        let mut answer = Response::builder().status(response.status());
        for name in [header::CONTENT_TYPE, header::CONTENT_ENCODING] {
            if let Some(value) = response.headers().get(&name) {
                answer = answer.header(name, value.clone());
            }
        }
        let body = response.bytes().await.map_err(|err| Error::upstream(outbound::describe(err)))?;
        Ok(answer.body(Body::from(body)).expect("valid response"))
    }

    pub(crate) async fn proxy_dist_tags(&self, name: &str) -> Result<Response> {
        let document = self.upstream_packument(name, true).await?.ok_or_else(|| NpmError::not_found(name))?;
        let packument: Value = serde_json::from_slice(&document.body)
            .map_err(|err| Error::upstream(format!("the packument of {name} is not JSON: {err}")))?;
        let tags = packument.get("dist-tags").cloned().unwrap_or_else(|| json!({}));
        Ok(with_status(axum::Json(tags).into_response(), document.status))
    }

    /// Fetches a tarball the cache does not have yet, finding it in whichever
    /// form of the packument is cached (npm 11 installs read the full one).
    pub(crate) async fn proxy_tarball(&self, name: &str, version: &str) -> Result<Response> {
        let meta = &self.gantry.meta;
        let abbreviated =
            meta.upstream_entry(&self.registry.id, &format!("packuments/abbreviated/{name}")).await?.is_some()
                || meta.upstream_entry(&self.registry.id, &format!("packuments/full/{name}")).await?.is_none();
        let document = self.upstream_packument(name, abbreviated).await?.ok_or_else(|| NpmError::not_found(name))?;
        let packument: Value = serde_json::from_slice(&document.body)
            .map_err(|err| Error::upstream(format!("the packument of {name} is not JSON: {err}")))?;
        let mut manifest = packument
            .get("versions")
            .and_then(|versions| versions.get(version))
            .cloned()
            .ok_or_else(|| NpmError::not_found(format!("{name}@{version}")))?;
        let dist = manifest
            .get_mut("dist")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| Error::upstream(format!("{name}@{version} has no dist")))?;
        let tarball = dist
            .remove("tarball")
            .and_then(|t| t.as_str().and_then(|t| t.parse::<Url>().ok()))
            .ok_or_else(|| Error::upstream(format!("{name}@{version} has no tarball URL")))?;
        let integrity = Arc::new(Mutex::new(Some(Integrity::new(dist).map_err(|err| Error::upstream(err.message))?)));
        // Credentials go only to the upstream itself, not to a tarball host
        // the packument names.
        let base = self.upstream_url()?;
        let credentials = match tarball.origin() == base.origin() {
            true => self.gantry.upstream.credentials(self.registry)?,
            false => None,
        };

        let http = self.gantry.upstream.http.clone();
        let (package, number) = (name.to_owned(), version.to_owned());
        let target = format!("{}/{}/{name}@{version}", self.org, self.registry.slug);
        let (hashing, checking) = (integrity.clone(), integrity);
        let open = move || async move {
            let request = http.get(tarball.as_str()).map_err(Error::upstream)?;
            let request = match &credentials {
                Some(credentials) => authorize(request, credentials),
                None => request,
            };
            let response = request.send().await.map_err(|err| Error::upstream(outbound::describe(err)))?;
            match response.status() {
                StatusCode::NOT_FOUND => Err(Error::not_found(format!("tarball {tarball}"))),
                status if status.is_success() => Ok(Source {
                    size: response.content_length(),
                    body: response
                        .bytes_stream()
                        .map_err(|err| Error::upstream(outbound::describe(err)))
                        .map_ok(move |chunk| {
                            if let Some(integrity) = hashing.lock().expect("integrity poisoned").as_mut() {
                                integrity.update(&chunk);
                            }
                            chunk
                        })
                        .boxed(),
                }),
                status => Err(Error::upstream(format!("{tarball} answered {status}"))),
            }
        };
        let check = move |_: &gantry_core::Digest, _: u64| {
            let integrity = checking.lock().expect("integrity poisoned").take();
            match integrity.map(Integrity::verify) {
                Some(Ok(())) => Ok(()),
                Some(Err(err)) => Err(Error::upstream(format!(
                    "the upstream tarball failed verification ({err}); refusing to cache it"
                ))),
                None => Err(Error::internal("a tarball was checked twice")),
            }
        };
        let (gantry, registry) = (self.gantry.clone(), self.registry.clone());
        let record = move |digest: gantry_core::Digest, size: u64| async move {
            let size = size as i64;
            let link =
                BlobLink { digest: digest.clone(), size, media_type: Some("application/octet-stream".to_owned()) };
            gantry.link_blob(&registry, &package, &link).await?;
            let audit = AuditRecord {
                org_id: Some(registry.org_id.clone()),
                actor: Actor::system(),
                action: "version.cache".to_owned(),
                target,
                details: json!({ "upstream": registry.upstream.as_ref().map(|u| &u.url), "size": size }),
                ip: None,
                user_agent: None,
            };
            let publish = Publish {
                registry_id: registry.id.clone(),
                package_name: package,
                version: number,
                digest: Some(digest.clone()),
                size,
                metadata: manifest,
                refs: vec![VersionRef { kind: RefKind::Blob, digest }],
                tags: Vec::new(),
                created_by: None,
            };
            gantry.meta.publish(&publish, &audit).await.map(drop)
        };
        let key = format!("{}/tarball/{name}@{version}", self.registry.id);
        let fetched = upstream::fetch_blob(self.gantry, key, Algorithm::Sha512, open, check, record).await?;
        match fetched {
            Fetched::Streaming { size, body } => {
                let mut response = Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/octet-stream")
                    .header(CACHE_HEADER, CacheStatus::Miss.as_str());
                if let Some(size) = size {
                    response = response.header(header::CONTENT_LENGTH, size);
                }
                Ok(response.body(Body::from_stream(body)).expect("valid response"))
            }
            Fetched::Stored => {
                let file = names::tarball_file(name, version);
                Ok(with_status(self.cached_tarball(name, &file).await?, CacheStatus::Miss))
            }
        }
    }
}
