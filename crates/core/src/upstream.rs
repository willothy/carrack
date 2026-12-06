//! Pull-through caching, shared by every format.
//!
//! A registry with an [`Upstream`](crate::model::Upstream) serves what its
//! upstream has and keeps it. Content (manifests, layers, tarballs, crates)
//! becomes ordinary blobs and versions the first time a client asks for it.
//! Documents that change upstream (npm packuments, cargo index files) and the
//! digests OCI tags resolve to are [`UpstreamEntry`] rows, revalidated once
//! they are older than the registry's TTL and served stale when the upstream
//! cannot be reached.
//!
//! Concurrent requests for the same uncached object share one upstream fetch
//! ([`Upstreams::single_flight`]). Fetches run as their own tasks, so a client
//! that disconnects does not abandon a fetch other clients wait on.

use std::{
    any::Any,
    collections::HashMap,
    future::Future,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use carrack_outbound::{Policy, describe};
use chrono::{DateTime, Utc};
use futures::{
    FutureExt, StreamExt,
    future::{BoxFuture, Shared},
    stream::BoxStream,
};
use reqwest::{StatusCode, header};
use tracing::Instrument;

use crate::{
    Carrack, Digest, Error, Result,
    digest::Algorithm,
    encryption::EncryptionKey,
    model::{Registry, RegistryFormat},
};

/// The response header that says how a proxied response was served.
pub const CACHE_HEADER: &str = "x-carrack-cache";

/// What a pull-through cache last learned from its upstream for one key: a
/// document stored as the blob `digest`, or (for an OCI tag) the manifest
/// the tag resolved to. Entries keep their blobs from garbage collection.
#[derive(Clone, Debug, PartialEq)]
pub struct UpstreamEntry {
    pub registry_id: String,
    pub key: String,
    pub digest: Digest,
    pub size: i64,
    /// The upstream's `ETag`, sent back as `If-None-Match` to revalidate.
    pub etag: Option<String>,
    pub fetched_at: DateTime<Utc>,
}

/// How a proxied response was served, as the `x-carrack-cache` header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheStatus {
    /// From the cache, within its TTL.
    Hit,
    /// Fetched from the upstream and cached.
    Miss,
    /// From the cache after the upstream confirmed it is current.
    Revalidated,
    /// From the cache because the upstream could not be reached.
    Stale,
}

impl CacheStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
            Self::Revalidated => "revalidated",
            Self::Stale => "stale",
        }
    }
}

/// An upstream's credentials, decrypted for one request.
#[derive(Clone)]
pub struct Credentials {
    pub username: Option<String>,
    pub password: String,
}

type Flight = Shared<BoxFuture<'static, std::result::Result<Arc<dyn Any + Send + Sync>, Arc<Error>>>>;

/// The HTTP client, credential decryption, auth token cache, and in-flight
/// fetches every proxy registry shares. The client only reaches what the
/// outbound policy permits (see `carrack_outbound`).
pub struct Upstreams {
    pub http: carrack_outbound::Client,
    pub(crate) key: Option<EncryptionKey>,
    tokens: Mutex<HashMap<String, (String, Instant)>>,
    flights: Arc<Mutex<HashMap<String, Flight>>>,
    /// How many requests have joined a fetch another request started.
    joined: AtomicU64,
}

impl Upstreams {
    pub fn new(key: Option<EncryptionKey>, outbound: &Policy) -> Self {
        let builder = reqwest::Client::builder()
            .user_agent(concat!("carrack/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(Duration::from_secs(10))
            .read_timeout(Duration::from_secs(60));
        Self {
            http: outbound.client(builder, true),
            key,
            tokens: Mutex::default(),
            flights: Arc::default(),
            joined: AtomicU64::new(0),
        }
    }

    fn key(&self) -> Result<&EncryptionKey> {
        self.key.as_ref().ok_or_else(|| Error::invalid("upstream passwords need CARRACK_ENCRYPTION_KEY to be set"))
    }

    /// Encrypts an upstream password for the registry `registry_id`.
    pub fn seal(&self, registry_id: &str, password: &str) -> Result<Vec<u8>> {
        self.key()?.encrypt(registry_id, password.as_bytes())
    }

    /// The registry's upstream credentials, if it has a password.
    pub fn credentials(&self, registry: &Registry) -> Result<Option<Credentials>> {
        let Some(upstream) = &registry.upstream else { return Ok(None) };
        let Some(sealed) = &upstream.password else { return Ok(None) };
        let password = self.key()?.decrypt(&registry.id, sealed)?;
        let password = String::from_utf8(password).map_err(|_| Error::internal("an upstream password is not UTF-8"))?;
        Ok(Some(Credentials { username: upstream.username.clone(), password }))
    }

    /// A token an upstream's auth handshake issued, while it is valid.
    pub fn cached_token(&self, key: &str) -> Option<String> {
        let tokens = self.tokens.lock().expect("token cache poisoned");
        tokens.get(key).filter(|(_, expires)| *expires > Instant::now()).map(|(token, _)| token.clone())
    }

    pub fn cache_token(&self, key: &str, token: &str, ttl: Duration) {
        let mut tokens = self.tokens.lock().expect("token cache poisoned");
        let now = Instant::now();
        tokens.retain(|_, (_, expires)| *expires > now);
        tokens.insert(key.to_owned(), (token.to_owned(), now + ttl));
    }

    /// How many requests have joined a fetch already running instead of
    /// starting their own, so a test can tell that concurrent requests all
    /// wait on one fetch before letting it finish.
    pub fn joined(&self) -> u64 {
        self.joined.load(Ordering::SeqCst)
    }

    /// Joins the fetch running under `key`, or starts one with `start` as a
    /// task of its own. Returns whether this call started it, and the result.
    pub fn single_flight<T, F>(
        &self,
        key: String,
        start: impl FnOnce() -> F,
    ) -> (bool, impl Future<Output = Result<T>> + Send + 'static)
    where
        T: Clone + Send + Sync + 'static,
        F: Future<Output = Result<T>> + Send + 'static,
    {
        let mut flights = self.flights.lock().expect("flight map poisoned");
        let (leader, flight) = match flights.get(&key) {
            Some(flight) if flight.peek().is_none() => {
                self.joined.fetch_add(1, Ordering::SeqCst);
                (false, flight.clone())
            }
            _ => {
                let fetch = start();
                let (registry, done) = (self.flights.clone(), key.clone());
                // The task leaves the map as it finishes, before its result is
                // visible, so the entry it removes is always its own.
                let task = tokio::spawn(async move {
                    let result = fetch.await;
                    registry.lock().expect("flight map poisoned").remove(&done);
                    result
                });
                let flight = async move {
                    match task.await {
                        Ok(Ok(value)) => Ok(Arc::new(value) as Arc<dyn Any + Send + Sync>),
                        Ok(Err(err)) => Err(Arc::new(err)),
                        Err(err) => Err(Arc::new(Error::internal(format!("an upstream fetch failed: {err}")))),
                    }
                }
                .boxed()
                .shared();
                flights.insert(key, flight.clone());
                (true, flight)
            }
        };
        drop(flights);
        let result = async move {
            match flight.await {
                Ok(value) => value
                    .downcast_ref::<T>()
                    .cloned()
                    .ok_or_else(|| Error::internal("an upstream fetch key was reused")),
                Err(err) => Err(duplicate(&err)),
            }
        };
        (leader, result)
    }
}

/// A copy of an error shared between the requests waiting on one fetch.
fn duplicate(err: &Error) -> Error {
    match err {
        Error::NotFound(what) => Error::NotFound(what.clone()),
        Error::Conflict(message) => Error::Conflict(message.clone()),
        Error::Invalid(message) => Error::Invalid(message.clone()),
        Error::DigestMismatch { expected, actual } => {
            Error::DigestMismatch { expected: expected.clone(), actual: actual.clone() }
        }
        Error::Unauthenticated => Error::Unauthenticated,
        Error::Forbidden(message) => Error::Forbidden(message.clone()),
        Error::Storage(err) => Error::Internal(format!("storage error: {err}")),
        Error::Database(message) => Error::Database(message.clone()),
        Error::Internal(message) => Error::Internal(message.clone()),
        Error::Upstream(message) => Error::Upstream(message.clone()),
    }
}

/// Sends a request to a pull-through cache's upstream in a span, timing it by
/// format and outcome (`carrack_upstream_request_duration_seconds`) until the
/// response headers arrive.
pub async fn send(format: RegistryFormat, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
    let (client, request) = request.build_split();
    let request = request.map_err(|err| Error::upstream(describe(err)))?;
    let span = tracing::debug_span!(
        "upstream",
        format = format.as_str(),
        method = %request.method(),
        host = request.url().host_str().unwrap_or_default(),
        status = tracing::field::Empty,
    );
    let started = Instant::now();
    let result = client.execute(request).instrument(span.clone()).await;
    let outcome = match &result {
        Ok(response) => {
            span.record("status", response.status().as_u16());
            match response.status().as_u16() / 100 {
                1 | 2 => "2xx",
                3 => "3xx",
                4 => "4xx",
                _ => "5xx",
            }
        }
        Err(_) => "error",
    };
    metrics::histogram!("carrack_upstream_request_duration_seconds", "format" => format.as_str(), "outcome" => outcome)
        .record(started.elapsed().as_secs_f64());
    result.map_err(|err| Error::upstream(describe(err)))
}

/// Reads an upstream response body of at most `limit` bytes: refused by its
/// `Content-Length` before any read, and cut off as soon as the bytes read
/// pass the limit, whatever the upstream declared. Too large is an upstream
/// failure.
pub async fn read_capped(response: reqwest::Response, limit: usize) -> Result<Bytes> {
    let url = response.url().clone();
    let too_large = || Error::upstream(format!("{url} is larger than the {limit} bytes Carrack reads"));
    if response.content_length().is_some_and(|size| size > limit as u64) {
        return Err(too_large());
    }
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|err| Error::upstream(format!("reading {url}: {}", describe(err))))?;
        if body.len() + chunk.len() > limit {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Bytes::from(body))
}

/// A document served from a proxy registry's cache or its upstream.
#[derive(Clone)]
pub struct Document {
    pub body: Bytes,
    pub status: CacheStatus,
}

/// Serves the document cached under `key`, revalidating it with the upstream
/// once it is older than the registry's TTL. `request` builds the upstream
/// GET; revalidation adds `If-None-Match` when the upstream sent an `ETag`.
/// Returns `None` when the upstream does not have the document. When the
/// upstream fails and the document is cached, the cached one is served stale.
pub async fn document<R>(carrack: &Arc<Carrack>, registry: &Registry, key: &str, request: R) -> Result<Option<Document>>
where
    R: FnOnce(&carrack_outbound::Client) -> Result<reqwest::RequestBuilder> + Send + 'static,
{
    cached_document(carrack, registry, key, None, request).await
}

/// [`document`], refusing an upstream body larger than `limit` bytes: by its
/// `Content-Length` first, then while it streams, so an upstream cannot make
/// Carrack buffer an unbounded document. A refusal is an upstream failure.
pub async fn document_within<R>(
    carrack: &Arc<Carrack>,
    registry: &Registry,
    key: &str,
    limit: u64,
    request: R,
) -> Result<Option<Document>>
where
    R: FnOnce(&carrack_outbound::Client) -> Result<reqwest::RequestBuilder> + Send + 'static,
{
    cached_document(carrack, registry, key, Some(limit), request).await
}

async fn cached_document<R>(
    carrack: &Arc<Carrack>,
    registry: &Registry,
    key: &str,
    limit: Option<u64>,
    request: R,
) -> Result<Option<Document>>
where
    R: FnOnce(&carrack_outbound::Client) -> Result<reqwest::RequestBuilder> + Send + 'static,
{
    let upstream = registry.upstream.as_ref().ok_or_else(|| Error::internal("not a pull-through cache"))?;
    let entry = carrack.meta.upstream_entry(&registry.id, key).await?;
    let cached = match &entry {
        Some(entry) => match carrack.blobs.read(&entry.digest).await {
            Ok(body) => Some(body),
            Err(Error::NotFound(_)) => None,
            Err(err) => return Err(err),
        },
        None => None,
    };
    if let (Some(entry), Some(body)) = (&entry, &cached)
        && Utc::now() - entry.fetched_at < upstream.ttl.0
    {
        return Ok(Some(Document { body: body.clone(), status: CacheStatus::Hit }));
    }
    let (carrack_, format, registry_id, key_) = (carrack.clone(), registry.format, registry.id.clone(), key.to_owned());
    let previous = entry.clone().filter(|_| cached.is_some());
    let (_, flight) = carrack.upstream.single_flight(format!("{}/document/{key}", registry.id), move || {
        refresh(carrack_, format, registry_id, key_, previous, limit, request)
    });
    match (flight.await, cached) {
        (Err(Error::Upstream(message)), Some(body)) => {
            tracing::warn!(registry = %registry.id, key, error = %message, "upstream unavailable; serving a stale document");
            Ok(Some(Document { body, status: CacheStatus::Stale }))
        }
        (result, _) => result,
    }
}

async fn refresh<R>(
    carrack: Arc<Carrack>,
    format: RegistryFormat,
    registry_id: String,
    key: String,
    previous: Option<UpstreamEntry>,
    limit: Option<u64>,
    request: R,
) -> Result<Option<Document>>
where
    R: FnOnce(&carrack_outbound::Client) -> Result<reqwest::RequestBuilder>,
{
    let mut request = request(&carrack.upstream.http)?;
    if let Some(etag) = previous.as_ref().and_then(|e| e.etag.as_deref()) {
        request = request.header(header::IF_NONE_MATCH, etag);
    }
    let response = send(format, request).await?;
    let url = response.url().clone();
    let status = response.status();
    let now = Utc::now();
    if let (StatusCode::NOT_MODIFIED, Some(previous)) = (status, previous.as_ref()) {
        tracing::info!(registry = registry_id, key, "revalidated a document with the upstream");
        let entry = UpstreamEntry { fetched_at: now, ..previous.clone() };
        carrack.meta.put_upstream_entry(&entry).await?;
        let body = carrack.blobs.read(&entry.digest).await?;
        return Ok(Some(Document { body, status: CacheStatus::Revalidated }));
    }
    if matches!(status, StatusCode::NOT_FOUND | StatusCode::GONE) {
        return Ok(None);
    }
    if !status.is_success() {
        return Err(Error::upstream(format!("{url} answered {status}")));
    }
    tracing::info!(registry = registry_id, key, %status, "fetched a document from the upstream");
    let etag = response.headers().get(header::ETAG).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let too_large = |limit: u64| Error::upstream(format!("{url} sent a document larger than {limit} bytes"));
    let body = match limit {
        None => response.bytes().await.map_err(|err| Error::upstream(format!("reading {url}: {}", describe(err))))?,
        Some(limit) if response.content_length().is_some_and(|length| length > limit) => return Err(too_large(limit)),
        Some(limit) => {
            let mut body = BytesMut::new();
            let mut chunks = response.bytes_stream();
            while let Some(chunk) = chunks.next().await {
                let chunk = chunk.map_err(|err| Error::upstream(format!("reading {url}: {}", describe(err))))?;
                if (body.len() + chunk.len()) as u64 > limit {
                    return Err(too_large(limit));
                }
                body.extend_from_slice(&chunk);
            }
            body.freeze()
        }
    };
    let digest = carrack.blobs.put_bytes(body.clone(), Algorithm::Sha256).await?;
    let entry = UpstreamEntry { registry_id, key, digest, size: body.len() as i64, etag, fetched_at: now };
    carrack.meta.put_upstream_entry(&entry).await?;
    // A sweep may have collected an identical, unreferenced object between
    // the write and the entry; now that the entry references it, put it back.
    carrack.blobs.put_bytes(body.clone(), Algorithm::Sha256).await?;
    let unchanged = previous.is_some_and(|p| p.digest == entry.digest);
    Ok(Some(Document { body, status: if unchanged { CacheStatus::Revalidated } else { CacheStatus::Miss } }))
}

/// The upstream response a blob fetch reads.
pub struct Source {
    pub size: Option<u64>,
    pub body: BoxStream<'static, Result<Bytes>>,
}

/// The outcome of [`fetch_blob`].
pub enum Fetched {
    /// This request started the fetch and receives the content as it
    /// arrives. The last chunk is held back until the content has verified
    /// and been recorded; if it does not, the stream ends in an error.
    Streaming { size: Option<u64>, body: BoxStream<'static, Result<Bytes>> },
    /// Another request's fetch stored the content; serve it from the cache.
    Stored,
}

/// Fetches content into the blob store once per `key`. `open` sends the
/// upstream request; the body is hashed with `algorithm` as it is written,
/// `check` verifies the digest and size before the blob becomes visible, and
/// `record` links it (and publishes its version) once it has.
pub async fn fetch_blob<O, OF, C, R, RF>(
    carrack: &Arc<Carrack>,
    key: String,
    algorithm: Algorithm,
    open: O,
    check: C,
    record: R,
) -> Result<Fetched>
where
    O: FnOnce() -> OF + Send + 'static,
    OF: Future<Output = Result<Source>> + Send + 'static,
    C: FnOnce(&Digest, u64) -> Result<()> + Send + 'static,
    R: FnOnce(Digest, u64) -> RF + Send + 'static,
    RF: Future<Output = Result<()>> + Send + 'static,
{
    let (chunks, receiver) = tokio::sync::mpsc::channel::<Result<Bytes>>(8);
    let (opened, on_open) = tokio::sync::oneshot::channel::<Result<Option<u64>>>();
    let (carrack_, flight_key) = (carrack.clone(), key.clone());
    let (leader, flight) = carrack.upstream.single_flight(key, move || async move {
        let source = match open().await {
            Ok(source) => source,
            Err(err) => {
                let _ = opened.send(Err(duplicate(&err)));
                return Err(err);
            }
        };
        let _ = opened.send(Ok(source.size));
        let held: Arc<Mutex<Option<Bytes>>> = Arc::default();
        let failed: Arc<Mutex<Option<String>>> = Arc::default();
        let (tee, held_, failed_) = (chunks.clone(), held.clone(), failed.clone());
        let body = source
            .body
            .then(move |chunk| {
                let (tee, held, failed) = (tee.clone(), held_.clone(), failed_.clone());
                async move {
                    match &chunk {
                        Ok(bytes) if bytes.is_empty() => {}
                        Ok(bytes) => {
                            let previous = held.lock().expect("held chunk poisoned").replace(bytes.clone());
                            if let Some(previous) = previous {
                                // A client that went away stops receiving; the cache write goes on.
                                let _ = tee.send(Ok(previous)).await;
                            }
                        }
                        Err(err) => *failed.lock().expect("failure poisoned") = Some(err.to_string()),
                    }
                    chunk
                }
            })
            .boxed();
        let result = async {
            let (digest, size) = match carrack_.blobs.write_checked(algorithm, body, check).await {
                Err(err) => {
                    let failed = failed.lock().expect("failure poisoned").take();
                    return Err(failed.map(Error::upstream).unwrap_or(err));
                }
                Ok(written) => written,
            };
            tracing::info!(key = flight_key, %digest, size, "cached content from the upstream");
            record(digest, size).await
        }
        .await;
        let last = held.lock().expect("held chunk poisoned").take();
        match &result {
            Ok(()) => {
                if let Some(last) = last {
                    let _ = chunks.send(Ok(last)).await;
                }
            }
            Err(err) => {
                let _ = chunks.send(Err(duplicate(err))).await;
            }
        }
        result
    });
    if !leader {
        flight.await?;
        return Ok(Fetched::Stored);
    }
    match on_open.await {
        Ok(Ok(size)) => {
            let body = futures::stream::unfold(receiver, |mut receiver| async move {
                receiver.recv().await.map(|item| (item, receiver))
            });
            Ok(Fetched::Streaming { size, body: body.boxed() })
        }
        Ok(Err(err)) => Err(err),
        Err(_) => flight.await.map(|()| Fetched::Stored),
    }
}
