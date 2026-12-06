//! Abuse controls in front of every route: rate limits for the management
//! API and for failed authentication, a timeout on producing a response, and
//! an idle timeout on request bodies. Limits on documents the formats read
//! whole, and on concurrent uploads, are the formats' (see
//! [`carrack_core::limits`]).
//!
//! Rate limits are token buckets in memory: each replica counts on its own,
//! so N replicas behind a load balancer allow up to N times the rate.

mod idle;
mod rate;

use std::{
    hash::{BuildHasher, RandomState},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Json,
    body::Body,
    extract::{MatchedPath, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use carrack_cargo::CargoError;
use carrack_core::Carrack;
use carrack_go::GoError;
use carrack_luarocks::LuaRocksError;
use carrack_maven::MavenError;
use carrack_npm::NpmError;
use carrack_oci::OciError;
use carrack_pypi::PypiError;
use serde_json::json;

pub use self::rate::{Rate, RateLimit};
use self::{idle::IdleTimeout, rate::Buckets};
use crate::surface::Surface;

/// The limits [`enforce`] applies. The default limits nothing but the
/// management API's body size (axum's 2 MiB).
#[derive(Clone, Debug)]
pub struct Limits {
    /// The largest body the management API, `/auth`, and `/setup` read.
    pub api_body: usize,
    /// How long a request may take to produce its response headers. Format
    /// requests that send content (uploads and publishes) and the API's jobs
    /// (garbage collection, retention runs, key rotation) are exempt, and a
    /// response that has started streaming is never cut off.
    pub request_timeout: Option<Duration>,
    /// How long a request body may send nothing before the request fails.
    pub body_idle_timeout: Option<Duration>,
    /// Management API requests per credential, or per client IP without one.
    pub api_rate: Option<Rate>,
    /// Failed authentications per client IP and per credential. Once either
    /// runs out, requests carrying credentials from that IP, or that
    /// credential, are refused until it refills.
    pub auth_failure_rate: Option<Rate>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            api_body: 2 << 20,
            request_timeout: None,
            body_idle_timeout: None,
            api_rate: None,
            auth_failure_rate: None,
        }
    }
}

/// API routes that run a job to completion before answering.
const JOBS: &[&str] = &["/api/v1/gc", "/api/v1/orgs/{org}/registries/{registry}/retention/run", "/api/v1/keys/rotate"];

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Key {
    Ip(IpAddr),
    /// A keyed hash of the `Authorization` header, so the secret is not kept.
    Credential(u64),
}

pub(crate) struct Limiter {
    carrack: Arc<Carrack>,
    limits: Limits,
    hasher: RandomState,
    api: Option<Buckets<Key>>,
    failures: Option<Buckets<Key>>,
}

impl Limiter {
    pub fn new(carrack: Arc<Carrack>, limits: Limits) -> Self {
        let api = limits.api_rate.map(Buckets::new);
        let failures = limits.auth_failure_rate.map(Buckets::new);
        Self { carrack, limits, hasher: RandomState::new(), api, failures }
    }
}

/// The middleware: refuses rate-limited requests with 429 and `Retry-After`
/// in the shape their client reads, times out slow ones with 503, and
/// charges 401s on requests that carried credentials to the failure buckets.
pub(crate) async fn enforce(State(limiter): State<Arc<Limiter>>, request: Request, next: Next) -> Response {
    let now = Instant::now();
    let surface = Surface::of(request.uri().path());
    let ip = limiter.carrack.client_ip(request.headers(), request.extensions()).map(Key::Ip);
    let credential = request
        .headers()
        .get(header::AUTHORIZATION)
        .map(|value| Key::Credential(limiter.hasher.hash_one(value.as_bytes())));
    if let (Some(failures), Some(_)) = (&limiter.failures, credential)
        && let Some(wait) = [ip, credential].iter().flatten().filter_map(|key| failures.check(key, now).err()).max()
    {
        return refuse(surface, "auth_failures", wait, "too many failed authentication attempts");
    }
    if surface == Surface::Api
        && let (Some(api), Some(key)) = (&limiter.api, credential.or(ip))
        && let Err(wait) = api.take(key, now)
    {
        return refuse(surface, "api", wait, "too many management API requests");
    }
    let sends_content = surface.is_format() && matches!(*request.method(), Method::POST | Method::PUT | Method::PATCH);
    let job = request.extensions().get::<MatchedPath>().is_some_and(|path| JOBS.contains(&path.as_str()));
    let timeout = limiter.limits.request_timeout.filter(|_| !sends_content && !job);
    let request = match limiter.limits.body_idle_timeout {
        Some(idle) => request.map(|body| Body::new(IdleTimeout::new(body, idle))),
        None => request,
    };
    let response = match timeout {
        Some(timeout) => match tokio::time::timeout(timeout, next.run(request)).await {
            Ok(response) => response,
            Err(_) => {
                metrics::counter!("carrack_http_timeouts_total", "format" => surface.as_str()).increment(1);
                let message = format!("the request took longer than {}s", timeout.as_secs());
                return reject(surface, StatusCode::SERVICE_UNAVAILABLE, &message);
            }
        },
        None => next.run(request).await,
    };
    if response.status() == StatusCode::UNAUTHORIZED && credential.is_some() {
        metrics::counter!("carrack_auth_failures_total", "format" => surface.as_str()).increment(1);
        if let Some(failures) = &limiter.failures {
            for key in [ip, credential].into_iter().flatten() {
                failures.charge(key, now);
            }
        }
    }
    response
}

fn refuse(surface: Surface, limit: &'static str, wait: Duration, message: &str) -> Response {
    metrics::counter!("carrack_rate_limited_total", "format" => surface.as_str(), "limit" => limit).increment(1);
    let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
    let mut response = reject(
        surface,
        StatusCode::TOO_MANY_REQUESTS,
        &format!("{message}; retry in {seconds}s (this server's limit)"),
    );
    response.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from(seconds.max(1)));
    response
}

/// An error in the shape the surface's clients print: the distribution
/// spec's `errors` for docker, `error` for npm, `errors[].detail` for
/// cargo, plain text for Maven and go, `errors` for luarocks, and the
/// management API's `error` object for the rest.
fn reject(surface: Surface, status: StatusCode, message: &str) -> Response {
    match surface {
        Surface::Oci => {
            let code = if status == StatusCode::TOO_MANY_REQUESTS { "TOOMANYREQUESTS" } else { "UNAVAILABLE" };
            let mut response = OciError::new(status, code, message).into_response();
            response.headers_mut().insert("docker-distribution-api-version", HeaderValue::from_static("registry/2.0"));
            response
        }
        Surface::Npm => NpmError::new(status, message).into_response(),
        Surface::Cargo => CargoError::new(status, message).into_response(),
        Surface::Pypi => PypiError::new(status, message).into_response(),
        Surface::Maven => MavenError::new(status, message).into_response(),
        Surface::Go => GoError::new(status, message).into_response(),
        Surface::LuaRocks => LuaRocksError::new(status, message).into_response(),
        Surface::Scim => crate::scim::ScimError::status(status, message).into_response(),
        _ => {
            let code = if status == StatusCode::TOO_MANY_REQUESTS { "rate_limited" } else { "timeout" };
            (status, Json(json!({ "error": { "code": code, "message": message } }))).into_response()
        }
    }
}
