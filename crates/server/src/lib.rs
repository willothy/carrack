pub mod api;
pub mod audit_export;
mod auth;
pub mod cloud;
pub mod health;
pub mod keys;
pub mod limits;
pub mod observability;
mod scim;
pub mod setup;
mod surface;
pub mod webhooks;

use std::sync::Arc;

use axum::{
    Router,
    extract::{DefaultBodyLimit, MatchedPath, Request},
    http::{HeaderMap, HeaderValue, Method, header},
    middleware,
    routing::get,
};
use gantry_core::{
    Gantry,
    format::Format,
    gc::{Collector, GcConfig},
};
use gantry_oidc::Oidc;
use opentelemetry::{propagation::Extractor, trace::TraceContextExt};
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};
use tracing_opentelemetry::OpenTelemetrySpanExt;
use url::Url;

pub use gantry_core::encryption::EncryptionKey;

/// Server settings beyond what the formats need.
#[derive(Default)]
pub struct Settings {
    /// Origins of dashboards allowed to call `/api` and `/auth` from a
    /// browser and to receive SSO sign-in results.
    pub dashboard_origins: Vec<Url>,
    /// Encrypts stored IdP client secrets; SSO cannot be configured without it.
    pub encryption_key: Option<EncryptionKey>,
    /// Grace period and upload TTL for API-triggered garbage collection.
    pub gc: GcConfig,
    /// Sign-in through Gantry Cloud for every org, instead of per-org SSO.
    pub cloud: Option<Arc<cloud::CloudMode>>,
    /// Retries and auto-disabling of webhook deliveries.
    pub webhooks: webhooks::WebhookConfig,
    /// Body limits, timeouts, and rate limits for every route.
    pub limits: limits::Limits,
    /// Set when shutdown starts, failing `/readyz`.
    pub draining: health::Draining,
    /// Answers the TXT lookups that verify an org's email domains.
    pub dns: gantry_outbound::dns::Dns,
    /// The trusted root OCI signature policies verify keyless signatures with.
    pub signatures: Arc<gantry_oci::Signatures>,
}

impl Settings {
    /// Whether a browser on `origin` may call `/api` and `/auth` and receive
    /// sign-in results: a configured dashboard, or the registered tenant's.
    pub fn allows_origin(&self, origin: &url::Origin) -> bool {
        self.dashboard_origins.iter().any(|url| &url.origin() == origin)
            || self.cloud.as_ref().is_some_and(|cloud| cloud.is_dashboard_origin(origin))
    }
}

pub fn app(gantry: Arc<Gantry>) -> Router {
    app_with(gantry, Settings::default())
}

pub fn app_with(gantry: Arc<Gantry>, settings: Settings) -> Router {
    let formats: Vec<Box<dyn Format>> = vec![
        Box::new(gantry_oci::Oci::new(settings.signatures.clone())),
        Box::new(gantry_npm::Npm),
        Box::new(gantry_cargo::Cargo),
    ];
    if let Some(cloud) = &settings.cloud {
        gantry.set_cloud_sessions(cloud.clone());
    }
    let health =
        health::Health { gantry: gantry.clone(), cloud: settings.cloud.clone(), draining: settings.draining.clone() };
    let limiter = Arc::new(limits::Limiter::new(gantry.clone(), settings.limits.clone()));
    let state = api::ApiState {
        gantry: gantry.clone(),
        formats: Arc::new(formats.iter().map(|f| f.format()).collect()),
        oidc: Arc::new(Oidc::new(&gantry.outbound)),
        collector: Arc::new(Collector::new(gantry.clone(), settings.gc)),
        webhooks: Arc::new(webhooks::Deliverer::new(
            gantry.clone(),
            settings.encryption_key.clone(),
            settings.webhooks.clone(),
        )),
        settings: Arc::new(settings),
    };
    let mut control = api::router(state.clone())
        .merge(auth::router(state.clone()))
        .merge(setup::router(state.clone()))
        .merge(scim::router(state.clone()))
        .route("/cloud/challenge", get(cloud::challenge).with_state(state.clone()))
        .layer(DefaultBodyLimit::max(state.settings.limits.api_body));
    if !state.settings.dashboard_origins.is_empty() || state.settings.cloud.is_some() {
        let settings = state.settings.clone();
        let allowed = AllowOrigin::predicate(move |origin: &HeaderValue, _| {
            origin
                .to_str()
                .ok()
                .and_then(|o| Url::parse(o).ok())
                .is_some_and(|url| settings.allows_origin(&url.origin()))
        });
        control = control.layer(
            CorsLayer::new()
                .allow_origin(allowed)
                .allow_methods([Method::GET, Method::POST, Method::PUT, Method::PATCH, Method::DELETE])
                .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
                .max_age(std::time::Duration::from_secs(600)),
        );
    }
    let mut router = health::routes(health).merge(control);
    for format in formats {
        router = router.merge(format.router(gantry.clone()));
    }
    router
        .layer(middleware::from_fn_with_state(limiter, limits::enforce))
        .layer(middleware::from_fn(observability::track))
        .layer(TraceLayer::new_for_http().make_span_with(request_span))
}

/// The span every request runs in, continuing the caller's trace from a W3C
/// `traceparent` header. With tracing on, its `trace_id` is in every log line
/// the request writes. It names the path only: SSO callbacks carry one-time
/// codes in the query. [`observability::track`] records the route a format
/// matched and the status.
fn request_span(request: &Request) -> tracing::Span {
    let route = request.extensions().get::<MatchedPath>().map(MatchedPath::as_str);
    let span = tracing::info_span!(
        "request",
        otel.name = format!("{} {}", request.method(), route.unwrap_or("unmatched")),
        otel.kind = "server",
        method = %request.method(),
        path = request.uri().path(),
        http.route = route,
        http.response.status_code = tracing::field::Empty,
        trace_id = tracing::field::Empty,
    );
    let parent =
        opentelemetry::global::get_text_map_propagator(|propagator| propagator.extract(&Headers(request.headers())));
    let _ = span.set_parent(parent);
    let context = span.context();
    let trace = context.span().span_context().clone();
    if trace.is_valid() {
        span.record("trace_id", trace.trace_id().to_string());
    }
    span
}

/// Reads W3C trace context from request headers.
struct Headers<'a>(&'a HeaderMap);

impl Extractor for Headers<'_> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|value| value.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|name| name.as_str()).collect()
    }
}
