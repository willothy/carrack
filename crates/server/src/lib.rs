pub mod api;
pub mod audit_export;
mod auth;
pub mod cloud;
pub mod keys;
pub mod setup;
pub mod webhooks;

use std::sync::Arc;

use axum::{
    Router,
    extract::Request,
    http::{HeaderValue, Method, header},
    routing::get,
};
use gantry_core::{
    Gantry,
    format::Format,
    gc::{Collector, GcConfig},
};
use gantry_oidc::Oidc;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};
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
    let formats: Vec<Box<dyn Format>> =
        vec![Box::new(gantry_oci::Oci), Box::new(gantry_npm::Npm), Box::new(gantry_cargo::Cargo)];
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
        .route("/cloud/challenge", get(cloud::challenge).with_state(state.clone()));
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
    let mut router = Router::new().route("/healthz", get(|| async { "ok" })).merge(control);
    for format in formats {
        router = router.merge(format.router(gantry.clone()));
    }
    // Spans name the path only: SSO callbacks carry one-time codes in the query.
    router.layer(TraceLayer::new_for_http().make_span_with(
        |request: &Request| tracing::debug_span!("request", method = %request.method(), path = request.uri().path()),
    ))
}
