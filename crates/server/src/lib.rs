pub mod api;
mod auth;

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
use tower_http::{cors::CorsLayer, trace::TraceLayer};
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
        settings: Arc::new(settings),
    };
    let mut control = api::router(state.clone()).merge(auth::router(state.clone()));
    if !state.settings.dashboard_origins.is_empty() {
        let origins = state.settings.dashboard_origins.iter().map(|url| {
            HeaderValue::from_str(&url.origin().ascii_serialization()).expect("an origin is a valid header value")
        });
        control = control.layer(
            CorsLayer::new()
                .allow_origin(origins.collect::<Vec<_>>())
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
