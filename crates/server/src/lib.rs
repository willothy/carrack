pub mod api;

use std::sync::Arc;

use axum::{Router, routing::get};
use gantry_core::{Gantry, format::Format};
use tower_http::trace::TraceLayer;

pub fn app(gantry: Arc<Gantry>) -> Router {
    let formats: Vec<Box<dyn Format>> =
        vec![Box::new(gantry_oci::Oci), Box::new(gantry_npm::Npm), Box::new(gantry_cargo::Cargo)];
    let mut router = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .merge(api::router(gantry.clone(), formats.iter().map(|f| f.format()).collect()));
    for format in formats {
        router = router.merge(format.router(gantry.clone()));
    }
    router.layer(TraceLayer::new_for_http())
}
