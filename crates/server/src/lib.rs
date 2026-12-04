pub mod api;

use std::sync::Arc;

use axum::{Router, routing::get};
use gantry_core::{Gantry, format::Format};
use tower_http::trace::TraceLayer;

/// The registry formats this build serves.
pub fn formats() -> Vec<Box<dyn Format>> {
    vec![Box::new(gantry_oci::Oci)]
}

pub fn app(gantry: Arc<Gantry>) -> Router {
    let formats = formats();
    let mut router = Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .merge(api::router(gantry.clone(), formats.iter().map(|f| f.format()).collect()));
    for format in formats {
        router = router.merge(format.router(gantry.clone()));
    }
    router.layer(TraceLayer::new_for_http())
}
