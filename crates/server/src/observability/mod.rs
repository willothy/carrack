//! Prometheus metrics, served at `/metrics` on `CARRACK_METRICS_LISTEN`: the
//! recorder, and the instrumentation of HTTP requests, the metadata store,
//! and the bucket. Formats and `carrack-core` record through the `metrics`
//! facade too (uploads, upstream requests, garbage collection). See
//! docs/operations.md for every series.

mod http;
mod meta;
mod store;

use std::{sync::OnceLock, time::Duration};

use axum::{Router, http::header, routing::get};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

pub use self::{
    http::{in_flight, track},
    meta::InstrumentedMeta,
    store::InstrumentedStore,
};

/// Histogram buckets, in seconds, for every `*_duration_seconds` series.
const BUCKETS: &[f64] =
    &[0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0, 120.0, 300.0];

static RECORDER: OnceLock<PrometheusHandle> = OnceLock::new();

/// Installs the process's recorder on first use and returns its handle.
/// Until it is installed, recording costs nothing.
pub fn install() -> PrometheusHandle {
    RECORDER
        .get_or_init(|| {
            let recorder =
                PrometheusBuilder::new().set_buckets(BUCKETS).expect("the buckets are not empty").build_recorder();
            let handle = recorder.handle();
            metrics::set_global_recorder(recorder).expect("no other metrics recorder is installed");
            let upkeep = handle.clone();
            std::thread::Builder::new()
                .name("metrics-upkeep".into())
                .spawn(move || {
                    loop {
                        std::thread::sleep(Duration::from_secs(5));
                        upkeep.run_upkeep();
                    }
                })
                .expect("spawning the metrics upkeep thread");
            metrics::gauge!("carrack_build_info", "version" => env!("CARGO_PKG_VERSION")).set(1.0);
            handle
        })
        .clone()
}

/// `/metrics` in the Prometheus text format.
pub fn router(handle: PrometheusHandle) -> Router {
    Router::new().route(
        "/metrics",
        get(move || {
            let handle = handle.clone();
            async move { ([(header::CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")], handle.render()) }
        }),
    )
}
