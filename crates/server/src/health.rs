//! Liveness (`/healthz`) and readiness (`/readyz`).
//!
//! `/healthz` says the process serves HTTP. `/readyz` says it can serve
//! requests: the metadata store answers a query, the bucket answers a `HEAD`
//! of a marker object, a cloud-mode server has registered with Carrack Cloud,
//! and it is not shutting down. Load balancers should route by `/readyz` and
//! orchestrators restart by `/healthz`.

use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use bytes::Bytes;
use carrack_core::{Carrack, blob::Bucket};
use object_store::ObjectStoreExt;
use serde_json::json;

use crate::cloud::CloudMode;

/// The object `/readyz` checks for, at the root of the bucket's prefix.
/// The name is historical (from before the rename to Carrack): buckets
/// already hold the marker under it, so it must not change.
pub const MARKER: &str = "gantry-ready";

/// How long each check may take before it counts as failed.
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Set once shutdown starts, so `/readyz` fails and load balancers drain the
/// replica while it finishes what is in flight.
#[derive(Clone, Default)]
pub struct Draining(Arc<AtomicBool>);

impl Draining {
    pub fn start(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    pub fn is_draining(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// What `/readyz` checks.
#[derive(Clone)]
pub struct Health {
    pub carrack: Arc<Carrack>,
    pub cloud: Option<Arc<CloudMode>>,
    pub draining: Draining,
}

/// `/healthz` and `/readyz`.
pub fn routes(health: Health) -> Router {
    Router::new().route("/healthz", get(|| async { "ok" })).route("/readyz", get(readyz)).with_state(health)
}

/// Writes the marker, which also shows the bucket takes writes.
pub async fn mark(bucket: &Bucket) -> carrack_core::Result<()> {
    // The contents are historical (from before the rename to Carrack), kept so existing markers stay byte-identical.
    let marker = Bytes::from_static(b"gantry\n");
    bucket.store.put(&bucket.path(MARKER), marker.into()).await?;
    Ok(())
}

async fn check<T, E: std::fmt::Display>(name: &str, call: impl Future<Output = Result<T, E>>) -> bool {
    match tokio::time::timeout(CHECK_TIMEOUT, call).await {
        Ok(Ok(_)) => true,
        Ok(Err(err)) => {
            tracing::warn!(check = name, error = %err, "readiness check failed");
            false
        }
        Err(_) => {
            tracing::warn!(check = name, timeout = ?CHECK_TIMEOUT, "readiness check timed out");
            false
        }
    }
}

async fn readyz(State(health): State<Health>) -> Response {
    let bucket = health.carrack.blobs.bucket();
    let marker = bucket.path(MARKER);
    let (metadata, storage) = tokio::join!(
        check("metadata", health.carrack.meta.org_by_id("readyz")),
        check("storage", async {
            match bucket.store.head(&marker).await {
                Err(object_store::Error::NotFound { .. }) => Ok(()),
                other => other.map(|_| ()),
            }
        }),
    );
    let registered = health.cloud.as_ref().map(|cloud| cloud.client().is_some());
    let draining = health.draining.is_draining();
    let ready = metadata && storage && registered != Some(false) && !draining;
    let state = |ok: bool| if ok { "ok" } else { "failing" };
    let body = json!({
        "status": if ready { "ready" } else { "not ready" },
        "checks": {
            "metadata": state(metadata),
            "storage": state(storage),
            "cloud": registered.map(|registered| if registered { "registered" } else { "not registered" }),
            "shutdown": if draining { "draining" } else { "running" },
        },
    });
    let status = if ready { StatusCode::OK } else { StatusCode::SERVICE_UNAVAILABLE };
    (status, Json(body)).into_response()
}
