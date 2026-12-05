//! Graceful shutdown: fail /readyz, keep serving for CARRACK_SHUTDOWN_DELAY
//! (or until a second signal), close the listener, and give what is in flight
//! CARRACK_SHUTDOWN_TIMEOUT: requests, and background workers (webhook
//! delivery, audit export), which stop taking new work when the drain starts
//! and finish what they hold.

use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use axum::Router;
use carrack_server::{health::Draining, observability};
use tokio::sync::Notify;

pub struct Drain {
    pub delay: Duration,
    pub timeout: Duration,
    pub draining: Draining,
    /// Background tasks that end on their own once `draining` is set.
    pub workers: Vec<tokio::task::JoinHandle<()>>,
}

/// Serves `app` until SIGTERM, Ctrl-C, or `fenced` resolves, then drains.
/// Returns why the server was fenced, if it was: a fenced store refuses
/// every write, so it stops at once rather than after the delay.
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: Router,
    drain: Drain,
    fenced: impl Future<Output = String> + Send + 'static,
) -> anyhow::Result<Option<String>> {
    let Drain { delay, timeout, draining, workers } = drain;
    let reason = Arc::new(OnceLock::new());
    let closing = Arc::new(Notify::new());
    let signal = {
        let (reason, closing) = (reason.clone(), closing.clone());
        async move {
            tokio::select! {
                () = shutdown_signal() => {
                    draining.start();
                    if !delay.is_zero() {
                        tracing::info!(delay = ?delay, "failing /readyz; still serving until the delay ends");
                        tokio::select! {
                            () = tokio::time::sleep(delay) => {}
                            () = shutdown_signal() => tracing::info!("a second signal cut the delay short"),
                        }
                    }
                }
                fenced = fenced => {
                    tracing::error!(reason = fenced, "fenced from the metadata log; shutting down");
                    draining.start();
                    let _ = reason.set(fenced);
                }
            }
            tracing::info!(
                in_flight = observability::in_flight(),
                timeout = ?timeout,
                "closed the listener; waiting for requests in flight"
            );
            closing.notify_one();
        }
    };
    let server = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(signal)
        .into_future();
    let deadline = async {
        closing.notified().await;
        tokio::time::sleep(timeout).await;
    };
    let finished = async {
        let served = server.await;
        futures::future::join_all(workers).await;
        served
    };
    tokio::select! {
        served = finished => served?,
        () = deadline => tracing::warn!(
            in_flight = observability::in_flight(),
            "requests or background work were still in flight at CARRACK_SHUTDOWN_TIMEOUT; stopping anyway"
        ),
    }
    Ok(reason.get().cloned())
}

async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("installing SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
    tracing::info!("shutting down");
}
