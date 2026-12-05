//! Graceful shutdown: fail /readyz, keep serving for GANTRY_SHUTDOWN_DELAY
//! (or until a second signal), close the listener, and give what is in flight
//! GANTRY_SHUTDOWN_TIMEOUT.

use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
    time::Duration,
};

use axum::Router;
use gantry_server::{health::Draining, observability};
use tokio::sync::Notify;

pub struct Drain {
    pub delay: Duration,
    pub timeout: Duration,
    pub draining: Draining,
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
    let Drain { delay, timeout, draining } = drain;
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
    tokio::select! {
        served = server => served?,
        () = deadline => tracing::warn!(
            in_flight = observability::in_flight(),
            "requests were still in flight at GANTRY_SHUTDOWN_TIMEOUT; stopping anyway"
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
