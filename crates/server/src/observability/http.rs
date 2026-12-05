//! Request counts, latency, bytes, and pull-through cache results for every
//! HTTP request.

use std::{
    pin::Pin,
    sync::atomic::{AtomicUsize, Ordering},
    task::{Context, Poll},
    time::Instant,
};

use axum::{
    body::Body,
    extract::{MatchedPath, Request},
    http::Method,
    middleware::Next,
    response::Response,
};
use bytes::Bytes;
use carrack_core::{format::MatchedRoute, upstream::CACHE_HEADER};
use http_body::{Frame, SizeHint};
use opentelemetry::trace::TraceContextExt;
use pin_project_lite::pin_project;
use tracing_opentelemetry::OpenTelemetrySpanExt;

use crate::surface::Surface;

static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

/// Requests on this process whose responses have not finished streaming.
pub fn in_flight() -> usize {
    IN_FLIGHT.load(Ordering::Relaxed)
}

/// Counts each request in `carrack_http_requests_total` and its time to
/// response headers in `carrack_http_request_duration_seconds`, labeled by
/// format, route template, method, and status; body bytes in
/// `carrack_http_request_bytes_total` and `carrack_http_response_bytes_total`
/// by format; and proxied responses in `carrack_proxy_cache_total` by format
/// and cache result. Labels never carry names, digests, or tokens: a route
/// is its template, and a path no route matched is `unmatched`.
pub async fn track(request: Request, next: Next) -> Response {
    let started = Instant::now();
    let format = Surface::of(request.uri().path()).as_str();
    let method = match *request.method() {
        Method::GET => "GET",
        Method::HEAD => "HEAD",
        Method::POST => "POST",
        Method::PUT => "PUT",
        Method::PATCH => "PATCH",
        Method::DELETE => "DELETE",
        Method::OPTIONS => "OPTIONS",
        _ => "other",
    };
    let matched = request.extensions().get::<MatchedPath>().map(|path| path.as_str().to_owned());
    let request = request.map(|body| Body::new(Counted::new(body, format, Direction::In)));
    IN_FLIGHT.fetch_add(1, Ordering::Relaxed);
    metrics::gauge!("carrack_http_requests_in_flight", "format" => format).increment(1);
    let response = next.run(request).await;
    let route = match response.extensions().get::<MatchedRoute>() {
        Some(MatchedRoute(template)) => (*template).to_owned(),
        None => matched.unwrap_or_else(|| "unmatched".to_owned()),
    };
    let status = response.status().as_str().to_owned();
    let span = tracing::Span::current();
    span.record("http.route", route.as_str());
    span.record("otel.name", format!("{method} {route}"));
    // The exported span started before the route was known; rename it.
    span.context().span().update_name(format!("{method} {route}"));
    span.record("http.response.status_code", response.status().as_u16());
    metrics::counter!(
        "carrack_http_requests_total",
        "format" => format, "route" => route.clone(), "method" => method, "status" => status.clone()
    )
    .increment(1);
    metrics::histogram!(
        "carrack_http_request_duration_seconds",
        "format" => format, "route" => route, "method" => method, "status" => status
    )
    .record(started.elapsed().as_secs_f64());
    if let Some(cache) = response.headers().get(CACHE_HEADER) {
        let result = match cache.as_bytes() {
            b"hit" => "hit",
            b"miss" => "miss",
            b"revalidated" => "revalidated",
            b"stale" => "stale",
            _ => "other",
        };
        metrics::counter!("carrack_proxy_cache_total", "format" => format, "result" => result).increment(1);
    }
    response.map(|body| Body::new(Counted::new(body, format, Direction::Out)))
}

#[derive(Clone, Copy)]
enum Direction {
    In,
    Out,
}

pin_project! {
    /// A body that counts its bytes when dropped. A response body also ends
    /// its request's time in flight.
    struct Counted {
        #[pin]
        inner: Body,
        format: &'static str,
        direction: Direction,
        bytes: u64,
    }

    impl PinnedDrop for Counted {
        fn drop(this: Pin<&mut Self>) {
            let (format, bytes) = (this.format, this.bytes);
            match this.direction {
                Direction::In if bytes > 0 => {
                    metrics::counter!("carrack_http_request_bytes_total", "format" => format).increment(bytes);
                }
                Direction::In => {}
                Direction::Out => {
                    metrics::counter!("carrack_http_response_bytes_total", "format" => format).increment(bytes);
                    metrics::gauge!("carrack_http_requests_in_flight", "format" => format).decrement(1);
                    IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
                }
            }
        }
    }
}

impl Counted {
    fn new(inner: Body, format: &'static str, direction: Direction) -> Self {
        Self { inner, format, direction, bytes: 0 }
    }
}

impl http_body::Body for Counted {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = self.project();
        let polled = this.inner.poll_frame(cx);
        if let Poll::Ready(Some(Ok(frame))) = &polled
            && let Some(data) = frame.data_ref()
        {
            *this.bytes += data.len() as u64;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
