//! Logs, and with CARRACK_OTEL_ENDPOINT, traces exported over OTLP.

use std::net::SocketAddr;

use anyhow::Context;
use opentelemetry::{KeyValue, trace::TracerProvider};
use opentelemetry_otlp::{Protocol, WithExportConfig};
use opentelemetry_sdk::{Resource, propagation::TraceContextPropagator, trace::SdkTracerProvider};
use tracing_subscriber::{EnvFilter, Layer, Registry, layer::SubscriberExt, util::SubscriberInitExt};

use crate::cli::{OtlpProtocol, ServeArgs};

/// What the server's own crates trace at debug level (metadata, storage, and
/// upstream calls), beside every request.
const TRACED: &str = "info,carrack_server=debug,carrack_core=debug";

fn filter() -> EnvFilter {
    EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,tower_http=info,turso_core=warn".into())
}

fn logs(json: bool, stderr: bool) -> Box<dyn Layer<Registry> + Send + Sync> {
    let logs = tracing_subscriber::fmt::layer();
    match (json, stderr) {
        (true, true) => logs.json().with_writer(std::io::stderr).boxed(),
        (true, false) => logs.json().boxed(),
        (false, true) => logs.with_writer(std::io::stderr).boxed(),
        (false, false) => logs.boxed(),
    }
}

/// Logs to stdout for the server, and to stderr for commands whose output
/// is on stdout.
pub fn init_logs(json: bool, stderr: bool) {
    tracing_subscriber::registry().with(logs(json, stderr).with_filter(filter())).init();
}

/// The server's logs, and its tracer when CARRACK_OTEL_ENDPOINT is set.
/// Shut it down last, to export the spans still buffered.
pub struct Telemetry(Option<SdkTracerProvider>);

impl Telemetry {
    pub fn init(args: &ServeArgs) -> anyhow::Result<Self> {
        let Some(endpoint) = &args.otel_endpoint else {
            init_logs(args.log_json, false);
            return Ok(Self(None));
        };
        let protocol = match args.otel_protocol {
            Some(protocol) => protocol,
            None => match std::env::var("OTEL_EXPORTER_OTLP_PROTOCOL").as_deref() {
                Ok("http/protobuf") => OtlpProtocol::HttpProtobuf,
                Ok("grpc") | Err(_) => OtlpProtocol::Grpc,
                Ok(other) => {
                    anyhow::bail!("unsupported OTEL_EXPORTER_OTLP_PROTOCOL {other:?}: use grpc or http/protobuf")
                }
            },
        };
        let exporter = match protocol {
            OtlpProtocol::Grpc => {
                opentelemetry_otlp::SpanExporter::builder().with_tonic().with_endpoint(endpoint.as_str()).build()
            }
            OtlpProtocol::HttpProtobuf => {
                let mut url = endpoint.clone();
                if url.path() == "/" {
                    url.set_path("/v1/traces");
                }
                opentelemetry_otlp::SpanExporter::builder()
                    .with_http()
                    .with_protocol(Protocol::HttpBinary)
                    .with_endpoint(url.as_str())
                    .build()
            }
        }
        .context("building the OTLP span exporter")?;
        let mut resource = Resource::builder();
        if std::env::var_os("OTEL_SERVICE_NAME").is_none() {
            resource = resource.with_service_name("carrack");
        }
        let resource = resource.with_attribute(KeyValue::new("service.version", env!("CARGO_PKG_VERSION"))).build();
        let provider = SdkTracerProvider::builder().with_batch_exporter(exporter).with_resource(resource).build();
        opentelemetry::global::set_text_map_propagator(TraceContextPropagator::new());
        let traces =
            tracing_opentelemetry::layer().with_tracer(provider.tracer("carrack")).with_filter(EnvFilter::new(TRACED));
        tracing_subscriber::registry().with(logs(args.log_json, false).with_filter(filter())).with(traces).init();
        tracing::info!(endpoint = %endpoint, ?protocol, "exporting traces over OTLP");
        Ok(Self(Some(provider)))
    }

    pub fn shutdown(self) {
        if let Some(provider) = self.0
            && let Err(err) = provider.shutdown()
        {
            tracing::warn!(error = %err, "exporting the last spans failed");
        }
    }
}

/// Serves /metrics, /healthz, and /readyz on their own listener until the
/// process exits, so they answer through a graceful shutdown.
pub async fn serve_metrics(listen: SocketAddr, health: carrack_server::health::Health) -> anyhow::Result<()> {
    let app = carrack_server::observability::router(carrack_server::observability::install())
        .merge(carrack_server::health::routes(health));
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    tracing::info!(listen = %listen, "serving metrics");
    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            tracing::error!(error = %err, "the metrics listener failed");
        }
    });
    Ok(())
}
