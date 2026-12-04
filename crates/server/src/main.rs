use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, bail};
use clap::{Args, Parser, Subcommand};
use gantry_core::{
    Gantry,
    audit::{Actor, AuditRecord},
    auth::generate_token,
    blob::{BlobStore, Bucket},
    meta::MetaStore,
    model::{Org, new_id, validate_slug},
    service::GantryConfig,
};
use gantry_meta_turso::{
    TursoMeta,
    replicate::{Lease, Replicator, restore_if_missing},
};
use object_store::{
    ObjectStore, aws::AmazonS3Builder, aws::S3ConditionalPut, azure::MicrosoftAzureBuilder, gcp::GoogleCloudStorageBuilder,
    local::LocalFileSystem, memory::InMemory,
};
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
use url::Url;

#[derive(Parser)]
#[command(name = "gantry", version, about = "Package and container registry in a box")]
#[command(args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    serve: ServeArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Run the registry server (the default).
    Serve(ServeArgs),
    /// Work with API tokens offline.
    #[command(subcommand)]
    Token(TokenCommand),
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Print a new random token, for use as GANTRY_BOOTSTRAP_TOKEN.
    Generate,
}

#[derive(Args)]
struct ServeArgs {
    /// Address to listen on.
    #[arg(long, env = "GANTRY_LISTEN", default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    /// The URL clients reach this server at.
    #[arg(long, env = "GANTRY_PUBLIC_URL", default_value = "http://localhost:8080")]
    public_url: Url,
    /// Local directory for the metadata database.
    #[arg(long, env = "GANTRY_DATA_DIR", default_value = "./data")]
    data_dir: PathBuf,
    /// Where blobs and metadata snapshots live: s3://bucket/prefix,
    /// gs://bucket/prefix, az://container/prefix, file:///path, or memory://.
    /// Defaults to <data-dir>/objects on local disk. Cloud credentials come
    /// from the usual AWS_*, GOOGLE_*, or AZURE_* variables.
    #[arg(long, env = "GANTRY_STORAGE_URL")]
    storage_url: Option<String>,
    /// Ship metadata snapshots to the storage bucket and restore them on an empty disk.
    #[arg(long, env = "GANTRY_META_REPLICATION", default_value_t = true, action = clap::ArgAction::Set)]
    meta_replication: bool,
    /// Seconds between metadata snapshots when something changed.
    #[arg(long, env = "GANTRY_SNAPSHOT_INTERVAL", default_value_t = 30)]
    snapshot_interval: u64,
    /// Metadata snapshots to keep in the bucket.
    #[arg(long, env = "GANTRY_SNAPSHOT_RETAIN", default_value_t = 48)]
    snapshot_retain: usize,
    /// An instance administrator token from `gantry token generate`.
    #[arg(long, env = "GANTRY_BOOTSTRAP_TOKEN", hide_env_values = true)]
    bootstrap_token: Option<String>,
    /// Create this org on startup if it does not exist.
    #[arg(long, env = "GANTRY_DEFAULT_ORG")]
    default_org: Option<String>,
    /// Use X-Forwarded-For for client IPs. Enable only behind a trusted proxy.
    #[arg(long, env = "GANTRY_TRUST_PROXY_HEADERS", default_value_t = false, action = clap::ArgAction::Set)]
    trust_proxy_headers: bool,
    /// Log as JSON lines instead of human-readable text.
    #[arg(long, env = "GANTRY_LOG_JSON", default_value_t = false, action = clap::ArgAction::Set)]
    log_json: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Command::Token(TokenCommand::Generate)) => {
            println!("{}", generate_token().2);
            Ok(())
        }
        Some(Command::Serve(args)) => serve(args).await,
        None => serve(cli.serve).await,
    }
}

fn init_logging(json: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,tower_http=info,turso_core=warn".into());
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

fn open_bucket(url: &str) -> anyhow::Result<Bucket> {
    let parsed = Url::parse(url).with_context(|| format!("invalid storage URL {url:?}"))?;
    let prefix = parsed.path().trim_matches('/').to_owned();
    let store: Arc<dyn ObjectStore> = match parsed.scheme() {
        "file" => {
            std::fs::create_dir_all(parsed.path()).with_context(|| format!("creating {}", parsed.path()))?;
            return Ok(Bucket::new(Arc::new(LocalFileSystem::new_with_prefix(parsed.path())?), ""));
        }
        "memory" => Arc::new(InMemory::new()),
        "s3" | "s3a" => Arc::new(
            AmazonS3Builder::from_env()
                .with_url(url)
                .with_conditional_put(S3ConditionalPut::ETagMatch)
                .build()?,
        ),
        "gs" => Arc::new(GoogleCloudStorageBuilder::from_env().with_url(url).build()?),
        "az" | "azure" | "abfs" | "abfss" => Arc::new(MicrosoftAzureBuilder::from_env().with_url(url).build()?),
        other => bail!("unsupported storage scheme {other:?}"),
    };
    Ok(Bucket::new(store, prefix))
}

async fn ensure_org(meta: &dyn MetaStore, slug: &str) -> anyhow::Result<()> {
    validate_slug("org", slug)?;
    if meta.org_by_slug(slug).await?.is_some() {
        return Ok(());
    }
    let org = Org { id: new_id(), slug: slug.to_owned(), name: slug.to_owned(), created_at: chrono::Utc::now() };
    let audit = AuditRecord {
        org_id: None,
        actor: Actor::system(),
        action: "org.create".to_owned(),
        target: slug.to_owned(),
        details: serde_json::json!({ "org_id": org.id, "source": "GANTRY_DEFAULT_ORG" }),
        ip: None,
        user_agent: None,
    };
    meta.create_org(&org, &audit).await?;
    tracing::info!(org = slug, "created default org");
    Ok(())
}

async fn shutdown_signal(shutdown: CancellationToken) {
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
        _ = shutdown.cancelled() => return,
    }
    tracing::info!("shutting down");
    shutdown.cancel();
}

async fn serve(args: ServeArgs) -> anyhow::Result<()> {
    init_logging(args.log_json);
    let storage_url = match &args.storage_url {
        Some(url) => url.clone(),
        None => {
            let dir = std::path::absolute(args.data_dir.join("objects"))?;
            format!("file://{}", dir.display())
        }
    };
    let bucket = open_bucket(&storage_url)?;
    let db_path = args.data_dir.join("meta.db");
    let shutdown = CancellationToken::new();
    let lease_lost = Arc::new(AtomicBool::new(false));

    let lease = if args.meta_replication {
        let holder = format!("{}-{}", std::env::var("HOSTNAME").unwrap_or_else(|_| "gantry".into()), new_id());
        let lease = Lease::acquire(bucket.clone(), holder, Duration::from_secs(30)).await?;
        if restore_if_missing(&bucket, &db_path).await? {
            tracing::info!(path = %db_path.display(), "metadata restored from bucket");
        }
        lease
    } else {
        None
    };

    let meta = Arc::new(TursoMeta::open(&db_path).await?);
    let config = GantryConfig { public_url: args.public_url.clone(), trust_proxy_headers: args.trust_proxy_headers };
    let gantry = Arc::new(Gantry::new(meta.clone(), BlobStore::new(bucket.clone()), config).await?);
    if let Some(token) = &args.bootstrap_token {
        gantry.ensure_bootstrap_token(token).await?;
    }
    if let Some(org) = &args.default_org {
        ensure_org(gantry.meta.as_ref(), org).await?;
    }

    let lease = lease.map(|lease| Arc::new(Mutex::new(Some(lease))));
    if let Some(lease) = lease.clone() {
        let (shutdown, lease_lost) = (shutdown.clone(), lease_lost.clone());
        tokio::spawn(async move {
            loop {
                let period = match lease.lock().await.as_ref() {
                    Some(lease) => lease.ttl() / 3,
                    None => return,
                };
                tokio::select! {
                    _ = tokio::time::sleep(period) => {}
                    _ = shutdown.cancelled() => return,
                }
                let mut guard = lease.lock().await;
                let Some(held) = guard.as_mut() else { return };
                if let Err(err) = held.renew().await {
                    tracing::error!(error = %err, "lost the metadata lease; stopping to avoid two writers");
                    lease_lost.store(true, Ordering::SeqCst);
                    guard.take();
                    shutdown.cancel();
                    return;
                }
            }
        });
    }

    let replicator = args.meta_replication.then(|| Arc::new(Mutex::new(Replicator::new(bucket.clone(), meta.clone(), args.snapshot_retain))));
    if let Some(replicator) = replicator.clone() {
        let shutdown = shutdown.clone();
        let interval = Duration::from_secs(args.snapshot_interval.max(1));
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    _ = shutdown.cancelled() => return,
                }
                if let Err(err) = replicator.lock().await.snapshot().await {
                    tracing::error!(error = %err, "metadata snapshot failed");
                }
            }
        });
    }

    tokio::spawn(shutdown_signal(shutdown.clone()));
    let listener = tokio::net::TcpListener::bind(args.listen).await.with_context(|| format!("binding {}", args.listen))?;
    tracing::info!(listen = %args.listen, public_url = %args.public_url, storage = %redact(&storage_url), "gantry listening");
    axum::serve(listener, gantry_server::app(gantry).into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown.clone().cancelled_owned())
        .await?;

    if lease_lost.load(Ordering::SeqCst) {
        bail!("stopped after losing the metadata lease");
    }
    if let Some(replicator) = replicator {
        match replicator.lock().await.snapshot().await {
            Ok(Some(key)) => tracing::info!(snapshot = key, "uploaded final metadata snapshot"),
            Ok(None) => {}
            Err(err) => tracing::error!(error = %err, "final metadata snapshot failed"),
        }
    }
    if let Some(lease) = lease
        && let Some(lease) = lease.lock().await.take()
        && let Err(err) = lease.release().await
    {
        tracing::warn!(error = %err, "failed to release the metadata lease");
    }
    Ok(())
}

/// Storage URLs may carry credentials in the query string; log only the location.
fn redact(url: &str) -> String {
    match Url::parse(url) {
        Ok(mut parsed) => {
            parsed.set_query(None);
            let _ = parsed.set_password(None);
            parsed.to_string()
        }
        Err(_) => Path::new(url).display().to_string(),
    }
}
