use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
};

use anyhow::{Context, bail};
use gantry_core::{
    Gantry,
    audit::{Actor, AuditRecord},
    blob::{BlobStore, Bucket, Presigner},
    encryption::EncryptionKey,
    gc::Collector,
    model::{Org, new_id, validate_slug},
    outbound,
    service::GantryConfig,
    session_keys::SessionKeyPolicy,
};
use gantry_server::{
    Settings,
    audit_export::{self, BucketSink, Exporter, HttpSink, Sink},
    cloud::{CloudConfig, CloudMode},
    webhooks::Deliverer,
};

use crate::{
    cli::ServeArgs,
    meta,
    settings::{self, Secrets},
    storage::{self, Storage},
};

/// How long a fenced server waits for in-flight requests before exiting.
const FENCED_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

/// What every command that works on the server's data opens.
pub struct Opened {
    pub secrets: Secrets,
    pub metadata: meta::Metadata,
    pub bucket: Bucket,
    pub storage_location: String,
    /// Presigns blob downloads, with GANTRY_STORAGE_REDIRECTS=on.
    pub presigner: Option<Presigner>,
    pub encryption_key: Option<EncryptionKey>,
}

/// Logs to stdout for the server, and to stderr for commands whose output
/// is on stdout.
pub fn init_logs(json: bool, stderr: bool) {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,tower_http=info,turso_core=warn".into());
    let logs = tracing_subscriber::fmt().with_env_filter(filter);
    match (json, stderr) {
        (true, true) => logs.json().with_writer(std::io::stderr).init(),
        (true, false) => logs.json().init(),
        (false, true) => logs.with_writer(std::io::stderr).init(),
        (false, false) => logs.init(),
    }
}

/// Checks the settings, then opens storage, metadata, and the keyring.
pub async fn open(args: &ServeArgs) -> anyhow::Result<Opened> {
    let mut secrets = settings::check(args)?;
    let storage_url = match &args.storage_url {
        Some(url) => url.clone(),
        None => format!("file://{}", std::path::absolute(args.data_dir.join("objects"))?.display()),
    };
    let Storage { bucket, location: storage_location, signer } = storage::open(&storage_url)?;
    let presigner = match (settings::redirect_ttl(args)?, signer) {
        (None, _) => None,
        (Some(_), None) => bail!(
            "GANTRY_STORAGE_REDIRECTS=on needs a store that presigns URLs (s3://, gs://, az://); {storage_location} cannot"
        ),
        (Some(ttl), Some(signer)) => {
            Some(Presigner { signer, ttl, public_base_url: args.storage_public_base_url.clone() })
        }
    };
    let metadata = meta::open(args, &secrets, (&bucket, &storage_location)).await?;
    let store = metadata.store.clone();
    let encryption_key =
        std::mem::take(&mut secrets.keyring).open(async |name: &str, init| Ok(store.secret(name, init).await?)).await?;
    Ok(Opened { secrets, metadata, bucket, storage_location, presigner, encryption_key })
}

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    init_logs(args.log_json, false);
    let gc = settings::gc(&args)?;
    let webhooks = settings::webhooks(&args)?;
    let Opened { secrets, metadata, bucket, storage_location, presigner, encryption_key } = open(&args).await?;
    let config = GantryConfig { public_url: args.public_url.clone(), trust_proxy_headers: args.trust_proxy_headers };
    let mut blobs = BlobStore::new(bucket);
    if let Some(presigner) = presigner {
        tracing::info!(
            ttl = %args.storage_redirect_ttl,
            public_base_url = presigner.public_base_url.as_ref().map(|url| url.as_str()),
            "redirecting blob downloads to presigned URLs"
        );
        blobs = blobs.with_presigner(presigner);
    }
    let mut gantry = Gantry::new(metadata.store.clone(), blobs, config)
        .await?
        .with_outbound(outbound::Policy::new(args.outbound_allow_cidrs.clone()));
    if let Some(key) = &encryption_key {
        gantry = gantry.with_encryption_key(key.clone());
    }
    let gantry = Arc::new(gantry);
    let cloud = cloud_mode(&args, &secrets)?;
    if let Some(token) = &secrets.bootstrap_token {
        let expires = args.bootstrap_token_expires.as_ref().map(|e| e.from(chrono::Utc::now()));
        gantry.ensure_bootstrap_token_until(&token.get(), expires).await?;
    } else if cloud.is_none()
        && let Some(token) = gantry_server::setup::issue_if_needed(&gantry).await?
    {
        tracing::warn!(
            setup_url = %args.public_url.join("setup")?,
            setup_token = %token,
            "no administrator exists yet: open the setup URL within an hour and enter the one-time setup token to \
             create the first instance administrator token"
        );
    }
    if let Some(slug) = &args.default_org {
        ensure_org(&gantry, slug).await?;
    }

    let listener =
        tokio::net::TcpListener::bind(args.listen).await.with_context(|| format!("binding {}", args.listen))?;
    tracing::info!(listen = %args.listen, public_url = %args.public_url, storage = storage_location, meta = metadata.location, "gantry listening");
    let policy = SessionKeyPolicy { rotation: args.session_key_rotation.0, ..Default::default() };
    tokio::spawn(gantry.clone().rotate_session_keys_every(policy));
    if let Ok(interval) = args.gc_interval.0.to_std()
        && !interval.is_zero()
    {
        tracing::info!(interval = %args.gc_interval, grace = %args.gc_grace, "scheduled garbage collection");
        tokio::spawn(Arc::new(Collector::new(gantry.clone(), gc)).run_every(interval));
    }
    if let (Some(cloud), Some(key)) = (&cloud, &encryption_key) {
        cloud.start(gantry.clone(), key.clone()).await?;
    }
    tokio::spawn(Arc::new(Deliverer::new(gantry.clone(), encryption_key.clone(), webhooks.clone())).run());
    let sinks = audit_sinks(&args, &secrets, &gantry)?;
    let exporter = (!sinks.is_empty()).then(|| {
        tracing::info!(
            bucket = args.audit_export_bucket,
            url = args.audit_export_url.as_ref().map(|u| u.as_str()),
            "exporting the audit log"
        );
        let exporter = Arc::new(Exporter::new(gantry.clone(), sinks));
        let task = tokio::spawn(exporter.clone().run(audit_export::interval(args.audit_export_roll_after.0)));
        (exporter, task)
    });
    let settings = Settings { dashboard_origins: args.dashboard_origins, encryption_key, gc, cloud, webhooks };
    let app = gantry_server::app_with(gantry, settings);
    // A fenced store refuses every write, so stop like on SIGTERM and exit
    // with an error, for the orchestrator to restart (it then refuses to
    // start until the data directory is removed and restored).
    let fenced = Arc::new(OnceLock::new());
    let fencing = metadata.logged.as_ref().map(|logged| logged.fenced());
    let shutdown = {
        let fenced = fenced.clone();
        async move {
            let fencing = async move {
                match fencing {
                    Some(fencing) => fencing.await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                () = shutdown_signal() => {}
                reason = fencing => {
                    tracing::error!(reason, "fenced from the metadata log; shutting down");
                    let _ = fenced.set(reason);
                    // Nothing else will stop a client that holds its
                    // connection open.
                    tokio::spawn(async {
                        tokio::time::sleep(FENCED_SHUTDOWN_GRACE).await;
                        tracing::error!("connections still open after fencing; exiting");
                        std::process::exit(1);
                    });
                }
            }
        }
    };
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown)
        .await?;
    if let Some((exporter, task)) = exporter {
        task.abort();
        let _ = task.await;
        if let Err(err) = exporter.release().await {
            tracing::warn!(error = %err, "releasing the audit export lease");
        }
    }
    if let Some(reason) = fenced.get() {
        bail!("stopped: another gantry took over the metadata log ({reason})");
    }
    if let Some(logged) = &metadata.logged {
        match logged.snapshot().await {
            Ok(Some(seq)) => tracing::info!(seq, "wrote a final metadata snapshot"),
            Ok(None) => {}
            Err(err) => tracing::warn!(error = %err, "final metadata snapshot failed"),
        }
    }
    Ok(())
}

/// Where the audit log goes, from the GANTRY_AUDIT_EXPORT_* settings. The
/// endpoint is the operator's, so it is reached whatever its address.
fn audit_sinks(args: &ServeArgs, secrets: &Secrets, gantry: &Gantry) -> anyhow::Result<Vec<Sink>> {
    let mut sinks = Vec::new();
    if args.audit_export_bucket {
        sinks.push(Sink::Bucket(BucketSink {
            bucket: gantry.blobs.bucket().clone(),
            roll_events: args.audit_export_roll_events,
            roll_after: args.audit_export_roll_after.0,
        }));
    }
    if let Some(url) = &args.audit_export_url {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent(concat!("Gantry/", env!("CARGO_PKG_VERSION")))
            .build()?;
        sinks.push(Sink::Http(HttpSink {
            url: url.clone(),
            format: args.audit_export_format,
            token: secrets.audit_export_token.clone(),
            client,
        }));
    }
    Ok(sinks)
}

/// Cloud mode from the GANTRY_CLOUD_* settings, which `settings::check`
/// has checked.
fn cloud_mode(args: &ServeArgs, secrets: &Secrets) -> anyhow::Result<Option<Arc<CloudMode>>> {
    let Some(url) = args.cloud_url.clone() else { return Ok(None) };
    let primary = match (&args.cloud_client_id, &secrets.cloud_client_secret) {
        (Some(id), Some(secret)) if args.cloud_primary => Some((id.clone(), secret.get().to_string())),
        _ => None,
    };
    tracing::info!(cloud = %url, primary = primary.is_some(), "signing in through Gantry Cloud");
    let registration_token = secrets.cloud_registration_token.as_ref().map(|t| t.get().to_string());
    let cloud = Arc::new(CloudMode::new(CloudConfig { url, registration_token, primary }));
    if let Some(secret) = &secrets.cloud_client_secret
        && args.cloud_primary
    {
        let weak = Arc::downgrade(&cloud);
        secret.on_change(move |secret| {
            if let Some(cloud) = weak.upgrade() {
                cloud.set_client_secret(secret);
                tracing::info!("signing in to Gantry Cloud with the reloaded client secret");
            }
        });
    }
    Ok(Some(cloud))
}

async fn ensure_org(gantry: &Gantry, slug: &str) -> anyhow::Result<()> {
    validate_slug("org", slug)?;
    if gantry.meta.org_by_slug(slug).await?.is_some() {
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
    gantry.meta.create_org(&org, &audit).await?;
    tracing::info!(org = slug, "created default org");
    Ok(())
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
