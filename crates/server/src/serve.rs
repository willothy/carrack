use std::{
    net::SocketAddr,
    sync::{Arc, OnceLock},
};

use anyhow::{Context, bail};
use chrono::TimeDelta;
use gantry_core::{
    Gantry,
    audit::{Actor, AuditRecord},
    blob::{BlobStore, Presigner},
    gc::{Collector, GcConfig},
    model::{Org, new_id, validate_slug},
    outbound,
    service::GantryConfig,
};
use gantry_server::{
    Settings,
    cloud::{CloudConfig, CloudMode},
};

use crate::{
    cli::{Redirects, ServeArgs},
    meta,
    storage::{self, Storage},
};

/// How long a fenced server waits for in-flight requests before exiting.
const FENCED_SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(30);

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,tower_http=info,turso_core=warn".into());
    let logs = tracing_subscriber::fmt().with_env_filter(filter);
    if args.log_json {
        logs.json().init();
    } else {
        logs.init();
    }

    let gc = GcConfig { grace: args.gc_grace.0, upload_ttl: args.upload_ttl.0 };
    if !args.gc_test_mode && (gc.grace < TimeDelta::hours(1) || gc.upload_ttl < TimeDelta::hours(1)) {
        bail!("GANTRY_GC_GRACE and GANTRY_UPLOAD_TTL must be at least 1h unless GANTRY_GC_TEST_MODE is set");
    }
    let storage_url = match &args.storage_url {
        Some(url) => url.clone(),
        None => format!("file://{}", std::path::absolute(args.data_dir.join("objects"))?.display()),
    };
    let storage = storage::open(&storage_url)?;
    let presigner = presigner(&args, &storage)?;
    let metadata = meta::open(&args, (&storage.bucket, &storage.location)).await?;
    let config = GantryConfig { public_url: args.public_url.clone(), trust_proxy_headers: args.trust_proxy_headers };
    let mut blobs = BlobStore::new(storage.bucket);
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
    if let Some(key) = &args.encryption_key {
        gantry = gantry.with_encryption_key(key.clone());
    }
    let gantry = Arc::new(gantry);
    let cloud = cloud_mode(&args)?;
    if let Some(token) = &args.bootstrap_token {
        gantry.ensure_bootstrap_token(token).await?;
    }
    if let Some(slug) = &args.default_org {
        ensure_org(&gantry, slug).await?;
    }

    let listener =
        tokio::net::TcpListener::bind(args.listen).await.with_context(|| format!("binding {}", args.listen))?;
    tracing::info!(listen = %args.listen, public_url = %args.public_url, storage = storage.location, meta = metadata.location, "gantry listening");
    if let Ok(interval) = args.gc_interval.0.to_std()
        && !interval.is_zero()
    {
        tracing::info!(interval = %args.gc_interval, grace = %args.gc_grace, "scheduled garbage collection");
        tokio::spawn(Arc::new(Collector::new(gantry.clone(), gc)).run_every(interval));
    }
    if let (Some(cloud), Some(key)) = (&cloud, &args.encryption_key) {
        cloud.start(gantry.clone(), key.clone()).await?;
    }
    let settings =
        Settings { dashboard_origins: args.dashboard_origins, encryption_key: args.encryption_key, gc, cloud };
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

/// What `GANTRY_STORAGE_REDIRECTS` asks for, refused when the store cannot
/// presign URLs or the settings around it are invalid.
fn presigner(args: &ServeArgs, storage: &Storage) -> anyhow::Result<Option<Presigner>> {
    let public_base_url = args.storage_public_base_url.clone();
    if args.storage_redirects == Redirects::Off {
        if public_base_url.is_some() {
            bail!("GANTRY_STORAGE_PUBLIC_BASE_URL needs GANTRY_STORAGE_REDIRECTS=on");
        }
        return Ok(None);
    }
    let Some(signer) = storage.signer.clone() else {
        bail!(
            "GANTRY_STORAGE_REDIRECTS=on needs a store that presigns URLs (s3://, gs://, az://); {} cannot",
            storage.location
        );
    };
    let ttl = args
        .storage_redirect_ttl
        .0
        .to_std()
        .ok()
        .filter(|ttl| (1..=7 * 86_400).contains(&ttl.as_secs()))
        .context("GANTRY_STORAGE_REDIRECT_TTL must be between 1s and 7d")?;
    if let Some(url) = &public_base_url
        && (!matches!(url.scheme(), "http" | "https") || url.query().is_some())
    {
        bail!("GANTRY_STORAGE_PUBLIC_BASE_URL must be an http(s) URL without a query");
    }
    Ok(Some(Presigner { signer, ttl, public_base_url }))
}

/// Cloud mode from the GANTRY_CLOUD_* settings, refusing incomplete ones.
fn cloud_mode(args: &ServeArgs) -> anyhow::Result<Option<Arc<CloudMode>>> {
    let Some(url) = args.cloud_url.clone() else {
        if args.cloud_registration_token.is_some() || args.cloud_primary {
            bail!("GANTRY_CLOUD_REGISTRATION_TOKEN and GANTRY_CLOUD_PRIMARY need GANTRY_CLOUD_URL");
        }
        return Ok(None);
    };
    let primary = match (args.cloud_primary, &args.cloud_client_id, &args.cloud_client_secret) {
        (true, Some(id), Some(secret)) => Some((id.clone(), secret.clone())),
        (true, _, _) => bail!("GANTRY_CLOUD_PRIMARY needs GANTRY_CLOUD_CLIENT_ID and GANTRY_CLOUD_CLIENT_SECRET"),
        (false, _, _) => None,
    };
    match (&primary, &args.cloud_registration_token) {
        (Some(_), Some(_)) => bail!("set GANTRY_CLOUD_PRIMARY or GANTRY_CLOUD_REGISTRATION_TOKEN, not both"),
        (None, None) => bail!("GANTRY_CLOUD_URL needs GANTRY_CLOUD_REGISTRATION_TOKEN (or GANTRY_CLOUD_PRIMARY)"),
        (None, Some(_)) if args.encryption_key.is_none() => {
            bail!("GANTRY_CLOUD_REGISTRATION_TOKEN needs GANTRY_ENCRYPTION_KEY to store the cloud credentials")
        }
        _ => {}
    }
    tracing::info!(cloud = %url, primary = primary.is_some(), "signing in through Gantry Cloud");
    let config = CloudConfig { url, registration_token: args.cloud_registration_token.clone(), primary };
    Ok(Some(Arc::new(CloudMode::new(config))))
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
