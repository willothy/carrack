use std::{net::SocketAddr, sync::Arc};

use anyhow::Context;
use gantry_core::{
    Gantry,
    audit::{Actor, AuditRecord},
    blob::BlobStore,
    model::{Org, new_id, validate_slug},
    service::GantryConfig,
};
use gantry_meta_turso::TursoMeta;
use gantry_server::Settings;

use crate::{cli::ServeArgs, storage};

pub async fn run(args: ServeArgs) -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "info,tower_http=info,turso_core=warn".into());
    let logs = tracing_subscriber::fmt().with_env_filter(filter);
    if args.log_json {
        logs.json().init();
    } else {
        logs.init();
    }

    let storage_url = match &args.storage_url {
        Some(url) => url.clone(),
        None => format!("file://{}", std::path::absolute(args.data_dir.join("objects"))?.display()),
    };
    let (bucket, storage_location) = storage::open(&storage_url)?;
    let meta = Arc::new(TursoMeta::open(args.data_dir.join("meta.db")).await?);
    let config = GantryConfig { public_url: args.public_url.clone(), trust_proxy_headers: args.trust_proxy_headers };
    let gantry = Arc::new(Gantry::new(meta, BlobStore::new(bucket), config).await?);
    if let Some(token) = &args.bootstrap_token {
        gantry.ensure_bootstrap_token(token).await?;
    }
    if let Some(slug) = &args.default_org {
        ensure_org(&gantry, slug).await?;
    }

    let listener =
        tokio::net::TcpListener::bind(args.listen).await.with_context(|| format!("binding {}", args.listen))?;
    tracing::info!(listen = %args.listen, public_url = %args.public_url, storage = storage_location, "gantry listening");
    let settings = Settings { dashboard_origins: args.dashboard_origins, encryption_key: args.encryption_key };
    let app = gantry_server::app_with(gantry, settings);
    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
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
