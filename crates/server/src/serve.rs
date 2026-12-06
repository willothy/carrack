use std::sync::Arc;

use anyhow::{Context, bail};
use carrack_core::{
    Carrack,
    audit::{Actor, AuditRecord},
    blob::{BlobStore, Bucket, Presigner},
    client_ip::ClientIp,
    encryption::EncryptionKey,
    gc::Collector,
    limits::UploadSlots,
    model::{Org, new_id, validate_slug},
    outbound,
    service::CarrackConfig,
    session_keys::SessionKeyPolicy,
};
use carrack_outbound::dns::Dns;
use carrack_server::{
    Settings,
    audit_export::{self, BucketSink, Exporter, HttpSink, Sink},
    cloud::{CloudConfig, CloudMode},
    health::{self, Draining, Health},
    webhooks::Deliverer,
};

use crate::{
    cli::ServeArgs,
    meta,
    settings::{self, Secrets},
    shutdown::{self, Drain},
    storage::{self, Storage},
    telemetry::{self, Telemetry},
};

/// What every command that works on the server's data opens.
pub struct Opened {
    pub secrets: Secrets,
    pub metadata: meta::Metadata,
    pub bucket: Bucket,
    pub storage_location: String,
    /// Presigns blob downloads, with CARRACK_STORAGE_REDIRECTS=on.
    pub presigner: Option<Presigner>,
    pub encryption_key: Option<EncryptionKey>,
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
            "CARRACK_STORAGE_REDIRECTS=on needs a store that presigns URLs (s3://, gs://, az://); {storage_location} cannot"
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
    let telemetry = Telemetry::init(&args)?;
    if args.metrics_listen.is_some() {
        carrack_server::observability::install();
    }
    let gc = settings::gc(&args)?;
    let webhooks = settings::webhooks(&args)?;
    let (limits, body_limits) = settings::limits(&args);
    let Opened { secrets, metadata, bucket, storage_location, presigner, encryption_key } = open(&args).await?;
    if let Err(err) = health::mark(&bucket).await {
        tracing::warn!(error = %err, "writing the readiness marker to the bucket failed");
    }
    let config = CarrackConfig { public_url: args.public_url.clone(), trust_proxy_headers: args.trust_proxy_headers };
    let mut blobs = BlobStore::new(bucket);
    if let Some(presigner) = presigner {
        tracing::info!(
            ttl = %args.storage_redirect_ttl,
            public_base_url = presigner.public_base_url.as_ref().map(|url| url.as_str()),
            "redirecting blob downloads to presigned URLs"
        );
        blobs = blobs.with_presigner(presigner);
    }
    let mut carrack = Carrack::new(metadata.store.clone(), blobs, config)
        .await?
        .with_outbound(outbound::Policy::new(args.outbound_allow_cidrs.clone()))
        .with_limits(body_limits, UploadSlots::new(args.upload_concurrency))
        .with_client_ip(ClientIp::configured(args.client_ip_header.clone(), args.trust_proxy_headers));
    if let Some(key) = &encryption_key {
        carrack = carrack.with_encryption_key(key.clone());
    }
    let carrack = Arc::new(carrack);
    let cloud = cloud_mode(&args, &secrets)?;
    if let Some(token) = &secrets.bootstrap_token {
        let expires = args.bootstrap_token_expires.as_ref().map(|e| e.from(chrono::Utc::now()));
        carrack.ensure_bootstrap_token_until(&token.get(), expires).await?;
    } else if cloud.is_none()
        && let Some(token) = carrack_server::setup::issue_if_needed(&carrack).await?
    {
        tracing::warn!(
            setup_url = %args.public_url.join("setup")?,
            setup_token = %token,
            "no administrator exists yet: open the setup URL within an hour and enter the one-time setup token to \
             create the first instance administrator token"
        );
    }
    if let Some(slug) = &args.default_org {
        ensure_org(&carrack, slug).await?;
    }

    let listener =
        tokio::net::TcpListener::bind(args.listen).await.with_context(|| format!("binding {}", args.listen))?;
    tracing::info!(listen = %args.listen, public_url = %args.public_url, storage = storage_location, meta = metadata.location, "carrack listening");
    let policy = SessionKeyPolicy { rotation: args.session_key_rotation.0, ..Default::default() };
    tokio::spawn(carrack.clone().rotate_session_keys_every(policy));
    if let Ok(interval) = args.gc_interval.0.to_std()
        && !interval.is_zero()
    {
        tracing::info!(interval = %args.gc_interval, grace = %args.gc_grace, "scheduled garbage collection");
        tokio::spawn(Arc::new(Collector::new(carrack.clone(), gc)).run_every(interval));
    }
    if let (Some(cloud), Some(key)) = (&cloud, &encryption_key) {
        cloud.start(carrack.clone(), key.clone()).await?;
    }
    let draining = Draining::default();
    if let Some(listen) = args.metrics_listen {
        let health = Health { carrack: carrack.clone(), cloud: cloud.clone(), draining: draining.clone() };
        telemetry::serve_metrics(listen, health).await?;
    }
    // Background work stops when the drain starts and finishes what it holds within the drain timeout.
    let mut workers = vec![tokio::spawn(
        Arc::new(Deliverer::new(carrack.clone(), encryption_key.clone(), webhooks.clone())).run(draining.clone()),
    )];
    let sinks = audit_sinks(&args, &secrets, &carrack)?;
    if !sinks.is_empty() {
        tracing::info!(
            bucket = args.audit_export_bucket,
            url = args.audit_export_url.as_ref().map(|u| u.as_str()),
            "exporting the audit log"
        );
        let interval = audit_export::interval(args.audit_export_roll_after.0);
        workers.push(tokio::spawn(Exporter::new(carrack.clone(), sinks).run(interval, draining.clone())));
    }
    let signatures = match &args.signature_trusted_root {
        Some(path) => {
            let root = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
            carrack_oci::Signatures::new(Some(&root)).with_context(|| format!("loading {}", path.display()))?
        }
        None => carrack_oci::Signatures::default(),
    };
    let go = carrack_go::GoConfig {
        sumdb: match args.go_sumdb.as_str() {
            "off" => None,
            key => Some(carrack_go::SumDb {
                verifier: carrack_go::sumdb::Verifier::parse(key)
                    .map_err(anyhow::Error::msg)
                    .context("CARRACK_GO_SUMDB")?,
                url: args.go_sumdb_url.clone(),
            }),
        },
        nosumdb: args.go_nosumdb.clone(),
        private: args.go_private.clone(),
    };
    let settings = Settings {
        dashboard_origins: args.dashboard_origins,
        signatures: Arc::new(signatures),
        go,
        encryption_key,
        gc,
        cloud,
        limits,
        draining: draining.clone(),
        webhooks,
        dns: args.dns_server.map_or(Dns::System, Dns::Server),
    };
    let app = carrack_server::app_with(carrack, settings);
    // A fenced store refuses every write, so stop like on SIGTERM and exit
    // with an error, for the orchestrator to restart (it then refuses to
    // start until the data directory is removed and restored).
    let fencing = metadata.logged.as_ref().map(|logged| logged.fenced());
    let fenced = async move {
        match fencing {
            Some(fencing) => fencing.await,
            None => std::future::pending().await,
        }
    };
    let drain =
        Drain { delay: args.shutdown_delay.0.to_std()?, timeout: args.shutdown_timeout.0.to_std()?, draining, workers };
    let fenced = shutdown::serve(listener, app, drain, fenced).await?;
    if let Some(reason) = fenced {
        bail!("stopped: another carrack took over the metadata log ({reason})");
    }
    if let Some(logged) = &metadata.logged {
        match logged.snapshot().await {
            Ok(Some(seq)) => tracing::info!(seq, "wrote a final metadata snapshot"),
            Ok(None) => {}
            Err(err) => tracing::warn!(error = %err, "final metadata snapshot failed"),
        }
    }
    telemetry.shutdown();
    Ok(())
}

/// Where the audit log goes, from the CARRACK_AUDIT_EXPORT_* settings. The
/// endpoint is the operator's, so it is reached whatever its address.
fn audit_sinks(args: &ServeArgs, secrets: &Secrets, carrack: &Carrack) -> anyhow::Result<Vec<Sink>> {
    let mut sinks = Vec::new();
    if args.audit_export_bucket {
        sinks.push(Sink::Bucket(BucketSink {
            bucket: carrack.blobs.bucket().clone(),
            roll_events: args.audit_export_roll_events,
            roll_after: args.audit_export_roll_after.0,
        }));
    }
    if let Some(url) = &args.audit_export_url {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .user_agent(concat!("Carrack/", env!("CARGO_PKG_VERSION")))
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

/// Cloud mode from the CARRACK_CLOUD_* settings, which `settings::check`
/// has checked.
fn cloud_mode(args: &ServeArgs, secrets: &Secrets) -> anyhow::Result<Option<Arc<CloudMode>>> {
    let Some(url) = args.cloud_url.clone() else { return Ok(None) };
    let primary = match (&args.cloud_client_id, &secrets.cloud_client_secret) {
        (Some(id), Some(secret)) if args.cloud_primary => Some((id.clone(), secret.get().to_string())),
        _ => None,
    };
    tracing::info!(cloud = %url, primary = primary.is_some(), "signing in through Carrack Cloud");
    let registration_token = secrets.cloud_registration_token.as_ref().map(|t| t.get().to_string());
    let cloud = Arc::new(CloudMode::new(CloudConfig { url, registration_token, primary }));
    if let Some(secret) = &secrets.cloud_client_secret
        && args.cloud_primary
    {
        let weak = Arc::downgrade(&cloud);
        secret.on_change(move |secret| {
            if let Some(cloud) = weak.upgrade() {
                cloud.set_client_secret(secret);
                tracing::info!("signing in to Carrack Cloud with the reloaded client secret");
            }
        });
    }
    Ok(Some(cloud))
}

async fn ensure_org(carrack: &Carrack, slug: &str) -> anyhow::Result<()> {
    validate_slug("org", slug)?;
    if carrack.meta.org_by_slug(slug).await?.is_some() {
        return Ok(());
    }
    let org = Org { id: new_id(), slug: slug.to_owned(), name: slug.to_owned(), created_at: chrono::Utc::now() };
    let audit = AuditRecord {
        org_id: None,
        actor: Actor::system(),
        action: "org.create".to_owned(),
        target: slug.to_owned(),
        details: serde_json::json!({ "org_id": org.id, "source": "CARRACK_DEFAULT_ORG" }),
        ip: None,
        user_agent: None,
    };
    carrack.meta.create_org(&org, &audit).await?;
    tracing::info!(org = slug, "created default org");
    Ok(())
}
