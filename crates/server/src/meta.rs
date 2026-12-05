use std::sync::Arc;

use anyhow::Context;
use carrack_core::{blob::Bucket, meta::MetaStore};
use carrack_meta_postgres::PostgresMeta;
use carrack_meta_turso::{AuthToken, BucketLog, TursoMeta, TursoSync};
use carrack_server::observability::InstrumentedMeta;

use crate::{
    cli::ServeArgs,
    settings::{self, Secrets},
    storage,
};

/// The metadata store the arguments select.
pub struct Metadata {
    pub store: Arc<dyn MetaStore>,
    /// Where it lives, for the logs.
    pub location: String,
    /// The same store when it has a bucket log: the server shuts down when
    /// it is fenced, and snapshots it on a graceful shutdown.
    pub logged: Option<Arc<TursoMeta>>,
}

impl Metadata {
    fn plain(store: Arc<dyn MetaStore>, location: String) -> Self {
        Self { store, location, logged: None }
    }
}

/// Opens the metadata store the arguments select. `storage` is the blob
/// bucket, which `CARRACK_META_LOG=bucket` shares. Rotated database
/// credentials and Turso tokens are picked up as their files change.
pub async fn open(args: &ServeArgs, secrets: &Secrets, storage: (&Bucket, &str)) -> anyhow::Result<Metadata> {
    let mut metadata = open_backend(args, secrets, storage).await?;
    let backend = if secrets.database_url.is_some() { "postgres" } else { "turso" };
    metadata.store = Arc::new(InstrumentedMeta::new(metadata.store, backend));
    Ok(metadata)
}

async fn open_backend(args: &ServeArgs, secrets: &Secrets, storage: (&Bucket, &str)) -> anyhow::Result<Metadata> {
    match (&secrets.database_url, settings::turso_url(args)) {
        (Some(url), _) => {
            let password = secrets.database_password.clone();
            let meta = PostgresMeta::connect_with(
                &url.get(),
                password.as_ref().map(|p| p.get()).as_deref(),
                args.database_max_connections,
            )
            .await
            .context("connecting to the Postgres metadata database")?;
            let meta = Arc::new(meta);
            for secret in std::iter::once(url).chain(&password) {
                let (meta, url, password) = (meta.clone(), url.clone(), password.clone());
                secret.on_change(move |_| {
                    match meta.set_credentials(&url.get(), password.as_ref().map(|p| p.get()).as_deref()) {
                        Ok(()) => tracing::info!("new Postgres connections use the reloaded credentials"),
                        Err(err) => tracing::error!(error = %err, "the reloaded database URL is invalid; keeping the previous one"),
                    }
                });
            }
            let parsed = url::Url::parse(&url.get()).context("parsing CARRACK_DATABASE_URL")?;
            let location = format!("postgres://{}{}", parsed.host_str().unwrap_or(""), parsed.path());
            Ok(Metadata::plain(meta, location))
        }
        (None, Some(url)) => {
            let path = args.data_dir.join("meta.db");
            let auth_token = secrets
                .turso_auth_token
                .clone()
                .map(|token| -> AuthToken { Arc::new(move || token.get().to_string()) });
            let sync = TursoSync { url: url.clone(), auth_token };
            let meta = TursoMeta::open_synced(&path, &sync)
                .await
                .with_context(|| format!("opening {} synced to {url}", path.display()))?;
            Ok(Metadata::plain(Arc::new(meta), format!("{} synced to {url}", path.display())))
        }
        (None, None) => {
            let path = args.data_dir.join("meta.db");
            let Some(log) = &args.meta_log else {
                let meta = TursoMeta::open(&path).await?;
                return Ok(Metadata::plain(Arc::new(meta), path.display().to_string()));
            };
            let (bucket, location) = match log.as_str() {
                "bucket" => {
                    let (bucket, location) = storage;
                    let prefix =
                        if bucket.prefix.is_empty() { "meta".to_owned() } else { format!("{}/meta", bucket.prefix) };
                    (Bucket::new(bucket.store.clone(), prefix), format!("{}/meta", location.trim_end_matches('/')))
                }
                url => {
                    let opened = storage::open(url).context("opening CARRACK_META_LOG")?;
                    (opened.bucket, opened.location)
                }
            };
            if location.starts_with("file:") || location.starts_with("memory:") {
                tracing::warn!(
                    log = location,
                    "the metadata log is not in object storage; it survives only what its location survives"
                );
            }
            let log = BucketLog { bucket, snapshot_every: args.meta_log_snapshot_every };
            let meta = TursoMeta::open_logged(&path, &log)
                .await
                .with_context(|| format!("opening {} logged to {location}", path.display()))?;
            let meta = Arc::new(meta);
            Ok(Metadata {
                store: meta.clone(),
                location: format!("{} logged to {location}", path.display()),
                logged: Some(meta),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use carrack_core::blob::Bucket;
    use clap::Parser;
    use object_store::memory::InMemory;

    use crate::cli::Cli;

    async fn open(args: &[&str]) -> anyhow::Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_str().unwrap();
        let cli = Cli::try_parse_from(["carrack", "--data-dir", data_dir].iter().chain(args)).unwrap();
        let bucket = Bucket::new(Arc::new(InMemory::new()), "");
        let secrets = crate::settings::check(&cli.serve)?;
        super::open(&cli.serve, &secrets, (&bucket, "memory:///")).await.map(|_| ())
    }

    #[tokio::test]
    async fn the_bucket_log_refuses_other_backends() {
        for other in
            [["--database-url", "postgres://localhost/carrack"], ["--turso-database-url", "http://localhost:1"]]
        {
            let err = open(&[&["--meta-log", "bucket"][..], &other[..]].concat()).await.unwrap_err().to_string();
            assert!(err.contains("cannot be combined"), "{err}");
        }
        open(&["--meta-log", "bucket"]).await.unwrap();
    }
}
