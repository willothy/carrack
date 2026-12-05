use std::sync::Arc;

use anyhow::{Context, bail};
use gantry_core::{blob::Bucket, meta::MetaStore};
use gantry_meta_postgres::PostgresMeta;
use gantry_meta_turso::{BucketLog, TursoMeta, TursoSync};

use crate::{cli::ServeArgs, storage};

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
/// bucket, which `GANTRY_META_LOG=bucket` shares.
pub async fn open(args: &ServeArgs, storage: (&Bucket, &str)) -> anyhow::Result<Metadata> {
    let turso_url = args.turso_database_url.clone().or_else(|| std::env::var("TURSO_DATABASE_URL").ok());
    if args.meta_log.is_some() && (args.database_url.is_some() || turso_url.is_some()) {
        bail!(
            "GANTRY_META_LOG makes the embedded database durable in a bucket; it cannot be combined with \
             GANTRY_DATABASE_URL (Postgres) or a Turso database URL (Turso Cloud sync)"
        );
    }
    match (&args.database_url, turso_url) {
        (Some(_), Some(_)) => bail!("set GANTRY_DATABASE_URL (Postgres) or a Turso database URL, not both"),
        (Some(url), None) => {
            let parsed = url::Url::parse(url).context("parsing GANTRY_DATABASE_URL")?;
            if !matches!(parsed.scheme(), "postgres" | "postgresql") {
                bail!("GANTRY_DATABASE_URL must be a postgres:// URL, not {}://", parsed.scheme());
            }
            let meta = PostgresMeta::connect(url, args.database_max_connections)
                .await
                .context("connecting to the Postgres metadata database")?;
            let location = format!("postgres://{}{}", parsed.host_str().unwrap_or(""), parsed.path());
            Ok(Metadata::plain(Arc::new(meta), location))
        }
        (None, Some(url)) => {
            let path = args.data_dir.join("meta.db");
            let auth_token = args.turso_auth_token.clone().or_else(|| std::env::var("TURSO_AUTH_TOKEN").ok());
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
                    let opened = storage::open(url).context("opening GANTRY_META_LOG")?;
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

    use clap::Parser;
    use gantry_core::blob::Bucket;
    use object_store::memory::InMemory;

    use crate::cli::Cli;

    async fn open(args: &[&str]) -> anyhow::Result<()> {
        let dir = tempfile::tempdir().unwrap();
        let data_dir = dir.path().to_str().unwrap();
        let cli = Cli::try_parse_from(["gantry", "--data-dir", data_dir].iter().chain(args)).unwrap();
        let bucket = Bucket::new(Arc::new(InMemory::new()), "");
        super::open(&cli.serve, (&bucket, "memory:///")).await.map(|_| ())
    }

    #[tokio::test]
    async fn the_bucket_log_refuses_other_backends() {
        for other in [["--database-url", "postgres://localhost/gantry"], ["--turso-database-url", "http://localhost:1"]]
        {
            let err = open(&[&["--meta-log", "bucket"][..], &other[..]].concat()).await.unwrap_err().to_string();
            assert!(err.contains("cannot be combined"), "{err}");
        }
        open(&["--meta-log", "bucket"]).await.unwrap();
    }
}
