use std::sync::Arc;

use anyhow::{Context, bail};
use gantry_core::meta::MetaStore;
use gantry_meta_postgres::PostgresMeta;
use gantry_meta_turso::{TursoMeta, TursoSync};

use crate::cli::ServeArgs;

/// Opens the metadata store the arguments select, and names it for the logs.
pub async fn open(args: &ServeArgs) -> anyhow::Result<(Arc<dyn MetaStore>, String)> {
    let turso_url = args.turso_database_url.clone().or_else(|| std::env::var("TURSO_DATABASE_URL").ok());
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
            Ok((Arc::new(meta), location))
        }
        (None, Some(url)) => {
            let path = args.data_dir.join("meta.db");
            let auth_token = args.turso_auth_token.clone().or_else(|| std::env::var("TURSO_AUTH_TOKEN").ok());
            let sync = TursoSync { url: url.clone(), auth_token };
            let meta = TursoMeta::open_synced(&path, &sync)
                .await
                .with_context(|| format!("opening {} synced to {url}", path.display()))?;
            Ok((Arc::new(meta), format!("{} synced to {url}", path.display())))
        }
        (None, None) => {
            let path = args.data_dir.join("meta.db");
            let meta = TursoMeta::open(&path).await?;
            Ok((Arc::new(meta), path.display().to_string()))
        }
    }
}
