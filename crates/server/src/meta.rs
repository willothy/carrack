use std::sync::Arc;

use anyhow::{Context, bail};
use gantry_core::meta::MetaStore;
use gantry_meta_postgres::PostgresMeta;
use gantry_meta_turso::TursoMeta;

use crate::cli::ServeArgs;

/// Opens the metadata store the arguments select, and names it for the logs.
pub async fn open(args: &ServeArgs) -> anyhow::Result<(Arc<dyn MetaStore>, String)> {
    match &args.database_url {
        Some(url) => {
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
        None => {
            let path = args.data_dir.join("meta.db");
            let meta = TursoMeta::open(&path).await?;
            Ok((Arc::new(meta), path.display().to_string()))
        }
    }
}
