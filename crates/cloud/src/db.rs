//! The cloud's Postgres database and its migrations.

use std::{str::FromStr, time::Duration};

use carrack_core::{Error, Result};
use sqlx::{
    PgPool,
    postgres::{PgConnectOptions, PgPoolOptions},
};

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_magic_link_limits.sql")),
    (3, include_str!("../migrations/0003_client_keys.sql")),
    (5, include_str!("../migrations/0005_two_factor.sql")),
    (6, include_str!("../migrations/0006_saml.sql")),
    (7, include_str!("../migrations/0007_two_factor_limits.sql")),
];

pub fn db_err(err: sqlx::Error) -> Error {
    match &err {
        sqlx::Error::Database(e) if e.is_unique_violation() => Error::Conflict(e.to_string()),
        _ => Error::Database(err.to_string()),
    }
}

/// Connection options for `url`, with `password` in place of any in it.
pub fn options(url: &str, password: Option<&str>) -> Result<PgConnectOptions> {
    let options = PgConnectOptions::from_str(url).map_err(|e| Error::invalid(format!("invalid Postgres URL: {e}")))?;
    Ok(match password {
        Some(password) => options.password(password),
        None => options,
    })
}

/// Connects and applies pending migrations, one replica at a time.
pub async fn connect(options: PgConnectOptions, max_connections: u32) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .connect_with(options)
        .await
        .map_err(db_err)?;
    let mut tx = pool.begin().await.map_err(db_err)?;
    // The lock name is historical (from before the rename to Carrack): keep it, so an old and a new binary
    // contend for the same lock during a deploy.
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext(current_schema() || '.gantry_cloud_migrations'))")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version BIGINT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL)",
    )
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    let done: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM schema_migrations").fetch_all(&mut *tx).await.map_err(db_err)?;
    let applied = done.iter().copied().max().unwrap_or(0);
    // Only newer migrations apply, so one missing below the newest would
    // never run: refuse instead of skipping it.
    if let Some((missing, _)) = MIGRATIONS.iter().find(|(v, _)| *v < applied && !done.contains(v)) {
        return Err(Error::Database(format!(
            "cloud migration {missing} was never applied to this database, though {applied} was: refusing to start \
             rather than skip it. Apply it by hand and record it in schema_migrations, or restore a backup"
        )));
    }
    for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > applied) {
        sqlx::raw_sql(*sql).execute(&mut *tx).await.map_err(db_err)?;
        sqlx::query("INSERT INTO schema_migrations (version, applied_at) VALUES ($1, now())")
            .bind(version)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tracing::info!(version, "applied cloud migration");
    }
    tx.commit().await.map_err(db_err)?;
    Ok(pool)
}

/// The wrapped KMS data key stored as `name`, storing `init` first if there
/// is none, so replicas agree on one.
pub async fn stored_data_key(pool: &PgPool, name: &str, init: Vec<u8>) -> Result<Vec<u8>> {
    sqlx::query("INSERT INTO kms_data_keys (name, wrapped, created_at) VALUES ($1, $2, now()) ON CONFLICT DO NOTHING")
        .bind(name)
        .bind(init)
        .execute(pool)
        .await
        .map_err(db_err)?;
    sqlx::query_scalar("SELECT wrapped FROM kms_data_keys WHERE name = $1")
        .bind(name)
        .fetch_one(pool)
        .await
        .map_err(db_err)
}

#[cfg(test)]
mod tests {
    use carrack_meta_tests::fixtures::{POSTGRES_URL, Schema};

    use super::*;

    /// A migration missing below the newest applied one would never run:
    /// the cloud refuses to start instead of skipping it.
    #[tokio::test]
    async fn a_missing_migration_below_the_newest_refuses_to_start() {
        let Ok(url) = std::env::var(POSTGRES_URL) else { return };
        let schema = Schema::create(&url).await;
        let pool = connect(options(&schema.url(), None).unwrap(), 2).await.unwrap();
        sqlx::query("DELETE FROM schema_migrations WHERE version = 3").execute(&pool).await.unwrap();
        pool.close().await;
        let err = connect(options(&schema.url(), None).unwrap(), 2).await.unwrap_err();
        assert!(err.to_string().contains("cloud migration 3 was never applied"), "{err}");
    }
}
