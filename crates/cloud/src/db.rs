//! The cloud's Postgres database and its migrations.

use std::time::Duration;

use gantry_core::{Error, Result};
use sqlx::{PgPool, postgres::PgPoolOptions};

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_magic_link_limits.sql")),
    (3, include_str!("../migrations/0003_client_keys.sql")),
];

pub fn db_err(err: sqlx::Error) -> Error {
    match &err {
        sqlx::Error::Database(e) if e.is_unique_violation() => Error::Conflict(e.to_string()),
        _ => Error::Database(err.to_string()),
    }
}

/// Connects and applies pending migrations, one replica at a time.
pub async fn connect(url: &str, max_connections: u32) -> Result<PgPool> {
    let pool = PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(Duration::from_secs(10))
        .connect(url)
        .await
        .map_err(db_err)?;
    let mut tx = pool.begin().await.map_err(db_err)?;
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
    let applied: i64 = sqlx::query_scalar("SELECT coalesce(max(version), 0) FROM schema_migrations")
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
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
