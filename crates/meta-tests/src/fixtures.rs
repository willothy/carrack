//! Fresh stores for tests: the suite's cases and the server's HTTP tests.

use std::{any::Any, sync::Arc};

use gantry_core::meta::MetaStore;
use gantry_meta_postgres::PostgresMeta;
use gantry_meta_turso::TursoMeta;
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use tempfile::TempDir;

/// A Postgres server tests may create schemas in. Unset, Postgres tests skip.
pub const POSTGRES_URL: &str = "GANTRY_TEST_POSTGRES_URL";

pub async fn turso() -> Option<(TempDir, TursoMeta)> {
    let dir = tempfile::tempdir().unwrap();
    let meta = TursoMeta::open(dir.path().join("meta.db")).await.unwrap();
    Some((dir, meta))
}

/// A schema of its own on the test server, dropped with the guard, so tests
/// run in parallel against one database.
pub struct Schema {
    url: String,
    name: String,
}

impl Schema {
    pub async fn create(url: &str) -> Self {
        let name = format!("gantry_test_{}", gantry_core::model::new_id());
        let mut conn = PgConnection::connect(url).await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE SCHEMA {name}"))).execute(&mut conn).await.unwrap();
        Self { url: url.to_owned(), name }
    }

    /// The server URL with this schema first on the search path.
    pub fn url(&self) -> String {
        let separator = if self.url.contains('?') { '&' } else { '?' };
        format!("{}{separator}options=-c%20search_path%3D{}", self.url, self.name)
    }
}

impl Drop for Schema {
    fn drop(&mut self) {
        let (url, name) = (self.url.clone(), self.name.clone());
        let dropped = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                let mut conn = PgConnection::connect(&url).await?;
                sqlx::raw_sql(AssertSqlSafe(format!("DROP SCHEMA {name} CASCADE"))).execute(&mut conn).await?;
                Ok::<_, sqlx::Error>(())
            })
        })
        .join();
        if let Ok(Err(err)) = dropped {
            eprintln!("dropping test schema {}: {err}", self.name);
        }
    }
}

pub async fn postgres() -> Option<(Schema, PostgresMeta)> {
    let Ok(url) = std::env::var(POSTGRES_URL) else {
        eprintln!("skipped: set {POSTGRES_URL} to run against Postgres");
        return None;
    };
    let schema = Schema::create(&url).await;
    let meta = PostgresMeta::connect(&schema.url(), 8).await.unwrap();
    Some((schema, meta))
}

/// Postgres when `GANTRY_TEST_POSTGRES_URL` is set, Turso otherwise. Keep the
/// guard alive as long as the store.
pub async fn from_env() -> (Box<dyn Any + Send>, Arc<dyn MetaStore>) {
    if std::env::var_os(POSTGRES_URL).is_some() {
        let (schema, meta) = postgres().await.unwrap();
        (Box::new(schema), Arc::new(meta))
    } else {
        let (dir, meta) = turso().await.unwrap();
        (Box::new(dir), Arc::new(meta))
    }
}
