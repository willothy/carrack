//! Fresh stores for tests: the suite's cases and the server's HTTP tests.

use std::{any::Any, collections::BTreeMap, path::Path, sync::Arc};

use carrack_core::{
    audit::{AuditQuery, GENESIS_HASH, verify_events},
    blob::Bucket,
    meta::MetaStore,
};
use carrack_meta_postgres::PostgresMeta;
use carrack_meta_turso::{BucketLog, TursoMeta, TursoSync};
use object_store::{aws::AmazonS3Builder, memory::InMemory};
use sqlx::{AssertSqlSafe, Connection, PgConnection};
use tempfile::TempDir;

/// A Postgres server tests may create schemas in. Unset, Postgres tests skip.
pub const POSTGRES_URL: &str = "CARRACK_TEST_POSTGRES_URL";
/// A `tursodb --sync-server ADDR --sync-dir DIR` base URL; tests sync to fresh
/// databases under it. Unset, Turso sync tests skip.
pub const TURSO_SYNC_URL: &str = "CARRACK_TEST_TURSO_SYNC_URL";
/// An `s3://bucket` URL of an S3-compatible store with conditional writes
/// (MinIO in CI), with endpoint and credentials in the usual `AWS_*`
/// variables. Tests log to fresh prefixes in it. Unset, S3 tests skip.
pub const S3_URL: &str = "CARRACK_TEST_S3_URL";
/// Set to run `from_env` stores with a bucket log (in memory).
pub const BUCKET_LOG: &str = "CARRACK_TEST_BUCKET_LOG";
/// Small, so the suite's cases restore from snapshots plus segments.
pub const SNAPSHOT_EVERY: u64 = 4;

pub async fn turso() -> Option<(TempDir, TursoMeta)> {
    let dir = tempfile::tempdir().unwrap();
    let meta = TursoMeta::open(dir.path().join("meta.db")).await.unwrap();
    Some((dir, meta))
}

/// A fresh remote database on the test sync server, or `None` to skip.
pub fn turso_remote() -> Option<TursoSync> {
    let Ok(base) = std::env::var(TURSO_SYNC_URL) else {
        eprintln!("skipped: set {TURSO_SYNC_URL} to run against a Turso sync server");
        return None;
    };
    let name = carrack_core::model::new_id();
    Some(TursoSync { url: format!("{}/db/{name}", base.trim_end_matches('/')), auth_token: None })
}

pub async fn turso_synced() -> Option<(TempDir, TursoMeta)> {
    let remote = turso_remote()?;
    let dir = tempfile::tempdir().unwrap();
    let meta = TursoMeta::open_synced(dir.path().join("meta.db"), &remote).await.unwrap();
    Some((dir, meta))
}

/// A log in a fresh in-memory bucket.
pub fn memory_log() -> BucketLog {
    BucketLog { bucket: Bucket::new(Arc::new(InMemory::new()), "meta"), snapshot_every: SNAPSHOT_EVERY }
}

/// A log under a fresh prefix of the S3 test bucket, or `None` to skip.
pub fn s3_log() -> Option<BucketLog> {
    let Ok(url) = std::env::var(S3_URL) else {
        eprintln!("skipped: set {S3_URL} (and AWS_ENDPOINT, AWS_ACCESS_KEY_ID, ...) to run against S3");
        return None;
    };
    let store = AmazonS3Builder::from_env().with_url(&url).build().unwrap();
    let prefix = format!("carrack-test/{}/meta", carrack_core::model::new_id());
    Some(BucketLog { bucket: Bucket::new(Arc::new(store), prefix), snapshot_every: SNAPSHOT_EVERY })
}

/// A bucket-logged store's data directory and log, so a test can reopen it
/// or restore a second store from the same log.
pub struct Logged {
    pub dir: TempDir,
    pub log: BucketLog,
}

pub async fn open_logged(log: BucketLog) -> (Logged, TursoMeta) {
    let dir = tempfile::tempdir().unwrap();
    let meta = TursoMeta::open_logged(dir.path().join("meta.db"), &log).await.unwrap();
    (Logged { dir, log }, meta)
}

pub async fn turso_bucket() -> Option<(Logged, TursoMeta)> {
    Some(open_logged(memory_log()).await)
}

pub async fn turso_s3() -> Option<(Logged, TursoMeta)> {
    Some(open_logged(s3_log()?).await)
}

/// Every row of every table Carrack owns, by table, as `(rowid, values)` in
/// rowid order, plus `sqlite_sequence`: what an exact restore reproduces.
/// The store using the file must be closed.
pub async fn dump(path: &Path) -> BTreeMap<String, Vec<String>> {
    let db = turso::Builder::new_local(path.to_str().unwrap()).build().await.unwrap();
    let conn = db.connect().unwrap();
    let mut names = Vec::new();
    let mut rows = conn.query("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name", ()).await.unwrap();
    while let Some(row) = rows.next().await.unwrap() {
        let name: String = row.get(0).unwrap();
        // `gantry_meta_log` is the bucket log's historical state table name (from before the rename to Carrack).
        let internal = ["sqlite_", "turso_cdc", "__turso_internal", "gantry_meta_log"]
            .iter()
            .any(|prefix| name.starts_with(prefix));
        if !internal || name == "sqlite_sequence" {
            names.push(name);
        }
    }
    let mut out = BTreeMap::new();
    for name in names {
        let order = if name == "sqlite_sequence" { "name" } else { "rowid" };
        let sql = if name == "sqlite_sequence" {
            format!("SELECT * FROM {name} ORDER BY {order}")
        } else {
            format!("SELECT rowid, * FROM {name} ORDER BY {order}")
        };
        let mut rows = conn.query(&sql, ()).await.unwrap();
        let mut dumped = Vec::new();
        while let Some(row) = rows.next().await.unwrap() {
            let values: Vec<_> = (0..row.column_count()).map(|i| row.get_value(i).unwrap()).collect();
            dumped.push(format!("{values:?}"));
        }
        out.insert(name, dumped);
    }
    out
}

/// Verifies every audit chain in `meta`, failing the test on a break.
pub async fn verify_audit_chains(meta: &dyn MetaStore) {
    let mut chains = vec![None];
    chains.extend(meta.list_orgs().await.unwrap().into_iter().map(|org| Some(org.id)));
    for org_id in chains {
        let query = AuditQuery { org_id: org_id.clone(), limit: 100_000, ascending: true, ..Default::default() };
        let events = meta.list_audit(&query).await.unwrap();
        assert!(verify_events(&events, GENESIS_HASH.to_owned()).is_ok(), "audit chain {org_id:?} breaks");
    }
}

/// Run after each suite case on a bucket-logged store: restores the log onto
/// an empty disk and checks that the result is the same database, row for
/// row, with intact audit chains.
pub async fn restore_matches(logged: Logged, meta: TursoMeta) {
    drop(meta);
    let original = dump(&logged.dir.path().join("meta.db")).await;
    let disk = tempfile::tempdir().unwrap();
    let restored = TursoMeta::open_logged(disk.path().join("meta.db"), &logged.log).await.unwrap();
    verify_audit_chains(&restored).await;
    drop(restored);
    let restored = dump(&disk.path().join("meta.db")).await;
    for (table, rows) in &original {
        assert_eq!(restored.get(table), Some(rows), "table {table} differs after restore");
    }
    assert_eq!(restored.keys().collect::<Vec<_>>(), original.keys().collect::<Vec<_>>());
}

/// A schema of its own on the test server, dropped with the guard, so tests
/// run in parallel against one database.
pub struct Schema {
    url: String,
    name: String,
}

impl Schema {
    pub async fn create(url: &str) -> Self {
        let name = format!("carrack_test_{}", carrack_core::model::new_id());
        let mut conn = PgConnection::connect(url).await.unwrap();
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE SCHEMA {name}"))).execute(&mut conn).await.unwrap();
        Self { url: url.to_owned(), name }
    }

    /// The server URL with this schema first on the search path, and its
    /// name as the connections' application name.
    pub fn url(&self) -> String {
        let separator = if self.url.contains('?') { '&' } else { '?' };
        format!("{}{separator}options=-c%20search_path%3D{name}&application_name={name}", self.url, name = self.name)
    }
}

/// Drops the schema from a thread of its own: the test's runtime is blocked
/// in this drop, so the store's pool cannot roll back or close connections a
/// failed test left in a transaction. They are terminated first instead.
impl Drop for Schema {
    fn drop(&mut self) {
        let (url, name) = (self.url.clone(), self.name.clone());
        let dropped = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
                let mut conn = PgConnection::connect(&url).await?;
                sqlx::query("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE application_name = $1")
                    .bind(&name)
                    .execute(&mut conn)
                    .await?;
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

/// Postgres when `CARRACK_TEST_POSTGRES_URL` is set, bucket-logged Turso when
/// `CARRACK_TEST_BUCKET_LOG` is, plain Turso otherwise. Keep the
/// guard alive as long as the store.
pub async fn from_env() -> (Box<dyn Any + Send + Sync>, Arc<dyn MetaStore>) {
    if std::env::var_os(POSTGRES_URL).is_some() {
        let (schema, meta) = postgres().await.unwrap();
        (Box::new(schema), Arc::new(meta))
    } else if std::env::var_os(BUCKET_LOG).is_some() {
        let (logged, meta) = turso_bucket().await.unwrap();
        (Box::new(logged), Arc::new(meta))
    } else {
        let (dir, meta) = turso().await.unwrap();
        (Box::new(dir), Arc::new(meta))
    }
}
