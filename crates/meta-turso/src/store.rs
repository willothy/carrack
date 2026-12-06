use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use async_trait::async_trait;
use std::collections::HashMap;

use carrack_core::{
    Digest, Error, Result,
    audit::{AuditEvent, AuditExportCursor, AuditQuery, AuditRecord, GENESIS_HASH, chain_hash},
    auth::{SessionKey, Token},
    encryption::{SealedKind, SealedSecret},
    gc::{BlobCandidate, GcRun, RetentionPolicy, RetentionVersion},
    identity::{
        AutoJoinDomain, CloudLink, Invitation, Membership, Role, SamlConnection, SignIn, SsoCode, SsoConnection,
        SsoPolicy, SsoState, Team, TeamMember, TeamSource, TrustPolicy, User, UserIdentity, VerifiedDomain,
    },
    meta::MetaStore,
    model::{
        BlobLink, Org, Package, Publish, Published, RefKind, Registry, RegistryFormat, Tag, Upload, Version,
        VersionBlob, VersionTombstone, VersionUpdate, new_id,
    },
    scim::{NewScimMember, ScimGroup, ScimMember, ScimMemberFilter, ScimUser},
    search::{GramLookup, PackageCursor, fold_name, name_grams, prefix_end},
    security::{AdminRevoke, InstanceAdmin, OrgSecurity},
    signing::{SignaturePolicy, SignatureVerdict, VerdictStatus},
    upstream::UpstreamEntry,
    webhook::{self, AttemptOutcome, AttemptRecorded, DeliveryState, Webhook, WebhookAttempt, WebhookDelivery},
};
use chrono::{DateTime, TimeDelta, Utc};
use tokio::sync::{Mutex, MutexGuard};
use turso::{Connection, Row, Value};

use crate::{
    log::{self, BucketLog, Log},
    rows::{self, db_err},
};

macro_rules! params {
    ($($value:expr),* $(,)?) => {
        vec![$(Value::from($value)),*]
    };
}

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_identity.sql")),
    (3, include_str!("../migrations/0003_gc.sql")),
    (4, include_str!("../migrations/0004_search.sql")),
    (5, include_str!("../migrations/0005_upstreams.sql")),
    (6, include_str!("../migrations/0006_cloud.sql")),
    (7, include_str!("../migrations/0007_tombstones.sql")),
    (8, include_str!("../migrations/0008_keys.sql")),
    (9, include_str!("../migrations/0009_webhooks.sql")),
    (10, include_str!("../migrations/0010_signatures.sql")),
    (11, include_str!("../migrations/0011_lifecycle.sql")),
    (13, include_str!("../migrations/0013_security.sql")),
    (14, include_str!("../migrations/0014_saml.sql")),
];
const READERS: usize = 4;

/// Where a synced store pushes its writes: a Turso Cloud database (or a
/// \`tursodb --sync-server\`).
#[derive(Clone)]
pub struct TursoSync {
    pub url: String,
    /// Asked for the token before every sync request, so a rotated token
    /// takes effect at the next one.
    pub auth_token: Option<AuthToken>,
}

/// Produces the current Turso auth token.
pub type AuthToken = Arc<dyn Fn() -> String + Send + Sync>;

pub struct TursoMeta {
    /// Held so the database outlives its connections; `None` when synced.
    _local: Option<turso::Database>,
    sync: Option<turso::sync::Database>,
    log: Option<Arc<Log>>,
    /// Stops background snapshots when the store is dropped.
    snapshots: Option<tokio::task::AbortHandle>,
    writer: Arc<Mutex<Connection>>,
    readers: Vec<Mutex<Connection>>,
    next_reader: AtomicUsize,
}

impl Drop for TursoMeta {
    fn drop(&mut self) {
        if let Some(snapshots) = &self.snapshots {
            snapshots.abort();
        }
    }
}

pub(crate) async fn query(conn: &Connection, sql: &str, params: Vec<Value>) -> Result<Vec<Row>> {
    let mut rows = conn.query(sql, params).await.map_err(db_err)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().await.map_err(db_err)? {
        out.push(row);
    }
    Ok(out)
}

/// Exclusive access to the write connection inside `BEGIN IMMEDIATE`. A
/// transaction dropped without `commit` is rolled back by the next `begin`.
struct WriteTx<'a> {
    conn: MutexGuard<'a, Connection>,
    sync: Option<&'a turso::sync::Database>,
    log: Option<&'a Log>,
}

impl WriteTx<'_> {
    /// Commits, then on a synced or bucket-logged store pushes or writes the
    /// change to the bucket before returning, still holding the write lock: a
    /// write is acknowledged only once the remote has it. When that fails the
    /// write stays committed locally and goes out with the next one, but this
    /// call reports the failure.
    async fn commit(self) -> Result<()> {
        self.conn.execute("COMMIT", ()).await.map_err(db_err)?;
        if let Some(sync) = self.sync {
            sync.push()
                .await
                .map_err(|e| Error::Database(format!("committed locally but not pushed to the sync remote: {e}")))?;
        }
        if let Some(log) = self.log {
            log.ship(&self.conn).await?;
        }
        Ok(())
    }
}

impl std::ops::Deref for WriteTx<'_> {
    type Target = Connection;

    fn deref(&self) -> &Connection {
        &self.conn
    }
}

async fn insert_audit(conn: &Connection, record: &AuditRecord) -> Result<()> {
    let chain = record.org_id.as_deref().unwrap_or("");
    let prev =
        match query(conn, "SELECT hash FROM audit_events WHERE chain = ? ORDER BY seq DESC LIMIT 1", params![chain])
            .await?
            .into_iter()
            .next()
        {
            Some(row) => rows::text(&row, 0)?,
            None => GENESIS_HASH.to_owned(),
        };
    let id = new_id();
    let at = Utc::now();
    let hash = chain_hash(&prev, &id, at, record);
    conn.execute("INSERT INTO audit_events (id, at, chain, org_id, actor, action, target, details, ip, user_agent, prev_hash, hash, \
         actor_id, actor_name) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            id.clone(),
            at.timestamp_millis(),
            chain,
            record.org_id.clone(),
            serde_json::json!(record.actor).to_string(),
            record.action.clone(),
            record.target.clone(),
            serde_json::json!(record.details).to_string(),
            record.ip.clone(),
            record.user_agent.clone(),
            prev,
            hash,
            record.actor.id.clone(),
            record.actor.name.clone(),
        ]).await.map_err(db_err)?;
    enqueue_webhooks(conn, &id, at, record).await
}

/// Enqueues a delivery of an audit event to each enabled webhook of its org
/// that wants it (see `MetaStore`), inside the event's transaction.
async fn enqueue_webhooks(conn: &Connection, event_id: &str, at: DateTime<Utc>, record: &AuditRecord) -> Result<()> {
    let Some(org_id) = record.org_id.as_deref().filter(|_| webhook::is_event(&record.action)) else { return Ok(()) };
    let sql = format!("SELECT {} FROM webhooks WHERE org_id = ? AND enabled = 1", rows::WEBHOOK_COLS);
    let mut hooks = query(conn, &sql, params![org_id]).await?.iter().map(rows::webhook).collect::<Result<Vec<_>>>()?;
    hooks.retain(|hook| hook.wants(record));
    if hooks.is_empty() {
        return Ok(());
    }
    let slug = match query(conn, "SELECT slug FROM orgs WHERE id = ?", params![org_id]).await?.first() {
        Some(row) => rows::text(row, 0)?,
        None => String::new(),
    };
    let at = DateTime::from_timestamp_millis(at.timestamp_millis()).expect("now is a valid timestamp");
    let payload = webhook::payload(event_id, at, &slug, record);
    for hook in hooks {
        conn.execute(
            &format!(
                "INSERT INTO webhook_deliveries ({}) VALUES (?, ?, ?, ?, ?, ?, 'pending', 0, ?, ?, ?)",
                rows::DELIVERY_COLS
            ),
            params![
                new_id(),
                hook.id,
                org_id,
                event_id,
                record.action.clone(),
                payload.clone(),
                at.timestamp_millis(),
                at.timestamp_millis(),
                at.timestamp_millis()
            ],
        )
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

fn webhook_params(hook: &Webhook) -> Vec<Value> {
    params![
        hook.id.clone(),
        hook.org_id.clone(),
        hook.url.clone(),
        hook.description.clone(),
        serde_json::json!(hook.events).to_string(),
        hook.filter.clone(),
        i64::from(hook.enabled),
        hook.disabled_reason.clone(),
        hook.secret.clone(),
        hook.previous_secret.clone(),
        hook.previous_secret_until.map(|at| at.timestamp_millis()),
        hook.failures,
        hook.failing_since.map(|at| at.timestamp_millis()),
        hook.created_at.timestamp_millis(),
        hook.updated_at.timestamp_millis(),
        hook.created_by.clone(),
    ]
}

/// Creates the package if needed, with its folded name and name grams.
async fn package_for_write(conn: &Connection, registry_id: &str, name: &str) -> Result<Package> {
    let at = Utc::now().timestamp_millis();
    let folded = fold_name(name);
    conn.execute(
        "INSERT INTO packages (id, registry_id, name, folded_name, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?) \
         ON CONFLICT (registry_id, name) DO UPDATE SET updated_at = excluded.updated_at",
        params![new_id(), registry_id, name, folded.clone(), at, at],
    )
    .await
    .map_err(db_err)?;
    let sql = format!("SELECT {} FROM packages WHERE registry_id = ? AND name = ?", rows::PACKAGE_COLS);
    let row = query(conn, &sql, params![registry_id, name])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| Error::internal("package vanished"))?;
    let package = rows::package(&row)?;
    // Only a new package has never been updated; repeating this for one
    // created within the same millisecond inserts nothing.
    if package.created_at == package.updated_at {
        let grams = name_grams(&folded);
        let sql = format!(
            "INSERT INTO package_grams (gram, registry_id, package_id) VALUES {} ON CONFLICT DO NOTHING",
            vec!["(?, ?, ?)"; grams.len()].join(", ")
        );
        let params = grams.into_iter().flat_map(|g| params![g, registry_id, package.id.clone()]).collect::<Vec<_>>();
        conn.execute(&sql, params).await.map_err(db_err)?;
    }
    Ok(package)
}

/// Records a tombstone for each version `filter` selects (over versions `v`
/// and packages `p`, with one parameter) that is in a hosted npm, cargo, PyPI, Go,
/// or LuaRocks registry, or is a Maven release: those never let a deleted version number
/// be published again (`RegistryFormat::tombstones`). OCI versions are
/// digests, and pull-through caches follow their upstream.
async fn bury(conn: &Connection, filter: &str, id: &str) -> Result<()> {
    let sql = format!(
        "SELECT p.registry_id, p.name, v.version, r.format FROM versions v JOIN packages p ON p.id = v.package_id \
         JOIN registries r ON r.id = p.registry_id \
         WHERE {filter} AND r.format IN ('npm', 'cargo', 'pypi', 'maven', 'go', 'luarocks') AND r.upstream_url IS NULL"
    );
    let at = Utc::now().timestamp_millis();
    for row in query(conn, &sql, params![id]).await? {
        let format: RegistryFormat = rows::text(&row, 3)?.parse()?;
        if !format.tombstones(&rows::text(&row, 2)?) {
            continue;
        }
        conn.execute(
            "INSERT INTO version_tombstones (registry_id, package_name, version, deleted_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT DO NOTHING",
            params![rows::text(&row, 0)?, rows::text(&row, 1)?, rows::text(&row, 2)?, at],
        )
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

/// Revokes the API tokens and sessions bound to `user_id` (in `org_id`, or
/// everywhere), recording a `token.revoke` event for each with `cause`'s
/// actor (see `MetaStore`, "User lifecycle").
async fn revoke_user_tokens(conn: &Connection, user_id: &str, org_id: Option<&str>, cause: &AuditRecord) -> Result<()> {
    let mut sql = String::from("SELECT id, org_id, kind FROM tokens WHERE user_id = ? AND revoked_at IS NULL");
    let mut params = params![user_id];
    if let Some(org_id) = org_id {
        sql.push_str(" AND org_id = ?");
        params.push(Value::from(org_id));
    }
    sql.push_str(" ORDER BY created_at, id");
    let tokens = query(conn, &sql, params)
        .await?
        .iter()
        .map(|row| Ok((rows::text(row, 0)?, rows::opt_text(row, 1)?, rows::text(row, 2)?)))
        .collect::<Result<Vec<_>>>()?;
    let now = Utc::now().timestamp_millis();
    for (id, token_org, kind) in tokens {
        conn.execute("UPDATE tokens SET revoked_at = ? WHERE id = ?", params![now, id.clone()])
            .await
            .map_err(db_err)?;
        let record = AuditRecord {
            org_id: token_org,
            action: "token.revoke".to_owned(),
            target: id,
            details: serde_json::json!({ "reason": cause.action, "user_id": user_id, "kind": kind }),
            ..cause.clone()
        };
        insert_audit(conn, &record).await?;
    }
    Ok(())
}

/// Creates or replaces a member's SCIM record; another member's user name is
/// a conflict.
async fn insert_scim_user(conn: &Connection, scim: &ScimUser) -> Result<()> {
    conn.execute(
        "INSERT INTO scim_users (org_id, user_id, user_name, user_name_key, external_id, attributes, created_at, \
         updated_at, id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT (org_id, user_id) DO UPDATE SET \
         user_name = excluded.user_name, user_name_key = excluded.user_name_key, external_id = excluded.external_id, \
         attributes = excluded.attributes, updated_at = excluded.updated_at",
        params![
            scim.org_id.clone(),
            scim.user_id.clone(),
            scim.user_name.clone(),
            scim.user_name.to_ascii_lowercase(),
            scim.external_id.clone(),
            scim.attributes.to_string(),
            scim.created_at.timestamp_millis(),
            scim.updated_at.timestamp_millis(),
            scim.id.clone(),
        ],
    )
    .await
    .map_err(|e| match db_err(e) {
        Error::Conflict(_) => Error::conflict(format!("another member has the user name {:?}", scim.user_name)),
        e => e,
    })?;
    Ok(())
}

async fn version_in(conn: &Connection, package_id: &str, version: &str) -> Result<Option<Version>> {
    let sql = format!("SELECT {} FROM versions v WHERE v.package_id = ? AND v.version = ?", rows::VERSION_COLS);
    query(conn, &sql, params![package_id, version]).await?.into_iter().next().map(|r| rows::version(&r)).transpose()
}

/// Applies the migrations up to and including `upto` that `conn` lacks,
/// inside the caller's transaction. A restore stops at the log's schema
/// version; everything else applies them all.
pub(crate) async fn apply_migrations(conn: &Connection, upto: i64) -> Result<()> {
    let newest = MIGRATIONS.last().map_or(0, |(v, _)| *v);
    if upto != i64::MAX && upto > newest {
        return Err(Error::Database(format!(
            "the metadata log has schema version {upto}, newer than this Carrack's {newest}; upgrade Carrack"
        )));
    }
    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)",
        (),
    )
    .await
    .map_err(db_err)?;
    let done: Vec<i64> = query(conn, "SELECT version FROM schema_migrations", vec![])
        .await?
        .iter()
        .map(|row| rows::int(row, 0))
        .collect::<Result<_>>()?;
    let applied = done.iter().copied().max().unwrap_or(0);
    // Only newer migrations apply, so one missing below the newest would
    // never run: refuse instead of skipping it.
    if let Some((missing, _)) = MIGRATIONS.iter().find(|(v, _)| *v < applied && !done.contains(v)) {
        return Err(Error::Database(format!(
            "metadata migration {missing} was never applied to this database, though {applied} was: refusing to \
             start rather than skip it. Apply it by hand and record it in schema_migrations, or restore a backup"
        )));
    }
    for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > applied && *v <= upto) {
        conn.execute_batch(sql).await.map_err(db_err)?;
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            params![*version, Utc::now().timestamp_millis()],
        )
        .await
        .map_err(db_err)?;
        tracing::info!(version, "applied metadata migration");
    }
    Ok(())
}

fn local_path(path: &Path) -> Result<String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| Error::Database(format!("creating {parent:?}: {e}")))?;
    }
    Ok(path.to_str().ok_or_else(|| Error::invalid("database path is not UTF-8"))?.to_owned())
}

fn sync_err(err: turso::Error) -> Error {
    Error::Database(format!("syncing with the remote database: {err}"))
}

/// `?, ?, ?` for an `IN` list of `n` values.
fn placeholders(n: usize) -> String {
    vec!["?"; n].join(", ")
}

/// The first of `digests` that garbage collection has claimed, if any.
async fn claimed_blob(conn: &Connection, digests: &[String]) -> Result<Option<String>> {
    if digests.is_empty() {
        return Ok(None);
    }
    let sql = format!(
        "SELECT digest FROM blobs WHERE claimed_at IS NOT NULL AND digest IN ({}) LIMIT 1",
        placeholders(digests.len())
    );
    match query(conn, &sql, digests.iter().cloned().map(Value::from).collect()).await?.into_iter().next() {
        Some(row) => Ok(Some(rows::text(&row, 0)?)),
        None => Ok(None),
    }
}

/// Marks blob rows, and the package's links to them, as referenced at `at`.
async fn touch_blobs(conn: &Connection, package_id: &str, digests: &[String], at: i64) -> Result<()> {
    if digests.is_empty() {
        return Ok(());
    }
    let list = placeholders(digests.len());
    let mut params = params![at];
    params.extend(digests.iter().cloned().map(Value::from));
    conn.execute(&format!("UPDATE blobs SET referenced_at = ? WHERE digest IN ({list})"), params.clone())
        .await
        .map_err(db_err)?;
    params.insert(1, Value::from(package_id));
    conn.execute(
        &format!("UPDATE package_blobs SET referenced_at = ? WHERE package_id = ? AND digest IN ({list})"),
        params,
    )
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Whether any version, in any registry, has `digest` as its digest or a ref,
/// or a pull-through cache entry names it.
async fn version_references(conn: &Connection, digest: &str) -> Result<bool> {
    let rows = query(
        conn,
        "SELECT 1 WHERE EXISTS (SELECT 1 FROM versions WHERE digest = ?) \
         OR EXISTS (SELECT 1 FROM version_refs WHERE digest = ?) \
         OR EXISTS (SELECT 1 FROM upstream_entries WHERE digest = ?)",
        params![digest, digest, digest],
    )
    .await?;
    Ok(!rows.is_empty())
}

impl TursoMeta {
    /// Opens (or creates) the database file at `path`.
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = local_path(path.as_ref())?;
        let db = turso::Builder::new_local(&path).build().await.map_err(db_err)?;
        let writer = db.connect().map_err(db_err)?;
        let mut readers = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            readers.push(db.connect().map_err(db_err)?);
        }
        Self::start(Some(db), None, None, writer, readers).await
    }

    /// Opens the database file at `path` with every write transaction written
    /// to `log` before it returns. A missing or empty file is first restored
    /// from the log. Only one Carrack may write to a log: a second one is
    /// fenced at its first write.
    pub async fn open_logged(path: impl AsRef<Path>, log: &BucketLog) -> Result<Self> {
        let path = local_path(path.as_ref())?;
        if std::fs::metadata(&path).map(|m| m.len() == 0).unwrap_or(true) {
            log::restore(&path, log).await?;
        }
        let db = turso::Builder::new_local(&path).build().await.map_err(db_err)?;
        let writer = db.connect().map_err(db_err)?;
        log::create_state_table(&writer).await?;
        let local = log::read_state(&writer).await?;
        writer.execute("PRAGMA capture_data_changes_conn('full')", ()).await.map_err(db_err)?;
        let shipper = Arc::new(Log::new(log, db.clone()));
        shipper.reconcile(&writer, local).await?;
        let mut readers = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            readers.push(db.connect().map_err(db_err)?);
        }
        Self::start(Some(db), None, Some(shipper), writer, readers).await
    }

    /// Writes a snapshot of a bucket-logged store now, instead of after
    /// `snapshot_every` segments. Returns the last segment it covers, or
    /// `None` when nothing changed since the last snapshot.
    pub async fn snapshot(&self) -> Result<Option<u64>> {
        let log = self.log.as_ref().ok_or_else(|| Error::invalid("this metadata store has no bucket log"))?;
        log.snapshot(&self.writer).await
    }

    /// Resolves with the reason once this store is fenced: another Carrack
    /// took over its bucket log, and it refuses every write from then on.
    /// The server shuts down on it so its orchestrator restarts it. Never
    /// resolves for a store without a bucket log.
    pub fn fenced(&self) -> impl Future<Output = String> + Send + 'static {
        let fencing = self.log.as_ref().map(|log| log.fencing());
        async move {
            if let Some(mut fencing) = fencing
                && let Ok(reason) = fencing.wait_for(Option::is_some).await
            {
                return reason.clone().unwrap_or_default();
            }
            std::future::pending().await
        }
    }

    /// Opens the database file at `path` as a replica of a remote database.
    /// An empty or missing file is first filled from the remote. Every write
    /// transaction is pushed before it returns; nothing is pulled after
    /// startup, so only one Carrack may write to the remote at a time.
    pub async fn open_synced(path: impl AsRef<Path>, sync: &TursoSync) -> Result<Self> {
        let path = local_path(path.as_ref())?;
        // The sync client uses rustls's process-wide provider, which rustls
        // cannot pick on its own when the build enables both ring and aws-lc
        // (the IO thread panics and the open never finishes). aws-lc is
        // rustls's own default and already built for turso's HTTP client.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut builder = turso::sync::Builder::new_remote(&path)
            .with_remote_url(sync.url.clone())
            .with_client_name("carrack")
            .bootstrap_if_empty(true);
        if let Some(token) = sync.auth_token.clone() {
            builder = builder.with_auth_token_fn(move || std::future::ready(Ok(token())));
        }
        let db = builder.build().await.map_err(sync_err)?;
        // Push what a crash left unpushed, then take anything the remote has
        // that this file lacks (a disk restored from an older copy).
        db.push().await.map_err(sync_err)?;
        db.pull().await.map_err(sync_err)?;
        let writer = db.connect().await.map_err(db_err)?;
        let mut readers = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            readers.push(db.connect().await.map_err(db_err)?);
        }
        Self::start(None, Some(db), None, writer, readers).await
    }

    async fn start(
        local: Option<turso::Database>,
        sync: Option<turso::sync::Database>,
        log: Option<Arc<Log>>,
        writer: Connection,
        readers: Vec<Connection>,
    ) -> Result<Self> {
        writer.execute("PRAGMA foreign_keys = ON", ()).await.map_err(db_err)?;
        for reader in &readers {
            reader.execute("PRAGMA foreign_keys = ON", ()).await.map_err(db_err)?;
        }
        let writer = Arc::new(Mutex::new(writer));
        let snapshots = log.as_ref().map(|log| log::spawn_snapshots(log, &writer));
        let meta = Self {
            _local: local,
            sync,
            log,
            snapshots,
            writer,
            readers: readers.into_iter().map(Mutex::new).collect(),
            next_reader: AtomicUsize::new(0),
        };
        meta.migrate().await?;
        Ok(meta)
    }

    async fn migrate(&self) -> Result<()> {
        let tx = self.begin().await?;
        apply_migrations(&tx, i64::MAX).await?;
        tx.commit().await
    }

    async fn begin(&self) -> Result<WriteTx<'_>> {
        if let Some(log) = &self.log {
            log.check_fenced()?;
        }
        let conn = self.writer.lock().await;
        if !conn.is_autocommit().map_err(db_err)? {
            conn.execute("ROLLBACK", ()).await.map_err(db_err)?;
        }
        conn.execute("BEGIN IMMEDIATE", ()).await.map_err(db_err)?;
        Ok(WriteTx { conn, sync: self.sync.as_ref(), log: self.log.as_deref() })
    }

    async fn reader(&self) -> MutexGuard<'_, Connection> {
        let start = self.next_reader.fetch_add(1, Ordering::Relaxed);
        for i in 0..self.readers.len() {
            if let Ok(conn) = self.readers[(start + i) % self.readers.len()].try_lock() {
                return conn;
            }
        }
        self.readers[start % self.readers.len()].lock().await
    }

    async fn read_all<T>(&self, sql: &str, params: Vec<Value>, map: fn(&Row) -> Result<T>) -> Result<Vec<T>> {
        let conn = self.reader().await;
        query(&conn, sql, params).await?.iter().map(map).collect()
    }

    async fn read_one<T>(&self, sql: &str, params: Vec<Value>, map: fn(&Row) -> Result<T>) -> Result<Option<T>> {
        let conn = self.reader().await;
        query(&conn, sql, params).await?.into_iter().next().as_ref().map(map).transpose()
    }

    /// Runs a single statement and its audit event in one transaction.
    async fn audited(&self, sql: &str, params: Vec<Value>, audit: &AuditRecord) -> Result<u64> {
        let tx = self.begin().await?;
        let changed = tx.execute(sql, params).await.map_err(db_err)?;
        if changed > 0 {
            insert_audit(&tx, audit).await?;
        }
        tx.commit().await?;
        Ok(changed)
    }
}

#[async_trait]
impl MetaStore for TursoMeta {
    async fn create_org(&self, org: &Org, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "INSERT INTO orgs (id, slug, name, created_at) VALUES (?, ?, ?, ?)",
            params![org.id.clone(), org.slug.clone(), org.name.clone(), org.created_at.timestamp_millis()],
            audit,
        )
        .await
        .map_err(|e| match e {
            Error::Conflict(_) => Error::conflict(format!("org {} already exists", org.slug)),
            e => e,
        })?;
        Ok(())
    }

    async fn create_org_with_admin(
        &self,
        org: &Org,
        user_id: &str,
        org_audit: &AuditRecord,
        member_audit: &AuditRecord,
    ) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            "INSERT INTO orgs (id, slug, name, created_at) VALUES (?, ?, ?, ?)",
            params![org.id.clone(), org.slug.clone(), org.name.clone(), org.created_at.timestamp_millis()],
        )
        .await
        .map_err(|e| match db_err(e) {
            Error::Conflict(_) => Error::conflict(format!("org {} already exists", org.slug)),
            e => e,
        })?;
        insert_audit(&tx, org_audit).await?;
        tx.execute(
            "INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?)",
            params![org.id.clone(), user_id, Role::Admin.as_str(), org.created_at.timestamp_millis()],
        )
        .await
        .map_err(db_err)?;
        insert_audit(&tx, member_audit).await?;
        tx.commit().await
    }

    async fn org_by_slug(&self, slug: &str) -> Result<Option<Org>> {
        self.read_one(&format!("SELECT {} FROM orgs WHERE slug = ?", rows::ORG_COLS), params![slug], rows::org).await
    }

    async fn org_by_id(&self, id: &str) -> Result<Option<Org>> {
        self.read_one(&format!("SELECT {} FROM orgs WHERE id = ?", rows::ORG_COLS), params![id], rows::org).await
    }

    async fn list_orgs(&self) -> Result<Vec<Org>> {
        self.read_all(&format!("SELECT {} FROM orgs ORDER BY slug", rows::ORG_COLS), vec![], rows::org).await
    }

    async fn create_registry(&self, registry: &Registry, audit: &AuditRecord) -> Result<()> {
        let upstream = registry.upstream.as_ref();
        self.audited(
            "INSERT INTO registries (id, org_id, slug, format, visibility, description, created_at, \
             upstream_url, upstream_username, upstream_password, upstream_ttl) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                registry.id.clone(),
                registry.org_id.clone(),
                registry.slug.clone(),
                registry.format.as_str(),
                registry.visibility.as_str(),
                registry.description.clone(),
                registry.created_at.timestamp_millis(),
                upstream.map(|u| u.url.clone()),
                upstream.and_then(|u| u.username.clone()),
                upstream.and_then(|u| u.password.clone()),
                upstream.map(|u| u.ttl.0.num_seconds()),
            ],
            audit,
        )
        .await
        .map_err(|e| match e {
            Error::Conflict(_) => Error::conflict(format!("registry {} already exists", registry.slug)),
            e => e,
        })?;
        Ok(())
    }

    async fn registry(&self, org_id: &str, slug: &str) -> Result<Option<Registry>> {
        self.read_one(
            &format!("SELECT {} FROM registries WHERE org_id = ? AND slug = ?", rows::REGISTRY_COLS),
            params![org_id, slug],
            rows::registry,
        )
        .await
    }

    async fn list_registries(&self, org_id: &str) -> Result<Vec<Registry>> {
        self.read_all(
            &format!("SELECT {} FROM registries WHERE org_id = ? ORDER BY slug", rows::REGISTRY_COLS),
            params![org_id],
            rows::registry,
        )
        .await
    }

    async fn delete_registry(&self, registry_id: &str, audit: &AuditRecord) -> Result<()> {
        self.audited("DELETE FROM registries WHERE id = ?", params![registry_id], audit).await?;
        Ok(())
    }

    async fn package(&self, registry_id: &str, name: &str) -> Result<Option<Package>> {
        self.read_one(
            &format!("SELECT {} FROM packages WHERE registry_id = ? AND name = ?", rows::PACKAGE_COLS),
            params![registry_id, name],
            rows::package,
        )
        .await
    }

    async fn package_by_folded_name(&self, registry_id: &str, name: &str) -> Result<Option<Package>> {
        self.read_one(
            &format!(
                "SELECT {} FROM packages WHERE registry_id = ? AND folded_name = ? ORDER BY name LIMIT 1",
                rows::PACKAGE_COLS
            ),
            params![registry_id, fold_name(name)],
            rows::package,
        )
        .await
    }

    async fn list_packages(&self, registry_id: &str, after: Option<&str>, limit: usize) -> Result<Vec<Package>> {
        self.read_all(
            &format!(
                "SELECT {} FROM packages WHERE registry_id = ? AND name > ? ORDER BY name LIMIT ?",
                rows::PACKAGE_COLS
            ),
            params![registry_id, after.unwrap_or(""), limit as i64],
            rows::package,
        )
        .await
    }

    async fn search_packages(
        &self,
        registry_ids: &[String],
        text: &str,
        after: Option<&PackageCursor>,
        limit: usize,
    ) -> Result<Vec<Package>> {
        let folded = fold_name(text);
        if folded.is_empty() || registry_ids.is_empty() {
            return Ok(Vec::new());
        }
        let registries = placeholders(registry_ids.len());
        let registry_params = || registry_ids.iter().cloned().map(Value::from);
        let conn = self.reader().await;
        let (gram_filter, mut params) = match GramLookup::new(&folded) {
            GramLookup::Trigrams(grams) => {
                // Drive the lookup from the trigram with the fewest packages,
                // counting each at most up to a bound.
                let mut best = (usize::MAX, String::new());
                for gram in grams {
                    let sql = format!(
                        "SELECT count(*) FROM (SELECT 1 FROM package_grams WHERE gram = ? AND registry_id IN ({registries}) LIMIT 1000)"
                    );
                    let mut params = params![gram.clone()];
                    params.extend(registry_params());
                    let count = match query(&conn, &sql, params).await?.first() {
                        Some(row) => rows::int(row, 0)? as usize,
                        None => 0,
                    };
                    if count < best.0 {
                        best = (count, gram);
                    }
                }
                ("g.gram = ?".to_owned(), params![best.1])
            }
            GramLookup::Prefix(start, Some(end)) => ("g.gram >= ? AND g.gram < ?".to_owned(), params![start, end]),
            GramLookup::Prefix(start, None) => ("g.gram >= ?".to_owned(), params![start]),
        };
        let mut sql = format!(
            "SELECT DISTINCT p.id, p.registry_id, p.name, p.created_at, p.updated_at \
             FROM package_grams g JOIN packages p ON p.id = g.package_id \
             WHERE {gram_filter} AND g.registry_id IN ({registries}) AND instr(p.folded_name, ?) > 0"
        );
        params.extend(registry_params());
        params.push(Value::from(folded));
        if let Some(after) = after {
            sql.push_str(" AND (p.name > ? OR (p.name = ? AND p.id > ?))");
            params.extend(params![after.name.clone(), after.name.clone(), after.id.clone()]);
        }
        sql.push_str(" ORDER BY p.name, p.id LIMIT ?");
        params.push(Value::from(limit as i64));
        query(&conn, &sql, params).await?.iter().map(rows::package).collect()
    }

    async fn latest_versions(&self, package_ids: &[String]) -> Result<Vec<Version>> {
        if package_ids.is_empty() {
            return Ok(Vec::new());
        }
        self.read_all(
            &format!(
                "SELECT {} FROM versions v WHERE v.package_id IN ({}) AND v.id = (SELECT l.id FROM versions l \
                 WHERE l.package_id = v.package_id ORDER BY l.created_at DESC, l.id DESC LIMIT 1)",
                rows::VERSION_COLS,
                placeholders(package_ids.len())
            ),
            package_ids.iter().cloned().map(Value::from).collect(),
            rows::version,
        )
        .await
    }

    async fn version_blobs(&self, package_id: &str) -> Result<Vec<VersionBlob>> {
        self.read_all(
            "SELECT r.version_id, r.kind, r.digest, b.size, pb.media_type FROM versions v \
             JOIN version_refs r ON r.version_id = v.id \
             LEFT JOIN blobs b ON b.digest = r.digest \
             LEFT JOIN package_blobs pb ON pb.package_id = v.package_id AND pb.digest = r.digest \
             WHERE v.package_id = ?",
            params![package_id],
            rows::version_blob,
        )
        .await
    }

    async fn delete_package(&self, package_id: &str, audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        bury(&tx, "p.id = ?", package_id).await?;
        if tx.execute("DELETE FROM packages WHERE id = ?", params![package_id]).await.map_err(db_err)? > 0 {
            insert_audit(&tx, audit).await?;
        }
        tx.commit().await
    }

    async fn link_blob(&self, registry_id: &str, package_name: &str, blob: &BlobLink) -> Result<Package> {
        let tx = self.begin().await?;
        let at = Utc::now().timestamp_millis();
        if claimed_blob(&tx, &[blob.digest.to_string()]).await?.is_some() {
            return Err(Error::conflict(format!("blob {} is being garbage collected; upload it again", blob.digest)));
        }
        tx.execute(
            "INSERT INTO blobs (digest, size, created_at, referenced_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (digest) DO UPDATE SET referenced_at = excluded.referenced_at",
            params![blob.digest.to_string(), blob.size, at, at],
        )
        .await
        .map_err(db_err)?;
        let package = package_for_write(&tx, registry_id, package_name).await?;
        tx.execute(
            "INSERT INTO package_blobs (package_id, digest, media_type, created_at, referenced_at) \
             VALUES (?, ?, ?, ?, ?) ON CONFLICT (package_id, digest) DO UPDATE SET referenced_at = excluded.referenced_at",
            params![package.id.clone(), blob.digest.to_string(), blob.media_type.clone(), at, at],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await?;
        Ok(package)
    }

    async fn package_blob(&self, package_id: &str, digest: &Digest) -> Result<Option<BlobLink>> {
        self.read_one(
            "SELECT b.digest, b.size, pb.media_type FROM package_blobs pb JOIN blobs b ON b.digest = pb.digest \
             WHERE pb.package_id = ? AND pb.digest = ?",
            params![package_id, digest.to_string()],
            rows::blob_link,
        )
        .await
    }

    async fn unlink_blob(&self, package_id: &str, digest: &Digest, audit: &AuditRecord) -> Result<bool> {
        let changed = self
            .audited(
                "DELETE FROM package_blobs WHERE package_id = ? AND digest = ?",
                params![package_id, digest.to_string()],
                audit,
            )
            .await?;
        Ok(changed > 0)
    }

    async fn publish(&self, publish: &Publish, audit: &AuditRecord) -> Result<Published> {
        let tx = self.begin().await?;
        let package = package_for_write(&tx, &publish.registry_id, &publish.package_name).await?;
        let (version, created) = match version_in(&tx, &package.id, &publish.version).await? {
            Some(existing) if existing.digest == publish.digest => (existing, false),
            Some(_) => {
                return Err(Error::conflict(format!(
                    "{}@{} already exists with different content",
                    publish.package_name, publish.version
                )));
            }
            None => {
                let tombstone = query(
                    &tx,
                    "SELECT 1 FROM version_tombstones WHERE registry_id = ? AND package_name = ? AND version = ?",
                    params![publish.registry_id.clone(), publish.package_name.clone(), publish.version.clone()],
                )
                .await?;
                if !tombstone.is_empty() {
                    return Err(Error::conflict(format!(
                        "{}@{} was deleted, and its version number cannot be published again",
                        publish.package_name, publish.version
                    )));
                }
                let digests: Vec<String> = publish
                    .digest
                    .iter()
                    .chain(publish.refs.iter().map(|r| &r.digest))
                    .map(Digest::to_string)
                    .collect();
                if let Some(claimed) = claimed_blob(&tx, &digests).await? {
                    return Err(Error::conflict(format!("blob {claimed} is being garbage collected; push it again")));
                }
                for reference in publish.refs.iter().filter(|r| r.kind == RefKind::Manifest) {
                    let found = query(
                        &tx,
                        "SELECT 1 FROM versions WHERE package_id = ? AND digest = ?",
                        params![package.id.clone(), reference.digest.to_string()],
                    )
                    .await?;
                    if found.is_empty() {
                        return Err(Error::conflict(format!(
                            "manifest {} is not in {}",
                            reference.digest, publish.package_name
                        )));
                    }
                }
                touch_blobs(&tx, &package.id, &digests, Utc::now().timestamp_millis()).await?;
                let version = Version {
                    id: new_id(),
                    package_id: package.id.clone(),
                    version: publish.version.clone(),
                    digest: publish.digest.clone(),
                    size: publish.size,
                    metadata: publish.metadata.clone(),
                    yanked: false,
                    created_at: Utc::now(),
                    created_by: publish.created_by.clone(),
                };
                tx.execute("INSERT INTO versions (id, package_id, version, digest, size, metadata, yanked, created_at, created_by) \
                     VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)",
                    params![
                        version.id.clone(),
                        version.package_id.clone(),
                        version.version.clone(),
                        version.digest.as_ref().map(Digest::to_string),
                        version.size,
                        serde_json::json!(version.metadata).to_string(),
                        version.created_at.timestamp_millis(),
                        version.created_by.clone(),
                    ]).await.map_err(db_err)?;
                for reference in &publish.refs {
                    tx.execute(
                        "INSERT INTO version_refs (version_id, kind, digest) VALUES (?, ?, ?) \
                         ON CONFLICT (version_id, kind, digest) DO NOTHING",
                        params![version.id.clone(), reference.kind.as_str(), reference.digest.to_string()],
                    )
                    .await
                    .map_err(db_err)?;
                }
                (version, true)
            }
        };
        for tag in &publish.tags {
            tx.execute("INSERT INTO tags (package_id, name, version_id, updated_at) VALUES (?, ?, ?, ?) \
                 ON CONFLICT (package_id, name) DO UPDATE SET version_id = excluded.version_id, updated_at = excluded.updated_at",
                params![package.id.clone(), tag.clone(), version.id.clone(), Utc::now().timestamp_millis()]).await.map_err(db_err)?;
        }
        if created || !publish.tags.is_empty() {
            insert_audit(&tx, audit).await?;
        }
        tx.commit().await?;
        Ok(Published { package, version, created })
    }

    async fn version(&self, package_id: &str, version: &str) -> Result<Option<Version>> {
        let conn = self.reader().await;
        version_in(&conn, package_id, version).await
    }

    async fn list_versions(&self, package_id: &str) -> Result<Vec<Version>> {
        self.read_all(
            &format!(
                "SELECT {} FROM versions v WHERE v.package_id = ? ORDER BY v.created_at, v.id",
                rows::VERSION_COLS
            ),
            params![package_id],
            rows::version,
        )
        .await
    }

    async fn delete_version(&self, version_id: &str, audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        bury(&tx, "v.id = ?", version_id).await?;
        if tx.execute("DELETE FROM versions WHERE id = ?", params![version_id]).await.map_err(db_err)? > 0 {
            insert_audit(&tx, audit).await?;
        }
        tx.commit().await
    }

    async fn version_tombstones(&self, registry_id: &str, package_name: &str) -> Result<Vec<VersionTombstone>> {
        self.read_all(
            "SELECT version, deleted_at FROM version_tombstones WHERE registry_id = ? AND package_name = ? \
             ORDER BY version",
            params![registry_id, package_name],
            |row| Ok(VersionTombstone { version: rows::text(row, 0)?, deleted_at: rows::ts(row, 1)? }),
        )
        .await
    }

    async fn set_yanked(&self, version_id: &str, yanked: bool, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "UPDATE versions SET yanked = ? WHERE id = ? AND yanked != ?",
            params![yanked as i64, version_id, yanked as i64],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn set_version_metadata(
        &self,
        version_id: &str,
        metadata: &serde_json::Value,
        audit: &AuditRecord,
    ) -> Result<()> {
        let changed = self
            .audited("UPDATE versions SET metadata = ? WHERE id = ?", params![metadata.to_string(), version_id], audit)
            .await?;
        if changed == 0 {
            return Err(Error::not_found(format!("version {version_id}")));
        }
        Ok(())
    }

    async fn update_version(&self, version_id: &str, update: &VersionUpdate, audit: &AuditRecord) -> Result<bool> {
        let tx = self.begin().await?;
        let package_id = match query(&tx, "SELECT package_id FROM versions WHERE id = ?", params![version_id])
            .await?
            .into_iter()
            .next()
        {
            Some(row) => rows::text(&row, 0)?,
            None => return Err(Error::not_found(format!("version {version_id}"))),
        };
        let digests: Vec<String> = update.add.iter().map(|r| r.digest.to_string()).collect();
        if let Some(claimed) = claimed_blob(&tx, &digests).await? {
            return Err(Error::conflict(format!("blob {claimed} is being garbage collected; push it again")));
        }
        // Metadata is stored as serde_json writes it, so the text compares exactly.
        let swapped = tx
            .execute(
                "UPDATE versions SET metadata = ?, size = ? WHERE id = ? AND metadata = ?",
                params![update.metadata.to_string(), update.size, version_id, update.expected.to_string()],
            )
            .await
            .map_err(db_err)?;
        if swapped == 0 {
            return Ok(false);
        }
        touch_blobs(&tx, &package_id, &digests, Utc::now().timestamp_millis()).await?;
        for reference in &update.remove {
            tx.execute(
                "DELETE FROM version_refs WHERE version_id = ? AND kind = ? AND digest = ?",
                params![version_id, reference.kind.as_str(), reference.digest.to_string()],
            )
            .await
            .map_err(db_err)?;
        }
        for reference in &update.add {
            tx.execute(
                "INSERT INTO version_refs (version_id, kind, digest) VALUES (?, ?, ?) \
                 ON CONFLICT (version_id, kind, digest) DO NOTHING",
                params![version_id, reference.kind.as_str(), reference.digest.to_string()],
            )
            .await
            .map_err(db_err)?;
        }
        insert_audit(&tx, audit).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn referrers(&self, package_id: &str, subject: &Digest) -> Result<Vec<Version>> {
        self.read_all(
            &format!(
                "SELECT {} FROM versions v JOIN version_refs r ON r.version_id = v.id \
                 WHERE v.package_id = ? AND r.kind = 'subject' AND r.digest = ? ORDER BY v.created_at, v.id",
                rows::VERSION_COLS
            ),
            params![package_id, subject.to_string()],
            rows::version,
        )
        .await
    }

    async fn tag(&self, package_id: &str, name: &str) -> Result<Option<Tag>> {
        self.read_one(
            &format!(
                "SELECT {} FROM tags t JOIN versions v ON v.id = t.version_id WHERE t.package_id = ? AND t.name = ?",
                rows::TAG_COLS
            ),
            params![package_id, name],
            rows::tag,
        )
        .await
    }

    async fn list_tags(&self, package_id: &str, after: Option<&str>, limit: usize) -> Result<Vec<Tag>> {
        self.read_all(
            &format!(
                "SELECT {} FROM tags t JOIN versions v ON v.id = t.version_id \
                 WHERE t.package_id = ? AND t.name > ? ORDER BY t.name LIMIT ?",
                rows::TAG_COLS
            ),
            params![package_id, after.unwrap_or(""), limit as i64],
            rows::tag,
        )
        .await
    }

    async fn delete_tag(&self, package_id: &str, name: &str, audit: &AuditRecord) -> Result<bool> {
        let changed = self
            .audited("DELETE FROM tags WHERE package_id = ? AND name = ?", params![package_id, name], audit)
            .await?;
        Ok(changed > 0)
    }

    async fn create_upload(&self, upload: &Upload) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            "INSERT INTO uploads (id, registry_id, package_name, size, parts, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                upload.id.clone(),
                upload.registry_id.clone(),
                upload.package_name.clone(),
                upload.size,
                upload.parts,
                upload.created_at.timestamp_millis(),
                upload.created_at.timestamp_millis(),
            ],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await
    }

    async fn upload(&self, id: &str) -> Result<Option<Upload>> {
        self.read_one(&format!("SELECT {} FROM uploads WHERE id = ?", rows::UPLOAD_COLS), params![id], rows::upload)
            .await
    }

    async fn update_upload(&self, id: &str, size: i64, parts: i64) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            "UPDATE uploads SET size = ?, parts = ?, updated_at = ? WHERE id = ?",
            params![size, parts, Utc::now().timestamp_millis(), id],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await
    }

    async fn delete_upload(&self, id: &str) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM uploads WHERE id = ?", params![id]).await.map_err(db_err)?;
        tx.commit().await
    }

    async fn create_token(&self, token: &Token, secret_hash: &str, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "INSERT INTO tokens (id, kind, org_id, user_id, name, description, secret_hash, grants, instance_admin, \
             allowed_cidrs, expires_at, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                token.id.clone(),
                token.kind.as_str(),
                token.org_id.clone(),
                token.user_id.clone(),
                token.name.clone(),
                token.description.clone(),
                secret_hash,
                serde_json::json!(token.grants).to_string(),
                token.instance_admin as i64,
                serde_json::json!(token.allowed_cidrs).to_string(),
                token.expires_at.map(|at| at.timestamp_millis()),
                token.created_at.timestamp_millis(),
                token.created_by.clone(),
            ],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn token(&self, id: &str) -> Result<Option<(Token, String)>> {
        self.read_one(&format!("SELECT {} FROM tokens WHERE id = ?", rows::TOKEN_COLS), params![id], rows::token).await
    }

    async fn list_tokens(&self, org_id: Option<&str>) -> Result<Vec<Token>> {
        let tokens = match org_id {
            Some(org_id) => {
                self.read_all(
                    &format!("SELECT {} FROM tokens WHERE org_id = ? ORDER BY created_at", rows::TOKEN_COLS),
                    params![org_id],
                    rows::token,
                )
                .await?
            }
            None => {
                self.read_all(
                    &format!("SELECT {} FROM tokens WHERE org_id IS NULL ORDER BY created_at", rows::TOKEN_COLS),
                    vec![],
                    rows::token,
                )
                .await?
            }
        };
        Ok(tokens.into_iter().map(|(token, _)| token).collect())
    }

    async fn revoke_token(&self, id: &str, audit: &AuditRecord) -> Result<bool> {
        let changed = self
            .audited(
                "UPDATE tokens SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                params![Utc::now().timestamp_millis(), id],
                audit,
            )
            .await?;
        Ok(changed > 0)
    }

    async fn touch_token(&self, id: &str, at: DateTime<Utc>) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("UPDATE tokens SET last_used_at = ? WHERE id = ?", params![at.timestamp_millis(), id])
            .await
            .map_err(db_err)?;
        tx.commit().await
    }

    async fn record_audit(&self, audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn list_audit(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
        let mut filter = String::from("chain = ?");
        let mut params = params![query.org_id.as_deref().unwrap_or("")];
        if let Some(before) = query.before {
            filter.push_str(" AND seq < ?");
            params.push(Value::from(before));
        }
        if let Some(after) = query.after {
            filter.push_str(" AND seq > ?");
            params.push(Value::from(after));
        }
        if let Some(action) = &query.action {
            filter.push_str(" AND action = ?");
            params.push(Value::from(action.clone()));
        }
        for (column, prefix) in [("action", &query.action_prefix), ("target", &query.target_prefix)] {
            let Some(prefix) = prefix.as_deref().filter(|p| !p.is_empty()) else { continue };
            filter.push_str(&format!(" AND {column} >= ?"));
            params.push(Value::from(prefix.to_owned()));
            if let Some(end) = prefix_end(prefix) {
                filter.push_str(&format!(" AND {column} < ?"));
                params.push(Value::from(end));
            }
        }
        if let Some(since) = query.since {
            filter.push_str(" AND at >= ?");
            params.push(Value::from(since.timestamp_millis()));
        }
        if let Some(until) = query.until {
            filter.push_str(" AND at < ?");
            params.push(Value::from(until.timestamp_millis()));
        }
        let order = if query.ascending { "ORDER BY seq ASC LIMIT ?" } else { "ORDER BY seq DESC LIMIT ?" };
        let limit = Value::from(query.limit as i64);
        let cols = rows::AUDIT_COLS;
        // Turso's planner prefers the index that yields seq order over one that
        // narrows a range, so the selective filters name their index.
        let sql = match &query.actor {
            // One ordered scan per actor column, each stopping at the limit.
            Some(actor) => {
                let (mut sides, mut all) = (Vec::new(), Vec::new());
                for column in ["actor_id", "actor_name"] {
                    sides.push(format!(
                        "SELECT {cols} FROM (SELECT {cols} FROM audit_events WHERE {filter} AND {column} = ? {order})"
                    ));
                    all.extend(params.iter().cloned());
                    all.extend(params![actor.clone(), limit.clone()]);
                }
                all.push(limit);
                params = all;
                format!("{} {order}", sides.join(" UNION "))
            }
            None => {
                let index = if query.target_prefix.as_deref().is_some_and(|p| !p.is_empty()) {
                    " INDEXED BY audit_events_by_target"
                } else if query.action_prefix.as_deref().is_some_and(|p| !p.is_empty()) {
                    " INDEXED BY audit_events_by_action"
                } else {
                    ""
                };
                params.push(limit);
                format!("SELECT {cols} FROM audit_events{index} WHERE {filter} {order}")
            }
        };
        self.read_all(&sql, params, rows::audit_event).await
    }

    async fn secret(&self, name: &str, init: Vec<u8>) -> Result<Vec<u8>> {
        let tx = self.begin().await?;
        tx.execute(
            "INSERT INTO secrets (name, value, created_at) VALUES (?, ?, ?) ON CONFLICT (name) DO NOTHING",
            params![name, init, Utc::now().timestamp_millis()],
        )
        .await
        .map_err(db_err)?;
        let row = query(&tx, "SELECT value FROM secrets WHERE name = ?", params![name])
            .await?
            .into_iter()
            .next()
            .ok_or_else(|| Error::internal("secret vanished"))?;
        let value = rows::blob(&row, 0)?;
        tx.commit().await?;
        Ok(value)
    }

    async fn user(&self, id: &str) -> Result<Option<User>> {
        self.read_one(&format!("SELECT {} FROM users u WHERE u.id = ?", rows::USER_COLS), params![id], rows::user).await
    }

    async fn user_by_identity(&self, issuer: &str, subject: &str) -> Result<Option<User>> {
        let sql = format!(
            "SELECT {} FROM user_identities i JOIN users u ON u.id = i.user_id WHERE i.issuer = ? AND i.subject = ?",
            rows::USER_COLS
        );
        self.read_one(&sql, params![issuer, subject], rows::user).await
    }

    async fn identity_subjects(&self, issuer: &str, user_ids: &[String]) -> Result<Vec<(String, String)>> {
        if user_ids.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!(
            "SELECT user_id, subject FROM user_identities WHERE issuer = ? AND user_id IN ({})",
            vec!["?"; user_ids.len()].join(", ")
        );
        let mut values = params![issuer];
        values.extend(user_ids.iter().map(|id| Value::from(id.as_str())));
        self.read_all(&sql, values, |row| Ok((rows::text(row, 0)?, rows::text(row, 1)?))).await
    }

    async fn create_user(&self, user: &User, identity: &UserIdentity, audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            "INSERT INTO users (id, email, name, created_at, last_login_at) VALUES (?, ?, ?, ?, ?)",
            params![
                user.id.clone(),
                user.email.clone(),
                user.name.clone(),
                user.created_at.timestamp_millis(),
                user.last_login_at.map(|at| at.timestamp_millis()),
            ],
        )
        .await
        .map_err(db_err)?;
        tx.execute(
            "INSERT INTO user_identities (issuer, subject, user_id, created_at) VALUES (?, ?, ?, ?)",
            params![
                identity.issuer.clone(),
                identity.subject.clone(),
                identity.user_id.clone(),
                identity.created_at.timestamp_millis(),
            ],
        )
        .await
        .map_err(db_err)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn update_user(&self, user: &User, audit: Option<&AuditRecord>) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            "UPDATE users SET email = ?, name = ?, last_login_at = ? WHERE id = ?",
            params![
                user.email.clone(),
                user.name.clone(),
                user.last_login_at.map(|at| at.timestamp_millis()),
                user.id.clone()
            ],
        )
        .await
        .map_err(db_err)?;
        if let Some(audit) = audit {
            insert_audit(&tx, audit).await?;
        }
        tx.commit().await
    }

    async fn membership(&self, org_id: &str, user_id: &str) -> Result<Option<Membership>> {
        let sql = format!("SELECT {} FROM org_members m WHERE m.org_id = ? AND m.user_id = ?", rows::MEMBERSHIP_COLS);
        self.read_one(&sql, params![org_id, user_id], rows::membership).await
    }

    async fn user_memberships(&self, user_id: &str) -> Result<Vec<Membership>> {
        let sql =
            format!("SELECT {} FROM org_members m WHERE m.user_id = ? ORDER BY m.created_at", rows::MEMBERSHIP_COLS);
        self.read_all(&sql, params![user_id], rows::membership).await
    }

    async fn list_members(&self, org_id: &str) -> Result<Vec<(Membership, User)>> {
        let sql = format!(
            "SELECT {}, {} FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = ? ORDER BY u.email",
            rows::MEMBERSHIP_COLS,
            rows::USER_COLS
        );
        self.read_all(&sql, params![org_id], rows::member).await
    }

    async fn set_membership(&self, org_id: &str, user_id: &str, role: Role, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (org_id, user_id) DO UPDATE SET role = excluded.role",
            params![org_id, user_id, role.as_str(), Utc::now().timestamp_millis()],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn remove_membership(&self, org_id: &str, user_id: &str, audit: &AuditRecord) -> Result<bool> {
        let tx = self.begin().await?;
        tx.execute(
            "DELETE FROM team_members WHERE user_id = ? AND team_id IN (SELECT id FROM teams WHERE org_id = ?)",
            params![user_id, org_id],
        )
        .await
        .map_err(db_err)?;
        tx.execute("DELETE FROM scim_users WHERE org_id = ? AND user_id = ?", params![org_id, user_id])
            .await
            .map_err(db_err)?;
        let changed = tx
            .execute("DELETE FROM org_members WHERE org_id = ? AND user_id = ?", params![org_id, user_id])
            .await
            .map_err(db_err)?;
        if changed > 0 {
            insert_audit(&tx, audit).await?;
            revoke_user_tokens(&tx, user_id, Some(org_id), audit).await?;
        }
        tx.commit().await?;
        Ok(changed > 0)
    }

    async fn create_team(&self, team: &Team, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "INSERT INTO teams (id, org_id, slug, name, idp_group, grants, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                team.id.clone(),
                team.org_id.clone(),
                team.slug.clone(),
                team.name.clone(),
                team.idp_group.clone(),
                serde_json::json!(team.grants).to_string(),
                team.created_at.timestamp_millis(),
                team.updated_at.timestamp_millis(),
            ],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn team(&self, org_id: &str, slug: &str) -> Result<Option<Team>> {
        let sql = format!("SELECT {} FROM teams t WHERE t.org_id = ? AND t.slug = ?", rows::TEAM_COLS);
        self.read_one(&sql, params![org_id, slug], rows::team).await
    }

    async fn list_teams(&self, org_id: &str) -> Result<Vec<Team>> {
        let sql = format!("SELECT {} FROM teams t WHERE t.org_id = ? ORDER BY t.slug", rows::TEAM_COLS);
        self.read_all(&sql, params![org_id], rows::team).await
    }

    async fn update_team(&self, team: &Team, audit: &AuditRecord) -> Result<()> {
        let changed = self
            .audited(
                "UPDATE teams SET name = ?, idp_group = ?, grants = ?, updated_at = ? WHERE id = ?",
                params![
                    team.name.clone(),
                    team.idp_group.clone(),
                    serde_json::json!(team.grants).to_string(),
                    team.updated_at.timestamp_millis(),
                    team.id.clone(),
                ],
                audit,
            )
            .await?;
        if changed == 0 {
            return Err(Error::not_found(format!("team {}", team.slug)));
        }
        Ok(())
    }

    async fn delete_team(&self, team_id: &str, audit: &AuditRecord) -> Result<()> {
        self.audited("DELETE FROM teams WHERE id = ?", params![team_id], audit).await?;
        Ok(())
    }

    async fn team_members(&self, team_id: &str) -> Result<Vec<TeamMember>> {
        let sql = format!(
            "SELECT tm.team_id, tm.source, tm.created_at, {} FROM team_members tm JOIN users u ON u.id = tm.user_id \
             WHERE tm.team_id = ? ORDER BY u.email",
            rows::USER_COLS
        );
        self.read_all(&sql, params![team_id], rows::team_member).await
    }

    async fn user_teams(&self, org_id: &str, user_id: &str) -> Result<Vec<(Team, TeamSource)>> {
        let sql = format!(
            "SELECT {}, tm.source FROM team_members tm JOIN teams t ON t.id = tm.team_id \
             WHERE t.org_id = ? AND tm.user_id = ? ORDER BY t.slug",
            rows::TEAM_COLS
        );
        self.read_all(&sql, params![org_id, user_id], rows::user_team).await
    }

    async fn add_team_member(
        &self,
        team_id: &str,
        user_id: &str,
        source: TeamSource,
        audit: &AuditRecord,
    ) -> Result<()> {
        self.audited(
            "INSERT INTO team_members (team_id, user_id, source, created_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (team_id, user_id) DO UPDATE SET source = excluded.source",
            params![team_id, user_id, source.as_str(), Utc::now().timestamp_millis()],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn remove_team_member(&self, team_id: &str, user_id: &str, audit: &AuditRecord) -> Result<bool> {
        let changed = self
            .audited("DELETE FROM team_members WHERE team_id = ? AND user_id = ?", params![team_id, user_id], audit)
            .await?;
        Ok(changed > 0)
    }

    async fn sso_connection(&self, org_id: &str) -> Result<Option<SsoConnection>> {
        let sql = format!("SELECT {} FROM sso_connections WHERE org_id = ?", rows::SSO_CONNECTION_COLS);
        self.read_one(&sql, params![org_id], rows::sso_connection).await
    }

    async fn put_sso_connection(&self, connection: &SsoConnection, audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM saml_connections WHERE org_id = ?", params![connection.org_id.clone()])
            .await
            .map_err(db_err)?;
        tx.execute(
            "INSERT INTO sso_connections (org_id, issuer, client_id, client_secret, scopes, groups_claim, \
             allowed_domains, default_role, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (org_id) DO UPDATE SET issuer = excluded.issuer, client_id = excluded.client_id, \
             client_secret = excluded.client_secret, scopes = excluded.scopes, groups_claim = excluded.groups_claim, \
             allowed_domains = excluded.allowed_domains, default_role = excluded.default_role, \
             updated_at = excluded.updated_at",
            params![
                connection.org_id.clone(),
                connection.issuer.clone(),
                connection.client_id.clone(),
                connection.client_secret.clone(),
                serde_json::json!(connection.scopes).to_string(),
                connection.groups_claim.clone(),
                serde_json::json!(connection.allowed_domains).to_string(),
                connection.default_role.as_str(),
                connection.created_at.timestamp_millis(),
                connection.updated_at.timestamp_millis(),
            ],
        )
        .await
        .map_err(db_err)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn delete_sso_connection(&self, org_id: &str, audit: &AuditRecord) -> Result<bool> {
        Ok(self.audited("DELETE FROM sso_connections WHERE org_id = ?", params![org_id], audit).await? > 0)
    }

    async fn create_sso_state(&self, state: &SsoState) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM sso_states WHERE expires_at <= ?", params![Utc::now().timestamp_millis()])
            .await
            .map_err(db_err)?;
        tx.execute(
            &format!("INSERT INTO sso_states ({}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", rows::SSO_STATE_COLS),
            params![
                state.id.clone(),
                state.org_id.clone(),
                state.nonce.clone(),
                state.idp_verifier.clone(),
                state.redirect_uri.clone(),
                state.client_state.clone(),
                state.code_challenge.clone(),
                state.expires_at.timestamp_millis(),
                i64::from(state.test),
            ],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await
    }

    async fn take_sso_state(&self, id: &str) -> Result<Option<SsoState>> {
        let tx = self.begin().await?;
        let sql = format!("SELECT {} FROM sso_states WHERE id = ?", rows::SSO_STATE_COLS);
        let state = query(&tx, &sql, params![id]).await?.first().map(rows::sso_state).transpose()?;
        tx.execute("DELETE FROM sso_states WHERE id = ?", params![id]).await.map_err(db_err)?;
        tx.commit().await?;
        Ok(state.filter(|s| s.expires_at > Utc::now()))
    }

    async fn create_sso_code(&self, code: &SsoCode) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM sso_codes WHERE expires_at <= ?", params![Utc::now().timestamp_millis()])
            .await
            .map_err(db_err)?;
        tx.execute(
            &format!("INSERT INTO sso_codes ({}) VALUES (?, ?, ?, ?, ?, ?)", rows::SSO_CODE_COLS),
            params![
                code.id.clone(),
                code.org_id.clone(),
                code.user_id.clone(),
                code.code_challenge.clone(),
                code.expires_at.timestamp_millis(),
                code.sign_in.as_ref().map(|s| serde_json::json!(s).to_string()),
            ],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await
    }

    async fn take_sso_code(&self, id: &str) -> Result<Option<SsoCode>> {
        let tx = self.begin().await?;
        let sql = format!("SELECT {} FROM sso_codes WHERE id = ?", rows::SSO_CODE_COLS);
        let code = query(&tx, &sql, params![id]).await?.first().map(rows::sso_code).transpose()?;
        tx.execute("DELETE FROM sso_codes WHERE id = ?", params![id]).await.map_err(db_err)?;
        tx.commit().await?;
        Ok(code.filter(|c| c.expires_at > Utc::now()))
    }

    async fn saml_connection(&self, org_id: &str) -> Result<Option<SamlConnection>> {
        let sql = format!("SELECT {} FROM saml_connections WHERE org_id = ?", rows::SAML_CONNECTION_COLS);
        self.read_one(&sql, params![org_id], rows::saml_connection).await
    }

    async fn put_saml_connection(&self, connection: &SamlConnection, audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM sso_connections WHERE org_id = ?", params![connection.org_id.clone()])
            .await
            .map_err(db_err)?;
        tx.execute(
            &format!(
                "INSERT INTO saml_connections ({}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (org_id) DO UPDATE SET idp_entity_id = excluded.idp_entity_id, \
                 sso_url = excluded.sso_url, certificates = excluded.certificates, \
                 metadata_url = excluded.metadata_url, email_attribute = excluded.email_attribute, \
                 name_attribute = excluded.name_attribute, groups_attribute = excluded.groups_attribute, \
                 allowed_domains = excluded.allowed_domains, default_role = excluded.default_role, \
                 idp_initiated = excluded.idp_initiated, \
                 idp_initiated_redirect_uri = excluded.idp_initiated_redirect_uri, updated_at = excluded.updated_at",
                rows::SAML_CONNECTION_COLS
            ),
            params![
                connection.org_id.clone(),
                connection.idp_entity_id.clone(),
                connection.sso_url.clone(),
                serde_json::json!(connection.certificates).to_string(),
                connection.metadata_url.clone(),
                connection.email_attribute.clone(),
                connection.name_attribute.clone(),
                connection.groups_attribute.clone(),
                serde_json::json!(connection.allowed_domains).to_string(),
                connection.default_role.as_str(),
                i64::from(connection.idp_initiated),
                connection.idp_initiated_redirect_uri.clone(),
                connection.created_at.timestamp_millis(),
                connection.updated_at.timestamp_millis(),
            ],
        )
        .await
        .map_err(db_err)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn delete_saml_connection(&self, org_id: &str, audit: &AuditRecord) -> Result<bool> {
        Ok(self.audited("DELETE FROM saml_connections WHERE org_id = ?", params![org_id], audit).await? > 0)
    }

    async fn record_saml_assertion(&self, issuer: &str, id: &str, expires_at: DateTime<Utc>) -> Result<bool> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM saml_assertions WHERE expires_at <= ?", params![Utc::now().timestamp_millis()])
            .await
            .map_err(db_err)?;
        let inserted = tx
            .execute(
                "INSERT INTO saml_assertions (issuer, id, expires_at) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                params![issuer, id, expires_at.timestamp_millis()],
            )
            .await
            .map_err(db_err)?;
        tx.commit().await?;
        Ok(inserted > 0)
    }

    async fn verified_domains(&self, org_id: &str) -> Result<Vec<VerifiedDomain>> {
        let sql =
            format!("SELECT {} FROM verified_domains WHERE org_id = ? ORDER BY domain", rows::VERIFIED_DOMAIN_COLS);
        self.read_all(&sql, params![org_id], rows::verified_domain).await
    }

    async fn put_verified_domain(&self, domain: &VerifiedDomain, audit: &AuditRecord) -> Result<()> {
        self.audited(
            &format!(
                "INSERT INTO verified_domains ({}) VALUES (?, ?, ?, ?, ?) ON CONFLICT (org_id, domain) DO UPDATE SET \
                 token = excluded.token, verified_at = excluded.verified_at",
                rows::VERIFIED_DOMAIN_COLS
            ),
            params![
                domain.org_id.clone(),
                domain.domain.clone(),
                domain.token.clone(),
                domain.verified_at.map(|at| at.timestamp_millis()),
                domain.created_at.timestamp_millis(),
            ],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn delete_verified_domain(&self, org_id: &str, domain: &str, audit: &AuditRecord) -> Result<bool> {
        let sql = "DELETE FROM verified_domains WHERE org_id = ? AND domain = ?";
        Ok(self.audited(sql, params![org_id, domain], audit).await? > 0)
    }

    async fn sso_policy(&self, org_id: &str) -> Result<Option<SsoPolicy>> {
        let sql = "SELECT org_id, enforced, updated_at, updated_by FROM sso_policies WHERE org_id = ?";
        self.read_one(sql, params![org_id], rows::sso_policy).await
    }

    async fn put_sso_policy(&self, policy: &SsoPolicy, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "INSERT INTO sso_policies (org_id, enforced, updated_at, updated_by) VALUES (?, ?, ?, ?) \
             ON CONFLICT (org_id) DO UPDATE SET enforced = excluded.enforced, updated_at = excluded.updated_at, \
             updated_by = excluded.updated_by",
            params![
                policy.org_id.clone(),
                i64::from(policy.enforced),
                policy.updated_at.timestamp_millis(),
                policy.updated_by.clone(),
            ],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn put_session_sign_in(&self, token_id: &str, sign_in: &SignIn) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            "DELETE FROM session_sign_ins WHERE token_id IN \
             (SELECT id FROM tokens WHERE expires_at IS NOT NULL AND expires_at <= ?)",
            params![Utc::now().timestamp_millis()],
        )
        .await
        .map_err(db_err)?;
        tx.execute(
            "INSERT INTO session_sign_ins (token_id, sign_in) VALUES (?, ?) \
             ON CONFLICT (token_id) DO UPDATE SET sign_in = excluded.sign_in",
            params![token_id, serde_json::json!(sign_in).to_string()],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await
    }

    async fn session_sign_in(&self, token_id: &str) -> Result<Option<SignIn>> {
        self.read_one("SELECT sign_in FROM session_sign_ins WHERE token_id = ?", params![token_id], |row| {
            serde_json::from_str(&rows::text(row, 0)?).map_err(Error::internal)
        })
        .await
    }

    async fn create_trust_policy(&self, policy: &TrustPolicy, audit: &AuditRecord) -> Result<()> {
        self.audited(
            &format!("INSERT INTO trust_policies ({}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", rows::TRUST_POLICY_COLS),
            params![
                policy.id.clone(),
                policy.org_id.clone(),
                policy.name.clone(),
                policy.issuer.clone(),
                policy.audience.clone(),
                serde_json::json!(policy.claims).to_string(),
                serde_json::json!(policy.grants).to_string(),
                policy.ttl_seconds,
                policy.created_at.timestamp_millis(),
                policy.created_by.clone(),
            ],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn trust_policy(&self, org_id: &str, id: &str) -> Result<Option<TrustPolicy>> {
        let sql = format!("SELECT {} FROM trust_policies WHERE org_id = ? AND id = ?", rows::TRUST_POLICY_COLS);
        self.read_one(&sql, params![org_id, id], rows::trust_policy).await
    }

    async fn list_trust_policies(&self, org_id: &str) -> Result<Vec<TrustPolicy>> {
        let sql =
            format!("SELECT {} FROM trust_policies WHERE org_id = ? ORDER BY created_at", rows::TRUST_POLICY_COLS);
        self.read_all(&sql, params![org_id], rows::trust_policy).await
    }

    async fn delete_trust_policy(&self, id: &str, audit: &AuditRecord) -> Result<()> {
        self.audited("DELETE FROM trust_policies WHERE id = ?", params![id], audit).await?;
        Ok(())
    }

    async fn touch_blob_links(&self, package_id: &str, digests: &[Digest]) -> Result<Vec<Digest>> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let digests: Vec<String> = digests.iter().map(Digest::to_string).collect();
        let tx = self.begin().await?;
        touch_blobs(&tx, package_id, &digests, Utc::now().timestamp_millis()).await?;
        let mut params = params![package_id];
        params.extend(digests.iter().cloned().map(Value::from));
        let sql = format!(
            "SELECT digest FROM package_blobs WHERE package_id = ? AND digest IN ({})",
            placeholders(digests.len())
        );
        let linked = query(&tx, &sql, params).await?;
        tx.commit().await?;
        linked.iter().map(|row| rows::text(row, 0)?.parse()).collect()
    }

    async fn unreferenced_blobs(
        &self,
        cutoff: DateTime<Utc>,
        after: Option<&Digest>,
        limit: usize,
    ) -> Result<Vec<BlobCandidate>> {
        let cutoff = cutoff.timestamp_millis();
        self.read_all(
            "SELECT b.digest, b.size, b.claimed_at FROM blobs b WHERE b.digest > ? AND (b.claimed_at IS NOT NULL OR \
             (b.referenced_at < ? \
              AND NOT EXISTS (SELECT 1 FROM package_blobs pb WHERE pb.digest = b.digest AND pb.referenced_at >= ?) \
              AND NOT EXISTS (SELECT 1 FROM versions v WHERE v.digest = b.digest) \
              AND NOT EXISTS (SELECT 1 FROM version_refs r WHERE r.digest = b.digest) \
              AND NOT EXISTS (SELECT 1 FROM upstream_entries u WHERE u.digest = b.digest))) \
             ORDER BY b.digest LIMIT ?",
            params![after.map(Digest::to_string).unwrap_or_default(), cutoff, cutoff, limit as i64],
            rows::blob_candidate,
        )
        .await
    }

    async fn missing_blobs(&self, digests: &[Digest]) -> Result<Vec<Digest>> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let sql = format!("SELECT digest FROM blobs WHERE digest IN ({})", placeholders(digests.len()));
        let known = self
            .read_all(&sql, digests.iter().map(|d| Value::from(d.to_string())).collect(), |row| rows::text(row, 0))
            .await?;
        Ok(digests.iter().filter(|d| !known.iter().any(|k| k == d.as_str())).cloned().collect())
    }

    async fn claim_blob(&self, digest: &Digest, size: i64, cutoff: DateTime<Utc>) -> Result<bool> {
        let digest = digest.to_string();
        let now = Utc::now().timestamp_millis();
        let tx = self.begin().await?;
        let row = query(&tx, "SELECT referenced_at, claimed_at FROM blobs WHERE digest = ?", params![digest.clone()])
            .await?
            .into_iter()
            .next();
        let claimed = match row {
            Some(row) if rows::opt_int(&row, 1)?.is_some() => true,
            _ if version_references(&tx, &digest).await? => false,
            Some(row) => {
                let fresh_link = query(
                    &tx,
                    "SELECT 1 FROM package_blobs WHERE digest = ? AND referenced_at >= ? LIMIT 1",
                    params![digest.clone(), cutoff.timestamp_millis()],
                )
                .await?;
                if rows::opt_int(&row, 0)?.unwrap_or(0) >= cutoff.timestamp_millis() || !fresh_link.is_empty() {
                    false
                } else {
                    tx.execute("DELETE FROM package_blobs WHERE digest = ?", params![digest.clone()])
                        .await
                        .map_err(db_err)?;
                    tx.execute("UPDATE blobs SET claimed_at = ? WHERE digest = ?", params![now, digest.clone()])
                        .await
                        .map_err(db_err)?;
                    true
                }
            }
            None => {
                tx.execute(
                    "INSERT INTO blobs (digest, size, created_at, referenced_at, claimed_at) VALUES (?, ?, ?, ?, ?)",
                    params![digest, size, now, now, now],
                )
                .await
                .map_err(db_err)?;
                true
            }
        };
        tx.commit().await?;
        Ok(claimed)
    }

    async fn delete_claimed_blob(&self, digest: &Digest) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM blobs WHERE digest = ? AND claimed_at IS NOT NULL", params![digest.to_string()])
            .await
            .map_err(db_err)?;
        tx.commit().await
    }

    async fn stale_uploads(&self, before: DateTime<Utc>, after: Option<&str>, limit: usize) -> Result<Vec<Upload>> {
        self.read_all(
            &format!("SELECT {} FROM uploads WHERE updated_at < ? AND id > ? ORDER BY id LIMIT ?", rows::UPLOAD_COLS),
            params![before.timestamp_millis(), after.unwrap_or(""), limit as i64],
            rows::upload,
        )
        .await
    }

    async fn retention_versions(&self, package_id: &str) -> Result<Vec<RetentionVersion>> {
        let conn = self.reader().await;
        let sql =
            format!("SELECT {} FROM versions v WHERE v.package_id = ? ORDER BY v.created_at, v.id", rows::VERSION_COLS);
        let versions =
            query(&conn, &sql, params![package_id]).await?.iter().map(rows::version).collect::<Result<Vec<_>>>()?;
        let mut tags: HashMap<String, Vec<String>> = HashMap::new();
        for row in
            query(&conn, "SELECT version_id, name FROM tags WHERE package_id = ? ORDER BY name", params![package_id])
                .await?
        {
            tags.entry(rows::text(&row, 0)?).or_default().push(rows::text(&row, 1)?);
        }
        let mut refs: HashMap<String, Vec<_>> = HashMap::new();
        let sql = "SELECT r.version_id, r.kind, r.digest FROM version_refs r JOIN versions v ON v.id = r.version_id \
                   WHERE v.package_id = ?";
        for row in query(&conn, sql, params![package_id]).await? {
            refs.entry(rows::text(&row, 0)?).or_default().push(rows::version_ref(&row, 1)?);
        }
        Ok(versions
            .into_iter()
            .map(|version| RetentionVersion {
                tags: tags.remove(&version.id).unwrap_or_default(),
                refs: refs.remove(&version.id).unwrap_or_default(),
                version,
            })
            .collect())
    }

    async fn delete_version_if_unreferenced(&self, version_id: &str, audit: &AuditRecord) -> Result<bool> {
        let tx = self.begin().await?;
        let Some(row) = query(&tx, "SELECT package_id, digest FROM versions WHERE id = ?", params![version_id])
            .await?
            .into_iter()
            .next()
        else {
            return Ok(false);
        };
        let (package_id, digest) = (rows::text(&row, 0)?, rows::opt_text(&row, 1)?);
        let tagged = query(&tx, "SELECT 1 FROM tags WHERE version_id = ? LIMIT 1", params![version_id]).await?;
        let referenced = match digest {
            Some(digest) => {
                query(
                    &tx,
                    "SELECT 1 FROM version_refs r JOIN versions v ON v.id = r.version_id \
                 WHERE v.package_id = ? AND r.digest = ? AND r.version_id != ? AND r.kind IN ('manifest', 'subject') \
                 LIMIT 1",
                    params![package_id, digest, version_id],
                )
                .await?
            }
            None => Vec::new(),
        };
        if !tagged.is_empty() || !referenced.is_empty() {
            return Ok(false);
        }
        bury(&tx, "v.id = ?", version_id).await?;
        tx.execute("DELETE FROM versions WHERE id = ?", params![version_id]).await.map_err(db_err)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await?;
        Ok(true)
    }

    async fn retention_policy(&self, registry_id: &str) -> Result<Option<RetentionPolicy>> {
        self.read_one(
            "SELECT policy FROM retention_policies WHERE registry_id = ?",
            params![registry_id],
            rows::retention_policy,
        )
        .await
    }

    async fn put_retention_policy(
        &self,
        registry_id: &str,
        policy: &RetentionPolicy,
        audit: &AuditRecord,
    ) -> Result<()> {
        self.audited(
            "INSERT INTO retention_policies (registry_id, policy, updated_at) VALUES (?, ?, ?) \
             ON CONFLICT (registry_id) DO UPDATE SET policy = excluded.policy, updated_at = excluded.updated_at",
            params![registry_id, serde_json::json!(policy).to_string(), Utc::now().timestamp_millis()],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn put_gc_run(&self, run: &GcRun) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            "INSERT INTO gc_runs (id, kind, org_id, registry_id, trigger, requested_by, dry_run, status, started_at, \
             finished_at, stats, errors) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (id) DO UPDATE SET status = excluded.status, finished_at = excluded.finished_at, \
             stats = excluded.stats, errors = excluded.errors",
            params![
                run.id.clone(),
                run.kind.as_str(),
                run.org_id.clone(),
                run.registry_id.clone(),
                run.trigger.as_str(),
                run.requested_by.clone(),
                run.dry_run as i64,
                run.status.as_str(),
                run.started_at.timestamp_millis(),
                run.finished_at.map(|at| at.timestamp_millis()),
                serde_json::json!(run.stats).to_string(),
                serde_json::json!(run.errors).to_string(),
            ],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await
    }

    async fn list_gc_runs(&self, before: Option<&str>, limit: usize) -> Result<Vec<GcRun>> {
        let (filter, mut params) = match before {
            Some(before) => ("WHERE id < ?", params![before]),
            None => ("", Vec::new()),
        };
        params.push(Value::from(limit as i64));
        self.read_all(
            &format!("SELECT {} FROM gc_runs {filter} ORDER BY id DESC LIMIT ?", rows::GC_RUN_COLS),
            params,
            rows::gc_run,
        )
        .await
    }

    async fn acquire_lease(&self, name: &str, holder: &str, ttl: TimeDelta) -> Result<bool> {
        let now = Utc::now();
        let tx = self.begin().await?;
        let current = query(&tx, "SELECT holder, expires_at FROM leases WHERE name = ?", params![name])
            .await?
            .into_iter()
            .next()
            .map(|row| Ok::<_, Error>((rows::text(&row, 0)?, rows::int(&row, 1)?)))
            .transpose()?;
        let free = match &current {
            None => true,
            Some((current, expires_at)) => current == holder || *expires_at <= now.timestamp_millis(),
        };
        if free {
            tx.execute(
                "INSERT INTO leases (name, holder, expires_at) VALUES (?, ?, ?) \
                 ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at",
                params![name, holder, (now + ttl).timestamp_millis()],
            )
            .await
            .map_err(db_err)?;
        }
        tx.commit().await?;
        Ok(free)
    }

    async fn upstream_entry(&self, registry_id: &str, key: &str) -> Result<Option<UpstreamEntry>> {
        self.read_one(
            &format!("SELECT {} FROM upstream_entries WHERE registry_id = ? AND key = ?", rows::UPSTREAM_ENTRY_COLS),
            params![registry_id, key],
            rows::upstream_entry,
        )
        .await
    }

    async fn put_upstream_entry(&self, entry: &UpstreamEntry) -> Result<()> {
        let digest = entry.digest.to_string();
        let tx = self.begin().await?;
        if claimed_blob(&tx, std::slice::from_ref(&digest)).await?.is_some() {
            return Err(Error::conflict(format!("blob {digest} is being garbage collected; fetch it again")));
        }
        let at = Utc::now().timestamp_millis();
        tx.execute(
            "INSERT INTO blobs (digest, size, created_at, referenced_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (digest) DO UPDATE SET referenced_at = excluded.referenced_at",
            params![digest.clone(), entry.size, at, at],
        )
        .await
        .map_err(db_err)?;
        tx.execute(
            "INSERT INTO upstream_entries (registry_id, key, digest, size, etag, fetched_at) VALUES (?, ?, ?, ?, ?, ?) \
             ON CONFLICT (registry_id, key) DO UPDATE SET digest = excluded.digest, size = excluded.size, \
             etag = excluded.etag, fetched_at = excluded.fetched_at",
            params![
                entry.registry_id.clone(),
                entry.key.clone(),
                digest,
                entry.size,
                entry.etag.clone(),
                entry.fetched_at.timestamp_millis(),
            ],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await
    }

    async fn signature_policy(&self, registry_id: &str) -> Result<Option<SignaturePolicy>> {
        self.read_one(
            "SELECT policy, revision, updated_at FROM signature_policies WHERE registry_id = ?",
            params![registry_id],
            rows::signature_policy,
        )
        .await
    }

    async fn put_signature_policy(
        &self,
        registry_id: &str,
        policy: &SignaturePolicy,
        audit: &AuditRecord,
    ) -> Result<()> {
        let tx = self.begin().await?;
        let updated_at = policy.updated_at.unwrap_or_else(Utc::now).timestamp_millis();
        tx.execute(
            "INSERT INTO signature_policies (registry_id, policy, revision, updated_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (registry_id) DO UPDATE SET policy = excluded.policy, revision = excluded.revision, \
             updated_at = excluded.updated_at",
            params![registry_id, serde_json::json!(policy).to_string(), policy.revision.clone(), updated_at],
        )
        .await
        .map_err(db_err)?;
        tx.execute("DELETE FROM signature_verdicts WHERE registry_id = ?", params![registry_id])
            .await
            .map_err(db_err)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn delete_signature_policy(&self, registry_id: &str, audit: &AuditRecord) -> Result<bool> {
        let tx = self.begin().await?;
        let deleted = tx
            .execute("DELETE FROM signature_policies WHERE registry_id = ?", params![registry_id])
            .await
            .map_err(db_err)?;
        tx.execute("DELETE FROM signature_verdicts WHERE registry_id = ?", params![registry_id])
            .await
            .map_err(db_err)?;
        if deleted > 0 {
            insert_audit(&tx, audit).await?;
        }
        tx.commit().await?;
        Ok(deleted > 0)
    }

    async fn signature_verdict(&self, package_id: &str, digest: &Digest) -> Result<Option<SignatureVerdict>> {
        self.read_one(
            &format!("SELECT {} FROM signature_verdicts s WHERE s.package_id = ? AND s.digest = ?", rows::VERDICT_COLS),
            params![package_id, digest.to_string()],
            rows::signature_verdict,
        )
        .await
    }

    async fn signature_verdicts(&self, package_id: &str) -> Result<Vec<SignatureVerdict>> {
        self.read_all(
            &format!("SELECT {} FROM signature_verdicts s WHERE s.package_id = ?", rows::VERDICT_COLS),
            params![package_id],
            rows::signature_verdict,
        )
        .await
    }

    async fn put_signature_verdict(&self, verdict: &SignatureVerdict) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            "INSERT INTO signature_verdicts (package_id, digest, registry_id, version_id, revision, status, details, \
             checked_at) SELECT ?, ?, ?, id, ?, ?, ?, ? FROM versions WHERE id = ? AND package_id = ? \
             ON CONFLICT (package_id, digest) DO UPDATE SET version_id = excluded.version_id, \
             revision = excluded.revision, status = excluded.status, details = excluded.details, \
             checked_at = excluded.checked_at",
            params![
                verdict.package_id.clone(),
                verdict.digest.to_string(),
                verdict.registry_id.clone(),
                verdict.revision.clone(),
                verdict.status.as_str(),
                verdict.details.to_string(),
                verdict.checked_at.timestamp_millis(),
                verdict.version_id.clone(),
                verdict.package_id.clone(),
            ],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await
    }

    async fn delete_signature_verdicts(&self, package_id: &str, digests: Option<&[Digest]>) -> Result<()> {
        let tx = self.begin().await?;
        match digests {
            None => {
                tx.execute("DELETE FROM signature_verdicts WHERE package_id = ?", params![package_id])
                    .await
                    .map_err(db_err)?;
            }
            Some(digests) => {
                for digest in digests {
                    tx.execute(
                        "DELETE FROM signature_verdicts WHERE package_id = ? AND digest = ?",
                        params![package_id, digest.to_string()],
                    )
                    .await
                    .map_err(db_err)?;
                }
            }
        }
        tx.commit().await
    }

    async fn signature_violations(
        &self,
        registry_id: &str,
        revision: &str,
        limit: usize,
    ) -> Result<Vec<(String, SignatureVerdict)>> {
        let conn = self.reader().await;
        let rows = query(
            &conn,
            &format!(
                "SELECT {}, p.name FROM signature_verdicts s JOIN packages p ON p.id = s.package_id \
                 WHERE s.registry_id = ? AND s.revision = ? AND s.status IN (?, ?) \
                 ORDER BY s.checked_at DESC, s.package_id, s.digest LIMIT ?",
                rows::VERDICT_COLS
            ),
            params![
                registry_id,
                revision,
                VerdictStatus::Unsigned.as_str(),
                VerdictStatus::Invalid.as_str(),
                limit as i64
            ],
        )
        .await?;
        rows.iter().map(|row| Ok((rows::text(row, 8)?, rows::signature_verdict(row)?))).collect()
    }

    async fn manifest_parents(&self, package_id: &str, digest: &Digest) -> Result<Vec<Version>> {
        self.read_all(
            &format!(
                "SELECT {} FROM versions v JOIN version_refs r ON r.version_id = v.id \
                 WHERE v.package_id = ? AND r.kind = 'manifest' AND r.digest = ? ORDER BY v.created_at, v.id",
                rows::VERSION_COLS
            ),
            params![package_id, digest.to_string()],
            rows::version,
        )
        .await
    }

    async fn create_invitation(&self, invitation: &Invitation, audit: &AuditRecord) -> Result<()> {
        self.audited(
            &format!("INSERT INTO invitations ({}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows::INVITATION_COLS),
            params![
                invitation.id.clone(),
                invitation.org_id.clone(),
                invitation.email.clone(),
                invitation.role.as_str(),
                serde_json::json!(invitation.teams).to_string(),
                invitation.created_at.timestamp_millis(),
                invitation.expires_at.timestamp_millis(),
                invitation.invited_by.clone(),
            ],
            audit,
        )
        .await
        .map_err(|err| match err {
            Error::Conflict(_) => Error::conflict(format!("{} already has an invitation", invitation.email)),
            other => other,
        })?;
        Ok(())
    }

    async fn invitation(&self, id: &str) -> Result<Option<Invitation>> {
        let sql = format!("SELECT {} FROM invitations WHERE id = ?", rows::INVITATION_COLS);
        self.read_one(&sql, params![id], rows::invitation).await
    }

    async fn list_invitations(&self, org_id: &str) -> Result<Vec<Invitation>> {
        let sql = format!("SELECT {} FROM invitations WHERE org_id = ? ORDER BY created_at, id", rows::INVITATION_COLS);
        self.read_all(&sql, params![org_id], rows::invitation).await
    }

    async fn invitations_for_email(&self, email: &str) -> Result<Vec<Invitation>> {
        let sql = format!("SELECT {} FROM invitations WHERE email = ? ORDER BY created_at, id", rows::INVITATION_COLS);
        self.read_all(&sql, params![email], rows::invitation).await
    }

    async fn delete_invitation(&self, id: &str, audit: &AuditRecord) -> Result<bool> {
        Ok(self.audited("DELETE FROM invitations WHERE id = ?", params![id], audit).await? > 0)
    }

    async fn accept_invitation(&self, id: &str, user_id: &str, audit: &AuditRecord) -> Result<Option<Role>> {
        let tx = self.begin().await?;
        let sql = format!("SELECT {} FROM invitations WHERE id = ?", rows::INVITATION_COLS);
        let Some(invitation) = query(&tx, &sql, params![id]).await?.first().map(rows::invitation).transpose()? else {
            return Ok(None);
        };
        let now = Utc::now().timestamp_millis();
        if invitation.expires_at.timestamp_millis() <= now {
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO org_members (org_id, user_id, role, created_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (org_id, user_id) DO NOTHING",
            params![invitation.org_id.clone(), user_id, invitation.role.as_str(), now],
        )
        .await
        .map_err(db_err)?;
        let role = query(
            &tx,
            "SELECT role FROM org_members WHERE org_id = ? AND user_id = ?",
            params![invitation.org_id.clone(), user_id],
        )
        .await?
        .first()
        .map(|row| rows::text(row, 0))
        .transpose()?
        .ok_or_else(|| Error::Database("the membership was not written".into()))?
        .parse()?;
        for slug in &invitation.teams {
            tx.execute(
                "INSERT INTO team_members (team_id, user_id, source, created_at) \
                 SELECT id, ?, 'manual', ? FROM teams WHERE org_id = ? AND slug = ? \
                 ON CONFLICT (team_id, user_id) DO UPDATE SET source = 'manual'",
                params![user_id, now, invitation.org_id.clone(), slug.clone()],
            )
            .await
            .map_err(db_err)?;
        }
        tx.execute("DELETE FROM invitations WHERE id = ?", params![id]).await.map_err(db_err)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await?;
        Ok(Some(role))
    }

    async fn org_domains(&self, org_id: &str) -> Result<Vec<AutoJoinDomain>> {
        self.read_all("SELECT domain, role FROM org_domains WHERE org_id = ? ORDER BY domain", params![org_id], |row| {
            Ok(AutoJoinDomain { domain: rows::text(row, 0)?, role: rows::text(row, 1)?.parse()? })
        })
        .await
    }

    async fn put_org_domains(&self, org_id: &str, domains: &[AutoJoinDomain], audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM org_domains WHERE org_id = ?", params![org_id]).await.map_err(db_err)?;
        for domain in domains {
            tx.execute(
                "INSERT INTO org_domains (org_id, domain, role) VALUES (?, ?, ?)",
                params![org_id, domain.domain.clone(), domain.role.as_str()],
            )
            .await
            .map_err(db_err)?;
        }
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn domain_orgs(&self, domain: &str) -> Result<Vec<(String, Role)>> {
        self.read_all("SELECT org_id, role FROM org_domains WHERE domain = ? ORDER BY org_id", params![domain], |row| {
            Ok((rows::text(row, 0)?, rows::text(row, 1)?.parse()?))
        })
        .await
    }

    async fn list_users(&self) -> Result<Vec<User>> {
        self.read_all(&format!("SELECT {} FROM users u ORDER BY u.email, u.id", rows::USER_COLS), vec![], rows::user)
            .await
    }

    async fn users_by_email(&self, email: &str) -> Result<Vec<(User, Vec<String>)>> {
        let sql = format!(
            "SELECT {}, (SELECT json_group_array(issuer) FROM user_identities i WHERE i.user_id = u.id) \
             FROM users u WHERE u.email = ? ORDER BY u.id",
            rows::USER_COLS
        );
        self.read_all(&sql, params![email], |row| Ok((rows::user(row)?, rows::json(row, 6)?))).await
    }

    async fn add_user_identity(&self, identity: &UserIdentity, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "INSERT INTO user_identities (issuer, subject, user_id, created_at) VALUES (?, ?, ?, ?)",
            params![
                identity.issuer.clone(),
                identity.subject.clone(),
                identity.user_id.clone(),
                identity.created_at.timestamp_millis(),
            ],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn merge_pending_user(&self, pending_id: &str, into: &str, audit: &AuditRecord) -> Result<bool> {
        let tx = self.begin().await?;
        if query(&tx, "SELECT 1 FROM users WHERE id = ?", params![pending_id]).await?.is_empty() {
            return Ok(false);
        }
        if !query(&tx, "SELECT 1 FROM user_identities WHERE user_id = ?", params![pending_id]).await?.is_empty() {
            return Err(Error::conflict(format!("user {pending_id} has signed in; it is not pending")));
        }
        let memberships = query(
            &tx,
            "SELECT org_id, suspended_at FROM org_members WHERE user_id = ? ORDER BY org_id",
            params![pending_id],
        )
        .await?
        .iter()
        .map(|row| Ok((rows::text(row, 0)?, rows::opt_int(row, 1)?)))
        .collect::<Result<Vec<_>>>()?;
        for (org_id, suspended_at) in memberships {
            let target = query(
                &tx,
                "SELECT suspended_at FROM org_members WHERE org_id = ? AND user_id = ?",
                params![org_id.clone(), into],
            )
            .await?;
            match target.first() {
                None => {
                    tx.execute(
                        "UPDATE org_members SET user_id = ? WHERE org_id = ? AND user_id = ?",
                        params![into, org_id.clone(), pending_id],
                    )
                    .await
                    .map_err(db_err)?;
                }
                Some(row) => {
                    if suspended_at.is_some() && rows::opt_int(row, 0)?.is_none() {
                        tx.execute(
                            "UPDATE org_members SET suspended_at = ? WHERE org_id = ? AND user_id = ?",
                            params![suspended_at, org_id.clone(), into],
                        )
                        .await
                        .map_err(db_err)?;
                    }
                    tx.execute(
                        "DELETE FROM org_members WHERE org_id = ? AND user_id = ?",
                        params![org_id.clone(), pending_id],
                    )
                    .await
                    .map_err(db_err)?;
                }
            }
            let scim =
                query(&tx, "SELECT 1 FROM scim_users WHERE org_id = ? AND user_id = ?", params![org_id.clone(), into])
                    .await?;
            if scim.is_empty() {
                tx.execute(
                    "UPDATE scim_users SET user_id = ? WHERE org_id = ? AND user_id = ?",
                    params![into, org_id.clone(), pending_id],
                )
                .await
            } else {
                tx.execute(
                    "DELETE FROM scim_users WHERE org_id = ? AND user_id = ?",
                    params![org_id.clone(), pending_id],
                )
                .await
            }
            .map_err(db_err)?;
            insert_audit(&tx, &AuditRecord { org_id: Some(org_id), ..audit.clone() }).await?;
        }
        tx.execute(
            "INSERT OR IGNORE INTO team_members (team_id, user_id, source, created_at) \
             SELECT team_id, ?, source, created_at FROM team_members WHERE user_id = ?",
            params![into, pending_id],
        )
        .await
        .map_err(db_err)?;
        for sql in ["DELETE FROM team_members WHERE user_id = ?", "DELETE FROM users WHERE id = ?"] {
            tx.execute(sql, params![pending_id]).await.map_err(db_err)?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn set_user_suspended(&self, user_id: &str, suspended: bool, audit: &AuditRecord) -> Result<bool> {
        let tx = self.begin().await?;
        let Some(row) = query(&tx, "SELECT suspended_at FROM users WHERE id = ?", params![user_id]).await?.pop() else {
            return Ok(false);
        };
        if rows::opt_int(&row, 0)?.is_some() != suspended {
            let at = suspended.then(|| Utc::now().timestamp_millis());
            tx.execute("UPDATE users SET suspended_at = ? WHERE id = ?", params![at, user_id]).await.map_err(db_err)?;
            insert_audit(&tx, audit).await?;
            if suspended {
                revoke_user_tokens(&tx, user_id, None, audit).await?;
            }
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn delete_user(&self, user_id: &str, audit: &AuditRecord) -> Result<bool> {
        let tx = self.begin().await?;
        let Some(row) = query(&tx, "SELECT email FROM users WHERE id = ?", params![user_id]).await?.pop() else {
            return Ok(false);
        };
        let email = rows::text(&row, 0)?;
        insert_audit(&tx, audit).await?;
        revoke_user_tokens(&tx, user_id, None, audit).await?;
        let orgs = query(&tx, "SELECT org_id FROM org_members WHERE user_id = ? ORDER BY org_id", params![user_id])
            .await?
            .iter()
            .map(|row| rows::text(row, 0))
            .collect::<Result<Vec<_>>>()?;
        for org_id in orgs {
            let record = AuditRecord {
                org_id: Some(org_id),
                action: "member.remove".to_owned(),
                target: user_id.to_owned(),
                details: serde_json::json!({ "email": email, "reason": audit.action }),
                ..audit.clone()
            };
            insert_audit(&tx, &record).await?;
        }
        for sql in [
            "DELETE FROM team_members WHERE user_id = ?",
            "DELETE FROM scim_users WHERE user_id = ?",
            "DELETE FROM org_members WHERE user_id = ?",
            "DELETE FROM user_identities WHERE user_id = ?",
            "DELETE FROM sso_codes WHERE user_id = ?",
            "DELETE FROM users WHERE id = ?",
        ] {
            tx.execute(sql, params![user_id]).await.map_err(db_err)?;
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn set_member_suspended(
        &self,
        org_id: &str,
        user_id: &str,
        suspended: bool,
        audit: &AuditRecord,
    ) -> Result<bool> {
        let tx = self.begin().await?;
        let sql = "SELECT suspended_at FROM org_members WHERE org_id = ? AND user_id = ?";
        let Some(row) = query(&tx, sql, params![org_id, user_id]).await?.pop() else {
            return Ok(false);
        };
        if rows::opt_int(&row, 0)?.is_some() != suspended {
            let at = suspended.then(|| Utc::now().timestamp_millis());
            tx.execute(
                "UPDATE org_members SET suspended_at = ? WHERE org_id = ? AND user_id = ?",
                params![at, org_id, user_id],
            )
            .await
            .map_err(db_err)?;
            insert_audit(&tx, audit).await?;
            if suspended {
                revoke_user_tokens(&tx, user_id, Some(org_id), audit).await?;
            }
        }
        tx.commit().await?;
        Ok(true)
    }

    async fn scim_members(&self, org_id: &str, filter: &ScimMemberFilter) -> Result<Vec<ScimMember>> {
        let (condition, value) = match filter {
            ScimMemberFilter::All => ("", None),
            ScimMemberFilter::UserId(id) => (" AND m.user_id = ?", Some(id.clone())),
            ScimMemberFilter::ResourceId(id) => (" AND coalesce(s.id, m.user_id) = ?", Some(id.clone())),
            ScimMemberFilter::UserName(name) => {
                (" AND coalesce(s.user_name_key, u.email) = ?", Some(name.to_ascii_lowercase()))
            }
            ScimMemberFilter::ExternalId(id) => (" AND s.external_id = ?", Some(id.clone())),
            ScimMemberFilter::Email(email) => (" AND u.email = ?", Some(email.clone())),
        };
        let sql = format!(
            "SELECT {}, {}, {}, EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id = u.id) \
             FROM org_members m JOIN users u ON u.id = m.user_id \
             LEFT JOIN scim_users s ON s.org_id = m.org_id AND s.user_id = m.user_id \
             WHERE m.org_id = ?{condition} ORDER BY m.created_at, m.user_id",
            rows::MEMBERSHIP_COLS,
            rows::USER_COLS,
            rows::SCIM_USER_COLS
        );
        let mut params = params![org_id];
        params.extend(value.map(Value::from));
        self.read_all(&sql, params, rows::scim_member).await
    }

    async fn create_scim_member(&self, member: &NewScimMember, audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        let user = &member.user;
        if member.create_user {
            tx.execute(
                "INSERT INTO users (id, email, name, created_at, last_login_at, suspended_at) VALUES (?, ?, ?, ?, ?, ?)",
                params![
                    user.id.clone(),
                    user.email.clone(),
                    user.name.clone(),
                    user.created_at.timestamp_millis(),
                    user.last_login_at.map(|at| at.timestamp_millis()),
                    user.suspended_at.map(|at| at.timestamp_millis()),
                ],
            )
            .await
            .map_err(db_err)?;
        }
        let scim = &member.scim;
        let suspended_at = member.suspended.then(|| scim.created_at.timestamp_millis());
        tx.execute(
            "INSERT INTO org_members (org_id, user_id, role, created_at, suspended_at) VALUES (?, ?, ?, ?, ?)",
            params![
                scim.org_id.clone(),
                user.id.clone(),
                member.role.as_str(),
                scim.created_at.timestamp_millis(),
                suspended_at
            ],
        )
        .await
        .map_err(|e| match db_err(e) {
            Error::Conflict(_) => Error::conflict(format!("{} is already a member", user.email)),
            e => e,
        })?;
        insert_scim_user(&tx, scim).await?;
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn put_scim_user(&self, scim: &ScimUser, audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        let member = query(
            &tx,
            "SELECT 1 FROM org_members WHERE org_id = ? AND user_id = ?",
            params![scim.org_id.clone(), scim.user_id.clone()],
        )
        .await?;
        if member.is_empty() {
            return Err(Error::not_found(format!("member {}", scim.user_id)));
        }
        insert_scim_user(&tx, scim).await?;
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn scim_groups(&self, org_id: &str) -> Result<Vec<ScimGroup>> {
        self.read_all(
            "SELECT team_id, org_id, external_id, created_at, updated_at FROM scim_groups WHERE org_id = ?",
            params![org_id],
            rows::scim_group,
        )
        .await
    }

    async fn put_scim_group(&self, group: &ScimGroup, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "INSERT INTO scim_groups (team_id, org_id, external_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?) \
             ON CONFLICT (team_id) DO UPDATE SET external_id = excluded.external_id, updated_at = excluded.updated_at",
            params![
                group.team_id.clone(),
                group.org_id.clone(),
                group.external_id.clone(),
                group.created_at.timestamp_millis(),
                group.updated_at.timestamp_millis(),
            ],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn cloud_link(&self) -> Result<Option<CloudLink>> {
        let sql = format!("SELECT {} FROM cloud_link WHERE id = 1", rows::CLOUD_LINK_COLS);
        self.read_one(&sql, vec![], rows::cloud_link).await
    }

    async fn put_cloud_link(&self, link: &CloudLink, audit: &AuditRecord) -> Result<()> {
        self.audited(
            &format!(
                "INSERT OR REPLACE INTO cloud_link (id, {}) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows::CLOUD_LINK_COLS
            ),
            params![
                link.cloud_url.clone(),
                link.token_hash.clone(),
                link.public_url.clone(),
                link.tenant.clone(),
                link.issuer.clone(),
                link.client_id.clone(),
                link.client_secret.clone(),
                link.dashboard_origin.clone(),
                link.registered_at.timestamp_millis(),
                link.private_key.clone(),
            ],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn sealed_secrets(&self) -> Result<Vec<SealedSecret>> {
        let mut secrets = self
            .read_all("SELECT org_id, client_secret FROM sso_connections ORDER BY org_id", vec![], |row| {
                Ok(SealedSecret {
                    kind: SealedKind::SsoClientSecret,
                    id: rows::text(row, 0)?,
                    org_id: Some(rows::text(row, 0)?),
                    value: rows::blob(row, 1)?,
                })
            })
            .await?;
        secrets.extend(
            self.read_all(
                "SELECT id, org_id, upstream_password FROM registries WHERE upstream_password IS NOT NULL ORDER BY id",
                vec![],
                |row| {
                    Ok(SealedSecret {
                        kind: SealedKind::UpstreamPassword,
                        id: rows::text(row, 0)?,
                        org_id: Some(rows::text(row, 1)?),
                        value: rows::blob(row, 2)?,
                    })
                },
            )
            .await?,
        );
        secrets.extend(
            self.read_all("SELECT id, org_id, secret, previous_secret FROM webhooks ORDER BY id", vec![], |row| {
                let (id, org_id) = (rows::text(row, 0)?, rows::text(row, 1)?);
                let mut sealed = vec![SealedSecret {
                    kind: SealedKind::WebhookSecret,
                    id: id.clone(),
                    org_id: Some(org_id.clone()),
                    value: rows::blob(row, 2)?,
                }];
                if let Ok(Value::Blob(previous)) = row.get_value(3) {
                    sealed.push(SealedSecret {
                        kind: SealedKind::WebhookPreviousSecret,
                        id,
                        org_id: Some(org_id),
                        value: previous,
                    });
                }
                Ok(sealed)
            })
            .await?
            .into_iter()
            .flatten(),
        );
        if let Some(link) = self.cloud_link().await? {
            secrets.extend(link.sealed_secrets());
        }
        Ok(secrets)
    }

    async fn reseal_secret(&self, secret: &SealedSecret, value: &[u8], audit: &AuditRecord) -> Result<bool> {
        let sql = match secret.kind {
            SealedKind::SsoClientSecret => {
                "UPDATE sso_connections SET client_secret = ? WHERE org_id = ? AND client_secret = ?"
            }
            SealedKind::UpstreamPassword => {
                "UPDATE registries SET upstream_password = ? WHERE id = ? AND upstream_password = ?"
            }
            SealedKind::CloudClientSecret => {
                "UPDATE cloud_link SET client_secret = ? WHERE 'cloud_link' = ? AND client_secret = ?"
            }
            SealedKind::CloudPrivateKey => {
                "UPDATE cloud_link SET private_key = ? WHERE 'cloud_link' = ? AND private_key = ?"
            }
            SealedKind::WebhookSecret => "UPDATE webhooks SET secret = ? WHERE id = ? AND secret = ?",
            SealedKind::WebhookPreviousSecret => {
                "UPDATE webhooks SET previous_secret = ? WHERE id = ? AND previous_secret = ?"
            }
        };
        let changed =
            self.audited(sql, params![value.to_vec(), secret.id.clone(), secret.value.clone()], audit).await?;
        Ok(changed > 0)
    }

    async fn session_keys(&self) -> Result<Vec<SessionKey>> {
        self.read_all("SELECT id, secret, created_at, verify_until FROM session_keys", vec![], |row| {
            Ok(SessionKey {
                id: rows::text(row, 0)?,
                secret: rows::blob(row, 1)?,
                created_at: rows::ts(row, 2)?,
                verify_until: rows::opt_ts(row, 3)?,
            })
        })
        .await
    }

    async fn add_session_key(
        &self,
        key: &SessionKey,
        previous_until: DateTime<Utc>,
        audit: &AuditRecord,
    ) -> Result<()> {
        let tx = self.begin().await?;
        let now = Utc::now().timestamp_millis();
        tx.execute("DELETE FROM session_keys WHERE verify_until < ?", params![now]).await.map_err(db_err)?;
        tx.execute(
            "UPDATE session_keys SET verify_until = ? WHERE verify_until IS NULL",
            params![previous_until.timestamp_millis()],
        )
        .await
        .map_err(db_err)?;
        tx.execute(
            "INSERT INTO session_keys (id, secret, created_at, verify_until) VALUES (?, ?, ?, ?)",
            params![
                key.id.clone(),
                key.secret.clone(),
                key.created_at.timestamp_millis(),
                key.verify_until.map(|at| at.timestamp_millis())
            ],
        )
        .await
        .map_err(db_err)?;
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn release_lease(&self, name: &str, holder: &str) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM leases WHERE name = ? AND holder = ?", params![name, holder]).await.map_err(db_err)?;
        tx.commit().await
    }

    async fn create_webhook(&self, webhook: &Webhook, audit: &AuditRecord) -> Result<()> {
        let sql = format!("INSERT INTO webhooks ({}) VALUES ({})", rows::WEBHOOK_COLS, placeholders(16));
        self.audited(&sql, webhook_params(webhook), audit).await?;
        Ok(())
    }

    async fn webhook(&self, org_id: &str, id: &str) -> Result<Option<Webhook>> {
        let sql = format!("SELECT {} FROM webhooks WHERE org_id = ? AND id = ?", rows::WEBHOOK_COLS);
        self.read_one(&sql, params![org_id, id], rows::webhook).await
    }

    async fn list_webhooks(&self, org_id: &str) -> Result<Vec<Webhook>> {
        let sql = format!("SELECT {} FROM webhooks WHERE org_id = ? ORDER BY created_at, id", rows::WEBHOOK_COLS);
        self.read_all(&sql, params![org_id], rows::webhook).await
    }

    async fn update_webhook(&self, webhook: &Webhook, audit: &AuditRecord) -> Result<bool> {
        let enabled = i64::from(webhook.enabled);
        let changed = self
            .audited(
                "UPDATE webhooks SET url = ?, description = ?, events = ?, filter = ?, enabled = ?, disabled_reason = ?, \
                 secret = ?, previous_secret = ?, previous_secret_until = ?, updated_at = ?, \
                 failures = CASE WHEN enabled = 0 AND ? = 1 THEN 0 ELSE failures END, \
                 failing_since = CASE WHEN enabled = 0 AND ? = 1 THEN NULL ELSE failing_since END \
                 WHERE id = ?",
                params![
                    webhook.url.clone(),
                    webhook.description.clone(),
                    serde_json::json!(webhook.events).to_string(),
                    webhook.filter.clone(),
                    enabled,
                    webhook.disabled_reason.clone(),
                    webhook.secret.clone(),
                    webhook.previous_secret.clone(),
                    webhook.previous_secret_until.map(|at| at.timestamp_millis()),
                    webhook.updated_at.timestamp_millis(),
                    enabled,
                    enabled,
                    webhook.id.clone(),
                ],
                audit,
            )
            .await?;
        Ok(changed > 0)
    }

    async fn delete_webhook(&self, id: &str, audit: &AuditRecord) -> Result<bool> {
        Ok(self.audited("DELETE FROM webhooks WHERE id = ?", params![id], audit).await? > 0)
    }

    async fn enqueue_webhook_delivery(&self, delivery: &WebhookDelivery) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            &format!("INSERT INTO webhook_deliveries ({}) VALUES ({})", rows::DELIVERY_COLS, placeholders(11)),
            params![
                delivery.id.clone(),
                delivery.webhook_id.clone(),
                delivery.org_id.clone(),
                delivery.event_id.clone(),
                delivery.event_type.clone(),
                delivery.payload.clone(),
                delivery.state.as_str(),
                delivery.attempts,
                delivery.created_at.timestamp_millis(),
                delivery.retry_from.timestamp_millis(),
                delivery.next_attempt_at.timestamp_millis(),
            ],
        )
        .await
        .map_err(db_err)?;
        tx.commit().await
    }

    async fn webhook_delivery(&self, id: &str) -> Result<Option<WebhookDelivery>> {
        let sql = format!("SELECT {} FROM webhook_deliveries WHERE id = ?", rows::DELIVERY_COLS);
        self.read_one(&sql, params![id], rows::delivery).await
    }

    async fn claim_webhook_deliveries(
        &self,
        claim: &str,
        now: DateTime<Utc>,
        lease: TimeDelta,
        limit: usize,
    ) -> Result<Vec<WebhookDelivery>> {
        let now_ms = now.timestamp_millis();
        let due = "d.state = 'pending' AND d.next_attempt_at <= ? AND (d.claimed_until IS NULL OR d.claimed_until <= ?) \
                   AND (d.event_type = 'ping' OR d.webhook_id IN (SELECT id FROM webhooks WHERE enabled = 1))";
        // Look before taking the write lock, so an idle worker never takes it.
        let ids = self
            .read_all(
                &format!("SELECT d.id FROM webhook_deliveries d WHERE {due} ORDER BY d.next_attempt_at, d.id LIMIT ?"),
                params![now_ms, now_ms, limit as i64],
                |row| rows::text(row, 0),
            )
            .await?;
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        // The single writer cannot change between this re-check and the update.
        let tx = self.begin().await?;
        let mut params: Vec<Value> = ids.into_iter().map(Value::from).collect();
        params.extend(params![now_ms, now_ms]);
        let sql = format!(
            "SELECT {} FROM webhook_deliveries d WHERE d.id IN ({}) AND {due} ORDER BY d.next_attempt_at, d.id",
            rows::DELIVERY_COLS,
            placeholders(params.len() - 2)
        );
        let claimed = query(&tx, &sql, params).await?.iter().map(rows::delivery).collect::<Result<Vec<_>>>()?;
        if !claimed.is_empty() {
            let mut params = params![claim, (now + lease).timestamp_millis()];
            params.extend(claimed.iter().map(|d| Value::from(d.id.clone())));
            tx.execute(
                &format!(
                    "UPDATE webhook_deliveries SET claim = ?, claimed_until = ? WHERE id IN ({})",
                    placeholders(claimed.len())
                ),
                params,
            )
            .await
            .map_err(db_err)?;
        }
        tx.commit().await?;
        Ok(claimed)
    }

    async fn record_webhook_attempt(&self, outcome: &AttemptOutcome) -> Result<AttemptRecorded> {
        let attempt = &outcome.attempt;
        let at = attempt.at.timestamp_millis();
        let tx = self.begin().await?;
        let held = query(
            &tx,
            "SELECT 1 FROM webhook_deliveries WHERE id = ? AND claim = ?",
            params![attempt.delivery_id.clone(), outcome.claim.clone()],
        )
        .await?;
        if held.is_empty() {
            tx.commit().await?;
            return Ok(AttemptRecorded::default());
        }
        let state = match (attempt.success, outcome.retry_at) {
            (true, _) => DeliveryState::Succeeded,
            (false, Some(_)) => DeliveryState::Pending,
            (false, None) => DeliveryState::Failed,
        };
        tx.execute(
            "UPDATE webhook_deliveries SET state = ?, attempts = attempts + 1, \
             next_attempt_at = COALESCE(?, next_attempt_at), claim = NULL, claimed_until = NULL WHERE id = ?",
            params![
                state.as_str(),
                outcome.retry_at.filter(|_| !attempt.success).map(|at| at.timestamp_millis()),
                attempt.delivery_id.clone()
            ],
        )
        .await
        .map_err(db_err)?;
        tx.execute(
            &format!("INSERT INTO webhook_attempts ({}) VALUES ({})", rows::ATTEMPT_COLS, placeholders(11)),
            params![
                attempt.id.clone(),
                attempt.delivery_id.clone(),
                attempt.webhook_id.clone(),
                attempt.event_id.clone(),
                attempt.event_type.clone(),
                at,
                attempt.status,
                attempt.latency_ms,
                i64::from(attempt.success),
                attempt.error.clone(),
                attempt.response.clone(),
            ],
        )
        .await
        .map_err(db_err)?;
        let hook = attempt.webhook_id.clone();
        tx.execute(
            "DELETE FROM webhook_attempts WHERE webhook_id = ? AND id < \
             (SELECT id FROM webhook_attempts WHERE webhook_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?)",
            params![hook.clone(), hook.clone(), outcome.keep_attempts.max(1) - 1],
        )
        .await
        .map_err(db_err)?;
        tx.execute(
            "DELETE FROM webhook_deliveries WHERE webhook_id = ? AND state != 'pending' \
             AND NOT EXISTS (SELECT 1 FROM webhook_attempts a WHERE a.delivery_id = webhook_deliveries.id)",
            params![hook.clone()],
        )
        .await
        .map_err(db_err)?;
        let mut disabled = false;
        if attempt.success {
            tx.execute("UPDATE webhooks SET failures = 0, failing_since = NULL WHERE id = ?", params![hook])
                .await
                .map_err(db_err)?;
        } else {
            tx.execute(
                "UPDATE webhooks SET failures = failures + 1, failing_since = COALESCE(failing_since, ?) WHERE id = ?",
                params![at, hook.clone()],
            )
            .await
            .map_err(db_err)?;
            let streak =
                query(&tx, "SELECT enabled, failures, failing_since FROM webhooks WHERE id = ?", params![hook.clone()])
                    .await?
                    .into_iter()
                    .next()
                    .map(|row| Ok::<_, Error>((rows::int(&row, 0)? != 0, rows::int(&row, 1)?, rows::ts(&row, 2)?)))
                    .transpose()?;
            if let Some((true, failures, since)) = streak
                && failures >= outcome.disable_after_failures
                && since <= attempt.at - outcome.disable_after
            {
                tx.execute(
                    "UPDATE webhooks SET enabled = 0, disabled_reason = 'failing', updated_at = ? WHERE id = ?",
                    params![at, hook],
                )
                .await
                .map_err(db_err)?;
                let mut audit = outcome.disable_audit.clone();
                audit.details["failures"] = serde_json::json!(failures);
                audit.details["failing_since"] = serde_json::json!(since);
                insert_audit(&tx, &audit).await?;
                disabled = true;
            }
        }
        tx.commit().await?;
        Ok(AttemptRecorded { recorded: true, disabled })
    }

    async fn webhook_attempts(&self, webhook_id: &str, limit: usize) -> Result<Vec<WebhookAttempt>> {
        let sql = format!(
            "SELECT {} FROM webhook_attempts WHERE webhook_id = ? ORDER BY id DESC LIMIT ?",
            rows::ATTEMPT_COLS
        );
        self.read_all(&sql, params![webhook_id, limit as i64], rows::attempt).await
    }

    async fn redeliver_webhook(&self, delivery_id: &str, audit: &AuditRecord) -> Result<bool> {
        let now = Utc::now().timestamp_millis();
        let changed = self
            .audited(
                "UPDATE webhook_deliveries SET state = 'pending', retry_from = ?, next_attempt_at = ?, claim = NULL, \
                 claimed_until = NULL WHERE id = ?",
                params![now, now, delivery_id],
                audit,
            )
            .await?;
        Ok(changed > 0)
    }

    async fn instance_admins(&self) -> Result<Vec<InstanceAdmin>> {
        let sql = format!(
            "SELECT {}, a.granted_at, a.granted_by FROM instance_admins a JOIN users u ON u.id = a.user_id \
             ORDER BY u.email, u.id",
            rows::USER_COLS
        );
        self.read_all(&sql, params![], rows::instance_admin).await
    }

    async fn is_instance_admin(&self, user_id: &str) -> Result<bool> {
        let found = self
            .read_one("SELECT 1 FROM instance_admins WHERE user_id = ?", params![user_id], |row| rows::int(row, 0))
            .await?;
        Ok(found.is_some())
    }

    async fn grant_instance_admin(&self, user_id: &str, granted_by: Option<&str>, audit: &AuditRecord) -> Result<bool> {
        if self.user(user_id).await?.is_none() {
            return Err(Error::NotFound(format!("user {user_id}")));
        }
        let changed = self
            .audited(
                "INSERT INTO instance_admins (user_id, granted_at, granted_by) VALUES (?, ?, ?) ON CONFLICT DO NOTHING",
                params![user_id, Utc::now().timestamp_millis(), granted_by.map(str::to_owned)],
                audit,
            )
            .await?;
        Ok(changed > 0)
    }

    async fn revoke_instance_admin(&self, user_id: &str, audit: &AuditRecord) -> Result<bool> {
        Ok(self.audited("DELETE FROM instance_admins WHERE user_id = ?", params![user_id], audit).await? > 0)
    }

    async fn revoke_instance_admin_unless_last(&self, user_id: &str, audit: &AuditRecord) -> Result<AdminRevoke> {
        // One statement in one write transaction: Turso serializes writers.
        let revoked = self
            .audited(
                "DELETE FROM instance_admins WHERE user_id = ? AND (SELECT count(*) FROM instance_admins) > 1",
                params![user_id],
                audit,
            )
            .await?;
        Ok(match (revoked > 0, self.is_instance_admin(user_id).await?) {
            (true, _) => AdminRevoke::Revoked,
            (false, true) => AdminRevoke::Last,
            (false, false) => AdminRevoke::NotAdmin,
        })
    }

    async fn org_security(&self, org_id: &str) -> Result<Option<OrgSecurity>> {
        let sql = format!("SELECT {} FROM org_security WHERE org_id = ?", rows::ORG_SECURITY_COLS);
        self.read_one(&sql, params![org_id], rows::org_security).await
    }

    async fn put_org_security(&self, security: &OrgSecurity, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "INSERT INTO org_security (org_id, require_two_factor, allowed_methods, updated_at, updated_by) \
             VALUES (?, ?, ?, ?, ?) ON CONFLICT (org_id) DO UPDATE SET require_two_factor = excluded.require_two_factor, \
             allowed_methods = excluded.allowed_methods, updated_at = excluded.updated_at, updated_by = excluded.updated_by",
            params![
                security.org_id.clone(),
                i64::from(security.require_two_factor),
                security.allowed_methods.as_ref().map(|m| serde_json::json!(m).to_string()),
                security.updated_at.timestamp_millis(),
                security.updated_by.clone(),
            ],
            audit,
        )
        .await?;
        Ok(())
    }

    async fn user_tokens(&self, user_id: &str) -> Result<Vec<Token>> {
        let sql = format!("SELECT {} FROM tokens WHERE user_id = ? ORDER BY created_at, id", rows::TOKEN_COLS);
        let tokens = self.read_all(&sql, params![user_id], rows::token).await?;
        Ok(tokens.into_iter().map(|(token, _)| token).collect())
    }

    async fn audit_export_cursors(&self, sink: &str) -> Result<Vec<AuditExportCursor>> {
        self.read_all(
            "SELECT sink, chain, seq, hash, updated_at FROM audit_export_cursors WHERE sink = ? ORDER BY chain",
            params![sink],
            rows::audit_export_cursor,
        )
        .await
    }

    async fn advance_audit_export_cursor(&self, from: Option<i64>, to: &AuditExportCursor) -> Result<bool> {
        let tx = self.begin().await?;
        let (sink, chain, seq, hash, at) =
            (to.sink.clone(), to.chain.clone(), to.seq, to.hash.clone(), to.updated_at.timestamp_millis());
        let changed = match from {
            None => tx.execute(
                "INSERT INTO audit_export_cursors (sink, chain, seq, hash, updated_at) VALUES (?, ?, ?, ?, ?) \
                 ON CONFLICT DO NOTHING",
                params![sink, chain, seq, hash, at],
            ),
            Some(from) => tx.execute(
                "UPDATE audit_export_cursors SET seq = ?, hash = ?, updated_at = ? WHERE sink = ? AND chain = ? AND seq = ?",
                params![seq, hash, at, sink, chain, from],
            ),
        }
        .await
        .map_err(db_err)?;
        tx.commit().await?;
        Ok(changed > 0)
    }
}
