use std::{
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

use async_trait::async_trait;
use std::collections::HashMap;

use chrono::{DateTime, TimeDelta, Utc};
use gantry_core::{
    Digest, Error, Result,
    audit::{AuditEvent, AuditQuery, AuditRecord, GENESIS_HASH, chain_hash},
    auth::Token,
    gc::{BlobCandidate, GcRun, RetentionPolicy, RetentionVersion},
    identity::{
        Membership, Role, SsoCode, SsoConnection, SsoState, Team, TeamMember, TeamSource, TrustPolicy, User,
        UserIdentity,
    },
    meta::MetaStore,
    model::{BlobLink, Org, Package, Publish, Published, RefKind, Registry, Tag, Upload, Version, new_id},
};
use tokio::sync::{Mutex, MutexGuard};
use turso::{Connection, Row, Value};

use crate::rows::{self, db_err};

macro_rules! params {
    ($($value:expr),* $(,)?) => {
        vec![$(Value::from($value)),*]
    };
}

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_identity.sql")),
    (3, include_str!("../migrations/0003_gc.sql")),
];
const READERS: usize = 4;

pub struct TursoMeta {
    _db: turso::Database,
    writer: Mutex<Connection>,
    readers: Vec<Mutex<Connection>>,
    next_reader: AtomicUsize,
}

async fn query(conn: &Connection, sql: &str, params: Vec<Value>) -> Result<Vec<Row>> {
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
}

impl WriteTx<'_> {
    async fn commit(self) -> Result<()> {
        self.conn.execute("COMMIT", ()).await.map_err(db_err)?;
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
    conn.execute("INSERT INTO audit_events (id, at, chain, org_id, actor, action, target, details, ip, user_agent, prev_hash, hash) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            id,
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
        ]).await.map_err(db_err)?;
    Ok(())
}

async fn package_for_write(conn: &Connection, registry_id: &str, name: &str) -> Result<Package> {
    let at = Utc::now().timestamp_millis();
    conn.execute(
        "INSERT INTO packages (id, registry_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT (registry_id, name) DO UPDATE SET updated_at = excluded.updated_at",
        params![new_id(), registry_id, name, at, at],
    )
    .await
    .map_err(db_err)?;
    let sql = format!("SELECT {} FROM packages WHERE registry_id = ? AND name = ?", rows::PACKAGE_COLS);
    let row = query(conn, &sql, params![registry_id, name])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| Error::internal("package vanished"))?;
    rows::package(&row)
}

async fn version_in(conn: &Connection, package_id: &str, version: &str) -> Result<Option<Version>> {
    let sql = format!("SELECT {} FROM versions v WHERE v.package_id = ? AND v.version = ?", rows::VERSION_COLS);
    query(conn, &sql, params![package_id, version]).await?.into_iter().next().map(|r| rows::version(&r)).transpose()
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

/// Whether any version, in any registry, has `digest` as its digest or a ref.
async fn version_references(conn: &Connection, digest: &str) -> Result<bool> {
    let rows = query(
        conn,
        "SELECT 1 WHERE EXISTS (SELECT 1 FROM versions WHERE digest = ?) \
         OR EXISTS (SELECT 1 FROM version_refs WHERE digest = ?)",
        params![digest, digest],
    )
    .await?;
    Ok(!rows.is_empty())
}

impl TursoMeta {
    pub async fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| Error::Database(format!("creating {parent:?}: {e}")))?;
        }
        let db = turso::Builder::new_local(path.to_str().ok_or_else(|| Error::invalid("database path is not UTF-8"))?)
            .build()
            .await
            .map_err(db_err)?;
        let connect = || -> Result<Connection> { db.connect().map_err(db_err) };
        let writer = connect()?;
        writer.execute("PRAGMA foreign_keys = ON", ()).await.map_err(db_err)?;
        let mut readers = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            let reader = connect()?;
            reader.execute("PRAGMA foreign_keys = ON", ()).await.map_err(db_err)?;
            readers.push(Mutex::new(reader));
        }
        let meta = Self { _db: db, writer: Mutex::new(writer), readers, next_reader: AtomicUsize::new(0) };
        meta.migrate().await?;
        Ok(meta)
    }

    async fn migrate(&self) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)",
            (),
        )
        .await
        .map_err(db_err)?;
        let applied = match query(&tx, "SELECT max(version) FROM schema_migrations", vec![]).await?.into_iter().next() {
            Some(row) => rows::opt_int(&row, 0)?.unwrap_or(0),
            None => 0,
        };
        for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > applied) {
            tx.execute_batch(sql).await.map_err(db_err)?;
            tx.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                params![*version, Utc::now().timestamp_millis()],
            )
            .await
            .map_err(db_err)?;
            tracing::info!(version, "applied metadata migration");
        }
        tx.commit().await
    }

    async fn begin(&self) -> Result<WriteTx<'_>> {
        let conn = self.writer.lock().await;
        if !conn.is_autocommit().map_err(db_err)? {
            conn.execute("ROLLBACK", ()).await.map_err(db_err)?;
        }
        conn.execute("BEGIN IMMEDIATE", ()).await.map_err(db_err)?;
        Ok(WriteTx { conn })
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
        self.audited(
            "INSERT INTO registries (id, org_id, slug, format, visibility, description, created_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                registry.id.clone(),
                registry.org_id.clone(),
                registry.slug.clone(),
                registry.format.as_str(),
                registry.visibility.as_str(),
                registry.description.clone(),
                registry.created_at.timestamp_millis(),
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
                "SELECT {} FROM packages WHERE registry_id = ? AND replace(lower(name), '-', '_') = replace(lower(?), '-', '_')",
                rows::PACKAGE_COLS
            ),
            params![registry_id, name],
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

    async fn delete_package(&self, package_id: &str, audit: &AuditRecord) -> Result<()> {
        self.audited("DELETE FROM packages WHERE id = ?", params![package_id], audit).await?;
        Ok(())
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
        self.audited("DELETE FROM versions WHERE id = ?", params![version_id], audit).await?;
        Ok(())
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
        let mut sql = format!("SELECT {} FROM audit_events WHERE chain = ?", rows::AUDIT_COLS);
        let mut params = params![query.org_id.as_deref().unwrap_or("")];
        if let Some(before) = query.before {
            sql.push_str(" AND seq < ?");
            params.push(Value::from(before));
        }
        if let Some(after) = query.after {
            sql.push_str(" AND seq > ?");
            params.push(Value::from(after));
        }
        if let Some(action) = &query.action {
            sql.push_str(" AND action = ?");
            params.push(Value::from(action.clone()));
        }
        sql.push_str(if query.ascending { " ORDER BY seq ASC LIMIT ?" } else { " ORDER BY seq DESC LIMIT ?" });
        params.push(Value::from(query.limit as i64));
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
        let changed = tx
            .execute("DELETE FROM org_members WHERE org_id = ? AND user_id = ?", params![org_id, user_id])
            .await
            .map_err(db_err)?;
        if changed > 0 {
            insert_audit(&tx, audit).await?;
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
        self.audited(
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
            audit,
        )
        .await?;
        Ok(())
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
            &format!("INSERT INTO sso_states ({}) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows::SSO_STATE_COLS),
            params![
                state.id.clone(),
                state.org_id.clone(),
                state.nonce.clone(),
                state.idp_verifier.clone(),
                state.redirect_uri.clone(),
                state.client_state.clone(),
                state.code_challenge.clone(),
                state.expires_at.timestamp_millis(),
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
            &format!("INSERT INTO sso_codes ({}) VALUES (?, ?, ?, ?, ?)", rows::SSO_CODE_COLS),
            params![
                code.id.clone(),
                code.org_id.clone(),
                code.user_id.clone(),
                code.code_challenge.clone(),
                code.expires_at.timestamp_millis(),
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
              AND NOT EXISTS (SELECT 1 FROM version_refs r WHERE r.digest = b.digest))) \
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

    async fn release_lease(&self, name: &str, holder: &str) -> Result<()> {
        let tx = self.begin().await?;
        tx.execute("DELETE FROM leases WHERE name = ? AND holder = ?", params![name, holder]).await.map_err(db_err)?;
        tx.commit().await
    }
}

#[cfg(test)]
mod tests {
    use gantry_core::{
        audit::{Actor, verify_events},
        model::{RefKind, RegistryFormat, VersionRef, Visibility},
    };
    use serde_json::json;

    use super::*;

    fn audit(org_id: Option<&str>, action: &str) -> AuditRecord {
        AuditRecord {
            org_id: org_id.map(str::to_owned),
            actor: Actor::system(),
            action: action.to_owned(),
            target: "t".to_owned(),
            details: json!({ "k": [1, 2] }),
            ip: None,
            user_agent: None,
        }
    }

    async fn setup() -> (tempfile::TempDir, TursoMeta, Org, Registry) {
        let dir = tempfile::tempdir().unwrap();
        let meta = TursoMeta::open(dir.path().join("meta.db")).await.unwrap();
        let org = Org { id: new_id(), slug: "acme".into(), name: "Acme".into(), created_at: Utc::now() };
        meta.create_org(&org, &audit(None, "org.create")).await.unwrap();
        let registry = Registry {
            id: new_id(),
            org_id: org.id.clone(),
            slug: "containers".into(),
            format: RegistryFormat::Oci,
            visibility: Visibility::Private,
            description: None,
            created_at: Utc::now(),
        };
        meta.create_registry(&registry, &audit(Some(&org.id), "registry.create")).await.unwrap();
        (dir, meta, org, registry)
    }

    fn publish(registry: &Registry, version: &str, digest: &Digest, tags: &[&str]) -> Publish {
        Publish {
            registry_id: registry.id.clone(),
            package_name: "app".into(),
            version: version.into(),
            digest: Some(digest.clone()),
            size: 10,
            metadata: json!({ "mediaType": "x" }),
            refs: vec![VersionRef { kind: RefKind::Blob, digest: Digest::sha256(b"layer") }],
            tags: tags.iter().map(|t| t.to_string()).collect(),
            created_by: None,
        }
    }

    #[tokio::test]
    async fn publish_tags_and_cascades() {
        let (_dir, meta, org, registry) = setup().await;
        let d1 = Digest::sha256(b"m1");
        let first = meta
            .publish(&publish(&registry, d1.as_str(), &d1, &["latest"]), &audit(Some(&org.id), "version.publish"))
            .await
            .unwrap();
        assert!(first.created);
        let again = meta
            .publish(&publish(&registry, d1.as_str(), &d1, &["v1"]), &audit(Some(&org.id), "version.publish"))
            .await
            .unwrap();
        assert!(!again.created);
        assert_eq!(again.version.id, first.version.id);
        let tags = meta.list_tags(&first.package.id, None, 10).await.unwrap();
        assert_eq!(tags.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["latest", "v1"]);

        let conflict = meta
            .publish(&publish(&registry, d1.as_str(), &Digest::sha256(b"other"), &[]), &audit(Some(&org.id), "x"))
            .await;
        assert!(matches!(conflict, Err(Error::Conflict(_))));

        meta.delete_version(&first.version.id, &audit(Some(&org.id), "version.delete")).await.unwrap();
        assert!(meta.list_tags(&first.package.id, None, 10).await.unwrap().is_empty());

        let events = meta
            .list_audit(&AuditQuery { org_id: Some(org.id.clone()), limit: 100, ascending: true, ..Default::default() })
            .await
            .unwrap();
        assert_eq!(
            events.iter().map(|e| e.action.as_str()).collect::<Vec<_>>(),
            ["registry.create", "version.publish", "version.publish", "version.delete"]
        );
        assert!(verify_events(&events, GENESIS_HASH.to_owned()).is_ok());
    }

    #[tokio::test]
    async fn folded_package_names() {
        let (_dir, meta, org, registry) = setup().await;
        let mut crate_publish = publish(&registry, "1.0.0", &Digest::sha256(b"c"), &[]);
        crate_publish.package_name = "Serde_Json-Ext".into();
        meta.publish(&crate_publish, &audit(Some(&org.id), "version.publish")).await.unwrap();
        for name in ["serde-json-ext", "SERDE_JSON_EXT", "Serde_Json-Ext"] {
            let found = meta.package_by_folded_name(&registry.id, name).await.unwrap().unwrap();
            assert_eq!(found.name, "Serde_Json-Ext");
        }
        assert!(meta.package_by_folded_name(&registry.id, "serde-json").await.unwrap().is_none());
        assert!(meta.package_by_folded_name(&registry.id, "serde%json%ext").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn referrers_and_blobs() {
        let (_dir, meta, org, registry) = setup().await;
        let subject = Digest::sha256(b"image");
        let mut sig = publish(&registry, Digest::sha256(b"sig").as_str(), &Digest::sha256(b"sig"), &[]);
        sig.refs.push(VersionRef { kind: RefKind::Subject, digest: subject.clone() });
        let published = meta.publish(&sig, &audit(Some(&org.id), "version.publish")).await.unwrap();
        assert_eq!(meta.referrers(&published.package.id, &subject).await.unwrap().len(), 1);

        let layer = BlobLink { digest: Digest::sha256(b"layer"), size: 5, media_type: None };
        let package = meta.link_blob(&registry.id, "app", &layer).await.unwrap();
        assert_eq!(package.id, published.package.id);
        assert!(meta.package_blob(&package.id, &layer.digest).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn version_metadata_updates() {
        let (_dir, meta, org, registry) = setup().await;
        let digest = Digest::sha256(b"tarball");
        let published = meta
            .publish(&publish(&registry, "1.0.0", &digest, &[]), &audit(Some(&org.id), "version.publish"))
            .await
            .unwrap();
        let deprecated = json!({ "mediaType": "x", "deprecated": "use 2.x" });
        meta.set_version_metadata(&published.version.id, &deprecated, &audit(Some(&org.id), "version.deprecate"))
            .await
            .unwrap();
        let version = meta.version(&published.package.id, "1.0.0").await.unwrap().unwrap();
        assert_eq!(version.metadata, deprecated);
        assert_eq!(version.digest, Some(digest));
        let missing = meta.set_version_metadata("nope", &deprecated, &audit(Some(&org.id), "version.deprecate")).await;
        assert!(matches!(missing, Err(Error::NotFound(_))));
    }

    #[tokio::test]
    async fn secrets_are_stable() {
        let (_dir, meta, _, _) = setup().await;
        let first = meta.secret("k", vec![1, 2, 3]).await.unwrap();
        let second = meta.secret("k", vec![9]).await.unwrap();
        assert_eq!(first, vec![1, 2, 3]);
        assert_eq!(second, first);
    }

    #[tokio::test]
    async fn users_memberships_and_teams() {
        let (_dir, meta, org, _) = setup().await;
        let now = Utc::now();
        let user = User {
            id: new_id(),
            email: "ada@acme.dev".into(),
            name: Some("Ada".into()),
            created_at: now,
            last_login_at: Some(now),
        };
        let identity = UserIdentity {
            issuer: "https://idp".into(),
            subject: "sub-1".into(),
            user_id: user.id.clone(),
            created_at: now,
        };
        meta.create_user(&user, &identity, &audit(Some(&org.id), "user.create")).await.unwrap();
        assert_eq!(meta.user_by_identity("https://idp", "sub-1").await.unwrap().unwrap().id, user.id);
        assert!(meta.user_by_identity("https://other", "sub-1").await.unwrap().is_none());

        meta.set_membership(&org.id, &user.id, Role::Member, &audit(Some(&org.id), "member.add")).await.unwrap();
        meta.set_membership(&org.id, &user.id, Role::Admin, &audit(Some(&org.id), "member.update")).await.unwrap();
        assert_eq!(meta.membership(&org.id, &user.id).await.unwrap().unwrap().role, Role::Admin);
        assert_eq!(meta.list_members(&org.id).await.unwrap()[0].1.email, "ada@acme.dev");

        let team = Team {
            id: new_id(),
            org_id: org.id.clone(),
            slug: "platform".into(),
            name: "Platform".into(),
            idp_group: Some("eng".into()),
            grants: vec![gantry_core::auth::Grant {
                registries: "*".into(),
                packages: "*".into(),
                actions: vec![gantry_core::auth::Action::Read],
            }],
            created_at: now,
            updated_at: now,
        };
        meta.create_team(&team, &audit(Some(&org.id), "team.create")).await.unwrap();
        meta.add_team_member(&team.id, &user.id, TeamSource::Idp, &audit(Some(&org.id), "team.member.add"))
            .await
            .unwrap();
        let teams = meta.user_teams(&org.id, &user.id).await.unwrap();
        assert_eq!((teams[0].0.slug.as_str(), teams[0].1), ("platform", TeamSource::Idp));
        assert_eq!(meta.team_members(&team.id).await.unwrap()[0].user.id, user.id);

        assert!(meta.remove_membership(&org.id, &user.id, &audit(Some(&org.id), "member.remove")).await.unwrap());
        assert!(meta.membership(&org.id, &user.id).await.unwrap().is_none());
        assert!(meta.user_teams(&org.id, &user.id).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn sso_states_and_codes_are_single_use() {
        let (_dir, meta, org, _) = setup().await;
        let state = SsoState {
            id: "s1".into(),
            org_id: org.id.clone(),
            nonce: "n".into(),
            idp_verifier: "v".into(),
            redirect_uri: "http://localhost:3000/cb".into(),
            client_state: "cs".into(),
            code_challenge: "cc".into(),
            expires_at: Utc::now() + chrono::Duration::minutes(5),
        };
        meta.create_sso_state(&state).await.unwrap();
        assert_eq!(meta.take_sso_state("s1").await.unwrap().unwrap().nonce, "n");
        assert!(meta.take_sso_state("s1").await.unwrap().is_none());

        let expired = SsoState { id: "s2".into(), expires_at: Utc::now() - chrono::Duration::seconds(1), ..state };
        meta.create_sso_state(&expired).await.unwrap();
        assert!(meta.take_sso_state("s2").await.unwrap().is_none());
    }

    fn link(digest: &Digest) -> BlobLink {
        BlobLink { digest: digest.clone(), size: 7, media_type: None }
    }

    fn far_future() -> DateTime<Utc> {
        Utc::now() + TimeDelta::hours(1)
    }

    #[tokio::test]
    async fn blob_claims_follow_references_and_grace() {
        let (_dir, meta, org, registry) = setup().await;
        let layer = Digest::sha256(b"layer");
        let package = meta.link_blob(&registry.id, "app", &link(&layer)).await.unwrap();
        let candidates = |cutoff| {
            let meta = &meta;
            async move {
                meta.unreferenced_blobs(cutoff, None, 10)
                    .await
                    .unwrap()
                    .into_iter()
                    .map(|c| c.digest)
                    .collect::<Vec<_>>()
            }
        };
        // Within the grace period nothing is a candidate, and a claim refuses.
        let past = Utc::now() - TimeDelta::hours(1);
        assert!(candidates(past).await.is_empty());
        assert!(!meta.claim_blob(&layer, 7, past).await.unwrap());

        // A version referencing the blob keeps it, whatever the cutoff.
        let m = Digest::sha256(b"m");
        let published = meta
            .publish(&publish(&registry, m.as_str(), &m, &[]), &audit(Some(&org.id), "version.publish"))
            .await
            .unwrap();
        assert!(candidates(far_future()).await.is_empty());
        assert!(!meta.claim_blob(&layer, 7, far_future()).await.unwrap());

        // Once the version is gone the stale link no longer protects it.
        meta.delete_version(&published.version.id, &audit(Some(&org.id), "version.delete")).await.unwrap();
        assert_eq!(candidates(far_future()).await, std::slice::from_ref(&layer));
        assert!(meta.claim_blob(&layer, 7, far_future()).await.unwrap());
        assert!(meta.package_blob(&package.id, &layer).await.unwrap().is_none());
        assert!(meta.unreferenced_blobs(far_future(), None, 10).await.unwrap()[0].claimed);

        // While claimed, linking and publishing it fail and change nothing.
        assert!(matches!(meta.link_blob(&registry.id, "app", &link(&layer)).await, Err(Error::Conflict(_))));
        let again =
            meta.publish(&publish(&registry, "v2", &Digest::sha256(b"m2"), &[]), &audit(Some(&org.id), "x")).await;
        assert!(matches!(again, Err(Error::Conflict(_))));
        assert!(meta.version(&package.id, "v2").await.unwrap().is_none());
        // A claim is never undone; it only completes.
        assert!(meta.claim_blob(&layer, 7, past).await.unwrap());

        meta.delete_claimed_blob(&layer).await.unwrap();
        assert_eq!(meta.missing_blobs(std::slice::from_ref(&layer)).await.unwrap(), std::slice::from_ref(&layer));
        meta.link_blob(&registry.id, "app", &link(&layer)).await.unwrap();
        assert!(meta.missing_blobs(std::slice::from_ref(&layer)).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn orphan_claims_and_touched_links() {
        let (_dir, meta, org, registry) = setup().await;
        let orphan = Digest::sha256(b"orphan");
        assert!(meta.claim_blob(&orphan, 5, far_future()).await.unwrap());
        assert!(meta.missing_blobs(std::slice::from_ref(&orphan)).await.unwrap().is_empty());
        assert!(matches!(meta.link_blob(&registry.id, "app", &link(&orphan)).await, Err(Error::Conflict(_))));
        meta.delete_claimed_blob(&orphan).await.unwrap();
        assert_eq!(meta.missing_blobs(std::slice::from_ref(&orphan)).await.unwrap(), [orphan]);

        // An object without a row that a version refers to is not an orphan.
        let subject = Digest::sha256(b"subject");
        let mut referrer = publish(&registry, "sig", &Digest::sha256(b"sig"), &[]);
        referrer.refs = vec![VersionRef { kind: RefKind::Subject, digest: subject.clone() }];
        meta.publish(&referrer, &audit(Some(&org.id), "version.publish")).await.unwrap();
        assert!(!meta.claim_blob(&subject, 5, far_future()).await.unwrap());

        // Touching returns what the package links and restarts the grace period.
        let layer = Digest::sha256(b"layer");
        let package = meta.link_blob(&registry.id, "app", &link(&layer)).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let before_touch = Utc::now();
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let linked = meta.touch_blob_links(&package.id, &[layer.clone(), Digest::sha256(b"nope")]).await.unwrap();
        assert_eq!(linked, std::slice::from_ref(&layer));
        assert!(!meta.claim_blob(&layer, 7, before_touch).await.unwrap());
    }

    #[tokio::test]
    async fn conditional_version_deletes() {
        let (_dir, meta, org, registry) = setup().await;
        let child = Digest::sha256(b"child");
        let index = Digest::sha256(b"index");
        let a = audit(Some(&org.id), "version.publish");
        let missing = Publish {
            refs: vec![VersionRef { kind: RefKind::Manifest, digest: child.clone() }],
            ..publish(&registry, index.as_str(), &index, &["v1"])
        };
        assert!(matches!(meta.publish(&missing, &a).await, Err(Error::Conflict(_))));
        let child_version = meta.publish(&publish(&registry, child.as_str(), &child, &[]), &a).await.unwrap().version;
        let index_version = meta.publish(&missing, &a).await.unwrap();
        let package = index_version.package.id.clone();

        let versions = meta.retention_versions(&package).await.unwrap();
        let listed = versions.iter().find(|v| v.version.id == index_version.version.id).unwrap();
        assert_eq!(listed.tags, ["v1"]);
        assert!(listed.refs.iter().any(|r| r.kind == RefKind::Manifest && r.digest == child));

        let delete = audit(Some(&org.id), "version.delete");
        assert!(!meta.delete_version_if_unreferenced(&child_version.id, &delete).await.unwrap());
        assert!(!meta.delete_version_if_unreferenced(&index_version.version.id, &delete).await.unwrap());
        meta.delete_tag(&package, "v1", &audit(Some(&org.id), "tag.delete")).await.unwrap();
        assert!(meta.delete_version_if_unreferenced(&index_version.version.id, &delete).await.unwrap());
        assert!(meta.delete_version_if_unreferenced(&child_version.id, &delete).await.unwrap());
        assert!(!meta.delete_version_if_unreferenced(&child_version.id, &delete).await.unwrap());
        let events = meta
            .list_audit(&AuditQuery {
                org_id: Some(org.id.clone()),
                action: Some("version.delete".into()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(events.len(), 2);
    }

    #[tokio::test]
    async fn leases_runs_and_policies() {
        let (_dir, meta, org, registry) = setup().await;
        let ttl = TimeDelta::minutes(5);
        assert!(meta.acquire_lease("gc", "a", ttl).await.unwrap());
        assert!(!meta.acquire_lease("gc", "b", ttl).await.unwrap());
        assert!(meta.acquire_lease("gc", "a", ttl).await.unwrap());
        meta.release_lease("gc", "b").await.unwrap();
        assert!(!meta.acquire_lease("gc", "b", ttl).await.unwrap());
        meta.release_lease("gc", "a").await.unwrap();
        assert!(meta.acquire_lease("gc", "b", -TimeDelta::seconds(1)).await.unwrap());
        assert!(meta.acquire_lease("gc", "c", ttl).await.unwrap(), "an expired lease is free");

        assert!(meta.retention_policy(&registry.id).await.unwrap().is_none());
        let policy: RetentionPolicy = serde_json::from_value(json!({ "keep_latest": 2, "packages": "app*" })).unwrap();
        meta.put_retention_policy(&registry.id, &policy, &audit(Some(&org.id), "retention.update")).await.unwrap();
        assert_eq!(meta.retention_policy(&registry.id).await.unwrap(), Some(policy));

        let mut run = GcRun {
            id: new_id(),
            kind: gantry_core::gc::GcKind::Full,
            org_id: None,
            registry_id: None,
            trigger: gantry_core::gc::GcTrigger::Api,
            requested_by: Some("tok".into()),
            dry_run: false,
            status: gantry_core::gc::GcStatus::Running,
            started_at: DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap(),
            finished_at: None,
            stats: Default::default(),
            errors: Vec::new(),
        };
        meta.put_gc_run(&run).await.unwrap();
        run.status = gantry_core::gc::GcStatus::Failed;
        run.stats.blobs_deleted = 3;
        run.errors.push("blobs: boom".into());
        run.finished_at = Some(run.started_at);
        meta.put_gc_run(&run).await.unwrap();
        let second = GcRun { id: new_id(), ..run.clone() };
        meta.put_gc_run(&second).await.unwrap();
        let runs = meta.list_gc_runs(None, 10).await.unwrap();
        assert_eq!(runs, [second.clone(), run.clone()]);
        assert_eq!(meta.list_gc_runs(Some(&second.id), 10).await.unwrap(), [run]);
    }
}
