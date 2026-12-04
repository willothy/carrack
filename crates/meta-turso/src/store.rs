use std::{
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gantry_core::{
    Digest, Error, Result,
    audit::{AuditEvent, AuditQuery, AuditRecord, GENESIS_HASH, chain_hash, chain_key},
    auth::Token,
    meta::MetaStore,
    model::{BlobLink, Org, Package, Publish, Published, Registry, Tag, Upload, Version, new_id},
};
use tokio::sync::{Mutex, MutexGuard};
use turso::{Connection, Row, Value};

use crate::rows::{self, db_err, millis, now};

macro_rules! params {
    ($($value:expr),* $(,)?) => {
        vec![$(Value::from($value)),*]
    };
}

const MIGRATIONS: &[(i64, &str)] = &[(1, include_str!("../migrations/0001_init.sql"))];
const READERS: usize = 4;

pub struct TursoMeta {
    path: PathBuf,
    _db: turso::Database,
    writer: Mutex<Connection>,
    readers: Vec<Mutex<Connection>>,
    next_reader: AtomicUsize,
    generation: AtomicU64,
}

async fn all(conn: &Connection, sql: &str, params: Vec<Value>) -> Result<Vec<Row>> {
    let mut rows = conn.query(sql, params).await.map_err(db_err)?;
    let mut out = Vec::new();
    while let Some(row) = rows.next().await.map_err(db_err)? {
        out.push(row);
    }
    Ok(out)
}

async fn one(conn: &Connection, sql: &str, params: Vec<Value>) -> Result<Option<Row>> {
    Ok(all(conn, sql, params).await?.into_iter().next())
}

async fn exec(conn: &Connection, sql: &str, params: Vec<Value>) -> Result<u64> {
    conn.execute(sql, params).await.map_err(db_err)
}

fn to_json(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value).expect("value serializes to JSON")
}

/// Exclusive access to the write connection inside `BEGIN IMMEDIATE`. A
/// transaction dropped without `commit` is rolled back by the next `begin`.
struct WriteTx<'a> {
    conn: MutexGuard<'a, Connection>,
    generation: &'a AtomicU64,
}

impl WriteTx<'_> {
    async fn commit(self) -> Result<()> {
        exec(&self.conn, "COMMIT", vec![]).await?;
        self.generation.fetch_add(1, Ordering::Release);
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
    let chain = chain_key(record.org_id.as_deref());
    let prev =
        match one(conn, "SELECT hash FROM audit_events WHERE chain = ? ORDER BY seq DESC LIMIT 1", params![chain])
            .await?
        {
            Some(row) => rows::text(&row, 0)?,
            None => GENESIS_HASH.to_owned(),
        };
    let id = new_id();
    let at = now();
    let hash = chain_hash(&prev, &id, at, record);
    exec(
        conn,
        "INSERT INTO audit_events (id, at, chain, org_id, actor, action, target, details, ip, user_agent, prev_hash, hash) \
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![
            id,
            millis(at),
            chain,
            record.org_id.clone(),
            to_json(&record.actor),
            record.action.clone(),
            record.target.clone(),
            to_json(&record.details),
            record.ip.clone(),
            record.user_agent.clone(),
            prev,
            hash,
        ],
    )
    .await?;
    Ok(())
}

async fn package_for_write(conn: &Connection, registry_id: &str, name: &str) -> Result<Package> {
    let at = millis(now());
    exec(
        conn,
        "INSERT INTO packages (id, registry_id, name, created_at, updated_at) VALUES (?, ?, ?, ?, ?) \
         ON CONFLICT (registry_id, name) DO UPDATE SET updated_at = excluded.updated_at",
        params![new_id(), registry_id, name, at, at],
    )
    .await?;
    let sql = format!("SELECT {} FROM packages WHERE registry_id = ? AND name = ?", rows::PACKAGE_COLS);
    let row = one(conn, &sql, params![registry_id, name]).await?.ok_or_else(|| Error::internal("package vanished"))?;
    rows::package(&row)
}

async fn version_in(conn: &Connection, package_id: &str, version: &str) -> Result<Option<Version>> {
    let sql = format!("SELECT {} FROM versions v WHERE v.package_id = ? AND v.version = ?", rows::VERSION_COLS);
    one(conn, &sql, params![package_id, version]).await?.map(|r| rows::version(&r)).transpose()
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
        exec(&writer, "PRAGMA foreign_keys = ON", vec![]).await?;
        let mut readers = Vec::with_capacity(READERS);
        for _ in 0..READERS {
            let reader = connect()?;
            exec(&reader, "PRAGMA foreign_keys = ON", vec![]).await?;
            readers.push(Mutex::new(reader));
        }
        let meta = Self {
            path,
            _db: db,
            writer: Mutex::new(writer),
            readers,
            next_reader: AtomicUsize::new(0),
            generation: AtomicU64::new(0),
        };
        meta.migrate().await?;
        Ok(meta)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Increments after every committed write; replication uses it to skip
    /// snapshots when nothing changed.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Writes a consistent copy of the database to `dest`. Holding the write
    /// connection blocks writers while the WAL is checkpointed into the main
    /// file, which is then copied. (`VACUUM INTO` would avoid blocking, but
    /// in turso 0.8 it fails on the async I/O path.)
    pub async fn snapshot_to(&self, dest: &Path) -> Result<()> {
        let conn = self.writer.lock().await;
        if !conn.is_autocommit().map_err(db_err)? {
            exec(&conn, "ROLLBACK", vec![]).await?;
        }
        for attempt in 0.. {
            let row = one(&conn, "PRAGMA wal_checkpoint(TRUNCATE)", vec![]).await?;
            let busy = row.map(|row| rows::int(&row, 0)).transpose()?.unwrap_or(0);
            if busy == 0 {
                break;
            }
            if attempt == 50 {
                return Err(Error::Database("checkpoint stayed busy".to_owned()));
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        tokio::fs::copy(&self.path, dest)
            .await
            .map_err(|e| Error::Database(format!("copying {:?} to {dest:?}: {e}", self.path)))?;
        Ok(())
    }

    async fn migrate(&self) -> Result<()> {
        let tx = self.begin().await?;
        exec(
            &tx,
            "CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)",
            vec![],
        )
        .await?;
        let applied = match one(&tx, "SELECT max(version) FROM schema_migrations", vec![]).await? {
            Some(row) => rows::opt_int(&row, 0)?.unwrap_or(0),
            None => 0,
        };
        for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > applied) {
            tx.execute_batch(sql).await.map_err(db_err)?;
            exec(
                &tx,
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                params![*version, millis(now())],
            )
            .await?;
            tracing::info!(version, "applied metadata migration");
        }
        tx.commit().await
    }

    async fn begin(&self) -> Result<WriteTx<'_>> {
        let conn = self.writer.lock().await;
        if !conn.is_autocommit().map_err(db_err)? {
            exec(&conn, "ROLLBACK", vec![]).await?;
        }
        exec(&conn, "BEGIN IMMEDIATE", vec![]).await?;
        Ok(WriteTx { conn, generation: &self.generation })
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
        all(&conn, sql, params).await?.iter().map(map).collect()
    }

    async fn read_one<T>(&self, sql: &str, params: Vec<Value>, map: fn(&Row) -> Result<T>) -> Result<Option<T>> {
        let conn = self.reader().await;
        one(&conn, sql, params).await?.as_ref().map(map).transpose()
    }

    /// Runs a single statement and its audit event in one transaction.
    async fn audited(&self, sql: &str, params: Vec<Value>, audit: &AuditRecord) -> Result<u64> {
        let tx = self.begin().await?;
        let changed = exec(&tx, sql, params).await?;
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
            params![org.id.clone(), org.slug.clone(), org.name.clone(), millis(org.created_at)],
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
                millis(registry.created_at),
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
        let at = millis(now());
        exec(
            &tx,
            "INSERT INTO blobs (digest, size, created_at) VALUES (?, ?, ?) ON CONFLICT (digest) DO NOTHING",
            params![blob.digest.to_string(), blob.size, at],
        )
        .await?;
        let package = package_for_write(&tx, registry_id, package_name).await?;
        exec(
            &tx,
            "INSERT INTO package_blobs (package_id, digest, media_type, created_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (package_id, digest) DO NOTHING",
            params![package.id.clone(), blob.digest.to_string(), blob.media_type.clone(), at],
        )
        .await?;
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
                let version = Version {
                    id: new_id(),
                    package_id: package.id.clone(),
                    version: publish.version.clone(),
                    digest: publish.digest.clone(),
                    size: publish.size,
                    metadata: publish.metadata.clone(),
                    yanked: false,
                    created_at: now(),
                    created_by: publish.created_by.clone(),
                };
                exec(
                    &tx,
                    "INSERT INTO versions (id, package_id, version, digest, size, metadata, yanked, created_at, created_by) \
                     VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)",
                    params![
                        version.id.clone(),
                        version.package_id.clone(),
                        version.version.clone(),
                        version.digest.as_ref().map(Digest::to_string),
                        version.size,
                        to_json(&version.metadata),
                        millis(version.created_at),
                        version.created_by.clone(),
                    ],
                )
                .await?;
                for reference in &publish.refs {
                    exec(
                        &tx,
                        "INSERT INTO version_refs (version_id, kind, digest) VALUES (?, ?, ?) \
                         ON CONFLICT (version_id, kind, digest) DO NOTHING",
                        params![version.id.clone(), reference.kind.as_str(), reference.digest.to_string()],
                    )
                    .await?;
                }
                (version, true)
            }
        };
        for tag in &publish.tags {
            exec(
                &tx,
                "INSERT INTO tags (package_id, name, version_id, updated_at) VALUES (?, ?, ?, ?) \
                 ON CONFLICT (package_id, name) DO UPDATE SET version_id = excluded.version_id, updated_at = excluded.updated_at",
                params![package.id.clone(), tag.clone(), version.id.clone(), millis(now())],
            )
            .await?;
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
        exec(
            &tx,
            "INSERT INTO uploads (id, registry_id, package_name, size, parts, created_at, updated_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                upload.id.clone(),
                upload.registry_id.clone(),
                upload.package_name.clone(),
                upload.size,
                upload.parts,
                millis(upload.created_at),
                millis(upload.created_at),
            ],
        )
        .await?;
        tx.commit().await
    }

    async fn upload(&self, id: &str) -> Result<Option<Upload>> {
        self.read_one(&format!("SELECT {} FROM uploads WHERE id = ?", rows::UPLOAD_COLS), params![id], rows::upload)
            .await
    }

    async fn update_upload(&self, id: &str, size: i64, parts: i64) -> Result<()> {
        let tx = self.begin().await?;
        exec(
            &tx,
            "UPDATE uploads SET size = ?, parts = ?, updated_at = ? WHERE id = ?",
            params![size, parts, millis(now()), id],
        )
        .await?;
        tx.commit().await
    }

    async fn delete_upload(&self, id: &str) -> Result<()> {
        let tx = self.begin().await?;
        exec(&tx, "DELETE FROM uploads WHERE id = ?", params![id]).await?;
        tx.commit().await
    }

    async fn create_token(&self, token: &Token, secret_hash: &str, audit: &AuditRecord) -> Result<()> {
        self.audited(
            "INSERT INTO tokens (id, org_id, name, description, secret_hash, grants, instance_admin, allowed_cidrs, \
             expires_at, created_at, created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            params![
                token.id.clone(),
                token.org_id.clone(),
                token.name.clone(),
                token.description.clone(),
                secret_hash,
                to_json(&token.grants),
                token.instance_admin as i64,
                to_json(&token.allowed_cidrs),
                token.expires_at.map(millis),
                millis(token.created_at),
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
                params![millis(now()), id],
                audit,
            )
            .await?;
        Ok(changed > 0)
    }

    async fn touch_token(&self, id: &str, at: DateTime<Utc>) -> Result<()> {
        let tx = self.begin().await?;
        exec(&tx, "UPDATE tokens SET last_used_at = ? WHERE id = ?", params![millis(at), id]).await?;
        tx.commit().await
    }

    async fn record_audit(&self, audit: &AuditRecord) -> Result<()> {
        let tx = self.begin().await?;
        insert_audit(&tx, audit).await?;
        tx.commit().await
    }

    async fn list_audit(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
        let mut sql = format!("SELECT {} FROM audit_events WHERE chain = ?", rows::AUDIT_COLS);
        let mut params = params![chain_key(query.org_id.as_deref())];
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
        exec(
            &tx,
            "INSERT INTO secrets (name, value, created_at) VALUES (?, ?, ?) ON CONFLICT (name) DO NOTHING",
            params![name, init, millis(now())],
        )
        .await?;
        let row = one(&tx, "SELECT value FROM secrets WHERE name = ?", params![name])
            .await?
            .ok_or_else(|| Error::internal("secret vanished"))?;
        let value = rows::blob(&row, 0)?;
        tx.commit().await?;
        Ok(value)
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
        let org = Org { id: new_id(), slug: "acme".into(), name: "Acme".into(), created_at: now() };
        meta.create_org(&org, &audit(None, "org.create")).await.unwrap();
        let registry = Registry {
            id: new_id(),
            org_id: org.id.clone(),
            slug: "containers".into(),
            format: RegistryFormat::Oci,
            visibility: Visibility::Private,
            description: None,
            created_at: now(),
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
    async fn referrers_blobs_and_snapshots() {
        let (dir, meta, org, registry) = setup().await;
        let subject = Digest::sha256(b"image");
        let mut sig = publish(&registry, Digest::sha256(b"sig").as_str(), &Digest::sha256(b"sig"), &[]);
        sig.refs.push(VersionRef { kind: RefKind::Subject, digest: subject.clone() });
        let published = meta.publish(&sig, &audit(Some(&org.id), "version.publish")).await.unwrap();
        assert_eq!(meta.referrers(&published.package.id, &subject).await.unwrap().len(), 1);

        let layer = BlobLink { digest: Digest::sha256(b"layer"), size: 5, media_type: None };
        let package = meta.link_blob(&registry.id, "app", &layer).await.unwrap();
        assert_eq!(package.id, published.package.id);
        assert!(meta.package_blob(&package.id, &layer.digest).await.unwrap().is_some());

        let snapshot = dir.path().join("snap.db");
        meta.snapshot_to(&snapshot).await.unwrap();
        let restored = TursoMeta::open(&snapshot).await.unwrap();
        assert_eq!(restored.org_by_slug("acme").await.unwrap().unwrap().id, org.id);
        assert!(restored.package_blob(&package.id, &layer.digest).await.unwrap().is_some());
    }

    #[tokio::test]
    async fn secrets_are_stable() {
        let (_dir, meta, _, _) = setup().await;
        let first = meta.secret("k", vec![1, 2, 3]).await.unwrap();
        let second = meta.secret("k", vec![9]).await.unwrap();
        assert_eq!(first, vec![1, 2, 3]);
        assert_eq!(second, first);
    }
}
