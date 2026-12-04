use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use gantry_core::{
    Digest, Error, Result,
    audit::{AuditEvent, AuditQuery, AuditRecord, GENESIS_HASH, chain_hash},
    auth::Token,
    identity::{
        Membership, Role, SsoCode, SsoConnection, SsoState, Team, TeamMember, TeamSource, TrustPolicy, User,
        UserIdentity,
    },
    meta::MetaStore,
    model::{BlobLink, Org, Package, Publish, Published, Registry, Tag, Upload, Version, new_id},
};
use serde_json::Value;
use sqlx::{
    PgConnection, PgPool, Postgres, QueryBuilder,
    postgres::{PgArguments, PgPoolOptions},
    query::Query,
    types::Json,
};

use crate::rows::{self, db_err};

const MIGRATIONS: &[(i64, &str)] = &[(1, include_str!("../migrations/0001_init.sql"))];

pub struct PostgresMeta {
    pool: PgPool,
}

/// Appends an event to its chain. The upsert locks the chain's head row until
/// the transaction ends, so concurrent appends from any replica queue here and
/// each reads the head its predecessor committed.
async fn insert_audit(conn: &mut PgConnection, record: &AuditRecord) -> Result<()> {
    let chain = record.org_id.as_deref().unwrap_or("");
    let prev: String = sqlx::query_scalar(
        "INSERT INTO audit_chains (chain, head) VALUES ($1, $2) \
         ON CONFLICT (chain) DO UPDATE SET head = audit_chains.head RETURNING head",
    )
    .bind(chain)
    .bind(GENESIS_HASH)
    .fetch_one(&mut *conn)
    .await
    .map_err(db_err)?;
    let id = new_id();
    // Stored at the precision the hash covers, so what is read back is what was hashed.
    let at = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).expect("now is a valid timestamp");
    let hash = chain_hash(&prev, &id, at, record);
    sqlx::query(
        "INSERT INTO audit_events (id, at, chain, org_id, actor, action, target, details, ip, user_agent, prev_hash, hash) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(&id)
    .bind(at)
    .bind(chain)
    .bind(&record.org_id)
    .bind(Json(&record.actor))
    .bind(&record.action)
    .bind(&record.target)
    .bind(Json(&record.details))
    .bind(&record.ip)
    .bind(&record.user_agent)
    .bind(&prev)
    .bind(&hash)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    sqlx::query("UPDATE audit_chains SET head = $2 WHERE chain = $1")
        .bind(chain)
        .bind(&hash)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Creates the package if needed. The upsert locks the package row, so
/// concurrent publishes to one package run one after another.
async fn package_for_write(conn: &mut PgConnection, registry_id: &str, name: &str) -> Result<Package> {
    let now = Utc::now();
    let sql = concat!(
        "INSERT INTO packages (id, registry_id, name, created_at, updated_at) VALUES ($1, $2, $3, $4, $4) \
         ON CONFLICT (registry_id, name) DO UPDATE SET updated_at = excluded.updated_at RETURNING ",
        package_cols!()
    );
    let row = sqlx::query_as(sql)
        .bind(new_id())
        .bind(registry_id)
        .bind(name)
        .bind(now)
        .fetch_one(&mut *conn)
        .await
        .map_err(db_err)?;
    rows::package(row)
}

async fn version_in(conn: &mut PgConnection, package_id: &str, version: &str) -> Result<Option<Version>> {
    let sql = concat!("SELECT ", version_cols!(), " FROM versions v WHERE v.package_id = $1 AND v.version = $2");
    sqlx::query_as(sql)
        .bind(package_id)
        .bind(version)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_err)?
        .map(rows::version)
        .transpose()
}

impl PostgresMeta {
    /// Connects a pool of up to `max_connections` and applies pending
    /// migrations. Replicas starting together migrate one at a time.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .connect(url)
            .await
            .map_err(db_err)?;
        let meta = Self { pool };
        meta.migrate().await?;
        Ok(meta)
    }

    async fn migrate(&self) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext(current_schema() || '.gantry_migrations'))")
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
            tracing::info!(version, "applied metadata migration");
        }
        tx.commit().await.map_err(db_err)
    }

    /// Runs a single statement and, when it changed anything, its audit event
    /// in one transaction.
    async fn audited(&self, query: Query<'_, Postgres, PgArguments>, audit: &AuditRecord) -> Result<u64> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let changed = query.execute(&mut *tx).await.map_err(db_err)?.rows_affected();
        if changed > 0 {
            insert_audit(&mut tx, audit).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(changed)
    }
}

#[async_trait]
impl MetaStore for PostgresMeta {
    async fn create_org(&self, org: &Org, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query("INSERT INTO orgs (id, slug, name, created_at) VALUES ($1, $2, $3, $4)")
            .bind(&org.id)
            .bind(&org.slug)
            .bind(&org.name)
            .bind(org.created_at);
        self.audited(query, audit).await.map_err(|e| match e {
            Error::Conflict(_) => Error::conflict(format!("org {} already exists", org.slug)),
            e => e,
        })?;
        Ok(())
    }

    async fn org_by_slug(&self, slug: &str) -> Result<Option<Org>> {
        let sql = concat!("SELECT ", org_cols!(), " FROM orgs WHERE slug = $1");
        sqlx::query_as(sql).bind(slug).fetch_optional(&self.pool).await.map_err(db_err)?.map(rows::org).transpose()
    }

    async fn org_by_id(&self, id: &str) -> Result<Option<Org>> {
        let sql = concat!("SELECT ", org_cols!(), " FROM orgs WHERE id = $1");
        sqlx::query_as(sql).bind(id).fetch_optional(&self.pool).await.map_err(db_err)?.map(rows::org).transpose()
    }

    async fn list_orgs(&self) -> Result<Vec<Org>> {
        let sql = concat!("SELECT ", org_cols!(), " FROM orgs ORDER BY slug");
        sqlx::query_as(sql).fetch_all(&self.pool).await.map_err(db_err)?.into_iter().map(rows::org).collect()
    }

    async fn create_registry(&self, registry: &Registry, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO registries (id, org_id, slug, format, visibility, description, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&registry.id)
        .bind(&registry.org_id)
        .bind(&registry.slug)
        .bind(registry.format.as_str())
        .bind(registry.visibility.as_str())
        .bind(&registry.description)
        .bind(registry.created_at);
        self.audited(query, audit).await.map_err(|e| match e {
            Error::Conflict(_) => Error::conflict(format!("registry {} already exists", registry.slug)),
            e => e,
        })?;
        Ok(())
    }

    async fn registry(&self, org_id: &str, slug: &str) -> Result<Option<Registry>> {
        let sql = concat!("SELECT ", registry_cols!(), " FROM registries WHERE org_id = $1 AND slug = $2");
        sqlx::query_as(sql)
            .bind(org_id)
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::registry)
            .transpose()
    }

    async fn list_registries(&self, org_id: &str) -> Result<Vec<Registry>> {
        let sql = concat!("SELECT ", registry_cols!(), " FROM registries WHERE org_id = $1 ORDER BY slug");
        sqlx::query_as(sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::registry)
            .collect()
    }

    async fn delete_registry(&self, registry_id: &str, audit: &AuditRecord) -> Result<()> {
        self.audited(sqlx::query("DELETE FROM registries WHERE id = $1").bind(registry_id), audit).await?;
        Ok(())
    }

    async fn package(&self, registry_id: &str, name: &str) -> Result<Option<Package>> {
        let sql = concat!("SELECT ", package_cols!(), " FROM packages WHERE registry_id = $1 AND name = $2");
        sqlx::query_as(sql)
            .bind(registry_id)
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::package)
            .transpose()
    }

    async fn package_by_folded_name(&self, registry_id: &str, name: &str) -> Result<Option<Package>> {
        let sql = concat!(
            "SELECT ",
            package_cols!(),
            " FROM packages WHERE registry_id = $1 \
             AND replace(lower(name), '-', '_') = replace(lower($2), '-', '_')"
        );
        sqlx::query_as(sql)
            .bind(registry_id)
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::package)
            .transpose()
    }

    async fn list_packages(&self, registry_id: &str, after: Option<&str>, limit: usize) -> Result<Vec<Package>> {
        let sql = concat!(
            "SELECT ",
            package_cols!(),
            " FROM packages WHERE registry_id = $1 AND name > $2 ORDER BY name LIMIT $3"
        );
        sqlx::query_as(sql)
            .bind(registry_id)
            .bind(after.unwrap_or(""))
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::package)
            .collect()
    }

    async fn delete_package(&self, package_id: &str, audit: &AuditRecord) -> Result<()> {
        self.audited(sqlx::query("DELETE FROM packages WHERE id = $1").bind(package_id), audit).await?;
        Ok(())
    }

    async fn link_blob(&self, registry_id: &str, package_name: &str, blob: &BlobLink) -> Result<Package> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let now = Utc::now();
        sqlx::query("INSERT INTO blobs (digest, size, created_at) VALUES ($1, $2, $3) ON CONFLICT (digest) DO NOTHING")
            .bind(blob.digest.as_str())
            .bind(blob.size)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let package = package_for_write(&mut tx, registry_id, package_name).await?;
        sqlx::query(
            "INSERT INTO package_blobs (package_id, digest, media_type, created_at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (package_id, digest) DO NOTHING",
        )
        .bind(&package.id)
        .bind(blob.digest.as_str())
        .bind(&blob.media_type)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(package)
    }

    async fn package_blob(&self, package_id: &str, digest: &Digest) -> Result<Option<BlobLink>> {
        sqlx::query_as(
            "SELECT b.digest, b.size, pb.media_type FROM package_blobs pb JOIN blobs b ON b.digest = pb.digest \
             WHERE pb.package_id = $1 AND pb.digest = $2",
        )
        .bind(package_id)
        .bind(digest.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .map(rows::blob_link)
        .transpose()
    }

    async fn unlink_blob(&self, package_id: &str, digest: &Digest, audit: &AuditRecord) -> Result<bool> {
        let query = sqlx::query("DELETE FROM package_blobs WHERE package_id = $1 AND digest = $2")
            .bind(package_id)
            .bind(digest.as_str());
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn publish(&self, publish: &Publish, audit: &AuditRecord) -> Result<Published> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let package = package_for_write(&mut tx, &publish.registry_id, &publish.package_name).await?;
        let (version, created) = match version_in(&mut tx, &package.id, &publish.version).await? {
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
                    created_at: Utc::now(),
                    created_by: publish.created_by.clone(),
                };
                sqlx::query(
                    "INSERT INTO versions (id, package_id, version, digest, size, metadata, yanked, created_at, created_by) \
                     VALUES ($1, $2, $3, $4, $5, $6, false, $7, $8)",
                )
                .bind(&version.id)
                .bind(&version.package_id)
                .bind(&version.version)
                .bind(version.digest.as_ref().map(Digest::as_str))
                .bind(version.size)
                .bind(Json(&version.metadata))
                .bind(version.created_at)
                .bind(&version.created_by)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                for reference in &publish.refs {
                    sqlx::query(
                        "INSERT INTO version_refs (version_id, kind, digest) VALUES ($1, $2, $3) \
                         ON CONFLICT (version_id, kind, digest) DO NOTHING",
                    )
                    .bind(&version.id)
                    .bind(reference.kind.as_str())
                    .bind(reference.digest.as_str())
                    .execute(&mut *tx)
                    .await
                    .map_err(db_err)?;
                }
                (version, true)
            }
        };
        for tag in &publish.tags {
            sqlx::query(
                "INSERT INTO tags (package_id, name, version_id, updated_at) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (package_id, name) DO UPDATE SET version_id = excluded.version_id, \
                 updated_at = excluded.updated_at",
            )
            .bind(&package.id)
            .bind(tag)
            .bind(&version.id)
            .bind(Utc::now())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        if created || !publish.tags.is_empty() {
            insert_audit(&mut tx, audit).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(Published { package, version, created })
    }

    async fn version(&self, package_id: &str, version: &str) -> Result<Option<Version>> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        version_in(&mut conn, package_id, version).await
    }

    async fn list_versions(&self, package_id: &str) -> Result<Vec<Version>> {
        let sql =
            concat!("SELECT ", version_cols!(), " FROM versions v WHERE v.package_id = $1 ORDER BY v.created_at, v.id");
        sqlx::query_as(sql)
            .bind(package_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::version)
            .collect()
    }

    async fn delete_version(&self, version_id: &str, audit: &AuditRecord) -> Result<()> {
        self.audited(sqlx::query("DELETE FROM versions WHERE id = $1").bind(version_id), audit).await?;
        Ok(())
    }

    async fn set_yanked(&self, version_id: &str, yanked: bool, audit: &AuditRecord) -> Result<()> {
        let query =
            sqlx::query("UPDATE versions SET yanked = $1 WHERE id = $2 AND yanked != $1").bind(yanked).bind(version_id);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn set_version_metadata(&self, version_id: &str, metadata: &Value, audit: &AuditRecord) -> Result<()> {
        let query =
            sqlx::query("UPDATE versions SET metadata = $1 WHERE id = $2").bind(Json(metadata)).bind(version_id);
        if self.audited(query, audit).await? == 0 {
            return Err(Error::not_found(format!("version {version_id}")));
        }
        Ok(())
    }

    async fn referrers(&self, package_id: &str, subject: &Digest) -> Result<Vec<Version>> {
        let sql = concat!(
            "SELECT ",
            version_cols!(),
            " FROM versions v JOIN version_refs r ON r.version_id = v.id \
             WHERE v.package_id = $1 AND r.kind = 'subject' AND r.digest = $2 ORDER BY v.created_at, v.id"
        );
        sqlx::query_as(sql)
            .bind(package_id)
            .bind(subject.as_str())
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::version)
            .collect()
    }

    async fn tag(&self, package_id: &str, name: &str) -> Result<Option<Tag>> {
        let sql = concat!(
            "SELECT ",
            tag_cols!(),
            " FROM tags t JOIN versions v ON v.id = t.version_id WHERE t.package_id = $1 AND t.name = $2"
        );
        sqlx::query_as(sql)
            .bind(package_id)
            .bind(name)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::tag)
            .transpose()
    }

    async fn list_tags(&self, package_id: &str, after: Option<&str>, limit: usize) -> Result<Vec<Tag>> {
        let sql = concat!(
            "SELECT ",
            tag_cols!(),
            " FROM tags t JOIN versions v ON v.id = t.version_id \
             WHERE t.package_id = $1 AND t.name > $2 ORDER BY t.name LIMIT $3"
        );
        sqlx::query_as(sql)
            .bind(package_id)
            .bind(after.unwrap_or(""))
            .bind(limit as i64)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::tag)
            .collect()
    }

    async fn delete_tag(&self, package_id: &str, name: &str, audit: &AuditRecord) -> Result<bool> {
        let query = sqlx::query("DELETE FROM tags WHERE package_id = $1 AND name = $2").bind(package_id).bind(name);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn create_upload(&self, upload: &Upload) -> Result<()> {
        sqlx::query(
            "INSERT INTO uploads (id, registry_id, package_name, size, parts, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $6)",
        )
        .bind(&upload.id)
        .bind(&upload.registry_id)
        .bind(&upload.package_name)
        .bind(upload.size)
        .bind(upload.parts)
        .bind(upload.created_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn upload(&self, id: &str) -> Result<Option<Upload>> {
        let sql = concat!("SELECT ", upload_cols!(), " FROM uploads WHERE id = $1");
        sqlx::query_as(sql).bind(id).fetch_optional(&self.pool).await.map_err(db_err)?.map(rows::upload).transpose()
    }

    async fn update_upload(&self, id: &str, size: i64, parts: i64) -> Result<()> {
        sqlx::query("UPDATE uploads SET size = $1, parts = $2, updated_at = $3 WHERE id = $4")
            .bind(size)
            .bind(parts)
            .bind(Utc::now())
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn delete_upload(&self, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM uploads WHERE id = $1").bind(id).execute(&self.pool).await.map_err(db_err)?;
        Ok(())
    }

    async fn create_token(&self, token: &Token, secret_hash: &str, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO tokens (id, kind, org_id, user_id, name, description, secret_hash, grants, instance_admin, \
             allowed_cidrs, expires_at, created_at, created_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(&token.id)
        .bind(token.kind.as_str())
        .bind(&token.org_id)
        .bind(&token.user_id)
        .bind(&token.name)
        .bind(&token.description)
        .bind(secret_hash)
        .bind(Json(&token.grants))
        .bind(token.instance_admin)
        .bind(Json(&token.allowed_cidrs))
        .bind(token.expires_at)
        .bind(token.created_at)
        .bind(&token.created_by);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn token(&self, id: &str) -> Result<Option<(Token, String)>> {
        let sql = concat!("SELECT ", token_cols!(), " FROM tokens WHERE id = $1");
        sqlx::query_as(sql).bind(id).fetch_optional(&self.pool).await.map_err(db_err)?.map(rows::token).transpose()
    }

    async fn list_tokens(&self, org_id: Option<&str>) -> Result<Vec<Token>> {
        let sql = concat!(
            "SELECT ",
            token_cols!(),
            " FROM tokens WHERE org_id IS NOT DISTINCT FROM $1 ORDER BY created_at, id"
        );
        sqlx::query_as(sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(|row| rows::token(row).map(|(token, _)| token))
            .collect()
    }

    async fn revoke_token(&self, id: &str, audit: &AuditRecord) -> Result<bool> {
        let query = sqlx::query("UPDATE tokens SET revoked_at = $1 WHERE id = $2 AND revoked_at IS NULL")
            .bind(Utc::now())
            .bind(id);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn touch_token(&self, id: &str, at: DateTime<Utc>) -> Result<()> {
        sqlx::query("UPDATE tokens SET last_used_at = $1 WHERE id = $2")
            .bind(at)
            .bind(id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn record_audit(&self, audit: &AuditRecord) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn list_audit(&self, query: &AuditQuery) -> Result<Vec<AuditEvent>> {
        let mut sql =
            QueryBuilder::<Postgres>::new(concat!("SELECT ", audit_cols!(), " FROM audit_events WHERE chain = "));
        sql.push_bind(query.org_id.as_deref().unwrap_or(""));
        if let Some(before) = query.before {
            sql.push(" AND seq < ").push_bind(before);
        }
        if let Some(after) = query.after {
            sql.push(" AND seq > ").push_bind(after);
        }
        if let Some(action) = &query.action {
            sql.push(" AND action = ").push_bind(action);
        }
        sql.push(if query.ascending { " ORDER BY seq ASC LIMIT " } else { " ORDER BY seq DESC LIMIT " });
        sql.push_bind(query.limit as i64);
        sql.build_query_as().fetch_all(&self.pool).await.map_err(db_err)?.into_iter().map(rows::audit_event).collect()
    }

    async fn secret(&self, name: &str, init: Vec<u8>) -> Result<Vec<u8>> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("INSERT INTO secrets (name, value, created_at) VALUES ($1, $2, $3) ON CONFLICT (name) DO NOTHING")
            .bind(name)
            .bind(init)
            .bind(Utc::now())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let value = sqlx::query_scalar("SELECT value FROM secrets WHERE name = $1")
            .bind(name)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(value)
    }

    async fn user(&self, id: &str) -> Result<Option<User>> {
        let sql = concat!("SELECT ", user_cols!(), " FROM users u WHERE u.id = $1");
        sqlx::query_as(sql).bind(id).fetch_optional(&self.pool).await.map_err(db_err)?.map(rows::user).transpose()
    }

    async fn user_by_identity(&self, issuer: &str, subject: &str) -> Result<Option<User>> {
        let sql = concat!(
            "SELECT ",
            user_cols!(),
            " FROM user_identities i JOIN users u ON u.id = i.user_id WHERE i.issuer = $1 AND i.subject = $2"
        );
        sqlx::query_as(sql)
            .bind(issuer)
            .bind(subject)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::user)
            .transpose()
    }

    async fn create_user(&self, user: &User, identity: &UserIdentity, audit: &AuditRecord) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("INSERT INTO users (id, email, name, created_at, last_login_at) VALUES ($1, $2, $3, $4, $5)")
            .bind(&user.id)
            .bind(&user.email)
            .bind(&user.name)
            .bind(user.created_at)
            .bind(user.last_login_at)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("INSERT INTO user_identities (issuer, subject, user_id, created_at) VALUES ($1, $2, $3, $4)")
            .bind(&identity.issuer)
            .bind(&identity.subject)
            .bind(&identity.user_id)
            .bind(identity.created_at)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn update_user(&self, user: &User, audit: Option<&AuditRecord>) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("UPDATE users SET email = $1, name = $2, last_login_at = $3 WHERE id = $4")
            .bind(&user.email)
            .bind(&user.name)
            .bind(user.last_login_at)
            .bind(&user.id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if let Some(audit) = audit {
            insert_audit(&mut tx, audit).await?;
        }
        tx.commit().await.map_err(db_err)
    }

    async fn membership(&self, org_id: &str, user_id: &str) -> Result<Option<Membership>> {
        let sql = concat!("SELECT ", membership_cols!(), " FROM org_members m WHERE m.org_id = $1 AND m.user_id = $2");
        sqlx::query_as(sql)
            .bind(org_id)
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::membership)
            .transpose()
    }

    async fn user_memberships(&self, user_id: &str) -> Result<Vec<Membership>> {
        let sql = concat!(
            "SELECT ",
            membership_cols!(),
            " FROM org_members m WHERE m.user_id = $1 ORDER BY m.created_at, m.org_id"
        );
        sqlx::query_as(sql)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::membership)
            .collect()
    }

    async fn list_members(&self, org_id: &str) -> Result<Vec<(Membership, User)>> {
        let sql = concat!(
            "SELECT ",
            membership_cols!(),
            ", ",
            user_cols!(),
            " FROM org_members m JOIN users u ON u.id = m.user_id WHERE m.org_id = $1 ORDER BY u.email, u.id"
        );
        sqlx::query_as(sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::member)
            .collect()
    }

    async fn set_membership(&self, org_id: &str, user_id: &str, role: Role, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO org_members (org_id, user_id, role, created_at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (org_id, user_id) DO UPDATE SET role = excluded.role",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(role.as_str())
        .bind(Utc::now());
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn remove_membership(&self, org_id: &str, user_id: &str, audit: &AuditRecord) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "DELETE FROM team_members WHERE user_id = $1 AND team_id IN (SELECT id FROM teams WHERE org_id = $2)",
        )
        .bind(user_id)
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let changed = sqlx::query("DELETE FROM org_members WHERE org_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
        if changed > 0 {
            insert_audit(&mut tx, audit).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(changed > 0)
    }

    async fn create_team(&self, team: &Team, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO teams (id, org_id, slug, name, idp_group, grants, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&team.id)
        .bind(&team.org_id)
        .bind(&team.slug)
        .bind(&team.name)
        .bind(&team.idp_group)
        .bind(Json(&team.grants))
        .bind(team.created_at)
        .bind(team.updated_at);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn team(&self, org_id: &str, slug: &str) -> Result<Option<Team>> {
        let sql = concat!("SELECT ", team_cols!(), " FROM teams t WHERE t.org_id = $1 AND t.slug = $2");
        sqlx::query_as(sql)
            .bind(org_id)
            .bind(slug)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::team)
            .transpose()
    }

    async fn list_teams(&self, org_id: &str) -> Result<Vec<Team>> {
        let sql = concat!("SELECT ", team_cols!(), " FROM teams t WHERE t.org_id = $1 ORDER BY t.slug");
        sqlx::query_as(sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::team)
            .collect()
    }

    async fn update_team(&self, team: &Team, audit: &AuditRecord) -> Result<()> {
        let query =
            sqlx::query("UPDATE teams SET name = $1, idp_group = $2, grants = $3, updated_at = $4 WHERE id = $5")
                .bind(&team.name)
                .bind(&team.idp_group)
                .bind(Json(&team.grants))
                .bind(team.updated_at)
                .bind(&team.id);
        if self.audited(query, audit).await? == 0 {
            return Err(Error::not_found(format!("team {}", team.slug)));
        }
        Ok(())
    }

    async fn delete_team(&self, team_id: &str, audit: &AuditRecord) -> Result<()> {
        self.audited(sqlx::query("DELETE FROM teams WHERE id = $1").bind(team_id), audit).await?;
        Ok(())
    }

    async fn team_members(&self, team_id: &str) -> Result<Vec<TeamMember>> {
        let sql = concat!(
            "SELECT tm.team_id, tm.source, tm.created_at, ",
            user_cols!(),
            " FROM team_members tm JOIN users u ON u.id = tm.user_id \
             WHERE tm.team_id = $1 ORDER BY u.email, u.id"
        );
        sqlx::query_as(sql)
            .bind(team_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::team_member)
            .collect()
    }

    async fn user_teams(&self, org_id: &str, user_id: &str) -> Result<Vec<(Team, TeamSource)>> {
        let sql = concat!(
            "SELECT ",
            team_cols!(),
            ", tm.source FROM team_members tm JOIN teams t ON t.id = tm.team_id \
             WHERE t.org_id = $1 AND tm.user_id = $2 ORDER BY t.slug"
        );
        sqlx::query_as(sql)
            .bind(org_id)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::user_team)
            .collect()
    }

    async fn add_team_member(
        &self,
        team_id: &str,
        user_id: &str,
        source: TeamSource,
        audit: &AuditRecord,
    ) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO team_members (team_id, user_id, source, created_at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (team_id, user_id) DO UPDATE SET source = excluded.source",
        )
        .bind(team_id)
        .bind(user_id)
        .bind(source.as_str())
        .bind(Utc::now());
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn remove_team_member(&self, team_id: &str, user_id: &str, audit: &AuditRecord) -> Result<bool> {
        let query =
            sqlx::query("DELETE FROM team_members WHERE team_id = $1 AND user_id = $2").bind(team_id).bind(user_id);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn sso_connection(&self, org_id: &str) -> Result<Option<SsoConnection>> {
        let sql = concat!("SELECT ", sso_connection_cols!(), " FROM sso_connections WHERE org_id = $1");
        sqlx::query_as(sql)
            .bind(org_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::sso_connection)
            .transpose()
    }

    async fn put_sso_connection(&self, connection: &SsoConnection, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO sso_connections (org_id, issuer, client_id, client_secret, scopes, groups_claim, \
             allowed_domains, default_role, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (org_id) DO UPDATE SET issuer = excluded.issuer, client_id = excluded.client_id, \
             client_secret = excluded.client_secret, scopes = excluded.scopes, groups_claim = excluded.groups_claim, \
             allowed_domains = excluded.allowed_domains, default_role = excluded.default_role, \
             updated_at = excluded.updated_at",
        )
        .bind(&connection.org_id)
        .bind(&connection.issuer)
        .bind(&connection.client_id)
        .bind(&connection.client_secret)
        .bind(Json(&connection.scopes))
        .bind(&connection.groups_claim)
        .bind(Json(&connection.allowed_domains))
        .bind(connection.default_role.as_str())
        .bind(connection.created_at)
        .bind(connection.updated_at);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn delete_sso_connection(&self, org_id: &str, audit: &AuditRecord) -> Result<bool> {
        let query = sqlx::query("DELETE FROM sso_connections WHERE org_id = $1").bind(org_id);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn create_sso_state(&self, state: &SsoState) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("DELETE FROM sso_states WHERE expires_at <= $1")
            .bind(Utc::now())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(concat!(
            "INSERT INTO sso_states (",
            sso_state_cols!(),
            ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
        ))
        .bind(&state.id)
        .bind(&state.org_id)
        .bind(&state.nonce)
        .bind(&state.idp_verifier)
        .bind(&state.redirect_uri)
        .bind(&state.client_state)
        .bind(&state.code_challenge)
        .bind(state.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }

    async fn take_sso_state(&self, id: &str) -> Result<Option<SsoState>> {
        let sql = concat!("DELETE FROM sso_states WHERE id = $1 RETURNING ", sso_state_cols!());
        let state = sqlx::query_as(sql).bind(id).fetch_optional(&self.pool).await.map_err(db_err)?.map(rows::sso_state);
        Ok(state.transpose()?.filter(|s| s.expires_at > Utc::now()))
    }

    async fn create_sso_code(&self, code: &SsoCode) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("DELETE FROM sso_codes WHERE expires_at <= $1")
            .bind(Utc::now())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(concat!("INSERT INTO sso_codes (", sso_code_cols!(), ") VALUES ($1, $2, $3, $4, $5)"))
            .bind(&code.id)
            .bind(&code.org_id)
            .bind(&code.user_id)
            .bind(&code.code_challenge)
            .bind(code.expires_at)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }

    async fn take_sso_code(&self, id: &str) -> Result<Option<SsoCode>> {
        let sql = concat!("DELETE FROM sso_codes WHERE id = $1 RETURNING ", sso_code_cols!());
        let code = sqlx::query_as(sql).bind(id).fetch_optional(&self.pool).await.map_err(db_err)?.map(rows::sso_code);
        Ok(code.transpose()?.filter(|c| c.expires_at > Utc::now()))
    }

    async fn create_trust_policy(&self, policy: &TrustPolicy, audit: &AuditRecord) -> Result<()> {
        let sql = concat!(
            "INSERT INTO trust_policies (",
            trust_policy_cols!(),
            ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
        );
        let query = sqlx::query(sql)
            .bind(&policy.id)
            .bind(&policy.org_id)
            .bind(&policy.name)
            .bind(&policy.issuer)
            .bind(&policy.audience)
            .bind(Json(&policy.claims))
            .bind(Json(&policy.grants))
            .bind(policy.ttl_seconds)
            .bind(policy.created_at)
            .bind(&policy.created_by);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn trust_policy(&self, org_id: &str, id: &str) -> Result<Option<TrustPolicy>> {
        let sql = concat!("SELECT ", trust_policy_cols!(), " FROM trust_policies WHERE org_id = $1 AND id = $2");
        sqlx::query_as(sql)
            .bind(org_id)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::trust_policy)
            .transpose()
    }

    async fn list_trust_policies(&self, org_id: &str) -> Result<Vec<TrustPolicy>> {
        let sql =
            concat!("SELECT ", trust_policy_cols!(), " FROM trust_policies WHERE org_id = $1 ORDER BY created_at, id");
        sqlx::query_as(sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::trust_policy)
            .collect()
    }

    async fn delete_trust_policy(&self, id: &str, audit: &AuditRecord) -> Result<()> {
        self.audited(sqlx::query("DELETE FROM trust_policies WHERE id = $1").bind(id), audit).await?;
        Ok(())
    }
}
