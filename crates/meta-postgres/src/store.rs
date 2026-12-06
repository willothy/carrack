use std::{collections::HashMap, str::FromStr, time::Duration};

use async_trait::async_trait;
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
        BlobLink, Org, Package, Publish, Published, RefKind, Registry, Tag, Upload, Version, VersionBlob,
        VersionTombstone, VersionUpdate, new_id,
    },
    scim::{NewScimMember, ScimGroup, ScimMember, ScimMemberFilter, ScimUser},
    search::{GramLookup, PackageCursor, fold_name, name_grams, prefix_end},
    security::{AdminRevoke, InstanceAdmin, OrgSecurity},
    signing::{SignaturePolicy, SignatureVerdict, VerdictStatus},
    upstream::UpstreamEntry,
    webhook::{self, AttemptOutcome, AttemptRecorded, DeliveryState, Webhook, WebhookAttempt, WebhookDelivery},
};
use chrono::{DateTime, TimeDelta, Utc};
use serde_json::Value;
use sqlx::{
    PgConnection, PgPool, Postgres, QueryBuilder,
    postgres::{PgArguments, PgConnectOptions, PgPoolOptions},
    query::Query,
    types::Json,
};

use crate::rows::{self, db_err};

fn connect_options(url: &str, password: Option<&str>) -> Result<PgConnectOptions> {
    let options = PgConnectOptions::from_str(url).map_err(|e| Error::invalid(format!("invalid Postgres URL: {e}")))?;
    Ok(match password {
        Some(password) => options.password(password),
        None => options,
    })
}

const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_search.sql")),
    (3, include_str!("../migrations/0003_upstreams.sql")),
    (4, include_str!("../migrations/0004_cloud.sql")),
    (5, include_str!("../migrations/0005_tombstones.sql")),
    (6, include_str!("../migrations/0006_keys.sql")),
    (7, include_str!("../migrations/0007_webhooks.sql")),
    (8, include_str!("../migrations/0008_signatures.sql")),
    (9, include_str!("../migrations/0009_lifecycle.sql")),
    (11, include_str!("../migrations/0011_security.sql")),
    (12, include_str!("../migrations/0012_saml.sql")),
];

/// Revokes the API tokens and sessions bound to `user_id` (in `org_id`, or
/// everywhere), recording a `token.revoke` event for each with `cause`'s
/// actor (see `MetaStore`, "User lifecycle").
async fn revoke_user_tokens(
    conn: &mut PgConnection,
    user_id: &str,
    org_id: Option<&str>,
    cause: &AuditRecord,
) -> Result<()> {
    let revoked: Vec<(String, Option<String>, String)> = sqlx::query_as(
        "UPDATE tokens SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL \
         AND ($3::text IS NULL OR org_id = $3) RETURNING id, org_id, kind",
    )
    .bind(Utc::now())
    .bind(user_id)
    .bind(org_id)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let mut revoked = revoked;
    revoked.sort();
    for (id, token_org, kind) in revoked {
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
async fn insert_scim_user(conn: &mut PgConnection, scim: &ScimUser) -> Result<()> {
    sqlx::query(
        "INSERT INTO scim_users (org_id, user_id, user_name, user_name_key, external_id, attributes, created_at, \
         updated_at, id) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (org_id, user_id) DO UPDATE SET \
         user_name = excluded.user_name, user_name_key = excluded.user_name_key, external_id = excluded.external_id, \
         attributes = excluded.attributes, updated_at = excluded.updated_at",
    )
    .bind(&scim.org_id)
    .bind(&scim.user_id)
    .bind(&scim.user_name)
    .bind(scim.user_name.to_ascii_lowercase())
    .bind(&scim.external_id)
    .bind(Json(&scim.attributes))
    .bind(scim.created_at)
    .bind(scim.updated_at)
    .bind(&scim.id)
    .execute(&mut *conn)
    .await
    .map_err(|e| match db_err(e) {
        Error::Conflict(_) => Error::conflict(format!("another member has the user name {:?}", scim.user_name)),
        e => e,
    })?;
    Ok(())
}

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
        "INSERT INTO audit_events (id, at, chain, org_id, actor, action, target, details, ip, user_agent, prev_hash, hash, \
         actor_id, actor_name) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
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
    .bind(&record.actor.id)
    .bind(&record.actor.name)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    sqlx::query("UPDATE audit_chains SET head = $2 WHERE chain = $1")
        .bind(chain)
        .bind(&hash)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    enqueue_webhooks(conn, &id, at, record).await
}

/// Enqueues a delivery of an audit event to each enabled webhook of its org
/// that wants it (see `MetaStore`), inside the event's transaction.
async fn enqueue_webhooks(
    conn: &mut PgConnection,
    event_id: &str,
    at: DateTime<Utc>,
    record: &AuditRecord,
) -> Result<()> {
    let Some(org_id) = record.org_id.as_deref().filter(|_| webhook::is_event(&record.action)) else { return Ok(()) };
    let rows: Vec<rows::WebhookRow> =
        sqlx::query_as(concat!("SELECT ", webhook_cols!(), " FROM webhooks WHERE org_id = $1 AND enabled"))
            .bind(org_id)
            .fetch_all(&mut *conn)
            .await
            .map_err(db_err)?;
    let mut hooks = rows.into_iter().map(rows::webhook).collect::<Result<Vec<_>>>()?;
    hooks.retain(|hook| hook.wants(record));
    if hooks.is_empty() {
        return Ok(());
    }
    let slug: Option<String> = sqlx::query_scalar("SELECT slug FROM orgs WHERE id = $1")
        .bind(org_id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_err)?;
    let payload = webhook::payload(event_id, at, slug.as_deref().unwrap_or_default(), record);
    for hook in hooks {
        sqlx::query(concat!(
            "INSERT INTO webhook_deliveries (",
            delivery_cols!(),
            ") VALUES ($1, $2, $3, $4, $5, $6, 'pending', 0, $7, $7, $7)"
        ))
        .bind(new_id())
        .bind(&hook.id)
        .bind(org_id)
        .bind(event_id)
        .bind(&record.action)
        .bind(&payload)
        .bind(at)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

/// Creates the package if needed, with its folded name and name grams. The
/// upsert locks the package row, so concurrent publishes to one package run
/// one after another.
async fn package_for_write(conn: &mut PgConnection, registry_id: &str, name: &str) -> Result<Package> {
    let now = Utc::now();
    let folded = fold_name(name);
    let sql = concat!(
        "INSERT INTO packages (id, registry_id, name, folded_name, created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $5) \
         ON CONFLICT (registry_id, name) DO UPDATE SET updated_at = excluded.updated_at RETURNING ",
        package_cols!()
    );
    let row = sqlx::query_as(sql)
        .bind(new_id())
        .bind(registry_id)
        .bind(name)
        .bind(&folded)
        .bind(now)
        .fetch_one(&mut *conn)
        .await
        .map_err(db_err)?;
    let package = rows::package(row)?;
    // Only a new package has never been updated; repeating this for one
    // created within the same instant inserts nothing.
    if package.created_at == package.updated_at {
        sqlx::query(
            "INSERT INTO package_grams (gram, registry_id, package_id) SELECT unnest($1::text[]), $2, $3 \
             ON CONFLICT DO NOTHING",
        )
        .bind(name_grams(&folded))
        .bind(registry_id)
        .bind(&package.id)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    }
    Ok(package)
}

/// The statement that records a tombstone for each version `$filter`
/// selects (over versions `v` and packages `p`, with the parameter `$1`) in a
/// hosted npm, cargo, PyPI, Go, or LuaRocks registry, or that is a Maven release: those never
/// let a deleted version number be published again (`RegistryFormat::tombstones`,
/// whose snapshot test the pattern repeats). OCI versions are digests, and
/// pull-through caches follow their upstream.
macro_rules! bury {
    ($filter:literal) => {
        concat!(
            "INSERT INTO version_tombstones (registry_id, package_name, version, deleted_at) \
             SELECT p.registry_id, p.name, v.version, $2 FROM versions v JOIN packages p ON p.id = v.package_id \
             JOIN registries r ON r.id = p.registry_id WHERE ",
            $filter,
            " AND (r.format IN ('npm', 'cargo', 'pypi', 'go', 'luarocks') OR (r.format = 'maven' AND v.version !~ \
             '(-SNAPSHOT|-[0-9]{8}\\.[0-9]{6}-[0-9]+)$')) AND r.upstream_url IS NULL ON CONFLICT DO NOTHING"
        )
    };
}

async fn bury(conn: &mut PgConnection, sql: &'static str, id: &str) -> Result<()> {
    sqlx::query(sql).bind(id).bind(Utc::now()).execute(conn).await.map_err(db_err)?;
    Ok(())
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

/// Takes a transaction-scoped advisory lock per digest, in sorted order.
/// Garbage collection's claim and every link, touch, or publish of a blob
/// take it first, so a claim and a new reference to the same blob never
/// interleave: whichever commits second sees the other.
async fn lock_digests(conn: &mut PgConnection, digests: &[String]) -> Result<()> {
    let mut sorted: Vec<&String> = digests.iter().collect();
    sorted.sort();
    sorted.dedup();
    for digest in sorted {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
            .bind(digest)
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
    }
    Ok(())
}

/// The first of `digests` that garbage collection has claimed, if any.
async fn claimed_blob(conn: &mut PgConnection, digests: &[String]) -> Result<Option<String>> {
    sqlx::query_scalar("SELECT digest FROM blobs WHERE claimed_at IS NOT NULL AND digest = ANY($1) LIMIT 1")
        .bind(digests)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_err)
}

/// Marks blob rows, and the package's links to them, as referenced at `at`.
async fn touch_blobs(conn: &mut PgConnection, package_id: &str, digests: &[String], at: DateTime<Utc>) -> Result<()> {
    sqlx::query("UPDATE blobs SET referenced_at = $1 WHERE digest = ANY($2)")
        .bind(at)
        .bind(digests)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    sqlx::query("UPDATE package_blobs SET referenced_at = $1 WHERE package_id = $2 AND digest = ANY($3)")
        .bind(at)
        .bind(package_id)
        .bind(digests)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    Ok(())
}

impl PostgresMeta {
    /// Connects a pool of up to `max_connections` and applies pending
    /// migrations. Replicas starting together migrate one at a time.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self> {
        Self::connect_with(url, None, max_connections).await
    }

    /// Connects with `password` in place of any in `url`.
    pub async fn connect_with(url: &str, password: Option<&str>, max_connections: u32) -> Result<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(10))
            .connect_with(connect_options(url, password)?)
            .await
            .map_err(db_err)?;
        let meta = Self { pool };
        meta.migrate().await?;
        Ok(meta)
    }

    /// Makes new connections use `url` and `password` (rotated
    /// credentials); open connections keep theirs until they close.
    pub fn set_credentials(&self, url: &str, password: Option<&str>) -> Result<()> {
        self.pool.set_connect_options(connect_options(url, password)?);
        Ok(())
    }

    async fn migrate(&self) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // The lock name is historical (from before the rename to Carrack): keep it, so an old and a new binary
        // contend for the same lock during a deploy.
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
        let done: Vec<i64> =
            sqlx::query_scalar("SELECT version FROM schema_migrations").fetch_all(&mut *tx).await.map_err(db_err)?;
        let applied = done.iter().copied().max().unwrap_or(0);
        // Only newer migrations apply, so one missing below the newest would
        // never run: refuse instead of skipping it.
        if let Some((missing, _)) = MIGRATIONS.iter().find(|(v, _)| *v < applied && !done.contains(v)) {
            return Err(Error::Database(format!(
                "metadata migration {missing} was never applied to this database, though {applied} was: refusing to \
                 start rather than skip it. Apply it by hand and record it in schema_migrations, or restore a backup"
            )));
        }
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

    async fn create_org_with_admin(
        &self,
        org: &Org,
        user_id: &str,
        org_audit: &AuditRecord,
        member_audit: &AuditRecord,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("INSERT INTO orgs (id, slug, name, created_at) VALUES ($1, $2, $3, $4)")
            .bind(&org.id)
            .bind(&org.slug)
            .bind(&org.name)
            .bind(org.created_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| match db_err(e) {
                Error::Conflict(_) => Error::conflict(format!("org {} already exists", org.slug)),
                e => e,
            })?;
        insert_audit(&mut tx, org_audit).await?;
        sqlx::query("INSERT INTO org_members (org_id, user_id, role, created_at) VALUES ($1, $2, $3, $4)")
            .bind(&org.id)
            .bind(user_id)
            .bind(Role::Admin.as_str())
            .bind(org.created_at)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        insert_audit(&mut tx, member_audit).await?;
        tx.commit().await.map_err(db_err)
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
        let upstream = registry.upstream.as_ref();
        let query = sqlx::query(
            "INSERT INTO registries (id, org_id, slug, format, visibility, description, created_at, \
             upstream_url, upstream_username, upstream_password, upstream_ttl) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&registry.id)
        .bind(&registry.org_id)
        .bind(&registry.slug)
        .bind(registry.format.as_str())
        .bind(registry.visibility.as_str())
        .bind(&registry.description)
        .bind(registry.created_at)
        .bind(upstream.map(|u| u.url.clone()))
        .bind(upstream.and_then(|u| u.username.clone()))
        .bind(upstream.and_then(|u| u.password.clone()))
        .bind(upstream.map(|u| u.ttl.0.num_seconds()));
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
            " FROM packages WHERE registry_id = $1 AND folded_name = $2 ORDER BY name LIMIT 1"
        );
        sqlx::query_as(sql)
            .bind(registry_id)
            .bind(fold_name(name))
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
        let mut sql = QueryBuilder::<Postgres>::new(
            "SELECT DISTINCT p.id, p.registry_id, p.name, p.created_at, p.updated_at \
             FROM package_grams g JOIN packages p ON p.id = g.package_id WHERE ",
        );
        match GramLookup::new(&folded) {
            GramLookup::Trigrams(grams) => {
                // Drive the lookup from the trigram with the fewest packages,
                // counting each at most up to a bound.
                let mut best = (i64::MAX, String::new());
                for gram in grams {
                    let count: i64 = sqlx::query_scalar(
                        "SELECT count(*) FROM (SELECT 1 FROM package_grams \
                         WHERE gram = $1 AND registry_id = ANY($2) LIMIT 1000) AS matches",
                    )
                    .bind(&gram)
                    .bind(registry_ids)
                    .fetch_one(&self.pool)
                    .await
                    .map_err(db_err)?;
                    if count < best.0 {
                        best = (count, gram);
                    }
                }
                sql.push("g.gram = ").push_bind(best.1);
            }
            GramLookup::Prefix(start, end) => {
                sql.push("g.gram >= ").push_bind(start);
                if let Some(end) = end {
                    sql.push(" AND g.gram < ").push_bind(end);
                }
            }
        }
        sql.push(" AND g.registry_id = ANY(").push_bind(registry_ids).push(")");
        sql.push(" AND strpos(p.folded_name, ").push_bind(folded).push(") > 0");
        if let Some(after) = after {
            sql.push(" AND (p.name > ").push_bind(&after.name);
            sql.push(" OR (p.name = ").push_bind(&after.name).push(" AND p.id > ").push_bind(&after.id).push("))");
        }
        sql.push(" ORDER BY p.name, p.id LIMIT ").push_bind(limit as i64);
        sql.build_query_as().fetch_all(&self.pool).await.map_err(db_err)?.into_iter().map(rows::package).collect()
    }

    async fn latest_versions(&self, package_ids: &[String]) -> Result<Vec<Version>> {
        let sql = concat!(
            "SELECT ",
            version_cols!(),
            " FROM versions v WHERE v.package_id = ANY($1) AND v.id = (SELECT l.id FROM versions l \
             WHERE l.package_id = v.package_id ORDER BY l.created_at DESC, l.id DESC LIMIT 1)"
        );
        sqlx::query_as(sql)
            .bind(package_ids)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::version)
            .collect()
    }

    async fn version_blobs(&self, package_id: &str) -> Result<Vec<VersionBlob>> {
        sqlx::query_as(
            "SELECT r.version_id, r.kind, r.digest, b.size, pb.media_type FROM versions v \
             JOIN version_refs r ON r.version_id = v.id \
             LEFT JOIN blobs b ON b.digest = r.digest \
             LEFT JOIN package_blobs pb ON pb.package_id = v.package_id AND pb.digest = r.digest \
             WHERE v.package_id = $1",
        )
        .bind(package_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?
        .into_iter()
        .map(rows::version_blob)
        .collect()
    }

    async fn delete_package(&self, package_id: &str, audit: &AuditRecord) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // A publish updates its package row first, so locking it keeps a
        // concurrent version from being deleted without a tombstone.
        sqlx::query("SELECT id FROM packages WHERE id = $1 FOR UPDATE")
            .bind(package_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        bury(&mut tx, bury!("p.id = $1"), package_id).await?;
        let deleted = sqlx::query("DELETE FROM packages WHERE id = $1")
            .bind(package_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
        if deleted > 0 {
            insert_audit(&mut tx, audit).await?;
        }
        tx.commit().await.map_err(db_err)
    }

    async fn link_blob(&self, registry_id: &str, package_name: &str, blob: &BlobLink) -> Result<Package> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let digest = blob.digest.to_string();
        lock_digests(&mut tx, std::slice::from_ref(&digest)).await?;
        if claimed_blob(&mut tx, std::slice::from_ref(&digest)).await?.is_some() {
            return Err(Error::conflict(format!("blob {digest} is being garbage collected; upload it again")));
        }
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO blobs (digest, size, created_at, referenced_at) VALUES ($1, $2, $3, $3) \
             ON CONFLICT (digest) DO UPDATE SET referenced_at = excluded.referenced_at",
        )
        .bind(&digest)
        .bind(blob.size)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let package = package_for_write(&mut tx, registry_id, package_name).await?;
        sqlx::query(
            "INSERT INTO package_blobs (package_id, digest, media_type, created_at, referenced_at) \
             VALUES ($1, $2, $3, $4, $4) ON CONFLICT (package_id, digest) DO UPDATE SET referenced_at = excluded.referenced_at",
        )
        .bind(&package.id)
        .bind(&digest)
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
        let digests: Vec<String> =
            publish.digest.iter().chain(publish.refs.iter().map(|r| &r.digest)).map(Digest::to_string).collect();
        // Digests before the package row, the order link_blob takes them in.
        lock_digests(&mut tx, &digests).await?;
        let package = package_for_write(&mut tx, &publish.registry_id, &publish.package_name).await?;
        // Share-locked so a concurrent delete_version_if_unreferenced either
        // waits for this publish (and sees its tags) or goes first (and this
        // publish creates the version again).
        let existing = sqlx::query_as(concat!(
            "SELECT ",
            version_cols!(),
            " FROM versions v WHERE v.package_id = $1 AND v.version = $2 FOR SHARE"
        ))
        .bind(&package.id)
        .bind(&publish.version)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .map(rows::version)
        .transpose()?;
        let (version, created) = match existing {
            Some(existing) if existing.digest == publish.digest => (existing, false),
            Some(_) => {
                return Err(Error::conflict(format!(
                    "{}@{} already exists with different content",
                    publish.package_name, publish.version
                )));
            }
            None => {
                let tombstoned: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM version_tombstones \
                     WHERE registry_id = $1 AND package_name = $2 AND version = $3)",
                )
                .bind(&publish.registry_id)
                .bind(&publish.package_name)
                .bind(&publish.version)
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?;
                if tombstoned {
                    return Err(Error::conflict(format!(
                        "{}@{} was deleted, and its version number cannot be published again",
                        publish.package_name, publish.version
                    )));
                }
                if let Some(claimed) = claimed_blob(&mut tx, &digests).await? {
                    return Err(Error::conflict(format!("blob {claimed} is being garbage collected; push it again")));
                }
                for reference in publish.refs.iter().filter(|r| matches!(r.kind, RefKind::Manifest | RefKind::Subject))
                {
                    // Share-locked like the version above, so the referenced
                    // version cannot be deleted under this one.
                    let found = sqlx::query("SELECT 1 FROM versions WHERE package_id = $1 AND digest = $2 FOR SHARE")
                        .bind(&package.id)
                        .bind(reference.digest.as_str())
                        .fetch_optional(&mut *tx)
                        .await
                        .map_err(db_err)?;
                    if reference.kind == RefKind::Manifest && found.is_none() {
                        return Err(Error::conflict(format!(
                            "manifest {} is not in {}",
                            reference.digest, publish.package_name
                        )));
                    }
                }
                touch_blobs(&mut tx, &package.id, &digests, Utc::now()).await?;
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
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        bury(&mut tx, bury!("v.id = $1"), version_id).await?;
        let deleted = sqlx::query("DELETE FROM versions WHERE id = $1")
            .bind(version_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
        if deleted > 0 {
            insert_audit(&mut tx, audit).await?;
        }
        tx.commit().await.map_err(db_err)
    }

    async fn version_tombstones(&self, registry_id: &str, package_name: &str) -> Result<Vec<VersionTombstone>> {
        let rows: Vec<(String, DateTime<Utc>)> = sqlx::query_as(
            "SELECT version, deleted_at FROM version_tombstones WHERE registry_id = $1 AND package_name = $2 \
             ORDER BY version",
        )
        .bind(registry_id)
        .bind(package_name)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(rows.into_iter().map(|(version, deleted_at)| VersionTombstone { version, deleted_at }).collect())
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

    async fn update_version(&self, version_id: &str, update: &VersionUpdate, audit: &AuditRecord) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let digests: Vec<String> = update.add.iter().map(|r| r.digest.to_string()).collect();
        // Digests before the version row, the order publish takes them in.
        lock_digests(&mut tx, &digests).await?;
        // Locked so a concurrent delete_version_if_unreferenced either waits
        // for this change or goes first, and this one finds no version.
        let package_id: Option<String> = sqlx::query_scalar("SELECT package_id FROM versions WHERE id = $1 FOR UPDATE")
            .bind(version_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        let package_id = package_id.ok_or_else(|| Error::not_found(format!("version {version_id}")))?;
        if let Some(claimed) = claimed_blob(&mut tx, &digests).await? {
            return Err(Error::conflict(format!("blob {claimed} is being garbage collected; push it again")));
        }
        let swapped = sqlx::query("UPDATE versions SET metadata = $1, size = $2 WHERE id = $3 AND metadata = $4")
            .bind(Json(&update.metadata))
            .bind(update.size)
            .bind(version_id)
            .bind(Json(&update.expected))
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
        if swapped == 0 {
            return Ok(false);
        }
        touch_blobs(&mut tx, &package_id, &digests, Utc::now()).await?;
        for reference in &update.remove {
            sqlx::query("DELETE FROM version_refs WHERE version_id = $1 AND kind = $2 AND digest = $3")
                .bind(version_id)
                .bind(reference.kind.as_str())
                .bind(reference.digest.as_str())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        for reference in &update.add {
            sqlx::query(
                "INSERT INTO version_refs (version_id, kind, digest) VALUES ($1, $2, $3) \
                 ON CONFLICT (version_id, kind, digest) DO NOTHING",
            )
            .bind(version_id)
            .bind(reference.kind.as_str())
            .bind(reference.digest.as_str())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(true)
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
        for (column, prefix) in [("action", &query.action_prefix), ("target", &query.target_prefix)] {
            let Some(prefix) = prefix.as_deref().filter(|p| !p.is_empty()) else { continue };
            sql.push(format!(" AND {column} >= ")).push_bind(prefix.to_owned());
            if let Some(end) = prefix_end(prefix) {
                sql.push(format!(" AND {column} < ")).push_bind(end);
            }
        }
        if let Some(actor) = &query.actor {
            sql.push(" AND (actor_id = ").push_bind(actor).push(" OR actor_name = ").push_bind(actor).push(")");
        }
        if let Some(since) = query.since {
            sql.push(" AND at >= ").push_bind(since);
        }
        if let Some(until) = query.until {
            sql.push(" AND at < ").push_bind(until);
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

    async fn identity_subjects(&self, issuer: &str, user_ids: &[String]) -> Result<Vec<(String, String)>> {
        sqlx::query_as("SELECT user_id, subject FROM user_identities WHERE issuer = $1 AND user_id = ANY($2)")
            .bind(issuer)
            .bind(user_ids)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)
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
        sqlx::query("DELETE FROM scim_users WHERE org_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(user_id)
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
            revoke_user_tokens(&mut tx, user_id, Some(org_id), audit).await?;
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
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("DELETE FROM saml_connections WHERE org_id = $1")
            .bind(&connection.org_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(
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
        .bind(connection.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)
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
            ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"
        ))
        .bind(&state.id)
        .bind(&state.org_id)
        .bind(&state.nonce)
        .bind(&state.idp_verifier)
        .bind(&state.redirect_uri)
        .bind(&state.client_state)
        .bind(&state.code_challenge)
        .bind(state.expires_at)
        .bind(state.test)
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
        sqlx::query(concat!("INSERT INTO sso_codes (", sso_code_cols!(), ") VALUES ($1, $2, $3, $4, $5, $6)"))
            .bind(&code.id)
            .bind(&code.org_id)
            .bind(&code.user_id)
            .bind(&code.code_challenge)
            .bind(code.expires_at)
            .bind(code.sign_in.as_ref().map(Json))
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

    async fn saml_connection(&self, org_id: &str) -> Result<Option<SamlConnection>> {
        let sql = concat!("SELECT ", saml_connection_cols!(), " FROM saml_connections WHERE org_id = $1");
        sqlx::query_as(sql)
            .bind(org_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::saml_connection)
            .transpose()
    }

    async fn put_saml_connection(&self, connection: &SamlConnection, audit: &AuditRecord) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("DELETE FROM sso_connections WHERE org_id = $1")
            .bind(&connection.org_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query(concat!(
            "INSERT INTO saml_connections (",
            saml_connection_cols!(),
            ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
             ON CONFLICT (org_id) DO UPDATE SET idp_entity_id = excluded.idp_entity_id, \
             sso_url = excluded.sso_url, certificates = excluded.certificates, \
             metadata_url = excluded.metadata_url, email_attribute = excluded.email_attribute, \
             name_attribute = excluded.name_attribute, groups_attribute = excluded.groups_attribute, \
             allowed_domains = excluded.allowed_domains, default_role = excluded.default_role, \
             idp_initiated = excluded.idp_initiated, \
             idp_initiated_redirect_uri = excluded.idp_initiated_redirect_uri, updated_at = excluded.updated_at"
        ))
        .bind(&connection.org_id)
        .bind(&connection.idp_entity_id)
        .bind(&connection.sso_url)
        .bind(Json(&connection.certificates))
        .bind(&connection.metadata_url)
        .bind(&connection.email_attribute)
        .bind(&connection.name_attribute)
        .bind(&connection.groups_attribute)
        .bind(Json(&connection.allowed_domains))
        .bind(connection.default_role.as_str())
        .bind(connection.idp_initiated)
        .bind(&connection.idp_initiated_redirect_uri)
        .bind(connection.created_at)
        .bind(connection.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn delete_saml_connection(&self, org_id: &str, audit: &AuditRecord) -> Result<bool> {
        let query = sqlx::query("DELETE FROM saml_connections WHERE org_id = $1").bind(org_id);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn record_saml_assertion(&self, issuer: &str, id: &str, expires_at: DateTime<Utc>) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("DELETE FROM saml_assertions WHERE expires_at <= $1")
            .bind(Utc::now())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let inserted = sqlx::query(
            "INSERT INTO saml_assertions (issuer, id, expires_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(issuer)
        .bind(id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?
        .rows_affected();
        tx.commit().await.map_err(db_err)?;
        Ok(inserted > 0)
    }

    async fn verified_domains(&self, org_id: &str) -> Result<Vec<VerifiedDomain>> {
        let sql =
            concat!("SELECT ", verified_domain_cols!(), " FROM verified_domains WHERE org_id = $1 ORDER BY domain");
        let rows: Vec<rows::VerifiedDomainRow> =
            sqlx::query_as(sql).bind(org_id).fetch_all(&self.pool).await.map_err(db_err)?;
        Ok(rows.into_iter().map(rows::verified_domain).collect())
    }

    async fn put_verified_domain(&self, domain: &VerifiedDomain, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query(concat!(
            "INSERT INTO verified_domains (",
            verified_domain_cols!(),
            ") VALUES ($1, $2, $3, $4, $5) ON CONFLICT (org_id, domain) DO UPDATE SET \
             token = excluded.token, verified_at = excluded.verified_at"
        ))
        .bind(&domain.org_id)
        .bind(&domain.domain)
        .bind(&domain.token)
        .bind(domain.verified_at)
        .bind(domain.created_at);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn delete_verified_domain(&self, org_id: &str, domain: &str, audit: &AuditRecord) -> Result<bool> {
        let query =
            sqlx::query("DELETE FROM verified_domains WHERE org_id = $1 AND domain = $2").bind(org_id).bind(domain);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn sso_policy(&self, org_id: &str) -> Result<Option<SsoPolicy>> {
        let row: Option<rows::SsoPolicyRow> =
            sqlx::query_as("SELECT org_id, enforced, updated_at, updated_by FROM sso_policies WHERE org_id = $1")
                .bind(org_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(row.map(rows::sso_policy))
    }

    async fn put_sso_policy(&self, policy: &SsoPolicy, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO sso_policies (org_id, enforced, updated_at, updated_by) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (org_id) DO UPDATE SET enforced = excluded.enforced, updated_at = excluded.updated_at, \
             updated_by = excluded.updated_by",
        )
        .bind(&policy.org_id)
        .bind(policy.enforced)
        .bind(policy.updated_at)
        .bind(&policy.updated_by);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn put_session_sign_in(&self, token_id: &str, sign_in: &SignIn) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "DELETE FROM session_sign_ins WHERE token_id IN \
             (SELECT id FROM tokens WHERE expires_at IS NOT NULL AND expires_at <= $1)",
        )
        .bind(Utc::now())
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO session_sign_ins (token_id, sign_in) VALUES ($1, $2) \
             ON CONFLICT (token_id) DO UPDATE SET sign_in = excluded.sign_in",
        )
        .bind(token_id)
        .bind(Json(sign_in))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }

    async fn session_sign_in(&self, token_id: &str) -> Result<Option<SignIn>> {
        let row: Option<(Json<SignIn>,)> = sqlx::query_as("SELECT sign_in FROM session_sign_ins WHERE token_id = $1")
            .bind(token_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(row.map(|(sign_in,)| sign_in.0))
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

    async fn touch_blob_links(&self, package_id: &str, digests: &[Digest]) -> Result<Vec<Digest>> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let digests: Vec<String> = digests.iter().map(Digest::to_string).collect();
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock_digests(&mut tx, &digests).await?;
        touch_blobs(&mut tx, package_id, &digests, Utc::now()).await?;
        let linked: Vec<String> =
            sqlx::query_scalar("SELECT digest FROM package_blobs WHERE package_id = $1 AND digest = ANY($2)")
                .bind(package_id)
                .bind(&digests)
                .fetch_all(&mut *tx)
                .await
                .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        linked.iter().map(|d| d.parse()).collect()
    }

    async fn unreferenced_blobs(
        &self,
        cutoff: DateTime<Utc>,
        after: Option<&Digest>,
        limit: usize,
    ) -> Result<Vec<BlobCandidate>> {
        sqlx::query_as(
            "SELECT b.digest, b.size, b.claimed_at FROM blobs b WHERE b.digest > $1 AND (b.claimed_at IS NOT NULL OR \
             (b.referenced_at < $2 \
              AND NOT EXISTS (SELECT 1 FROM package_blobs pb WHERE pb.digest = b.digest AND pb.referenced_at >= $2) \
              AND NOT EXISTS (SELECT 1 FROM versions v WHERE v.digest = b.digest) \
              AND NOT EXISTS (SELECT 1 FROM version_refs r WHERE r.digest = b.digest) \
              AND NOT EXISTS (SELECT 1 FROM upstream_entries u WHERE u.digest = b.digest))) \
             ORDER BY b.digest LIMIT $3",
        )
        .bind(after.map(Digest::as_str).unwrap_or(""))
        .bind(cutoff)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?
        .into_iter()
        .map(rows::blob_candidate)
        .collect()
    }

    async fn missing_blobs(&self, digests: &[Digest]) -> Result<Vec<Digest>> {
        if digests.is_empty() {
            return Ok(Vec::new());
        }
        let wanted: Vec<&str> = digests.iter().map(Digest::as_str).collect();
        let known: Vec<String> = sqlx::query_scalar("SELECT digest FROM blobs WHERE digest = ANY($1)")
            .bind(&wanted)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(digests.iter().filter(|d| !known.iter().any(|k| k == d.as_str())).cloned().collect())
    }

    async fn claim_blob(&self, digest: &Digest, size: i64, cutoff: DateTime<Utc>) -> Result<bool> {
        let digest = digest.to_string();
        let now = Utc::now();
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock_digests(&mut tx, std::slice::from_ref(&digest)).await?;
        let row: Option<(DateTime<Utc>, Option<DateTime<Utc>>)> =
            sqlx::query_as("SELECT referenced_at, claimed_at FROM blobs WHERE digest = $1 FOR UPDATE")
                .bind(&digest)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        let referenced_by_version: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM versions WHERE digest = $1) \
             OR EXISTS (SELECT 1 FROM version_refs WHERE digest = $1) \
             OR EXISTS (SELECT 1 FROM upstream_entries WHERE digest = $1)",
        )
        .bind(&digest)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let claimed = match row {
            Some((_, Some(_))) => true,
            _ if referenced_by_version => false,
            Some((referenced_at, None)) => {
                let fresh_link: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM package_blobs WHERE digest = $1 AND referenced_at >= $2)",
                )
                .bind(&digest)
                .bind(cutoff)
                .fetch_one(&mut *tx)
                .await
                .map_err(db_err)?;
                if referenced_at >= cutoff || fresh_link {
                    false
                } else {
                    sqlx::query("DELETE FROM package_blobs WHERE digest = $1")
                        .bind(&digest)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                    sqlx::query("UPDATE blobs SET claimed_at = $1 WHERE digest = $2")
                        .bind(now)
                        .bind(&digest)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                    true
                }
            }
            None => {
                sqlx::query(
                    "INSERT INTO blobs (digest, size, created_at, referenced_at, claimed_at) VALUES ($1, $2, $3, $3, $3)",
                )
                .bind(&digest)
                .bind(size)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                true
            }
        };
        tx.commit().await.map_err(db_err)?;
        Ok(claimed)
    }

    async fn delete_claimed_blob(&self, digest: &Digest) -> Result<()> {
        sqlx::query("DELETE FROM blobs WHERE digest = $1 AND claimed_at IS NOT NULL")
            .bind(digest.as_str())
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn stale_uploads(&self, before: DateTime<Utc>, after: Option<&str>, limit: usize) -> Result<Vec<Upload>> {
        sqlx::query_as(concat!(
            "SELECT ",
            upload_cols!(),
            " FROM uploads WHERE updated_at < $1 AND id > $2 ORDER BY id LIMIT $3"
        ))
        .bind(before)
        .bind(after.unwrap_or(""))
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?
        .into_iter()
        .map(rows::upload)
        .collect()
    }

    async fn retention_versions(&self, package_id: &str) -> Result<Vec<RetentionVersion>> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // One snapshot for the three reads.
        sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        let versions: Vec<Version> = sqlx::query_as(concat!(
            "SELECT ",
            version_cols!(),
            " FROM versions v WHERE v.package_id = $1 ORDER BY v.created_at, v.id"
        ))
        .bind(package_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?
        .into_iter()
        .map(rows::version)
        .collect::<Result<_>>()?;
        let mut tags: HashMap<String, Vec<String>> = HashMap::new();
        let tag_rows: Vec<(String, String)> =
            sqlx::query_as("SELECT version_id, name FROM tags WHERE package_id = $1 ORDER BY name")
                .bind(package_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(db_err)?;
        for (version_id, name) in tag_rows {
            tags.entry(version_id).or_default().push(name);
        }
        let mut refs: HashMap<String, Vec<_>> = HashMap::new();
        let ref_rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT r.version_id, r.kind, r.digest FROM version_refs r JOIN versions v ON v.id = r.version_id \
             WHERE v.package_id = $1",
        )
        .bind(package_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        for (version_id, kind, digest) in ref_rows {
            refs.entry(version_id).or_default().push(rows::version_ref(&kind, &digest)?);
        }
        tx.commit().await.map_err(db_err)?;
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
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Locked first: a publish tagging or referencing this version waits for
        // the delete, or the checks below see what it committed.
        let row: Option<(String, Option<String>)> =
            sqlx::query_as("SELECT package_id, digest FROM versions WHERE id = $1 FOR UPDATE")
                .bind(version_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        let Some((package_id, digest)) = row else {
            return Ok(false);
        };
        let tagged: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM tags WHERE version_id = $1)")
            .bind(version_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        let referenced = match &digest {
            Some(digest) => sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM version_refs r JOIN versions v ON v.id = r.version_id \
                 WHERE v.package_id = $1 AND r.digest = $2 AND r.version_id != $3 AND r.kind IN ('manifest', 'subject'))",
            )
            .bind(&package_id)
            .bind(digest)
            .bind(version_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?,
            None => false,
        };
        if tagged || referenced {
            return Ok(false);
        }
        bury(&mut tx, bury!("v.id = $1"), version_id).await?;
        sqlx::query("DELETE FROM versions WHERE id = $1").bind(version_id).execute(&mut *tx).await.map_err(db_err)?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn retention_policy(&self, registry_id: &str) -> Result<Option<RetentionPolicy>> {
        let policy: Option<Json<RetentionPolicy>> =
            sqlx::query_scalar("SELECT policy FROM retention_policies WHERE registry_id = $1")
                .bind(registry_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(policy.map(|p| p.0))
    }

    async fn put_retention_policy(
        &self,
        registry_id: &str,
        policy: &RetentionPolicy,
        audit: &AuditRecord,
    ) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO retention_policies (registry_id, policy, updated_at) VALUES ($1, $2, $3) \
             ON CONFLICT (registry_id) DO UPDATE SET policy = excluded.policy, updated_at = excluded.updated_at",
        )
        .bind(registry_id)
        .bind(Json(policy))
        .bind(Utc::now());
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn put_gc_run(&self, run: &GcRun) -> Result<()> {
        sqlx::query(
            "INSERT INTO gc_runs (id, kind, org_id, registry_id, trigger, requested_by, dry_run, status, started_at, \
             finished_at, stats, errors) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
             ON CONFLICT (id) DO UPDATE SET status = excluded.status, finished_at = excluded.finished_at, \
             stats = excluded.stats, errors = excluded.errors",
        )
        .bind(&run.id)
        .bind(run.kind.as_str())
        .bind(&run.org_id)
        .bind(&run.registry_id)
        .bind(run.trigger.as_str())
        .bind(&run.requested_by)
        .bind(run.dry_run)
        .bind(run.status.as_str())
        .bind(run.started_at)
        .bind(run.finished_at)
        .bind(Json(&run.stats))
        .bind(Json(&run.errors))
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn list_gc_runs(&self, before: Option<&str>, limit: usize) -> Result<Vec<GcRun>> {
        sqlx::query_as(concat!(
            "SELECT ",
            gc_run_cols!(),
            " FROM gc_runs WHERE $1::text IS NULL OR id < $1 ORDER BY id DESC LIMIT $2"
        ))
        .bind(before)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?
        .into_iter()
        .map(rows::gc_run)
        .collect()
    }

    async fn acquire_lease(&self, name: &str, holder: &str, ttl: TimeDelta) -> Result<bool> {
        let now = Utc::now();
        // One statement: the upsert locks the lease row and applies only when
        // the lease is free, expired, or already the holder's.
        let acquired: Option<String> = sqlx::query_scalar(
            "INSERT INTO leases (name, holder, expires_at) VALUES ($1, $2, $3) \
             ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires_at = excluded.expires_at \
             WHERE leases.holder = excluded.holder OR leases.expires_at <= $4 RETURNING holder",
        )
        .bind(name)
        .bind(holder)
        .bind(now + ttl)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(acquired.is_some())
    }

    async fn create_invitation(&self, invitation: &Invitation, audit: &AuditRecord) -> Result<()> {
        let sql = concat!("INSERT INTO invitations (", invitation_cols!(), ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8)");
        let query = sqlx::query(sql)
            .bind(&invitation.id)
            .bind(&invitation.org_id)
            .bind(&invitation.email)
            .bind(invitation.role.as_str())
            .bind(Json(&invitation.teams))
            .bind(invitation.created_at)
            .bind(invitation.expires_at)
            .bind(&invitation.invited_by);
        self.audited(query, audit).await.map_err(|err| match err {
            Error::Conflict(_) => Error::conflict(format!("{} already has an invitation", invitation.email)),
            other => other,
        })?;
        Ok(())
    }

    async fn invitation(&self, id: &str) -> Result<Option<Invitation>> {
        let sql = concat!("SELECT ", invitation_cols!(), " FROM invitations WHERE id = $1");
        sqlx::query_as(sql).bind(id).fetch_optional(&self.pool).await.map_err(db_err)?.map(rows::invitation).transpose()
    }

    async fn list_invitations(&self, org_id: &str) -> Result<Vec<Invitation>> {
        let sql = concat!("SELECT ", invitation_cols!(), " FROM invitations WHERE org_id = $1 ORDER BY created_at, id");
        sqlx::query_as(sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::invitation)
            .collect()
    }

    async fn invitations_for_email(&self, email: &str) -> Result<Vec<Invitation>> {
        let sql = concat!("SELECT ", invitation_cols!(), " FROM invitations WHERE email = $1 ORDER BY created_at, id");
        sqlx::query_as(sql)
            .bind(email)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::invitation)
            .collect()
    }

    async fn delete_invitation(&self, id: &str, audit: &AuditRecord) -> Result<bool> {
        Ok(self.audited(sqlx::query("DELETE FROM invitations WHERE id = $1").bind(id), audit).await? > 0)
    }

    async fn accept_invitation(&self, id: &str, user_id: &str, audit: &AuditRecord) -> Result<Option<Role>> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let sql = concat!("DELETE FROM invitations WHERE id = $1 RETURNING ", invitation_cols!());
        let Some(invitation) = sqlx::query_as(sql)
            .bind(id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
            .map(rows::invitation)
            .transpose()?
        else {
            return Ok(None);
        };
        let now = Utc::now();
        if invitation.expires_at <= now {
            return Ok(None);
        }
        let role: String = sqlx::query_scalar(
            "INSERT INTO org_members (org_id, user_id, role, created_at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (org_id, user_id) DO UPDATE SET role = org_members.role RETURNING role",
        )
        .bind(&invitation.org_id)
        .bind(user_id)
        .bind(invitation.role.as_str())
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO team_members (team_id, user_id, source, created_at) \
             SELECT id, $1, 'manual', $2 FROM teams WHERE org_id = $3 AND slug = ANY($4) \
             ON CONFLICT (team_id, user_id) DO UPDATE SET source = 'manual'",
        )
        .bind(user_id)
        .bind(now)
        .bind(&invitation.org_id)
        .bind(&invitation.teams)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(Some(role.parse()?))
    }

    async fn org_domains(&self, org_id: &str) -> Result<Vec<AutoJoinDomain>> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT domain, role FROM org_domains WHERE org_id = $1 ORDER BY domain")
                .bind(org_id)
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        rows.into_iter().map(|(domain, role)| Ok(AutoJoinDomain { domain, role: role.parse()? })).collect()
    }

    async fn put_org_domains(&self, org_id: &str, domains: &[AutoJoinDomain], audit: &AuditRecord) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("DELETE FROM org_domains WHERE org_id = $1")
            .bind(org_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        for domain in domains {
            sqlx::query("INSERT INTO org_domains (org_id, domain, role) VALUES ($1, $2, $3)")
                .bind(org_id)
                .bind(&domain.domain)
                .bind(domain.role.as_str())
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn domain_orgs(&self, domain: &str) -> Result<Vec<(String, Role)>> {
        let rows: Vec<(String, String)> =
            sqlx::query_as("SELECT org_id, role FROM org_domains WHERE domain = $1 ORDER BY org_id")
                .bind(domain)
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        rows.into_iter().map(|(org_id, role)| Ok((org_id, role.parse()?))).collect()
    }

    async fn list_users(&self) -> Result<Vec<User>> {
        let sql = concat!("SELECT ", user_cols!(), " FROM users u ORDER BY u.email, u.id");
        sqlx::query_as(sql).fetch_all(&self.pool).await.map_err(db_err)?.into_iter().map(rows::user).collect()
    }

    async fn users_by_email(&self, email: &str) -> Result<Vec<(User, Vec<String>)>> {
        let sql = concat!(
            "SELECT ",
            user_cols!(),
            ", coalesce((SELECT array_agg(i.issuer ORDER BY i.issuer) FROM user_identities i WHERE i.user_id = u.id), \
             '{}') FROM users u WHERE u.email = $1 ORDER BY u.id"
        );
        let found: Vec<(
            String,
            String,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            Vec<String>,
        )> = sqlx::query_as(sql).bind(email).fetch_all(&self.pool).await.map_err(db_err)?;
        found
            .into_iter()
            .map(|(id, email, name, created_at, last_login_at, suspended_at, issuers)| {
                Ok((rows::user((id, email, name, created_at, last_login_at, suspended_at))?, issuers))
            })
            .collect()
    }

    async fn add_user_identity(&self, identity: &UserIdentity, audit: &AuditRecord) -> Result<()> {
        let query =
            sqlx::query("INSERT INTO user_identities (issuer, subject, user_id, created_at) VALUES ($1, $2, $3, $4)")
                .bind(&identity.issuer)
                .bind(&identity.subject)
                .bind(&identity.user_id)
                .bind(identity.created_at);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn merge_pending_user(&self, pending_id: &str, into: &str, audit: &AuditRecord) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let exists: Option<i32> = sqlx::query_scalar("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
            .bind(pending_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        if exists.is_none() {
            return Ok(false);
        }
        let linked: Option<i32> = sqlx::query_scalar("SELECT 1 FROM user_identities WHERE user_id = $1 LIMIT 1")
            .bind(pending_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        if linked.is_some() {
            return Err(Error::conflict(format!("user {pending_id} has signed in; it is not pending")));
        }
        let memberships: Vec<(String, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT org_id, suspended_at FROM org_members WHERE user_id = $1 ORDER BY org_id COLLATE \"C\" FOR UPDATE",
        )
        .bind(pending_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        for (org_id, suspended_at) in memberships {
            let target: Option<Option<DateTime<Utc>>> = sqlx::query_scalar(
                "SELECT suspended_at FROM org_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE",
            )
            .bind(&org_id)
            .bind(into)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
            match target {
                None => {
                    sqlx::query("UPDATE org_members SET user_id = $1 WHERE org_id = $2 AND user_id = $3")
                        .bind(into)
                        .bind(&org_id)
                        .bind(pending_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                }
                Some(current) => {
                    if suspended_at.is_some() && current.is_none() {
                        sqlx::query("UPDATE org_members SET suspended_at = $1 WHERE org_id = $2 AND user_id = $3")
                            .bind(suspended_at)
                            .bind(&org_id)
                            .bind(into)
                            .execute(&mut *tx)
                            .await
                            .map_err(db_err)?;
                    }
                    sqlx::query("DELETE FROM org_members WHERE org_id = $1 AND user_id = $2")
                        .bind(&org_id)
                        .bind(pending_id)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                }
            }
            let scim: Option<i32> = sqlx::query_scalar("SELECT 1 FROM scim_users WHERE org_id = $1 AND user_id = $2")
                .bind(&org_id)
                .bind(into)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
            let query = if scim.is_none() {
                sqlx::query("UPDATE scim_users SET user_id = $1 WHERE org_id = $2 AND user_id = $3").bind(into)
            } else {
                sqlx::query("DELETE FROM scim_users WHERE org_id = $1 AND user_id = $2")
            };
            query.bind(&org_id).bind(pending_id).execute(&mut *tx).await.map_err(db_err)?;
            insert_audit(&mut tx, &AuditRecord { org_id: Some(org_id), ..audit.clone() }).await?;
        }
        sqlx::query(
            "INSERT INTO team_members (team_id, user_id, source, created_at) \
             SELECT team_id, $1, source, created_at FROM team_members WHERE user_id = $2 ON CONFLICT DO NOTHING",
        )
        .bind(into)
        .bind(pending_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        for sql in ["DELETE FROM team_members WHERE user_id = $1", "DELETE FROM users WHERE id = $1"] {
            sqlx::query(sql).bind(pending_id).execute(&mut *tx).await.map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn set_user_suspended(&self, user_id: &str, suspended: bool, audit: &AuditRecord) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let current: Option<Option<DateTime<Utc>>> =
            sqlx::query_scalar("SELECT suspended_at FROM users WHERE id = $1 FOR UPDATE")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        let Some(current) = current else { return Ok(false) };
        if current.is_some() != suspended {
            sqlx::query("UPDATE users SET suspended_at = $1 WHERE id = $2")
                .bind(suspended.then(Utc::now))
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            insert_audit(&mut tx, audit).await?;
            if suspended {
                revoke_user_tokens(&mut tx, user_id, None, audit).await?;
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn delete_user(&self, user_id: &str, audit: &AuditRecord) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let email: Option<String> = sqlx::query_scalar("SELECT email FROM users WHERE id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
        let Some(email) = email else { return Ok(false) };
        insert_audit(&mut tx, audit).await?;
        revoke_user_tokens(&mut tx, user_id, None, audit).await?;
        let orgs: Vec<String> =
            sqlx::query_scalar("SELECT org_id FROM org_members WHERE user_id = $1 ORDER BY org_id COLLATE \"C\"")
                .bind(user_id)
                .fetch_all(&mut *tx)
                .await
                .map_err(db_err)?;
        for org_id in orgs {
            let record = AuditRecord {
                org_id: Some(org_id),
                action: "member.remove".to_owned(),
                target: user_id.to_owned(),
                details: serde_json::json!({ "email": email, "reason": audit.action }),
                ..audit.clone()
            };
            insert_audit(&mut tx, &record).await?;
        }
        for sql in [
            "DELETE FROM team_members WHERE user_id = $1",
            "DELETE FROM scim_users WHERE user_id = $1",
            "DELETE FROM org_members WHERE user_id = $1",
            "DELETE FROM user_identities WHERE user_id = $1",
            "DELETE FROM sso_codes WHERE user_id = $1",
            "DELETE FROM users WHERE id = $1",
        ] {
            sqlx::query(sql).bind(user_id).execute(&mut *tx).await.map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn set_member_suspended(
        &self,
        org_id: &str,
        user_id: &str,
        suspended: bool,
        audit: &AuditRecord,
    ) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let current: Option<Option<DateTime<Utc>>> =
            sqlx::query_scalar("SELECT suspended_at FROM org_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE")
                .bind(org_id)
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        let Some(current) = current else { return Ok(false) };
        if current.is_some() != suspended {
            sqlx::query("UPDATE org_members SET suspended_at = $1 WHERE org_id = $2 AND user_id = $3")
                .bind(suspended.then(Utc::now))
                .bind(org_id)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            insert_audit(&mut tx, audit).await?;
            if suspended {
                revoke_user_tokens(&mut tx, user_id, Some(org_id), audit).await?;
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    async fn scim_members(&self, org_id: &str, filter: &ScimMemberFilter) -> Result<Vec<ScimMember>> {
        let (condition, value) = match filter {
            ScimMemberFilter::All => ("", None),
            ScimMemberFilter::UserId(id) => (" AND m.user_id = $2", Some(id.clone())),
            ScimMemberFilter::ResourceId(id) => (" AND coalesce(s.id, m.user_id) = $2", Some(id.clone())),
            ScimMemberFilter::UserName(name) => {
                (" AND coalesce(s.user_name_key, u.email) = $2", Some(name.to_ascii_lowercase()))
            }
            ScimMemberFilter::ExternalId(id) => (" AND s.external_id = $2", Some(id.clone())),
            ScimMemberFilter::Email(email) => (" AND u.email = $2", Some(email.clone())),
        };
        let sql = format!(
            "SELECT {}, {}, {}, EXISTS (SELECT 1 FROM user_identities i WHERE i.user_id = u.id) \
             FROM org_members m JOIN users u ON u.id = m.user_id \
             LEFT JOIN scim_users s ON s.org_id = m.org_id AND s.user_id = m.user_id \
             WHERE m.org_id = $1{condition} ORDER BY m.created_at, m.user_id COLLATE \"C\"",
            membership_cols!(),
            user_cols!(),
            scim_user_cols!()
        );
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql)).bind(org_id);
        if let Some(value) = value {
            query = query.bind(value);
        }
        query.fetch_all(&self.pool).await.map_err(db_err)?.into_iter().map(rows::scim_member).collect()
    }

    async fn create_scim_member(&self, member: &NewScimMember, audit: &AuditRecord) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let user = &member.user;
        if member.create_user {
            sqlx::query(
                "INSERT INTO users (id, email, name, created_at, last_login_at, suspended_at) \
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(&user.id)
            .bind(&user.email)
            .bind(&user.name)
            .bind(user.created_at)
            .bind(user.last_login_at)
            .bind(user.suspended_at)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        let scim = &member.scim;
        sqlx::query(
            "INSERT INTO org_members (org_id, user_id, role, created_at, suspended_at) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(&scim.org_id)
        .bind(&user.id)
        .bind(member.role.as_str())
        .bind(scim.created_at)
        .bind(member.suspended.then_some(scim.created_at))
        .execute(&mut *tx)
        .await
        .map_err(|e| match db_err(e) {
            Error::Conflict(_) => Error::conflict(format!("{} is already a member", user.email)),
            e => e,
        })?;
        insert_scim_user(&mut tx, scim).await?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn put_scim_user(&self, scim: &ScimUser, audit: &AuditRecord) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let member: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM org_members WHERE org_id = $1 AND user_id = $2 FOR UPDATE")
                .bind(&scim.org_id)
                .bind(&scim.user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        if member.is_none() {
            return Err(Error::not_found(format!("member {}", scim.user_id)));
        }
        insert_scim_user(&mut tx, scim).await?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn scim_groups(&self, org_id: &str) -> Result<Vec<ScimGroup>> {
        let found: Vec<rows::ScimGroupRow> = sqlx::query_as(
            "SELECT team_id, org_id, external_id, created_at, updated_at FROM scim_groups WHERE org_id = $1",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        found.into_iter().map(rows::scim_group).collect()
    }

    async fn put_scim_group(&self, group: &ScimGroup, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO scim_groups (team_id, org_id, external_id, created_at, updated_at) VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (team_id) DO UPDATE SET external_id = excluded.external_id, updated_at = excluded.updated_at",
        )
        .bind(&group.team_id)
        .bind(&group.org_id)
        .bind(&group.external_id)
        .bind(group.created_at)
        .bind(group.updated_at);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn cloud_link(&self) -> Result<Option<CloudLink>> {
        let sql = concat!("SELECT ", cloud_link_cols!(), " FROM cloud_link WHERE id = 1");
        sqlx::query_as(sql).fetch_optional(&self.pool).await.map_err(db_err)?.map(rows::cloud_link).transpose()
    }

    async fn put_cloud_link(&self, link: &CloudLink, audit: &AuditRecord) -> Result<()> {
        let sql = concat!(
            "INSERT INTO cloud_link (id, ",
            cloud_link_cols!(),
            ") VALUES (1, $1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (id) DO UPDATE SET \
             cloud_url = excluded.cloud_url, token_hash = excluded.token_hash, public_url = excluded.public_url, \
             tenant = excluded.tenant, issuer = excluded.issuer, client_id = excluded.client_id, \
             client_secret = excluded.client_secret, dashboard_origin = excluded.dashboard_origin, \
             registered_at = excluded.registered_at, private_key = excluded.private_key"
        );
        let query = sqlx::query(sql)
            .bind(&link.cloud_url)
            .bind(&link.token_hash)
            .bind(&link.public_url)
            .bind(&link.tenant)
            .bind(&link.issuer)
            .bind(&link.client_id)
            .bind(&link.client_secret)
            .bind(&link.dashboard_origin)
            .bind(link.registered_at)
            .bind(&link.private_key);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn sealed_secrets(&self) -> Result<Vec<SealedSecret>> {
        let sso: Vec<(String, Vec<u8>)> =
            sqlx::query_as("SELECT org_id, client_secret FROM sso_connections ORDER BY org_id")
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        let upstreams: Vec<(String, String, Vec<u8>)> = sqlx::query_as(
            "SELECT id, org_id, upstream_password FROM registries WHERE upstream_password IS NOT NULL ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut secrets: Vec<SealedSecret> = sso
            .into_iter()
            .map(|(org_id, value)| SealedSecret {
                kind: SealedKind::SsoClientSecret,
                id: org_id.clone(),
                org_id: Some(org_id),
                value,
            })
            .chain(upstreams.into_iter().map(|(id, org_id, value)| SealedSecret {
                kind: SealedKind::UpstreamPassword,
                id,
                org_id: Some(org_id),
                value,
            }))
            .collect();
        let hooks: Vec<(String, String, Vec<u8>, Option<Vec<u8>>)> =
            sqlx::query_as("SELECT id, org_id, secret, previous_secret FROM webhooks ORDER BY id")
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        for (id, org_id, secret, previous) in hooks {
            if let Some(previous) = previous {
                secrets.push(SealedSecret {
                    kind: SealedKind::WebhookPreviousSecret,
                    id: id.clone(),
                    org_id: Some(org_id.clone()),
                    value: previous,
                });
            }
            secrets.push(SealedSecret { kind: SealedKind::WebhookSecret, id, org_id: Some(org_id), value: secret });
        }
        if let Some(link) = self.cloud_link().await? {
            secrets.extend(link.sealed_secrets());
        }
        Ok(secrets)
    }

    async fn reseal_secret(&self, secret: &SealedSecret, value: &[u8], audit: &AuditRecord) -> Result<bool> {
        let sql = match secret.kind {
            SealedKind::SsoClientSecret => {
                "UPDATE sso_connections SET client_secret = $1 WHERE org_id = $2 AND client_secret = $3"
            }
            SealedKind::UpstreamPassword => {
                "UPDATE registries SET upstream_password = $1 WHERE id = $2 AND upstream_password = $3"
            }
            SealedKind::CloudClientSecret => {
                "UPDATE cloud_link SET client_secret = $1 WHERE 'cloud_link' = $2 AND client_secret = $3"
            }
            SealedKind::CloudPrivateKey => {
                "UPDATE cloud_link SET private_key = $1 WHERE 'cloud_link' = $2 AND private_key = $3"
            }
            SealedKind::WebhookSecret => "UPDATE webhooks SET secret = $1 WHERE id = $2 AND secret = $3",
            SealedKind::WebhookPreviousSecret => {
                "UPDATE webhooks SET previous_secret = $1 WHERE id = $2 AND previous_secret = $3"
            }
        };
        let query = sqlx::query(sql).bind(value).bind(&secret.id).bind(&secret.value);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn session_keys(&self) -> Result<Vec<SessionKey>> {
        let keys: Vec<(String, Vec<u8>, DateTime<Utc>, Option<DateTime<Utc>>)> =
            sqlx::query_as("SELECT id, secret, created_at, verify_until FROM session_keys")
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(keys
            .into_iter()
            .map(|(id, secret, created_at, verify_until)| SessionKey { id, secret, created_at, verify_until })
            .collect())
    }

    async fn add_session_key(
        &self,
        key: &SessionKey,
        previous_until: DateTime<Utc>,
        audit: &AuditRecord,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("DELETE FROM session_keys WHERE verify_until < now()").execute(&mut *tx).await.map_err(db_err)?;
        sqlx::query("UPDATE session_keys SET verify_until = $1 WHERE verify_until IS NULL")
            .bind(previous_until)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        sqlx::query("INSERT INTO session_keys (id, secret, created_at, verify_until) VALUES ($1, $2, $3, $4)")
            .bind(&key.id)
            .bind(&key.secret)
            .bind(key.created_at)
            .bind(key.verify_until)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn release_lease(&self, name: &str, holder: &str) -> Result<()> {
        sqlx::query("DELETE FROM leases WHERE name = $1 AND holder = $2")
            .bind(name)
            .bind(holder)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn upstream_entry(&self, registry_id: &str, key: &str) -> Result<Option<UpstreamEntry>> {
        let sql =
            concat!("SELECT ", upstream_entry_cols!(), " FROM upstream_entries WHERE registry_id = $1 AND key = $2");
        sqlx::query_as(sql)
            .bind(registry_id)
            .bind(key)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::upstream_entry)
            .transpose()
    }

    async fn put_upstream_entry(&self, entry: &UpstreamEntry) -> Result<()> {
        let digest = entry.digest.to_string();
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock_digests(&mut tx, std::slice::from_ref(&digest)).await?;
        if claimed_blob(&mut tx, std::slice::from_ref(&digest)).await?.is_some() {
            return Err(Error::conflict(format!("blob {digest} is being garbage collected; fetch it again")));
        }
        let now = Utc::now();
        sqlx::query(
            "INSERT INTO blobs (digest, size, created_at, referenced_at) VALUES ($1, $2, $3, $3) \
             ON CONFLICT (digest) DO UPDATE SET referenced_at = excluded.referenced_at",
        )
        .bind(&digest)
        .bind(entry.size)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO upstream_entries (registry_id, key, digest, size, etag, fetched_at) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (registry_id, key) DO UPDATE SET digest = excluded.digest, \
             size = excluded.size, etag = excluded.etag, fetched_at = excluded.fetched_at",
        )
        .bind(&entry.registry_id)
        .bind(&entry.key)
        .bind(&digest)
        .bind(entry.size)
        .bind(&entry.etag)
        .bind(entry.fetched_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }

    async fn signature_policy(&self, registry_id: &str) -> Result<Option<SignaturePolicy>> {
        let row: Option<rows::SignaturePolicyRow> =
            sqlx::query_as("SELECT policy, revision, updated_at FROM signature_policies WHERE registry_id = $1")
                .bind(registry_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(row.map(rows::signature_policy))
    }

    async fn put_signature_policy(
        &self,
        registry_id: &str,
        policy: &SignaturePolicy,
        audit: &AuditRecord,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "INSERT INTO signature_policies (registry_id, policy, revision, updated_at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (registry_id) DO UPDATE SET policy = excluded.policy, revision = excluded.revision, \
             updated_at = excluded.updated_at",
        )
        .bind(registry_id)
        .bind(Json(policy))
        .bind(&policy.revision)
        .bind(policy.updated_at.unwrap_or_else(Utc::now))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query("DELETE FROM signature_verdicts WHERE registry_id = $1")
            .bind(registry_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        insert_audit(&mut tx, audit).await?;
        tx.commit().await.map_err(db_err)
    }

    async fn delete_signature_policy(&self, registry_id: &str, audit: &AuditRecord) -> Result<bool> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let deleted = sqlx::query("DELETE FROM signature_policies WHERE registry_id = $1")
            .bind(registry_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?
            .rows_affected();
        sqlx::query("DELETE FROM signature_verdicts WHERE registry_id = $1")
            .bind(registry_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if deleted > 0 {
            insert_audit(&mut tx, audit).await?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(deleted > 0)
    }

    async fn signature_verdict(&self, package_id: &str, digest: &Digest) -> Result<Option<SignatureVerdict>> {
        let sql =
            concat!("SELECT ", verdict_cols!(), " FROM signature_verdicts s WHERE s.package_id = $1 AND s.digest = $2");
        sqlx::query_as(sql)
            .bind(package_id)
            .bind(digest.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .map(rows::signature_verdict)
            .transpose()
    }

    async fn signature_verdicts(&self, package_id: &str) -> Result<Vec<SignatureVerdict>> {
        let sql = concat!("SELECT ", verdict_cols!(), " FROM signature_verdicts s WHERE s.package_id = $1");
        sqlx::query_as(sql)
            .bind(package_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::signature_verdict)
            .collect()
    }

    async fn put_signature_verdict(&self, verdict: &SignatureVerdict) -> Result<()> {
        sqlx::query(
            "INSERT INTO signature_verdicts (package_id, digest, registry_id, version_id, revision, status, details, \
             checked_at) SELECT $1, $2, $3, id, $4, $5, $6, $7 FROM versions WHERE id = $8 AND package_id = $1 \
             ON CONFLICT (package_id, digest) DO UPDATE SET version_id = excluded.version_id, \
             revision = excluded.revision, status = excluded.status, details = excluded.details, \
             checked_at = excluded.checked_at",
        )
        .bind(&verdict.package_id)
        .bind(verdict.digest.as_str())
        .bind(&verdict.registry_id)
        .bind(&verdict.revision)
        .bind(verdict.status.as_str())
        .bind(Json(&verdict.details))
        .bind(verdict.checked_at)
        .bind(&verdict.version_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn delete_signature_verdicts(&self, package_id: &str, digests: Option<&[Digest]>) -> Result<()> {
        let query = match digests {
            None => sqlx::query("DELETE FROM signature_verdicts WHERE package_id = $1").bind(package_id),
            Some(digests) => sqlx::query("DELETE FROM signature_verdicts WHERE package_id = $1 AND digest = ANY($2)")
                .bind(package_id)
                .bind(digests.iter().map(|d| d.to_string()).collect::<Vec<_>>()),
        };
        query.execute(&self.pool).await.map_err(db_err)?;
        Ok(())
    }

    async fn signature_violations(
        &self,
        registry_id: &str,
        revision: &str,
        limit: usize,
    ) -> Result<Vec<(String, SignatureVerdict)>> {
        let sql = concat!(
            "SELECT ",
            verdict_cols!(),
            ", p.name FROM signature_verdicts s JOIN packages p ON p.id = s.package_id \
             WHERE s.registry_id = $1 AND s.revision = $2 AND s.status IN ($3, $4) \
             ORDER BY s.checked_at DESC, s.package_id, s.digest LIMIT $5"
        );
        let rows: Vec<(String, String, String, String, String, String, Json<Value>, DateTime<Utc>, String)> =
            sqlx::query_as(sql)
                .bind(registry_id)
                .bind(revision)
                .bind(VerdictStatus::Unsigned.as_str())
                .bind(VerdictStatus::Invalid.as_str())
                .bind(limit as i64)
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        rows.into_iter()
            .map(|(package_id, digest, registry_id, version_id, revision, status, details, checked_at, name)| {
                let row = (package_id, digest, registry_id, version_id, revision, status, details, checked_at);
                Ok((name, rows::signature_verdict(row)?))
            })
            .collect()
    }

    async fn manifest_parents(&self, package_id: &str, digest: &Digest) -> Result<Vec<Version>> {
        let sql = concat!(
            "SELECT ",
            version_cols!(),
            " FROM versions v JOIN version_refs r ON r.version_id = v.id \
             WHERE v.package_id = $1 AND r.kind = 'manifest' AND r.digest = $2 ORDER BY v.created_at, v.id"
        );
        sqlx::query_as(sql)
            .bind(package_id)
            .bind(digest.as_str())
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(rows::version)
            .collect()
    }

    async fn create_webhook(&self, webhook: &Webhook, audit: &AuditRecord) -> Result<()> {
        let sql = concat!(
            "INSERT INTO webhooks (",
            webhook_cols!(),
            ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)"
        );
        let query = sqlx::query(sql)
            .bind(&webhook.id)
            .bind(&webhook.org_id)
            .bind(&webhook.url)
            .bind(&webhook.description)
            .bind(Json(&webhook.events))
            .bind(&webhook.filter)
            .bind(webhook.enabled)
            .bind(&webhook.disabled_reason)
            .bind(&webhook.secret)
            .bind(&webhook.previous_secret)
            .bind(webhook.previous_secret_until)
            .bind(webhook.failures)
            .bind(webhook.failing_since)
            .bind(webhook.created_at)
            .bind(webhook.updated_at)
            .bind(&webhook.created_by);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn webhook(&self, org_id: &str, id: &str) -> Result<Option<Webhook>> {
        let row: Option<rows::WebhookRow> =
            sqlx::query_as(concat!("SELECT ", webhook_cols!(), " FROM webhooks WHERE org_id = $1 AND id = $2"))
                .bind(org_id)
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        row.map(rows::webhook).transpose()
    }

    async fn list_webhooks(&self, org_id: &str) -> Result<Vec<Webhook>> {
        let rows: Vec<rows::WebhookRow> = sqlx::query_as(concat!(
            "SELECT ",
            webhook_cols!(),
            " FROM webhooks WHERE org_id = $1 ORDER BY created_at, id"
        ))
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(rows::webhook).collect()
    }

    async fn update_webhook(&self, webhook: &Webhook, audit: &AuditRecord) -> Result<bool> {
        let query = sqlx::query(
            "UPDATE webhooks SET url = $1, description = $2, events = $3, filter = $4, enabled = $5, \
             disabled_reason = $6, secret = $7, previous_secret = $8, previous_secret_until = $9, updated_at = $10, \
             failures = CASE WHEN NOT enabled AND $5 THEN 0 ELSE failures END, \
             failing_since = CASE WHEN NOT enabled AND $5 THEN NULL ELSE failing_since END \
             WHERE id = $11",
        )
        .bind(&webhook.url)
        .bind(&webhook.description)
        .bind(Json(&webhook.events))
        .bind(&webhook.filter)
        .bind(webhook.enabled)
        .bind(&webhook.disabled_reason)
        .bind(&webhook.secret)
        .bind(&webhook.previous_secret)
        .bind(webhook.previous_secret_until)
        .bind(webhook.updated_at)
        .bind(&webhook.id);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn delete_webhook(&self, id: &str, audit: &AuditRecord) -> Result<bool> {
        Ok(self.audited(sqlx::query("DELETE FROM webhooks WHERE id = $1").bind(id), audit).await? > 0)
    }

    async fn enqueue_webhook_delivery(&self, delivery: &WebhookDelivery) -> Result<()> {
        sqlx::query(concat!(
            "INSERT INTO webhook_deliveries (",
            delivery_cols!(),
            ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
        ))
        .bind(&delivery.id)
        .bind(&delivery.webhook_id)
        .bind(&delivery.org_id)
        .bind(&delivery.event_id)
        .bind(&delivery.event_type)
        .bind(&delivery.payload)
        .bind(delivery.state.as_str())
        .bind(delivery.attempts)
        .bind(delivery.created_at)
        .bind(delivery.retry_from)
        .bind(delivery.next_attempt_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn webhook_delivery(&self, id: &str) -> Result<Option<WebhookDelivery>> {
        let row: Option<rows::DeliveryRow> =
            sqlx::query_as(concat!("SELECT ", delivery_cols!(), " FROM webhook_deliveries WHERE id = $1"))
                .bind(id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        row.map(rows::delivery).transpose()
    }

    async fn claim_webhook_deliveries(
        &self,
        claim: &str,
        now: DateTime<Utc>,
        lease: TimeDelta,
        limit: usize,
    ) -> Result<Vec<WebhookDelivery>> {
        // SKIP LOCKED: replicas claiming at once each take different rows
        // instead of queueing behind one another; the committed claim then
        // keeps them apart until it expires.
        let rows: Vec<rows::DeliveryRow> = sqlx::query_as(concat!(
            "UPDATE webhook_deliveries SET claim = $1, claimed_until = $2 WHERE id IN (\
             SELECT d.id FROM webhook_deliveries d JOIN webhooks w ON w.id = d.webhook_id \
             WHERE d.state = 'pending' AND d.next_attempt_at <= $3 \
             AND (d.claimed_until IS NULL OR d.claimed_until <= $3) AND (w.enabled OR d.event_type = 'ping') \
             ORDER BY d.next_attempt_at, d.id LIMIT $4 FOR UPDATE OF d SKIP LOCKED) RETURNING ",
            delivery_cols!()
        ))
        .bind(claim)
        .bind(now + lease)
        .bind(now)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        let mut claimed = rows.into_iter().map(rows::delivery).collect::<Result<Vec<_>>>()?;
        claimed.sort_by(|a, b| (a.next_attempt_at, &a.id).cmp(&(b.next_attempt_at, &b.id)));
        Ok(claimed)
    }

    async fn record_webhook_attempt(&self, outcome: &AttemptOutcome) -> Result<AttemptRecorded> {
        let attempt = &outcome.attempt;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let held: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM webhook_deliveries WHERE id = $1 AND claim = $2 FOR UPDATE")
                .bind(&attempt.delivery_id)
                .bind(&outcome.claim)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        if held.is_none() {
            return Ok(AttemptRecorded::default());
        }
        let state = match (attempt.success, outcome.retry_at) {
            (true, _) => DeliveryState::Succeeded,
            (false, Some(_)) => DeliveryState::Pending,
            (false, None) => DeliveryState::Failed,
        };
        sqlx::query(
            "UPDATE webhook_deliveries SET state = $1, attempts = attempts + 1, \
             next_attempt_at = COALESCE($2, next_attempt_at), claim = NULL, claimed_until = NULL WHERE id = $3",
        )
        .bind(state.as_str())
        .bind(outcome.retry_at.filter(|_| !attempt.success))
        .bind(&attempt.delivery_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(concat!(
            "INSERT INTO webhook_attempts (",
            attempt_cols!(),
            ") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)"
        ))
        .bind(&attempt.id)
        .bind(&attempt.delivery_id)
        .bind(&attempt.webhook_id)
        .bind(&attempt.event_id)
        .bind(&attempt.event_type)
        .bind(attempt.at)
        .bind(attempt.status)
        .bind(attempt.latency_ms)
        .bind(attempt.success)
        .bind(&attempt.error)
        .bind(&attempt.response)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let hook = &attempt.webhook_id;
        sqlx::query(
            "DELETE FROM webhook_attempts WHERE webhook_id = $1 AND id < \
             (SELECT id FROM webhook_attempts WHERE webhook_id = $1 ORDER BY id DESC OFFSET $2 LIMIT 1)",
        )
        .bind(hook)
        .bind(outcome.keep_attempts.max(1) - 1)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "DELETE FROM webhook_deliveries d WHERE d.webhook_id = $1 AND d.state <> 'pending' \
             AND NOT EXISTS (SELECT 1 FROM webhook_attempts a WHERE a.delivery_id = d.id)",
        )
        .bind(hook)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut disabled = false;
        if attempt.success {
            sqlx::query("UPDATE webhooks SET failures = 0, failing_since = NULL WHERE id = $1")
                .bind(hook)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        } else {
            let streak: Option<(bool, i64, DateTime<Utc>)> = sqlx::query_as(
                "UPDATE webhooks SET failures = failures + 1, failing_since = COALESCE(failing_since, $1) \
                 WHERE id = $2 RETURNING enabled, failures, failing_since",
            )
            .bind(attempt.at)
            .bind(hook)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
            if let Some((true, failures, since)) = streak
                && failures >= outcome.disable_after_failures
                && since <= attempt.at - outcome.disable_after
            {
                sqlx::query(
                    "UPDATE webhooks SET enabled = FALSE, disabled_reason = 'failing', updated_at = $1 WHERE id = $2",
                )
                .bind(attempt.at)
                .bind(hook)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                let mut audit = outcome.disable_audit.clone();
                audit.details["failures"] = serde_json::json!(failures);
                audit.details["failing_since"] = serde_json::json!(since);
                insert_audit(&mut tx, &audit).await?;
                disabled = true;
            }
        }
        tx.commit().await.map_err(db_err)?;
        Ok(AttemptRecorded { recorded: true, disabled })
    }

    async fn webhook_attempts(&self, webhook_id: &str, limit: usize) -> Result<Vec<WebhookAttempt>> {
        let rows: Vec<rows::AttemptRow> = sqlx::query_as(concat!(
            "SELECT ",
            attempt_cols!(),
            " FROM webhook_attempts WHERE webhook_id = $1 ORDER BY id DESC LIMIT $2"
        ))
        .bind(webhook_id)
        .bind(limit as i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(rows::attempt).collect()
    }

    async fn redeliver_webhook(&self, delivery_id: &str, audit: &AuditRecord) -> Result<bool> {
        let query = sqlx::query(
            "UPDATE webhook_deliveries SET state = 'pending', retry_from = $1, next_attempt_at = $1, claim = NULL, \
             claimed_until = NULL WHERE id = $2",
        )
        .bind(Utc::now())
        .bind(delivery_id);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn instance_admins(&self) -> Result<Vec<InstanceAdmin>> {
        let sql = concat!(
            "SELECT ",
            user_cols!(),
            ", a.granted_at, a.granted_by FROM instance_admins a JOIN users u ON u.id = a.user_id ORDER BY u.email, u.id"
        );
        let found: Vec<(
            String,
            String,
            Option<String>,
            DateTime<Utc>,
            Option<DateTime<Utc>>,
            Option<DateTime<Utc>>,
            DateTime<Utc>,
            Option<String>,
        )> = sqlx::query_as(sql).fetch_all(&self.pool).await.map_err(db_err)?;
        found
            .into_iter()
            .map(|(id, email, name, created_at, last_login_at, suspended_at, granted_at, granted_by)| {
                Ok(InstanceAdmin {
                    user: rows::user((id, email, name, created_at, last_login_at, suspended_at))?,
                    granted_at,
                    granted_by,
                })
            })
            .collect()
    }

    async fn is_instance_admin(&self, user_id: &str) -> Result<bool> {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM instance_admins WHERE user_id = $1)")
            .bind(user_id)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)
    }

    async fn grant_instance_admin(&self, user_id: &str, granted_by: Option<&str>, audit: &AuditRecord) -> Result<bool> {
        if self.user(user_id).await?.is_none() {
            return Err(Error::NotFound(format!("user {user_id}")));
        }
        let query = sqlx::query(
            "INSERT INTO instance_admins (user_id, granted_at, granted_by) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(Utc::now())
        .bind(granted_by);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn revoke_instance_admin(&self, user_id: &str, audit: &AuditRecord) -> Result<bool> {
        let query = sqlx::query("DELETE FROM instance_admins WHERE user_id = $1").bind(user_id);
        Ok(self.audited(query, audit).await? > 0)
    }

    async fn revoke_instance_admin_unless_last(&self, user_id: &str, audit: &AuditRecord) -> Result<AdminRevoke> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Locking every holder makes a concurrent revoke wait, then count
        // what this one left.
        let holders: Vec<String> = sqlx::query_scalar("SELECT user_id FROM instance_admins FOR UPDATE")
            .fetch_all(&mut *tx)
            .await
            .map_err(db_err)?;
        let outcome = if !holders.iter().any(|h| h == user_id) {
            AdminRevoke::NotAdmin
        } else if holders.len() == 1 {
            AdminRevoke::Last
        } else {
            sqlx::query("DELETE FROM instance_admins WHERE user_id = $1")
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            insert_audit(&mut tx, audit).await?;
            AdminRevoke::Revoked
        };
        tx.commit().await.map_err(db_err)?;
        Ok(outcome)
    }

    async fn org_security(&self, org_id: &str) -> Result<Option<OrgSecurity>> {
        let row: Option<(String, bool, Option<Json<Vec<String>>>, DateTime<Utc>, Option<String>)> = sqlx::query_as(
            "SELECT org_id, require_two_factor, allowed_methods, updated_at, updated_by FROM org_security WHERE org_id = $1",
        )
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(row.map(|(org_id, require_two_factor, allowed_methods, updated_at, updated_by)| OrgSecurity {
            org_id,
            require_two_factor,
            allowed_methods: allowed_methods.map(|Json(methods)| methods),
            updated_at,
            updated_by,
        }))
    }

    async fn put_org_security(&self, security: &OrgSecurity, audit: &AuditRecord) -> Result<()> {
        let query = sqlx::query(
            "INSERT INTO org_security (org_id, require_two_factor, allowed_methods, updated_at, updated_by) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (org_id) DO UPDATE SET \
             require_two_factor = excluded.require_two_factor, allowed_methods = excluded.allowed_methods, \
             updated_at = excluded.updated_at, updated_by = excluded.updated_by",
        )
        .bind(&security.org_id)
        .bind(security.require_two_factor)
        .bind(security.allowed_methods.as_ref().map(Json))
        .bind(security.updated_at)
        .bind(&security.updated_by);
        self.audited(query, audit).await?;
        Ok(())
    }

    async fn user_tokens(&self, user_id: &str) -> Result<Vec<Token>> {
        let sql = concat!("SELECT ", token_cols!(), " FROM tokens WHERE user_id = $1 ORDER BY created_at, id");
        sqlx::query_as(sql)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?
            .into_iter()
            .map(|row| rows::token(row).map(|(token, _)| token))
            .collect()
    }

    async fn audit_export_cursors(&self, sink: &str) -> Result<Vec<AuditExportCursor>> {
        let rows: Vec<rows::AuditExportCursorRow> = sqlx::query_as(
            "SELECT sink, chain, seq, hash, updated_at FROM audit_export_cursors WHERE sink = $1 ORDER BY chain",
        )
        .bind(sink)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.into_iter().map(rows::audit_export_cursor).collect()
    }

    async fn advance_audit_export_cursor(&self, from: Option<i64>, to: &AuditExportCursor) -> Result<bool> {
        let query = match from {
            None => sqlx::query(
                "INSERT INTO audit_export_cursors (sink, chain, seq, hash, updated_at) VALUES ($1, $2, $3, $4, $5) \
                 ON CONFLICT DO NOTHING",
            ),
            Some(_) => sqlx::query(
                "UPDATE audit_export_cursors SET seq = $3, hash = $4, updated_at = $5 \
                 WHERE sink = $1 AND chain = $2 AND seq = $6",
            ),
        };
        let mut query = query.bind(&to.sink).bind(&to.chain).bind(to.seq).bind(&to.hash).bind(to.updated_at);
        if let Some(from) = from {
            query = query.bind(from);
        }
        Ok(query.execute(&self.pool).await.map_err(db_err)?.rows_affected() > 0)
    }
}
