//! Tenants: a slug that names a linked registry server. The owner creates
//! one, gets a registration token for the server, and watches it register.

use std::{sync::Arc, time::Duration as StdDuration};

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use carrack_core::{
    Error,
    auth::hash_secret,
    model::{new_id, validate_slug},
};
use carrack_oidc::random_secret;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Cloud, accounts::Caller, audit, credentials::REGISTRATION_PREFIX, db::db_err, error::ApiError};

/// How long a registration token works.
const REGISTRATION_TTL: Duration = Duration::hours(24);
/// Slugs that name the cloud's own hosts rather than tenants.
const RESERVED: &[&str] = &["api", "app", "auth", "cloud", "dashboard", "docs", "login", "mail", "status", "www"];

#[derive(sqlx::FromRow)]
pub struct Tenant {
    pub id: String,
    pub slug: String,
    pub display_name: String,
    pub owner_id: String,
    pub server_url: Option<String>,
    pub registered_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

macro_rules! tenant_cols {
    () => {
        "id, slug, display_name, owner_id, server_url, registered_at, created_at"
    };
}
pub(crate) use tenant_cols;

#[derive(Serialize)]
pub struct TenantView {
    slug: String,
    display_name: String,
    state: &'static str,
    api_url: Option<String>,
    registry_url: Option<String>,
    dashboard_url: Option<String>,
    created_at: DateTime<Utc>,
    registered_at: Option<DateTime<Utc>>,
}

impl Tenant {
    pub fn view(&self, cloud: &Cloud) -> TenantView {
        TenantView {
            slug: self.slug.clone(),
            display_name: self.display_name.clone(),
            state: if self.server_url.is_some() { "active" } else { "pending" },
            api_url: self.server_url.clone(),
            registry_url: self.server_url.clone(),
            dashboard_url: cloud.config.tenant_dashboard(&self.slug),
            created_at: self.created_at,
            registered_at: self.registered_at,
        }
    }

    /// What anyone may know about an active tenant.
    pub fn public(&self) -> Value {
        json!({
            "slug": self.slug,
            "api_url": self.server_url,
            "registry_url": self.server_url,
            "display_name": self.display_name,
        })
    }
}

/// A new registration token, and the hash and expiry to store.
pub fn registration_token() -> (String, String, DateTime<Utc>) {
    let token = format!("{REGISTRATION_PREFIX}{}", random_secret());
    let hash = hash_secret(&token);
    (token, hash, Utc::now() + REGISTRATION_TTL)
}

async fn owned(cloud: &Cloud, caller: &Caller, slug: &str) -> Result<Tenant, ApiError> {
    let tenant: Option<Tenant> = sqlx::query_as(concat!("SELECT ", tenant_cols!(), " FROM tenants WHERE slug = $1"))
        .bind(slug)
        .fetch_optional(&cloud.db)
        .await
        .map_err(db_err)?;
    match tenant {
        Some(tenant) if tenant.owner_id == caller.user.id => Ok(tenant),
        _ => Err(Error::not_found(format!("tenant {slug}")).into()),
    }
}

/// `GET /v1/primary`: the hosted server.
pub async fn primary(State(cloud): State<Arc<Cloud>>) -> Result<Json<Value>, ApiError> {
    let primary =
        cloud.config.primary_server.as_ref().ok_or_else(|| Error::not_found("this cloud has no hosted server"))?;
    let trim = |url: &url::Url| url.as_str().trim_end_matches('/').to_owned();
    Ok(Json(json!({ "api_url": trim(&primary.api_url), "registry_url": trim(&primary.registry_url) })))
}

/// `GET /v1/tenants/{slug}`: the public lookup of an active tenant.
pub async fn lookup(State(cloud): State<Arc<Cloud>>, Path(slug): Path<String>) -> Result<Response, ApiError> {
    let tenant: Option<Tenant> =
        sqlx::query_as(concat!("SELECT ", tenant_cols!(), " FROM tenants WHERE slug = $1 AND server_url IS NOT NULL"))
            .bind(&slug)
            .fetch_optional(&cloud.db)
            .await
            .map_err(db_err)?;
    let tenant = tenant.ok_or_else(|| Error::not_found(format!("tenant {slug}")))?;
    Ok(([("cache-control", "public, max-age=60")], Json(tenant.public())).into_response())
}

pub async fn list(State(cloud): State<Arc<Cloud>>, caller: Caller) -> Result<Json<Vec<TenantView>>, ApiError> {
    let tenants: Vec<Tenant> =
        sqlx::query_as(concat!("SELECT ", tenant_cols!(), " FROM tenants WHERE owner_id = $1 ORDER BY slug"))
            .bind(&caller.user.id)
            .fetch_all(&cloud.db)
            .await
            .map_err(db_err)?;
    Ok(Json(tenants.iter().map(|t| t.view(&cloud)).collect()))
}

#[derive(Deserialize)]
pub struct CreateTenant {
    slug: String,
    display_name: Option<String>,
}

pub async fn create(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Json(body): Json<CreateTenant>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let slug = body.slug.trim().to_owned();
    validate_slug("tenant", &slug)?;
    if !(3..=40).contains(&slug.len()) || RESERVED.contains(&slug.as_str()) {
        return Err(Error::invalid(format!("{slug} is reserved or not 3 to 40 characters")).into());
    }
    let display_name = body.display_name.map(|n| n.trim().to_owned()).filter(|n| !n.is_empty()).unwrap_or(slug.clone());
    let (token, hash, expires_at) = registration_token();
    let tenant = Tenant {
        id: new_id(),
        slug,
        display_name,
        owner_id: caller.user.id.clone(),
        server_url: None,
        registered_at: None,
        created_at: Utc::now(),
    };
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO tenants (id, slug, display_name, owner_id, registration_token_hash, registration_token_expires_at, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&tenant.id)
    .bind(&tenant.slug)
    .bind(&tenant.display_name)
    .bind(&tenant.owner_id)
    .bind(&hash)
    .bind(expires_at)
    .bind(tenant.created_at)
    .execute(&mut *tx)
    .await
    .map_err(|e| match db_err(e) {
        Error::Conflict(_) => Error::conflict(format!("tenant {} already exists", tenant.slug)),
        other => other,
    })?;
    let details = json!({ "tenant_id": tenant.id, "display_name": tenant.display_name });
    audit::append(&mut tx, &audit::record(caller.actor(), &caller.origin, "tenant.create", &tenant.slug, details))
        .await?;
    tx.commit().await.map_err(db_err)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "tenant": tenant.view(&cloud), "registration_token": token, "expires_at": expires_at })),
    ))
}

/// `POST /v1/tenants/{slug}/registration-token`: a new token; the previous
/// one stops working. Registering again with it moves the tenant to the
/// server that uses it and replaces the server's client secret.
pub async fn rotate(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(slug): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let tenant = owned(&cloud, &caller, &slug).await?;
    let (token, hash, expires_at) = registration_token();
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE tenants SET registration_token_hash = $2, registration_token_expires_at = $3 WHERE id = $1")
        .bind(&tenant.id)
        .bind(&hash)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let record = audit::record(caller.actor(), &caller.origin, "tenant.registration_token.rotate", &slug, json!({}));
    audit::append(&mut tx, &record).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(Json(json!({ "registration_token": token, "expires_at": expires_at })))
}

/// `DELETE /v1/tenants/{slug}`: deregisters the server; its sign-ins stop.
pub async fn remove(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(slug): Path<String>,
) -> Result<StatusCode, ApiError> {
    let tenant = owned(&cloud, &caller, &slug).await?;
    let mut tx = cloud.db.begin().await.map_err(db_err)?;
    sqlx::query("DELETE FROM tenants WHERE id = $1").bind(&tenant.id).execute(&mut *tx).await.map_err(db_err)?;
    let details = json!({ "tenant_id": tenant.id, "server_url": tenant.server_url });
    audit::append(&mut tx, &audit::record(caller.actor(), &caller.origin, "tenant.delete", &slug, details)).await?;
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/tenants/{slug}/status`: pending until a server registers, then
/// active while its health check answers, else unreachable.
pub async fn status(
    State(cloud): State<Arc<Cloud>>,
    caller: Caller,
    Path(slug): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let tenant = owned(&cloud, &caller, &slug).await?;
    let Some(server_url) = &tenant.server_url else {
        return Ok(Json(json!({ "state": "pending" })));
    };
    let health = format!("{}/healthz", server_url.trim_end_matches('/'));
    let healthy = match cloud.http.get(&health) {
        Ok(request) => {
            request.timeout(StdDuration::from_secs(5)).send().await.is_ok_and(|response| response.status().is_success())
        }
        Err(_) => false,
    };
    Ok(Json(json!({
        "state": if healthy { "active" } else { "unreachable" },
        "server_url": server_url,
        "registered_at": tenant.registered_at,
    })))
}
