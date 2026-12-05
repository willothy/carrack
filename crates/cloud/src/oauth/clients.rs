//! Registered OIDC clients.

use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::STANDARD};
use carrack_core::{Result, auth::hash_secret};
use chrono::Utc;
use serde_json::Value;
use sqlx::types::Json;
use url::Url;

use crate::{Cloud, config::is_localhost, credentials, db::db_err};

/// The dashboard's public client id.
pub const DASHBOARD: &str = "carrack-dashboard";

pub enum Client {
    /// The dashboard: public, PKCE only, may ask for the `cloud` scope.
    Dashboard,
    /// A registry server, authenticating with its key (`jwks`) or, if
    /// registered before keys and not rolled since, its secret.
    Server { id: String, secret_hash: Option<String>, jwks: Option<Value>, redirect_uris: Vec<String> },
}

impl Client {
    pub fn id(&self) -> &str {
        match self {
            Self::Dashboard => DASHBOARD,
            Self::Server { id, .. } => id,
        }
    }

    pub fn redirect_allowed(&self, cloud: &Cloud, uri: &str) -> bool {
        match self {
            Self::Dashboard => {
                let Ok(url) = Url::parse(uri) else { return false };
                let primary = cloud.config.primary_host.as_ref().is_some_and(|host| {
                    url.scheme() == "https"
                        && url.host_str() == Some(host.as_str())
                        && url.port().is_none()
                        && url.path() == "/cloud/callback"
                });
                url.fragment().is_none() && (primary || (cloud.config.dev && is_localhost(&url)))
            }
            Self::Server { redirect_uris, .. } => redirect_uris.iter().any(|allowed| allowed == uri),
        }
    }
}

/// A server client's secret hash, key set, and redirect URIs.
type ClientRow = (Option<String>, Option<Json<Value>>, Json<Vec<String>>);

pub async fn find(cloud: &Cloud, id: &str) -> Result<Option<Client>> {
    if id == DASHBOARD {
        return Ok(Some(Client::Dashboard));
    }
    let row: Option<ClientRow> =
        sqlx::query_as("SELECT secret_hash, jwks, redirect_uris FROM oauth_clients WHERE id = $1")
            .bind(id)
            .fetch_optional(&cloud.db)
            .await
            .map_err(db_err)?;
    Ok(row.and_then(|(secret_hash, jwks, redirect_uris)| {
        let jwks = jwks.map(|j| j.0);
        (secret_hash.is_some() || jwks.is_some()).then(|| Client::Server {
            id: id.to_owned(),
            secret_hash,
            jwks,
            redirect_uris: redirect_uris.0,
        })
    }))
}

/// A server's redirect URI: its `/auth/callback`.
pub fn server_callback(public_url: &Url) -> String {
    format!("{}/auth/callback", public_url.as_str().trim_end_matches('/'))
}

/// Registers (or updates) the hosted server's client from the configuration.
pub async fn seed_primary(cloud: &Cloud) -> Result<()> {
    let Some(primary) = &cloud.config.primary_server else { return Ok(()) };
    sqlx::query(
        "INSERT INTO oauth_clients (id, secret_hash, kind, redirect_uris, created_at) VALUES ($1, $2, 'primary', $3, $4) \
         ON CONFLICT (id) DO UPDATE SET secret_hash = excluded.secret_hash, redirect_uris = excluded.redirect_uris",
    )
    .bind(&primary.client_id)
    .bind(hash_secret(&primary.client_secret.get()))
    .bind(Json(vec![server_callback(&primary.api_url)]))
    .bind(Utc::now())
    .execute(&cloud.db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// The client's credentials from `Authorization: Basic` or the form.
pub fn credentials_from(
    headers: &HeaderMap,
    form_id: Option<&str>,
    form_secret: Option<&str>,
) -> Option<(String, Option<String>)> {
    let basic = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Basic "))
        .and_then(|v| STANDARD.decode(v.trim()).ok())
        .and_then(|v| String::from_utf8(v).ok());
    if let Some((id, secret)) = basic.as_deref().and_then(|v| v.split_once(':')) {
        let decode =
            |s: &str| url::form_urlencoded::parse(format!("x={s}").as_bytes()).next().map(|(_, v)| v.into_owned());
        return Some((decode(id)?, decode(secret)));
    }
    Some((form_id?.to_owned(), form_secret.map(str::to_owned)))
}

/// Whether `secret` is the client's.
pub fn authenticates(client: &Client, secret: Option<&str>) -> bool {
    match client {
        Client::Dashboard => true,
        Client::Server { secret_hash: Some(hash), .. } => secret.is_some_and(|s| credentials::matches(s, hash)),
        Client::Server { secret_hash: None, .. } => false,
    }
}
