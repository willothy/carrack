//! Carrack Cloud, the control plane: who people are, and where their
//! registries live.
//!
//! - **Accounts.** People sign in with GitHub, Google, an email link, or
//!   their company's OIDC provider (federation, for companies that proved
//!   their email domains with a DNS record). Identities are keyed by provider
//!   and subject; a verified email links them to one account.
//! - **OpenID Connect provider.** Every registry server in cloud mode, and
//!   the dashboard, is a client: discovery, rotating signing keys, and the
//!   authorization code flow with PKCE.
//! - **Tenants.** A slug maps to a registry server. Its owner gets a
//!   registration token; the server registers its public URL with it, proves
//!   it answers there, and receives its OIDC client.
//!
//! Authorization stays on the registry servers: the cloud only says who the
//! user is. Every mutation is audited in one hash chain.

mod account;
mod accounts;
mod api;
mod audit;
mod config;
mod credentials;
mod db;
mod error;
mod keys;
mod login;
mod mail;
mod oauth;
mod pages;
mod reseal;
mod scim;
mod sso;
mod two_factor;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{ConnectInfo, FromRequestParts, State},
    http::{HeaderValue, Method, StatusCode, header, request::Parts},
};
use carrack_oidc::Oidc;
use sqlx::PgPool;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};
use url::Url;

pub use carrack_outbound::dns::Dns;

pub use self::{
    config::{Config, GitHub, Google, PrimaryServer},
    mail::{Mail, Mailer},
    reseal::Rotation,
};

/// Connects to the cloud's database (`password` replacing any in the URL)
/// and applies migrations.
pub async fn connect_database(url: &str, password: Option<&str>, max_connections: u32) -> anyhow::Result<PgPool> {
    Ok(db::connect(db::options(url, password)?, max_connections).await?)
}

/// The wrapped KMS data key stored as `name`, or `init` once stored: the
/// store [`carrack_config::keyring::KeyringConfig::open`] needs.
pub async fn stored_data_key(db: &PgPool, name: &str, init: Vec<u8>) -> carrack_core::Result<Vec<u8>> {
    db::stored_data_key(db, name, init).await
}

/// The cloud's shared state.
pub struct Cloud {
    pub(crate) db: PgPool,
    pub(crate) config: Config,
    /// The OIDC issuer: the public URL without a trailing slash.
    pub(crate) issuer: String,
    /// Upstream IdPs (Google, companies), through the outbound policy.
    pub(crate) oidc: Oidc,
    /// Everything else outbound (GitHub, registration callbacks, health
    /// checks), through the outbound policy, following no redirects.
    pub(crate) http: carrack_outbound::Client,
    /// Passkeys and security keys, for the relying party
    /// `Config::webauthn_rp_id`; `None` when the public URL cannot be one.
    pub(crate) webauthn: Option<webauthn_rs::Webauthn>,
}

impl Cloud {
    /// Connects to Postgres, applies migrations, registers the hosted
    /// server's client, and makes sure there is a signing key.
    pub async fn connect(database_url: &str, max_connections: u32, config: Config) -> anyhow::Result<Arc<Self>> {
        let db = db::connect(db::options(database_url, None)?, max_connections).await?;
        Self::open(db, config).await
    }

    /// The cloud on a database [`connect_database`] opened.
    pub async fn open(db: PgPool, config: Config) -> anyhow::Result<Arc<Self>> {
        let http = config.outbound.client(reqwest::Client::builder().timeout(Duration::from_secs(10)), false);
        let webauthn = webauthn(&config);
        let cloud = Arc::new(Self {
            webauthn,
            db,
            issuer: config.public_url.as_str().trim_end_matches('/').to_owned(),
            oidc: Oidc::new(&config.outbound),
            http,
            config,
        });
        oauth::clients::seed_primary(&cloud).await?;
        keys::ensure_current(&cloud).await?;
        Ok(cloud)
    }

    /// The keyring sealing signing keys and company IdP client secrets.
    pub fn encryption_key(&self) -> &carrack_core::encryption::EncryptionKey {
        &self.config.encryption_key
    }

    /// Registers the hosted server's client again, after its secret changed.
    pub async fn seed_primary(&self) -> carrack_core::Result<()> {
        oauth::clients::seed_primary(self).await
    }

    /// Makes new database connections use `url` and `password` (rotated
    /// credentials); open connections keep theirs until they close.
    pub fn set_database_credentials(&self, url: &str, password: Option<&str>) -> carrack_core::Result<()> {
        self.db.set_connect_options(db::options(url, password)?);
        Ok(())
    }

    /// Re-encrypts every sealed value (signing keys, company IdP client
    /// secrets) under the keyring's active key, audited.
    pub async fn rotate_encryption(&self) -> carrack_core::Result<Rotation> {
        reseal::rotate(self).await
    }

    /// Generates a new signing key and signs with it from now on. Tokens
    /// signed with the previous keys keep verifying for a day.
    pub async fn rotate_signing_key(&self) -> carrack_core::Result<String> {
        keys::rotate(self).await
    }

    /// Rotates the signing key whenever the current one is older than
    /// `Config::key_rotation`, checking hourly.
    pub fn rotate_keys_periodically(self: &Arc<Self>) {
        let cloud = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(3600)).await;
                if let Err(err) = keys::ensure_current(&cloud).await {
                    tracing::error!(error = %err, "signing key rotation failed");
                }
            }
        });
    }

    /// Recomputes the audit chain; returns how many events it holds.
    pub async fn verify_audit(&self) -> carrack_core::Result<usize> {
        audit::verify(self).await
    }

    pub fn router(self: &Arc<Self>) -> Router {
        let cors_origins = self.config.dashboard_origins();
        let dev = self.config.dev;
        let cors = CorsLayer::new()
            .allow_origin(AllowOrigin::predicate(move |origin: &HeaderValue, _| {
                let Some(origin) = origin.to_str().ok().and_then(|o| Url::parse(o).ok()) else { return false };
                cors_origins.iter().any(|allowed| allowed.origin() == origin.origin())
                    || (dev && config::is_localhost(&origin))
            }))
            .allow_methods([Method::GET, Method::POST, Method::PUT, Method::DELETE])
            .allow_headers([header::AUTHORIZATION, header::CONTENT_TYPE])
            .max_age(Duration::from_secs(600));
        let cross_origin = api::router().merge(oauth::token_router()).layer(cors);
        Router::new()
            .route("/healthz", axum::routing::get(|| async { "ok" }))
            .route("/readyz", axum::routing::get(readyz))
            .route(pages::BLOBATAR_PATH, axum::routing::get(pages::blobatar_js))
            .merge(cross_origin)
            .merge(oauth::router())
            .merge(login::router())
            .merge(account::router())
            .merge(scim::router())
            .with_state(self.clone())
            .layer(TraceLayer::new_for_http().make_span_with(|request: &axum::extract::Request| {
                tracing::debug_span!("request", method = %request.method(), path = request.uri().path())
            }))
    }
}

/// `/readyz`: the database answers a query within five seconds. Load
/// balancers route by it; `/healthz` only says the process serves HTTP.
async fn readyz(State(cloud): State<Arc<Cloud>>) -> (StatusCode, &'static str) {
    match tokio::time::timeout(Duration::from_secs(5), sqlx::query("SELECT 1").execute(&cloud.db)).await {
        Ok(Ok(_)) => (StatusCode::OK, "ready"),
        Ok(Err(err)) => {
            tracing::warn!(error = %err, "readiness check failed: database");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
        }
        Err(_) => {
            tracing::warn!("readiness check timed out: database");
            (StatusCode::SERVICE_UNAVAILABLE, "database unavailable")
        }
    }
}

/// The WebAuthn relying party: `Config::webauthn_rp_id` (the public URL's
/// host by default) at the public URL's origin.
fn webauthn(config: &Config) -> Option<webauthn_rs::Webauthn> {
    let rp_id = config.webauthn_rp_id.clone().or_else(|| config.public_url.domain().map(str::to_owned))?;
    let built = webauthn_rs::WebauthnBuilder::new(&rp_id, &config.public_url)
        .and_then(|builder| builder.rp_name("Carrack").build());
    match built {
        Ok(webauthn) => Some(webauthn),
        Err(err) => {
            tracing::warn!(rp_id, error = %err, "passkeys are off: the relying party id does not fit the public URL");
            None
        }
    }
}

/// Where a request came from, for audit events.
#[derive(Clone, Debug, Default)]
pub(crate) struct Origin {
    pub ip: Option<String>,
    pub user_agent: Option<String>,
}

impl FromRequestParts<Arc<Cloud>> for Origin {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(parts: &mut Parts, cloud: &Arc<Cloud>) -> Result<Self, Self::Rejection> {
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|ConnectInfo(addr)| addr.ip());
        Ok(Self {
            ip: cloud.config.client_ip.resolve(&parts.headers, peer).map(|ip| ip.to_string()),
            user_agent: parts.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned),
        })
    }
}
