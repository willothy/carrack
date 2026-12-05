//! Gantry Cloud, the control plane: who people are, and where their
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

mod accounts;
mod api;
mod audit;
mod config;
mod credentials;
mod db;
mod dns;
mod error;
mod keys;
mod login;
mod mail;
mod oauth;
mod pages;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    extract::{ConnectInfo, FromRequestParts},
    http::{HeaderValue, Method, header, request::Parts},
};
use gantry_oidc::Oidc;
use sqlx::PgPool;
use tower_http::{
    cors::{AllowOrigin, CorsLayer},
    trace::TraceLayer,
};
use url::Url;

pub use self::{
    config::{Config, GitHub, Google, PrimaryServer},
    dns::Dns,
    mail::{Mail, Mailer},
};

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
    pub(crate) http: gantry_outbound::Client,
}

impl Cloud {
    /// Connects to Postgres, applies migrations, registers the hosted
    /// server's client, and makes sure there is a signing key.
    pub async fn connect(database_url: &str, max_connections: u32, config: Config) -> anyhow::Result<Arc<Self>> {
        let db = db::connect(database_url, max_connections).await?;
        let http = config.outbound.client(reqwest::Client::builder().timeout(Duration::from_secs(10)), false);
        let cloud = Arc::new(Self {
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

    /// Generates a new signing key and signs with it from now on. Tokens
    /// signed with the previous keys keep verifying for a day.
    pub async fn rotate_signing_key(&self) -> gantry_core::Result<String> {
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
    pub async fn verify_audit(&self) -> gantry_core::Result<usize> {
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
            .merge(cross_origin)
            .merge(oauth::router())
            .merge(login::router())
            .with_state(self.clone())
            .layer(TraceLayer::new_for_http().make_span_with(|request: &axum::extract::Request| {
                tracing::debug_span!("request", method = %request.method(), path = request.uri().path())
            }))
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
        let forwarded = cloud
            .config
            .trust_proxy_headers
            .then(|| {
                parts.headers.get("x-forwarded-for")?.to_str().ok()?.split(',').next().map(|s| s.trim().to_owned())
            })
            .flatten();
        let peer = parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|ConnectInfo(addr)| addr.ip().to_string());
        Ok(Self {
            ip: forwarded.or(peer),
            user_agent: parts.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).map(str::to_owned),
        })
    }
}
