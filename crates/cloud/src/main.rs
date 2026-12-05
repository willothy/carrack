use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, bail};
use clap::Parser;
use gantry_cloud::{Cloud, Config, Dns, GitHub, Google, Mailer, PrimaryServer};
use gantry_core::{encryption::EncryptionKey, gc::Period};
use ipnet::IpNet;
use url::Url;

/// Gantry Cloud: accounts, sign-in, the OpenID Connect provider for Gantry
/// registry servers, and the tenant registry.
#[derive(Parser)]
#[command(name = "gantry-cloud", version)]
struct Args {
    /// Address to listen on.
    #[arg(long, env = "GANTRY_CLOUD_LISTEN", default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    /// Where people and registry servers reach the cloud; also the OIDC
    /// issuer (https://cloud.gantry.dev).
    #[arg(long, env = "GANTRY_CLOUD_PUBLIC_URL")]
    public_url: Url,
    /// The cloud's Postgres database (postgres://user:pass@host/db).
    #[arg(long, env = "GANTRY_CLOUD_DATABASE_URL", hide_env_values = true)]
    database_url: String,
    #[arg(long, env = "GANTRY_CLOUD_DATABASE_MAX_CONNECTIONS", default_value_t = 16)]
    database_max_connections: u32,
    /// Base64 of a 32-byte key that seals signing keys and company IdP
    /// client secrets (`openssl rand -base64 32`).
    #[arg(long, env = "GANTRY_ENCRYPTION_KEY", hide_env_values = true)]
    encryption_key: EncryptionKey,
    /// GitHub OAuth app for "Continue with GitHub".
    #[arg(long, env = "GANTRY_CLOUD_GITHUB_CLIENT_ID")]
    github_client_id: Option<String>,
    #[arg(long, env = "GANTRY_CLOUD_GITHUB_CLIENT_SECRET", hide_env_values = true)]
    github_client_secret: Option<String>,
    #[arg(long, env = "GANTRY_CLOUD_GITHUB_URL", default_value = "https://github.com")]
    github_url: Url,
    #[arg(long, env = "GANTRY_CLOUD_GITHUB_API_URL", default_value = "https://api.github.com")]
    github_api_url: Url,
    /// Google OAuth client for "Continue with Google".
    #[arg(long, env = "GANTRY_CLOUD_GOOGLE_CLIENT_ID")]
    google_client_id: Option<String>,
    #[arg(long, env = "GANTRY_CLOUD_GOOGLE_CLIENT_SECRET", hide_env_values = true)]
    google_client_secret: Option<String>,
    #[arg(long, env = "GANTRY_CLOUD_GOOGLE_ISSUER", default_value = "https://accounts.google.com")]
    google_issuer: String,
    /// SMTP server for sign-in links: smtps://user:pass@host or
    /// smtp://host:port. Unset, links are only logged, which needs
    /// GANTRY_CLOUD_DEV.
    #[arg(long, env = "GANTRY_CLOUD_SMTP_URL", hide_env_values = true)]
    smtp_url: Option<String>,
    #[arg(long, env = "GANTRY_CLOUD_MAIL_FROM", default_value = "Gantry <no-reply@gantry.dev>")]
    mail_from: String,
    /// Comma-separated CIDRs that outbound requests (company IdPs, GitHub,
    /// registry servers registering) may reach besides public addresses.
    #[arg(long, env = "GANTRY_OUTBOUND_ALLOW_CIDRS", value_delimiter = ',')]
    outbound_allow_cidrs: Vec<IpNet>,
    /// The hosted dashboard's host (app.gantry.dev).
    #[arg(long, env = "GANTRY_CLOUD_PRIMARY_HOST")]
    primary_host: Option<String>,
    /// Tenants' dashboards live at <slug>.<this domain> (gantry.dev).
    #[arg(long, env = "GANTRY_CLOUD_TENANT_DOMAIN")]
    tenant_domain: Option<String>,
    /// The hosted registry server's URL, and its OIDC client below.
    #[arg(long, env = "GANTRY_CLOUD_PRIMARY_API_URL")]
    primary_api_url: Option<Url>,
    /// Defaults to the API URL.
    #[arg(long, env = "GANTRY_CLOUD_PRIMARY_REGISTRY_URL")]
    primary_registry_url: Option<Url>,
    #[arg(long, env = "GANTRY_CLOUD_PRIMARY_CLIENT_ID")]
    primary_client_id: Option<String>,
    #[arg(long, env = "GANTRY_CLOUD_PRIMARY_CLIENT_SECRET", hide_env_values = true)]
    primary_client_secret: Option<String>,
    /// Development: log sign-in links instead of mailing them, let
    /// dashboards on http://localhost sign in, and drop Secure from cookies.
    #[arg(long, env = "GANTRY_CLOUD_DEV", default_value_t = false, action = clap::ArgAction::Set)]
    dev: bool,
    /// Use X-Forwarded-For for client addresses. Only behind a trusted proxy.
    #[arg(long, env = "GANTRY_TRUST_PROXY_HEADERS", default_value_t = false, action = clap::ArgAction::Set)]
    trust_proxy_headers: bool,
    /// How long each ID token signing key signs before the next takes over.
    #[arg(long, env = "GANTRY_CLOUD_KEY_ROTATION", default_value = "30d")]
    key_rotation: Period,
    #[arg(long, env = "GANTRY_LOG_JSON", default_value_t = false, action = clap::ArgAction::Set)]
    log_json: bool,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,tower_http=info".into());
    let logs = tracing_subscriber::fmt().with_env_filter(filter);
    if args.log_json {
        logs.json().init();
    } else {
        logs.init();
    }
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let mailer = match (&args.smtp_url, args.dev) {
        (Some(url), _) => Mailer::smtp(url, &args.mail_from).context("configuring SMTP")?,
        (None, true) => Mailer::Log,
        (None, false) => bail!("set GANTRY_CLOUD_SMTP_URL to send sign-in links (or GANTRY_CLOUD_DEV to log them)"),
    };
    let github = match (args.github_client_id, args.github_client_secret) {
        (Some(client_id), Some(client_secret)) => {
            Some(GitHub { client_id, client_secret, url: args.github_url, api_url: args.github_api_url })
        }
        (None, None) => None,
        _ => bail!("set both GANTRY_CLOUD_GITHUB_CLIENT_ID and GANTRY_CLOUD_GITHUB_CLIENT_SECRET"),
    };
    let google = match (args.google_client_id, args.google_client_secret) {
        (Some(client_id), Some(client_secret)) => Some(Google { client_id, client_secret, issuer: args.google_issuer }),
        (None, None) => None,
        _ => bail!("set both GANTRY_CLOUD_GOOGLE_CLIENT_ID and GANTRY_CLOUD_GOOGLE_CLIENT_SECRET"),
    };
    let primary_server = match (args.primary_api_url, args.primary_client_id, args.primary_client_secret) {
        (Some(api_url), Some(client_id), Some(client_secret)) => Some(PrimaryServer {
            registry_url: args.primary_registry_url.unwrap_or_else(|| api_url.clone()),
            api_url,
            client_id,
            client_secret,
        }),
        (None, None, None) => None,
        _ => bail!("the hosted server needs GANTRY_CLOUD_PRIMARY_API_URL, _CLIENT_ID, and _CLIENT_SECRET"),
    };
    let config = Config {
        public_url: args.public_url.clone(),
        encryption_key: args.encryption_key,
        github,
        google,
        mailer,
        dns: Dns::System,
        outbound: gantry_outbound::Policy::new(args.outbound_allow_cidrs),
        primary_host: args.primary_host,
        primary_server,
        tenant_domain: args.tenant_domain,
        dev: args.dev,
        trust_proxy_headers: args.trust_proxy_headers,
        key_rotation: args.key_rotation.0,
    };
    let cloud: Arc<Cloud> = Cloud::connect(&args.database_url, args.database_max_connections, config).await?;
    cloud.rotate_keys_periodically();
    let listener =
        tokio::net::TcpListener::bind(args.listen).await.with_context(|| format!("binding {}", args.listen))?;
    tracing::info!(listen = %args.listen, public_url = %args.public_url, "gantry-cloud listening");
    axum::serve(listener, cloud.router().into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
