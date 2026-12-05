use std::{net::SocketAddr, path::PathBuf, sync::Arc};

use anyhow::{Context, bail};
use carrack_cloud::{Cloud, Config, Dns, GitHub, Google, Mailer, PrimaryServer};
use carrack_config::{Layout, Secret, SecretRef, Section, keyring::KeyringArgs};
use carrack_core::{client_ip::ClientIp, encryption::EncryptionKey, gc::Period};
use clap::{Args, CommandFactory, Parser, Subcommand};
use ipnet::IpNet;
use url::Url;

/// How settings map to sections of the cloud's config file.
const LAYOUT: Layout = Layout {
    env: "CARRACK_CLOUD_CONFIG",
    sections: &[
        Section { name: "server", heading: "Server", prefixes: &[] },
        Section { name: "database", heading: "Database", prefixes: &["database_"] },
        Section { name: "encryption", heading: "Encryption", prefixes: &["encryption_"] },
        Section { name: "login", heading: "Sign-in", prefixes: &[] },
        Section { name: "primary", heading: "Hosted server", prefixes: &["primary_"] },
        Section { name: "outbound", heading: "Outbound requests", prefixes: &["outbound_"] },
    ],
};

/// Carrack Cloud: accounts, sign-in, the OpenID Connect provider for Carrack
/// registry servers, and the tenant registry.
#[derive(Parser)]
#[command(name = "carrack-cloud", version)]
#[command(args_conflicts_with_subcommands = true)]
struct Cli {
    /// A TOML file of settings (see docs/configuration.md). Flags and
    /// environment variables override it.
    #[arg(long, global = true, env = "CARRACK_CLOUD_CONFIG", value_name = "FILE")]
    config: Option<PathBuf>,
    #[command(subcommand)]
    command: Option<Command>,
    #[command(flatten)]
    serve: CloudArgs,
}

#[derive(Subcommand)]
enum Command {
    /// Run the cloud (the default).
    Serve(Box<CloudArgs>),
    /// Check the configuration.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Manage the encryption keyring.
    #[command(subcommand)]
    Keys(KeysCommand),
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Validate the settings, read every secret they reference, and print
    /// the effective settings with secrets redacted.
    Check(Box<CloudArgs>),
    /// Print the reference of every setting as Markdown.
    Reference,
}

#[derive(Subcommand)]
enum KeysCommand {
    /// Re-encrypt every sealed value (ID token signing keys, company IdP
    /// client secrets) under the active key, audited. Safe beside running
    /// replicas.
    Rotate(Box<CloudArgs>),
}

#[derive(Args, Clone)]
struct CloudArgs {
    /// Address to listen on.
    #[arg(help_heading = "Server", long, env = "CARRACK_CLOUD_LISTEN", default_value = "0.0.0.0:8080")]
    listen: SocketAddr,
    /// Where people and registry servers reach the cloud; also the OIDC
    /// issuer (https://cloud.carrack.dev).
    #[arg(help_heading = "Server", long, env = "CARRACK_CLOUD_PUBLIC_URL")]
    public_url: Url,
    /// Tenants' dashboards live at <slug>.<this domain> (carrack.dev).
    #[arg(help_heading = "Server", long, env = "CARRACK_CLOUD_TENANT_DOMAIN")]
    tenant_domain: Option<String>,
    /// Development: log sign-in links instead of mailing them, let
    /// dashboards on http://localhost sign in, and drop Secure from cookies.
    #[arg(help_heading = "Server", long, env = "CARRACK_CLOUD_DEV", default_value_t = false, action = clap::ArgAction::Set)]
    dev: bool,
    /// Take client addresses from the last X-Forwarded-For entry, the one the
    /// proxy in front added. Only behind a trusted proxy that every request
    /// passes; CARRACK_CLIENT_IP_HEADER chooses another source.
    #[arg(help_heading = "Server", long, env = "CARRACK_TRUST_PROXY_HEADERS", default_value_t = false, action = clap::ArgAction::Set)]
    trust_proxy_headers: bool,
    /// Where client addresses (audit events, sign-in link limits) come from:
    /// a header the proxy in front sets itself (Fly-Client-IP,
    /// CF-Connecting-IP, X-Real-IP), x-forwarded-for for its last entry, or
    /// peer for the TCP connection. Default: Fly-Client-IP on Fly.io
    /// (FLY_APP_NAME is set), else x-forwarded-for with
    /// CARRACK_TRUST_PROXY_HEADERS, else peer.
    #[arg(help_heading = "Server", long, env = "CARRACK_CLIENT_IP_HEADER")]
    client_ip_header: Option<ClientIp>,
    /// How long each ID token signing key signs before the next takes over.
    #[arg(help_heading = "Server", long, env = "CARRACK_CLOUD_KEY_ROTATION", default_value = "30d")]
    key_rotation: Period,
    /// Log as JSON lines instead of human-readable text.
    #[arg(help_heading = "Server", long, env = "CARRACK_LOG_JSON", default_value_t = false, action = clap::ArgAction::Set)]
    log_json: bool,

    /// The cloud's Postgres database (postgres://user:pass@host/db). Reloads:
    /// new connections use the new URL.
    #[arg(help_heading = "Database", long, env = "CARRACK_CLOUD_DATABASE_URL", hide_env_values = true)]
    database_url: SecretRef,
    /// The Postgres password, replacing any in the URL. Reloads: new
    /// connections use the new password.
    #[arg(help_heading = "Database", long, env = "CARRACK_CLOUD_DATABASE_PASSWORD", hide_env_values = true)]
    database_password: Option<SecretRef>,
    /// Most Postgres connections each replica opens.
    #[arg(help_heading = "Database", long, env = "CARRACK_CLOUD_DATABASE_MAX_CONNECTIONS", default_value_t = 16)]
    database_max_connections: u32,

    #[command(flatten)]
    keyring: KeyringArgs,

    /// GitHub OAuth app for "Continue with GitHub".
    #[arg(help_heading = "Sign-in", long, env = "CARRACK_CLOUD_GITHUB_CLIENT_ID")]
    github_client_id: Option<String>,
    /// Reloads.
    #[arg(help_heading = "Sign-in", long, env = "CARRACK_CLOUD_GITHUB_CLIENT_SECRET", hide_env_values = true)]
    github_client_secret: Option<SecretRef>,
    #[arg(help_heading = "Sign-in", long, env = "CARRACK_CLOUD_GITHUB_URL", default_value = "https://github.com")]
    github_url: Url,
    #[arg(
        help_heading = "Sign-in",
        long,
        env = "CARRACK_CLOUD_GITHUB_API_URL",
        default_value = "https://api.github.com"
    )]
    github_api_url: Url,
    /// Google OAuth client for "Continue with Google".
    #[arg(help_heading = "Sign-in", long, env = "CARRACK_CLOUD_GOOGLE_CLIENT_ID")]
    google_client_id: Option<String>,
    /// Reloads.
    #[arg(help_heading = "Sign-in", long, env = "CARRACK_CLOUD_GOOGLE_CLIENT_SECRET", hide_env_values = true)]
    google_client_secret: Option<SecretRef>,
    #[arg(
        help_heading = "Sign-in",
        long,
        env = "CARRACK_CLOUD_GOOGLE_ISSUER",
        default_value = "https://accounts.google.com"
    )]
    google_issuer: String,
    /// SMTP server for sign-in links: smtps://user:pass@host or
    /// smtp://host:port. Unset, links are only logged, which needs
    /// CARRACK_CLOUD_DEV. Read at startup.
    #[arg(help_heading = "Sign-in", long, env = "CARRACK_CLOUD_SMTP_URL", hide_env_values = true)]
    smtp_url: Option<SecretRef>,
    #[arg(
        help_heading = "Sign-in",
        long,
        env = "CARRACK_CLOUD_MAIL_FROM",
        default_value = "Carrack <no-reply@carrack.dev>"
    )]
    mail_from: String,
    /// A DNS server (address:port) for the TXT lookups that verify company
    /// domains, instead of the system's resolver.
    #[arg(help_heading = "Sign-in", long, env = "CARRACK_CLOUD_DNS_SERVER")]
    dns_server: Option<std::net::SocketAddr>,
    /// Limit new accounts to these comma-separated emails (ada@example.com)
    /// and domains (@example.com). Existing users always sign in, and sign-in
    /// links go only to allowed addresses and existing users. Unset, anyone
    /// may sign up.
    #[arg(help_heading = "Sign-in", long, env = "CARRACK_CLOUD_SIGNUP_ALLOWLIST", value_delimiter = ',')]
    signup_allowlist: Vec<String>,
    /// The WebAuthn relying party id passkeys and security keys are bound
    /// to: the public URL's host (the default) or a domain it is under
    /// (auth.carrack.dev). Changing it orphans every registered key.
    #[arg(help_heading = "Sign-in", long, env = "CARRACK_CLOUD_WEBAUTHN_RP_ID")]
    webauthn_rp_id: Option<String>,

    /// The hosted dashboard's host (app.carrack.dev).
    #[arg(help_heading = "Hosted server", long, env = "CARRACK_CLOUD_PRIMARY_HOST")]
    primary_host: Option<String>,
    /// The hosted registry server's URL, and its OIDC client below.
    #[arg(help_heading = "Hosted server", long, env = "CARRACK_CLOUD_PRIMARY_API_URL")]
    primary_api_url: Option<Url>,
    /// Defaults to the API URL.
    #[arg(help_heading = "Hosted server", long, env = "CARRACK_CLOUD_PRIMARY_REGISTRY_URL")]
    primary_registry_url: Option<Url>,
    #[arg(help_heading = "Hosted server", long, env = "CARRACK_CLOUD_PRIMARY_CLIENT_ID")]
    primary_client_id: Option<String>,
    /// Reloads: the hosted server's client takes the new secret.
    #[arg(help_heading = "Hosted server", long, env = "CARRACK_CLOUD_PRIMARY_CLIENT_SECRET", hide_env_values = true)]
    primary_client_secret: Option<SecretRef>,

    /// Comma-separated CIDRs that outbound requests (company IdPs, GitHub,
    /// registry servers registering) may reach besides public addresses.
    #[arg(help_heading = "Outbound requests", long, env = "CARRACK_OUTBOUND_ALLOW_CIDRS", value_delimiter = ',')]
    outbound_allow_cidrs: Vec<IpNet>,
}

fn load(reference: &Option<SecretRef>, setting: &str) -> anyhow::Result<Option<Secret>> {
    reference.as_ref().map(|r| r.load(setting)).transpose()
}

/// Everything settings name, checked and read, before connecting.
struct Settings {
    /// The configuration, once the keyring is open.
    config: Box<dyn FnOnce(EncryptionKey) -> Config + Send>,
    database_url: Secret,
    database_password: Option<Secret>,
    keyring: carrack_config::keyring::KeyringConfig,
}

fn settings(args: CloudArgs) -> anyhow::Result<Settings> {
    let mailer = match (load(&args.smtp_url, "CARRACK_CLOUD_SMTP_URL")?, args.dev) {
        (Some(url), _) => Mailer::smtp(&url.get(), &args.mail_from).context("configuring SMTP")?,
        (None, true) => Mailer::Log,
        (None, false) => bail!("set CARRACK_CLOUD_SMTP_URL to send sign-in links (or CARRACK_CLOUD_DEV to log them)"),
    };
    let github = match (args.github_client_id, load(&args.github_client_secret, "CARRACK_CLOUD_GITHUB_CLIENT_SECRET")?)
    {
        (Some(client_id), Some(client_secret)) => {
            Some(GitHub { client_id, client_secret, url: args.github_url, api_url: args.github_api_url })
        }
        (None, None) => None,
        _ => bail!("set both CARRACK_CLOUD_GITHUB_CLIENT_ID and CARRACK_CLOUD_GITHUB_CLIENT_SECRET"),
    };
    let google = match (args.google_client_id, load(&args.google_client_secret, "CARRACK_CLOUD_GOOGLE_CLIENT_SECRET")?)
    {
        (Some(client_id), Some(client_secret)) => Some(Google { client_id, client_secret, issuer: args.google_issuer }),
        (None, None) => None,
        _ => bail!("set both CARRACK_CLOUD_GOOGLE_CLIENT_ID and CARRACK_CLOUD_GOOGLE_CLIENT_SECRET"),
    };
    let primary_secret = load(&args.primary_client_secret, "CARRACK_CLOUD_PRIMARY_CLIENT_SECRET")?;
    let primary_server = match (args.primary_api_url, args.primary_client_id, primary_secret) {
        (Some(api_url), Some(client_id), Some(client_secret)) => Some(PrimaryServer {
            registry_url: args.primary_registry_url.unwrap_or_else(|| api_url.clone()),
            api_url,
            client_id,
            client_secret,
        }),
        (None, None, None) => None,
        _ => bail!("the hosted server needs CARRACK_CLOUD_PRIMARY_API_URL, _CLIENT_ID, and _CLIENT_SECRET"),
    };
    let signup_allowlist = args
        .signup_allowlist
        .iter()
        .map(|entry| entry.trim().to_ascii_lowercase())
        .filter(|entry| !entry.is_empty())
        .map(|entry| match entry.split_once('@') {
            Some((_, domain)) if domain.contains('.') && !domain.contains('@') => Ok(entry),
            _ => Err(anyhow::anyhow!("CARRACK_CLOUD_SIGNUP_ALLOWLIST: {entry} is not an email or an @domain")),
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    let keyring = args.keyring.load()?;
    if keyring.is_empty() {
        bail!("set an encryption key: CARRACK_ENCRYPTION_KEYS, CARRACK_KMS_KEY, or CARRACK_ENCRYPTION_KEY");
    }
    let database_url = args.database_url.load("CARRACK_CLOUD_DATABASE_URL")?;
    let (public_url, outbound) = (args.public_url, carrack_outbound::Policy::new(args.outbound_allow_cidrs));
    let (primary_host, tenant_domain, dev) = (args.primary_host, args.tenant_domain, args.dev);
    let client_ip = ClientIp::configured(args.client_ip_header, args.trust_proxy_headers);
    let key_rotation = args.key_rotation.0;
    let dns = args.dns_server.map_or(Dns::System, Dns::Server);
    let webauthn_rp_id = args.webauthn_rp_id;
    let config = move |encryption_key| Config {
        public_url,
        encryption_key,
        github,
        google,
        mailer,
        dns,
        outbound,
        primary_host,
        primary_server,
        tenant_domain,
        dev,
        client_ip,
        key_rotation,
        signup_allowlist,
        webauthn_rp_id,
    };
    Ok(Settings {
        config: Box::new(config),
        database_url,
        database_password: load(&args.database_password, "CARRACK_CLOUD_DATABASE_PASSWORD")?,
        keyring,
    })
}

fn init_logs(json: bool, stderr: bool) {
    let filter =
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,tower_http=info".into());
    let logs = tracing_subscriber::fmt().with_env_filter(filter);
    match (json, stderr) {
        (true, true) => logs.json().with_writer(std::io::stderr).init(),
        (true, false) => logs.json().init(),
        (false, true) => logs.with_writer(std::io::stderr).init(),
        (false, false) => logs.init(),
    }
}

/// Connects, opens the keyring, and starts the cloud, reloading rotated
/// database credentials and client secrets.
async fn open(args: CloudArgs) -> anyhow::Result<Arc<Cloud>> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let max = args.database_max_connections;
    let Settings { config, database_url, database_password, keyring } = settings(args)?;
    let password = || database_password.as_ref().map(|p| p.get().to_string());
    let db = carrack_cloud::connect_database(&database_url.get(), password().as_deref(), max).await?;
    let key = keyring.open(async |name: &str, init| Ok(carrack_cloud::stored_data_key(&db, name, init).await?)).await?;
    let config = config(key.expect("a keyring with keys"));
    let primary_secret = config.primary_server.as_ref().map(|p| p.client_secret.clone());
    let cloud = Cloud::open(db, config).await?;
    for secret in std::iter::once(&database_url).chain(&database_password) {
        let (cloud, url, password) = (Arc::downgrade(&cloud), database_url.clone(), database_password.clone());
        secret.on_change(move |_| {
            let Some(cloud) = cloud.upgrade() else { return };
            match cloud.set_database_credentials(&url.get(), password.as_ref().map(|p| p.get()).as_deref()) {
                Ok(()) => tracing::info!("new database connections use the reloaded credentials"),
                Err(err) => {
                    tracing::error!(error = %err, "the reloaded database URL is invalid; keeping the previous one")
                }
            }
        });
    }
    if let Some(secret) = primary_secret {
        let cloud = Arc::downgrade(&cloud);
        secret.on_change(move |_| {
            let Some(cloud) = cloud.upgrade() else { return };
            tokio::spawn(async move {
                match cloud.seed_primary().await {
                    Ok(()) => tracing::info!("the hosted server's client takes the reloaded secret"),
                    Err(err) => tracing::error!(error = %err, "updating the hosted server's client failed"),
                }
            });
        });
    }
    Ok(cloud)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let (cli, loaded) = LAYOUT.parse::<Cli>();
    match cli.command {
        Some(Command::Config(ConfigCommand::Check(args))) => {
            settings(*args)?;
            let (command, matches) =
                ["config", "check"].iter().fold((&loaded.command, &loaded.matches), |(c, m), name| {
                    (c.find_subcommand(name).expect("the subcommand"), m.subcommand_matches(name).expect("its matches"))
                });
            match &loaded.file {
                Some(file) => println!("# {} is valid. Effective settings:\n", file.display()),
                None => println!("# No config file. Effective settings:\n"),
            }
            print!("{}", LAYOUT.describe(command, matches, &loaded.origins));
            Ok(())
        }
        Some(Command::Config(ConfigCommand::Reference)) => {
            print!("{}", LAYOUT.reference(&Cli::command()));
            Ok(())
        }
        Some(Command::Keys(KeysCommand::Rotate(args))) => {
            init_logs(args.log_json, true);
            let cloud = open(*args).await?;
            println!("{}", serde_json::to_string_pretty(&cloud.rotate_encryption().await?)?);
            Ok(())
        }
        Some(Command::Serve(args)) => serve(*args).await,
        None => serve(cli.serve).await,
    }
}

async fn serve(args: CloudArgs) -> anyhow::Result<()> {
    init_logs(args.log_json, false);
    let (listen, public_url) = (args.listen, args.public_url.clone());
    let cloud = open(args).await?;
    cloud.rotate_keys_periodically();
    let listener = tokio::net::TcpListener::bind(listen).await.with_context(|| format!("binding {listen}"))?;
    tracing::info!(listen = %listen, public_url = %public_url, "carrack-cloud listening");
    axum::serve(listener, cloud.router().into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// docs/configuration.md holds the generated reference between markers;
    /// `CARRACK_UPDATE_DOCS=1 cargo test` rewrites it.
    #[test]
    fn the_configuration_reference_is_current() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/configuration.md");
        carrack_config::file::check_reference(path, "carrack-cloud", &LAYOUT.reference(&Cli::command()));
    }
}
