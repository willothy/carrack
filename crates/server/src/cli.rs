use std::{net::SocketAddr, path::PathBuf};

use clap::{Args, Parser, Subcommand};
use gantry_core::gc::Period;
use gantry_server::EncryptionKey;
use url::Url;

#[derive(Parser)]
#[command(name = "gantry", version, about = "Package and container registry in a box")]
#[command(args_conflicts_with_subcommands = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,
    #[command(flatten)]
    pub serve: ServeArgs,
}

#[derive(Subcommand)]
pub enum Command {
    /// Run the registry server (the default).
    Serve(Box<ServeArgs>),
    /// Work with API tokens offline.
    #[command(subcommand)]
    Token(TokenCommand),
}

#[derive(Subcommand)]
pub enum TokenCommand {
    /// Print a new random token, for use as GANTRY_BOOTSTRAP_TOKEN.
    Generate,
}

#[derive(Args)]
pub struct ServeArgs {
    /// Address to listen on.
    #[arg(long, env = "GANTRY_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: SocketAddr,
    /// The URL clients reach this server at.
    #[arg(long, env = "GANTRY_PUBLIC_URL", default_value = "http://localhost:8080")]
    pub public_url: Url,
    /// Local directory for the metadata database.
    #[arg(long, env = "GANTRY_DATA_DIR", default_value = "./data")]
    pub data_dir: PathBuf,
    /// Where blobs live: s3://bucket/prefix, gs://bucket/prefix,
    /// az://container/prefix, file:///path, or memory://. Defaults to
    /// <data-dir>/objects on local disk. Cloud credentials come from the usual
    /// AWS_*, GOOGLE_*, or AZURE_* variables.
    #[arg(long, env = "GANTRY_STORAGE_URL")]
    pub storage_url: Option<String>,
    /// An instance administrator token from `gantry token generate`.
    #[arg(long, env = "GANTRY_BOOTSTRAP_TOKEN", hide_env_values = true)]
    pub bootstrap_token: Option<String>,
    /// Create this org on startup if it does not exist.
    #[arg(long, env = "GANTRY_DEFAULT_ORG")]
    pub default_org: Option<String>,
    /// Use X-Forwarded-For for client IPs. Enable only behind a trusted proxy.
    #[arg(long, env = "GANTRY_TRUST_PROXY_HEADERS", default_value_t = false, action = clap::ArgAction::Set)]
    pub trust_proxy_headers: bool,
    /// Comma-separated dashboard origins allowed to call /api and /auth from
    /// browsers and to receive SSO sign-in results.
    #[arg(long, env = "GANTRY_DASHBOARD_ORIGINS", value_delimiter = ',')]
    pub dashboard_origins: Vec<Url>,
    /// Base64 of a 32-byte key that encrypts stored IdP client secrets
    /// (`openssl rand -base64 32`). Required to configure SSO.
    #[arg(long, env = "GANTRY_ENCRYPTION_KEY", hide_env_values = true)]
    pub encryption_key: Option<EncryptionKey>,
    /// How often garbage collection runs, like 1h or 30m; 0 disables the
    /// schedule (POST /api/v1/gc still works).
    #[arg(long, env = "GANTRY_GC_INTERVAL", default_value = "1h")]
    pub gc_interval: Period,
    /// Blobs and objects created or last referenced within this period are
    /// never collected, which protects uploads and pushes in progress.
    #[arg(long, env = "GANTRY_GC_GRACE", default_value = "24h")]
    pub gc_grace: Period,
    /// Upload sessions idle for longer than this are deleted with their parts.
    #[arg(long, env = "GANTRY_UPLOAD_TTL", default_value = "24h")]
    pub upload_ttl: Period,
    /// Allow a grace period or upload TTL under an hour, down to zero. For
    /// tests only: collection can then fail pushes and uploads in progress.
    #[arg(long, env = "GANTRY_GC_TEST_MODE", default_value_t = false, action = clap::ArgAction::Set)]
    pub gc_test_mode: bool,
    /// Log as JSON lines instead of human-readable text.
    #[arg(long, env = "GANTRY_LOG_JSON", default_value_t = false, action = clap::ArgAction::Set)]
    pub log_json: bool,
}
