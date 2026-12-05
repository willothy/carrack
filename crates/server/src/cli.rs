use std::{net::SocketAddr, path::PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use gantry_core::gc::Period;
use gantry_server::EncryptionKey;
use ipnet::IpNet;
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
    /// Metadata in Postgres (postgres://user:pass@host/db), shared by every
    /// replica. Unset, metadata lives in <data-dir>/meta.db (embedded Turso),
    /// which allows a single replica.
    #[arg(long, env = "GANTRY_DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<String>,
    /// Most Postgres connections each replica opens.
    #[arg(long, env = "GANTRY_DATABASE_MAX_CONNECTIONS", default_value_t = 16)]
    pub database_max_connections: u32,
    /// Sync the embedded database to this Turso Cloud database
    /// (libsql://... or https://...); TURSO_DATABASE_URL also works. Every
    /// write is pushed before it is acknowledged, and an empty data directory
    /// is restored from it. Only one replica may run against it.
    #[arg(long, env = "GANTRY_TURSO_DATABASE_URL")]
    pub turso_database_url: Option<String>,
    /// Auth token for the Turso Cloud database; TURSO_AUTH_TOKEN also works.
    #[arg(long, env = "GANTRY_TURSO_AUTH_TOKEN", hide_env_values = true)]
    pub turso_auth_token: Option<String>,
    /// Make the embedded database durable in object storage: `bucket` keeps
    /// a change log under meta/ in the storage bucket, or give a storage URL
    /// of its own. Every write is in the log before it is acknowledged, and
    /// an empty data directory is restored from it. Only one replica may
    /// write to a log (a second is fenced); not with Postgres or Turso Cloud.
    #[arg(long, env = "GANTRY_META_LOG")]
    pub meta_log: Option<String>,
    /// Snapshot the metadata log after this many segments (one per write),
    /// deleting the segments the snapshot covers.
    #[arg(long, env = "GANTRY_META_LOG_SNAPSHOT_EVERY", default_value_t = 1000)]
    pub meta_log_snapshot_every: u64,
    /// Where blobs live: s3://bucket/prefix, gs://bucket/prefix,
    /// az://container/prefix, file:///path, or memory://. Defaults to
    /// <data-dir>/objects on local disk. Cloud credentials come from the usual
    /// AWS_*, GOOGLE_*, or AZURE_* variables.
    #[arg(long, env = "GANTRY_STORAGE_URL")]
    pub storage_url: Option<String>,
    /// Answer blob downloads (OCI blob GETs, npm tarballs, .crate files) with
    /// a redirect to a presigned URL, so clients fetch the bytes from the
    /// bucket rather than through Gantry. Needs a store that presigns URLs
    /// (s3://, gs://, az://).
    #[arg(long, env = "GANTRY_STORAGE_REDIRECTS", value_enum, default_value_t = Redirects::Off)]
    pub storage_redirects: Redirects,
    /// How long a presigned download URL stays valid, from 1s to 7d.
    #[arg(long, env = "GANTRY_STORAGE_REDIRECT_TTL", default_value = "5m")]
    pub storage_redirect_ttl: Period,
    /// A CDN in front of the bucket: presigned URLs get its scheme, host, and
    /// port, and its path before the object's. The CDN must forward the path
    /// and query to the bucket with the bucket's own Host.
    #[arg(long, env = "GANTRY_STORAGE_PUBLIC_BASE_URL")]
    pub storage_public_base_url: Option<Url>,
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
    /// Comma-separated CIDRs that requests to user-configured URLs (upstreams,
    /// OIDC issuers) may reach besides public addresses, such as an internal
    /// Artifactory or Keycloak: `10.0.0.0/8,fd00::/8`. Default: none.
    #[arg(long, env = "GANTRY_OUTBOUND_ALLOW_CIDRS", value_delimiter = ',')]
    pub outbound_allow_cidrs: Vec<IpNet>,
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
    /// Sign in through Gantry Cloud (https://cloud.gantry.dev) for every org,
    /// instead of per-org SSO. Needs GANTRY_CLOUD_REGISTRATION_TOKEN, or
    /// GANTRY_CLOUD_PRIMARY with client credentials.
    #[arg(long, env = "GANTRY_CLOUD_URL")]
    pub cloud_url: Option<Url>,
    /// The registration token of a tenant created in Gantry Cloud. The
    /// server registers its public URL with it on startup and keeps the
    /// credentials it receives, encrypted with GANTRY_ENCRYPTION_KEY.
    #[arg(long, env = "GANTRY_CLOUD_REGISTRATION_TOKEN", hide_env_values = true)]
    pub cloud_registration_token: Option<String>,
    /// This is the hosted Gantry server: it signs in with the static client
    /// credentials below, and any signed-in user may create an org.
    #[arg(long, env = "GANTRY_CLOUD_PRIMARY", default_value_t = false, action = clap::ArgAction::Set)]
    pub cloud_primary: bool,
    /// The hosted server's OIDC client id at Gantry Cloud.
    #[arg(long, env = "GANTRY_CLOUD_CLIENT_ID")]
    pub cloud_client_id: Option<String>,
    /// The hosted server's OIDC client secret at Gantry Cloud.
    #[arg(long, env = "GANTRY_CLOUD_CLIENT_SECRET", hide_env_values = true)]
    pub cloud_client_secret: Option<String>,
    /// Log as JSON lines instead of human-readable text.
    #[arg(long, env = "GANTRY_LOG_JSON", default_value_t = false, action = clap::ArgAction::Set)]
    pub log_json: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Redirects {
    Off,
    On,
}
