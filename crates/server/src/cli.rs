use std::{net::SocketAddr, path::PathBuf};

use clap::{Args, Parser, Subcommand, ValueEnum};
use gantry_config::{Layout, SecretRef, Section, keyring::KeyringArgs};
use gantry_core::gc::Period;
use ipnet::IpNet;
use url::Url;

/// How settings map to sections of `gantry.toml`: a setting's section is its
/// help heading, and its key is its field name less the section's prefix.
pub const LAYOUT: Layout = Layout {
    env: "GANTRY_CONFIG",
    sections: &[
        Section { name: "server", heading: "Server", prefixes: &[] },
        Section { name: "storage", heading: "Storage", prefixes: &["storage_"] },
        Section { name: "metadata", heading: "Metadata", prefixes: &["meta_"] },
        Section { name: "gc", heading: "Garbage collection", prefixes: &["gc_"] },
        Section { name: "auth", heading: "Authentication", prefixes: &[] },
        Section { name: "encryption", heading: "Encryption", prefixes: &["encryption_"] },
        Section { name: "cloud", heading: "Gantry Cloud", prefixes: &["cloud_"] },
        Section { name: "outbound", heading: "Outbound requests", prefixes: &["outbound_"] },
        Section { name: "webhooks", heading: "Webhooks", prefixes: &["webhook_"] },
        Section { name: "audit_export", heading: "Audit export", prefixes: &["audit_export_"] },
    ],
};

#[derive(Parser)]
#[command(name = "gantry", version, about = "Package and container registry in a box")]
#[command(args_conflicts_with_subcommands = true)]
pub struct Cli {
    /// A TOML file of settings (see docs/configuration.md). Flags and
    /// environment variables override it.
    #[arg(long, global = true, env = "GANTRY_CONFIG", value_name = "FILE")]
    pub config: Option<PathBuf>,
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
    /// Check the configuration.
    #[command(subcommand)]
    Config(ConfigCommand),
    /// Manage the encryption keyring.
    #[command(subcommand)]
    Keys(KeysCommand),
    /// Work with this server's Gantry Cloud registration.
    #[command(subcommand)]
    Cloud(CloudCommand),
    /// Work with the audit log offline.
    #[command(subcommand)]
    Audit(AuditCommand),
}

#[derive(Subcommand)]
pub enum AuditCommand {
    /// Verify exported audit objects (GANTRY_AUDIT_EXPORT_BUCKET) copied from
    /// the bucket: each chain's hashes are recomputed and linked from its
    /// first event on, across objects, with nothing missing in between.
    /// Exits nonzero if any chain does not verify.
    VerifyExport {
        /// A directory holding the objects: a copy of the bucket, its audit/
        /// directory, or one chain's directory.
        path: PathBuf,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum CloudCommand {
    /// Print a fresh single-use client assertion (private_key_jwt) for Gantry
    /// Cloud's token endpoint, signed with this server's key: for calling the
    /// cloud as this server by hand. With embedded metadata, stop the server
    /// first.
    ClientAssertion(Box<ServeArgs>),
}

#[derive(Subcommand)]
pub enum TokenCommand {
    /// Print a new random token, for use as GANTRY_BOOTSTRAP_TOKEN.
    Generate,
}

#[derive(Subcommand)]
pub enum ConfigCommand {
    /// Validate the settings (flags, environment, and config file), read
    /// every secret they reference, and print the effective settings with
    /// secrets redacted.
    Check(Box<ServeArgs>),
    /// Print the reference of every setting as Markdown.
    Reference,
}

#[derive(Subcommand)]
pub enum KeysCommand {
    /// Re-encrypt every stored secret (IdP client secrets, upstream
    /// passwords, the Gantry Cloud credentials) under the active key, so
    /// older keys can leave the keyring. Each one is audited. With embedded
    /// metadata, stop the server first (or use POST /api/v1/keys/rotate);
    /// with Postgres it can run beside it.
    Rotate(Box<ServeArgs>),
}

#[derive(Args, Clone)]
pub struct ServeArgs {
    /// Address to listen on.
    #[arg(help_heading = "Server", long, env = "GANTRY_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: SocketAddr,
    /// The URL clients reach this server at.
    #[arg(help_heading = "Server", long, env = "GANTRY_PUBLIC_URL", default_value = "http://localhost:8080")]
    pub public_url: Url,
    /// Local directory for the metadata database.
    #[arg(help_heading = "Server", long, env = "GANTRY_DATA_DIR", default_value = "./data")]
    pub data_dir: PathBuf,
    /// Create this org on startup if it does not exist.
    #[arg(help_heading = "Server", long, env = "GANTRY_DEFAULT_ORG")]
    pub default_org: Option<String>,
    /// Use X-Forwarded-For for client IPs. Enable only behind a trusted proxy.
    #[arg(help_heading = "Server", long, env = "GANTRY_TRUST_PROXY_HEADERS", default_value_t = false, action = clap::ArgAction::Set)]
    pub trust_proxy_headers: bool,
    /// Comma-separated dashboard origins allowed to call /api and /auth from
    /// browsers and to receive SSO sign-in results.
    #[arg(help_heading = "Server", long, env = "GANTRY_DASHBOARD_ORIGINS", value_delimiter = ',')]
    pub dashboard_origins: Vec<Url>,
    /// Log as JSON lines instead of human-readable text.
    #[arg(help_heading = "Server", long, env = "GANTRY_LOG_JSON", default_value_t = false, action = clap::ArgAction::Set)]
    pub log_json: bool,

    /// Where blobs live: s3://bucket/prefix, gs://bucket/prefix,
    /// az://container/prefix, file:///path, or memory://. Defaults to
    /// <data-dir>/objects on local disk. Cloud credentials come from the usual
    /// AWS_*, GOOGLE_*, or AZURE_* variables, or the platform's workload
    /// identity (see docs/secrets.md).
    #[arg(help_heading = "Storage", long, env = "GANTRY_STORAGE_URL")]
    pub storage_url: Option<String>,
    /// Answer blob downloads (OCI blob GETs, npm tarballs, .crate files) with
    /// a redirect to a presigned URL, so clients fetch the bytes from the
    /// bucket rather than through Gantry. Needs a store that presigns URLs
    /// (s3://, gs://, az://).
    #[arg(help_heading = "Storage", long, env = "GANTRY_STORAGE_REDIRECTS", value_enum, default_value_t = Redirects::Off)]
    pub storage_redirects: Redirects,
    /// How long a presigned download URL stays valid, from 1s to 7d.
    #[arg(help_heading = "Storage", long, env = "GANTRY_STORAGE_REDIRECT_TTL", default_value = "5m")]
    pub storage_redirect_ttl: Period,
    /// A CDN in front of the bucket: presigned URLs get its scheme, host, and
    /// port, and its path before the object's. The CDN must forward the path
    /// and query to the bucket with the bucket's own Host.
    #[arg(help_heading = "Storage", long, env = "GANTRY_STORAGE_PUBLIC_BASE_URL")]
    pub storage_public_base_url: Option<Url>,

    /// Metadata in Postgres (postgres://user:pass@host/db), shared by every
    /// replica. Unset, metadata lives in <data-dir>/meta.db (embedded Turso),
    /// which allows a single replica. Reloads: new connections use the new
    /// URL.
    #[arg(help_heading = "Metadata", long, env = "GANTRY_DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<SecretRef>,
    /// The Postgres password, replacing any in GANTRY_DATABASE_URL. Reloads:
    /// new connections use the new password.
    #[arg(help_heading = "Metadata", long, env = "GANTRY_DATABASE_PASSWORD", hide_env_values = true)]
    pub database_password: Option<SecretRef>,
    /// Most Postgres connections each replica opens.
    #[arg(help_heading = "Metadata", long, env = "GANTRY_DATABASE_MAX_CONNECTIONS", default_value_t = 16)]
    pub database_max_connections: u32,
    /// Sync the embedded database to this Turso Cloud database
    /// (libsql://... or https://...); TURSO_DATABASE_URL also works. Every
    /// write is pushed before it is acknowledged, and an empty data directory
    /// is restored from it. Only one replica may run against it.
    #[arg(help_heading = "Metadata", long, env = "GANTRY_TURSO_DATABASE_URL")]
    pub turso_database_url: Option<String>,
    /// Auth token for the Turso Cloud database; TURSO_AUTH_TOKEN also works.
    /// Reloads: the next sync request sends the new token.
    #[arg(help_heading = "Metadata", long, env = "GANTRY_TURSO_AUTH_TOKEN", hide_env_values = true)]
    pub turso_auth_token: Option<SecretRef>,
    /// Make the embedded database durable in object storage: `bucket` keeps
    /// a change log under meta/ in the storage bucket, or give a storage URL
    /// of its own. Every write is in the log before it is acknowledged, and
    /// an empty data directory is restored from it. Only one replica may
    /// write to a log (a second is fenced); not with Postgres or Turso Cloud.
    #[arg(help_heading = "Metadata", long, env = "GANTRY_META_LOG")]
    pub meta_log: Option<String>,
    /// Snapshot the metadata log after this many segments (one per write),
    /// deleting the segments the snapshot covers.
    #[arg(help_heading = "Metadata", long, env = "GANTRY_META_LOG_SNAPSHOT_EVERY", default_value_t = 1000)]
    pub meta_log_snapshot_every: u64,

    /// How often garbage collection runs, like 1h or 30m; 0 disables the
    /// schedule (POST /api/v1/gc still works).
    #[arg(help_heading = "Garbage collection", long, env = "GANTRY_GC_INTERVAL", default_value = "1h")]
    pub gc_interval: Period,
    /// Blobs and objects created or last referenced within this period are
    /// never collected, which protects uploads and pushes in progress.
    #[arg(help_heading = "Garbage collection", long, env = "GANTRY_GC_GRACE", default_value = "24h")]
    pub gc_grace: Period,
    /// Upload sessions idle for longer than this are deleted with their parts.
    #[arg(help_heading = "Garbage collection", long, env = "GANTRY_UPLOAD_TTL", default_value = "24h")]
    pub upload_ttl: Period,
    /// Allow a grace period or upload TTL under an hour, down to zero. For
    /// tests only: collection can then fail pushes and uploads in progress.
    #[arg(help_heading = "Garbage collection", long, env = "GANTRY_GC_TEST_MODE", default_value_t = false, action = clap::ArgAction::Set)]
    pub gc_test_mode: bool,

    /// An instance administrator token from `gantry token generate`, for
    /// automation. Without it, the first start of an empty server logs a
    /// one-time setup URL and token instead. Revoke it once setup is done.
    #[arg(help_heading = "Authentication", long, env = "GANTRY_BOOTSTRAP_TOKEN", hide_env_values = true)]
    pub bootstrap_token: Option<SecretRef>,
    /// When the bootstrap token expires: an RFC 3339 time, or a period like
    /// 24h from when the token is created (its first start).
    #[arg(help_heading = "Authentication", long, env = "GANTRY_BOOTSTRAP_TOKEN_EXPIRES")]
    pub bootstrap_token_expires: Option<Expiry>,
    /// How long each key signing protocol sessions (docker's bearer tokens)
    /// signs before a new one takes over. Replaced keys verify only until the
    /// sessions they signed expire. Replicas sharing a database rotate once,
    /// under a lease, and pick up new keys without a restart.
    #[arg(help_heading = "Authentication", long, env = "GANTRY_SESSION_KEY_ROTATION", default_value = "24h")]
    pub session_key_rotation: Period,

    #[command(flatten)]
    pub keyring: KeyringArgs,

    /// Sign in through Gantry Cloud (https://cloud.gantry.dev) for every org,
    /// instead of per-org SSO. Needs GANTRY_CLOUD_REGISTRATION_TOKEN, or
    /// GANTRY_CLOUD_PRIMARY with client credentials.
    #[arg(help_heading = "Gantry Cloud", long, env = "GANTRY_CLOUD_URL")]
    pub cloud_url: Option<Url>,
    /// The registration token of a tenant created in Gantry Cloud. The
    /// server registers its public URL and a public key with it on startup,
    /// and keeps the private key, encrypted with the keyring.
    #[arg(help_heading = "Gantry Cloud", long, env = "GANTRY_CLOUD_REGISTRATION_TOKEN", hide_env_values = true)]
    pub cloud_registration_token: Option<SecretRef>,
    /// This is the hosted Gantry server: it signs in with the static client
    /// credentials below, and any signed-in user may create an org.
    #[arg(help_heading = "Gantry Cloud", long, env = "GANTRY_CLOUD_PRIMARY", default_value_t = false, action = clap::ArgAction::Set)]
    pub cloud_primary: bool,
    /// The hosted server's OIDC client id at Gantry Cloud.
    #[arg(help_heading = "Gantry Cloud", long, env = "GANTRY_CLOUD_CLIENT_ID")]
    pub cloud_client_id: Option<String>,
    /// The hosted server's OIDC client secret at Gantry Cloud. Reloads.
    #[arg(help_heading = "Gantry Cloud", long, env = "GANTRY_CLOUD_CLIENT_SECRET", hide_env_values = true)]
    pub cloud_client_secret: Option<SecretRef>,

    /// Comma-separated CIDRs that requests to user-configured URLs (upstreams,
    /// OIDC issuers) may reach besides public addresses, such as an internal
    /// Artifactory or Keycloak: `10.0.0.0/8,fd00::/8`. Default: none.
    #[arg(help_heading = "Outbound requests", long, env = "GANTRY_OUTBOUND_ALLOW_CIDRS", value_delimiter = ',')]
    pub outbound_allow_cidrs: Vec<IpNet>,

    /// How long a webhook delivery is retried after it is enqueued (or
    /// redelivered) before it is given up as failed.
    #[arg(help_heading = "Webhooks", long, env = "GANTRY_WEBHOOK_RETRY_FOR", default_value = "24h")]
    pub webhook_retry_for: Period,
    /// The wait after a delivery's first failed attempt. It doubles with each
    /// further failure, up to an hour.
    #[arg(help_heading = "Webhooks", long, env = "GANTRY_WEBHOOK_FIRST_RETRY", default_value = "10s")]
    pub webhook_first_retry: Period,
    /// How long one delivery request may take before it counts as failed.
    #[arg(help_heading = "Webhooks", long, env = "GANTRY_WEBHOOK_TIMEOUT", default_value = "10s")]
    pub webhook_timeout: Period,
    /// Disable a webhook, with an audit event, once this many consecutive
    /// attempts (across its deliveries) failed over at least
    /// GANTRY_WEBHOOK_DISABLE_AFTER. An administrator enables it again.
    #[arg(help_heading = "Webhooks", long, env = "GANTRY_WEBHOOK_DISABLE_AFTER_FAILURES", default_value_t = 30)]
    pub webhook_disable_after_failures: i64,
    /// How long a webhook's failures must have lasted before it is disabled.
    #[arg(help_heading = "Webhooks", long, env = "GANTRY_WEBHOOK_DISABLE_AFTER", default_value = "24h")]
    pub webhook_disable_after: Period,

    /// Stream every audit chain (each org's and the instance's) as JSON lines
    /// to the storage bucket, under audit/<chain>/<date>/<first seq>-<last
    /// seq>.jsonl. Objects are written once and never changed.
    #[arg(help_heading = "Audit export", long, env = "GANTRY_AUDIT_EXPORT_BUCKET", default_value_t = false, action = clap::ArgAction::Set)]
    pub audit_export_bucket: bool,
    /// Start a new bucket object after this many events of a chain.
    #[arg(help_heading = "Audit export", long, env = "GANTRY_AUDIT_EXPORT_ROLL_EVENTS", default_value_t = 1000)]
    pub audit_export_roll_events: usize,
    /// Write a bucket object once its oldest event has waited this long,
    /// however few events it holds.
    #[arg(help_heading = "Audit export", long, env = "GANTRY_AUDIT_EXPORT_ROLL_AFTER", default_value = "5m")]
    pub audit_export_roll_after: Period,
    /// Also send every audit event to this HTTP endpoint, in order, as
    /// GANTRY_AUDIT_EXPORT_FORMAT says: a Splunk HTTP Event Collector
    /// (https://splunk:8088/services/collector/event), Datadog's log intake
    /// (https://http-intake.logs.datadoghq.com/api/v2/logs), or any endpoint
    /// taking JSON lines.
    #[arg(help_heading = "Audit export", long, env = "GANTRY_AUDIT_EXPORT_URL")]
    pub audit_export_url: Option<Url>,
    /// What the endpoint expects: `jsonl` (one event per line), `splunk`
    /// (HEC events), or `datadog` (a JSON array of logs).
    #[arg(help_heading = "Audit export", long, env = "GANTRY_AUDIT_EXPORT_FORMAT", default_value = "jsonl")]
    pub audit_export_format: ExportFormat,
    /// The endpoint's credential: sent as `Authorization: Splunk <token>`,
    /// `DD-API-KEY`, or `Authorization: Bearer <token>`. Reloads.
    #[arg(help_heading = "Audit export", long, env = "GANTRY_AUDIT_EXPORT_TOKEN", hide_env_values = true)]
    pub audit_export_token: Option<SecretRef>,
}

/// An absolute expiry, or one relative to when something is created.
#[derive(Clone, Debug)]
pub enum Expiry {
    At(chrono::DateTime<chrono::Utc>),
    After(Period),
}

impl std::str::FromStr for Expiry {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        if let Ok(at) = chrono::DateTime::parse_from_rfc3339(s) {
            return Ok(Self::At(at.into()));
        }
        s.parse::<Period>().map(Self::After).map_err(|_| format!("{s:?} is neither an RFC 3339 time nor a period"))
    }
}

impl Expiry {
    pub fn from(&self, created: chrono::DateTime<chrono::Utc>) -> chrono::DateTime<chrono::Utc> {
        match self {
            Self::At(at) => *at,
            Self::After(period) => created + period.0,
        }
    }
}

pub use gantry_server::audit_export::ExportFormat;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Redirects {
    Off,
    On,
}
