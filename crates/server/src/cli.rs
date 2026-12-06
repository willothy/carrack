use std::{net::SocketAddr, path::PathBuf};

use carrack_config::{Layout, SecretRef, Section, keyring::KeyringArgs};
use carrack_core::gc::Period;
use carrack_server::limits::RateLimit;
use clap::{Args, Parser, Subcommand, ValueEnum};
use ipnet::IpNet;
use url::Url;

/// How settings map to sections of `carrack.toml`: a setting's section is its
/// help heading, and its key is its field name less the section's prefix.
pub const LAYOUT: Layout = Layout {
    env: "CARRACK_CONFIG",
    sections: &[
        Section { name: "server", heading: "Server", prefixes: &[] },
        Section { name: "storage", heading: "Storage", prefixes: &["storage_"] },
        Section { name: "metadata", heading: "Metadata", prefixes: &["meta_"] },
        Section { name: "gc", heading: "Garbage collection", prefixes: &["gc_"] },
        Section { name: "auth", heading: "Authentication", prefixes: &[] },
        Section { name: "encryption", heading: "Encryption", prefixes: &["encryption_"] },
        Section { name: "cloud", heading: "Carrack Cloud", prefixes: &["cloud_"] },
        Section { name: "outbound", heading: "Outbound requests", prefixes: &["outbound_"] },
        Section { name: "signatures", heading: "Signatures", prefixes: &["signature_"] },
        Section { name: "go", heading: "Go modules", prefixes: &["go_"] },
        Section { name: "webhooks", heading: "Webhooks", prefixes: &["webhook_"] },
        Section { name: "audit_export", heading: "Audit export", prefixes: &["audit_export_"] },
        Section { name: "limits", heading: "Limits", prefixes: &[] },
        Section { name: "observability", heading: "Observability", prefixes: &[] },
    ],
};

#[derive(Parser)]
#[command(name = "carrack", version, about = "Package and container registry in a box")]
#[command(args_conflicts_with_subcommands = true)]
pub struct Cli {
    /// A TOML file of settings (see docs/configuration.md). Flags and
    /// environment variables override it.
    #[arg(long, global = true, env = "CARRACK_CONFIG", value_name = "FILE")]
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
    /// Work with this server's Carrack Cloud registration.
    #[command(subcommand)]
    Cloud(CloudCommand),
    /// Work with the audit log offline.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Publish Go modules to a Carrack Go registry.
    #[command(subcommand)]
    Go(GoCommand),
}

#[derive(Subcommand)]
pub enum GoCommand {
    /// Zip a module the way the go command does (leaving out VCS
    /// directories, nested modules, and vendored packages), check it, and
    /// upload it as one version. Prints the go.sum lines consumers will record.
    Publish(GoPublishArgs),
}

#[derive(Args)]
pub struct GoPublishArgs {
    /// The registry's GOPROXY URL: `https://<host>/go/<org>/<registry>`.
    #[arg(long, env = "CARRACK_GO_REGISTRY", required_unless_present = "output")]
    pub registry: Option<Url>,
    /// A Carrack token with write on the registry, such as one from
    /// `POST /auth/oidc/exchange` in CI.
    #[arg(long, env = "CARRACK_TOKEN", hide_env_values = true, required_unless_present = "output")]
    pub token: Option<String>,
    /// The version: a tag such as `v1.2.3`, or a pseudo-version.
    #[arg(long)]
    pub version: String,
    /// The module path. Default: the module directive of `<dir>/go.mod`.
    #[arg(long)]
    pub module: Option<String>,
    /// Write the zip to this file instead of uploading it.
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// The module's root directory.
    #[arg(default_value = ".")]
    pub dir: PathBuf,
}

#[derive(Subcommand)]
pub enum AuditCommand {
    /// Verify exported audit objects (CARRACK_AUDIT_EXPORT_BUCKET) copied from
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
    /// Print a fresh single-use client assertion (private_key_jwt) for Carrack
    /// Cloud's token endpoint, signed with this server's key: for calling the
    /// cloud as this server by hand. With embedded metadata, stop the server
    /// first.
    ClientAssertion(Box<ServeArgs>),
}

#[derive(Subcommand)]
pub enum TokenCommand {
    /// Print a new random token, for use as CARRACK_BOOTSTRAP_TOKEN.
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
    /// passwords, the Carrack Cloud credentials) under the active key, so
    /// older keys can leave the keyring. Each one is audited. With embedded
    /// metadata, stop the server first (or use POST /api/v1/keys/rotate);
    /// with Postgres it can run beside it.
    Rotate(Box<ServeArgs>),
}

#[derive(Args, Clone)]
pub struct ServeArgs {
    /// Address to listen on.
    #[arg(help_heading = "Server", long, env = "CARRACK_LISTEN", default_value = "0.0.0.0:8080")]
    pub listen: SocketAddr,
    /// The URL clients reach this server at.
    #[arg(help_heading = "Server", long, env = "CARRACK_PUBLIC_URL", default_value = "http://localhost:8080")]
    pub public_url: Url,
    /// Local directory for the metadata database.
    #[arg(help_heading = "Server", long, env = "CARRACK_DATA_DIR", default_value = "./data")]
    pub data_dir: PathBuf,
    /// Create this org on startup if it does not exist.
    #[arg(help_heading = "Server", long, env = "CARRACK_DEFAULT_ORG")]
    pub default_org: Option<String>,
    /// Take client IPs from the last X-Forwarded-For entry, the one the proxy
    /// in front added. Enable only behind a trusted proxy that every request
    /// passes; CARRACK_CLIENT_IP_HEADER chooses another source.
    #[arg(help_heading = "Server", long, env = "CARRACK_TRUST_PROXY_HEADERS", default_value_t = false, action = clap::ArgAction::Set)]
    pub trust_proxy_headers: bool,
    /// Where client IPs (rate limits, token CIDRs, audit events) come from: a
    /// header the proxy in front sets itself (Fly-Client-IP,
    /// CF-Connecting-IP, X-Real-IP), x-forwarded-for for its last entry, or
    /// peer for the TCP connection. Default: Fly-Client-IP on Fly.io
    /// (FLY_APP_NAME is set), else x-forwarded-for with
    /// CARRACK_TRUST_PROXY_HEADERS, else peer.
    #[arg(help_heading = "Server", long, env = "CARRACK_CLIENT_IP_HEADER")]
    pub client_ip_header: Option<carrack_core::client_ip::ClientIp>,
    /// Comma-separated dashboard origins allowed to call /api and /auth from
    /// browsers and to receive SSO sign-in results.
    #[arg(help_heading = "Server", long, env = "CARRACK_DASHBOARD_ORIGINS", value_delimiter = ',')]
    pub dashboard_origins: Vec<Url>,
    /// Log as JSON lines instead of human-readable text.
    #[arg(help_heading = "Server", long, env = "CARRACK_LOG_JSON", default_value_t = false, action = clap::ArgAction::Set)]
    pub log_json: bool,
    /// On SIGTERM, how long to keep accepting requests while /readyz fails,
    /// so load balancers stop routing here first. Match it to the load
    /// balancer's health check interval times its failure threshold.
    #[arg(help_heading = "Server", long, env = "CARRACK_SHUTDOWN_DELAY", default_value = "0")]
    pub shutdown_delay: Period,
    /// Once the listener closes, how long in-flight requests (uploads and
    /// downloads included) may run before the server stops anyway.
    #[arg(help_heading = "Server", long, env = "CARRACK_SHUTDOWN_TIMEOUT", default_value = "30s")]
    pub shutdown_timeout: Period,

    /// Where blobs live: s3://bucket/prefix, gs://bucket/prefix,
    /// az://container/prefix, file:///path, or memory://. Defaults to
    /// <data-dir>/objects on local disk. Cloud credentials come from the usual
    /// AWS_*, GOOGLE_*, or AZURE_* variables, or the platform's workload
    /// identity (see docs/secrets.md).
    #[arg(help_heading = "Storage", long, env = "CARRACK_STORAGE_URL")]
    pub storage_url: Option<String>,
    /// Answer blob downloads (OCI blob GETs, npm tarballs, .crate files) with
    /// a redirect to a presigned URL, so clients fetch the bytes from the
    /// bucket rather than through Carrack. Needs a store that presigns URLs
    /// (s3://, gs://, az://).
    #[arg(help_heading = "Storage", long, env = "CARRACK_STORAGE_REDIRECTS", value_enum, default_value_t = Redirects::Off)]
    pub storage_redirects: Redirects,
    /// How long a presigned download URL stays valid, from 1s to 7d.
    #[arg(help_heading = "Storage", long, env = "CARRACK_STORAGE_REDIRECT_TTL", default_value = "5m")]
    pub storage_redirect_ttl: Period,
    /// A CDN in front of the bucket: presigned URLs get its scheme, host, and
    /// port, and its path before the object's. The CDN must forward the path
    /// and query to the bucket with the bucket's own Host.
    #[arg(help_heading = "Storage", long, env = "CARRACK_STORAGE_PUBLIC_BASE_URL")]
    pub storage_public_base_url: Option<Url>,

    /// Metadata in Postgres (postgres://user:pass@host/db), shared by every
    /// replica. Unset, metadata lives in <data-dir>/meta.db (embedded Turso),
    /// which allows a single replica. Reloads: new connections use the new
    /// URL.
    #[arg(help_heading = "Metadata", long, env = "CARRACK_DATABASE_URL", hide_env_values = true)]
    pub database_url: Option<SecretRef>,
    /// The Postgres password, replacing any in CARRACK_DATABASE_URL. Reloads:
    /// new connections use the new password.
    #[arg(help_heading = "Metadata", long, env = "CARRACK_DATABASE_PASSWORD", hide_env_values = true)]
    pub database_password: Option<SecretRef>,
    /// Most Postgres connections each replica opens.
    #[arg(help_heading = "Metadata", long, env = "CARRACK_DATABASE_MAX_CONNECTIONS", default_value_t = 16)]
    pub database_max_connections: u32,
    /// Sync the embedded database to this Turso Cloud database
    /// (libsql://... or https://...); TURSO_DATABASE_URL also works. Every
    /// write is pushed before it is acknowledged, and an empty data directory
    /// is restored from it. Only one replica may run against it.
    #[arg(help_heading = "Metadata", long, env = "CARRACK_TURSO_DATABASE_URL")]
    pub turso_database_url: Option<String>,
    /// Auth token for the Turso Cloud database; TURSO_AUTH_TOKEN also works.
    /// Reloads: the next sync request sends the new token.
    #[arg(help_heading = "Metadata", long, env = "CARRACK_TURSO_AUTH_TOKEN", hide_env_values = true)]
    pub turso_auth_token: Option<SecretRef>,
    /// Make the embedded database durable in object storage: `bucket` keeps
    /// a change log under meta/ in the storage bucket, or give a storage URL
    /// of its own. Every write is in the log before it is acknowledged, and
    /// an empty data directory is restored from it. Only one replica may
    /// write to a log (a second is fenced); not with Postgres or Turso Cloud.
    #[arg(help_heading = "Metadata", long, env = "CARRACK_META_LOG")]
    pub meta_log: Option<String>,
    /// Snapshot the metadata log after this many segments (one per write),
    /// deleting the segments the snapshot covers.
    #[arg(help_heading = "Metadata", long, env = "CARRACK_META_LOG_SNAPSHOT_EVERY", default_value_t = 1000)]
    pub meta_log_snapshot_every: u64,

    /// How often garbage collection runs, like 1h or 30m; 0 disables the
    /// schedule (POST /api/v1/gc still works).
    #[arg(help_heading = "Garbage collection", long, env = "CARRACK_GC_INTERVAL", default_value = "1h")]
    pub gc_interval: Period,
    /// Blobs and objects created or last referenced within this period are
    /// never collected, which protects uploads and pushes in progress.
    #[arg(help_heading = "Garbage collection", long, env = "CARRACK_GC_GRACE", default_value = "24h")]
    pub gc_grace: Period,
    /// Upload sessions idle for longer than this are deleted with their parts.
    #[arg(help_heading = "Garbage collection", long, env = "CARRACK_UPLOAD_TTL", default_value = "24h")]
    pub upload_ttl: Period,
    /// Allow a grace period or upload TTL under an hour, down to zero. For
    /// tests only: collection can then fail pushes and uploads in progress.
    #[arg(help_heading = "Garbage collection", long, env = "CARRACK_GC_TEST_MODE", default_value_t = false, action = clap::ArgAction::Set)]
    pub gc_test_mode: bool,

    /// An instance administrator token from `carrack token generate`, for
    /// automation. Without it, the first start of an empty server logs a
    /// one-time setup URL and token instead. Revoke it once setup is done.
    #[arg(help_heading = "Authentication", long, env = "CARRACK_BOOTSTRAP_TOKEN", hide_env_values = true)]
    pub bootstrap_token: Option<SecretRef>,
    /// When the bootstrap token expires: an RFC 3339 time, or a period like
    /// 24h from when the token is created (its first start).
    #[arg(help_heading = "Authentication", long, env = "CARRACK_BOOTSTRAP_TOKEN_EXPIRES")]
    pub bootstrap_token_expires: Option<Expiry>,
    /// How long each key signing protocol sessions (docker's bearer tokens)
    /// signs before a new one takes over. Replaced keys verify only until the
    /// sessions they signed expire. Replicas sharing a database rotate once,
    /// under a lease, and pick up new keys without a restart.
    #[arg(help_heading = "Authentication", long, env = "CARRACK_SESSION_KEY_ROTATION", default_value = "24h")]
    pub session_key_rotation: Period,
    /// A DNS server (address:port) for the TXT lookups that verify an org's
    /// email domains for SSO enforcement, instead of the system's resolver.
    #[arg(help_heading = "Authentication", long, env = "CARRACK_DNS_SERVER")]
    pub dns_server: Option<std::net::SocketAddr>,

    #[command(flatten)]
    pub keyring: KeyringArgs,

    /// Sign in through Carrack Cloud (https://cloud.carrack.dev) for every org,
    /// instead of per-org SSO. Needs CARRACK_CLOUD_REGISTRATION_TOKEN, or
    /// CARRACK_CLOUD_PRIMARY with client credentials.
    #[arg(help_heading = "Carrack Cloud", long, env = "CARRACK_CLOUD_URL")]
    pub cloud_url: Option<Url>,
    /// The registration token of a tenant created in Carrack Cloud. The
    /// server registers its public URL and a public key with it on startup,
    /// and keeps the private key, encrypted with the keyring.
    #[arg(help_heading = "Carrack Cloud", long, env = "CARRACK_CLOUD_REGISTRATION_TOKEN", hide_env_values = true)]
    pub cloud_registration_token: Option<SecretRef>,
    /// This is the hosted Carrack server: it signs in with the static client
    /// credentials below, and any signed-in user may create an org.
    #[arg(help_heading = "Carrack Cloud", long, env = "CARRACK_CLOUD_PRIMARY", default_value_t = false, action = clap::ArgAction::Set)]
    pub cloud_primary: bool,
    /// The hosted server's OIDC client id at Carrack Cloud.
    #[arg(help_heading = "Carrack Cloud", long, env = "CARRACK_CLOUD_CLIENT_ID")]
    pub cloud_client_id: Option<String>,
    /// The hosted server's OIDC client secret at Carrack Cloud. Reloads.
    #[arg(help_heading = "Carrack Cloud", long, env = "CARRACK_CLOUD_CLIENT_SECRET", hide_env_values = true)]
    pub cloud_client_secret: Option<SecretRef>,

    /// Comma-separated CIDRs that requests to user-configured URLs (upstreams,
    /// OIDC issuers) may reach besides public addresses, such as an internal
    /// Artifactory or Keycloak: `10.0.0.0/8,fd00::/8`. Default: none.
    #[arg(help_heading = "Outbound requests", long, env = "CARRACK_OUTBOUND_ALLOW_CIDRS", value_delimiter = ',')]
    pub outbound_allow_cidrs: Vec<IpNet>,

    /// A Sigstore trusted_root.json to verify keyless signatures against,
    /// replacing the public-good root built into Carrack: a private Sigstore
    /// deployment's (`cosign trusted-root create`), or a newer public-good
    /// root from Sigstore's TUF repository. Read at startup; verification never
    /// makes network calls. A registry's signature policy may carry its own.
    #[arg(help_heading = "Signatures", long, env = "CARRACK_SIGNATURE_TRUSTED_ROOT")]
    pub signature_trusted_root: Option<PathBuf>,

    /// The checksum database Go pull-through caches check go.mod files and
    /// module zips against before caching them, as a GOSUMDB verifier key
    /// (`name+hash+key`), and that they pass through to go clients at
    /// `sumdb/<name>/`. `off` checks nothing.
    #[arg(help_heading = "Go modules", long, env = "CARRACK_GO_SUMDB", default_value = carrack_go::sumdb::SUM_GOLANG_ORG)]
    pub go_sumdb: String,
    /// Where that checksum database is served.
    #[arg(help_heading = "Go modules", long, env = "CARRACK_GO_SUMDB_URL", default_value = "https://sum.golang.org")]
    pub go_sumdb_url: Url,
    /// Comma-separated module path prefixes (globs, as in GONOSUMDB) that the
    /// checksum database does not know, such as a private upstream's modules:
    /// caches fetch them unchecked. Default: none.
    #[arg(help_heading = "Go modules", long, env = "CARRACK_GO_NOSUMDB", value_delimiter = ',')]
    pub go_nosumdb: Vec<String>,
    /// Comma-separated module path prefixes (globs, as in GOPRIVATE) that Go
    /// caches never ask their upstream for, answering 404 instead: your private
    /// modules, so a module someone publishes at the same path on the public
    /// proxy cannot stand in for one. Default: none.
    #[arg(help_heading = "Go modules", long, env = "CARRACK_GO_PRIVATE", value_delimiter = ',')]
    pub go_private: Vec<String>,

    /// How long a webhook delivery is retried after it is enqueued (or
    /// redelivered) before it is given up as failed.
    #[arg(help_heading = "Webhooks", long, env = "CARRACK_WEBHOOK_RETRY_FOR", default_value = "24h")]
    pub webhook_retry_for: Period,
    /// The wait after a delivery's first failed attempt. It doubles with each
    /// further failure, up to an hour.
    #[arg(help_heading = "Webhooks", long, env = "CARRACK_WEBHOOK_FIRST_RETRY", default_value = "10s")]
    pub webhook_first_retry: Period,
    /// How long one delivery request may take before it counts as failed.
    #[arg(help_heading = "Webhooks", long, env = "CARRACK_WEBHOOK_TIMEOUT", default_value = "10s")]
    pub webhook_timeout: Period,
    /// Disable a webhook, with an audit event, once this many consecutive
    /// attempts (across its deliveries) failed over at least
    /// CARRACK_WEBHOOK_DISABLE_AFTER. An administrator enables it again.
    #[arg(help_heading = "Webhooks", long, env = "CARRACK_WEBHOOK_DISABLE_AFTER_FAILURES", default_value_t = 30)]
    pub webhook_disable_after_failures: i64,
    /// How long a webhook's failures must have lasted before it is disabled.
    #[arg(help_heading = "Webhooks", long, env = "CARRACK_WEBHOOK_DISABLE_AFTER", default_value = "24h")]
    pub webhook_disable_after: Period,

    /// Stream every audit chain (each org's and the instance's) as JSON lines
    /// to the storage bucket, under audit/<chain>/<date>/<first seq>-<last
    /// seq>.jsonl. Objects are written once and never changed.
    #[arg(help_heading = "Audit export", long, env = "CARRACK_AUDIT_EXPORT_BUCKET", default_value_t = false, action = clap::ArgAction::Set)]
    pub audit_export_bucket: bool,
    /// Start a new bucket object after this many events of a chain.
    #[arg(help_heading = "Audit export", long, env = "CARRACK_AUDIT_EXPORT_ROLL_EVENTS", default_value_t = 1000)]
    pub audit_export_roll_events: usize,
    /// Write a bucket object once its oldest event has waited this long,
    /// however few events it holds.
    #[arg(help_heading = "Audit export", long, env = "CARRACK_AUDIT_EXPORT_ROLL_AFTER", default_value = "5m")]
    pub audit_export_roll_after: Period,
    /// Also send every audit event to this HTTP endpoint, in order, as
    /// CARRACK_AUDIT_EXPORT_FORMAT says: a Splunk HTTP Event Collector
    /// (https://splunk:8088/services/collector/event), Datadog's log intake
    /// (https://http-intake.logs.datadoghq.com/api/v2/logs), or any endpoint
    /// taking JSON lines.
    #[arg(help_heading = "Audit export", long, env = "CARRACK_AUDIT_EXPORT_URL")]
    pub audit_export_url: Option<Url>,
    /// What the endpoint expects: `jsonl` (one event per line), `splunk`
    /// (HEC events), or `datadog` (a JSON array of logs).
    #[arg(help_heading = "Audit export", long, env = "CARRACK_AUDIT_EXPORT_FORMAT", default_value = "jsonl")]
    pub audit_export_format: ExportFormat,
    /// The endpoint's credential: sent as `Authorization: Splunk <token>`,
    /// `DD-API-KEY`, or `Authorization: Bearer <token>`. Reloads.
    #[arg(help_heading = "Audit export", long, env = "CARRACK_AUDIT_EXPORT_TOKEN", hide_env_values = true)]
    pub audit_export_token: Option<SecretRef>,
    /// The largest request body the management API, /auth, and /setup read,
    /// like 1MiB.
    #[arg(help_heading = "Limits", long, env = "CARRACK_API_BODY_LIMIT", default_value = "1MiB")]
    pub api_body_limit: ByteSize,
    /// The largest OCI manifest or index a push may send.
    #[arg(help_heading = "Limits", long, env = "CARRACK_MANIFEST_BODY_LIMIT", default_value = "4MiB")]
    pub manifest_body_limit: ByteSize,
    /// The largest npm package document: what `npm publish` sends, with its
    /// tarball inlined as base64, and deprecate and unpublish edits.
    #[arg(help_heading = "Limits", long, env = "CARRACK_NPM_DOCUMENT_BODY_LIMIT", default_value = "256MiB")]
    pub npm_document_body_limit: ByteSize,
    /// The largest Maven file a deploy may upload or a pull-through cache
    /// fetches, checked as it streams.
    #[arg(help_heading = "Limits", long, env = "CARRACK_MAVEN_FILE_LIMIT", default_value = "2GiB")]
    pub maven_file_limit: ByteSize,
    /// How many uploads (OCI blob uploads, npm and cargo publishes) this
    /// replica streams at once; more are refused with 503 and retried by the
    /// clients. 0 is unlimited.
    #[arg(help_heading = "Limits", long, env = "CARRACK_UPLOAD_CONCURRENCY", default_value_t = 64)]
    pub upload_concurrency: usize,
    /// How long a request may take to produce its response headers before it
    /// fails with 503. Uploads, publishes, and the API's garbage collection,
    /// retention, and key rotation runs are exempt, and a response that has
    /// started (a blob download) is never cut off. 0 disables it.
    #[arg(help_heading = "Limits", long, env = "CARRACK_REQUEST_TIMEOUT", default_value = "2m")]
    pub request_timeout: Period,
    /// How long a request body may send nothing before the request fails, so
    /// a stalled upload gives back its slot. 0 disables it.
    #[arg(help_heading = "Limits", long, env = "CARRACK_BODY_IDLE_TIMEOUT", default_value = "1m")]
    pub body_idle_timeout: Period,
    /// Management API requests allowed per token (or per client IP without
    /// one), as a token bucket: 1200/1m allows bursts of 1200 and 20 a second
    /// after. Counted per replica. off disables it.
    #[arg(help_heading = "Limits", long, env = "CARRACK_API_RATE_LIMIT", default_value = "1200/1m")]
    pub api_rate_limit: RateLimit,
    /// Failed authentications allowed per client IP and per credential. Once
    /// either is used up, requests with credentials from that IP or with that
    /// credential get 429 until it refills. Counted per replica. off disables
    /// it.
    #[arg(help_heading = "Limits", long, env = "CARRACK_AUTH_FAILURE_RATE_LIMIT", default_value = "20/1m")]
    pub auth_failure_rate_limit: RateLimit,

    /// Serve Prometheus metrics at /metrics (and /healthz and /readyz) on
    /// this address, like 0.0.0.0:9090: a listener of its own, so metrics are
    /// not public with the registry. Unset, no metrics are recorded.
    #[arg(help_heading = "Observability", long, env = "CARRACK_METRICS_LISTEN")]
    pub metrics_listen: Option<SocketAddr>,
    /// Export traces over OTLP to this collector, like http://otel:4317 (gRPC)
    /// or http://otel:4318 (HTTP). The standard OTEL_SERVICE_NAME,
    /// OTEL_RESOURCE_ATTRIBUTES, OTEL_TRACES_SAMPLER(_ARG), and
    /// OTEL_EXPORTER_OTLP_HEADERS variables apply. Unset, tracing is off.
    #[arg(help_heading = "Observability", long, env = "CARRACK_OTEL_ENDPOINT")]
    pub otel_endpoint: Option<Url>,
    /// The OTLP protocol: grpc, or http/protobuf. Defaults to
    /// OTEL_EXPORTER_OTLP_PROTOCOL, then grpc.
    #[arg(help_heading = "Observability", long, env = "CARRACK_OTEL_PROTOCOL")]
    pub otel_protocol: Option<OtlpProtocol>,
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

pub use carrack_server::audit_export::ExportFormat;

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Redirects {
    Off,
    On,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum OtlpProtocol {
    Grpc,
    #[value(name = "http/protobuf")]
    HttpProtobuf,
}

/// A size in bytes, written with a binary unit: 512KiB, 4MiB, 1GiB, or a
/// bare number of bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ByteSize(pub usize);

impl std::str::FromStr for ByteSize {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim();
        let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
        let (number, unit) = s.split_at(split);
        let shift = match unit.trim() {
            "" | "B" => 0,
            "KiB" => 10,
            "MiB" => 20,
            "GiB" => 30,
            _ => return Err(format!("invalid size {s:?}: use a number and B, KiB, MiB, or GiB, like 4MiB")),
        };
        number
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_mul(1 << shift))
            .filter(|&n| n > 0)
            .map(Self)
            .ok_or_else(|| format!("invalid size {s:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::ByteSize;

    #[test]
    fn sizes() {
        for (text, bytes) in [("512", 512), ("1KiB", 1024), ("4MiB", 4 << 20), ("2 GiB", 2 << 30), ("7B", 7)] {
            assert_eq!(text.parse::<ByteSize>(), Ok(ByteSize(bytes)), "{text}");
        }
        for bad in ["", "0", "4MB", "MiB", "-1KiB"] {
            assert!(bad.parse::<ByteSize>().is_err(), "{bad}");
        }
    }
}
