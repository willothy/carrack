# Configuration

Both binaries, `carrack` (the registry server) and `carrack-cloud`, read their settings from command-line flags,
environment variables, and an optional TOML file. Each setting is defined once, in the binary's clap
definitions; the reference below is generated from them (a test fails when it is out of date, and
`CARRACK_UPDATE_DOCS=1 cargo test` regenerates it).

## Precedence

For every setting, the first of these that is set wins:

1. the flag (`--gc-interval 2h`);
2. the environment variable (`CARRACK_GC_INTERVAL=2h`);
3. for a secret, its `_FILE` variable (`CARRACK_DATABASE_PASSWORD_FILE=/run/secrets/db-password`);
4. the config file;
5. the built-in default.

## The config file

`--config carrack.toml`, or `CARRACK_CONFIG=carrack.toml` (`CARRACK_CLOUD_CONFIG` for `carrack-cloud`). Settings live
in sections; a key is the setting's flag without its section's prefix, with `_` for `-`. Lists are TOML arrays (or
one comma-separated string). Unknown sections and keys are errors, so a typo does not silently fall back to a
default.

```toml
[server]
listen = "0.0.0.0:8080"
public_url = "https://registry.example.com"
dashboard_origins = ["https://dashboard.example.com"]

[storage]
url = "s3://acme-carrack/registry"   # credentials from the workload identity, see docs/secrets.md

[metadata]
database_url = "postgres://carrack@db.internal/carrack"
database_password = "file:/run/secrets/carrack-db-password"

[gc]
interval = "1h"

[auth]
session_key_rotation = "24h"

[encryption]
kms_key = ["awskms:alias/carrack"]

[outbound]
allow_cidrs = ["10.20.0.0/16"]
```

`carrack config check` (and `carrack-cloud config check`) validates the flags, environment, and file together, reads
every secret they reference, refuses combinations that cannot work, and prints the effective settings with where
each came from. Secrets show where they are read from, never their value:

```console
$ carrack config check --config carrack.toml
# carrack.toml is valid. Effective settings:

[server]
listen = "0.0.0.0:8080"  # config file
public_url = "https://registry.example.com"  # CARRACK_PUBLIC_URL
...
[metadata]
database_url = "<redacted>"  # config file
database_password = "file:/run/secrets/carrack-db-password"  # config file
```

## Secrets

Settings marked *Secret* below take their value inline, or a reference:

| Written as | Read from |
| --- | --- |
| `file:/run/secrets/db-password` | the file (its trailing line break dropped) |
| `env:DB_PASSWORD` | another environment variable |
| anything else | the value itself |

A reference works in a flag, an environment variable, or the file. Every secret's variable also has a `_FILE`
form: `CARRACK_DATABASE_PASSWORD_FILE=/run/secrets/db-password` is `CARRACK_DATABASE_PASSWORD=file:/run/secrets/db-password`.

**Reloading.** A secret read from a file is read again every 5 seconds, and settings marked *Reloads* take a changed
value without a restart. Kubernetes and Docker secret updates (a symlink or file swapped in place) are picked up the
same way. The log records each reload by setting and path, never the value; an empty or unreadable file keeps the
previous value and logs a warning.

| Setting | On reload |
| --- | --- |
| `CARRACK_DATABASE_URL`, `CARRACK_DATABASE_PASSWORD` (and the cloud's) | New Postgres connections use the new credentials; open ones keep theirs until they close |
| `CARRACK_TURSO_AUTH_TOKEN` | The next sync request sends the new token |
| `CARRACK_ENCRYPTION_KEY`, `CARRACK_ENCRYPTION_KEYS` | The keyring is rebuilt; an invalid file keeps the previous keyring |
| `CARRACK_VAULT_TOKEN` | The next Vault request uses the new token (point it at Vault Agent's sink file) |
| `CARRACK_CLOUD_CLIENT_SECRET` | The hosted server signs in with the new secret |
| `CARRACK_AUDIT_EXPORT_TOKEN` | The next batch sent to the audit export endpoint carries the new token |
| `CARRACK_CLOUD_PRIMARY_CLIENT_SECRET`, `CARRACK_CLOUD_GITHUB_CLIENT_SECRET`, `CARRACK_CLOUD_GOOGLE_CLIENT_SECRET` | The cloud uses the new secret |

Secrets read once at startup (`CARRACK_BOOTSTRAP_TOKEN`, `CARRACK_CLOUD_REGISTRATION_TOKEN`, `CARRACK_CLOUD_SMTP_URL`)
still take references. See [docs/secrets.md](secrets.md) for which secrets can be avoided altogether, and how to
rotate each kind.

## `carrack` reference

<!-- BEGIN carrack reference -->

### `[server]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `listen` | `CARRACK_LISTEN` | `0.0.0.0:8080` | Address to listen on. |
| `public_url` | `CARRACK_PUBLIC_URL` | `http://localhost:8080` | The URL clients reach this server at. |
| `data_dir` | `CARRACK_DATA_DIR` | `./data` | Local directory for the metadata database. |
| `default_org` | `CARRACK_DEFAULT_ORG` |  | Create this org on startup if it does not exist. |
| `trust_proxy_headers` | `CARRACK_TRUST_PROXY_HEADERS` | `false` | Take client IPs from the last X-Forwarded-For entry, the one the proxy in front added. Enable only behind a trusted proxy that every request passes; CARRACK_CLIENT_IP_HEADER chooses another source. |
| `client_ip_header` | `CARRACK_CLIENT_IP_HEADER` |  | Where client IPs (rate limits, token CIDRs, audit events) come from: a header the proxy in front sets itself (Fly-Client-IP, CF-Connecting-IP, X-Real-IP), x-forwarded-for for its last entry, or peer for the TCP connection. Default: Fly-Client-IP on Fly.io (FLY_APP_NAME is set), else x-forwarded-for with CARRACK_TRUST_PROXY_HEADERS, else peer. |
| `dashboard_origins` | `CARRACK_DASHBOARD_ORIGINS` |  | Comma-separated dashboard origins allowed to call /api and /auth from browsers and to receive SSO sign-in results. |
| `log_json` | `CARRACK_LOG_JSON` | `false` | Log as JSON lines instead of human-readable text. |
| `shutdown_delay` | `CARRACK_SHUTDOWN_DELAY` | `0` | On SIGTERM, how long to keep accepting requests while /readyz fails, so load balancers stop routing here first. Match it to the load balancer's health check interval times its failure threshold. |
| `shutdown_timeout` | `CARRACK_SHUTDOWN_TIMEOUT` | `30s` | Once the listener closes, how long in-flight requests (uploads and downloads included) may run before the server stops anyway. |

### `[storage]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `url` | `CARRACK_STORAGE_URL` |  | Where blobs live: s3://bucket/prefix, gs://bucket/prefix, az://container/prefix, file:///path, or memory://. Defaults to <data-dir>/objects on local disk. Cloud credentials come from the usual AWS_*, GOOGLE_*, or AZURE_* variables, or the platform's workload identity (see docs/secrets.md). |
| `redirects` | `CARRACK_STORAGE_REDIRECTS` | `off` | Answer blob downloads (OCI blob GETs, npm tarballs, .crate files) with a redirect to a presigned URL, so clients fetch the bytes from the bucket rather than through Carrack. Needs a store that presigns URLs (s3://, gs://, az://). |
| `redirect_ttl` | `CARRACK_STORAGE_REDIRECT_TTL` | `5m` | How long a presigned download URL stays valid, from 1s to 7d. |
| `public_base_url` | `CARRACK_STORAGE_PUBLIC_BASE_URL` |  | A CDN in front of the bucket: presigned URLs get its scheme, host, and port, and its path before the object's. The CDN must forward the path and query to the bucket with the bucket's own Host. |

### `[metadata]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `database_url` | `CARRACK_DATABASE_URL` |  | Metadata in Postgres (postgres://user:pass@host/db), shared by every replica. Unset, metadata lives in <data-dir>/meta.db (embedded Turso), which allows a single replica. Reloads: new connections use the new URL. Secret: takes `file:` and `env:` references, or `CARRACK_DATABASE_URL_FILE`. |
| `database_password` | `CARRACK_DATABASE_PASSWORD` |  | The Postgres password, replacing any in CARRACK_DATABASE_URL. Reloads: new connections use the new password. Secret: takes `file:` and `env:` references, or `CARRACK_DATABASE_PASSWORD_FILE`. |
| `database_max_connections` | `CARRACK_DATABASE_MAX_CONNECTIONS` | `16` | Most Postgres connections each replica opens. |
| `turso_database_url` | `CARRACK_TURSO_DATABASE_URL` |  | Sync the embedded database to this Turso Cloud database (libsql://... or https://...); TURSO_DATABASE_URL also works. Every write is pushed before it is acknowledged, and an empty data directory is restored from it. Only one replica may run against it. |
| `turso_auth_token` | `CARRACK_TURSO_AUTH_TOKEN` |  | Auth token for the Turso Cloud database; TURSO_AUTH_TOKEN also works. Reloads: the next sync request sends the new token. Secret: takes `file:` and `env:` references, or `CARRACK_TURSO_AUTH_TOKEN_FILE`. |
| `log` | `CARRACK_META_LOG` |  | Make the embedded database durable in object storage: `bucket` keeps a change log under meta/ in the storage bucket, or give a storage URL of its own. Every write is in the log before it is acknowledged, and an empty data directory is restored from it. Only one replica may write to a log (a second is fenced); not with Postgres or Turso Cloud. |
| `log_snapshot_every` | `CARRACK_META_LOG_SNAPSHOT_EVERY` | `1000` | Snapshot the metadata log after this many segments (one per write), deleting the segments the snapshot covers. |

### `[gc]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `interval` | `CARRACK_GC_INTERVAL` | `1h` | How often garbage collection runs, like 1h or 30m; 0 disables the schedule (POST /api/v1/gc still works). |
| `grace` | `CARRACK_GC_GRACE` | `24h` | Blobs and objects created or last referenced within this period are never collected, which protects uploads and pushes in progress. |
| `upload_ttl` | `CARRACK_UPLOAD_TTL` | `24h` | Upload sessions idle for longer than this are deleted with their parts. |
| `test_mode` | `CARRACK_GC_TEST_MODE` | `false` | Allow a grace period or upload TTL under an hour, down to zero. For tests only: collection can then fail pushes and uploads in progress. |

### `[auth]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `bootstrap_token` | `CARRACK_BOOTSTRAP_TOKEN` |  | An instance administrator token from `carrack token generate`, for automation. Without it, the first start of an empty server logs a one-time setup URL and token instead. Revoke it once setup is done. Secret: takes `file:` and `env:` references, or `CARRACK_BOOTSTRAP_TOKEN_FILE`. |
| `bootstrap_token_expires` | `CARRACK_BOOTSTRAP_TOKEN_EXPIRES` |  | When the bootstrap token expires: an RFC 3339 time, or a period like 24h from when the token is created (its first start). |
| `session_key_rotation` | `CARRACK_SESSION_KEY_ROTATION` | `24h` | How long each key signing protocol sessions (docker's bearer tokens) signs before a new one takes over. Replaced keys verify only until the sessions they signed expire. Replicas sharing a database rotate once, under a lease, and pick up new keys without a restart. |
| `dns_server` | `CARRACK_DNS_SERVER` |  | A DNS server (address:port) for the TXT lookups that verify an org's email domains for SSO enforcement, instead of the system's resolver. |

### `[encryption]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `key` | `CARRACK_ENCRYPTION_KEY` |  | Base64 of a 32-byte key that encrypts stored secrets (`openssl rand -base64 32`), with key id `default`. Prefer CARRACK_ENCRYPTION_KEYS or CARRACK_KMS_KEY. Reloads. Secret: takes `file:` and `env:` references, or `CARRACK_ENCRYPTION_KEY_FILE`. |
| `keys` | `CARRACK_ENCRYPTION_KEYS` |  | The keyring: comma-separated `id=base64` keys of 32 bytes. Every key decrypts; the active one encrypts. Reloads. Secret: takes `file:` and `env:` references, or `CARRACK_ENCRYPTION_KEYS_FILE`. |
| `active_key` | `CARRACK_ENCRYPTION_ACTIVE_KEY` |  | The id of the key that encrypts. Default: the first KMS data key, else the first key of CARRACK_ENCRYPTION_KEYS, else `default`. |
| `kms_key` | `CARRACK_KMS_KEY` |  | Envelope encryption: comma-separated KMS keys that wrap data keys, the first wrapping new ones: `awskms:<key id, ARN, or alias/name>` or `vault:<transit key>` (`vault:<mount>/<key>` for another mount). The wrapped data keys are stored in the metadata database. |
| `kms_endpoint` | `CARRACK_KMS_ENDPOINT` |  | The KMS endpoint: the Vault address (default VAULT_ADDR), or an AWS KMS endpoint such as LocalStack's (default AWS_ENDPOINT_URL_KMS). |
| `vault_token` | `CARRACK_VAULT_TOKEN` |  | A Vault token (default VAULT_TOKEN, then ~/.vault-token). Point it at Vault Agent's sink file with `file:`; it reloads. Secret: takes `file:` and `env:` references, or `CARRACK_VAULT_TOKEN_FILE`. |
| `vault_kubernetes_role` | `CARRACK_VAULT_KUBERNETES_ROLE` |  | Sign in to Vault with Kubernetes auth as this role, using the pod's service account token, instead of a Vault token. |
| `vault_kubernetes_mount` | `CARRACK_VAULT_KUBERNETES_MOUNT` | `kubernetes` | Where Vault's Kubernetes auth method is mounted. |

### `[cloud]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `url` | `CARRACK_CLOUD_URL` |  | Sign in through Carrack Cloud (https://cloud.carrack.dev) for every org, instead of per-org SSO. Needs CARRACK_CLOUD_REGISTRATION_TOKEN, or CARRACK_CLOUD_PRIMARY with client credentials. |
| `registration_token` | `CARRACK_CLOUD_REGISTRATION_TOKEN` |  | The registration token of a tenant created in Carrack Cloud. The server registers its public URL and a public key with it on startup, and keeps the private key, encrypted with the keyring. Secret: takes `file:` and `env:` references, or `CARRACK_CLOUD_REGISTRATION_TOKEN_FILE`. |
| `primary` | `CARRACK_CLOUD_PRIMARY` | `false` | This is the hosted Carrack server: it signs in with the static client credentials below, and any signed-in user may create an org. |
| `client_id` | `CARRACK_CLOUD_CLIENT_ID` |  | The hosted server's OIDC client id at Carrack Cloud. |
| `client_secret` | `CARRACK_CLOUD_CLIENT_SECRET` |  | The hosted server's OIDC client secret at Carrack Cloud. Reloads. Secret: takes `file:` and `env:` references, or `CARRACK_CLOUD_CLIENT_SECRET_FILE`. |

### `[outbound]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `allow_cidrs` | `CARRACK_OUTBOUND_ALLOW_CIDRS` |  | Comma-separated CIDRs that requests to user-configured URLs (upstreams, OIDC issuers) may reach besides public addresses, such as an internal Artifactory or Keycloak: `10.0.0.0/8,fd00::/8`. Default: none. |

### `[signatures]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `trusted_root` | `CARRACK_SIGNATURE_TRUSTED_ROOT` |  | A Sigstore trusted_root.json to verify keyless signatures against, replacing the public-good root built into Carrack: a private Sigstore deployment's (`cosign trusted-root create`), or a newer public-good root from Sigstore's TUF repository. Read at startup; verification never makes network calls. A registry's signature policy may carry its own. |

### `[go]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `sumdb` | `CARRACK_GO_SUMDB` | `sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8` | The checksum database Go pull-through caches check go.mod files and module zips against before caching them, as a GOSUMDB verifier key (`name+hash+key`), and that they pass through to go clients at `sumdb/<name>/`. `off` checks nothing. |
| `sumdb_url` | `CARRACK_GO_SUMDB_URL` | `https://sum.golang.org` | Where that checksum database is served. |
| `nosumdb` | `CARRACK_GO_NOSUMDB` |  | Comma-separated module path prefixes (globs, as in GONOSUMDB) that the checksum database does not know, such as a private upstream's modules: caches fetch them unchecked. Default: none. |
| `private` | `CARRACK_GO_PRIVATE` |  | Comma-separated module path prefixes (globs, as in GOPRIVATE) that Go caches never ask their upstream for, answering 404 instead: your private modules, so a module someone publishes at the same path on the public proxy cannot stand in for one. Default: none. |

### `[webhooks]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `retry_for` | `CARRACK_WEBHOOK_RETRY_FOR` | `24h` | How long a webhook delivery is retried after it is enqueued (or redelivered) before it is given up as failed. |
| `first_retry` | `CARRACK_WEBHOOK_FIRST_RETRY` | `10s` | The wait after a delivery's first failed attempt. It doubles with each further failure, up to an hour. |
| `timeout` | `CARRACK_WEBHOOK_TIMEOUT` | `10s` | How long one delivery request may take before it counts as failed. |
| `disable_after_failures` | `CARRACK_WEBHOOK_DISABLE_AFTER_FAILURES` | `30` | Disable a webhook, with an audit event, once this many consecutive attempts (across its deliveries) failed over at least CARRACK_WEBHOOK_DISABLE_AFTER. An administrator enables it again. |
| `disable_after` | `CARRACK_WEBHOOK_DISABLE_AFTER` | `24h` | How long a webhook's failures must have lasted before it is disabled. |

### `[audit_export]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `bucket` | `CARRACK_AUDIT_EXPORT_BUCKET` | `false` | Stream every audit chain (each org's and the instance's) as JSON lines to the storage bucket, under audit/<chain>/<date>/<first seq>-<last seq>.jsonl. Objects are written once and never changed. |
| `roll_events` | `CARRACK_AUDIT_EXPORT_ROLL_EVENTS` | `1000` | Start a new bucket object after this many events of a chain. |
| `roll_after` | `CARRACK_AUDIT_EXPORT_ROLL_AFTER` | `5m` | Write a bucket object once its oldest event has waited this long, however few events it holds. |
| `url` | `CARRACK_AUDIT_EXPORT_URL` |  | Also send every audit event to this HTTP endpoint, in order, as CARRACK_AUDIT_EXPORT_FORMAT says: a Splunk HTTP Event Collector (https://splunk:8088/services/collector/event), Datadog's log intake (https://http-intake.logs.datadoghq.com/api/v2/logs), or any endpoint taking JSON lines. |
| `format` | `CARRACK_AUDIT_EXPORT_FORMAT` | `jsonl` | What the endpoint expects: `jsonl` (one event per line), `splunk` (HEC events), or `datadog` (a JSON array of logs). |
| `token` | `CARRACK_AUDIT_EXPORT_TOKEN` |  | The endpoint's credential: sent as `Authorization: Splunk <token>`, `DD-API-KEY`, or `Authorization: Bearer <token>`. Reloads. Secret: takes `file:` and `env:` references, or `CARRACK_AUDIT_EXPORT_TOKEN_FILE`. |

### `[limits]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `api_body_limit` | `CARRACK_API_BODY_LIMIT` | `1MiB` | The largest request body the management API, /auth, and /setup read, like 1MiB. |
| `manifest_body_limit` | `CARRACK_MANIFEST_BODY_LIMIT` | `4MiB` | The largest OCI manifest or index a push may send. |
| `npm_document_body_limit` | `CARRACK_NPM_DOCUMENT_BODY_LIMIT` | `256MiB` | The largest npm package document: what `npm publish` sends, with its tarball inlined as base64, and deprecate and unpublish edits. |
| `maven_file_limit` | `CARRACK_MAVEN_FILE_LIMIT` | `2GiB` | The largest Maven file a deploy may upload or a pull-through cache fetches, checked as it streams. |
| `upload_concurrency` | `CARRACK_UPLOAD_CONCURRENCY` | `64` | How many uploads (OCI blob uploads, npm and cargo publishes) this replica streams at once; more are refused with 503 and retried by the clients. 0 is unlimited. |
| `request_timeout` | `CARRACK_REQUEST_TIMEOUT` | `2m` | How long a request may take to produce its response headers before it fails with 503. Uploads, publishes, and the API's garbage collection, retention, and key rotation runs are exempt, and a response that has started (a blob download) is never cut off. 0 disables it. |
| `body_idle_timeout` | `CARRACK_BODY_IDLE_TIMEOUT` | `1m` | How long a request body may send nothing before the request fails, so a stalled upload gives back its slot. 0 disables it. |
| `api_rate_limit` | `CARRACK_API_RATE_LIMIT` | `1200/1m` | Management API requests allowed per token (or per client IP without one), as a token bucket: 1200/1m allows bursts of 1200 and 20 a second after. Counted per replica. off disables it. |
| `auth_failure_rate_limit` | `CARRACK_AUTH_FAILURE_RATE_LIMIT` | `20/1m` | Failed authentications allowed per client IP and per credential. Once either is used up, requests with credentials from that IP or with that credential get 429 until it refills. Counted per replica. off disables it. |

### `[observability]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `metrics_listen` | `CARRACK_METRICS_LISTEN` |  | Serve Prometheus metrics at /metrics (and /healthz and /readyz) on this address, like 0.0.0.0:9090: a listener of its own, so metrics are not public with the registry. Unset, no metrics are recorded. |
| `otel_endpoint` | `CARRACK_OTEL_ENDPOINT` |  | Export traces over OTLP to this collector, like http://otel:4317 (gRPC) or http://otel:4318 (HTTP). The standard OTEL_SERVICE_NAME, OTEL_RESOURCE_ATTRIBUTES, OTEL_TRACES_SAMPLER(_ARG), and OTEL_EXPORTER_OTLP_HEADERS variables apply. Unset, tracing is off. |
| `otel_protocol` | `CARRACK_OTEL_PROTOCOL` |  | The OTLP protocol: grpc, or http/protobuf. Defaults to OTEL_EXPORTER_OTLP_PROTOCOL, then grpc. |

<!-- END carrack reference -->

## `carrack-cloud` reference

<!-- BEGIN carrack-cloud reference -->

### `[server]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `listen` | `CARRACK_CLOUD_LISTEN` | `0.0.0.0:8080` | Address to listen on. |
| `public_url` | `CARRACK_CLOUD_PUBLIC_URL` |  | Where people and registry servers reach the cloud; also the OIDC issuer (https://cloud.carrack.dev). |
| `tenant_domain` | `CARRACK_CLOUD_TENANT_DOMAIN` |  | Tenants' dashboards live at <slug>.<this domain> (carrack.dev). |
| `dev` | `CARRACK_CLOUD_DEV` | `false` | Development: log sign-in links instead of mailing them, let dashboards on http://localhost sign in, and drop Secure from cookies. |
| `trust_proxy_headers` | `CARRACK_TRUST_PROXY_HEADERS` | `false` | Take client addresses from the last X-Forwarded-For entry, the one the proxy in front added. Only behind a trusted proxy that every request passes; CARRACK_CLIENT_IP_HEADER chooses another source. |
| `client_ip_header` | `CARRACK_CLIENT_IP_HEADER` |  | Where client addresses (audit events, sign-in link limits) come from: a header the proxy in front sets itself (Fly-Client-IP, CF-Connecting-IP, X-Real-IP), x-forwarded-for for its last entry, or peer for the TCP connection. Default: Fly-Client-IP on Fly.io (FLY_APP_NAME is set), else x-forwarded-for with CARRACK_TRUST_PROXY_HEADERS, else peer. |
| `key_rotation` | `CARRACK_CLOUD_KEY_ROTATION` | `30d` | How long each ID token signing key signs before the next takes over. |
| `log_json` | `CARRACK_LOG_JSON` | `false` | Log as JSON lines instead of human-readable text. |

### `[database]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `url` | `CARRACK_CLOUD_DATABASE_URL` |  | The cloud's Postgres database (postgres://user:pass@host/db). Reloads: new connections use the new URL. Secret: takes `file:` and `env:` references, or `CARRACK_CLOUD_DATABASE_URL_FILE`. |
| `password` | `CARRACK_CLOUD_DATABASE_PASSWORD` |  | The Postgres password, replacing any in the URL. Reloads: new connections use the new password. Secret: takes `file:` and `env:` references, or `CARRACK_CLOUD_DATABASE_PASSWORD_FILE`. |
| `max_connections` | `CARRACK_CLOUD_DATABASE_MAX_CONNECTIONS` | `16` | Most Postgres connections each replica opens. |

### `[encryption]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `key` | `CARRACK_ENCRYPTION_KEY` |  | Base64 of a 32-byte key that encrypts stored secrets (`openssl rand -base64 32`), with key id `default`. Prefer CARRACK_ENCRYPTION_KEYS or CARRACK_KMS_KEY. Reloads. Secret: takes `file:` and `env:` references, or `CARRACK_ENCRYPTION_KEY_FILE`. |
| `keys` | `CARRACK_ENCRYPTION_KEYS` |  | The keyring: comma-separated `id=base64` keys of 32 bytes. Every key decrypts; the active one encrypts. Reloads. Secret: takes `file:` and `env:` references, or `CARRACK_ENCRYPTION_KEYS_FILE`. |
| `active_key` | `CARRACK_ENCRYPTION_ACTIVE_KEY` |  | The id of the key that encrypts. Default: the first KMS data key, else the first key of CARRACK_ENCRYPTION_KEYS, else `default`. |
| `kms_key` | `CARRACK_KMS_KEY` |  | Envelope encryption: comma-separated KMS keys that wrap data keys, the first wrapping new ones: `awskms:<key id, ARN, or alias/name>` or `vault:<transit key>` (`vault:<mount>/<key>` for another mount). The wrapped data keys are stored in the metadata database. |
| `kms_endpoint` | `CARRACK_KMS_ENDPOINT` |  | The KMS endpoint: the Vault address (default VAULT_ADDR), or an AWS KMS endpoint such as LocalStack's (default AWS_ENDPOINT_URL_KMS). |
| `vault_token` | `CARRACK_VAULT_TOKEN` |  | A Vault token (default VAULT_TOKEN, then ~/.vault-token). Point it at Vault Agent's sink file with `file:`; it reloads. Secret: takes `file:` and `env:` references, or `CARRACK_VAULT_TOKEN_FILE`. |
| `vault_kubernetes_role` | `CARRACK_VAULT_KUBERNETES_ROLE` |  | Sign in to Vault with Kubernetes auth as this role, using the pod's service account token, instead of a Vault token. |
| `vault_kubernetes_mount` | `CARRACK_VAULT_KUBERNETES_MOUNT` | `kubernetes` | Where Vault's Kubernetes auth method is mounted. |

### `[login]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `github_client_id` | `CARRACK_CLOUD_GITHUB_CLIENT_ID` |  | GitHub OAuth app for "Continue with GitHub". |
| `github_client_secret` | `CARRACK_CLOUD_GITHUB_CLIENT_SECRET` |  | Reloads. Secret: takes `file:` and `env:` references, or `CARRACK_CLOUD_GITHUB_CLIENT_SECRET_FILE`. |
| `github_url` | `CARRACK_CLOUD_GITHUB_URL` | `https://github.com` |  |
| `github_api_url` | `CARRACK_CLOUD_GITHUB_API_URL` | `https://api.github.com` |  |
| `google_client_id` | `CARRACK_CLOUD_GOOGLE_CLIENT_ID` |  | Google OAuth client for "Continue with Google". |
| `google_client_secret` | `CARRACK_CLOUD_GOOGLE_CLIENT_SECRET` |  | Reloads. Secret: takes `file:` and `env:` references, or `CARRACK_CLOUD_GOOGLE_CLIENT_SECRET_FILE`. |
| `google_issuer` | `CARRACK_CLOUD_GOOGLE_ISSUER` | `https://accounts.google.com` |  |
| `smtp_url` | `CARRACK_CLOUD_SMTP_URL` |  | SMTP server for sign-in links: smtps://user:pass@host or smtp://host:port. Unset, links are only logged, which needs CARRACK_CLOUD_DEV. Read at startup. Secret: takes `file:` and `env:` references, or `CARRACK_CLOUD_SMTP_URL_FILE`. |
| `mail_from` | `CARRACK_CLOUD_MAIL_FROM` | `Carrack <no-reply@carrack.dev>` |  |
| `dns_server` | `CARRACK_CLOUD_DNS_SERVER` |  | A DNS server (address:port) for the TXT lookups that verify company domains, instead of the system's resolver. |
| `signup_allowlist` | `CARRACK_CLOUD_SIGNUP_ALLOWLIST` |  | Limit new accounts to these comma-separated emails (ada@example.com) and domains (@example.com). Existing users always sign in, and sign-in links go only to allowed addresses and existing users. Unset, anyone may sign up. |
| `webauthn_rp_id` | `CARRACK_CLOUD_WEBAUTHN_RP_ID` |  | The WebAuthn relying party id passkeys and security keys are bound to: the public URL's host (the default) or a domain it is under (auth.carrack.dev). Changing it orphans every registered key. |

### `[primary]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `host` | `CARRACK_CLOUD_PRIMARY_HOST` |  | The hosted dashboard's host (app.carrack.dev). |
| `api_url` | `CARRACK_CLOUD_PRIMARY_API_URL` |  | The hosted registry server's URL, and its OIDC client below. |
| `registry_url` | `CARRACK_CLOUD_PRIMARY_REGISTRY_URL` |  | Defaults to the API URL. |
| `client_id` | `CARRACK_CLOUD_PRIMARY_CLIENT_ID` |  |  |
| `client_secret` | `CARRACK_CLOUD_PRIMARY_CLIENT_SECRET` |  | Reloads: the hosted server's client takes the new secret. Secret: takes `file:` and `env:` references, or `CARRACK_CLOUD_PRIMARY_CLIENT_SECRET_FILE`. |

### `[outbound]`

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `allow_cidrs` | `CARRACK_OUTBOUND_ALLOW_CIDRS` |  | Comma-separated CIDRs that outbound requests (company IdPs, GitHub, registry servers registering) may reach besides public addresses. |

<!-- END carrack-cloud reference -->
