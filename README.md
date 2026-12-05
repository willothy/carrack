# gantry

A package and container registry in a box: one container, backed by object storage, serving private OCI
(container), npm, and cargo registries with fine-grained tokens and a tamper-evident audit log.

Status: OCI is implemented and passes the OCI distribution-spec conformance suite; npm and cargo registries work
with the real npm and cargo CLIs. People sign in with OIDC SSO, get permissions from org roles and teams (synced
from IdP groups), and CI publishes with trusted publishing. Metadata lives in an embedded Turso database, made
durable by a change log in the storage bucket or by Turso Cloud sync, or in Postgres for several replicas. Any
registry can instead be a pull-through cache of Docker Hub (or another OCI registry), npmjs, or crates.io. Gantry
Cloud (`gantry-cloud`, in `crates/cloud`) can be every server's identity provider: one account (GitHub, Google, an
email link, or company SSO) across the hosted service and self-hosted servers linked to it. A web dashboard lives in `dashboard/`; see
[docs/architecture.md](docs/architecture.md) for the design.

## Run it

```sh
docker build -t gantry .

# An instance administrator token; keep it secret.
export GANTRY_BOOTSTRAP_TOKEN=$(docker run --rm gantry token generate)

docker run -p 8080:8080 -v gantry-data:/data \
  -e GANTRY_BOOTSTRAP_TOKEN \
  -e GANTRY_DEFAULT_ORG=acme \
  -e GANTRY_PUBLIC_URL=https://registry.example.com \
  -e GANTRY_STORAGE_URL=s3://my-bucket/gantry \
  -e AWS_REGION -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY \
  gantry
```

Create a registry and a scoped token, then push:

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "containers", "format": "oci"}'

curl -X POST https://registry.example.com/api/v1/orgs/acme/tokens \
  -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN" -H 'content-type: application/json' \
  -d '{"name": "ci", "grants": [{"registries": "containers", "packages": "team-*", "actions": ["read", "write"]}]}'

docker login registry.example.com -u ci   # password: the token's secret
docker push registry.example.com/acme/containers/team-api:v1
```

### npm

For npm, create a registry with `"format": "npm"` and point `.npmrc` at it with a token (`npm login` is not used):

```ini
registry=https://registry.example.com/npm/acme/js/
//registry.example.com/npm/acme/js/:_authToken=gty_...
```

To send only one scope to Gantry, use `@acme:registry=https://registry.example.com/npm/acme/js/` instead of
`registry=`. Then `npm publish`, `npm install`, `npm view`, `npm search`, `npm audit`, `npm dist-tag`,
`npm deprecate`, and `npm unpublish` work as usual. As on npmjs, an unpublished version number cannot be published
again (nor can a cargo version deleted through the API or by retention), and an edit made against a stale `_rev` (two people deprecating at once) is refused with 409. A hosted
registry has no advisory database, so `npm audit` reports nothing; a pull-through cache of npmjs passes audits to
npmjs. Who may publish comes from Gantry grants, so `npm owner`, `npm access`, and `npm star` explain that instead.

### Cargo

Create a registry with `"format": "cargo"` (for example `crates`), then point cargo at its sparse index in
`~/.cargo/config.toml`. Cargo needs a credential provider for registries that require authentication:

```toml
[registry]
global-credential-providers = ["cargo:token"]

[registries.acme]
index = "sparse+https://registry.example.com/cargo/acme/crates/index/"
```

```sh
cargo login --registry acme   # paste a Gantry token with read and write on the registry
cargo publish --registry acme
cargo yank --registry acme my-crate --version 0.1.0
```

Depend on published crates with `my-crate = { version = "0.1", registry = "acme" }`. Public registries
skip `auth-required`, so reads work without a token.

### Pull-through caches

A registry with an `upstream` is a read-only cache of another registry: clients read from Gantry, Gantry fetches
what it does not have yet, and everything it fetched keeps working when the upstream is down. Route all dependency
traffic through Gantry with one cache per upstream:

```sh
api() { curl -X POST https://registry.example.com/api/v1/orgs/acme/registries \
  -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN" -H 'content-type: application/json' -d "$1"; }
api '{"slug": "hub", "format": "oci", "upstream": {"url": "https://registry-1.docker.io",
      "username": "dockerhub-user", "password": "dckr_pat_...", "ttl": "10m"}}'
api '{"slug": "npmjs", "format": "npm", "upstream": {"url": "https://registry.npmjs.org"}}'
api '{"slug": "crates-io", "format": "cargo", "upstream": {"url": "https://index.crates.io"}}'
```

- `docker pull registry.example.com/acme/hub/alpine:3.20` (official images get Docker Hub's `library/` prefix;
  `acme/hub/bitnami/redis` is `bitnami/redis`). Any OCI registry works as an upstream (GHCR, ECR, Quay).
- npm: `registry=https://registry.example.com/npm/acme/npmjs/` in `.npmrc`, as for any Gantry npm registry.
- cargo: replace crates.io in `~/.cargo/config.toml` (with the `cargo:token` credential provider above, and the
  token in `CARGO_REGISTRIES_CRATES_IO_PROXY_TOKEN` or `cargo login --registry crates-io-proxy`):

  ```toml
  [registries.crates-io-proxy]
  index = "sparse+https://registry.example.com/cargo/acme/crates-io/index/"

  [source.crates-io]
  replace-with = "crates-io-proxy"
  ```

Tags, packuments, and index files are revalidated with the upstream once they are older than `ttl` (default
`5m`); manifests by digest, layers, tarballs, and `.crate` files are fetched once, verified against their digest,
`integrity`, or `cksum`, and kept. Responses say how they were served in `x-gantry-cache`: `hit`, `miss`,
`revalidated`, or `stale` (the upstream could not be reached). Cached content is ordinary versions, so the
dashboard lists it, each newly cached version is audited (`version.cache`, actor `system`), and retention
policies prune it. Upstream passwords need `GANTRY_ENCRYPTION_KEY` and are never returned. Publishing to a cache is
refused.

Upstreams (and SSO and trust policy issuers) must be public addresses: Gantry refuses loopback, private, link-local
(cloud metadata), and other special ranges when the URL is saved and again on every connection and redirect. To
proxy an internal registry, allow its range with `GANTRY_OUTBOUND_ALLOW_CIDRS=10.20.0.0/16`.

### SSO, teams, and trusted publishing

Set `GANTRY_ENCRYPTION_KEY` (`openssl rand -base64 32`) and `GANTRY_DASHBOARD_ORIGINS`, register
`https://registry.example.com/auth/callback` as a redirect URI at your IdP, then connect the org:

```sh
curl -X PUT https://registry.example.com/api/v1/orgs/acme/sso \
  -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN" -H 'content-type: application/json' \
  -d '{"issuer": "https://login.example.com", "client_id": "gantry", "client_secret": "…",
       "scopes": ["openid", "email", "profile", "groups"], "groups_claim": "groups",
       "allowed_domains": ["example.com"], "default_role": "member"}'

# Members of the IdP group "platform" get these grants at every sign-in.
curl -X POST https://registry.example.com/api/v1/orgs/acme/teams \
  -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN" -H 'content-type: application/json' \
  -d '{"slug": "platform", "idp_group": "platform",
       "grants": [{"registries": "containers", "actions": ["read", "write"]}]}'
```

People sign in through the dashboard and get a session (`gtu_…`) that works with the API and with docker, npm,
and cargo. Tokens they create are bound to them and never do more than they can. For CI, add a trust policy and
exchange the job's OIDC token instead of storing a secret:

```sh
curl -X POST https://registry.example.com/api/v1/orgs/acme/trust-policies \
  -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN" -H 'content-type: application/json' \
  -d '{"name": "release", "issuer": "https://token.actions.githubusercontent.com",
       "audience": "https://registry.example.com",
       "claims": {"repository_id": "123456789", "ref": "refs/heads/main"},
       "grants": [{"registries": "js", "actions": ["read", "write"]}]}'

# In the GitHub Actions job (permissions: id-token: write):
jwt=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://registry.example.com" | jq -r .value)
curl -s https://registry.example.com/auth/oidc/exchange -H 'content-type: application/json' \
  -d "{\"org\": \"acme\", \"token\": \"$jwt\"}" | jq -r .token   # a gty_ token for 15 minutes
```

### Gantry Cloud

Instead of per-org SSO, a server can sign everyone in through Gantry Cloud. Create a tenant in the cloud (the
dashboard's Self-host area, or `POST /v1/tenants`), then start the server with its registration token:

```sh
docker run -p 8080:8080 -v gantry:/data \
  -e GANTRY_PUBLIC_URL=https://registry.acme.com -e GANTRY_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  -e GANTRY_CLOUD_URL=https://cloud.gantry.dev -e GANTRY_CLOUD_REGISTRATION_TOKEN=gtr_… gantry
```

On startup the server registers its public URL (the cloud calls it back to check it answers there, so the URL
must be reachable from the cloud), keeps the OIDC client it receives encrypted, and retries with backoff until the
cloud accepts. Then:

- Signing in creates the user but grants nothing. People get in through invitations
  (`POST /api/v1/orgs/acme/invitations {"email", "role", "teams"}`, accepted by the invitee) or an org's auto-join
  domains (`PUT /api/v1/orgs/acme/domains {"domains": [{"domain": "acme.com", "role": "member"}]}`).
- One session works in every org the person belongs to on that server. Members, teams, roles, and tokens stay on
  the server, as do audit events.
- Per-org SSO is off. Invitations and auto-join domains also work with per-org SSO: signing in through an org's
  connection accepts that org's invitation (even outside its allowed domains), and a matching domain sets the new
  member's role.

The hosted server is the same binary with `GANTRY_CLOUD_PRIMARY=true` and static client credentials; there, any
signed-in person may create an org. Run the cloud itself with `gantry-cloud` (Postgres, see below).

### Retention and garbage collection

Deleted versions, unpublished packages, and abandoned uploads are cleaned up by garbage collection, which
runs every `GANTRY_GC_INTERVAL` and deletes blobs nothing has referenced for `GANTRY_GC_GRACE`. Retention
policies decide which versions to delete, per registry:

```sh
# Keep the 10 newest versions of each package, and delete untagged OCI manifests after a week.
# Tags and dist-tags are always kept, along with what they need (index manifests, signatures).
curl -X PUT https://registry.example.com/api/v1/orgs/acme/registries/containers/retention \
  -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN" -H 'content-type: application/json' \
  -d '{"keep_latest": 10, "untagged_max_age": "7d", "packages": "team-*"}'

# What would it delete now?
curl -X POST 'https://registry.example.com/api/v1/orgs/acme/registries/containers/retention/run?dry_run=true' \
  -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN"

# What would a policy delete, before saving it? Reads only: no run, no lease, no audit event.
curl -X POST https://registry.example.com/api/v1/orgs/acme/registries/containers/retention/preview \
  -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN" -H 'content-type: application/json' -d '{"keep_latest": 3}'

# Run retention and the sweep now (instance administrators), and see past runs.
curl -X POST https://registry.example.com/api/v1/gc -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN"
curl https://registry.example.com/api/v1/gc/runs -H "Authorization: Bearer $GANTRY_BOOTSTRAP_TOKEN"
```

Policy fields: `keep_latest` (newest N per package), `max_age` (keep versions younger than this), and for OCI
`untagged_max_age`; a version goes when no configured rule keeps it. `packages` limits the policy to matching
names, and `"enabled": false` keeps scheduled runs from applying it. Durations are `30m`, `24h`, `7d`, or `2w`.

### Search, sizes, and the audit log

```sh
# Packages whose names contain "api" (ignoring case, and - versus _), across every registry you can read,
# or in one registry. Listings carry each package's latest version and when it was published.
curl 'https://registry.example.com/api/v1/orgs/acme/packages?q=api' -H "Authorization: Bearer $TOKEN"
curl 'https://registry.example.com/api/v1/orgs/acme/registries/containers/packages?q=api' -H "Authorization: Bearer $TOKEN"

# An image's total size, config and layers (digest, size, media type), or an index's platforms.
curl https://registry.example.com/api/v1/orgs/acme/registries/containers/packages/api/versions/sha256:... \
  -H "Authorization: Bearer $TOKEN"

# Token events by one actor in the last day, under one registry.
curl "https://registry.example.com/api/v1/orgs/acme/audit?action_prefix=token.&actor=ada@acme.dev&target_prefix=acme/containers/&since=$(date -u -v-1d +%FT%TZ)" \
  -H "Authorization: Bearer $TOKEN"
```

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GANTRY_LISTEN` | `0.0.0.0:8080` | Listen address |
| `GANTRY_PUBLIC_URL` | `http://localhost:8080` | URL clients use; appears in auth challenges |
| `GANTRY_DATA_DIR` | `./data` (`/data` in the image) | Local metadata database; keep it on a persistent volume unless logged, synced, or on Postgres |
| `GANTRY_DATABASE_URL` | | `postgres://user:pass@host/db`: metadata in Postgres, shared by any number of replicas |
| `GANTRY_DATABASE_MAX_CONNECTIONS` | `16` | Postgres connections per replica |
| `GANTRY_TURSO_DATABASE_URL` | `TURSO_DATABASE_URL` | Sync the embedded database to this Turso Cloud database; one replica only |
| `GANTRY_TURSO_AUTH_TOKEN` | `TURSO_AUTH_TOKEN` | Turso Cloud auth token |
| `GANTRY_META_LOG` | | `bucket`: log every metadata write under `meta/` in the storage bucket, and restore an empty data directory from it; or a storage URL for the log; one replica only |
| `GANTRY_META_LOG_SNAPSHOT_EVERY` | `1000` | Snapshot the metadata log after this many writes, deleting what the snapshot covers |
| `GANTRY_STORAGE_URL` | `file://<data-dir>/objects` | `s3://`, `gs://`, `az://`, `file://`, or `memory://` |
| `GANTRY_STORAGE_REDIRECTS` | `off` | `on`: answer blob, tarball, and `.crate` downloads with a 307 to a presigned bucket URL, so clients fetch the bytes from the bucket; needs `s3://`, `gs://`, or `az://` |
| `GANTRY_STORAGE_REDIRECT_TTL` | `5m` | How long a presigned download URL stays valid (1s to 7d) |
| `GANTRY_STORAGE_PUBLIC_BASE_URL` | | A CDN in front of the bucket: presigned URLs get its scheme, host, port, and path prefix |
| `GANTRY_BOOTSTRAP_TOKEN` | | Instance administrator token from `gantry token generate` |
| `GANTRY_DEFAULT_ORG` | | Org created at startup if missing |
| `GANTRY_DASHBOARD_ORIGINS` | | Comma-separated dashboard origins allowed by CORS on `/api` and `/auth` and as SSO redirect URIs |
| `GANTRY_ENCRYPTION_KEY` | | Base64 32-byte key encrypting IdP client secrets and upstream passwords; required to configure SSO or a pull-through cache with credentials |
| `GANTRY_OUTBOUND_ALLOW_CIDRS` | | Comma-separated CIDRs that upstreams and OIDC issuers may reach besides public addresses, such as an internal Artifactory or Keycloak (`10.0.0.0/8,fd00::/8`) |
| `GANTRY_TRUST_PROXY_HEADERS` | `false` | Take client IPs from `X-Forwarded-For` |
| `GANTRY_LOG_JSON` | `false` | JSON logs |
| `GANTRY_GC_INTERVAL` | `1h` | How often retention and garbage collection run; `0` disables the schedule |
| `GANTRY_GC_GRACE` | `24h` | Blobs and objects created or referenced more recently are never collected |
| `GANTRY_UPLOAD_TTL` | `24h` | Upload sessions idle longer than this are deleted |
| `GANTRY_GC_TEST_MODE` | `false` | Allow a grace period or upload TTL under an hour (tests only) |
| `GANTRY_CLOUD_URL` | | Sign in through this Gantry Cloud for every org (per-org SSO is then off) |
| `GANTRY_CLOUD_REGISTRATION_TOKEN` | | A tenant's registration token: register this server's public URL on startup (needs `GANTRY_ENCRYPTION_KEY`) |
| `GANTRY_CLOUD_PRIMARY` | `false` | This is the hosted server: use the client below, and let signed-in people create orgs |
| `GANTRY_CLOUD_CLIENT_ID`, `GANTRY_CLOUD_CLIENT_SECRET` | | The hosted server's OIDC client at the cloud |

Cloud credentials come from the standard `AWS_*`, `GOOGLE_*`, and `AZURE_*` variables.

### Serving downloads from the bucket

By default every blob, tarball, and `.crate` streams through Gantry. With `GANTRY_STORAGE_REDIRECTS=on`, Gantry
checks the request as usual and then answers with a 307 to a presigned URL for that one object, valid for
`GANTRY_STORAGE_REDIRECT_TTL`; docker, npm, and cargo follow it and fetch the bytes from the bucket. HEAD requests,
ranged requests, manifests, packuments, and index files are still served by Gantry, and a pull-through cache streams
an object until it has cached and verified it. Put a CDN in front with `GANTRY_STORAGE_PUBLIC_BASE_URL`: it must
forward the path and query to the bucket with the bucket's `Host`. The bucket endpoint needs a host name of its
own (not Gantry's), or clients send their registry token along with the signature and the bucket refuses both. See
[Redirect downloads](docs/architecture.md#redirect-downloads).

### Gantry Cloud (`gantry-cloud`)

| Variable | Default | Meaning |
| --- | --- | --- |
| `GANTRY_CLOUD_LISTEN` | `0.0.0.0:8080` | Listen address |
| `GANTRY_CLOUD_PUBLIC_URL` | | Where people and servers reach the cloud; also the OIDC issuer |
| `GANTRY_CLOUD_DATABASE_URL` | | Postgres (`postgres://…`); migrations apply on startup |
| `GANTRY_ENCRYPTION_KEY` | | Base64 32-byte key sealing signing keys and company IdP secrets |
| `GANTRY_CLOUD_GITHUB_CLIENT_ID`, `_SECRET` | | GitHub OAuth app (`GANTRY_CLOUD_GITHUB_URL`, `_API_URL` for GitHub Enterprise) |
| `GANTRY_CLOUD_GOOGLE_CLIENT_ID`, `_SECRET` | | Google OAuth client (`GANTRY_CLOUD_GOOGLE_ISSUER` to change the issuer) |
| `GANTRY_CLOUD_SMTP_URL` | | `smtps://user:pass@host` for sign-in links; `GANTRY_CLOUD_MAIL_FROM` sets the sender |
| `GANTRY_CLOUD_PRIMARY_HOST` | | The hosted dashboard's host (`app.gantry.dev`): the dashboard client's redirect URI and CORS origin |
| `GANTRY_CLOUD_TENANT_DOMAIN` | | Tenants' dashboards are at `https://<slug>.<domain>` |
| `GANTRY_CLOUD_PRIMARY_API_URL`, `_REGISTRY_URL`, `_CLIENT_ID`, `_CLIENT_SECRET` | | The hosted registry server and its client |
| `GANTRY_OUTBOUND_ALLOW_CIDRS` | | Ranges outbound requests (company IdPs, registration callbacks) may reach besides public addresses |
| `GANTRY_CLOUD_KEY_ROTATION` | `30d` | How long each ID token signing key signs |
| `GANTRY_CLOUD_DEV` | `false` | Log sign-in links instead of mailing them, admit dashboards on `http://localhost`, drop `Secure` cookies |

### Where metadata lives

Out of the box the package index is an embedded Turso database in `GANTRY_DATA_DIR`: back that volume up, or
pick a durable backend.

- **The storage bucket** (`GANTRY_META_LOG=bucket`): nothing to run but the bucket Gantry already needs. Every
  write is in the bucket before Gantry acknowledges it, and a container with an empty volume restores from it
  (`GANTRY_DATA_DIR` can be ephemeral). One Gantry writes to a log: when a replacement restores from it, the old
  one is fenced at its next write and exits with an error, so a forgotten replica cannot fork the index. Its old
  data directory then refuses to start; remove `meta.db` from it to restore. Use a `Recreate`
  rollout, not `RollingUpdate`. Each write costs one PUT (tens of milliseconds on S3).
- **Turso Cloud** (`GANTRY_TURSO_DATABASE_URL`, `GANTRY_TURSO_AUTH_TOKEN`): the local file stays the working copy,
  every write is pushed to Turso Cloud before Gantry acknowledges it, and a replacement container with an empty
  volume restores from it. Run exactly one Gantry per database.
- **Postgres** (`GANTRY_DATABASE_URL=postgres://...`): for several replicas behind a load balancer; durability is
  your Postgres's.

See [Metadata durability](docs/architecture.md#metadata-durability) for the consistency details.

## Develop

```sh
cargo test --workspace
cargo build -p gantry-server && scripts/oci-conformance.sh   # needs Go
cargo build -p gantry-server && scripts/npm-e2e.sh           # needs node and npmjs; ports 5066 and 5067
cargo build -p gantry-server && scripts/cargo-e2e.sh         # needs jq; uses port 5077
cargo build -p gantry-server && scripts/sso-e2e.sh           # needs docker, jq; Dex on 5590, gantry on 5089
cargo build -p gantry-server && scripts/gc-e2e.sh            # needs docker, node, cargo, jq; uses port 5111
cargo build -p gantry-server && scripts/meta-log-e2e.sh      # needs docker, node, cargo, jq; uses port 5121
cargo build -p gantry-server && scripts/proxy-e2e.sh         # needs docker, node, cargo, jq, the internet; port 5131
cargo build -p gantry-server -p gantry-cloud && scripts/cloud-e2e.sh   # docker, node, jq; ports 5151-5153, 5159, Postgres 5450
```

Every metadata backend runs the same suite in `crates/meta-tests`. Postgres and Turso sync tests skip unless
pointed at a server; the scripts take `GANTRY_DATABASE_URL` to run against Postgres:

```sh
docker run -d --name gantry-pg -p 5433:5432 -e POSTGRES_PASSWORD=gantry postgres:17
export GANTRY_TEST_POSTGRES_URL=postgres://postgres:gantry@localhost:5433/postgres
cargo test -p gantry-meta-tests -p gantry-server -p gantry-cloud   # suite, HTTP tests, and the cloud on Postgres

tursodb --sync-server 127.0.0.1:8081 --sync-dir /tmp/turso-sync &   # tursodb 0.8.4 from the turso releases
GANTRY_TEST_TURSO_SYNC_URL=http://127.0.0.1:8081 cargo test -p gantry-meta-tests --test turso_sync

# The bucket log on S3 semantics: MinIO (the Docker Hub image is gone; Chainguard's works).
docker run -d --name gantry-minio -p 9121:9000 -e MINIO_ROOT_USER=gantry -e MINIO_ROOT_PASSWORD=gantrygantry \
  cgr.dev/chainguard/minio server /tmp/data
curl -sf --aws-sigv4 aws:amz:us-east-1:s3 --user gantry:gantrygantry -X PUT http://127.0.0.1:9121/gantry-test
export AWS_ENDPOINT=http://127.0.0.1:9121 AWS_ALLOW_HTTP=true AWS_REGION=us-east-1 \
  AWS_ACCESS_KEY_ID=gantry AWS_SECRET_ACCESS_KEY=gantrygantry
GANTRY_TEST_S3_URL=s3://gantry-test cargo test -p gantry-meta-tests --test turso_s3 --test bucket_log
GANTRY_TEST_BUCKET_LOG=1 cargo test -p gantry-server     # HTTP tests on a bucket-logged store
GANTRY_STORAGE_URL=s3://gantry-test/e2e scripts/meta-log-e2e.sh
GANTRY_STORAGE_URL=s3://gantry-test/redirects scripts/redirect-e2e.sh   # ports 5141-5143
GANTRY_STORAGE_URL=s3://gantry-test/conformance GANTRY_STORAGE_REDIRECTS=on scripts/oci-conformance.sh

GANTRY_DATABASE_URL=postgres://postgres:gantry@localhost:5433/postgres scripts/oci-conformance.sh
```

## Dashboard

`dashboard/` is a web dashboard (TanStack Start) for registries, packages, tokens, the audit log, members, teams and
invitations, single sign-on, and trust policies, with package search (press ⌘K), OCI image sizes and layers, retention
policies with a live preview of what they delete, and garbage collection runs for instance administrators. It is one
build that runs on Vercel, as a Node server, or as a container, and it works against any Gantry server: the browser
calls the Gantry API directly with the signed-in token, so a server on a private network works as long as the user's
browser can reach it. The token is kept in memory and in the tab's `sessionStorage` only, and every page is served
with a strict nonce-based Content Security Policy whose `connect-src` allows only the Gantry server it resolved.

The dashboard runs in one of three shapes (see [docs/architecture.md](docs/architecture.md#dashboard)):

- **Full self-hosted** (`GANTRY_API_URL`): one Gantry server. People sign in with an API token or, when their org
  has it configured, the org's single sign-on.
- **Gantry Cloud, hosted** (the host is `GANTRY_CLOUD_PRIMARY_HOST`): the Gantry-run server from Gantry Cloud.
  People sign in once with Gantry Cloud, pick an org, accept invitations, create orgs, and register self-hosted
  servers in the Self-host area.
- **Gantry Cloud, linked** (the host is `<slug>.GANTRY_CLOUD_TENANT_DOMAIN`): a customer's own server that registered
  with Gantry Cloud, looked up in the cloud's tenant registry (cached for 60 seconds). Unknown hosts get a 404 page.

| Variable | Meaning |
| --- | --- |
| `GANTRY_API_URL` | The Gantry server, for a dashboard deployed next to one (`https://registry.example.com`). Takes precedence over the cloud settings |
| `GANTRY_CLOUD_URL` | Gantry Cloud (`https://cloud.gantry.dev`), for the hosted and linked shapes |
| `GANTRY_CLOUD_PRIMARY_HOST` | The hosted dashboard's host (`app.gantry.dev`) |
| `GANTRY_CLOUD_TENANT_DOMAIN` | The domain under which linked servers get dashboards (`gantry.dev` serves `acme.gantry.dev`) |
| `GANTRY_SERVER_IMAGE` | The image in the Self-host area's `docker run` command (default `gantry`) |
| `PORT` | Listen port of the Node server (default 3000) |

The Gantry server must allow the dashboard's origin for CORS and SSO redirects with `GANTRY_DASHBOARD_ORIGINS`.

```sh
cd dashboard
pnpm install
pnpm build && GANTRY_API_URL=https://registry.example.com pnpm start   # Node server on :3000
docker build -t gantry-dashboard . && docker run -p 3000:3000 -e GANTRY_API_URL=https://registry.example.com gantry-dashboard
```

On Vercel, import the repository with `dashboard` as the root directory and set `GANTRY_API_URL` or the `GANTRY_CLOUD_*` variables;
the build detects Vercel and emits its output format (`pnpm build:vercel` reproduces it locally).

To develop, `scripts/dev-gantry.sh` runs a Gantry on port 5480 and seeds it once with OCI, npm, and cargo packages
published by the real clients, plus a Dex identity provider on port 5591 for single sign-on (it needs a built gantry,
docker, node, cargo, jq, and openssl). Sign in to org `acme` with the token it writes to `dashboard/.gantry/admin-token`,
or with single sign-on as `ada@example.com` or `grace@example.com`, password `password`:

```sh
cargo build -p gantry-server
cd dashboard
scripts/dev-gantry.sh &                                  # state in dashboard/.gantry; delete it to reseed
GANTRY_API_URL=http://localhost:5480 pnpm dev            # http://localhost:3480
pnpm test                                                # Playwright tests; starts what is not running
SCREENSHOTS_DIR=/tmp/shots pnpm test e2e/screenshots.spec.ts e2e/cloud-screenshots.spec.ts  # light and dark
```

The ports, Dex container name, and allowed dashboard origins are `GANTRY_DEV_PORT`, `GANTRY_DEV_DEX_PORT`,
`GANTRY_DEV_DEX_CONTAINER`, and `GANTRY_DEV_DASHBOARDS`; point the tests at a running dashboard with
`PLAYWRIGHT_BASE_URL` (and `GANTRY_DEV_PORT` for the tests that talk to Gantry directly).

The `cloud` Playwright project tests the hosted and linked shapes against the real Gantry Cloud:
`scripts/dev-cloud.sh` starts gantry-cloud on Postgres in dev mode (sign-in links go to its log), a hosted server, and
a linked server registered with a tenant token, as `scripts/cloud-e2e.sh` does, and seeds orgs, teams, and
invitations through the real sign-in (ports `GANTRY_DEV_CLOUD_PORT`, `GANTRY_DEV_HOSTED_PORT`,
`GANTRY_DEV_LINKED_PORT`, `GANTRY_DEV_CLOUD_PG_PORT`, default 5581-5584; it needs
`cargo build -p gantry-server -p gantry-cloud`). A second dashboard on `DASHBOARD_CLOUD_PORT` (default 3481) serves
`localhost` as the primary host and `<slug>.gantry.localhost` as linked servers; browsers resolve `*.localhost` to
this machine. The tests sign in with the email link from the cloud's log.

```sh
scripts/dev-cloud.sh &                                   # ada@example.com administers the seed orgs; links in .gantry-cloud/cloud.log
PORT=3481 GANTRY_CLOUD_URL=http://localhost:5581 GANTRY_CLOUD_PRIMARY_HOST=localhost \
  GANTRY_CLOUD_TENANT_DOMAIN=gantry.localhost pnpm dev --bypass-lock   # http://localhost:3481
```
