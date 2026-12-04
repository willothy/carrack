# gantry

A package and container registry in a box: one container, backed by object storage, serving private OCI
(container), npm, and cargo registries with fine-grained tokens and a tamper-evident audit log.

Status: OCI is implemented and passes the OCI distribution-spec conformance suite; npm and cargo registries work
with the real npm and cargo CLIs. SSO and the dashboard are next; see [docs/architecture.md](docs/architecture.md).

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
`registry=`. Then `npm publish`, `npm install`, `npm dist-tag`, `npm deprecate`, and `npm unpublish` work as usual.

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

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GANTRY_LISTEN` | `0.0.0.0:8080` | Listen address |
| `GANTRY_PUBLIC_URL` | `http://localhost:8080` | URL clients use; appears in auth challenges |
| `GANTRY_DATA_DIR` | `./data` (`/data` in the image) | Local metadata database; keep it on a persistent volume |
| `GANTRY_STORAGE_URL` | `file://<data-dir>/objects` | `s3://`, `gs://`, `az://`, `file://`, or `memory://` |
| `GANTRY_BOOTSTRAP_TOKEN` | | Instance administrator token from `gantry token generate` |
| `GANTRY_DEFAULT_ORG` | | Org created at startup if missing |
| `GANTRY_TRUST_PROXY_HEADERS` | `false` | Take client IPs from `X-Forwarded-For` |
| `GANTRY_LOG_JSON` | `false` | JSON logs |

Cloud credentials come from the standard `AWS_*`, `GOOGLE_*`, and `AZURE_*` variables.

## Develop

```sh
cargo test --workspace
cargo build -p gantry-server && scripts/oci-conformance.sh   # needs Go
cargo build -p gantry-server && scripts/npm-e2e.sh           # needs node
cargo build -p gantry-server && scripts/cargo-e2e.sh         # needs jq; uses port 5077
```

## Dashboard

`dashboard/` is a web dashboard (TanStack Start) for registries, packages, tokens, the audit log, members and teams,
single sign-on, and trust policies. It is one build that runs on Vercel, as a Node server, or as a container, and it
works against any Gantry server: the browser calls the Gantry API directly with the signed-in token, so a server on a
private network works as long as the user's browser can reach it. People sign in with an API token or, when the org
has it configured, single sign-on. The token is kept in memory and in the tab's `sessionStorage` only, and every page
is served with a strict nonce-based Content Security Policy whose `connect-src` allows only the Gantry API.

| Variable | Meaning |
| --- | --- |
| `GANTRY_API_URL` | The Gantry server, for a dashboard deployed next to one (`https://registry.example.com`) |
| `GANTRY_TENANTS` | When `GANTRY_API_URL` is unset: a JSON object of tenant to server URL. The tenant is the first label of the dashboard's host, so `acme.dash.example.com` uses `{"acme": "https://registry.acme.internal"}` |
| `GANTRY_DEV_PROXY` | Development only: `pnpm dev` proxies `/api` and `/auth` to this server, for servers without CORS |
| `PORT` | Listen port of the Node server (default 3000) |

The Gantry server must allow the dashboard's origin for CORS and SSO redirects with `GANTRY_DASHBOARD_ORIGINS`.

```sh
cd dashboard
pnpm install
pnpm build && GANTRY_API_URL=https://registry.example.com pnpm start   # Node server on :3000
docker build -t gantry-dashboard . && docker run -p 3000:3000 -e GANTRY_API_URL=https://registry.example.com gantry-dashboard
```

On Vercel, import the repository with `dashboard` as the root directory and set `GANTRY_API_URL` or `GANTRY_TENANTS`;
the build detects Vercel and emits its output format (`pnpm build:vercel` reproduces it locally).

To develop, `scripts/dev-gantry.sh` runs a Gantry on port 5480 and seeds it once with OCI, npm, and cargo packages
published by the real clients (it needs a built gantry, docker, node, cargo, and jq). Sign in to org `acme` with the
token it writes to `dashboard/.gantry/admin-token`:

```sh
cargo build -p gantry-server
cd dashboard
scripts/dev-gantry.sh &                                  # state in dashboard/.gantry; delete it to reseed
GANTRY_DEV_PROXY=http://localhost:5480 pnpm dev          # http://localhost:3480
pnpm test                                                # Playwright smoke test; starts both if they are not running
```
