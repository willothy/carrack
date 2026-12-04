# gantry

A package and container registry in a box: one container, backed by object storage, serving private OCI
(container), npm, and cargo registries with fine-grained tokens and a tamper-evident audit log.

Status: OCI is implemented and passes the OCI distribution-spec conformance suite; npm and cargo registries work
with the real npm and cargo CLIs. People sign in with OIDC SSO, get permissions from org roles and teams (synced
from IdP groups), and CI publishes with trusted publishing. The dashboard is next; see
[docs/architecture.md](docs/architecture.md).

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
       "claims": {"repository": "acme/widgets", "ref": "refs/heads/main"},
       "grants": [{"registries": "js", "actions": ["read", "write"]}]}'

# In the GitHub Actions job (permissions: id-token: write):
jwt=$(curl -sH "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=https://registry.example.com" | jq -r .value)
curl -s https://registry.example.com/auth/oidc/exchange -H 'content-type: application/json' \
  -d "{\"org\": \"acme\", \"token\": \"$jwt\"}" | jq -r .token   # a gty_ token for 15 minutes
```

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GANTRY_LISTEN` | `0.0.0.0:8080` | Listen address |
| `GANTRY_PUBLIC_URL` | `http://localhost:8080` | URL clients use; appears in auth challenges |
| `GANTRY_DATA_DIR` | `./data` (`/data` in the image) | Local metadata database; keep it on a persistent volume |
| `GANTRY_STORAGE_URL` | `file://<data-dir>/objects` | `s3://`, `gs://`, `az://`, `file://`, or `memory://` |
| `GANTRY_BOOTSTRAP_TOKEN` | | Instance administrator token from `gantry token generate` |
| `GANTRY_DEFAULT_ORG` | | Org created at startup if missing |
| `GANTRY_DASHBOARD_ORIGINS` | | Comma-separated dashboard origins allowed by CORS on `/api` and `/auth` and as SSO redirect URIs |
| `GANTRY_ENCRYPTION_KEY` | | Base64 32-byte key encrypting IdP client secrets; required to configure SSO |
| `GANTRY_TRUST_PROXY_HEADERS` | `false` | Take client IPs from `X-Forwarded-For` |
| `GANTRY_LOG_JSON` | `false` | JSON logs |

Cloud credentials come from the standard `AWS_*`, `GOOGLE_*`, and `AZURE_*` variables.

## Develop

```sh
cargo test --workspace
cargo build -p gantry-server && scripts/oci-conformance.sh   # needs Go
cargo build -p gantry-server && scripts/npm-e2e.sh           # needs node
cargo build -p gantry-server && scripts/cargo-e2e.sh         # needs jq; uses port 5077
cargo build -p gantry-server && scripts/sso-e2e.sh           # needs docker, jq; Dex on 5590, gantry on 5089
```
