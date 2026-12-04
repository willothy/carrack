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
