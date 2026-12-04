# gantry

A package and container registry in a box: one container, backed by object storage, serving private OCI
(container), npm, and cargo registries with fine-grained tokens and a tamper-evident audit log.

Status: OCI is implemented and passes the OCI distribution-spec conformance suite. npm, cargo, SSO, and the
dashboard are next; see [docs/architecture.md](docs/architecture.md).

## Run it

```sh
docker build -t gantry .

# An instance administrator token; keep it secret.
export GANTRY_BOOTSTRAP_TOKEN=$(docker run --rm gantry token generate)

docker run -p 8080:8080 \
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

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `GANTRY_LISTEN` | `0.0.0.0:8080` | Listen address |
| `GANTRY_PUBLIC_URL` | `http://localhost:8080` | URL clients use; appears in auth challenges |
| `GANTRY_DATA_DIR` | `./data` (`/data` in the image) | Local metadata database |
| `GANTRY_STORAGE_URL` | `file://<data-dir>/objects` | `s3://`, `gs://`, `az://`, `file://`, or `memory://` |
| `GANTRY_META_REPLICATION` | `true` | Snapshot metadata to the bucket and restore it on an empty disk |
| `GANTRY_SNAPSHOT_INTERVAL` | `30` | Seconds between snapshots when something changed |
| `GANTRY_SNAPSHOT_RETAIN` | `48` | Snapshots kept in the bucket |
| `GANTRY_BOOTSTRAP_TOKEN` | | Instance administrator token from `gantry token generate` |
| `GANTRY_DEFAULT_ORG` | | Org created at startup if missing |
| `GANTRY_TRUST_PROXY_HEADERS` | `false` | Take client IPs from `X-Forwarded-For` |
| `GANTRY_LOG_JSON` | `false` | JSON logs |

Cloud credentials come from the standard `AWS_*`, `GOOGLE_*`, and `AZURE_*` variables.

## Develop

```sh
cargo test --workspace
cargo build -p gantry-server && scripts/oci-conformance.sh   # needs Go
```
