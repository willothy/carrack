# Deploying Gantry

Everything here runs the published images: `ghcr.io/willothy/gantry`, `ghcr.io/willothy/gantry-cloud`, and
`ghcr.io/willothy/gantry-dashboard`, each for linux/amd64 and linux/arm64 and tagged with the release version
(`0.1.0`, `0.1`), `latest`, and `sha-<commit>`. Pin a version in production. Images are signed with cosign
(keyless, from the release workflow) and carry SBOM and provenance attestations; see
[docs/releasing.md](../docs/releasing.md#verifying-a-release) to check them.

| Where | Files | What |
| --- | --- | --- |
| Docker Compose | [compose/](compose) | One host: a single Gantry on a volume, Postgres and MinIO with several replicas, or the bucket log |
| Kubernetes | [helm/gantry](helm/gantry) | A Helm chart: StatefulSet or Deployment per metadata backend, Service, Ingress, probes |
| Fly.io | [fly/](fly) | `fly.toml`s for Gantry, Gantry Cloud, and the dashboard, with Tigris storage |
| Vercel | [vercel/](vercel) | The dashboard only |

The dashboard is optional everywhere and off unless you turn it on.

## How many replicas

The metadata backend decides whether Gantry may run more than once (see
[Metadata durability](../docs/architecture.md#metadata-durability)). Blobs must be in a bucket (`GANTRY_STORAGE_URL`)
for anything but the embedded backend, since replicas share nothing else.

| Metadata | Replicas | Rollout | Local disk |
| --- | --- | --- | --- |
| Embedded Turso (default) | one | stop, then start | a persistent volume: it is the database (and the blobs, without a bucket) |
| Bucket log (`GANTRY_META_LOG=bucket`) | one writer; a second is fenced and exits | `Recreate` | a cache: an empty one restores from the bucket |
| Turso Cloud sync | one | `Recreate` | a cache: an empty one restores from Turso Cloud |
| Postgres (`GANTRY_DATABASE_URL`) | any number | rolling | none |

Gantry Cloud keeps everything in Postgres and may run any number of replicas. The dashboard is stateless.

## Docker Compose

Each file is standalone; run them from anywhere with `-f`. Put the variables in your shell or in a `.env` file next
to the compose file.

```sh
export GANTRY_BOOTSTRAP_TOKEN=$(docker run --rm ghcr.io/willothy/gantry token generate)
export GANTRY_PUBLIC_URL=https://registry.example.com      # default http://localhost:8080

docker compose -f deploy/compose/docker-compose.yml up -d                       # one Gantry, one volume
docker compose -f deploy/compose/postgres-minio.yml up -d --scale gantry=3      # Postgres, MinIO, replicas behind Caddy
docker compose -f deploy/compose/bucket-log.yml up -d                           # one Gantry, metadata logged to MinIO

docker compose -f deploy/compose/docker-compose.yml --profile dashboard up -d   # any of them, with the dashboard
```

| Variable | Default | Meaning |
| --- | --- | --- |
| `GANTRY_BOOTSTRAP_TOKEN` | | Instance administrator token (required to create orgs and tokens) |
| `GANTRY_PUBLIC_URL` | `http://localhost:8080` | Where clients and browsers reach Gantry; also the dashboard's `GANTRY_API_URL` |
| `GANTRY_DASHBOARD_URL` | `http://localhost:3000` | Where browsers reach the dashboard; Gantry allows it in `GANTRY_DASHBOARD_ORIGINS` |
| `GANTRY_PORT`, `GANTRY_DASHBOARD_PORT` | `8080`, `3000` | Host ports |
| `GANTRY_ENCRYPTION_KEY`, `GANTRY_DEFAULT_ORG` | | Passed through when set |
| `GANTRY_IMAGE`, `GANTRY_DASHBOARD_IMAGE`, `GANTRY_TAG` | ghcr.io images, `latest` | Which images to run |
| `POSTGRES_PASSWORD`, `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD` | `gantry`, `gantry`, `gantrygantry` | Change these outside a laptop |

- **`docker-compose.yml`**: everything (metadata and blobs) is on the `gantry-data` volume, so back it up. Point
  `GANTRY_STORAGE_URL` at a bucket to keep blobs out of it.
- **`postgres-minio.yml`**: replicas hold nothing locally. Caddy re-resolves the `gantry` service every few seconds
  and round-robins across the replicas, so `--scale` takes effect without a restart. Replace `minio.yml` with your
  own bucket by setting `GANTRY_STORAGE_URL` and the `AWS_*` variables.
- **`bucket-log.yml`**: the bucket is the only state; delete the `gantry-cache` volume and the next start restores
  from it. Never scale this service.

Put TLS in front for anything but a local trial (Docker clients refuse plain HTTP except to `localhost`).

## Kubernetes (Helm)

```sh
kubectl create secret generic gantry \
  --from-literal=bootstrap-token="$(docker run --rm ghcr.io/willothy/gantry token generate)" \
  --from-literal=encryption-key="$(openssl rand -base64 32)"

# Embedded metadata on a PersistentVolume: a StatefulSet with one replica.
helm install gantry oci://ghcr.io/willothy/charts/gantry --version 0.1.0 \
  --set secret.name=gantry --set ingress.enabled=true --set 'ingress.hosts[0]=registry.example.com'

# Postgres metadata and S3 blobs: a Deployment with three replicas (add database-url to the Secret).
helm install gantry oci://ghcr.io/willothy/charts/gantry --version 0.1.0 \
  --set secret.name=gantry --set metadata.backend=postgres --set replicaCount=3 \
  --set storage.url=s3://my-bucket/gantry \
  --set serviceAccount.create=true \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/gantry
```

From a checkout, use `deploy/helm/gantry` instead of the OCI reference. [values.yaml](helm/gantry/values.yaml)
documents every setting; the main ones:

| Value | Default | Meaning |
| --- | --- | --- |
| `metadata.backend` | `embedded` | `embedded` (StatefulSet + PVC), `bucketLog` or `tursoCloud` (Deployment, one replica, `Recreate`, emptyDir), `postgres` (Deployment, rolling) |
| `replicaCount` | `1` | More than one is refused unless the backend is `postgres` |
| `storage.url` | | Blob bucket; required for every backend but `embedded` |
| `secret.name` | | An existing Secret; keys `bootstrap-token`, `encryption-key`, `database-url` (postgres), `turso-auth-token` (tursoCloud), renamed with `secret.keys.*` |
| `publicUrl` | the first ingress host | `GANTRY_PUBLIC_URL` |
| `ingress.*` | disabled | Hosts, TLS, class, annotations; raise the controller's body size limit for pushes (`nginx.ingress.kubernetes.io/proxy-body-size: "0"`) |
| `extraEnv`, `extraEnvFrom` | | Anything else, such as `AWS_*` credentials or `GANTRY_OUTBOUND_ALLOW_CIDRS` |
| `resources` | 100m / 256Mi requested, 1Gi limit | Per replica |
| `dashboard.enabled` | `false` | Adds the dashboard's Deployment and Service (below) |

Probes hit `/healthz`; a startup probe allows ten minutes for a bucket-log or Turso Cloud restore. Pods run as
UID 65532 with a read-only root filesystem and no capabilities.

### The dashboard

With `dashboard.enabled=true` the chart wires both sides: the dashboard's `GANTRY_API_URL` is Gantry's public URL,
and Gantry's `GANTRY_DASHBOARD_ORIGINS` includes the dashboard's URL. Pick where browsers reach it:

- **Its own host**: `--set dashboard.ingress.host=dashboard.example.com` (with `dashboard.ingress.tls` for HTTPS)
  adds a rule for that host.
- **The registry's host**: with no `dashboard.ingress.host`, the Ingress sends `/v2`, `/api`, `/auth`, `/npm`,
  `/cargo`, `/cloud`, and `/healthz` to Gantry and everything else to the dashboard, so one host serves both. An org
  named like one of those prefixes cannot be opened in the dashboard this way.
- **No ingress**: set `dashboard.publicUrl` to wherever you expose the `<release>-gantry-dashboard` Service.

## Fly.io and Vercel

See [fly/README.md](fly/README.md) and [vercel/README.md](vercel/README.md).
