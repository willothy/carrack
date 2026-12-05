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

Each file is standalone; run them from anywhere with `-f`. Secrets are files in `deploy/compose/secrets/`
(ignored by git), mounted into the containers under `/run/secrets` and read through `_FILE` variables, so they
never appear in `docker inspect`; other settings come from your shell or a `.env` file next to the compose file.

```sh
cd deploy/compose
mkdir -p secrets
openssl rand -base64 32 > secrets/encryption-key       # every variant
openssl rand -hex 24 > secrets/postgres-password       # postgres-minio.yml
echo "MINIO_ROOT_PASSWORD=$(openssl rand -hex 24)" >> .env   # postgres-minio.yml and bucket-log.yml
export GANTRY_PUBLIC_URL=https://registry.example.com  # default http://localhost:8080

docker compose -f docker-compose.yml up -d                       # one Gantry, one volume
docker compose -f postgres-minio.yml up -d --scale gantry=3      # Postgres, MinIO, replicas behind Caddy
docker compose -f bucket-log.yml up -d                           # one Gantry, metadata logged to MinIO
docker compose -f docker-compose.yml --profile dashboard up -d   # any of them, with the dashboard

docker compose -f docker-compose.yml logs gantry | grep setup_token
```

On its first start Gantry logs a one-time setup token: open `$GANTRY_PUBLIC_URL/setup`, enter it, and keep the
instance administrator token it shows. For unattended installs, add a `bootstrap-token` secret (from
`docker run --rm ghcr.io/willothy/gantry token generate`) and `GANTRY_BOOTSTRAP_TOKEN_FILE` the same way as the
encryption key.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GANTRY_PUBLIC_URL` | `http://localhost:8080` | Where clients and browsers reach Gantry; also the dashboard's `GANTRY_API_URL` |
| `GANTRY_DASHBOARD_URL` | `http://localhost:3000` | Where browsers reach the dashboard; Gantry allows it in `GANTRY_DASHBOARD_ORIGINS` |
| `GANTRY_PORT`, `GANTRY_DASHBOARD_PORT` | `8080`, `3000` | Host ports |
| `GANTRY_DEFAULT_ORG` | | Passed through when set |
| `GANTRY_SECRETS_DIR` | `./secrets` | Where the secret files are, relative to the compose file |
| `GANTRY_IMAGE`, `GANTRY_DASHBOARD_IMAGE`, `GANTRY_TAG` | ghcr.io images, `latest` | Which images to run |
| `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD` | `gantry`, none (required) | MinIO's keys, which Gantry's S3 client reads from its environment (it takes no files), so the password is a variable; keep it in `.env` so `down` finds it too |

- **`docker-compose.yml`**: everything (metadata and blobs) is on the `gantry-data` volume, so back it up. Point
  `GANTRY_STORAGE_URL` at a bucket to keep blobs out of it.
- **`postgres-minio.yml`**: replicas hold nothing locally. Postgres and Gantry read the same
  `secrets/postgres-password`; Gantry reloads it when the file changes (see
  [docs/secrets.md](../docs/secrets.md#database-credentials)). Caddy re-resolves the `gantry` service every few
  seconds and round-robins across the replicas, so `--scale` takes effect without a restart. Replace `minio.yml`
  with your own bucket by setting `GANTRY_STORAGE_URL` and the `AWS_*` variables.
- **`bucket-log.yml`**: the bucket is the only state; delete the `gantry-cache` volume and the next start restores
  from it. Never scale this service.

**Download redirects** (`postgres-minio.yml`, `bucket-log.yml`): with `GANTRY_STORAGE_REDIRECTS=on`, Gantry answers
blob, tarball, and `.crate` downloads with a 307 to a presigned MinIO URL, so the bytes go from MinIO to the client
and the Gantry replicas carry only metadata. Clients must reach MinIO, so the `redirects` profile publishes it
(`minio-public`, port `MINIO_PUBLIC_PORT`, default 9000) through a proxy that keeps MinIO's own `Host` header, which
the URLs are signed for. The proxy passes only presigned downloads (`GET` or `HEAD` under `/gantry/blobs/`, signed in
the query, without an `Authorization` header); other reads get 403 and every other method 405, so nothing can write
to or list the bucket through it, even with MinIO's keys. Point `GANTRY_STORAGE_PUBLIC_BASE_URL` at it, on a host name other than Gantry's (npm keeps
its token when a redirect stays on the same host name, and the bucket refuses a request with two credentials):

```sh
GANTRY_STORAGE_REDIRECTS=on GANTRY_STORAGE_PUBLIC_BASE_URL=http://127.0.0.1:9000 \
  docker compose -f postgres-minio.yml --profile redirects up -d
```

Turn redirects on when blob traffic is what loads Gantry (large images, many pulls) and clients can reach the bucket
directly; leave them off when the bucket is reachable only from Gantry's network, or with local storage, which
cannot presign (Gantry refuses to start). See [Redirect downloads](../docs/architecture.md#redirect-downloads).

Put TLS in front for anything but a local trial (Docker clients refuse plain HTTP except to `localhost`).

## Kubernetes (Helm)

```sh
kubectl create secret generic gantry --from-literal=encryption-key="$(openssl rand -base64 32)"

# Embedded metadata on a PersistentVolume: a StatefulSet with one replica.
helm install gantry oci://ghcr.io/willothy/charts/gantry --version 0.1.0 \
  --set secret.name=gantry --set ingress.enabled=true --set 'ingress.hosts[0]=registry.example.com'
kubectl logs statefulset/gantry | grep setup_token     # then open https://registry.example.com/setup

# Postgres metadata, S3 blobs, and AWS KMS, all through IRSA: a Deployment with three replicas and no stored keys.
kubectl create secret generic gantry --from-literal=database-password='...'
helm install gantry oci://ghcr.io/willothy/charts/gantry --version 0.1.0 \
  --set metadata.backend=postgres --set replicaCount=3 \
  --set metadata.databaseUrl=postgres://gantry@db.internal:5432/gantry \
  --set secret.name=gantry --set secret.keys.encryptionKey= \
  --set storage.url=s3://my-bucket/gantry --set 'encryption.kmsKeys[0]=awskms:alias/gantry' \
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
| `secret.name` | | An existing Secret, mounted as files under `/run/secrets/gantry` and passed with `_FILE` variables |
| `secret.keys.*` | `encryption-key`; postgres `database-url` or `database-password`; tursoCloud `turso-auth-token`; no `bootstrapToken` | Which keys of the Secret to use; `""` leaves one out |
| `encryption.kmsKeys` | | `awskms:…` or `vault:…`: envelope encryption through the pod's identity, instead of an encryption key in the Secret |
| `encryption.vault.*` | | `address`, `kubernetesRole` (Vault's Kubernetes auth with the pod's service account token), `kubernetesMount` |
| `serviceAccount.*` | default account | `create` and `annotations` for IRSA or GKE workload identity, so bucket and KMS access need no keys |
| `publicUrl` | the first ingress host | `GANTRY_PUBLIC_URL` |
| `ingress.*` | disabled | Hosts, TLS, class, annotations; raise the controller's body size limit for pushes (`nginx.ingress.kubernetes.io/proxy-body-size: "0"`) |
| `storage.redirects`, `redirectTtl`, `publicBaseUrl` | off, `5m` | Redirect blob downloads to presigned bucket (or CDN) URLs; on when clients can reach the bucket on another host name |
| `extraEnv`, `extraEnvFrom` | | Anything else, such as `AWS_*` keys where there is no workload identity, or `GANTRY_OUTBOUND_ALLOW_CIDRS` |
| `resources` | 100m / 256Mi requested, 1Gi limit | Per replica |
| `dashboard.enabled` | `false` | Adds the dashboard's Deployment and Service (below) |

There is no bootstrap token by default: Gantry logs a one-time setup token on its first start (the install's notes
print the command to find it). Set `secret.keys.bootstrapToken` (and `bootstrapTokenExpires`) for unattended
installs. Because the Secret is mounted rather than copied into the environment, rotating the encryption keyring,
the database password, or the Turso token is a Secret update; Gantry picks it up within seconds
([docs/secrets.md](../docs/secrets.md#rotation-runbooks)).

For KMS, give the pod an identity the KMS trusts: on EKS, IRSA (`serviceAccount.annotations` with
`eks.amazonaws.com/role-arn`, a role allowed `kms:Encrypt` and `kms:Decrypt`) or Pod Identity; with Vault, enable its
Kubernetes auth method and set `encryption.vault.kubernetesRole` to a role bound to the chart's service account with
`update` on `transit/encrypt/<key>` and `transit/decrypt/<key>`. The same identity serves the bucket.

Probes hit `/healthz`; a startup probe allows ten minutes for a bucket-log or Turso Cloud restore. Pods run as
UID 65532 with a read-only root filesystem and no capabilities.

### The dashboard

With `dashboard.enabled=true` the chart wires both sides: the dashboard's `GANTRY_API_URL` is Gantry's public URL,
and Gantry's `GANTRY_DASHBOARD_ORIGINS` includes the dashboard's URL. Pick where browsers reach it:

- **Its own host**: `--set dashboard.ingress.host=dashboard.example.com` (with `dashboard.ingress.tls` for HTTPS)
  adds a rule for that host.
- **The registry's host**: with no `dashboard.ingress.host`, the Ingress sends `/v2`, `/api`, `/auth`, `/npm`,
  `/cargo`, `/cloud`, `/setup`, and `/healthz` to Gantry and everything else to the dashboard, so one host serves
  both. An org named like one of those prefixes cannot be opened in the dashboard this way.
- **No ingress**: set `dashboard.publicUrl` to wherever you expose the `<release>-gantry-dashboard` Service.

## Fly.io and Vercel

See [fly/README.md](fly/README.md) and [vercel/README.md](vercel/README.md).
