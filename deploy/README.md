# Deploying Carrack

Everything here runs the published images: `ghcr.io/willothy/carrack`, `ghcr.io/willothy/carrack-cloud`, and
`ghcr.io/willothy/carrack-dashboard`, each for linux/amd64 and linux/arm64 and tagged with the release version
(`0.1.0`, `0.1`), `latest`, and `sha-<commit>`. Pin a version in production. Images are signed with cosign
(keyless, from the release workflow) and carry SBOM and provenance attestations; see
[docs/releasing.md](../docs/releasing.md#verifying-a-release) to check them.

| Where | Files | What |
| --- | --- | --- |
| Docker Compose | [compose/](compose) | One host: a single Carrack on a volume, Postgres and MinIO with several replicas, or the bucket log |
| Kubernetes | [helm/carrack](helm/carrack) | A Helm chart: StatefulSet or Deployment per metadata backend, Service, Ingress, probes |
| Fly.io | [fly/](fly) | `fly.toml`s for Carrack, Carrack Cloud, and the dashboard, with Tigris storage |
| Vercel | [vercel/](vercel) | The dashboard only |

The dashboard is optional everywhere and off unless you turn it on.

## How many replicas

The metadata backend decides whether Carrack may run more than once (see
[Metadata durability](../docs/architecture.md#metadata-durability)). Blobs must be in a bucket (`CARRACK_STORAGE_URL`)
for anything but the embedded backend, since replicas share nothing else.

| Metadata | Replicas | Rollout | Local disk |
| --- | --- | --- | --- |
| Embedded Turso (default) | one | stop, then start | a persistent volume: it is the database (and the blobs, without a bucket) |
| Bucket log (`CARRACK_META_LOG=bucket`) | one writer; a second is fenced and exits | `Recreate` | a cache: an empty one restores from the bucket |
| Turso Cloud sync | one | `Recreate` | a cache: an empty one restores from Turso Cloud |
| Postgres (`CARRACK_DATABASE_URL`) | any number | rolling | none |

Carrack Cloud keeps everything in Postgres and may run any number of replicas. The dashboard is stateless.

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
export CARRACK_PUBLIC_URL=https://registry.example.com  # default http://localhost:8080

docker compose -f docker-compose.yml up -d                       # one Carrack, one volume
docker compose -f postgres-minio.yml up -d --scale carrack=3      # Postgres, MinIO, replicas behind Caddy
docker compose -f bucket-log.yml up -d                           # one Carrack, metadata logged to MinIO
docker compose -f docker-compose.yml --profile dashboard up -d   # any of them, with the dashboard

docker compose -f docker-compose.yml logs carrack | grep setup_token
```

On its first start Carrack logs a one-time setup token: open `$CARRACK_PUBLIC_URL/setup`, enter it, and keep the
instance administrator token it shows. For unattended installs, add a `bootstrap-token` secret (from
`docker run --rm ghcr.io/willothy/carrack token generate`) and `CARRACK_BOOTSTRAP_TOKEN_FILE` the same way as the
encryption key.

| Variable | Default | Meaning |
| --- | --- | --- |
| `CARRACK_PUBLIC_URL` | `http://localhost:8080` | Where clients and browsers reach Carrack; also the dashboard's `CARRACK_API_URL` |
| `CARRACK_DASHBOARD_URL` | `http://localhost:3000` | Where browsers reach the dashboard; Carrack allows it in `CARRACK_DASHBOARD_ORIGINS` |
| `CARRACK_PORT`, `CARRACK_DASHBOARD_PORT` | `8080`, `3000` | Host ports |
| `CARRACK_DEFAULT_ORG` | | Passed through when set |
| `CARRACK_SECRETS_DIR` | `./secrets` | Where the secret files are, relative to the compose file |
| `CARRACK_IMAGE`, `CARRACK_DASHBOARD_IMAGE`, `CARRACK_TAG` | ghcr.io images, `latest` | Which images to run |
| `MINIO_ROOT_USER`, `MINIO_ROOT_PASSWORD` | `carrack`, none (required) | MinIO's keys, which Carrack's S3 client reads from its environment (it takes no files), so the password is a variable; keep it in `.env` so `down` finds it too |

- **`docker-compose.yml`**: everything (metadata and blobs) is on the `carrack-data` volume, so back it up. Point
  `CARRACK_STORAGE_URL` at a bucket to keep blobs out of it.
- **`postgres-minio.yml`**: replicas hold nothing locally. Postgres and Carrack read the same
  `secrets/postgres-password`; Carrack reloads it when the file changes (see
  [docs/secrets.md](../docs/secrets.md#database-credentials)). Caddy re-resolves the `carrack` service every few
  seconds and round-robins across the replicas, so `--scale` takes effect without a restart. Replace `minio.yml`
  with your own bucket by setting `CARRACK_STORAGE_URL` and the `AWS_*` variables.
- **`bucket-log.yml`**: the bucket is the only state; delete the `carrack-cache` volume and the next start restores
  from it. Never scale this service.

**Download redirects** (`postgres-minio.yml`, `bucket-log.yml`): with `CARRACK_STORAGE_REDIRECTS=on`, Carrack answers
blob, tarball, and `.crate` downloads with a 307 to a presigned MinIO URL, so the bytes go from MinIO to the client
and the Carrack replicas carry only metadata. Clients must reach MinIO, so the `redirects` profile publishes it
(`minio-public`, port `MINIO_PUBLIC_PORT`, default 9000) through a proxy that keeps MinIO's own `Host` header, which
the URLs are signed for. The proxy passes only presigned downloads (`GET` or `HEAD` under `/carrack/blobs/`, signed in
the query, without an `Authorization` header); other reads get 403 and every other method 405, so nothing can write
to or list the bucket through it, even with MinIO's keys. Point `CARRACK_STORAGE_PUBLIC_BASE_URL` at it, on a host name other than Carrack's (npm keeps
its token when a redirect stays on the same host name, and the bucket refuses a request with two credentials):

```sh
CARRACK_STORAGE_REDIRECTS=on CARRACK_STORAGE_PUBLIC_BASE_URL=http://127.0.0.1:9000 \
  docker compose -f postgres-minio.yml --profile redirects up -d
```

Turn redirects on when blob traffic is what loads Carrack (large images, many pulls) and clients can reach the bucket
directly; leave them off when the bucket is reachable only from Carrack's network, or with local storage, which
cannot presign (Carrack refuses to start). See [Redirect downloads](../docs/architecture.md#redirect-downloads).

Put TLS in front for anything but a local trial (Docker clients refuse plain HTTP except to `localhost`).

## Kubernetes (Helm)

```sh
kubectl create secret generic carrack --from-literal=encryption-key="$(openssl rand -base64 32)"

# Embedded metadata on a PersistentVolume: a StatefulSet with one replica.
helm install carrack oci://ghcr.io/willothy/charts/carrack --version 0.1.0 \
  --set secret.name=carrack --set ingress.enabled=true --set 'ingress.hosts[0]=registry.example.com'
kubectl logs statefulset/carrack | grep setup_token     # then open https://registry.example.com/setup

# Postgres metadata, S3 blobs, and AWS KMS, all through IRSA: a Deployment with three replicas and no stored keys.
kubectl create secret generic carrack --from-literal=database-password='...'
helm install carrack oci://ghcr.io/willothy/charts/carrack --version 0.1.0 \
  --set metadata.backend=postgres --set replicaCount=3 \
  --set metadata.databaseUrl=postgres://carrack@db.internal:5432/carrack \
  --set secret.name=carrack --set secret.keys.encryptionKey= \
  --set storage.url=s3://my-bucket/carrack --set 'encryption.kmsKeys[0]=awskms:alias/carrack' \
  --set serviceAccount.create=true \
  --set serviceAccount.annotations."eks\.amazonaws\.com/role-arn"=arn:aws:iam::123456789012:role/carrack
```

From a checkout, use `deploy/helm/carrack` instead of the OCI reference. [values.yaml](helm/carrack/values.yaml)
documents every setting; the main ones:

| Value | Default | Meaning |
| --- | --- | --- |
| `metadata.backend` | `embedded` | `embedded` (StatefulSet + PVC), `bucketLog` or `tursoCloud` (Deployment, one replica, `Recreate`, emptyDir), `postgres` (Deployment, rolling) |
| `replicaCount` | `1` | More than one is refused unless the backend is `postgres` |
| `storage.url` | | Blob bucket; required for every backend but `embedded` |
| `secret.name` | | An existing Secret, mounted as files under `/run/secrets/carrack` and passed with `_FILE` variables |
| `secret.keys.*` | `encryption-key`; postgres `database-url` or `database-password`; tursoCloud `turso-auth-token`; no `bootstrapToken` | Which keys of the Secret to use; `""` leaves one out |
| `encryption.kmsKeys` | | `awskms:…` or `vault:…`: envelope encryption through the pod's identity, instead of an encryption key in the Secret |
| `encryption.vault.*` | | `address`, `kubernetesRole` (Vault's Kubernetes auth with the pod's service account token), `kubernetesMount` |
| `serviceAccount.*` | default account | `create` and `annotations` for IRSA or GKE workload identity, so bucket and KMS access need no keys |
| `publicUrl` | the first ingress host | `CARRACK_PUBLIC_URL` |
| `ingress.*` | disabled | Hosts, TLS, class, annotations; raise the controller's body size limit for pushes (`nginx.ingress.kubernetes.io/proxy-body-size: "0"`) |
| `storage.redirects`, `redirectTtl`, `publicBaseUrl` | off, `5m` | Redirect blob downloads to presigned bucket (or CDN) URLs; on when clients can reach the bucket on another host name |
| `extraEnv`, `extraEnvFrom` | | Anything else, such as `AWS_*` keys where there is no workload identity, or `CARRACK_OUTBOUND_ALLOW_CIDRS` |
| `resources` | 100m / 256Mi requested, 1Gi limit | Per replica |
| `dashboard.enabled` | `false` | Adds the dashboard's Deployment and Service (below) |

There is no bootstrap token by default: Carrack logs a one-time setup token on its first start (the install's notes
print the command to find it). Set `secret.keys.bootstrapToken` (and `bootstrapTokenExpires`) for unattended
installs. Because the Secret is mounted rather than copied into the environment, rotating the encryption keyring,
the database password, or the Turso token is a Secret update; Carrack picks it up within seconds
([docs/secrets.md](../docs/secrets.md#rotation-runbooks)).

For KMS, give the pod an identity the KMS trusts: on EKS, IRSA (`serviceAccount.annotations` with
`eks.amazonaws.com/role-arn`, a role allowed `kms:Encrypt` and `kms:Decrypt`) or Pod Identity; with Vault, enable its
Kubernetes auth method and set `encryption.vault.kubernetesRole` to a role bound to the chart's service account with
`update` on `transit/encrypt/<key>` and `transit/decrypt/<key>`. The same identity serves the bucket.

Probes hit `/healthz`; a startup probe allows ten minutes for a bucket-log or Turso Cloud restore. Pods run as
UID 65532 with a read-only root filesystem and no capabilities.

### The dashboard

With `dashboard.enabled=true` the chart wires both sides: the dashboard's `CARRACK_API_URL` is Carrack's public URL,
and Carrack's `CARRACK_DASHBOARD_ORIGINS` includes the dashboard's URL. Pick where browsers reach it:

- **Its own host**: `--set dashboard.ingress.host=dashboard.example.com` (with `dashboard.ingress.tls` for HTTPS)
  adds a rule for that host.
- **The registry's host**: with no `dashboard.ingress.host`, the Ingress sends `/v2`, `/api`, `/auth`, `/npm`,
  `/cargo`, `/cloud`, `/setup`, and `/healthz` to Carrack and everything else to the dashboard, so one host serves
  both. An org named like one of those prefixes cannot be opened in the dashboard this way.
- **No ingress**: set `dashboard.publicUrl` to wherever you expose the `<release>-carrack-dashboard` Service.

## Fly.io and Vercel

See [fly/README.md](fly/README.md) and [vercel/README.md](vercel/README.md).
