# Gantry Cloud production runbook

The managed Gantry platform: Gantry Cloud (accounts and sign-in), one hosted registry server in cloud mode serving
every hosted org, and the dashboard. Sign-ups are limited to an allowlist until public sign-ups are decided.

| Component | URL | Runs on | Config |
| --- | --- | --- | --- |
| Dashboard | https://console.gantry.willothy.dev | Vercel project `gantry-dashboard` (scope `willothy`), root `dashboard/` | [dashboard/vercel.json](../../dashboard/vercel.json), env below |
| Gantry Cloud | https://auth.gantry.willothy.dev | Fly app `gantry-cloud` (org `personal`, iad), 2 machines | [deploy/fly/production/gantry-cloud.toml](../../deploy/fly/production/gantry-cloud.toml) |
| Hosted registry | https://registry.gantry.willothy.dev | Fly app `gantry-registry` (org `personal`, iad), 2 machines | [deploy/fly/production/gantry-registry.toml](../../deploy/fly/production/gantry-registry.toml) |
| Metadata | Fly Managed Postgres cluster `gantry-db` (iad): databases `gantry_cloud` and `gantry_registry` | Fly | |
| Blobs | R2 bucket `gantry-registry` (ENAM) in Cloudflare account `a5db60ae…` | Cloudflare | |
| Mail | Resend SMTP (`smtp.resend.com:465`), from `no-reply@willothy.dev` | Resend | |
| DNS | `willothy.dev` zone | Cloudflare | |

```mermaid
flowchart LR
  user[Browser / docker / npm / cargo]
  dash[console.gantry.willothy.dev<br/>Vercel]
  cloud[auth.gantry.willothy.dev<br/>Fly gantry-cloud x2]
  reg[registry.gantry.willothy.dev<br/>Fly gantry-registry x2]
  pg[(Fly MPG gantry-db<br/>gantry_cloud, gantry_registry)]
  r2[(R2 gantry-registry)]
  user --> dash
  user --> cloud
  user --> reg
  user -- presigned 307 downloads --> r2
  dash -- /v1/primary --> cloud
  reg -- OIDC --> cloud
  cloud --> pg
  reg --> pg
  reg --> r2
```

DNS records (Cloudflare, DNS only, not proxied: Fly and Vercel terminate TLS and issue the certificates):

| Name | Type | Target |
| --- | --- | --- |
| `auth.gantry` | CNAME | `gantry-cloud.fly.dev` |
| `registry.gantry` | CNAME | `gantry-registry.fly.dev` |
| `console.gantry` | CNAME | Vercel's target for the project domain |

## Deploy

Fly apps build from the repository's Dockerfile on Fly's remote builder (no release is published yet). From the
repository root, on the commit to ship:

```sh
fly deploy -c deploy/fly/production/gantry-cloud.toml       # deploy the cloud first when both change
fly deploy -c deploy/fly/production/gantry-registry.toml
```

`fly deploy` replaces machines one at a time (rolling) and waits for each to pass `/readyz` before the next. Database
migrations run at startup and are additive, so old and new machines run side by side during a deploy.

To build without deploying and ship the image later: `fly deploy -c … --build-only --push --image-label <sha>`, then
`fly deploy -c … --image registry.fly.io/<app>:<sha>`. Once releases are published, replace `[build]` in each file
with `image = "ghcr.io/willothy/gantry[-cloud]:<version>"`.

The dashboard deploys from Git: Vercel builds `main` to production on every push (`pnpm build:vercel` in
`dashboard/`). Other branches get preview deployments.

Check afterwards:

```sh
for u in https://auth.gantry.willothy.dev https://registry.gantry.willothy.dev https://console.gantry.willothy.dev; do
  curl -fsS "$u/readyz"; echo
done
```

## Roll back

- Fly: `fly releases --app <app> --image` lists releases with their images; redeploy a previous one with
  `fly deploy -c deploy/fly/production/<app>.toml --image registry.fly.io/<app>:<label>` (or the
  `registry.fly.io/<app>@sha256:…` digest shown). Migrations are additive, so the previous binary runs against the
  newer schema.
- Vercel: promote the previous production deployment (dashboard → Deployments → Promote, or
  `vercel promote <deployment-url>`). It takes effect at once, with no build.
- Configuration only (an `[env]` value or a secret): fix the value and deploy again; `fly secrets set` restarts the
  machines by itself.

## Secrets

Every secret lives only in Fly secrets or Vercel environment variables, never in the repository. Files under
`/run/secrets` come from `[[files]]` entries whose source is a Fly secret holding the value base64-encoded.

| App | Fly secret | Becomes | What |
| --- | --- | --- | --- |
| gantry-cloud | `ENCRYPTION_KEYS_B64` | `/run/secrets/encryption-keys` | keyring `id=base64key,…` sealing signing keys and IdP client secrets |
| gantry-cloud | `DATABASE_URL_B64` | `/run/secrets/database-url` | `postgres://…/gantry_cloud` (MPG pooler) |
| gantry-cloud | `SMTP_URL_B64` | `/run/secrets/smtp-url` | `smtps://resend:<api key>@smtp.resend.com:465` |
| gantry-cloud | `PRIMARY_CLIENT_SECRET_B64` | `/run/secrets/primary-client-secret` | the hosted registry's OIDC client secret (same value as the registry's) |
| gantry-cloud | `GITHUB_CLIENT_SECRET_B64` | `/run/secrets/github-client-secret` | "Gantry Cloud" GitHub OAuth app secret |
| gantry-cloud | `GANTRY_CLOUD_GITHUB_CLIENT_ID` | env | the OAuth app's client id |
| gantry-cloud | `GANTRY_CLOUD_SIGNUP_ALLOWLIST` | env | who may create an account (kept out of the public repository) |
| gantry-registry | `ENCRYPTION_KEYS_B64` | `/run/secrets/encryption-keys` | the registry's own keyring |
| gantry-registry | `DATABASE_URL_B64` | `/run/secrets/database-url` | `postgres://…/gantry_registry` (MPG pooler) |
| gantry-registry | `CLOUD_CLIENT_SECRET_B64` | `/run/secrets/cloud-client-secret` | the hosted client secret (same as the cloud's `PRIMARY_CLIENT_SECRET_B64`) |
| gantry-registry | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | env | R2 API token (Object Read & Write, bucket `gantry-registry` only) |

`fly secrets list --app <app>` shows names and digests. Setting a secret restarts that app's machines (rolling).
Never paste a value on the command line in shared terminals or logs; generate it in a variable:

```sh
v=$(openssl rand -hex 32); fly secrets set --app gantry-cloud PRIMARY_CLIENT_SECRET_B64="$(printf %s "$v" | base64)"; unset v
```

### Rotate

- **Hosted client secret** (cloud ↔ registry). Both sides must match; the cloud takes the new secret on restart and
  the registry signs in with whatever it has. Generate one value, set it on the cloud first, then the registry:
  `fly secrets set --app gantry-cloud PRIMARY_CLIENT_SECRET_B64=…`, then
  `fly secrets set --app gantry-registry CLOUD_CLIENT_SECRET_B64=…`. Sign-ins to the registry fail for the minute
  between the two.
- **Encryption keyring.** Follow [docs/secrets.md](../secrets.md#encryption-keyring): add a new key in front
  (`2027-01=<new>,2026-12=<old>`), set `ENCRYPTION_KEYS_B64`, wait for the rolling restart, re-seal
  (`fly ssh console --app gantry-cloud -C "/usr/local/bin/gantry-cloud keys rotate"`; on the registry,
  `POST /api/v1/keys/rotate` with an instance administrator token, or `fly ssh console --app gantry-registry -C
  "/usr/local/bin/gantry keys rotate"`), then drop the old key and set the secret again. Moving to a KMS is the
  planned follow-up.
- **Database credentials.** `fly mpg users` to create a new user (or reset the password in the Fly dashboard), set
  `DATABASE_URL_B64` on the app, and remove the old user after the restart.
- **R2 token.** Create a new token (Object Read & Write, bucket `gantry-registry` only), set `AWS_ACCESS_KEY_ID` and
  `AWS_SECRET_ACCESS_KEY` together in one `fly secrets set`, then delete the old token in the Cloudflare dashboard.
- **Resend key / GitHub OAuth secret.** Create the new one, set `SMTP_URL_B64` (or `GITHUB_CLIENT_SECRET_B64`),
  then revoke the old one at Resend (or GitHub).
- **ID token signing keys** rotate on their own every 30 days (`GANTRY_CLOUD_KEY_ROTATION`); session signing keys
  on the registry every 24 hours.

## Sign-ups

`GANTRY_CLOUD_SIGNUP_ALLOWLIST` (a Fly secret on gantry-cloud) lists the emails (`ada@example.com`) and domains
(`@example.com`) that may create accounts, by any sign-in method, checked against the provider's verified email.
Existing accounts always sign in, and sign-in links are mailed only to listed addresses and existing accounts.

```sh
fly secrets set --app gantry-cloud GANTRY_CLOUD_SIGNUP_ALLOWLIST="willothyh@gmail.com,ada@example.com"
fly secrets unset --app gantry-cloud GANTRY_CLOUD_SIGNUP_ALLOWLIST     # opens sign-ups to everyone
```

## Scale

- **Machines.** `fly scale count 3 --app gantry-registry` (or `gantry-cloud`); both keep all state in Postgres and
  R2, so any number of machines works. Keep `min_machines_running` in the toml at or below the count. Bigger
  machines: `fly scale vm shared-cpu-4x --memory 2048 --app gantry-registry`, and update `[[vm]]` to match.
- **Regions.** `fly scale count 2 --region iad,ord --app gantry-registry` adds machines elsewhere; they still talk to
  Postgres in iad, so expect higher write latency there.
- **Postgres.** `fly mpg status gantry-db`; change the plan or storage in the Fly dashboard (Managed Postgres →
  gantry-db). Each registry machine opens up to `GANTRY_DATABASE_MAX_CONNECTIONS` (16) connections and each cloud
  machine up to 16; keep machines × 16 under the pooler's limit, or lower the setting.
- **Uploads.** `GANTRY_UPLOAD_CONCURRENCY` (64 per machine) caps concurrent uploads; raise it with memory.

## Logs, metrics, and alerts

- **Logs.** `fly logs --app gantry-cloud`, `fly logs --app gantry-registry` (JSON lines); the Fly dashboard's
  Monitoring tab keeps recent logs. Vercel: project → Logs, or `vercel logs console.gantry.willothy.dev`.
- **Metrics.** The registry serves Prometheus metrics on port 9091, a listener of its own that is not in
  `[http_service]`, so it is not reachable from the internet. Fly scrapes it (`[metrics]` in the toml) into the
  org's managed Prometheus: Grafana at https://fly-metrics.net (signed in as the Fly account), or query
  `https://api.fly.io/prometheus/personal/` with `fly auth token`. Import
  [deploy/observability/grafana-dashboard.json](../../deploy/observability/grafana-dashboard.json) there; the alert
  rules in [deploy/observability/prometheus-alerts.yml](../../deploy/observability/prometheus-alerts.yml) fit any
  Alertmanager. Fly also records each machine's CPU, memory, and HTTP metrics without configuration. Gantry Cloud
  has no metrics endpoint yet.
- **Health.** `/healthz` (liveness) and `/readyz` (readiness) on every app; Fly routes only to machines whose
  `/readyz` passes. The registry's `/readyz` names the failing check (`metadata`, `storage`, `cloud`, `shutdown`).
- **Audit.** The cloud's audit chain is in `gantry_cloud`; each registry org's audit log is in the dashboard and at
  `/api/v1/orgs/{org}/audit`.

## Backups and storage

- **Postgres.** Managed Postgres takes daily backups with point-in-time recovery (Basic plan and up), kept by Fly.
  `fly mpg backup list gantry-db` lists them; restore into a new cluster with `fly mpg restore`, then point
  `DATABASE_URL_B64` at it. Test a restore before relying on it.
- **R2.** The bucket is private (no public r2.dev URL, no custom domain, no CORS rules): only the registry's token
  and presigned URLs (valid 5 minutes, `GANTRY_STORAGE_REDIRECT_TTL`) reach objects. Its lifecycle rule aborts
  incomplete multipart uploads after 7 days. Blobs are content-addressed and only Gantry's garbage collection
  deletes them; R2 has no object versioning, so the Postgres backup is the metadata's restore point and blobs it
  references are kept until GC runs against the restored database.
