# Carrack Cloud production runbook

The managed Carrack platform: Carrack Cloud (accounts and sign-in), one hosted registry server in cloud mode serving
every hosted org, and the dashboard. Sign-ups are limited to an allowlist until public sign-ups are decided.

| Component | URL | Runs on | Config |
| --- | --- | --- | --- |
| Dashboard | https://console.carrack.dev | Vercel project `carrack-dashboard` (scope `willothy`), root `dashboard/` | [dashboard/vercel.json](../../dashboard/vercel.json), env below |
| Carrack Cloud | https://auth.carrack.dev | Fly app `carrack-cloud` (org `personal`, iad), 2 machines | [deploy/fly/production/carrack-cloud.toml](../../deploy/fly/production/carrack-cloud.toml) |
| Hosted registry | https://registry.carrack.dev | Fly app `carrack-registry` (org `personal`, iad), 2 machines | [deploy/fly/production/carrack-registry.toml](../../deploy/fly/production/carrack-registry.toml) |
| Metadata | Fly Managed Postgres cluster `carrack-db` (`ey5qn0y39dvr8zmw`, iad, Basic plan): databases `carrack_cloud` and `carrack_registry` | Fly | |
| Blobs | Tigris bucket `carrack-registry` (from `fly storage create`, org `personal`) | Fly / Tigris | |
| Mail | Resend SMTP (`smtp.resend.com:465`), from `no-reply@willothy.dev`, with a sending-only API key `carrack-cloud` on the Resend account behind the Vercel Resend integration | Resend | |
| GitHub sign-in | OAuth app "Carrack Cloud" (owner `willothy`), callback `https://auth.carrack.dev/login/github/callback` | GitHub | |
| DNS | `willothy.dev` zone | Cloudflare | |

```mermaid
flowchart LR
  user[Browser / docker / npm / cargo]
  dash[console.carrack.dev<br/>Vercel]
  cloud[auth.carrack.dev<br/>Fly carrack-cloud x2]
  reg[registry.carrack.dev<br/>Fly carrack-registry x2]
  pg[(Fly MPG carrack-db<br/>carrack_cloud, carrack_registry)]
  blobs[(Tigris carrack-registry)]
  user --> dash
  user --> cloud
  user --> reg
  user -- presigned 307 downloads --> blobs
  dash -- /v1/primary --> cloud
  reg -- OIDC --> cloud
  cloud --> pg
  reg --> pg
  reg --> blobs
```

DNS records (Cloudflare, DNS only, not proxied: Fly and Vercel terminate TLS and issue the certificates):

| Name | Type | Target |
| --- | --- | --- |
| `auth.carrack` | CNAME | `carrack-cloud.fly.dev` |
| `registry.carrack` | CNAME | `carrack-registry.fly.dev` |
| `console.carrack` | CNAME | Vercel's target for the project domain |

## Deploy

Fly apps build from the repository's Dockerfile on Fly's remote builder (no release is published yet). From the
repository root, on the commit to ship:

```sh
fly deploy -c deploy/fly/production/carrack-cloud.toml       # deploy the cloud first when both change
fly deploy -c deploy/fly/production/carrack-registry.toml
```

`fly deploy` replaces machines one at a time (rolling) and waits for each to pass `/readyz` before the next. Database
migrations run at startup and are additive, so old and new machines run side by side during a deploy.

To build without deploying and ship the image later: `fly deploy -c … --build-only --push --image-label <sha>`, then
`fly deploy -c … --image registry.fly.io/<app>:<sha>`. Once releases are published, replace `[build]` in each file
with `image = "ghcr.io/willothy/carrack[-cloud]:<version>"`.

The dashboard deploys from Git: Vercel builds `main` to production on every push (`pnpm build:vercel` in
`dashboard/`), and other branches get preview deployments. Until the launch PR merges, production runs a deployment
of the `feat/cloud-production` branch, created with the Vercel API; to ship a branch to production the same way:

```sh
vercel api "/v13/deployments?skipAutoDetectionConfirmation=1" -X POST --scope willothy --input - <<'JSON'
{"name":"carrack-dashboard","project":"carrack-dashboard","target":"production","gitSource":{"type":"github","repoId":1483176212,"ref":"<branch>"}}
JSON
```

Check afterwards:

```sh
for u in https://auth.carrack.dev https://registry.carrack.dev https://console.carrack.dev; do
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
| carrack-cloud | `ENCRYPTION_KEYS_B64` | `/run/secrets/encryption-keys` | keyring `id=base64key,…` sealing signing keys and IdP client secrets |
| carrack-cloud | `CARRACK_CLOUD_DATABASE_URL` | env | `postgres://carrack_cloud:…@pgbouncer…/carrack_cloud`, set by `fly mpg attach` |
| carrack-cloud | `SMTP_URL_B64` | `/run/secrets/smtp-url` | `smtps://resend:<api key>@smtp.resend.com:465` |
| carrack-cloud | `PRIMARY_CLIENT_SECRET_B64` | `/run/secrets/primary-client-secret` | the hosted registry's OIDC client secret (same value as the registry's) |
| carrack-cloud | `GITHUB_CLIENT_SECRET_B64` | `/run/secrets/github-client-secret` | "Carrack Cloud" GitHub OAuth app secret |
| carrack-cloud | `CARRACK_CLOUD_GITHUB_CLIENT_ID` | env | the OAuth app's client id |
| carrack-cloud | `CARRACK_CLOUD_SIGNUP_ALLOWLIST` | env | who may create an account (kept out of the public repository) |
| carrack-registry | `ENCRYPTION_KEYS_B64` | `/run/secrets/encryption-keys` | the registry's own keyring |
| carrack-registry | `CARRACK_DATABASE_URL` | env | `postgres://carrack_registry:…@pgbouncer…/carrack_registry`, set by `fly mpg attach` |
| carrack-registry | `CLOUD_CLIENT_SECRET_B64` | `/run/secrets/cloud-client-secret` | the hosted client secret (same as the cloud's `PRIMARY_CLIENT_SECRET_B64`) |
| carrack-registry | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_ENDPOINT_URL_S3`, `AWS_REGION`, `BUCKET_NAME` | env | Tigris credentials and endpoint, set by `fly storage create` |

`fly secrets list --app <app>` shows names and digests. Setting a secret restarts that app's machines (rolling).
Never paste a value on the command line in shared terminals or logs; generate it in a variable:

```sh
v=$(openssl rand -hex 32); fly secrets set --app carrack-cloud PRIMARY_CLIENT_SECRET_B64="$(printf %s "$v" | base64)"; unset v
```

### Rotate

- **Hosted client secret** (cloud ↔ registry). Both sides must match; the cloud takes the new secret on restart and
  the registry signs in with whatever it has. Generate one value, set it on the cloud first, then the registry:
  `fly secrets set --app carrack-cloud PRIMARY_CLIENT_SECRET_B64=…`, then
  `fly secrets set --app carrack-registry CLOUD_CLIENT_SECRET_B64=…`. Sign-ins to the registry fail for the minute
  between the two.
- **Encryption keyring.** Follow [docs/secrets.md](../secrets.md#encryption-keyring): add a new key in front
  (`2027-01=<new>,2026-12=<old>`), set `ENCRYPTION_KEYS_B64`, wait for the rolling restart, re-seal
  (`fly ssh console --app carrack-cloud -C "/usr/local/bin/carrack-cloud keys rotate"`; on the registry,
  `POST /api/v1/keys/rotate` with an instance administrator token, or `fly ssh console --app carrack-registry -C
  "/usr/local/bin/carrack keys rotate"`), then drop the old key and set the secret again. Moving to a KMS is the
  planned follow-up.
- **Database credentials.** `fly mpg users rotate-password ey5qn0y39dvr8zmw -u carrack_cloud` (or `carrack_registry`)
  prints a new password; it is easiest to detach and attach again so the URL never passes through a terminal:
  `fly mpg detach ey5qn0y39dvr8zmw -a carrack-cloud`, then
  `fly mpg attach ey5qn0y39dvr8zmw -a carrack-cloud -d carrack_cloud -u carrack_cloud --variable-name CARRACK_CLOUD_DATABASE_URL`
  (for the registry: `-a carrack-registry -d carrack_registry -u carrack_registry --variable-name CARRACK_DATABASE_URL`).
  Both run in Postgres's session pool mode (the default), which the apps need for advisory locks.
- **Tigris keys.** Create new keys for the bucket in the Tigris console (`fly storage dashboard carrack-registry`), set
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` together in one `fly secrets set --app carrack-registry`, then revoke
  the old keys there.
- **Resend key / GitHub OAuth secret.** Create the new one (a sending-only Resend key for the `willothy.dev` domain, or
  a new client secret on the GitHub OAuth app), set `SMTP_URL_B64` (`smtps://resend:<key>@smtp.resend.com:465`,
  base64) or `GITHUB_CLIENT_SECRET_B64`, then revoke the old one at Resend or GitHub.
- **ID token signing keys** rotate on their own every 30 days (`CARRACK_CLOUD_KEY_ROTATION`); session signing keys
  on the registry every 24 hours.

## Sign-in and sign-ups

The console's sign-in page lists the methods `GET https://auth.carrack.dev/v1/sign-in` reports (GitHub and
email today; "Sign in with SSO" appears once a company sets up single sign-on on a verified domain) and signs in at
the cloud first, with the dashboard's own client and a `login_method` hint, so signing in needs only the cloud. It then
signs in to the registry through the cloud without a stop, and shows a retry while the registry cannot be reached. The
console has no API-token sign-in; tokens are for clients and automation.

`CARRACK_CLOUD_SIGNUP_ALLOWLIST` (a Fly secret on carrack-cloud) lists the emails (`ada@example.com`) and domains
(`@example.com`) that may create accounts, by any sign-in method, checked against the provider's verified email.
Existing accounts always sign in, and sign-in links are mailed only to listed addresses and existing accounts (the
cloud logs `refused a sign-in link to an address that may not sign up` for the rest).

```sh
fly secrets set --app carrack-cloud CARRACK_CLOUD_SIGNUP_ALLOWLIST="willothyh@gmail.com,ada@example.com"
fly secrets unset --app carrack-cloud CARRACK_CLOUD_SIGNUP_ALLOWLIST     # opens sign-ups to everyone
```

Client addresses (sign-in link limits, rate limits, token CIDRs, audit events) come from the `Fly-Client-IP` header
Fly's proxy sets (`CARRACK_CLIENT_IP_HEADER = "fly-client-ip"` in both tomls), never from what a client writes into
`X-Forwarded-For`.

## Scale

- **Machines.** `fly scale count 3 --app carrack-registry` (or `carrack-cloud`); both keep all state in Postgres and
  Tigris, so any number of machines works. Keep `min_machines_running` in the toml at or below the count. Bigger
  machines: `fly scale vm shared-cpu-4x --memory 2048 --app carrack-registry`, and update `[[vm]]` to match.
- **Regions.** `fly scale count 2 --region iad,ord --app carrack-registry` adds machines elsewhere; they still talk to
  Postgres in iad, so expect higher write latency there.
- **Postgres.** `fly mpg status ey5qn0y39dvr8zmw`; change the plan or storage in the Fly dashboard (Managed Postgres →
  carrack-db). Each registry machine opens up to `CARRACK_DATABASE_MAX_CONNECTIONS` (16) connections and each cloud
  machine up to 16; keep machines × 16 under the pooler's limit, or lower the setting.
- **Uploads.** `CARRACK_UPLOAD_CONCURRENCY` (64 per machine) caps concurrent uploads; raise it with memory.

## Logs, metrics, and alerts

- **Logs.** `fly logs --app carrack-cloud`, `fly logs --app carrack-registry` (JSON lines); the Fly dashboard's
  Monitoring tab keeps recent logs. Vercel: project → Logs, or `vercel logs console.carrack.dev`.
- **Metrics.** The registry serves Prometheus metrics on port 9091, a listener of its own that is not in
  `[http_service]`, so it is not reachable from the internet (`https://registry.carrack.dev/metrics` is a
  404). Fly scrapes it (`[metrics]` in the toml) into the org's managed Prometheus: Grafana at https://fly-metrics.net
  (signed in as the Fly account), or the API with a read-only token:
  `curl -H "Authorization: $(fly tokens create readonly personal --expiry 1h)" https://api.fly.io/prometheus/personal/api/v1/query --data-urlencode 'query=carrack_build_info'`.
  Import [deploy/observability/grafana-dashboard.json](../../deploy/observability/grafana-dashboard.json) there; the
  alert rules in [deploy/observability/prometheus-alerts.yml](../../deploy/observability/prometheus-alerts.yml) fit
  any Alertmanager. Fly also records each machine's CPU, memory, and HTTP metrics without configuration. Carrack Cloud
  has no metrics endpoint yet.
- **Health.** `/healthz` (liveness) and `/readyz` (readiness) on every app; Fly routes only to machines whose
  `/readyz` passes. The registry's `/readyz` names the failing check (`metadata`, `storage`, `cloud`, `shutdown`).
- **Audit.** The cloud's audit chain is in `carrack_cloud`; each registry org's audit log is in the dashboard and at
  `/api/v1/orgs/{org}/audit`.

## Backups and storage

- **Postgres.** Managed Postgres (Basic) takes a full backup and incremental backups with point-in-time recovery,
  kept by Fly. `fly mpg backup list ey5qn0y39dvr8zmw` lists them (the first full backup ran at creation); restore
  into a new cluster with `fly mpg restore ey5qn0y39dvr8zmw --backup-id <id>` or `--pitr-time <RFC 3339>`, then attach
  the new cluster to both apps. Test a restore before relying on it.
- **Tigris.** The bucket is private (created without `--public`): only the registry's keys and presigned URLs (valid
  5 minutes, `CARRACK_STORAGE_REDIRECT_TTL`) reach objects. Blob, tarball, and `.crate` downloads answer 307 to
  `https://fly.storage.tigris.dev/carrack-registry/...`, which Tigris serves from the region nearest the client.
  Blobs are content-addressed and only Carrack's garbage collection deletes them; the Postgres backup is the metadata's
  restore point, and blobs it references stay until GC runs against the restored database. Review the bucket's
  settings with `fly storage dashboard carrack-registry`.
