# Gantry on Fly.io

Three apps, each with its own `fly.toml` here. They run the published images (`[build] image`), so nothing is
built on Fly. Change `app`, `primary_region`, and the URLs in each file before the first deploy.

| File | App | State | Machines |
| --- | --- | --- | --- |
| [gantry.toml](gantry.toml) | the registry | Tigris bucket + bucket log, volume as a cache | exactly one (or several with Postgres, below) |
| [gantry-cloud.toml](gantry-cloud.toml) | Gantry Cloud | Postgres | any number |
| [dashboard.toml](dashboard.toml) | the dashboard (optional) | none | any number; stops when idle |

## The registry

`gantry.toml` keeps blobs in a [Tigris](https://fly.io/docs/tigris/) bucket and logs every metadata write to the
same bucket (`GANTRY_META_LOG=bucket`), so the bucket is the only state that matters: the `/data` volume holds the
working copy of the index, and a machine with an empty volume restores it from the log. It listens on 8080 behind
Fly's proxy with HTTPS forced, checks `/healthz`, never auto-stops, and runs on a shared-cpu-2x with 1 GB.

```sh
fly apps create gantry-registry
fly volumes create gantry_data --app gantry-registry --region iad --size 5
fly storage create --app gantry-registry --name gantry-registry   # Tigris; sets AWS_* secrets on the app

fly secrets set --app gantry-registry \
  GANTRY_BOOTSTRAP_TOKEN="$(docker run --rm ghcr.io/willothy/gantry token generate)" \
  GANTRY_ENCRYPTION_KEY="$(openssl rand -base64 32)"

fly deploy -c deploy/fly/gantry.toml
```

`fly storage create` sets `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_ENDPOINT_URL_S3`, and `AWS_REGION`,
which Gantry's S3 client reads as they are; `GANTRY_STORAGE_URL` names the bucket (`s3://<bucket name>`). Keep the
bootstrap token somewhere safe: it is the instance administrator.

**One machine.** The bucket log allows one writer: a second machine would be fenced at its first write and exit.
Do not `fly scale count 2`, and keep the single volume (`fly deploy` replaces the machine in place, so there is
never a second writer during a deploy).

### More than one machine: Postgres

For several machines, keep Tigris for blobs and move metadata to Postgres
([Fly Managed Postgres](https://fly.io/docs/mpg/) or any other):

1. In `gantry.toml`, delete `GANTRY_META_LOG` and the `[[mounts]]` section (machines then keep nothing locally).
2. `fly secrets set --app gantry-registry GANTRY_DATABASE_URL='postgres://user:pass@host:5432/gantry'`
   (for Managed Postgres, `fly mpg attach` sets `DATABASE_URL`; copy it into `GANTRY_DATABASE_URL`).
3. `fly deploy -c deploy/fly/gantry.toml && fly scale count 3 --app gantry-registry`.

A single machine with only the volume (no bucket, no log) also works: remove `GANTRY_STORAGE_URL` and
`GANTRY_META_LOG`, and everything lives on the volume. Fly volumes are one host's disk, so take snapshots
(`fly volumes snapshots`) seriously or prefer the bucket log.

### A custom domain

```sh
fly certs add registry.example.com --app gantry-registry   # then add the DNS records it prints
```

Set `GANTRY_PUBLIC_URL = "https://registry.example.com"` in `gantry.toml` and deploy again: Gantry puts it in
Docker auth challenges, npm tarball URLs, and the cargo index, so clients must reach Gantry at exactly that URL.

## Gantry Cloud

`gantry-cloud.toml` runs `gantry-cloud`, which keeps everything in Postgres, so it has no volume and may run on
several machines. Set `GANTRY_CLOUD_PUBLIC_URL` to its final URL before any registry server registers: it is the
OIDC issuer they trust.

```sh
fly apps create gantry-cloud
fly secrets set --app gantry-cloud \
  GANTRY_CLOUD_DATABASE_URL='postgres://user:pass@host:5432/gantry_cloud' \
  GANTRY_ENCRYPTION_KEY="$(openssl rand -base64 32)" \
  GANTRY_CLOUD_SMTP_URL='smtps://user:pass@smtp.example.com' \
  GANTRY_CLOUD_GITHUB_CLIENT_ID=... GANTRY_CLOUD_GITHUB_CLIENT_SECRET=...
fly deploy -c deploy/fly/gantry-cloud.toml
fly certs add cloud.example.com --app gantry-cloud
```

Without `GANTRY_CLOUD_SMTP_URL` it refuses to start unless `GANTRY_CLOUD_DEV=true`, which is for development only.
The other settings (Google, the hosted server, the tenant domain) are in the
[README](../../README.md#gantry-cloud-gantry-cloud).

## The dashboard (optional)

`dashboard.toml` runs the dashboard as its own app, pointed at the registry with `GANTRY_API_URL`. Browsers call
the registry directly, so the registry must allow the dashboard's origin:

1. In `dashboard.toml`, set `GANTRY_API_URL` to the registry's `GANTRY_PUBLIC_URL`.
2. In `gantry.toml`, uncomment `GANTRY_DASHBOARD_ORIGINS` and set it to the dashboard's URL (its custom domain, if
   it has one), then `fly deploy -c deploy/fly/gantry.toml`.
3. Deploy the dashboard:

```sh
fly apps create gantry-dashboard
fly deploy -c deploy/fly/dashboard.toml
```

It can also run on Vercel ([../vercel](../vercel/README.md)).

## Checked without an account

The three files pass the validation `fly config validate --strict` runs (flyctl v0.5.5's own validator, run
locally), and the images were run with exactly the `[env]` each file sets, against MinIO standing in for Tigris
(with the variables `fly storage create` sets) and a local Postgres. Nothing has been deployed to Fly.
