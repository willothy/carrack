# The dashboard on Vercel

Vercel runs the dashboard and nothing else. The registry server (`gantry`) and Gantry Cloud (`gantry-cloud`)
cannot run on Vercel: they are long-running processes that hold connections and run background work (garbage
collection, uploads, metadata log snapshots), and the embedded metadata store needs a disk. Run them from the
container images on [Fly.io](../fly/README.md), [Kubernetes](../README.md#kubernetes-helm),
[Docker Compose](../README.md#docker-compose), or any container host, and point the dashboard at them.

## Project settings

The project's config is [dashboard/vercel.json](../../dashboard/vercel.json); Vercel reads it from the project's
root directory, so it lives with the dashboard rather than here.

| Setting | Value |
| --- | --- |
| Root Directory | `dashboard` |
| Framework Preset | Other (`"framework": null`): the build writes Vercel's output itself |
| Install Command | `pnpm install --frozen-lockfile` |
| Build Command | `pnpm build:vercel` (`vite build` with Nitro's `vercel` preset) |
| Output Directory | none: Nitro writes the [Build Output API](https://vercel.com/docs/build-output-api/v3) directory `.vercel/output` (static assets plus one Node function, `__server`, that renders every page) |
| Node.js Version | 24.x (the function's runtime follows the build's Node version) |

To reproduce the build locally, `cd dashboard && pnpm build:vercel`, or `vercel build` with the CLI.

## Environment variables

Set these for the Production environment (and Preview, if previews should work). The dashboard reads them at
request time on the server, so changing one needs only a redeploy, not a code change.

### Self-hosted registry

| Variable | Value |
| --- | --- |
| `GANTRY_API_URL` | The registry's public URL (`https://registry.example.com`), its `GANTRY_PUBLIC_URL` |

The registry must allow the dashboard: add the dashboard's URL (`https://dashboard.example.com`, or the
`*.vercel.app` URL) to the registry's `GANTRY_DASHBOARD_ORIGINS`. Browsers call the registry directly with the
signed-in token, and the dashboard's Content Security Policy allows connections to that one URL only, so the
registry only has to be reachable from users' browsers, not from Vercel. `GANTRY_API_URL` takes precedence over
the cloud variables below.

### Gantry Cloud (the hosted dashboard)

| Variable | Value |
| --- | --- |
| `GANTRY_CLOUD_URL` | Gantry Cloud (`https://cloud.gantry.dev`) |
| `GANTRY_CLOUD_PRIMARY_HOST` | The hosted dashboard's host (`app.gantry.dev`), which serves the Gantry-run registry |
| `GANTRY_CLOUD_TENANT_DOMAIN` | The domain under which linked self-hosted servers get dashboards (`gantry.dev` serves `acme.gantry.dev`) |
| `GANTRY_SERVER_IMAGE` | Optional: the image the Self-host area's `docker run` command names (default `ghcr.io/willothy/gantry`; set a pinned tag if you like) |

Gantry Cloud must agree: its `GANTRY_CLOUD_PRIMARY_HOST` and `GANTRY_CLOUD_TENANT_DOMAIN` are the same values.

### Domains

- Self-hosted: one domain (`dashboard.example.com`) on the project.
- Gantry Cloud: the primary host (`app.gantry.dev`) and a wildcard for tenants (`*.gantry.dev`), both on this
  project. Vercel issues wildcard certificates only for domains that use Vercel's nameservers, so delegate the
  tenant domain to Vercel (`ns1.vercel-dns.com`, `ns2.vercel-dns.com`), or use a subdomain such as
  `dash.gantry.dev` delegated on its own, with `GANTRY_CLOUD_TENANT_DOMAIN=dash.gantry.dev`. Unknown tenant
  hosts get the dashboard's 404 page.

## Gantry Cloud's own deployment

The hosted dashboard runs on the Vercel project `gantry-dashboard` (scope `willothy`), connected to the GitHub
repository with the settings above, `GANTRY_CLOUD_URL=https://auth.gantry.willothy.dev`, and
`GANTRY_CLOUD_PRIMARY_HOST=console.gantry.willothy.dev`, on the domain `console.gantry.willothy.dev` (a DNS-only CNAME in
Cloudflare). No tenant domain is set yet, so linked self-hosted servers get no `<slug>.` dashboards. Pushes to `main`
deploy to production. `GET /readyz` answers 200 once the cloud's `/v1/primary` lookup succeeds. Operations are in
[docs/operations/cloud-production.md](../../docs/operations/cloud-production.md).

## The homepage

The public homepage (`site/`, [gantry.willothy.dev](https://gantry.willothy.dev)) is a separate, fully static Vercel
project, `gantry-site`, with Root Directory `site` and the Astro preset; [site/vercel.json](../../site/vercel.json)
holds its settings and headers, and it needs no environment variables. See [site/README.md](../../site/README.md).
