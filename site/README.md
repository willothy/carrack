# Gantry homepage

The public homepage at [gantry.willothy.dev](https://gantry.willothy.dev): a static [Astro](https://astro.build) site
with Tailwind and the dashboard's theme, so the homepage and the console look like one product. It ships no
framework JavaScript; the only scripts are the theme toggle and the copy buttons.

```sh
cd site
pnpm install
pnpm dev                 # http://localhost:5301
pnpm build               # static files in dist/
pnpm check               # astro check, and the theme still matches the dashboard's
pnpm test                # Playwright smoke tests (desktop and mobile) against astro preview on SITE_PORT (5301)
PLAYWRIGHT_BASE_URL=https://gantry.willothy.dev pnpm test   # the same tests against production
SCREENSHOTS_DIR=/tmp/shots pnpm test e2e/screenshots.spec.ts  # full-page screenshots, light and dark
pnpm og                  # re-render public/og.png, apple-touch-icon.png, and favicon.ico
```

## Theme

[src/styles/theme.css](src/styles/theme.css) is a copy of the theme block in
[dashboard/src/styles.css](../dashboard/src/styles.css) (the shadcn variables, light and dark, and the Tailwind
`@theme` mapping). `pnpm check` fails when the two differ, so change the dashboard's theme and copy it here. The
button and badge classes in [src/components/ui](src/components/ui) are the dashboard's shadcn components as plain
classes. Light or dark follows the system until someone picks one with the toggle, stored under the same
`gantry.theme` key the console uses.

## Content

Every claim on the page comes from the repository: the README, [docs/](../docs), and [deploy/](../deploy).
Features that are not on `main` yet carry a "Coming soon" badge, and nothing else carries a status label; remove the badge when the feature merges. The
snippets use the hosted registry, `registry.gantry.willothy.dev`, and the self-host snippet builds the image from
source until the first release publishes `ghcr.io/willothy/gantry`.

## Deploy

The Vercel project `gantry-site` (team `willothy`) has Root Directory `site` and the Astro preset; it needs no
environment variables. `gantry.willothy.dev` is a CNAME to Vercel (`5427ffe013d54420.vercel-dns-016.com`) in the
`willothy.dev` Cloudflare zone, DNS only (not proxied), so Vercel issues the certificate.

The project is not connected to the repository yet: a connected project builds every branch, and branches without
`site/` fail with "Root Directory does not exist" and post a failing status on their commits. Until every open
branch has `site/`, deploy from a clean checkout of `main`:

```sh
git clone --depth 1 https://github.com/willothy/gantry /tmp/gantry-site && cd /tmp/gantry-site
vercel link --project gantry-site --scope willothy --yes
vercel deploy --prod --scope willothy
```

Once it is safe to connect, `vercel api "/v9/projects/gantry-site/link?teamId=<team id>" -X POST -f type=github -f repo=willothy/gantry`
makes pushes to `main` deploy to production; [vercel.json](vercel.json) then skips builds that do not touch `site/`.
