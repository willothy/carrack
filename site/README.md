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
Features that are not on `main` yet carry an "In review" or "Planned" badge; update them when they land. The
snippets use the hosted registry, `registry.gantry.willothy.dev`, and the self-host snippet builds the image from
source until the first release publishes `ghcr.io/willothy/gantry`.

## Deploy

The Vercel project `gantry-site` (team `willothy`) has Root Directory `site` and is connected to
`willothy/gantry`, so every push to `main` that changes `site/` deploys to production, and pull requests get
previews ([vercel.json](vercel.json) skips builds that do not touch `site/`). `gantry.willothy.dev` is a CNAME
to Vercel in the `willothy.dev` Cloudflare zone, DNS only (not proxied), so Vercel issues the certificate.

To deploy by hand from a checkout: `cd site && vercel deploy --prod` (after `vercel link --project gantry-site`).
