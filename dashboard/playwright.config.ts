import { defineConfig, devices } from '@playwright/test'

/**
 * Two dashboards under test:
 * - self-hosted (GANTRY_API_URL) against a seeded Gantry from scripts/dev-gantry.sh, on DASHBOARD_PORT;
 * - cloud mode against the stand-ins in e2e/stand-in.ts, on DASHBOARD_CLOUD_PORT, reached as app.localhost (the
 *   hosted dashboard) and <slug>.gantry.localhost (linked servers).
 * Servers already listening are reused, except the stand-ins, which start fresh so every run sees the same seed. Set
 * PLAYWRIGHT_BASE_URL to test an already running self-hosted dashboard, and GANTRY_CLOUD_URL to test against a real
 * Gantry Cloud instead of the stand-ins.
 */
const port = process.env.DASHBOARD_PORT ?? '3480'
const cloudPort = process.env.DASHBOARD_CLOUD_PORT ?? '3481'
const gantryPort = process.env.GANTRY_DEV_PORT ?? '5480'
const standIn = {
  STANDIN_CLOUD_PORT: process.env.STANDIN_CLOUD_PORT ?? '5581',
  STANDIN_HOSTED_PORT: process.env.STANDIN_HOSTED_PORT ?? '5582',
  STANDIN_TENANT_PORT: process.env.STANDIN_TENANT_PORT ?? '5583',
}
const baseURL = process.env.PLAYWRIGHT_BASE_URL ?? `http://localhost:${port}`
const cloud = process.env.GANTRY_CLOUD_URL ?? `http://localhost:${standIn.STANDIN_CLOUD_PORT}`

export default defineConfig({
  testDir: 'e2e',
  timeout: 60_000,
  retries: 0,
  reporter: [['list']],
  use: { trace: 'retain-on-failure' },
  projects: [
    { name: 'self-hosted', testIgnore: /cloud/, use: { ...devices['Desktop Chrome'], baseURL } },
    // The cloud screenshots need the stand-in's seed untouched, so they run before the cloud tests change it.
    { name: 'cloud-screenshots', testMatch: /cloud-screenshots\.spec\.ts/, use: { ...devices['Desktop Chrome'] } },
    { name: 'cloud', testMatch: /cloud\.spec\.ts/, dependencies: ['cloud-screenshots'], use: { ...devices['Desktop Chrome'] } },
  ],
  webServer: [
    ...(process.env.PLAYWRIGHT_BASE_URL
      ? []
      : [
          { command: 'scripts/dev-gantry.sh', url: `http://localhost:${gantryPort}/healthz`, reuseExistingServer: true, timeout: 120_000 },
          {
            command: 'pnpm dev',
            env: { PORT: port, GANTRY_API_URL: `http://localhost:${gantryPort}` },
            url: `${baseURL}/sign-in`,
            reuseExistingServer: true,
            timeout: 120_000,
          },
        ]),
    ...(process.env.GANTRY_CLOUD_URL
      ? []
      : [{ command: 'node e2e/stand-in.ts', env: standIn, url: `${cloud}/healthz`, reuseExistingServer: false, timeout: 30_000 }]),
    {
      // Vite allows one dev server per project unless told otherwise.
      command: 'pnpm dev --bypass-lock',
      env: { PORT: cloudPort, GANTRY_CLOUD_URL: cloud, GANTRY_CLOUD_PRIMARY_HOST: 'app.localhost', GANTRY_CLOUD_TENANT_DOMAIN: 'gantry.localhost' },
      url: `http://localhost:${cloudPort}/favicon.svg`,
      reuseExistingServer: true,
      timeout: 120_000,
    },
  ],
})
