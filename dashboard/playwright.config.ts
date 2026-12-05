import { defineConfig, devices } from '@playwright/test'

/**
 * Two dashboards under test:
 * - self-hosted (GANTRY_API_URL) against a seeded Gantry from scripts/dev-gantry.sh, on DASHBOARD_PORT;
 * - Gantry Cloud against scripts/dev-cloud.sh (gantry-cloud, a hosted server, and a linked one), on
 *   DASHBOARD_CLOUD_PORT, reached as localhost (the primary host) and <slug>.gantry.localhost (linked servers).
 * Servers already listening are reused, except dev-cloud.sh, which starts fresh so every run sees the same seed.
 * Set PLAYWRIGHT_BASE_URL to test an already running self-hosted dashboard.
 */
const port = process.env.DASHBOARD_PORT ?? '3480'
const cloudPort = process.env.DASHBOARD_CLOUD_PORT ?? '3481'
const gantryPort = process.env.GANTRY_DEV_PORT ?? '5480'
const cloudApiPort = process.env.GANTRY_DEV_CLOUD_PORT ?? '5581'
const baseURL = process.env.PLAYWRIGHT_BASE_URL ?? `http://localhost:${port}`
const adaState = `${process.env.GANTRY_DEV_CLOUD_DIR ?? new URL('.gantry-cloud', import.meta.url).pathname}/ada-browser.json`
const chrome = devices['Desktop Chrome']

export default defineConfig({
  testDir: 'e2e',
  timeout: 60_000,
  retries: 0,
  reporter: [['list']],
  use: { trace: 'retain-on-failure' },
  projects: [
    // e2e/saml.spec.ts runs under playwright.saml.config.ts, against Keycloak.
    { name: 'self-hosted', testIgnore: /cloud|saml/, use: { ...chrome, baseURL } },
    { name: 'cloud-setup', testMatch: /cloud\.setup\.ts/, use: chrome },
    // The cloud screenshots need the seed untouched, so they run before the cloud tests change it.
    { name: 'cloud-screenshots', testMatch: /cloud-screenshots\.spec\.ts/, dependencies: ['cloud-setup'], use: { ...chrome, storageState: adaState } },
    { name: 'cloud', testMatch: /cloud\.spec\.ts/, dependencies: ['cloud-screenshots'], use: { ...chrome, storageState: adaState } },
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
    {
      command: 'scripts/dev-cloud.sh',
      url: `http://localhost:${cloudApiPort}/healthz`,
      reuseExistingServer: false,
      timeout: 120_000,
      // SIGTERM lets the script stop its servers and remove its Postgres container.
      gracefulShutdown: { signal: 'SIGTERM', timeout: 10_000 },
    },
    {
      // Vite allows one dev server per project unless told otherwise.
      command: 'pnpm dev --bypass-lock',
      env: {
        PORT: cloudPort,
        GANTRY_CLOUD_URL: `http://localhost:${cloudApiPort}`,
        GANTRY_CLOUD_PRIMARY_HOST: 'localhost',
        GANTRY_CLOUD_TENANT_DOMAIN: 'gantry.localhost',
      },
      url: `http://localhost:${cloudPort}/favicon.svg`,
      reuseExistingServer: true,
      timeout: 120_000,
    },
  ],
})
