import { defineConfig, devices, type PlaywrightTestConfig } from '@playwright/test'

type WebServer = Extract<NonNullable<PlaywrightTestConfig['webServer']>, unknown[]>[number]

/**
 * Two dashboards under test:
 * - self-hosted (CARRACK_API_URL) against a seeded Carrack from scripts/dev-carrack.sh, on DASHBOARD_PORT;
 * - Carrack Cloud against scripts/dev-cloud.sh (carrack-cloud, a hosted server, and a linked one), on
 *   DASHBOARD_CLOUD_PORT, reached as localhost (the primary host) and <slug>.carrack.localhost (linked servers).
 * Servers already listening are reused, except dev-cloud.sh, which starts fresh so every run sees the same seed.
 * Set PLAYWRIGHT_BASE_URL to test an already running self-hosted dashboard, and CARRACK_E2E=self-hosted or
 * CARRACK_E2E=cloud to start only that side's servers (with --project to match).
 */
const port = process.env.DASHBOARD_PORT ?? '3480'
const cloudPort = process.env.DASHBOARD_CLOUD_PORT ?? '3481'
const carrackPort = process.env.CARRACK_DEV_PORT ?? '5480'
const cloudApiPort = process.env.CARRACK_DEV_CLOUD_PORT ?? '5581'
const baseURL = process.env.PLAYWRIGHT_BASE_URL ?? `http://localhost:${port}`
const adaState = `${process.env.CARRACK_DEV_CLOUD_DIR ?? new URL('.carrack-cloud', import.meta.url).pathname}/ada-browser.json`
const chrome = devices['Desktop Chrome']
const side = process.env.CARRACK_E2E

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
    { name: 'cloud', testMatch: /cloud(-security)?\.spec\.ts/, dependencies: ['cloud-screenshots'], use: { ...chrome, storageState: adaState } },
  ],
  webServer: [
    ...(process.env.PLAYWRIGHT_BASE_URL || side === 'cloud'
      ? []
      : [
          { command: 'scripts/dev-carrack.sh', url: `http://localhost:${carrackPort}/healthz`, reuseExistingServer: true, timeout: 120_000 },
          {
            command: 'pnpm dev',
            env: { PORT: port, CARRACK_API_URL: `http://localhost:${carrackPort}` },
            url: `${baseURL}/sign-in`,
            reuseExistingServer: true,
            timeout: 120_000,
          },
        ]),
    ...(side === 'self-hosted' ? [] : cloudServers()),
  ],
})

function cloudServers(): WebServer[] {
  return [
    {
      command: 'scripts/dev-cloud.sh',
      url: `http://localhost:${cloudApiPort}/healthz`,
      reuseExistingServer: false,
      timeout: 120_000,
      // SIGTERM lets the script stop its servers and remove its Postgres container.
      gracefulShutdown: { signal: 'SIGTERM' as const, timeout: 10_000 },
    },
    {
      // Vite allows one dev server per project unless told otherwise.
      command: 'pnpm dev --bypass-lock',
      env: {
        PORT: cloudPort,
        CARRACK_CLOUD_URL: `http://localhost:${cloudApiPort}`,
        CARRACK_CLOUD_PRIMARY_HOST: 'localhost',
        CARRACK_CLOUD_TENANT_DOMAIN: 'carrack.localhost',
      },
      url: `http://localhost:${cloudPort}/favicon.svg`,
      reuseExistingServer: true,
      timeout: 120_000,
    },
  ]
}
