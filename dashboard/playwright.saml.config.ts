import { defineConfig, devices } from '@playwright/test'

/**
 * The SAML screens against a fresh Gantry and Keycloak from scripts/dev-saml.sh: an administrator signs in over the
 * org's OpenID Connect, moves it to SAML by Keycloak's metadata URL, tests the connection, and ada signs in over SAML.
 * Run with `pnpm exec playwright test -c playwright.saml.config.ts` after `cargo build -p gantry-server`.
 */
const port = process.env.DASHBOARD_SAML_PORT ?? '5249'
const gantryPort = process.env.GANTRY_DEV_SAML_PORT ?? '5248'

export default defineConfig({
  testDir: 'e2e',
  testMatch: /saml\.spec\.ts/,
  timeout: 120_000,
  retries: 0,
  reporter: [['list']],
  use: { ...devices['Desktop Chrome'], baseURL: `http://localhost:${port}`, trace: 'retain-on-failure' },
  webServer: [
    {
      command: 'scripts/dev-saml.sh',
      env: { GANTRY_DEV_SAML_PORT: gantryPort, GANTRY_DEV_SAML_DASHBOARD: `http://localhost:${port}` },
      url: `http://localhost:${gantryPort}/healthz`,
      reuseExistingServer: false,
      timeout: 180_000,
      gracefulShutdown: { signal: 'SIGTERM', timeout: 10_000 },
    },
    {
      command: 'pnpm dev --bypass-lock',
      env: { PORT: port, GANTRY_API_URL: `http://localhost:${gantryPort}` },
      url: `http://localhost:${port}/sign-in`,
      reuseExistingServer: false,
      timeout: 120_000,
    },
  ],
})
