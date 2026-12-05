import { defineConfig, devices } from '@playwright/test'

/**
 * Company single sign-on on the hosted dashboard, against scripts/dev-company-sso.sh: Gantry Cloud and a hosted server
 * (scripts/dev-cloud.sh), Keycloak as the company's SAML IdP, and a DNS server for domain verification. Run with
 * `pnpm exec playwright test -c playwright.company-sso.config.ts` after `cargo build -p gantry-server -p gantry-cloud`.
 * Ports come from the environment, as e2e/support.ts reads them.
 */
const env = {
  GANTRY_DEV_CLOUD_PG_PORT: process.env.GANTRY_DEV_CLOUD_PG_PORT ?? '5242',
  GANTRY_DEV_CLOUD_PORT: process.env.GANTRY_DEV_CLOUD_PORT ?? '5243',
  GANTRY_DEV_HOSTED_PORT: process.env.GANTRY_DEV_HOSTED_PORT ?? '5244',
  GANTRY_DEV_LINKED_PORT: process.env.GANTRY_DEV_LINKED_PORT ?? '5245',
  GANTRY_DEV_DNS_PORT: process.env.GANTRY_DEV_DNS_PORT ?? '5246',
  DASHBOARD_CLOUD_PORT: process.env.DASHBOARD_CLOUD_PORT ?? '5247',
}
Object.assign(process.env, env)

export default defineConfig({
  testDir: 'e2e',
  testMatch: /cloud-company-sso\.spec\.ts/,
  timeout: 120_000,
  retries: 0,
  reporter: [['list']],
  use: { ...devices['Desktop Chrome'], baseURL: `http://localhost:${env.DASHBOARD_CLOUD_PORT}`, trace: 'retain-on-failure' },
  webServer: [
    {
      command: 'scripts/dev-company-sso.sh',
      env,
      url: `http://localhost:${env.GANTRY_DEV_CLOUD_PORT}/healthz`,
      reuseExistingServer: false,
      timeout: 180_000,
      gracefulShutdown: { signal: 'SIGTERM', timeout: 15_000 },
    },
    {
      command: 'pnpm dev --bypass-lock',
      env: {
        PORT: env.DASHBOARD_CLOUD_PORT,
        GANTRY_CLOUD_URL: `http://localhost:${env.GANTRY_DEV_CLOUD_PORT}`,
        GANTRY_CLOUD_PRIMARY_HOST: 'localhost',
        GANTRY_CLOUD_TENANT_DOMAIN: 'gantry.localhost',
      },
      url: `http://localhost:${env.DASHBOARD_CLOUD_PORT}/favicon.svg`,
      reuseExistingServer: false,
      timeout: 120_000,
    },
  ],
})
