import { defineConfig, devices } from '@playwright/test'

/**
 * Boots a seeded Gantry (scripts/dev-gantry.sh) and the dev server, then walks the main screens. Set
 * PLAYWRIGHT_BASE_URL to test an already running dashboard instead.
 */
const baseURL = process.env.PLAYWRIGHT_BASE_URL ?? 'http://localhost:3480'

export default defineConfig({
  testDir: 'e2e',
  timeout: 60_000,
  retries: 0,
  reporter: [['list']],
  use: { baseURL, trace: 'retain-on-failure' },
  projects: [{ name: 'chromium', use: { ...devices['Desktop Chrome'] } }],
  webServer: process.env.PLAYWRIGHT_BASE_URL
    ? undefined
    : [
        { command: 'scripts/dev-gantry.sh', url: 'http://localhost:5480/healthz', reuseExistingServer: true, timeout: 120_000 },
        {
          command: 'pnpm dev',
          env: { GANTRY_DEV_PROXY: 'http://localhost:5480' },
          url: `${baseURL}/sign-in`,
          reuseExistingServer: true,
          timeout: 120_000,
        },
      ],
})
