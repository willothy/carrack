import { defineConfig, devices } from '@playwright/test'

// Tests the built site through `astro preview` on SITE_PORT (default 5301), or PLAYWRIGHT_BASE_URL when set
// (for example https://gantry.willothy.dev after a deploy).
const port = process.env.SITE_PORT ?? '5301'
const baseURL = process.env.PLAYWRIGHT_BASE_URL ?? `http://localhost:${port}`

export default defineConfig({
  testDir: 'e2e',
  timeout: 30_000,
  retries: 0,
  reporter: [['list']],
  use: { baseURL, trace: 'retain-on-failure' },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'] } },
    { name: 'mobile', use: { ...devices['Pixel 7'] } },
  ],
  webServer: process.env.PLAYWRIGHT_BASE_URL
    ? undefined
    : { command: `pnpm build && pnpm exec astro preview --port ${port}`, url: baseURL, reuseExistingServer: true, timeout: 120_000 },
})
