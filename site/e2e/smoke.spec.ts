import { expect, test } from '@playwright/test'

test('the homepage renders every section with working calls to action', async ({ page }) => {
  const errors: string[] = []
  page.on('pageerror', (error) => errors.push(error.message))
  page.on('console', (message) => message.type() === 'error' && errors.push(message.text()))

  const response = await page.goto('/')
  expect(response?.status()).toBe(200)
  await expect(page).toHaveTitle(/Gantry/)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('One private registry for containers, npm, and cargo')

  for (const id of ['formats', 'security', 'deploy', 'architecture']) {
    await expect(page.locator(`section#${id} h2`)).toBeVisible()
  }

  const main = page.getByRole('main')
  await expect(main.getByRole('link', { name: 'Sign in' }).first()).toHaveAttribute('href', 'https://console.gantry.willothy.dev')
  await expect(main.getByRole('link', { name: 'Self-host' })).toHaveAttribute('href', /github\.com\/willothy\/gantry\/blob\/main\/deploy\/README\.md$/)
  await expect(page.getByText('Early access').first()).toBeVisible()

  for (const snippet of ['docker login', 'npm config set registry', 'global-credential-providers', 'docker compose up -d']) {
    await expect(page.locator('figure.code', { hasText: snippet }).first()).toBeAttached()
  }

  expect(errors).toEqual([])
})

test('the theme toggle switches modes and remembers the choice', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'light' })
  await page.goto('/')
  const html = page.locator('html')
  await expect(html).not.toHaveClass(/dark/)

  await page.getByRole('button', { name: 'Toggle dark mode' }).click()
  await expect(html).toHaveClass(/dark/)
  expect(await page.evaluate(() => localStorage.getItem('gantry.theme'))).toBe('dark')

  await page.reload()
  await expect(html).toHaveClass(/dark/)
})

test('dark mode follows the system until someone picks', async ({ page }) => {
  await page.emulateMedia({ colorScheme: 'dark' })
  await page.goto('/')
  await expect(page.locator('html')).toHaveClass(/dark/)
})

test('a copy button copies its snippet', async ({ page, context, browserName }, testInfo) => {
  test.skip(testInfo.project.name === 'mobile' || browserName !== 'chromium', 'clipboard permissions are desktop Chromium only')
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.goto('/')
  await page.getByRole('button', { name: 'Copy ~/.cargo/config.toml' }).click()
  expect(await page.evaluate(() => navigator.clipboard.readText())).toContain('[registries.acme]')
})

test('metadata, icons, and the OG image are served', async ({ page, request }) => {
  await page.goto('/')
  await expect(page.locator('meta[property="og:image"]')).toHaveAttribute('content', 'https://gantry.willothy.dev/og.png')
  await expect(page.locator('link[rel="canonical"]')).toHaveAttribute('href', 'https://gantry.willothy.dev/')
  for (const [path, type] of [
    ['/og.png', 'image/png'],
    ['/favicon.svg', 'image/svg+xml'],
    ['/favicon.ico', 'image/'],
    ['/apple-touch-icon.png', 'image/png'],
    ['/robots.txt', 'text/plain'],
    ['/sitemap-index.xml', 'xml'],
  ]) {
    const response = await request.get(path)
    expect(response.status(), path).toBe(200)
    expect(response.headers()['content-type'], path).toContain(type)
  }
})

test('unknown pages get the 404 page', async ({ page }) => {
  const response = await page.goto('/no-such-page')
  expect(response?.status()).toBe(404)
  await expect(page.getByRole('heading', { name: 'Page not found' })).toBeVisible()
})
