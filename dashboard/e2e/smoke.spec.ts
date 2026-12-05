import { existsSync, readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'

const state = process.env.GANTRY_DEV_DIR ?? new URL('../.gantry/', import.meta.url).pathname

test.beforeAll(async () => {
  // dev-gantry.sh answers health checks before it finishes publishing the seed packages.
  await expect.poll(() => existsSync(`${state}/seeded`), { timeout: 300_000 }).toBe(true)
})

test('signs in with a token and walks the main screens', async ({ page }) => {
  const token = readFileSync(`${state}/admin-token`, 'utf8').trim()

  await page.goto('/')
  await expect(page).toHaveURL(/\/sign-in/)
  await page.getByLabel('Organization').fill('acme')
  await page.getByRole('button', { name: 'Continue' }).click()

  const tokenInput = page.getByLabel('Sign in with an API token')
  const signIn = page.getByRole('button', { name: 'Sign in', exact: true })
  // Typing before hydration is lost, so retry until the form reacts.
  await expect(async () => {
    await tokenInput.fill(token)
    await expect(signIn).toBeEnabled({ timeout: 500 })
  }).toPass()
  await signIn.click()

  await expect(page.getByRole('heading', { name: 'Registries' })).toBeVisible()
  for (const registry of ['containers', 'js', 'crates']) await expect(page.getByRole('link', { name: new RegExp(registry) })).toBeVisible()

  await page.getByRole('link', { name: /containers/ }).click()
  await page.getByRole('link', { name: 'api', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Tags' })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'v1.1.0', exact: true })).toBeVisible()
  await expect(page.getByText(/docker pull localhost:\d+\/acme\/containers\/api:latest/)).toBeVisible()

  await page.getByRole('link', { name: 'Registries', exact: true }).first().click()
  await page.getByRole('link', { name: /^js/ }).click()
  await page.getByRole('tab', { name: 'Setup' }).click()
  await expect(page.getByText(/_authToken=\$\{GANTRY_TOKEN\}/).first()).toBeVisible()
  await page.getByRole('tab', { name: 'Packages' }).click()
  await page.getByRole('link', { name: 'gantry-hello' }).click()
  await expect(page.getByRole('heading', { name: 'Dist-tags' })).toBeVisible()
  await expect(page.getByText('Deprecated')).toBeVisible()

  await page.goto('/acme/registries/crates/packages/acme-core')
  await expect(page.getByText('Yanked')).toBeVisible()

  await page.getByRole('link', { name: 'Tokens' }).click()
  await page.getByRole('button', { name: 'New token' }).click()
  const name = `smoke-${Date.now()}`
  await page.getByLabel('Name', { exact: true }).fill(name)
  await page.getByLabel('Registries').fill('js')
  await page.getByRole('button', { name: 'Never' }).click()
  await page.getByRole('button', { name: 'Create token' }).click()
  await expect(page.getByTestId('token-secret')).toHaveValue(/^gty_/)
  await page.getByRole('button', { name: 'Done' }).click()
  const row = page.getByRole('row', { name: new RegExp(name) })
  await expect(row).toContainText('js/*')
  await row.getByRole('button', { name: 'Revoke' }).click()
  await page.getByRole('button', { name: 'Revoke token' }).click()
  await expect(row).toBeHidden()

  await page.getByRole('link', { name: 'Audit log' }).click()
  await expect(page.getByText(/Chain verified · \d+ events/)).toBeVisible()
  await expect(page.getByRole('cell', { name: 'token.revoke', exact: true }).first()).toBeVisible()
  await page.getByLabel('Action').click()
  await page.getByRole('option', { name: 'version.yank' }).click()
  await expect(page.getByRole('cell', { name: 'acme/crates/acme-core@0.1.0', exact: true })).toBeVisible()

  await page.getByRole('button', { name: 'Account' }).click()
  await page.getByRole('menuitem', { name: 'Sign out' }).click()
  await expect(page).toHaveURL(/\/sign-in\?org=acme/)
  await page.goto('/acme/tokens')
  await expect(page).toHaveURL(/\/sign-in/)
})

test('signs in with single sign-on through Dex and stays in the org that issued the session', async ({ page }) => {
  await page.goto('/sign-in?org=acme')
  const sso = page.getByRole('button', { name: 'Continue with single sign-on' })
  await expect(async () => {
    await sso.click({ timeout: 1000 })
    await expect(page).toHaveURL(/\/dex\//, { timeout: 2000 })
  }).toPass()
  await page.locator('input[name=login]').fill('grace@example.com')
  await page.locator('input[name=password]').fill('password')
  await page.locator('button[type=submit]').click()

  await expect(page).toHaveURL(/\/acme$/)
  await expect(page.getByRole('heading', { name: 'Registries' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Account' })).toContainText('Single sign-on')

  await page.getByRole('link', { name: 'Members' }).click()
  await expect(page.getByRole('cell', { name: /grace@example\.com/ })).toBeVisible()

  await page.goto('/globex')
  await expect(page).toHaveURL(/\/sign-in\?org=globex/)
})

test('readyz answers once the target resolves', async ({ request }) => {
  const response = await request.get('/readyz')
  expect(response.status()).toBe(200)
  expect(await response.json()).toEqual({ status: 'ready', mode: 'self-hosted' })
})
