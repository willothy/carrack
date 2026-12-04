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
  await page.getByRole('radio', { name: 'Never' }).click()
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
  await page.getByLabel('Action').selectOption('version.yank')
  await expect(page.getByRole('cell', { name: 'acme/crates/acme-core@0.1.0', exact: true })).toBeVisible()

  await page.getByRole('button', { name: 'Sign out' }).click()
  await expect(page).toHaveURL(/\/sign-in\?org=acme/)
  await page.goto('/acme/tokens')
  await expect(page).toHaveURL(/\/sign-in/)
})
