import { existsSync, readFileSync } from 'node:fs'
import { expect, test } from '@playwright/test'
import { signIn } from './support'

const state = process.env.GANTRY_DEV_SAML_DIR ?? new URL('../.gantry-saml/', import.meta.url).pathname
const read = (name: string) => readFileSync(`${state}/${name}`, 'utf8').trim()
const shots = process.env.SAML_SCREENSHOTS

test.describe.configure({ mode: 'serial' })

test.beforeAll(async () => {
  await expect.poll(() => existsSync(`${state}/ready`), { timeout: 180_000 }).toBe(true)
})

test('an administrator connects Keycloak over SAML and tests it', async ({ page }) => {
  await signIn(page, read('bootstrap-token'))
  await page.goto('/acme/sso')
  await page.getByRole('radio', { name: 'SAML 2.0' }).or(page.getByRole('button', { name: 'SAML 2.0' })).click()
  // The values to give the IdP, ready to copy.
  await expect(page.getByText('http://localhost:5248/auth/acme/saml/acs')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Copy acs url' })).toBeVisible()
  await page.getByPlaceholder('https://idp.example.com/saml/metadata').fill(read('idp-metadata-url'))
  await page.getByLabel('Groups attribute').fill('groups')
  await page.getByLabel('Allowed email domains').fill('acme.test')
  await page.getByRole('button', { name: 'Enable single sign-on' }).click()
  await expect(page.getByText('Enabled single sign-on')).toBeVisible()
  await expect(page.getByText('http://localhost:8481/realms/acme', { exact: true })).toBeVisible()
  await expect(page.getByText(/Signing certificates \(1\)/)).toBeVisible()
  if (shots) await page.screenshot({ path: `${shots}/sso-saml.png`, fullPage: true })

  // A test sign-in goes to Keycloak and back, showing what Gantry would sign ada in as.
  await page.getByRole('button', { name: 'Test connection' }).click()
  await page.getByLabel('Username or email').fill('ada')
  await page.getByLabel('Password', { exact: true }).fill('password')
  await page.getByRole('button', { name: 'Sign In' }).click()
  await expect(page).toHaveURL(/\/acme\/sso\?sso_test=ok/)
  await expect(page.getByText('Test sign-in succeeded')).toBeVisible()
  await expect(page.getByText('ada@acme.test')).toBeVisible()
  await expect(page.getByText('engineering')).toBeVisible()
  if (shots) await page.screenshot({ path: `${shots}/sso-test.png`, fullPage: true })

  // Enforcement waits for a verified domain.
  await expect(page.getByRole('button', { name: 'Require SSO' })).toBeDisabled()
  await expect(page.getByText('Verify a domain first.')).toBeVisible()
  await page.getByLabel('Add a domain').fill('acme.test')
  await page.getByRole('button', { name: 'Add domain' }).click()
  await expect(page.getByText('_gantry-verification.acme.test')).toBeVisible()
  await expect(page.getByText('Pending')).toBeVisible()
  if (shots) await page.screenshot({ path: `${shots}/sso-domains.png`, fullPage: true })
})

test('ada signs in through Keycloak', async ({ page }) => {
  await page.goto('/sign-in?org=acme')
  await page.getByRole('button', { name: /single sign-on|SSO/i }).first().click()
  await page.getByLabel('Username or email').fill('ada')
  await page.getByLabel('Password', { exact: true }).fill('password')
  await page.getByRole('button', { name: 'Sign In' }).click()
  await expect(page).toHaveURL(/\/acme$/, { timeout: 30_000 })
  // The account menu names her and how she signed in; she joined as a member.
  await expect(page.getByRole('button', { name: 'Account' })).toContainText('Ada')
  await expect(page.getByRole('button', { name: 'Account' })).toContainText('Single sign-on')
  await expect(page.getByRole('button', { name: 'acme Member' })).toBeVisible()
})
