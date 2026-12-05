import { expect, test } from '@playwright/test'
import { seeded, signIn } from './support'

/** Account settings on a self-hosted server: what the org's SSO says, sessions, and tokens. */

test.beforeAll(seeded)

test('shows the profile from single sign-on and leaves two-factor authentication to the IdP', async ({ page }) => {
  await signIn(page)
  await page.goto('/account')
  await expect(page.getByRole('heading', { name: 'Profile' })).toBeVisible()
  await expect(page.getByText('ada@example.com').first()).toBeVisible()
  await expect(page.getByRole('link', { name: 'ACME' })).toBeVisible()
  await page.getByRole('link', { name: 'Sign-in & security' }).click()
  await expect(page.getByText('Your organization’s identity provider manages how you sign in')).toBeVisible()
  await expect(page.getByText('Two-factor authentication', { exact: true })).toHaveCount(0)
})

test('lists sessions and signs another one out', async ({ page, browser }) => {
  // lin signs her other sessions out; tests running alongside use ada and grace.
  await signIn(page, 'lin@example.com')
  const other = await browser.newPage()
  await signIn(other, 'lin@example.com')
  await page.goto('/account/sessions')
  const sessions = page.getByRole('list', { name: 'Server sessions' }).getByRole('listitem')
  await expect(sessions.first()).toBeVisible()
  const count = await sessions.count()
  expect(count).toBeGreaterThanOrEqual(2)
  await expect(sessions.filter({ hasText: 'This browser' })).toHaveCount(1)

  await page.getByRole('button', { name: 'Sign out others' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Sign out others' }).click()
  await expect(page.getByText(/Signed out \d+ other sessions?/)).toBeVisible()
  await expect(sessions).toHaveCount(1)
  await other.goto('/acme/tokens')
  await expect(other).toHaveURL(/\/sign-in/)
  await other.close()
})

test('lists the person’s own API tokens across orgs', async ({ page }) => {
  await signIn(page)
  await page.goto('/acme/tokens')
  await page.getByRole('button', { name: 'New token' }).click()
  const name = `mine-${Date.now()}`
  await page.getByLabel('Name', { exact: true }).fill(name)
  await page.getByLabel('Registries').fill('js')
  await page.getByRole('button', { name: 'Never' }).click()
  await page.getByRole('button', { name: 'Create token' }).click()
  await page.getByRole('button', { name: 'Done' }).click()
  await page.goto('/account/tokens')
  await expect(page.getByRole('cell', { name, exact: true })).toBeVisible()
  await expect(page.getByRole('cell', { name: 'seed', exact: true })).toHaveCount(0)
})
