import { expect, test } from '@playwright/test'
import { carrack } from './support'

/** Full self-host (CARRACK_API_URL) keeps the org-first sign-in and never touches Carrack Cloud. */

test('asks for the org first and offers no cloud sign-in', async ({ page }) => {
  await page.goto('/sign-in')
  await expect(page.getByLabel('Organization')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Sign in with Carrack Cloud' })).toHaveCount(0)
})

test('has no org picker or Self-host area', async ({ page }) => {
  await page.goto('/orgs')
  await expect(page).toHaveURL(/\/sign-in$/)
  await page.goto('/self-host')
  await expect(page.getByRole('heading', { name: 'Self-hosting is set up from Carrack Cloud' })).toBeVisible()
})

test('the CSP allows only this origin and the Carrack server', async ({ request }) => {
  const response = await request.get('/sign-in', { headers: { accept: 'text/html' } })
  const csp = response.headers()['content-security-policy']
  test.skip(!csp, 'no CSP outside production builds')
  expect(csp!.split('; ')).toContain(`connect-src 'self' ${new URL(carrack).origin}`)
})
