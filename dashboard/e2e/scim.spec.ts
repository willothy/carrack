import { expect, test } from '@playwright/test'
import { gantry, instanceToken, seeded, signIn, unique } from './support'

/** SCIM settings, and suspending, reactivating, and removing a member a SCIM client provisioned. */

test.beforeAll(async () => {
  await seeded()
})

test('provisioning: token, sync activity, and the member lifecycle', async ({ page, request }) => {
  await signIn(page, instanceToken())
  await page.goto('/acme/scim')
  await expect(page.getByRole('heading', { name: 'Provisioning' })).toBeVisible()
  await expect(page.getByTestId('scim-endpoint')).toHaveValue(`${gantry}/scim/v2/acme`)

  const rotate = page.getByRole('button', { name: /^(Create|Rotate) token$/ })
  if ((await rotate.textContent())?.includes('Rotate')) {
    await rotate.click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Rotate token' }).click()
  } else {
    await rotate.click()
  }
  const secretInput = page.getByTestId('scim-secret')
  await expect(secretInput).toHaveValue(/^gty_/)
  const secret = await secretInput.inputValue()
  await page.screenshot({ path: 'test-results/scim-token.png' })
  await page.getByRole('button', { name: 'Done' }).click()
  await expect(page.getByText('Enabled', { exact: true })).toBeVisible()

  const email = `${unique('scim')}@example.com`
  const created = await request.post(`${gantry}/scim/v2/acme/Users`, {
    headers: { authorization: `Bearer ${secret}`, 'content-type': 'application/scim+json' },
    data: JSON.stringify({ schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'], userName: email, displayName: 'Provisioned Person' }),
  })
  expect(created.status()).toBe(201)
  await page.reload()
  await expect(page.getByTestId('scim-activity')).toContainText('Provisioned a member')
  await expect(page.getByTestId('scim-activity')).toContainText(email)
  await page.screenshot({ path: 'test-results/scim-settings.png', fullPage: true })

  await page.goto('/acme/members')
  const row = page.getByTestId(`member-${email}`)
  await expect(row).toContainText('Pending')
  await expect(row).toContainText('SCIM')

  await row.getByRole('button', { name: `Actions for ${email}` }).click()
  await page.getByRole('menuitem', { name: 'Suspend', exact: true }).click()
  const dialog = page.getByRole('alertdialog')
  await expect(dialog).toContainText('personal access tokens')
  await dialog.getByRole('button', { name: 'Suspend member' }).click()
  await expect(row).toContainText('Suspended')
  await page.screenshot({ path: 'test-results/members-suspended.png', fullPage: true })
  const scimView = await request.get(`${gantry}/scim/v2/acme/Users?filter=userName%20eq%20%22${encodeURIComponent(email)}%22`, {
    headers: { authorization: `Bearer ${secret}` },
  })
  expect((await scimView.json()).Resources[0].active).toBe(false)

  await row.getByRole('button', { name: `Actions for ${email}` }).click()
  await page.getByRole('menuitem', { name: 'Reactivate', exact: true }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Reactivate member' }).click()
  await expect(row).toContainText('Pending')
  await expect(row).not.toContainText('Suspended')

  await row.getByRole('button', { name: `Actions for ${email}` }).click()
  await page.getByRole('menuitem', { name: 'Remove from org' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Remove member' }).click()
  await expect(row).toHaveCount(0)

  await page.goto('/acme/scim')
  await page.getByRole('button', { name: 'Rotate token' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Rotate token' }).click()
  await expect(page.getByTestId('scim-secret')).toHaveValue(/^gty_/)
  await page.getByRole('button', { name: 'Done' }).click()
  const old = await request.get(`${gantry}/scim/v2/acme/Users`, { headers: { authorization: `Bearer ${secret}` } })
  expect(old.status()).toBe(401)
})
