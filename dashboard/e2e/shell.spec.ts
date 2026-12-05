import { expect, type Page, test } from '@playwright/test'
import { seeded, signIn } from './support'

/**
 * One shell everywhere (self-hosted): the org switcher, account menu, and search sit in the same place on the org
 * list, an org's pages, account settings, and the instance pages.
 */

test.beforeAll(seeded)

async function frame(page: Page) {
  const box = async (name: string) => (await page.getByRole('button', { name, exact: true }).boundingBox())!
  return { switcher: await box('Switch organization'), account: await box('Account'), search: (await page.getByRole('button', { name: /^Search/ }).boundingBox())! }
}

test('the org switcher, account menu, and search stay put across the org list, an org, account settings, and instance pages', async ({ page }) => {
  await signIn(page)
  await expect(page.getByRole('heading', { name: 'Registries' })).toBeVisible()
  const inOrg = await frame(page)

  await page.getByRole('button', { name: 'Switch organization' }).click()
  const menu = page.getByRole('menu')
  await expect(menu.getByRole('menuitem', { name: /ACME|acme/ })).toBeVisible()
  await expect(menu.getByRole('menuitem', { name: 'All organizations' })).toBeVisible()
  await menu.getByRole('menuitem', { name: 'All organizations' }).click()
  await expect(page).toHaveURL(/\/orgs\?all=/)
  await expect(page.getByRole('heading', { name: 'Choose an organization' })).toBeVisible()
  expect(await frame(page)).toEqual(inOrg)

  await page.getByRole('button', { name: 'Account' }).click()
  await page.getByRole('menuitem', { name: 'Account settings' }).click()
  await expect(page.getByRole('heading', { name: 'Profile' })).toBeVisible()
  expect(await frame(page)).toEqual(inOrg)

  await page.getByRole('link', { name: 'Administrators' }).click()
  await expect(page.getByRole('heading', { name: 'Instance administrators' })).toBeVisible()
  expect(await frame(page)).toEqual(inOrg)

  // Back into the org from the switcher.
  await page.getByRole('button', { name: 'Switch organization' }).click()
  await page.getByRole('menu').getByRole('menuitem', { name: /ACME|acme/ }).click()
  await expect(page).toHaveURL(/\/acme$/)
  expect(await frame(page)).toEqual(inOrg)
})

test('org admins reach Security, which gathers single sign-on and explains two-factor authentication', async ({ page }) => {
  await signIn(page)
  await page.getByRole('link', { name: 'Security' }).click()
  await expect(page.getByRole('heading', { name: 'Security', exact: true })).toBeVisible()
  await expect(page.getByText('Connected')).toBeVisible()
  await expect(page.getByText(/identity provider decides whether to ask for a second factor/)).toBeVisible()
  await page.getByRole('link', { name: /Single sign-on/ }).click()
  await expect(page).toHaveURL(/\/acme\/sso$/)
  await expect(page.getByRole('link', { name: 'Security' })).toHaveAttribute('data-active')
})
