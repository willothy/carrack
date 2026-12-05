import { expect, test } from '@playwright/test'
import { carrack, instanceToken, seeded, signIn } from './support'

test.beforeAll(seeded)

test('deletes a registry from its settings after typing its name, and a new one with the same name gets none of its access', async ({ page, request }) => {
  const auth = { authorization: `Bearer ${instanceToken()}` }
  const slug = `doomed-${Date.now()}`
  const registry = { slug, format: 'npm', visibility: 'private' }
  expect((await request.post(`${carrack}/api/v1/orgs/acme/registries`, { headers: auth, data: registry })).status()).toBe(201)
  const minted = await request.post(`${carrack}/api/v1/orgs/acme/tokens`, {
    headers: auth,
    data: { name: `${slug}-reader`, grants: [{ registries: slug, actions: ['read'] }], user_bound: false },
  })
  expect(minted.status()).toBe(201)
  const { secret } = (await minted.json()) as { secret: string }
  const reads = async () => (await request.get(`${carrack}/api/v1/orgs/acme/registries/${slug}`, { headers: { authorization: `Bearer ${secret}` } })).status()
  expect(await reads()).toBe(200)

  await signIn(page)
  await page.goto(`/acme/registries/${slug}?tab=settings`)
  await expect(page.getByText('Danger zone')).toBeVisible()
  await page.getByRole('button', { name: 'Delete registry' }).click()
  const dialog = page.getByRole('alertdialog')
  await expect(dialog.getByRole('heading', { name: `Delete ${slug}?` })).toBeVisible()
  await expect(dialog).toContainText('every package, version, and tag in the registry')
  await expect(dialog).toContainText('pull-through cache entries')
  const confirm = dialog.getByRole('button', { name: 'Delete registry' })
  await expect(confirm).toBeDisabled()
  const name = dialog.getByLabel(`Type ${slug} to confirm`)
  await name.fill(slug.slice(0, -1))
  await expect(confirm).toBeDisabled()
  await name.fill(slug)
  await expect(confirm).toBeEnabled()
  await confirm.click()

  await expect(page).toHaveURL(/\/acme\/?$/)
  await expect(page.getByText(`Deleted ${slug}`)).toBeVisible()
  await expect(page.getByRole('link', { name: 'containers' }).first()).toBeVisible()
  await expect(page.getByRole('link', { name: slug })).toHaveCount(0)
  expect((await request.get(`${carrack}/api/v1/orgs/acme/registries/${slug}`, { headers: auth })).status()).toBe(404)

  // The token named only this registry, so it was revoked and does not come back with a new registry of the same name.
  expect((await request.post(`${carrack}/api/v1/orgs/acme/registries`, { headers: auth, data: registry })).status()).toBe(201)
  expect(await reads()).toBe(401)
  await request.delete(`${carrack}/api/v1/orgs/acme/registries/${slug}`, { headers: auth })
})
