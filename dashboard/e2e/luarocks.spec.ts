import { expect, test } from '@playwright/test'
import { carrack, instanceToken, seeded, signIn } from './support'

test.beforeAll(seeded)

test('creates a LuaRocks registry, shows its client setup, and lists a rock with its files', async ({ page, request }) => {
  const auth = { authorization: `Bearer ${instanceToken()}` }
  const slug = `rocks-${Date.now()}`
  await signIn(page)

  await page.getByRole('button', { name: 'New registry' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Name').fill(slug)
  await dialog.getByRole('group', { name: 'Format' }).getByText('LuaRocks').click()
  await dialog.getByRole('button', { name: 'Create registry' }).click()
  await expect(page).toHaveURL(new RegExp(`/acme/registries/${slug}`))
  await expect(page.getByText(`luarocks upload --server=${carrack}/luarocks/acme/${slug}`)).toBeVisible()
  await expect(page.getByText(`token:\${CARRACK_TOKEN}@`)).toBeVisible()
  await expect(page.getByText('rocks_servers = {')).toBeVisible()

  const rockspec = [
    'package = "Demo-Rock"',
    'version = "1.0-1"',
    'source = { url = "https://example.com/demo-rock-1.0.tar.gz" }',
    'description = { summary = "A rock for the dashboard test", license = "MIT" }',
    'dependencies = { "lua >= 5.1", "inspect >= 3.1" }',
    'build = { type = "builtin", modules = { demo = "demo.lua" } }',
  ].join('\n')
  const base = `${carrack}/luarocks/acme/${slug}`
  expect((await request.put(`${base}/demo-rock-1.0-1.rockspec`, { headers: auth, data: rockspec })).status()).toBe(201)
  expect((await request.put(`${base}/demo-rock-1.0-1.rockspec.asc`, { headers: auth, data: 'signature' })).status()).toBe(201)

  await page.goto(`/acme/registries/${slug}/packages/demo-rock`)
  await expect(page.getByText('LuaRocks', { exact: true }).first()).toBeVisible()
  await expect(page.getByText(`luarocks install --server=`)).toContainText(`/luarocks/acme/${slug} demo-rock 1.0-1`)
  await expect(page.getByRole('columnheader', { name: 'Rockspec digest' })).toBeVisible()
  await page.getByRole('button', { name: 'Contents of 1.0-1' }).click()
  await expect(page.getByText('A rock for the dashboard test')).toBeVisible()
  await expect(page.getByText('rockspec signature')).toBeVisible()
  await expect(page.getByText('lua >= 5.1, inspect >= 3.1')).toBeVisible()

  await request.delete(`${carrack}/api/v1/orgs/acme/registries/${slug}`, { headers: auth })
})
