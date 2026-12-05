import { expect, test } from '@playwright/test'
import { pushUntagged, seeded, signIn } from './support'

// Garbage collection and retention runs share one lease, so these run one at a time.
test.describe.configure({ mode: 'serial' })
test.beforeAll(seeded)
test.beforeEach(async ({ page }) => signIn(page))

test('searches packages across the org from the header and inside a registry', async ({ page }) => {
  await expect(page.getByRole('button', { name: 'Search packages' })).toBeVisible()
  await page.keyboard.press('ControlOrMeta+k')
  const palette = page.getByRole('combobox', { name: 'Search packages' })
  await palette.fill('WOR')
  const option = page.getByRole('option', { name: /team\/worker/ })
  await expect(option).toBeVisible()
  await expect(option).toContainText('containers')
  await palette.press('Enter')
  await expect(page).toHaveURL(/\/acme\/registries\/containers\/packages\/team\/worker$/)
  await expect(page.getByRole('heading', { name: 'team/worker' })).toBeVisible()

  await page.getByRole('button', { name: 'Search packages' }).click()
  await page.getByRole('combobox', { name: 'Search packages' }).fill('acme_')
  await expect(page.getByRole('option')).toHaveCount(2)
  await expect(page.getByRole('option', { name: /acme-core/ })).toBeVisible()
  await page.getByRole('combobox', { name: 'Search packages' }).fill('zzz-nothing')
  await expect(page.getByText('No packages match “zzz-nothing”.')).toBeVisible()
  await page.keyboard.press('Escape')

  await page.goto('/acme/registries/js')
  const search = page.getByLabel('Search packages in this registry')
  await search.fill('GREET')
  await expect(page.getByRole('link', { name: '@acme/greet' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'carrack-hello' })).toBeHidden()
  await search.fill('nothing-here')
  await expect(page.getByText('No package matches “nothing-here”.')).toBeVisible()
})

test('lists latest versions and shows image sizes, layers, and platforms', async ({ page }) => {
  await page.goto('/acme/registries/js')
  const hello = page.getByRole('row', { name: /carrack-hello/ })
  await expect(hello).toContainText('2.0.0-beta.1')

  await page.goto('/acme/registries/containers/packages/api')
  await expect(page.getByText('Image size')).toBeVisible()
  const layers = page.getByRole('table', { name: 'Layers' })
  await expect(layers.getByRole('cell', { name: 'Config', exact: true })).toBeVisible()
  await expect(layers.getByRole('cell', { name: 'Layer 1' })).toBeVisible()
  await expect(layers).toContainText('Docker layer · gzip')

  await page.goto('/acme/registries/containers/packages/web')
  await expect(page.getByRole('heading', { name: /Platforms/ })).toBeVisible()
  const platforms = page.getByRole('table', { name: 'Platforms' })
  await expect(platforms.getByText('linux/amd64')).toBeVisible()
  await expect(platforms.getByText('linux/arm64')).toBeVisible()
  await platforms.getByRole('button', { name: 'Layers of linux/arm64' }).click()
  await expect(platforms.getByRole('table', { name: 'Layers' }).getByRole('cell', { name: 'Layer 2' })).toBeVisible()
})

test('previews a retention policy as it is edited, saves it, and runs it', async ({ page, request }) => {
  const repo = `retention-e2e-${Date.now()}`
  const older = await pushUntagged(request, repo)
  const newer = await pushUntagged(request, repo)
  await page.goto('/acme/registries/containers?tab=retention')
  await page.getByLabel('Packages', { exact: true }).fill(repo)
  await page.getByLabel('Keep the newest').fill('')
  await expect(page.getByText('Set at least one rule')).toBeVisible()
  await page.getByLabel('Delete untagged manifests older than', { exact: true }).fill('0')
  await expect(page.getByText('needs a length above zero')).toBeVisible()
  await page.getByLabel('Delete untagged manifests older than', { exact: true }).fill('')
  await page.getByLabel('Keep the newest').fill('1')
  await page.getByRole('checkbox', { name: /Apply on scheduled garbage collection/ }).uncheck()
  const preview = page.getByRole('region', { name: 'Preview' })
  await expect(preview.getByRole('status')).toHaveText(/\d+ versions? would be deleted/)
  await expect(preview.getByRole('cell', { name: older.slice(0, 19) })).toBeVisible()
  await expect(preview.getByRole('cell', { name: newer.slice(0, 19) })).toBeHidden()
  await expect(preview.getByText('Outside the newest').first()).toBeVisible()

  await page.getByRole('button', { name: /(Save|Create) policy/ }).click()
  await expect(page.getByText('Retention policy saved')).toBeVisible()
  await page.getByRole('button', { name: 'Run now' }).click()
  await page.getByRole('button', { name: 'Delete versions' }).click()
  await expect(preview.getByText('Run finished')).toBeVisible()
  await expect(preview.getByRole('cell', { name: older.slice(0, 19) })).toBeVisible()

  await page.reload()
  await expect(page.getByLabel('Packages', { exact: true })).toHaveValue(repo)
  await expect(page.getByLabel('Keep the newest')).toHaveValue('1')
  await expect(page.getByRole('checkbox', { name: /Apply on scheduled garbage collection/ })).not.toBeChecked()
  await expect(page.getByRole('region', { name: 'Preview' }).getByRole('status')).toHaveText('Nothing would be deleted')
})

test('runs garbage collection as an instance administrator', async ({ page }) => {
  await page.getByRole('link', { name: 'Garbage collection' }).click()
  await expect(page.getByRole('heading', { name: 'Garbage collection' })).toBeVisible()
  await page.getByRole('button', { name: 'Dry run' }).click()
  await expect(page.getByText('Dry run: nothing was deleted')).toBeVisible()
  await expect(page.getByRole('row', { name: /Full.*manual.*Dry run/ }).first()).toBeVisible()

  await page.getByRole('button', { name: 'Run now' }).click()
  await page.getByRole('button', { name: 'Run garbage collection' }).click()
  await expect(page.getByText('Run finished')).toBeVisible()
  await expect(page.getByRole('row', { name: /Full.*manual/ }).first()).toContainText('Succeeded')
})

test('hides garbage collection from people without the instance administrator role', async ({ browser }) => {
  const page = await browser.newPage()
  await signIn(page, 'grace@example.com')
  await expect(page.getByRole('link', { name: 'Tokens' })).toBeVisible()
  await expect(page.getByRole('link', { name: 'Garbage collection' })).toBeHidden()
  await page.goto('/admin/gc')
  await expect(page.getByRole('heading', { name: 'For instance administrators' })).toBeVisible()
  await page.close()
})

test('filters the audit log by action prefix, actor, target, and time', async ({ page }) => {
  await page.getByRole('link', { name: 'Audit log' }).click()
  const actions = page.locator('tbody tr td:nth-child(3)')
  await expect(actions.first()).toBeVisible()

  await page.getByLabel('Action').click()
  await page.getByRole('option', { name: 'token.*' }).click()
  await expect(page).toHaveURL(/prefix=token\./)
  await expect(actions.first()).toHaveText(/^token\./)
  for (const text of await actions.allTextContents()) expect(text).toMatch(/^token\./)

  await page.getByRole('button', { name: 'Clear' }).click()
  await page.getByLabel('Actor').fill('seed')
  await expect(page).toHaveURL(/actor=seed/)
  await expect(page.getByRole('cell', { name: 'seed' }).first()).toBeVisible()
  for (const text of await page.locator('tbody tr td:nth-child(5)').allTextContents()) expect(text).toContain('seed')

  await page.getByLabel('Target starts with').fill('acme/crates/')
  await expect(page).toHaveURL(/target=acme%2Fcrates%2F/)
  await expect(page.getByRole('cell', { name: 'acme/crates/acme-core@0.1.0', exact: true }).first()).toBeVisible()
  for (const text of await page.locator('tbody tr td:nth-child(4)').allTextContents()) expect(text).toMatch(/^acme\/crates\//)

  await page.goto('/acme/audit?range=custom&since=2000-01-01T00:00&until=2000-01-02T00:00')
  await expect(page.getByText('No events match these filters')).toBeVisible()
  await page.getByLabel('Time').click()
  await page.getByRole('option', { name: 'Last 24 hours' }).click()
  await expect(actions.first()).toBeVisible()
})
