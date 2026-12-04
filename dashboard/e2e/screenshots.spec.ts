import { expect, test } from '@playwright/test'
import { instanceToken, seeded, signIn } from './support'

/** Captures the retention, garbage collection, search, image, and audit screens in both themes into SCREENSHOTS_DIR. */
const dir = process.env.SCREENSHOTS_DIR
test.skip(!dir, 'set SCREENSHOTS_DIR to capture screenshots')
test.describe.configure({ mode: 'serial' })
test.beforeAll(seeded)
test.use({ viewport: { width: 1440, height: 960 } })

for (const theme of ['light', 'dark'] as const) {
  test(`screens in ${theme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' })
    const shot = (name: string) => page.screenshot({ path: `${dir}/${theme}-${name}.png`, animations: 'disabled' })
    await signIn(page, instanceToken())

    await page.getByRole('button', { name: 'Search packages' }).click()
    await page.getByRole('combobox', { name: 'Search packages' }).fill('a')
    await expect(page.getByRole('option').first()).toBeVisible()
    await shot('01-search')
    await page.keyboard.press('Escape')

    await page.goto('/acme/registries/containers')
    await expect(page.getByRole('link', { name: 'web', exact: true })).toBeVisible()
    await shot('02-packages')

    await page.goto('/acme/registries/containers/packages/web')
    const platforms = page.getByRole('table', { name: 'Platforms' })
    await platforms.getByRole('button', { name: 'Layers of linux/amd64' }).click()
    await expect(platforms.getByRole('table', { name: 'Layers' })).toBeVisible()
    await shot('03-image-platforms')

    await page.goto('/acme/registries/containers/packages/api')
    await expect(page.getByRole('table', { name: 'Layers' })).toBeVisible()
    await shot('04-image-layers')

    await page.goto('/acme/registries/js?tab=retention')
    await page.getByLabel('Keep the newest').fill('1')
    await page.getByLabel('Keep versions younger than', { exact: true }).fill('')
    await expect(page.getByRole('region', { name: 'Preview' }).getByRole('status')).toHaveText(/would be deleted|Nothing/)
    await shot('05-retention')

    await page.goto('/acme/gc')
    await page.getByRole('button', { name: 'Dry run' }).click()
    await expect(page.getByText('Dry run: nothing was deleted')).toBeVisible()
    await shot('06-gc')

    await page.goto('/acme/audit?prefix=version.&target=acme%2F&range=24h')
    await expect(page.locator('tbody tr').first()).toBeVisible()
    await shot('07-audit-filters')
  })
}
