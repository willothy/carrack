import { expect, type Page, test } from '@playwright/test'
import { carrack, instanceToken, seeded, signIn } from './support'

/** Captures the shell, account, instance, org Security, and registry deletion screens in both themes into SCREENSHOTS_DIR. */
const dir = process.env.SCREENSHOTS_DIR
test.skip(!dir, 'set SCREENSHOTS_DIR to capture screenshots')
test.describe.configure({ mode: 'serial' })
test.beforeAll(seeded)
test.use({ viewport: { width: 1440, height: 960 } })

async function capture(page: Page, theme: string, name: string) {
  await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
  await page.screenshot({ path: `${dir}/${theme}-${name}.png`, animations: 'disabled' })
}

for (const theme of ['light', 'dark'] as const) {
  test(`shell screens in ${theme}`, async ({ page, request }) => {
    await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' })
    const shot = (name: string) => capture(page, theme, name)
    await signIn(page)
    await expect(page.getByRole('heading', { name: 'Registries' })).toBeVisible()
    await shot('01-org-registries')

    await page.getByRole('button', { name: 'Switch organization' }).click()
    await expect(page.getByRole('menuitem', { name: 'All organizations' })).toBeVisible()
    await page.screenshot({ path: `${dir}/${theme}-02-org-switcher.png`, animations: 'disabled' })
    await page.keyboard.press('Escape')

    await page.getByRole('button', { name: 'Account' }).click()
    await expect(page.getByRole('menuitem', { name: 'Account settings' })).toBeVisible()
    await page.screenshot({ path: `${dir}/${theme}-03-account-menu.png`, animations: 'disabled' })
    await page.keyboard.press('Escape')

    await page.goto('/orgs?all=1')
    await expect(page.getByRole('heading', { name: 'Choose an organization' })).toBeVisible()
    await shot('04-org-list')

    await page.goto('/account')
    await expect(page.getByRole('heading', { name: 'Profile' })).toBeVisible()
    await shot('05-account-profile')
    await page.goto('/account/security')
    await expect(page.getByRole('heading', { name: 'Sign-in & security' })).toBeVisible()
    await shot('06-account-security-sso')
    await page.goto('/account/sessions')
    await expect(page.getByRole('list', { name: 'Server sessions' })).toBeVisible()
    await shot('07-account-sessions')
    await page.goto('/account/tokens')
    await expect(page.getByRole('heading', { level: 1 })).toBeVisible()
    await shot('08-account-tokens')

    await page.goto('/admin')
    await expect(page.getByRole('heading', { name: 'Instance administrators' })).toBeVisible()
    await shot('09-instance-admins')
    await page.goto('/admin/gc')
    await page.getByRole('button', { name: 'Dry run' }).click()
    await expect(page.getByText('Dry run: nothing was deleted')).toBeVisible()
    await shot('10-instance-gc')

    await page.goto('/acme/security')
    await expect(page.getByRole('heading', { name: 'Security', level: 1 })).toBeVisible()
    await shot('11-org-security')

    const slug = `old-${theme}`
    const auth = { authorization: `Bearer ${instanceToken()}` }
    await request.delete(`${carrack}/api/v1/orgs/acme/registries/${slug}`, { headers: auth })
    await request.post(`${carrack}/api/v1/orgs/acme/registries`, { headers: auth, data: { slug, format: 'npm', visibility: 'private' } })
    await page.goto(`/acme/registries/${slug}?tab=settings`)
    await expect(page.getByText('Danger zone')).toBeVisible()
    await shot('12-registry-settings')
    await page.getByRole('button', { name: 'Delete registry' }).click()
    await page.getByRole('alertdialog').getByLabel(`Type ${slug} to confirm`).fill(slug)
    await page.screenshot({ path: `${dir}/${theme}-13-registry-delete.png`, animations: 'disabled' })
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete registry' }).click()
    await expect(page).toHaveURL(/\/acme\/?$/)
  })
}
