import { expect, test } from '@playwright/test'
import { cloudSignIn, hosted, linked, startLinkedServer } from './support'

/** Captures the Gantry Cloud screens in both themes into SCREENSHOTS_DIR, against a fresh scripts/dev-cloud.sh. */
const dir = process.env.SCREENSHOTS_DIR
test.skip(!dir, 'set SCREENSHOTS_DIR to capture screenshots')
test.describe.configure({ mode: 'serial' })
test.use({ viewport: { width: 1440, height: 960 } })

for (const theme of ['light', 'dark'] as const) {
  test(`cloud screens in ${theme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' })
    const shot = async (name: string) => {
      // Focus rings left by Escape returning focus to a trigger are not part of the screen.
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
      await page.screenshot({ path: `${dir}/${theme}-${name}.png`, animations: 'disabled' })
    }
    const suffix = theme === 'light' ? 'l' : 'd'

    await page.goto(`${linked('nowhere')}/`)
    await expect(page.getByRole('heading', { name: 'There is no workspace here' })).toBeVisible()
    await shot('01-unknown-workspace')

    await page.goto(`${hosted}/sign-in`)
    await expect(page.getByRole('button', { name: 'Sign in with Gantry Cloud' })).toBeVisible()
    await shot('02-cloud-sign-in')

    await cloudSignIn(page, hosted)
    await expect(page.getByRole('button', { name: 'Accept the invitation to Initech' })).toBeVisible()
    await shot('03-org-picker')

    await page.getByRole('button', { name: 'Create an org' }).click()
    await page.getByLabel('Name', { exact: true }).fill('Hooli Engineering')
    await shot('04-create-org')
    await page.keyboard.press('Escape')

    await page.goto(`${hosted}/acme/members?tab=invitations`)
    for (const [email, role] of [
      [`dinesh.${suffix}@example.com`, 'Member'],
      [`monica.${suffix}@example.com`, 'Admin'],
    ] as const) {
      await page.getByRole('button', { name: 'Invite people' }).click()
      const dialog = page.getByRole('dialog')
      await dialog.getByLabel('Email').fill(email)
      await dialog.getByRole('button', { name: role }).click()
      if (role === 'Member') await dialog.getByRole('checkbox', { name: /Web/ }).check()
      await dialog.getByRole('button', { name: 'Send invitation' }).click()
      await expect(page.getByRole('row').filter({ hasText: email })).toBeVisible()
    }
    await page.getByRole('button', { name: 'Invite people' }).click()
    await page.getByRole('dialog').getByLabel('Email').fill('jared@example.com')
    await page.getByRole('dialog').getByRole('checkbox', { name: /Platform/ }).check()
    await shot('05-invite')
    await page.keyboard.press('Escape')
    await expect(page.getByRole('dialog')).toHaveCount(0)
    await shot('06-invitations')

    await page.getByRole('tab', { name: 'Auto-join domains' }).click()
    for (const domain of [`acme-${suffix}.example`, `acme-labs-${suffix}.example`]) {
      await page.getByPlaceholder('example.com').fill(domain)
      await page.getByRole('button', { name: 'Add domain' }).click()
      await expect(page.getByText(domain, { exact: true })).toBeVisible()
    }
    await shot('07-auto-join-domains')

    await page.goto(`${hosted}/self-host`)
    await expect(page.getByRole('heading', { name: 'Self-host Gantry' })).toBeVisible()
    await page.getByRole('button', { name: 'Register a server' }).first().click()
    await page.getByLabel('Name', { exact: true }).fill(`Pied Piper ${suffix.toUpperCase()}`)
    await shot('08-register-server')
    await page.getByRole('button', { name: 'Register', exact: true }).click()
    await expect(page.getByTestId('registration-token')).toBeVisible()
    await page.getByLabel("Your server's public URL").fill('https://registry.piedpiper.example')
    await expect(page.locator('[data-state="pending"]')).toBeVisible()
    await shot('09-server-pending')

    const token = await page.getByTestId('registration-token').inputValue()
    const key = (await page.locator('pre').filter({ hasText: 'docker run' }).textContent())!.match(/GANTRY_ENCRYPTION_KEY=(\S+)/)![1]!
    const server = startLinkedServer(token, key)
    try {
      await expect(page.locator('[data-state="active"]')).toBeVisible({ timeout: 30_000 })
      await shot('10-server-active')
    } finally {
      server.stop()
    }

    await page.goto(`${hosted}/self-host`)
    await expect(page.locator('[data-state="active"]').first()).toBeVisible()
    await expect(page.locator('[data-state="unreachable"]').first()).toBeVisible()
    await shot('11-self-host')

    await page.goto(`${linked()}/sign-in`)
    await expect(page.getByRole('heading', { name: 'Sign in to Umbrella' })).toBeVisible()
    await shot('12-linked-sign-in')
  })
}
