import { expect, test } from '@playwright/test'
import { seeded, signIn } from './support'

/**
 * Generated avatars: a blobatar from the id of each user, org, and team, drawn in the browser (a data: image, no
 * request), the same everywhere the same id appears.
 */
test.beforeAll(seeded)

const dir = process.env.SCREENSHOTS_DIR
/** The drawing, without the size it was drawn at. */
const face = (src: string | null) => src?.replace(/width='\d+' height='\d+'/, '')

test('users, orgs, and teams get generated avatars from their ids, the same everywhere', async ({ page, browser }) => {
  // grace is a member once she has signed in, which other tests may not have done yet.
  const graces = await browser.newContext()
  await signIn(await graces.newPage(), 'grace@example.com')
  await graces.close()
  const external: string[] = []
  page.on('request', (r) => {
    if (!r.url().startsWith('http://localhost') && !r.url().startsWith('data:')) external.push(r.url())
  })
  await signIn(page)
  const me = page.getByRole('button', { name: 'Account' }).locator('img[data-avatar]')
  await expect(me).toHaveAttribute('src', /^data:image\/svg\+xml/)
  const myId = (await me.getAttribute('data-avatar'))!
  const mySrc = await me.getAttribute('src')
  const org = page.getByRole('button', { name: 'Switch organization' }).locator('img[data-avatar]')
  await expect(org).toHaveAttribute('src', /^data:image\/svg\+xml/)
  expect(await org.getAttribute('data-avatar')).not.toBe(myId)

  await page.goto('/acme/members')
  const ada = page.getByTestId('member-ada@example.com').locator('img[data-avatar]')
  await expect(ada).toHaveAttribute('data-avatar', myId)
  expect(await ada.getAttribute('src')).toBe(mySrc)
  const grace = page.getByTestId('member-grace@example.com').locator('img[data-avatar]')
  expect(await grace.getAttribute('src')).not.toBe(mySrc)
  await page.getByRole('tab', { name: /Teams/ }).click()
  await expect(page.getByRole('row').filter({ hasText: 'platform' }).locator('img[data-avatar]')).toHaveAttribute('src', /^data:image\/svg\+xml/)

  await page.goto('/acme/audit')
  await expect(page.locator(`img[data-avatar="${myId}"]`).first()).toBeVisible()
  await page.goto('/account')
  const profile = page.getByRole('main').locator(`img[data-avatar="${myId}"]`)
  await expect(profile).toBeVisible()
  expect(face(await profile.getAttribute('src'))).toBe(face(mySrc))
  expect(external).toEqual([])
})

for (const theme of ['light', 'dark'] as const) {
  test(`avatar screens in ${theme}`, async ({ page }) => {
    test.skip(!dir, 'set SCREENSHOTS_DIR to capture screenshots')
    await page.setViewportSize({ width: 1440, height: 960 })
    await page.emulateMedia({ colorScheme: theme, reducedMotion: 'reduce' })
    const shot = async (name: string) => {
      await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
      await page.screenshot({ path: `${dir}/${theme}-${name}.png`, animations: 'disabled' })
    }
    await signIn(page)
    await page.goto('/acme/members')
    await expect(page.getByTestId('member-ada@example.com').locator('img[data-avatar]')).toBeVisible()
    await shot('01-members')
    await page.getByRole('tab', { name: /Teams/ }).click()
    await expect(page.getByRole('row').filter({ hasText: 'platform' })).toBeVisible()
    await shot('02-teams')
    await page.getByRole('button', { name: 'Switch organization' }).click()
    await expect(page.getByRole('menuitem', { name: 'All organizations' })).toBeVisible()
    await page.screenshot({ path: `${dir}/${theme}-03-org-switcher.png`, animations: 'disabled' })
    await page.keyboard.press('Escape')
    await page.goto('/acme/audit')
    await expect(page.locator('tbody tr').first()).toBeVisible()
    await shot('04-audit')
    await page.goto('/account')
    await expect(page.getByRole('heading', { name: 'Profile' })).toBeVisible()
    await shot('05-profile')
    await page.goto('/admin')
    await expect(page.getByRole('heading', { name: 'Instance administrators' })).toBeVisible()
    await shot('06-instance-admins')
  })
}
