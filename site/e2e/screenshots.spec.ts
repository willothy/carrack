import { test } from '@playwright/test'

// Full-page screenshots in light and dark, written only when SCREENSHOTS_DIR is set:
//   SCREENSHOTS_DIR=/tmp/shots pnpm test e2e/screenshots.spec.ts
const dir = process.env.SCREENSHOTS_DIR

for (const scheme of ['light', 'dark'] as const) {
  test(`homepage, ${scheme}`, async ({ page }, testInfo) => {
    test.skip(!dir, 'set SCREENSHOTS_DIR to write screenshots')
    await page.emulateMedia({ colorScheme: scheme, reducedMotion: 'reduce' })
    await page.goto('/')
    await page.evaluate(() => document.fonts.ready)
    await page.waitForTimeout(400)
    await page.screenshot({ path: `${dir}/${testInfo.project.name}-${scheme}.png`, fullPage: true })
  })
}
