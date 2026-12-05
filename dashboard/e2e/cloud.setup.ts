import { expect, test as setup } from '@playwright/test'
import { adaState, cloudApi, cloudEmailSignIn, cloudSeeded } from './support'

/** Signs ada in to Carrack Cloud once, so the cloud tests reuse her cloud session instead of new email links. */
setup('ada signs in to Carrack Cloud', async ({ page }) => {
  await cloudSeeded()
  await page.goto(`${cloudApi}/login`)
  await cloudEmailSignIn(page, 'ada@example.com')
  await expect(page.getByText('ada@example.com')).toBeVisible()
  await page.context().storageState({ path: adaState })
})
