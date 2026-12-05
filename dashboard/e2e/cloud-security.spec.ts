import { type BrowserContext, expect, type Locator, type Page, test } from '@playwright/test'
import { cloudApi, cloudSignIn, hosted, totp, unique } from './support'

const screenshots = process.env.SCREENSHOTS_DIR

/**
 * Account security on Carrack Cloud, from the hosted dashboard: an authenticator app, recovery codes, a passkey on
 * Chromium's virtual authenticator, and signing other sessions out. Each test uses its own new account, since turning
 * on two-factor authentication changes how it signs in.
 */
const fresh = { storageState: { cookies: [], origins: [] } }

async function newAccount(context: BrowserContext) {
  const page = await context.newPage()
  const email = `${unique('tf')}@example.com`
  await cloudSignIn(page, hosted, email)
  return { page, email }
}

async function readCodes(page: Page | Locator) {
  const list = page.getByRole('list', { name: 'Recovery codes' })
  await expect(list.getByRole('listitem')).toHaveCount(10)
  return list.getByRole('listitem').allTextContents()
}

async function answer(page: Page, code: string) {
  await page.getByLabel(/Authentication code|Recovery code/).fill(code)
  await page.getByRole('button', { name: 'Verify' }).click()
}

test('turns on an authenticator app, signs in with its code, and each recovery code works once', async ({ browser }) => {
  // Four email sign-ins.
  test.setTimeout(150_000)
  const context = await browser.newContext(fresh)
  const { page, email } = await newAccount(context)
  await page.goto(`${hosted}/account/security`)
  await expect(page.getByRole('heading', { name: 'Sign-in & security' })).toBeVisible()
  await expect(page.getByText('Email link', { exact: true })).toBeVisible()

  await page.getByRole('listitem').filter({ hasText: 'Authenticator app' }).getByRole('button', { name: 'Set up' }).click()
  const dialog = page.getByRole('dialog', { name: 'Add an authenticator app' })
  const secret = (await dialog.getByTestId('totp-secret').textContent())!.trim()
  await dialog.getByLabel('Code from the app').fill('000000' === totp(secret) ? '111111' : '000000')
  await dialog.getByRole('button', { name: 'Turn on' }).click()
  await expect(dialog.getByRole('alert')).toBeVisible()
  await dialog.getByLabel('Code from the app').fill(totp(secret))
  await dialog.getByRole('button', { name: 'Turn on' }).click()
  const saved = page.getByRole('dialog', { name: 'Save your recovery codes' })
  const codes = await readCodes(saved)
  await saved.getByRole('button', { name: 'I saved them' }).click()
  await expect(page.getByRole('listitem').filter({ hasText: 'Recovery codes' })).toContainText('10 of 10 left')
  await context.close()

  // A new browser signs in by email, then the cloud asks for the code. The enrolment code's step is spent, so use the next one.
  const second = await browser.newContext(fresh)
  const next = await second.newPage()
  await cloudSignIn(next, hosted, email, async (page) => {
    await expect(page.getByLabel('Authentication code')).toBeVisible()
    // The cloud's page shows the generated avatar, drawn from the user id with blobatar loaded from the cloud itself.
    await expect(page.locator('.who img')).toHaveAttribute('src', /^data:image\/svg\+xml/)
    await answer(page, '123456' === totp(secret, 1) ? '654321' : '123456')
    await expect(page.getByRole('alert')).toBeVisible()
    await answer(page, totp(secret, 1))
  })
  await next.goto(`${hosted}/account/sessions`)
  await expect(next.getByText(/two-factor/).first()).toBeVisible()
  await second.close()

  // A recovery code signs in once; the same code a second time does not.
  const third = await browser.newContext(fresh)
  await cloudSignIn(await third.newPage(), hosted, email, (page) => answer(page, codes[0]!))
  await third.close()
  const fourth = await browser.newContext(fresh)
  const reused = await fourth.newPage()
  await cloudSignIn(reused, hosted, email, async (page) => {
    await answer(page, codes[0]!)
    await expect(page.getByRole('alert')).toBeVisible()
    await answer(page, codes[1]!)
  })
  await reused.goto(`${hosted}/account/security`)
  await expect(reused.getByRole('listitem').filter({ hasText: 'Recovery codes' })).toContainText('8 of 10 left')
  await fourth.close()
})

test('adds a passkey and signs in with it', async ({ browser }) => {
  const context = await browser.newContext(fresh)
  const { page, email } = await newAccount(context)
  const cdp = await context.newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
  })

  await page.goto(`${hosted}/account/security`)
  await page.getByRole('link', { name: 'Add passkey' }).click()
  await expect(page).toHaveURL(new RegExp(`^${cloudApi}/account/passkeys/new`))
  await page.getByLabel('Name').fill('Test key')
  await page.getByRole('button', { name: 'Add passkey' }).click()
  // The first second factor turns two-factor authentication on, so the cloud shows the recovery codes once.
  await readCodes(page)
  await page.getByRole('link', { name: 'I saved them, continue' }).click()
  await expect(page).toHaveURL(`${hosted}/account/security`)
  await expect(page.getByRole('listitem').filter({ hasText: 'Test key' })).toBeVisible()
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId })
  expect(credentials).toHaveLength(1)
  await page.close()

  // A new browser with the same authenticator signs in with the passkey instead of a code.
  const second = await browser.newContext(fresh)
  const next = await second.newPage()
  const nextCdp = await second.newCDPSession(next)
  await nextCdp.send('WebAuthn.enable')
  const added = await nextCdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true },
  })
  await nextCdp.send('WebAuthn.addCredential', { authenticatorId: added.authenticatorId, credential: credentials[0]! })
  await cloudSignIn(next, hosted, email, (page) => page.getByRole('button', { name: 'Use a passkey or security key' }).click())
  await second.close()
  await context.close()
})

test('signs other Carrack Cloud sessions out from the sessions page', async ({ browser }) => {
  const first = await browser.newContext(fresh)
  const { page, email } = await newAccount(first)
  const second = await browser.newContext(fresh)
  const other = await second.newPage()
  await cloudSignIn(other, hosted, email)

  await page.goto(`${hosted}/account/sessions`)
  const cloudCard = page.locator('[data-slot=card]').filter({ hasText: 'Browsers signed in to your Carrack Cloud account' })
  await expect(cloudCard.getByRole('listitem')).toHaveCount(2)
  await expect(cloudCard.getByText('This browser')).toHaveCount(1)
  await page.getByRole('button', { name: 'Sign out others' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Sign out others' }).click()
  await expect(page.getByText(/Signed out \d+ other sessions?/)).toBeVisible()
  await expect(cloudCard.getByRole('listitem')).toHaveCount(1)

  // The other browser's dashboard session and its cloud session are gone: it is sent back to Carrack Cloud's sign-in.
  await other.goto(`${hosted}/account/sessions`)
  await expect(other).toHaveURL(new RegExp(`^${cloudApi}/login\\?`), { timeout: 15_000 })
  await expect(other.getByLabel('Email', { exact: true })).toBeVisible()
  await first.close()
  await second.close()
})

test('the hosted shell reaches account settings and an org’s Security page', async ({ page }) => {
  await cloudSignIn(page, hosted)
  await page.getByRole('link', { name: /Acme Inc\./ }).click()
  await page.getByRole('link', { name: 'Security' }).click()
  await expect(page).toHaveURL(`${hosted}/acme/security`)
  await expect(page.getByRole('heading', { name: 'Security', level: 1 })).toBeVisible()
  await expect(page.getByRole('link', { name: /Single sign-on/ })).toHaveAttribute('href', '/acme/sso')
  await expect(page.getByRole('link', { name: /Provisioning/ })).toHaveAttribute('href', '/acme/scim')
  await expect(page.getByText(/Could not reach/)).toHaveCount(0)

  await page.getByRole('button', { name: 'Account' }).click()
  await page.getByRole('menuitem', { name: 'Account settings' }).click()
  await expect(page).toHaveURL(`${hosted}/account`)
  for (const [link, heading] of [
    ['Sign-in & security', 'Sign-in & security'],
    ['Sessions', 'Sessions'],
    ['API tokens', /tokens/i],
    ['Profile', 'Profile'],
  ] as const) {
    await page.getByRole('link', { name: link, exact: true }).click()
    await expect(page.getByRole('heading', { name: heading, level: 1 })).toBeVisible()
  }
  await expect(page.getByRole('button', { name: 'Switch organization' })).toBeVisible()
})

test('an org administrator sets sign-in rules, and cannot lock themselves out', async ({ page }) => {
  await cloudSignIn(page, hosted)
  await page.goto(`${hosted}/acme/security`)
  const method = (name: string) => page.getByRole('checkbox', { name: new RegExp(`^${name}`) })
  await expect(method('Email link')).toBeChecked()
  const save = page.getByRole('button', { name: 'Save' })

  // Ada signed in with an email link and no second factor.
  await method('Email link').click()
  await save.click()
  await expect(page.getByText(/these rules would keep you out/i)).toBeVisible()
  await method('Email link').click()
  await page.getByRole('checkbox', { name: /^Require two-factor/ }).click()
  await save.click()
  await expect(page.getByText(/these rules would keep you out/i)).toBeVisible()
  await page.getByRole('checkbox', { name: /^Require two-factor/ }).click()

  await method('GitHub').click()
  await save.click()
  await expect(page.getByText('Sign-in rules saved')).toBeVisible()
  await page.reload()
  await expect(method('GitHub')).not.toBeChecked()
  await expect(method('Email link')).toBeChecked()
  await method('GitHub').click()
  await save.click()
  await expect(page.getByText('Sign-in rules saved').last()).toBeVisible()
})

for (const theme of ['light', 'dark'] as const) {
  test(`account security screens in ${theme}`, async ({ browser }) => {
    test.skip(!screenshots, 'set SCREENSHOTS_DIR to capture screenshots')
    const context = await browser.newContext({ ...fresh, viewport: { width: 1440, height: 960 }, colorScheme: theme, reducedMotion: 'reduce' })
    const { page, email } = await newAccount(context)
    const shot = async (name: string, blur = true) => {
      if (blur) await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
      await page.screenshot({ path: `${screenshots}/${theme}-cloud-${name}.png`, animations: 'disabled' })
    }
    await page.goto(`${hosted}/account/security`)
    await expect(page.getByRole('button', { name: 'Set up' })).toBeVisible()
    await shot('01-security-off')
    await page.getByRole('button', { name: 'Set up' }).click()
    const dialog = page.getByRole('dialog', { name: 'Add an authenticator app' })
    const secret = (await dialog.getByTestId('totp-secret').textContent())!.trim()
    await shot('02-totp-setup', false)
    await dialog.getByLabel('Code from the app').fill(totp(secret))
    await dialog.getByRole('button', { name: 'Turn on' }).click()
    const saved = page.getByRole('dialog', { name: 'Save your recovery codes' })
    await readCodes(saved)
    await shot('03-recovery-codes', false)
    await saved.getByRole('button', { name: 'I saved them' }).click()
    await expect(page.getByRole('listitem').filter({ hasText: 'Recovery codes' })).toContainText('10 of 10 left')
    await shot('04-security-on')
    await page.goto(`${hosted}/account/sessions`)
    await expect(page.getByText('This browser').first()).toBeVisible()
    await shot('05-sessions')

    const second = await browser.newContext({ ...fresh, viewport: { width: 1440, height: 960 }, colorScheme: theme, reducedMotion: 'reduce' })
    const next = await second.newPage()
    await cloudSignIn(next, hosted, email, async (factor) => {
      await expect(factor.getByLabel('Authentication code')).toBeVisible()
      await factor.screenshot({ path: `${screenshots}/${theme}-cloud-06-two-factor-prompt.png`, animations: 'disabled' })
      await factor.getByLabel('Authentication code').fill(totp(secret, 1))
      await factor.getByRole('button', { name: 'Verify' }).click()
    })
    await second.close()
    await context.close()
  })
}
