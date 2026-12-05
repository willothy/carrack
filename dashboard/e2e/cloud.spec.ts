import { expect, test } from '@playwright/test'
import { cloudApi, cloudSignIn, hosted, linked, startLinkedServer, unique } from './support'

/**
 * The hosted and linked shapes from handoffs/cloud-contract.md, against the real Carrack Cloud and cloud-mode servers
 * from scripts/dev-cloud.sh: target resolution by host, one Carrack Cloud sign-in for every org, invitations,
 * auto-join domains, org creation, and registering a self-hosted server from the Self-host area.
 */
const fresh = { storageState: { cookies: [], origins: [] } }

test.describe('target resolution', () => {
  test('an unknown host gets a clear page and a 404', async ({ page }) => {
    const response = await page.goto(`${linked('nobody-here')}/`)
    expect(response?.status()).toBe(404)
    await expect(page.getByRole('heading', { name: 'There is no workspace here' })).toBeVisible()
    await expect(page.getByText('nobody-here.carrack.localhost')).toBeVisible()
    await expect(page.getByRole('link', { name: /Go to localhost/ })).toHaveAttribute('href', hosted)
  })

  test('the CSP allows only the resolved server, plus the cloud on the primary host', async ({ request }) => {
    const primary = await request.get(`${hosted}/sign-in`, { headers: { accept: 'text/html' } })
    const tenant = await request.get(`${linked()}/sign-in`, { headers: { accept: 'text/html' } })
    const policy = (csp: string | undefined) => csp?.split('; ').find((d) => d.startsWith('connect-src'))
    // The dev server sends no CSP; run against a production build to check it.
    test.skip(!primary.headers()['content-security-policy'], 'no CSP outside production builds')
    const primaryConnect = policy(primary.headers()['content-security-policy'])!
    const tenantConnect = policy(tenant.headers()['content-security-policy'])!
    const servers = (await (await request.get(`${cloudApi}/v1/primary`)).json()) as { api_url: string }
    const umbrella = (await (await request.get(`${cloudApi}/v1/tenants/umbrella`)).json()) as { api_url: string }
    expect(primaryConnect).toBe(`connect-src 'self' ${new URL(servers.api_url).origin} ${new URL(cloudApi).origin}`)
    expect(tenantConnect).toBe(`connect-src 'self' ${new URL(umbrella.api_url).origin}`)
  })
})

test.describe('hosted', () => {
  test('sign-in offers the methods the cloud has configured, and no API token form', async ({ browser }) => {
    const page = await browser.newPage(fresh)
    const { methods } = (await (await page.request.get(`${cloudApi}/v1/sign-in`)).json()) as { methods: string[] }
    await page.goto(`${hosted}/sign-in`)
    await expect(page.getByRole('heading', { name: 'Sign in or create your account' })).toBeVisible()
    const labels: Record<string, string> = {
      github: 'Continue with GitHub',
      google: 'Continue with Google',
      email: 'Continue with email',
      sso: 'Sign in with SSO',
    }
    for (const [method, label] of Object.entries(labels)) {
      await expect(page.getByRole('button', { name: label })).toHaveCount(methods.includes(method) ? 1 : 0)
    }
    await expect(page.getByText(/API token/)).toHaveCount(0)
    await expect(page.getByRole('textbox')).toHaveCount(0)

    // Continue with email goes straight to the cloud's email form.
    await expect(async () => {
      if (new URL(page.url()).pathname === '/sign-in') await page.getByRole('button', { name: 'Continue with email' }).click({ timeout: 1000 })
      await expect(page).toHaveURL(new RegExp(`^${cloudApi}/login\\?`), { timeout: 3000 })
    }).toPass()
    await expect(page.getByRole('heading', { name: 'Continue with email' })).toBeVisible()
    await expect(page.getByLabel('Email', { exact: true })).toBeFocused()
    await page.close()
  })

  test('one sign-in covers every org, and switching orgs never signs in again', async ({ page }) => {
    await cloudSignIn(page, hosted)
    await expect(page.getByRole('heading', { name: 'Choose an organization' })).toBeVisible()
    await expect(page.getByRole('link', { name: /Acme Inc\./ })).toBeVisible()
    await expect(page.getByRole('link', { name: /Globex/ })).toBeVisible()

    await page.getByRole('link', { name: /Acme Inc\./ }).click()
    await expect(page).toHaveURL(`${hosted}/acme`)
    await expect(page.getByRole('heading', { name: 'Registries', exact: true })).toBeVisible()
    // Company single sign-on and SSO enforcement live on the org's SSO page, reached from Security.
    await expect(page.getByRole('link', { name: 'Security', exact: true })).toHaveAttribute('href', '/acme/security')

    const requests: string[] = []
    page.on('request', (r) => r.isNavigationRequest() && requests.push(r.url()))
    await page.getByRole('button', { name: 'Switch organization' }).click()
    await page.getByRole('menuitem', { name: /Globex/ }).click()
    await expect(page).toHaveURL(`${hosted}/globex`)
    await expect(page.getByRole('button', { name: 'Switch organization' })).toContainText('Globex')
    await expect(page.getByRole('button', { name: 'Switch organization' })).toContainText('Member')
    expect(requests.filter((url) => !url.startsWith(hosted))).toEqual([])
  })

  test('accepts an invitation and creates an org', async ({ page }) => {
    await cloudSignIn(page, hosted)
    const invitation = page.getByRole('listitem').filter({ hasText: 'invited you' }).filter({ hasText: 'Initech' })
    await expect(invitation).toContainText(/invited you as a member/)
    await invitation.getByRole('button', { name: 'Accept the invitation to Initech' }).click()
    await expect(page).toHaveURL(`${hosted}/initech`)

    const slug = unique('org')
    await page.goto(`${hosted}/orgs`)
    await page.getByRole('button', { name: 'Create an org' }).click()
    await page.getByLabel('Name', { exact: true }).fill(`Org ${slug}`)
    await expect(page.getByLabel('Short name')).toHaveValue(`org-${slug}`)
    await page.getByRole('button', { name: 'Create organization' }).click()
    await expect(page).toHaveURL(`${hosted}/org-${slug}`)
    await expect(page.getByRole('button', { name: 'Switch organization' })).toContainText(`Org ${slug}`)
    await expect(page.getByRole('button', { name: 'Switch organization' })).toContainText('Administrator')
  })

  test('org admins invite people, revoke invitations, and set auto-join domains', async ({ page, browser }) => {
    await cloudSignIn(page, hosted)
    await page.goto(`${hosted}/acme/members`)
    await page.getByRole('tab', { name: /Invitations/ }).click()

    const email = `${unique('lin')}@example.com`
    await page.getByRole('button', { name: 'Invite people' }).click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Email').fill(email)
    await dialog.getByRole('button', { name: 'Admin' }).click()
    await dialog.getByRole('checkbox', { name: /Platform/ }).check()
    await dialog.getByRole('button', { name: 'Send invitation' }).click()
    const row = page.getByRole('row').filter({ hasText: email })
    await expect(row).toContainText('Admin')
    await expect(row).toContainText('platform')

    const other = `${unique('rev')}@example.com`
    await page.getByRole('button', { name: 'Invite people' }).click()
    await page.getByRole('dialog').getByLabel('Email').fill(other)
    await page.getByRole('dialog').getByRole('button', { name: 'Send invitation' }).click()
    await page.getByRole('button', { name: `Revoke the invitation for ${other}` }).click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Revoke invitation' }).click()
    await expect(page.getByRole('row').filter({ hasText: other })).toHaveCount(0)

    // The invited person signs in with their own Carrack Cloud account and accepts.
    const invitee = await browser.newContext(fresh)
    const invitedPage = await invitee.newPage()
    await cloudSignIn(invitedPage, hosted, email)
    await invitedPage.getByRole('button', { name: 'Accept the invitation to Acme Inc.' }).click()
    await expect(invitedPage).toHaveURL(`${hosted}/acme`)
    await expect(invitedPage.getByRole('button', { name: 'Switch organization' })).toContainText('Acme Inc.')
    await expect(invitedPage.getByRole('button', { name: 'Switch organization' })).toContainText('Administrator')
    await invitee.close()

    const domain = `${unique('d')}.example`
    await page.getByRole('tab', { name: 'Auto-join domains' }).click()
    await page.getByPlaceholder('example.com').fill(domain)
    await page.getByRole('button', { name: 'Add domain' }).click()
    await expect(page.getByText(domain, { exact: true })).toBeVisible()

    const joiner = await browser.newContext(fresh)
    const joinerPage = await joiner.newPage()
    await cloudSignIn(joinerPage, hosted, `sam@${domain}`)
    await expect(joinerPage.getByRole('link', { name: /Acme Inc\./ })).toContainText('Member')
    await joiner.close()

    await page.getByRole('button', { name: `Remove ${domain}` }).click()
    await expect(page.getByText(domain, { exact: true })).toHaveCount(0)
  })

  test('registers a self-hosted server and watches it go active', async ({ page }) => {
    await cloudSignIn(page, hosted)
    await page.getByRole('link', { name: 'Self-host' }).click()
    await expect(page.getByRole('heading', { name: 'Self-host Carrack' })).toBeVisible()

    const slug = unique('srv')
    await page.getByRole('button', { name: 'Register a server' }).first().click()
    await page.getByLabel('Name', { exact: true }).fill(`Server ${slug}`)
    await page.getByRole('button', { name: 'Register', exact: true }).click()
    await expect(page).toHaveURL(`${hosted}/self-host/server-${slug}`)

    const token = await page.getByTestId('registration-token').inputValue()
    expect(token).toMatch(/^ckr_/)
    await page.getByLabel("Your server's public URL").fill('https://registry.example.com')
    const snippet = page.locator('pre').filter({ hasText: 'docker run' })
    await expect(snippet).toContainText(`CARRACK_CLOUD_REGISTRATION_TOKEN=${token}`)
    await expect(snippet).toContainText(`CARRACK_CLOUD_URL=${new URL(cloudApi).origin}`)
    await expect(snippet).toContainText('CARRACK_PUBLIC_URL=https://registry.example.com')
    await expect(snippet).toContainText('CARRACK_ENCRYPTION_KEY=')
    await expect(page.locator('[data-state="pending"]')).toBeVisible()

    // Start the server as the docker run would, with the snippet's encryption key.
    const key = (await snippet.textContent())!.match(/CARRACK_ENCRYPTION_KEY=(\S+)/)![1]!
    const server = startLinkedServer(token, key)
    try {
      await expect(page.locator('[data-state="active"]')).toBeVisible({ timeout: 30_000 })
      await expect(page.getByText(server.url, { exact: true })).toBeVisible()
      const open = page.getByRole('link', { name: 'Open dashboard' })
      await expect(open).toHaveAttribute('href', linked(`server-${slug}`))
      await open.click()
      await expect(page.getByRole('heading', { name: `Sign in to Server ${slug}` })).toBeVisible()
      await expect(page.getByRole('button', { name: 'Sign in with Carrack Cloud' })).toBeEnabled()
    } finally {
      server.stop()
    }
  })
})

test.describe('linked', () => {
  test('signs in through Carrack Cloud and lists the server’s orgs, without org creation', async ({ page }) => {
    await cloudSignIn(page, linked())
    await expect(page.getByText('Organizations on localhost:')).toBeVisible()
    await expect(page.getByRole('button', { name: 'Create an org' })).toHaveCount(0)
    await expect(page.getByRole('link', { name: 'Self-host' })).toHaveCount(0)
    await page.getByRole('link', { name: /^Umbrella umbrella/ }).click()
    await expect(page).toHaveURL(`${linked()}/umbrella`)
    await expect(page.getByRole('heading', { name: 'Registries', exact: true })).toBeVisible()
    await page.goto(`${linked()}/acme`)
    await expect(page.getByRole('heading', { name: 'You are not a member of acme' })).toBeVisible()
  })
})
