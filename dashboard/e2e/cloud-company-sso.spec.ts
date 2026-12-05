import { readFileSync, writeFileSync } from 'node:fs'
import { type APIRequestContext, expect, test } from '@playwright/test'
import { cloudApi, cloudSeeded, cloudSignIn, hosted } from './support'

/**
 * Company single sign-on from the hosted dashboard (playwright.company-sso.config.ts): ada, who administers acme on
 * the hosted server, sets up her company at Carrack Cloud with Keycloak over SAML from acme's SSO page, proves her
 * domain, and tests the connection. Enforcement is refused while her own session came from an email link.
 */
const state = process.env.CARRACK_DEV_COMPANY_SSO_DIR ?? new URL('../.carrack-company-sso/', import.meta.url).pathname
const shots = process.env.SAML_SCREENSHOTS
const keycloak = () => readFileSync(`${state}/keycloak-url`, 'utf8').trim()

test.beforeAll(async () => {
  await cloudSeeded()
  await expect.poll(() => (() => { try { return keycloak() } catch { return '' } })(), { timeout: 180_000 }).not.toBe('')
})

/** What the company's IT admin does at Keycloak: a SAML client made from Carrack Cloud's SP metadata. */
async function registerAtKeycloak(request: APIRequestContext, spMetadataUrl: string) {
  const kc = keycloak()
  const login = await request.post(`${kc}/realms/master/protocol/openid-connect/token`, {
    form: { grant_type: 'password', client_id: 'admin-cli', username: 'admin', password: 'admin' },
  })
  const headers = { authorization: `Bearer ${(await login.json()).access_token}` }
  const metadata = await (await request.get(spMetadataUrl)).text()
  const converted = await request.post(`${kc}/admin/realms/acme/client-description-converter`, {
    headers: { ...headers, 'content-type': 'application/xml' },
    data: metadata,
  })
  expect(converted.ok()).toBe(true)
  const client = await converted.json()
  client.attributes = {
    ...client.attributes,
    'saml.client.signature': 'false',
    'saml.assertion.signature': 'true',
    saml_name_id_format: 'username',
    'saml.force.name.id.format': 'true',
  }
  client.frontchannelLogout = false
  client.protocolMappers = [
    { name: 'email', protocol: 'saml', protocolMapper: 'saml-user-property-mapper', config: { 'user.attribute': 'email', 'attribute.name': 'email' } },
    { name: 'name', protocol: 'saml', protocolMapper: 'saml-user-property-mapper', config: { 'user.attribute': 'firstName', 'attribute.name': 'name' } },
  ]
  const created = await request.post(`${kc}/admin/realms/acme/clients`, { headers, data: client })
  expect(created.status()).toBe(201)
}

test('an org admin sets up company SSO at Carrack Cloud from the org SSO page', async ({ page, request }) => {
  await cloudSignIn(page, hosted)
  await page.goto(`${hosted}/acme/sso`)
  await expect(page.getByRole('heading', { name: 'Company single sign-on' })).toBeVisible()
  await expect(page.getByText(/Carrack Cloud signs people in to this server/)).toBeVisible()

  // The console talks to Carrack Cloud with ada's cloud token: the one hosted sign-in got, or a new one from her cloud
  // session, which passes without a prompt.
  const connect = page.getByRole('button', { name: 'Connect to Carrack Cloud' })
  const name = page.getByLabel('Company name')
  await expect(connect.or(name)).toBeVisible()
  if (await connect.isVisible()) await connect.click()
  await expect(page).toHaveURL(`${hosted}/acme/sso`)
  await name.fill('Acme')
  await page.getByRole('button', { name: 'Add company' }).click()
  await expect(page.getByText('Created Acme')).toBeVisible()

  // The values for the IdP, ready to copy; IT registers Carrack Cloud at Keycloak with them.
  const acs = page.getByText(new RegExp(`^${cloudApi}/login/saml/[A-Za-z0-9_-]+/acs$`))
  await expect(acs).toBeVisible()
  await expect(page.getByRole('button', { name: 'Copy acs url' })).toBeVisible()
  const spMetadata = (await acs.textContent())!.replace(/\/acs$/, '/metadata')
  await registerAtKeycloak(request, spMetadata)
  await page.getByPlaceholder('https://idp.example.com/saml/metadata').fill(`${keycloak()}/realms/acme/protocol/saml/descriptor`)
  await expect(page.getByLabel('Groups attribute')).toHaveCount(0)
  await page.getByRole('button', { name: 'Enable single sign-on' }).click()
  await expect(page.getByText('Enabled single sign-on')).toBeVisible()
  await expect(page.getByText(`${keycloak()}/realms/acme`, { exact: true })).toBeVisible()
  await expect(page.getByText(/Signing certificates \(1\)/)).toBeVisible()

  // Enforcement waits for a verified domain; the domain is proven with a TXT record.
  const company = page.getByRole('region', { name: 'Company single sign-on' })
  await expect(company.getByText('Verify a domain first.')).toBeVisible()
  await company.getByLabel('Add a domain').fill('example.com')
  await company.getByRole('button', { name: 'Add domain' }).click()
  await expect(company.getByText('_carrack-verification.example.com')).toBeVisible()
  const value = (await company.getByText(/^carrack-verification=/).textContent())!.trim()
  writeFileSync(`${state}/dns.json`, JSON.stringify({ '_carrack-verification.example.com': [value] }))
  await company.getByRole('button', { name: 'Verify' }).click()
  await expect(company.getByText('Verified', { exact: true })).toBeVisible()

  // A test sign-in goes to Keycloak and back, showing who Carrack Cloud would sign in; nobody is signed in.
  await page.getByRole('button', { name: 'Test connection' }).click()
  await page.getByLabel('Username or email').fill('ada')
  await page.getByLabel('Password', { exact: true }).fill('password')
  await page.getByRole('button', { name: 'Sign In' }).click()
  await expect(page).toHaveURL(/\/acme\/sso\?sso_test=ok/)
  await expect(page.getByText('Test sign-in succeeded')).toBeVisible()
  await expect(page.getByRole('status').getByText('ada@example.com')).toBeVisible()
  if (shots) await page.screenshot({ path: `${shots}/company-sso.png`, fullPage: true })

  // ada signed in with an email link, so requiring company SSO would lock her out; the cloud says so.
  await company.getByRole('button', { name: 'Require SSO' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Require SSO' }).click()
  await expect(page.getByText(/did not sign in through the company's SSO/)).toBeVisible()
})
