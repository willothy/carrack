import { createHash, createHmac } from 'node:crypto'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type APIRequestContext, expect, type Page } from '@playwright/test'

export const state = process.env.CARRACK_DEV_DIR ?? new URL('../.carrack/', import.meta.url).pathname
/** The seeded Carrack; dev-carrack.sh listens on CARRACK_DEV_PORT. */
export const carrack = process.env.CARRACK_API_URL ?? `http://localhost:${process.env.CARRACK_DEV_PORT ?? 5480}`

export async function seeded() {
  // dev-carrack.sh answers health checks before it finishes publishing the seed packages.
  await expect.poll(() => existsSync(`${state}/seeded`), { timeout: 300_000 }).toBe(true)
}

/** The instance administrator token dev-carrack.sh bootstraps with; it administers every org. */
export const instanceToken = () => readFileSync(`${state}/bootstrap-token`, 'utf8').trim()

/** Dex's password page (dev-carrack.sh), reached through the org's single sign-on. */
export async function dexSignIn(page: Page, email: string) {
  await page.locator('input[name=login]').fill(email)
  await page.locator('input[name=password]').fill('password')
  await page.locator('button[type=submit]').click()
}

/**
 * Signs in to `org` through its single sign-on (Dex) as `email`, the only way into a self-hosted dashboard: API tokens
 * are for the CLI. ada@example.com, invited as acme's admin, also holds the instance administrator role, granted here
 * with the bootstrap token once her user exists.
 */
export async function signIn(page: Page, email = 'ada@example.com', org = 'acme') {
  await page.goto(`/sign-in?org=${org}`)
  const sso = page.getByRole('button', { name: 'Continue with single sign-on' })
  // A click before hydration is lost, so click until the page leaves for Dex, however long the redirect takes on a
  // cold start: once the page is leaving, there is no button left to click.
  await expect(async () => {
    if (await sso.isVisible()) await sso.click({ timeout: 1000 })
    await expect(page).toHaveURL(/\/dex\//, { timeout: 2000 })
  }).toPass({ timeout: 60_000 })
  await dexSignIn(page, email)
  await expect(page).toHaveURL(new RegExp(`/${org}$`))
  if (email === 'ada@example.com') await makeInstanceAdmin(page, email, org)
}

/** Grants `email` the instance administrator role, then lets the dashboard reread who the session is. */
async function makeInstanceAdmin(page: Page, email: string, org: string) {
  const headers = { authorization: `Bearer ${instanceToken()}` }
  const members = (await (await page.request.get(`${carrack}/api/v1/orgs/${org}/members`, { headers })).json()) as { user: { id: string; email: string } }[]
  const user = members.find((m) => m.user.email === email)!.user
  const granted = await page.request.put(`${carrack}/api/v1/instance/admins/${user.id}`, { headers })
  expect([200, 201]).toContain(granted.status())
  if (granted.status() === 201) {
    await page.goto('/orgs?all=true')
    await expect(page.getByRole('link', { name: 'Garbage collection' })).toBeVisible()
    await page.goto(`/${org}`)
    await expect(page).toHaveURL(new RegExp(`/${org}$`))
  }
}

/** Signs in through the org's single sign-on at Keycloak (scripts/dev-saml.sh) and lands on the org. */
export async function ssoSignIn(page: Page, username: string, org = 'acme') {
  await page.goto(`/sign-in?org=${org}`)
  await page.getByRole('button', { name: /single sign-on|SSO/i }).first().click()
  await page.getByLabel('Username or email').fill(username)
  await page.getByLabel('Password', { exact: true }).fill('password')
  await page.getByRole('button', { name: 'Sign In' }).click()
  await expect(page).toHaveURL(new RegExp(`/${org}$`), { timeout: 30_000 })
}

const digest = (data: Buffer | string) => `sha256:${createHash('sha256').update(data).digest('hex')}`

/**
 * Pushes a one-layer image to `acme/containers/<repo>` and removes its tag, leaving an untagged manifest that
 * retention can judge. Returns the manifest digest.
 */
export async function pushUntagged(request: APIRequestContext, repo: string): Promise<string> {
  const headers = { authorization: `Basic ${Buffer.from(`e2e:${instanceToken()}`).toString('base64')}` }
  const config = Buffer.from(JSON.stringify({ architecture: 'arm64', os: 'linux', created: new Date().toISOString() }))
  const layer = Buffer.from(`layer pushed at ${Date.now()}`)
  for (const blob of [config, layer]) {
    const response = await request.post(`${carrack}/v2/acme/containers/${repo}/blobs/uploads/?digest=${digest(blob)}`, { headers, data: blob })
    expect(response.status()).toBe(201)
  }
  const manifest = JSON.stringify({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.manifest.v1+json',
    config: { mediaType: 'application/vnd.oci.image.config.v1+json', digest: digest(config), size: config.length },
    layers: [{ mediaType: 'application/vnd.oci.image.layer.v1.tar', digest: digest(layer), size: layer.length }],
  })
  const tag = `rc-${Date.now()}`
  const put = await request.put(`${carrack}/v2/acme/containers/${repo}/manifests/${tag}`, {
    headers: { ...headers, 'content-type': 'application/vnd.oci.image.manifest.v1+json' },
    data: manifest,
  })
  expect(put.status()).toBe(201)
  expect((await request.delete(`${carrack}/v2/acme/containers/${repo}/manifests/${tag}`, { headers })).status()).toBe(202)
  return digest(manifest)
}

/**
 * The cloud-mode dashboard and scripts/dev-cloud.sh's Carrack Cloud: the hosted dashboard is localhost (the primary
 * host) and linked servers are <slug>.carrack.localhost, both on DASHBOARD_CLOUD_PORT.
 */
export const cloudDashboardPort = process.env.DASHBOARD_CLOUD_PORT ?? '3481'
export const cloudState = process.env.CARRACK_DEV_CLOUD_DIR ?? new URL('../.carrack-cloud/', import.meta.url).pathname
export const cloudApi = `http://localhost:${process.env.CARRACK_DEV_CLOUD_PORT ?? 5581}`
export const hosted = `http://localhost:${cloudDashboardPort}`
export const linked = (slug = 'umbrella') => `http://${slug}.carrack.localhost:${cloudDashboardPort}`
export const adaState = `${cloudState}/ada-browser.json`
export const unique = (prefix: string) => `${prefix}${Date.now().toString(36)}${Math.floor(Math.random() * 1296).toString(36)}`

export async function cloudSeeded() {
  await expect.poll(() => existsSync(`${cloudState}/seeded`), { timeout: 300_000 }).toBe(true)
}

/** Sign-in links the dev cloud logged for `email`, oldest first. */
function signInLinks(email: string): string[] {
  const log = existsSync(`${cloudState}/cloud.log`) ? readFileSync(`${cloudState}/cloud.log`, 'utf8') : ''
  const pattern = new RegExp(`${cloudApi.replace(/[.:/]/g, '\\$&')}/login/email/verify\\?token=[A-Za-z0-9_-]+`, 'g')
  return log
    .split('\n')
    .filter((line) => line.includes(email))
    .flatMap((line) => line.match(pattern) ?? [])
}

/** On Carrack Cloud's sign-in page: asks for an email link, takes it from the dev cloud's log, and follows it. */
export async function cloudEmailSignIn(page: Page, email: string) {
  const before = signInLinks(email).length
  await page.getByLabel('Email', { exact: true }).fill(email)
  await page.getByRole('button', { name: 'Email me a sign-in link' }).click()
  await expect(page.getByRole('heading', { name: 'Check your email' })).toBeVisible()
  await expect.poll(() => signInLinks(email).length).toBeGreaterThan(before)
  await page.goto(signInLinks(email).at(-1)!)
  await page.getByRole('button', { name: 'Sign in to Carrack' }).click()
}

/**
 * Signs in through Carrack Cloud from a cloud-mode dashboard and lands on the org picker: by email on the hosted
 * dashboard, which signs in at the cloud first, or with the linked server's own button. A browser that already has a
 * cloud session (ada's storage state) passes the cloud without a prompt. `secondFactor` answers the cloud's
 * two-factor page for an account that has it on.
 */
export async function cloudSignIn(page: Page, base: string, email = 'ada@example.com', secondFactor?: (page: Page) => Promise<void>) {
  await page.goto(`${base}/sign-in`)
  const button = page.getByRole('button', { name: base === hosted ? 'Continue with email' : 'Sign in with Carrack Cloud' })
  await expect(button).toBeEnabled({ timeout: 30_000 })
  // A click before hydration is lost, so retry until the page leaves sign-in.
  await expect(async () => {
    if (new URL(page.url()).pathname === '/sign-in') await button.click({ timeout: 1000 })
    await expect(page).not.toHaveURL(/\/sign-in/, { timeout: 3000 })
  }).toPass()
  await page.waitForURL((url) => url.origin === new URL(cloudApi).origin || url.pathname === '/orgs')
  if (page.url().startsWith(cloudApi)) await cloudEmailSignIn(page, email)
  if (secondFactor) {
    await expect(page).toHaveURL(new RegExp(`^${cloudApi}/login/two-factor`))
    await secondFactor(page)
  }
  await expect(page).toHaveURL(`${base}/orgs`)
}

/**
 * Starts a Carrack server the way the Self-host area's docker run does (cloud mode, a registration token, an
 * encryption key) on CARRACK_DEV_EXTRA_PORT; it registers with the cloud in the background.
 */
export function startLinkedServer(token: string, encryptionKey: string): { url: string; stop: () => void } {
  const port = process.env.CARRACK_DEV_EXTRA_PORT ?? '5585'
  const url = `http://localhost:${port}`
  const dir = mkdtempSync(join(tmpdir(), 'carrack-linked-'))
  const binary = process.env.CARRACK_BIN ?? new URL('../../target/debug/carrack', import.meta.url).pathname
  const child = spawn(binary, [], {
    stdio: 'ignore',
    env: {
      ...process.env,
      CARRACK_DATA_DIR: dir,
      CARRACK_LISTEN: `127.0.0.1:${port}`,
      CARRACK_PUBLIC_URL: url,
      CARRACK_CLOUD_URL: cloudApi,
      CARRACK_CLOUD_REGISTRATION_TOKEN: token,
      CARRACK_ENCRYPTION_KEY: encryptionKey,
    },
  })
  return {
    url,
    stop: () => {
      child.kill()
      rmSync(dir, { recursive: true, force: true })
    },
  }
}

/** The RFC 6238 code (SHA-1, 6 digits, 30-second steps) an authenticator app shows for a base32 `secret`, `steps` from now. */
export function totp(secret: string, steps = 0): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  let bits = ''
  for (const char of secret.replace(/[\s=]/g, '').toUpperCase()) bits += alphabet.indexOf(char).toString(2).padStart(5, '0')
  const key = Buffer.from(bits.match(/.{8}/g)!.map((byte) => Number.parseInt(byte, 2)))
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + steps))
  const mac = createHmac('sha1', key).update(counter).digest()
  const offset = mac[mac.length - 1]! & 0xf
  return ((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).toString().padStart(6, '0')
}
