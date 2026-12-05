import { createHash } from 'node:crypto'
import { spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { type APIRequestContext, expect, type Page } from '@playwright/test'

export const state = process.env.GANTRY_DEV_DIR ?? new URL('../.gantry/', import.meta.url).pathname
/** The seeded Gantry; dev-gantry.sh listens on GANTRY_DEV_PORT. */
export const gantry = process.env.GANTRY_API_URL ?? `http://localhost:${process.env.GANTRY_DEV_PORT ?? 5480}`

export async function seeded() {
  // dev-gantry.sh answers health checks before it finishes publishing the seed packages.
  await expect.poll(() => existsSync(`${state}/seeded`), { timeout: 300_000 }).toBe(true)
}

/** The instance administrator token dev-gantry.sh bootstraps with; it administers every org. */
export const instanceToken = () => readFileSync(`${state}/bootstrap-token`, 'utf8').trim()

export async function signIn(page: Page, token: string, org = 'acme') {
  await page.goto(`/sign-in?org=${org}`)
  const tokenInput = page.getByLabel('Sign in with an API token')
  const signInButton = page.getByRole('button', { name: 'Sign in', exact: true })
  // Typing before hydration is lost, so retry until the form reacts.
  await expect(async () => {
    await tokenInput.fill(token)
    await expect(signInButton).toBeEnabled({ timeout: 500 })
  }).toPass()
  await signInButton.click()
  await expect(page).toHaveURL(new RegExp(`/${org}$`))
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
    const response = await request.post(`${gantry}/v2/acme/containers/${repo}/blobs/uploads/?digest=${digest(blob)}`, { headers, data: blob })
    expect(response.status()).toBe(201)
  }
  const manifest = JSON.stringify({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.manifest.v1+json',
    config: { mediaType: 'application/vnd.oci.image.config.v1+json', digest: digest(config), size: config.length },
    layers: [{ mediaType: 'application/vnd.oci.image.layer.v1.tar', digest: digest(layer), size: layer.length }],
  })
  const tag = `rc-${Date.now()}`
  const put = await request.put(`${gantry}/v2/acme/containers/${repo}/manifests/${tag}`, {
    headers: { ...headers, 'content-type': 'application/vnd.oci.image.manifest.v1+json' },
    data: manifest,
  })
  expect(put.status()).toBe(201)
  expect((await request.delete(`${gantry}/v2/acme/containers/${repo}/manifests/${tag}`, { headers })).status()).toBe(202)
  return digest(manifest)
}

/**
 * The cloud-mode dashboard and scripts/dev-cloud.sh's Gantry Cloud: the hosted dashboard is localhost (the primary
 * host) and linked servers are <slug>.gantry.localhost, both on DASHBOARD_CLOUD_PORT.
 */
export const cloudDashboardPort = process.env.DASHBOARD_CLOUD_PORT ?? '3481'
export const cloudState = process.env.GANTRY_DEV_CLOUD_DIR ?? new URL('../.gantry-cloud/', import.meta.url).pathname
export const cloudApi = `http://localhost:${process.env.GANTRY_DEV_CLOUD_PORT ?? 5581}`
export const hosted = `http://localhost:${cloudDashboardPort}`
export const linked = (slug = 'umbrella') => `http://${slug}.gantry.localhost:${cloudDashboardPort}`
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

/** On Gantry Cloud's sign-in page: asks for an email link, takes it from the dev cloud's log, and follows it. */
export async function cloudEmailSignIn(page: Page, email: string) {
  const before = signInLinks(email).length
  await page.getByLabel('Email', { exact: true }).fill(email)
  await page.getByRole('button', { name: 'Email me a sign-in link' }).click()
  await expect(page.getByRole('heading', { name: 'Check your email' })).toBeVisible()
  await expect.poll(() => signInLinks(email).length).toBeGreaterThan(before)
  await page.goto(signInLinks(email).at(-1)!)
  await page.getByRole('button', { name: 'Sign in to Gantry' }).click()
}

/**
 * Signs in through Gantry Cloud from a cloud-mode dashboard and lands on the org picker: by email on the hosted
 * dashboard, which signs in at the cloud first, or with the linked server's own button. A browser that already has a
 * cloud session (ada's storage state) passes the cloud without a prompt.
 */
export async function cloudSignIn(page: Page, base: string, email = 'ada@example.com') {
  await page.goto(`${base}/sign-in`)
  const button = page.getByRole('button', { name: base === hosted ? 'Continue with email' : 'Sign in with Gantry Cloud' })
  await expect(button).toBeEnabled({ timeout: 30_000 })
  // A click before hydration is lost, so retry until the page leaves sign-in.
  await expect(async () => {
    if (new URL(page.url()).pathname === '/sign-in') await button.click({ timeout: 1000 })
    await expect(page).not.toHaveURL(/\/sign-in/, { timeout: 3000 })
  }).toPass()
  await page.waitForURL((url) => url.origin === new URL(cloudApi).origin || url.pathname === '/orgs')
  if (page.url().startsWith(cloudApi)) await cloudEmailSignIn(page, email)
  await expect(page).toHaveURL(`${base}/orgs`)
}

/**
 * Starts a Gantry server the way the Self-host area's docker run does (cloud mode, a registration token, an
 * encryption key) on GANTRY_DEV_EXTRA_PORT; it registers with the cloud in the background.
 */
export function startLinkedServer(token: string, encryptionKey: string): { url: string; stop: () => void } {
  const port = process.env.GANTRY_DEV_EXTRA_PORT ?? '5585'
  const url = `http://localhost:${port}`
  const dir = mkdtempSync(join(tmpdir(), 'gantry-linked-'))
  const binary = process.env.GANTRY_BIN ?? new URL('../../target/debug/gantry', import.meta.url).pathname
  const child = spawn(binary, [], {
    stdio: 'ignore',
    env: {
      ...process.env,
      GANTRY_DATA_DIR: dir,
      GANTRY_LISTEN: `127.0.0.1:${port}`,
      GANTRY_PUBLIC_URL: url,
      GANTRY_CLOUD_URL: cloudApi,
      GANTRY_CLOUD_REGISTRATION_TOKEN: token,
      GANTRY_ENCRYPTION_KEY: encryptionKey,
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
