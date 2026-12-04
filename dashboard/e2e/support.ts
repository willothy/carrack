import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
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

/** The cloud-mode dashboard and the stand-ins from e2e/stand-in.ts (or the real cloud, when pointed at it). */
export const cloudDashboardPort = process.env.DASHBOARD_CLOUD_PORT ?? '3481'
export const cloudApi = process.env.GANTRY_CLOUD_URL ?? `http://localhost:${process.env.STANDIN_CLOUD_PORT ?? 5581}`
export const hosted = `http://app.localhost:${cloudDashboardPort}`
export const linked = (slug = 'umbrella') => `http://${slug}.gantry.localhost:${cloudDashboardPort}`
export const unique = (prefix: string) => `${prefix}${Date.now().toString(36)}${Math.floor(Math.random() * 1296).toString(36)}`

/** Signs in through Gantry Cloud from a cloud-mode dashboard and lands on the org picker. */
export async function cloudSignIn(page: Page, base: string, email = 'ada@example.com') {
  await page.goto(`${base}/sign-in`)
  const button = page.getByRole('button', { name: 'Sign in with Gantry Cloud' })
  // A click before hydration is lost, so retry until the page leaves sign-in.
  await expect(async () => {
    await button.click({ timeout: 1000 })
    await expect(page).not.toHaveURL(/\/sign-in/, { timeout: 1000 })
  }).toPass()
  const email_ = page.getByLabel('Email')
  if (await email_.isVisible().catch(() => false)) {
    await email_.fill(email)
    await page.getByRole('button', { name: 'Continue' }).click()
  }
  await expect(page).toHaveURL(`${base}/orgs`)
}
