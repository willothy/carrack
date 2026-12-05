import { type ChildProcess, spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { expect, test } from '@playwright/test'
import { dexSignIn, seeded } from './support'

/**
 * First-run setup from the dashboard, on a fresh server with its own dashboard: the setup token from the server's
 * log, the first org and its single sign-on (the dev Dex), the first sign-in, which becomes the instance
 * administrator, and garbage collection from the instance pages. Nobody signs in with an API token.
 */

const port = process.env.CARRACK_DEV_SETUP_PORT ?? '5586'
const dashboardPort = process.env.CARRACK_DEV_SETUP_DASHBOARD_PORT ?? '5587'
const server = `http://localhost:${port}`
const dashboard = `http://localhost:${dashboardPort}`
const issuer = `http://localhost:${process.env.CARRACK_DEV_DEX_PORT ?? 5591}/dex`

let carrack: ChildProcess
let vite: ChildProcess
let dir: string
let setupToken: Promise<string>

test.beforeAll(async () => {
  test.setTimeout(180_000)
  // dev-carrack.sh runs the Dex this server signs in with.
  await seeded()
  dir = mkdtempSync(join(tmpdir(), 'carrack-setup-'))
  const binary = process.env.CARRACK_BIN ?? new URL('../../target/debug/carrack', import.meta.url).pathname
  carrack = spawn(binary, [], {
    stdio: ['ignore', 'pipe', 'pipe'],
    env: {
      ...process.env,
      NO_COLOR: '1',
      CARRACK_DATA_DIR: dir,
      CARRACK_LISTEN: `127.0.0.1:${port}`,
      CARRACK_PUBLIC_URL: server,
      CARRACK_DASHBOARD_ORIGINS: dashboard,
      CARRACK_ENCRYPTION_KEY: randomBytes(32).toString('base64'),
      CARRACK_OUTBOUND_ALLOW_CIDRS: '127.0.0.1/32,::1/128',
    },
  })
  setupToken = new Promise((resolve) => {
    let log = ''
    const read = (chunk: Buffer) => {
      log += chunk.toString()
      const match = log.match(/setup_token=(cky_[A-Za-z0-9_]+)/)
      if (match) resolve(match[1]!)
    }
    carrack.stdout!.on('data', read)
    carrack.stderr!.on('data', read)
  })
  vite = spawn('pnpm', ['dev', '--bypass-lock'], {
    stdio: 'ignore',
    env: { ...process.env, PORT: dashboardPort, CARRACK_API_URL: server },
  })
  await expect
    .poll(async () => (await fetch(`${dashboard}/favicon.svg`).catch(() => null))?.status ?? 0, { timeout: 120_000 })
    .toBe(200)
})

test.afterAll(() => {
  carrack?.kill()
  vite?.kill()
  if (dir) rmSync(dir, { recursive: true, force: true })
})

test('sets up a fresh server, makes the first person to sign in its administrator, and runs garbage collection', async ({ page }) => {
  test.setTimeout(120_000)
  await page.goto(`${dashboard}/sign-in?org=initech`)
  await expect(page.getByText('Single sign-on is not set up for initech')).toBeVisible()
  await expect(page.getByLabel('Sign in with an API token')).toHaveCount(0)
  await page.getByRole('link', { name: 'set up a new server' }).click()
  await expect(page).toHaveURL(`${dashboard}/setup`)

  await page.getByLabel('Setup token from the server log').fill('cky_wrong_0000000000000000000000000000000000000000')
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByText('That setup token is not valid')).toBeVisible()
  await page.getByLabel('Setup token from the server log').fill(await setupToken)
  await page.getByRole('button', { name: 'Continue' }).click()
  await expect(page.getByTestId('admin-token')).toHaveText(/^cky_/)

  await page.getByLabel('Name').fill('Initech')
  await page.getByRole('button', { name: 'Create organization' }).click()
  await expect(page.getByText(`${server}/auth/callback`)).toBeVisible()
  await page.getByLabel('Issuer URL').fill(issuer)
  await page.getByLabel('Client ID').fill('carrack')
  await page.getByLabel('Client secret').fill('carrack-client-secret')
  await page.getByLabel('Allowed email domains').fill('example.com')
  await page.getByRole('button', { name: 'Connect' }).click()

  await page.getByRole('button', { name: 'Continue with single sign-on' }).click()
  await expect(page).toHaveURL(/\/dex\//)
  await dexSignIn(page, 'grace@example.com')
  await expect(page).toHaveURL(`${dashboard}/initech`)
  await expect(page.getByText('You are this server’s instance administrator')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Switch organization' })).toContainText('Administrator')

  await page.getByRole('link', { name: 'Administrators' }).click()
  await expect(page.getByRole('cell', { name: /grace@example\.com/ })).toBeVisible()
  await page.getByRole('link', { name: 'Garbage collection' }).click()
  await page.getByRole('button', { name: 'Dry run' }).click()
  await expect(page.getByText('Dry run: nothing was deleted')).toBeVisible()
  await page.getByRole('button', { name: 'Run now' }).click()
  await page.getByRole('button', { name: 'Run garbage collection' }).click()
  await expect(page.getByText('Run finished')).toBeVisible()
  await expect(page.getByRole('row', { name: /Full.*manual/ }).first()).toContainText('Succeeded')

  // The claim worked once: setup cannot be redone, and its token signs nobody in.
  const again = await fetch(`${server}/setup`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ token: await setupToken }),
  })
  expect(again.status).toBe(401)
})
