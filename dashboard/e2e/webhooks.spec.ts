import { createHmac } from 'node:crypto'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { expect, test } from '@playwright/test'
import { carrack, instanceToken, seeded, signIn } from './support'

type Received = { event: string; id: string; signature: string; body: string }

/** An endpoint on this machine (the dev server allows 127.0.0.1) that records requests and answers `status`. */
async function receiver() {
  const received: Received[] = []
  const state = { status: 200 }
  const server: Server = createServer((req, res) => {
    let body = ''
    req.on('data', (chunk) => (body += chunk))
    req.on('end', () => {
      received.push({
        event: String(req.headers['carrack-event']),
        id: String(req.headers['carrack-event-id']),
        signature: String(req.headers['carrack-signature']),
        body,
      })
      res.writeHead(state.status).end(state.status === 200 ? 'ok' : 'endpoint down')
    })
  })
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve))
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/hook`
  return { url, received, state, close: () => new Promise((resolve) => server.close(resolve)) }
}

/** Whether some `v1` signature in the header is the HMAC of `t.body` with `secret`. */
function signedWith({ signature, body }: Received, secret: string) {
  const t = /t=(\d+)/.exec(signature)?.[1]
  const expected = createHmac('sha256', secret).update(`${t}.${body}`).digest('hex')
  return [...signature.matchAll(/v1=([0-9a-f]+)/g)].some((m) => m[1] === expected)
}

test('creates a webhook, shows its secret once, tests it, redelivers, rotates, disables, and deletes it', async ({ page, request }) => {
  await seeded()
  const endpoint = await receiver()
  try {
    const auth = { authorization: `Bearer ${instanceToken()}` }
    // Leftovers of an earlier run would make the list ambiguous.
    const existing = await (await request.get(`${carrack}/api/v1/orgs/acme/webhooks`, { headers: auth })).json()
    for (const hook of existing as { id: string; description: string | null }[]) {
      if (hook.description === 'playwright') await request.delete(`${carrack}/api/v1/orgs/acme/webhooks/${hook.id}`, { headers: auth })
    }
    await signIn(page)
    await page.getByRole('link', { name: 'Webhooks' }).click()
    await expect(page.getByRole('heading', { name: 'Webhooks', exact: true })).toBeVisible()

    await page.getByRole('button', { name: 'New webhook' }).first().click()
    const dialog = page.getByRole('dialog')
    await dialog.getByLabel('Payload URL').fill(endpoint.url)
    await dialog.getByLabel('Description').fill('playwright')
    await dialog.getByLabel('Registry and package filter').fill('containers/*')
    await dialog.getByRole('checkbox', { name: 'All security events' }).click()
    await expect(dialog.getByRole('checkbox', { name: 'token.create' })).toBeChecked()
    await dialog.getByRole('button', { name: 'Create webhook' }).click()

    await expect(dialog.getByRole('heading', { name: 'Webhook created' })).toBeVisible()
    const secret = await dialog.getByTestId('webhook-secret').inputValue()
    expect(secret).toMatch(/^ckw_/)
    await dialog.getByRole('button', { name: 'Done' }).click()
    await expect(page).toHaveURL(/\/acme\/webhooks\/[0-9a-z]+$/)
    const title = page.getByRole('heading', { level: 1 })
    await expect(title).toContainText(endpoint.url)
    await expect(title).toContainText('Active')
    await expect(page.getByText('token.*')).toBeVisible()
    const webhookId = page.url().split('/').pop()!

    // The secret is not shown again anywhere.
    const listed = await request.get(`${carrack}/api/v1/orgs/acme/webhooks/${webhookId}`, { headers: auth })
    expect(await listed.json()).not.toHaveProperty('secret')

    await page.getByRole('button', { name: 'Send test' }).click()
    await expect(page.getByText(/Test delivered: 200/)).toBeVisible()
    // Tests in parallel create tokens, so token.create deliveries can land after the ping.
    const firstPing = endpoint.received.findLast((r) => r.event === 'ping')
    expect(firstPing).toBeDefined()
    expect(signedWith(firstPing!, secret)).toBe(true)

    // A real event: creating a token is token.create. Other tests create tokens too, so pick ours by name.
    const name = `hook-${Date.now()}`
    const created = await request.post(`${carrack}/api/v1/orgs/acme/tokens`, {
      headers: auth,
      data: { name, grants: [{ registries: '*', actions: ['read'] }], user_bound: false },
    })
    expect(created.status()).toBe(201)
    const ours = () => endpoint.received.filter((r) => r.event === 'token.create' && JSON.parse(r.body).data?.name === name)
    await expect.poll(() => ours().length, { timeout: 15_000 }).toBe(1)
    const tokenEvent = ours()[0]!
    expect(signedWith(tokenEvent, secret)).toBe(true)
    const rows = page.getByTestId('delivery-attempt')
    const ourRow = rows.filter({ has: page.getByTitle(`Event ${tokenEvent.id}`) })
    await expect(ourRow).toHaveCount(1, { timeout: 15_000 })

    // A failing endpoint shows in the log.
    endpoint.state.status = 500
    await page.getByRole('button', { name: 'Send test' }).click()
    await expect(page.getByText(/Test failed: 500/)).toBeVisible()
    const failedPing = rows.filter({ hasText: 'ping' }).filter({ hasText: '500' })
    await expect(failedPing.first()).toContainText('endpoint down')
    endpoint.state.status = 200

    await ourRow.getByRole('button', { name: 'Redeliver' }).click()
    await expect.poll(() => ours().length, { timeout: 15_000 }).toBe(2)
    expect(ours()[1]!.id).toBe(tokenEvent.id)

    await page.getByRole('button', { name: 'More actions' }).click()
    await page.getByRole('menuitem', { name: 'Rotate secret' }).click()
    await page.getByRole('dialog').getByRole('button', { name: 'Rotate secret' }).click()
    const rotated = await page.getByTestId('webhook-secret').inputValue()
    expect(rotated).not.toBe(secret)
    await page.getByRole('dialog').getByRole('button', { name: 'Done' }).click()
    await expect(page.getByText(/Signs until/)).toBeVisible()
    await page.getByRole('button', { name: 'Send test' }).click()
    await expect(page.getByText(/Test delivered: 200/).first()).toBeVisible()
    const ping = endpoint.received.findLast((r) => r.event === 'ping')!
    expect(signedWith(ping, rotated) && signedWith(ping, secret)).toBe(true)

    await page.getByRole('button', { name: 'Disable' }).click()
    await expect(title).toContainText('Disabled')
    await page.getByRole('button', { name: 'Enable' }).click()
    await expect(title).toContainText('Active')

    await page.getByRole('button', { name: 'More actions' }).click()
    await page.getByRole('menuitem', { name: 'Delete' }).click()
    await page.getByRole('alertdialog').getByRole('button', { name: 'Delete webhook' }).click()
    await expect(page).toHaveURL(/\/acme\/webhooks$/)
    await expect(page.getByText(endpoint.url)).toHaveCount(0)
  } finally {
    await endpoint.close()
  }
})
