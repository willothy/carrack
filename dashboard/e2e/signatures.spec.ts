import { createHash, generateKeyPairSync } from 'node:crypto'
import { type APIRequestContext, expect, test } from '@playwright/test'
import { gantry, instanceToken, seeded, signIn, unique } from './support'

const digest = (data: Buffer | string) => `sha256:${createHash('sha256').update(data).digest('hex')}`

/** Pushes a one-layer image to `acme/<registry>/<repo>:<tag>` and returns its digest. */
async function pushImage(request: APIRequestContext, registry: string, repo: string, tag: string): Promise<string> {
  const headers = { authorization: `Basic ${Buffer.from(`e2e:${instanceToken()}`).toString('base64')}` }
  const config = Buffer.from(JSON.stringify({ architecture: 'arm64', os: 'linux', created: new Date().toISOString() }))
  const layer = Buffer.from(`layer of ${repo}:${tag} at ${Date.now()}`)
  for (const blob of [config, layer]) {
    const response = await request.post(`${gantry}/v2/acme/${registry}/${repo}/blobs/uploads/?digest=${digest(blob)}`, { headers, data: blob })
    expect(response.status()).toBe(201)
  }
  const manifest = JSON.stringify({
    schemaVersion: 2,
    mediaType: 'application/vnd.oci.image.manifest.v1+json',
    config: { mediaType: 'application/vnd.oci.image.config.v1+json', digest: digest(config), size: config.length },
    layers: [{ mediaType: 'application/vnd.oci.image.layer.v1.tar', digest: digest(layer), size: layer.length }],
  })
  const put = await request.put(`${gantry}/v2/acme/${registry}/${repo}/manifests/${tag}`, {
    headers: { ...headers, 'content-type': 'application/vnd.oci.image.manifest.v1+json' },
    data: manifest,
  })
  expect(put.status()).toBe(201)
  return digest(manifest)
}

test.beforeAll(seeded)

test('edits a signature policy, lists violations, and badges image versions', async ({ page, request }) => {
  const registry = unique('signed')
  const created = await request.post(`${gantry}/api/v1/orgs/acme/registries`, {
    headers: { authorization: `Bearer ${instanceToken()}` },
    data: { slug: registry, format: 'oci' },
  })
  expect(created.status()).toBe(201)
  const image = await pushImage(request, registry, 'api', 'v1')
  const pem = generateKeyPairSync('ec', { namedCurve: 'P-256' }).publicKey.export({ type: 'spki', format: 'pem' }).toString()

  await signIn(page, instanceToken())
  await page.goto(`/acme/registries/${registry}?tab=signatures`)
  await expect(page.getByText('Without a policy every manifest is served.')).toBeVisible()
  await page.getByRole('button', { name: 'Audit', exact: true }).click()
  await expect(page.getByText('Trust at least one key or keyless identity.')).toBeVisible()
  await page.getByRole('button', { name: 'Add key' }).click()
  await page.getByLabel('Key name').fill('ci')
  await page.getByLabel('PEM public key').fill(pem)
  await page.getByRole('button', { name: 'Create policy' }).click()
  await expect(page.getByText('Signature policy saved')).toBeVisible()

  // Listing the repository checks its versions against the new policy.
  await page.goto(`/acme/registries/${registry}/packages/api`)
  const badge = page.getByText('Unsigned', { exact: true })
  await expect(badge).toBeVisible()
  await badge.hover()
  await expect(page.getByText('No signature found. Served, but recorded as a violation.')).toBeVisible()

  await page.goto(`/acme/registries/${registry}?tab=signatures`)
  await expect(page.getByRole('status').filter({ hasText: '1 manifest would be refused' })).toBeVisible()
  await expect(page.getByTitle(image)).toBeVisible()

  await page.getByRole('button', { name: 'Enforce', exact: true }).click()
  await page.getByRole('button', { name: 'Save policy' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Enforce' }).click()
  await expect(page.getByText('Signature policy saved')).toBeVisible()
  const policy = await request.get(`${gantry}/api/v1/orgs/acme/registries/${registry}/signature-policy`, {
    headers: { authorization: `Bearer ${instanceToken()}` },
  })
  expect(await policy.json()).toMatchObject({ mode: 'enforce', keys: [{ name: 'ci' }], identities: [] })

  await page.getByRole('button', { name: 'Off', exact: true }).click()
  await page.getByRole('button', { name: 'Turn off' }).click()
  await expect(page.getByText('Signature policy removed')).toBeVisible()
  await expect(page.getByText('Without a policy every manifest is served.')).toBeVisible()
})
