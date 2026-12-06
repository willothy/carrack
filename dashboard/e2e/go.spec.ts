import { crc32 } from 'node:zlib'
import { expect, test } from '@playwright/test'
import { carrack, instanceToken, seeded, signIn } from './support'

test.beforeAll(seeded)

/** A module zip of stored (uncompressed) files under `<module>@<version>/`, as `PUT .../@v/<version>.zip` takes. */
function moduleZip(module: string, version: string, files: Record<string, string>): Buffer {
  const locals: Buffer[] = []
  const central: Buffer[] = []
  let offset = 0
  for (const [path, text] of Object.entries(files)) {
    const name = Buffer.from(`${module}@${version}/${path}`)
    const data = Buffer.from(text)
    const header = (signature: number, size: number) => {
      const b = Buffer.alloc(size)
      b.writeUInt32LE(signature, 0)
      return b
    }
    const local = header(0x04034b50, 30)
    local.writeUInt16LE(20, 4)
    local.writeUInt32LE(crc32(data), 14)
    local.writeUInt32LE(data.length, 18)
    local.writeUInt32LE(data.length, 22)
    local.writeUInt16LE(name.length, 26)
    const entry = header(0x02014b50, 46)
    entry.writeUInt16LE(20, 4)
    entry.writeUInt16LE(20, 6)
    entry.writeUInt32LE(crc32(data), 16)
    entry.writeUInt32LE(data.length, 20)
    entry.writeUInt32LE(data.length, 24)
    entry.writeUInt16LE(name.length, 28)
    entry.writeUInt32LE(offset, 42)
    locals.push(local, name, data)
    central.push(entry, name)
    offset += local.length + name.length + data.length
  }
  const directory = Buffer.concat(central)
  const end = Buffer.alloc(22)
  end.writeUInt32LE(0x06054b50, 0)
  end.writeUInt16LE(central.length / 2, 8)
  end.writeUInt16LE(central.length / 2, 10)
  end.writeUInt32LE(directory.length, 12)
  end.writeUInt32LE(offset, 16)
  return Buffer.concat([...locals, directory, end])
}

test('creates a Go registry, shows its GOPROXY setup, and shows published versions with go get, hashes, and retractions', async ({ page, request }) => {
  const slug = `gomods-${Date.now()}`
  const module = 'corp.example/hello'
  await signIn(page)

  await page.getByRole('button', { name: 'New registry' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Name').fill(slug)
  await dialog.getByRole('group', { name: 'Format' }).getByRole('button', { name: 'Go', exact: true }).click()
  await dialog.getByRole('button', { name: 'Create registry' }).click()
  await expect(page.getByRole('link', { name: slug })).toBeVisible()
  const auth = { authorization: `Bearer ${instanceToken()}` }
  const created = await request.get(`${carrack}/api/v1/orgs/acme/registries/${slug}`, { headers: auth })
  expect(((await created.json()) as { format: string }).format).toBe('go')

  await page.goto(`/acme/registries/${slug}?tab=setup`)
  await expect(page.getByRole('heading', { name: 'Configure go' })).toBeVisible()
  await expect(page.getByText(`/go/acme/${slug},https://proxy.golang.org`)).toBeVisible()
  await expect(page.getByText(`--registry http://localhost:${new URL(carrack).port}/go/acme/${slug}`)).toBeVisible()

  const goMod = (retract = '') => `module ${module}\n\ngo 1.22\n${retract}`
  for (const [version, mod] of [
    ['v1.0.0', goMod()],
    ['v1.0.1', goMod()],
    ['v1.1.0', goMod('\nretract v1.0.1 // Prints the wrong greeting.\n')],
  ] as const) {
    const zip = moduleZip(module, version, { 'go.mod': mod, 'hello.go': 'package hello\n' })
    const published = await request.put(`${carrack}/go/acme/${slug}/${module}/@v/${version}.zip`, { headers: auth, data: zip })
    expect(published.status(), await published.text()).toBe(201)
  }

  await page.goto(`/acme/registries/${slug}/packages/${module}`)
  await expect(page.getByText(`go get ${module}@v1.1.0`)).toBeVisible()
  await expect(page.getByRole('columnheader', { name: 'go.sum hash' })).toBeVisible()
  const retracted = page.getByRole('row').filter({ hasText: 'v1.0.1' })
  await expect(retracted.getByText('Retracted')).toBeVisible()
  await expect(page.getByRole('row').filter({ hasText: 'v1.1.0' }).getByText(/^h1:/)).toBeVisible()
  await expect(page.getByRole('row').filter({ hasText: 'v1.0.0' }).getByText('Retracted')).toHaveCount(0)

  await request.delete(`${carrack}/api/v1/orgs/acme/registries/${slug}`, { headers: auth })
})
