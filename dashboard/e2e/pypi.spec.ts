import { expect, test } from '@playwright/test'
import { carrack, instanceToken, seeded, signIn, unique } from './support'

test.beforeAll(seeded)

test('creates a PyPI registry from the dashboard and shows its files, releases, yanks, and install snippets', async ({ page, request }) => {
  const slug = unique('py')
  await signIn(page)
  await page.getByRole('button', { name: 'New registry' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Name').fill(slug)
  await dialog.getByRole('group', { name: 'Format' }).getByRole('button', { name: 'PyPI' }).click()
  await dialog.getByRole('button', { name: 'Create registry' }).click()
  await expect(page).toHaveURL(new RegExp(`/acme/registries/${slug}`))

  // Upload two sdists the way twine does, then yank the newer release.
  const auth = { authorization: `Basic ${Buffer.from(`__token__:${instanceToken()}`).toString('base64')}` }
  for (const version of ['1.0', '1.1']) {
    const uploaded = await request.post(`${carrack}/pypi/acme/${slug}/legacy/`, {
      headers: auth,
      multipart: {
        ':action': 'file_upload',
        name: 'Demo_Pkg',
        version,
        filetype: 'sdist',
        content: { name: `demo_pkg-${version}.tar.gz`, mimeType: 'application/octet-stream', buffer: Buffer.from(`sdist ${version}`) },
      },
    })
    expect(uploaded.status(), await uploaded.text()).toBe(200)
  }
  const yanked = await request.post(`${carrack}/pypi/acme/${slug}/projects/demo-pkg/1.1/yank`, { headers: auth, data: { reason: 'broken build' } })
  expect(yanked.status()).toBe(200)

  await page.goto(`/acme/registries/${slug}?tab=setup`)
  await expect(page.getByText(`twine upload --repository-url ${carrack}/pypi/acme/${slug}/legacy/`)).toBeVisible()
  await expect(page.getByText(`/pypi/acme/${slug}/simple/" my-package`).first()).toBeVisible()

  await page.goto(`/acme/registries/${slug}/packages/demo-pkg`)
  await expect(page.getByText('PyPI', { exact: true })).toBeVisible()
  await expect(page.getByText(`/pypi/acme/${slug}/simple/" demo-pkg==1.0`)).toBeVisible()
  await expect(page.getByText('Releases', { exact: true })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Files' })).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Dist-tags' })).toHaveCount(0)
  const row = page.getByRole('row').filter({ hasText: 'demo_pkg-1.1.tar.gz' })
  await expect(row.getByText('Yanked')).toBeVisible()
  await expect(row.getByRole('cell', { name: '1.1', exact: true })).toBeVisible()
  await row.getByText('Yanked').hover()
  await expect(page.getByText('broken build')).toBeVisible()

  await request.delete(`${carrack}/api/v1/orgs/acme/registries/${slug}`, { headers: { authorization: `Bearer ${instanceToken()}` } })
})
