import { expect, test } from '@playwright/test'
import { carrack, instanceToken, seeded, signIn, unique } from './support'

test.beforeAll(seeded)

test('creates a Maven registry, shows its client setup, and a deployed package with its files and snapshot', async ({ page, request }) => {
  const slug = unique('jvm-')
  await signIn(page)
  await page.goto('/acme')
  await page.getByRole('button', { name: 'New registry' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByLabel('Name').fill(slug)
  await dialog.getByRole('button', { name: 'Maven' }).click()
  await dialog.getByRole('button', { name: 'Create registry' }).click()

  await expect(page).toHaveURL(new RegExp(`/acme/registries/${slug}\\?tab=setup`))
  await expect(page.getByText('~/.m2/settings.xml')).toBeVisible()
  await expect(page.getByText(`/maven/acme/${slug}</url>`).first()).toBeVisible()
  await expect(page.getByText('build.gradle.kts')).toBeVisible()

  // Deploy a release and a snapshot build the way mvn does: one PUT per file, the token as Basic auth's password.
  const minted = await request.post(`${carrack}/api/v1/orgs/acme/tokens`, {
    headers: { authorization: `Bearer ${instanceToken()}` },
    data: { name: `${slug}-deploy`, grants: [{ registries: slug, actions: ['read', 'write'] }], user_bound: false },
  })
  const { secret } = (await minted.json()) as { secret: string }
  const basic = { authorization: `Basic ${Buffer.from(`ci:${secret}`).toString('base64')}` }
  const dir = `${carrack}/maven/acme/${slug}/com/acme/lib`
  for (const [path, body] of [
    ['1.0.0/lib-1.0.0.jar', 'jar'],
    ['1.0.0/lib-1.0.0.pom', '<project/>'],
    ['1.0.0/lib-1.0.0-sources.jar', 'sources'],
    ['1.1.0-SNAPSHOT/lib-1.1.0-20261205.120000-1.jar', 'snapshot jar'],
  ] as const) {
    expect((await request.put(`${dir}/${path}`, { headers: basic, data: body })).status(), path).toBe(201)
  }

  await page.goto(`/acme/registries/${slug}`)
  await page.getByRole('link', { name: 'com.acme:lib' }).click()
  await expect(page.getByText('Add to pom.xml or build.gradle.kts')).toBeVisible()
  await expect(page.getByText('<artifactId>lib</artifactId>')).toBeVisible()
  await expect(page.getByText('<version>1.0.0</version>')).toBeVisible()
  await expect(page.getByRole('heading', { name: 'Snapshots' })).toBeVisible()
  await expect(page.getByRole('cell', { name: '1.1.0-20261205.120000-1' }).first()).toBeVisible()
  await page.getByRole('button', { name: 'Files of 1.0.0' }).click()
  await expect(page.getByText('lib-1.0.0-sources.jar')).toBeVisible()
  await expect(page.getByText('lib-1.0.0.pom')).toBeVisible()

  await page.goto(`/acme/registries/${slug}?tab=retention`)
  await expect(page.getByLabel('Keep the newest builds')).toBeVisible()
  await request.delete(`${carrack}/api/v1/orgs/acme/registries/${slug}`, { headers: { authorization: `Bearer ${instanceToken()}` } })
})
