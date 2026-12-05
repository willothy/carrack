/**
 * Decides which Carrack server a request's dashboard talks to, per the Carrack Cloud contract:
 *
 * - CARRACK_API_URL: full self-hosted. One server with its own per-org single sign-on; no cloud.
 * - The host is CARRACK_CLOUD_PRIMARY_HOST: the hosted server from the cloud's `GET /v1/primary`.
 * - The host is `<slug>.<CARRACK_CLOUD_TENANT_DOMAIN>`: a linked self-hosted server from `GET /v1/tenants/{slug}`.
 * - Anything else is an unknown workspace.
 *
 * Cloud lookups are cached here for 60 seconds (unknown slugs for 10, so a newly registered server shows up soon).
 */
export type Mode = 'self-hosted' | 'hosted' | 'linked'

export type Cloud = {
  /** Carrack Cloud's API and sign-in pages. */
  url: string
  /** The hosted dashboard's host, such as app.carrack.dev. */
  primaryHost: string
  /** Linked servers' dashboards live at `<slug>.<tenantDomain>`. */
  tenantDomain: string | null
  /** The container image the Self-host area's docker run snippet uses. */
  serverImage: string
}

export type Target = {
  mode: Mode
  /** Where the browser sends management API and auth requests. */
  apiUrl: string
  /** The Carrack server's public URL, for docker, npm, and cargo setup instructions. */
  registryUrl: string
  /** The linked server's slug. */
  tenant: string | null
  /** The linked server's name in Carrack Cloud. */
  displayName: string | null
  cloud: Cloud | null
}

export type TargetFailure = {
  ok: false
  reason: 'unconfigured' | 'unknown' | 'unavailable'
  host: string
  error: string
  /** The hosted dashboard, to send people somewhere useful. */
  primaryUrl: string | null
}

export type TargetResult = { ok: true; target: Target } | TargetFailure

type Lookup = { found: true; apiUrl: string; registryUrl: string; displayName: string | null } | { found: false }

const ttl = 60_000
const unknownTtl = 10_000
const cache = new Map<string, { expires: number; value: Promise<Lookup> }>()

/** Shares one in-flight request per key; failures (cloud down, bad JSON) are not cached. */
function cachedLookup(key: string, load: () => Promise<Lookup>): Promise<Lookup> {
  const now = Date.now()
  const hit = cache.get(key)
  if (hit && hit.expires > now) return hit.value
  const entry = { expires: now + ttl, value: load() }
  cache.set(key, entry)
  entry.value.then(
    (lookup) => {
      if (!lookup.found) entry.expires = Date.now() + unknownTtl
    },
    () => {
      if (cache.get(key) === entry) cache.delete(key)
    },
  )
  return entry.value
}

async function fetchServer(cloudUrl: string, path: string): Promise<Lookup> {
  const response = await fetch(cloudUrl + path, { headers: { accept: 'application/json' }, signal: AbortSignal.timeout(5000) })
  if (response.status === 404) return { found: false }
  if (!response.ok) throw new Error(`Carrack Cloud answered ${path} with HTTP ${response.status}`)
  const body = (await response.json()) as { api_url?: unknown; registry_url?: unknown; display_name?: unknown }
  if (typeof body.api_url !== 'string') throw new Error(`Carrack Cloud's ${path} has no api_url`)
  const apiUrl = origin(body.api_url)
  return {
    found: true,
    apiUrl,
    registryUrl: typeof body.registry_url === 'string' ? origin(body.registry_url) : apiUrl,
    displayName: typeof body.display_name === 'string' && body.display_name ? body.display_name : null,
  }
}

const slugPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

export async function resolveTarget(request: Request): Promise<TargetResult> {
  const url = new URL(request.url)
  const host = url.hostname.toLowerCase()
  const apiUrl = process.env.CARRACK_API_URL
  if (apiUrl) {
    return {
      ok: true,
      target: { mode: 'self-hosted', apiUrl: origin(apiUrl), registryUrl: origin(apiUrl), tenant: null, displayName: null, cloud: null },
    }
  }

  const cloudUrl = process.env.CARRACK_CLOUD_URL
  const primaryHost = hostname(process.env.CARRACK_CLOUD_PRIMARY_HOST)
  if (!cloudUrl || !primaryHost) {
    return {
      ok: false,
      reason: 'unconfigured',
      host,
      error: 'Set CARRACK_API_URL for a self-hosted Carrack, or CARRACK_CLOUD_URL and CARRACK_CLOUD_PRIMARY_HOST for Carrack Cloud.',
      primaryUrl: null,
    }
  }
  const cloud: Cloud = {
    url: origin(cloudUrl),
    primaryHost,
    tenantDomain: hostname(process.env.CARRACK_CLOUD_TENANT_DOMAIN),
    serverImage: process.env.CARRACK_SERVER_IMAGE || 'ghcr.io/willothy/carrack',
  }
  const primaryUrl = `${url.protocol}//${primaryHost}${url.port ? `:${url.port}` : ''}`

  let path: string
  let tenant: string | null = null
  if (host === primaryHost) {
    path = '/v1/primary'
  } else {
    const suffix = cloud.tenantDomain && `.${cloud.tenantDomain}`
    const slug = suffix && host.endsWith(suffix) ? host.slice(0, -suffix.length) : null
    if (!slug || !slugPattern.test(slug)) {
      return { ok: false, reason: 'unknown', host, error: `There is no Carrack workspace at ${host}.`, primaryUrl }
    }
    tenant = slug
    path = `/v1/tenants/${slug}`
  }

  let lookup: Lookup
  try {
    lookup = await cachedLookup(path, () => fetchServer(cloud.url, path))
  } catch (error) {
    console.error(`target: ${error instanceof Error ? error.message : error}`)
    return { ok: false, reason: 'unavailable', host, error: 'Carrack Cloud could not be reached. Try again in a moment.', primaryUrl }
  }
  if (!lookup.found) {
    return { ok: false, reason: 'unknown', host, error: `There is no Carrack workspace at ${host}.`, primaryUrl }
  }
  return {
    ok: true,
    target: {
      mode: tenant ? 'linked' : 'hosted',
      apiUrl: lookup.apiUrl,
      registryUrl: lookup.registryUrl,
      tenant,
      displayName: lookup.displayName,
      cloud,
    },
  }
}

/** Carrack serves everything from its root, so only the origin matters. It is also safe to put in a CSP. */
function origin(value: string): string {
  return new URL(value).origin
}

/** Accepts `app.carrack.dev`, `app.carrack.dev:443`, or a full URL. */
function hostname(value: string | undefined): string | null {
  const trimmed = value?.trim().toLowerCase()
  if (!trimmed) return null
  return new URL(trimmed.includes('://') ? trimmed : `http://${trimmed}`).hostname
}
