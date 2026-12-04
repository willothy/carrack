/**
 * Decides which Gantry server a request's dashboard talks to. Kept small and on its own so a control-plane lookup
 * can replace the GANTRY_TENANTS map later.
 *
 * - GANTRY_API_URL: one server (self-hosted next to Gantry).
 * - Otherwise the tenant is the first label of the host (acme.dashboard.example.com), and GANTRY_TENANTS, a JSON
 *   object of tenant to API URL, names its server.
 * - GANTRY_DEV_PROXY (development only): the dev server proxies /api and /auth to this server, so the browser calls
 *   the dashboard's own origin.
 */
export type Target = {
  /** Where the browser sends management API and auth requests. */
  apiUrl: string
  /** The Gantry server's public URL, for docker, npm, and cargo setup instructions. */
  registryUrl: string
  tenant: string | null
}

export type TargetResult = { ok: true; target: Target } | { ok: false; error: string }

export function resolveTarget(request: Request): TargetResult {
  const url = new URL(request.url)
  const devProxy = process.env.GANTRY_DEV_PROXY
  if (devProxy) {
    return { ok: true, target: { apiUrl: url.origin, registryUrl: origin(devProxy), tenant: null } }
  }
  const apiUrl = process.env.GANTRY_API_URL
  if (apiUrl) {
    return { ok: true, target: { apiUrl: origin(apiUrl), registryUrl: origin(apiUrl), tenant: null } }
  }

  const labels = url.hostname.split('.')
  const tenant = labels.length > 2 || (labels.length === 2 && labels[1] === 'localhost') ? labels[0]! : null
  if (!tenant) {
    return { ok: false, error: 'No Gantry server is configured. Set GANTRY_API_URL, or GANTRY_TENANTS for a hosted dashboard.' }
  }
  let tenants: Record<string, string>
  try {
    tenants = JSON.parse(process.env.GANTRY_TENANTS ?? '{}')
  } catch {
    return { ok: false, error: 'GANTRY_TENANTS is not valid JSON.' }
  }
  const server = tenants[tenant]
  if (!server) return { ok: false, error: `There is no Gantry server for ${tenant}.` }
  return { ok: true, target: { apiUrl: origin(server), registryUrl: origin(server), tenant } }
}

/** Gantry serves everything from its root, so only the origin matters. */
function origin(value: string): string {
  return new URL(value).origin
}
