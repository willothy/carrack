/**
 * A typed client for Gantry's management API (crates/server/src/api) and the auth endpoints in the phase 3 auth
 * contract. The browser calls the server directly with the signed-in credential.
 */

export type Action = 'read' | 'write' | 'delete' | 'admin'
export const actions: Action[] = ['read', 'write', 'delete', 'admin']

/** Globs where `*` matches any run of characters. */
export type Grant = { registries: string; packages: string; actions: Action[] }

export type Org = { id: string; slug: string; name: string; created_at: string }

export type RegistryFormat = 'oci' | 'npm' | 'cargo'
export type Visibility = 'private' | 'public'
export type Registry = {
  id: string
  org_id: string
  slug: string
  format: RegistryFormat
  visibility: Visibility
  description: string | null
  created_at: string
}

export type Package = { id: string; registry_id: string; name: string; created_at: string; updated_at: string }
export type PackagePage = { packages: Package[]; next: string | null }

export type Version = {
  id: string
  package_id: string
  /** Semver for npm and cargo, the manifest digest for OCI. */
  version: string
  digest: string | null
  size: number
  /** Format-specific: an npm version manifest, a cargo index line, an OCI manifest's media type and annotations. */
  metadata: Record<string, unknown> | null
  yanked: boolean
  created_at: string
  created_by: string | null
}

export type Tag = { name: string; version_id: string; version: string; updated_at: string }

export type Token = {
  id: string
  org_id: string | null
  name: string
  description: string | null
  grants: Grant[]
  instance_admin: boolean
  allowed_cidrs: string[]
  expires_at: string | null
  created_at: string
  created_by: string | null
  last_used_at: string | null
  revoked_at: string | null
  /** `exchange` tokens come from trusted publishing. */
  kind?: 'api' | 'exchange'
  /** Set on tokens bound to a user; they never exceed that user's access. */
  user_id?: string | null
}

export type NewToken = {
  name: string
  description?: string
  grants: Grant[]
  allowed_cidrs: string[]
  expires_at: string | null
  /** Only org admins signed in as a user may pass false, for a token the org owns. */
  user_bound?: boolean
}

export type AuditEvent = {
  seq: number
  id: string
  at: string
  org_id: string | null
  actor: { kind: string; id: string | null; name: string | null }
  action: string
  target: string
  details: unknown
  ip: string | null
  user_agent: string | null
  prev_hash: string
  hash: string
}

export type ChainVerification = { events: number; head: string; broken_at: number | null }

export type Role = 'admin' | 'member'
export type User = { id: string; email: string; name: string | null; created_at?: string; last_login_at?: string | null }
export type Membership = { org: Org; role: Role }

/** `GET /api/v1/me` per the auth contract; older servers return the bare token. */
export type Me =
  | { kind: 'token'; token: Token; user: User | null; memberships: Membership[] }
  | { kind: 'user'; user: User; memberships: Membership[]; session?: { org: Org | string; expires_at: string } }

export type Member = { user: User; role: Role; created_at?: string }
export type TeamMember = User & { source?: 'manual' | 'idp' }
export type Team = { slug: string; name: string; idp_group: string | null; grants: Grant[]; members?: TeamMember[] }
export type NewTeam = { slug: string; name: string; idp_group?: string | null; grants: Grant[] }

export type SsoConfig = {
  issuer: string
  client_id: string
  scopes: string[]
  groups_claim: string | null
  allowed_domains: string[]
  default_role: Role
  redirect_uri: string
}
/** `client_secret` may be omitted when the issuer and client ID are unchanged. */
export type SsoInput = Omit<SsoConfig, 'redirect_uri'> & { client_secret?: string }

export type TrustPolicy = {
  id: string
  name: string
  issuer: string
  audience: string | null
  claims: Record<string, string>
  grants: Grant[]
  ttl_seconds: number
}
export type NewTrustPolicy = Omit<TrustPolicy, 'id' | 'audience'> & { audience?: string }

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message)
  }

  /**
   * Gantry answers a missing resource with a JSON error body; a route the server does not have yet (phase 3
   * endpoints on an older server) is a bare 404.
   */
  get missingEndpoint(): boolean {
    return this.status === 404 && this.code === 'no_route'
  }
}

export function isMissingEndpoint(error: unknown): boolean {
  return error instanceof ApiError && error.missingEndpoint
}

type Options = { token?: string; onUnauthorized?: () => void }

async function request<T>(apiUrl: string, method: string, path: string, body: unknown, options: Options): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json' }
  if (options.token) headers.authorization = `Bearer ${options.token}`
  if (body !== undefined) headers['content-type'] = 'application/json'
  let response: Response
  try {
    response = await fetch(apiUrl + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'omit',
    })
  } catch {
    throw new ApiError(0, 'network', `Could not reach the Gantry server at ${apiUrl}.`)
  }
  if (response.status === 204) return undefined as T
  const text = await response.text()
  const json = text ? safeParse(text) : undefined
  if (response.ok) return json as T
  if (response.status === 401) options.onUnauthorized?.()
  const error = (json as { error?: { code?: string; message?: string } } | undefined)?.error
  if (!error) throw new ApiError(response.status, response.status === 404 ? 'no_route' : 'http', response.statusText || `HTTP ${response.status}`)
  throw new ApiError(response.status, error.code ?? 'http', error.message ?? response.statusText)
}

function safeParse(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

const seg = encodeURIComponent

export function createClient(apiUrl: string, options: Options = {}) {
  const call = <T>(method: string, path: string, body?: unknown) => request<T>(apiUrl, method, path, body, options)
  const v1 = '/api/v1'
  const org = (slug: string) => `${v1}/orgs/${seg(slug)}`
  const pkg = (o: string, r: string, p: string) => `${org(o)}/registries/${seg(r)}/packages/${seg(p)}`

  return {
    me: () => call<Me | Token>('GET', `${v1}/me`),
    orgs: () => call<Org[]>('GET', `${v1}/orgs`),
    org: (o: string) => call<Org>('GET', org(o)),

    registries: (o: string) => call<Registry[]>('GET', `${org(o)}/registries`),
    registry: (o: string, r: string) => call<Registry>('GET', `${org(o)}/registries/${seg(r)}`),
    createRegistry: (o: string, body: { slug: string; format: RegistryFormat; visibility: Visibility; description?: string }) =>
      call<Registry>('POST', `${org(o)}/registries`, body),
    deleteRegistry: (o: string, r: string) => call<void>('DELETE', `${org(o)}/registries/${seg(r)}`),

    packages: (o: string, r: string, after?: string) =>
      call<PackagePage>('GET', `${org(o)}/registries/${seg(r)}/packages?limit=50${after ? `&after=${seg(after)}` : ''}`),
    package: (o: string, r: string, p: string) => call<Package>('GET', pkg(o, r, p)),
    versions: (o: string, r: string, p: string) => call<Version[]>('GET', `${pkg(o, r, p)}/versions`),
    tags: (o: string, r: string, p: string) => call<Tag[]>('GET', `${pkg(o, r, p)}/tags`),

    tokens: (o: string) => call<Token[]>('GET', `${org(o)}/tokens`),
    createToken: (o: string, body: NewToken) => call<{ token: Token; secret: string }>('POST', `${org(o)}/tokens`, body),
    revokeToken: (o: string, id: string) => call<void>('DELETE', `${org(o)}/tokens/${seg(id)}`),

    audit: (o: string, query: { before?: number; action?: string; limit: number }) => {
      const params = new URLSearchParams({ limit: String(query.limit) })
      if (query.before !== undefined) params.set('before', String(query.before))
      if (query.action) params.set('action', query.action)
      return call<AuditEvent[]>('GET', `${org(o)}/audit?${params}`)
    },
    verifyAudit: (o: string) => call<ChainVerification>('GET', `${org(o)}/audit/verify`),

    members: (o: string) => call<unknown[]>('GET', `${org(o)}/members`).then((rows) => rows.map(normalizeMember)),
    setMemberRole: (o: string, userId: string, role: Role) => call<unknown>('PUT', `${org(o)}/members/${seg(userId)}`, { role }),
    removeMember: (o: string, userId: string) => call<void>('DELETE', `${org(o)}/members/${seg(userId)}`),
    teams: (o: string) => call<Team[]>('GET', `${org(o)}/teams`),
    team: (o: string, t: string) => call<Team>('GET', `${org(o)}/teams/${seg(t)}`),
    createTeam: (o: string, body: NewTeam) => call<Team>('POST', `${org(o)}/teams`, body),
    updateTeam: (o: string, t: string, body: Partial<NewTeam>) => call<Team>('PATCH', `${org(o)}/teams/${seg(t)}`, body),
    deleteTeam: (o: string, t: string) => call<void>('DELETE', `${org(o)}/teams/${seg(t)}`),
    addTeamMember: (o: string, t: string, userId: string) =>
      call<unknown>('PUT', `${org(o)}/teams/${seg(t)}/members/${seg(userId)}`),
    removeTeamMember: (o: string, t: string, userId: string) =>
      call<void>('DELETE', `${org(o)}/teams/${seg(t)}/members/${seg(userId)}`),

    sso: (o: string) => call<SsoConfig>('GET', `${org(o)}/sso`),
    saveSso: (o: string, body: SsoInput) => call<SsoConfig>('PUT', `${org(o)}/sso`, body),
    deleteSso: (o: string) => call<void>('DELETE', `${org(o)}/sso`),

    trustPolicies: (o: string) => call<TrustPolicy[]>('GET', `${org(o)}/trust-policies`),
    createTrustPolicy: (o: string, body: NewTrustPolicy) => call<TrustPolicy>('POST', `${org(o)}/trust-policies`, body),
    deleteTrustPolicy: (o: string, id: string) => call<void>('DELETE', `${org(o)}/trust-policies/${seg(id)}`),

    ssoEnabled: (o: string) => call<{ enabled: boolean }>('GET', `/auth/${seg(o)}/sso`),
    exchangeCode: (body: { code: string; code_verifier: string }) =>
      call<{ token: string; expires_at: string; user: User }>('POST', '/auth/token', body),
    logout: () => call<void>('POST', '/auth/logout'),
  }
}

export type Client = ReturnType<typeof createClient>

/** The callback's `error` codes from the server, in words. */
export const signInErrors: Record<string, string> = {
  invalid_request: 'The sign-in request was malformed. Start again from the sign-in page.',
  sso_not_configured: 'Single sign-on is not set up for this organization.',
  temporarily_unavailable: 'The identity provider could not be reached. Try again in a moment.',
  access_denied: 'The identity provider refused the sign-in, or your account is not allowed in this organization.',
  server_error: 'The Gantry server failed to complete the sign-in.',
}

/** Member rows are `{ user, role, created_at }`; early drafts of the contract sent flat fields. */
function normalizeMember(row: unknown): Member {
  const m = row as Partial<Member> & { user_id?: string; id?: string; email?: string; name?: string | null }
  return {
    user: m.user ?? { id: m.user_id ?? m.id ?? '', email: m.email ?? '', name: m.name ?? null },
    role: m.role === 'admin' ? 'admin' : 'member',
    created_at: m.created_at,
  }
}

export function isOrgAdminGrant(grant: Grant): boolean {
  return grant.registries === '*' && grant.packages === '*' && grant.actions.includes('admin')
}
