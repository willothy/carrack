/**
 * A stand-in for Gantry Cloud and two cloud-mode registry servers, built to handoffs/cloud-contract.md, so the
 * dashboard's hosted and linked modes can be tested before the real ones exist. Run with `node e2e/stand-in.ts`.
 *
 * - Cloud on STANDIN_CLOUD_PORT: tenant and primary lookup, an OIDC provider with a one-field sign-in page, the
 *   cloud API for the Self-host area, and server registration with the challenge callback.
 * - The hosted server on STANDIN_HOSTED_PORT (orgs acme, globex; an invitation to initech) and a linked server on
 *   STANDIN_TENANT_PORT (tenant `umbrella`, org umbrella). Both sign people in through the cloud and keep their own
 *   members, teams, invitations, and auto-join domains. Anything else answers a bare 404, like a missing route.
 *
 * Sign in as any email; ada@example.com is an admin of the seeded orgs.
 */
import { createHash, randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'

const cloudPort = Number(process.env.STANDIN_CLOUD_PORT ?? 5581)
const hostedPort = Number(process.env.STANDIN_HOSTED_PORT ?? 5582)
const tenantPort = Number(process.env.STANDIN_TENANT_PORT ?? 5583)
const cloudUrl = `http://localhost:${cloudPort}`
/** Dashboards on any *.localhost (or localhost) host may call the stand-ins. */
const allowedOrigin = (origin: string | undefined) => !!origin && /^http:\/\/([a-z0-9-]+\.)*localhost(:\d+)?$/.test(origin)

const id = (prefix: string) => `${prefix}_${randomBytes(12).toString('hex')}`
const now = () => new Date().toISOString()
const s256 = (verifier: string) => createHash('sha256').update(verifier).digest('base64url')

type Req = IncomingMessage & { url: string; method: string }
type Handler = (req: Req, res: ServerResponse, url: URL, body: string) => void | Promise<void>

function send(res: ServerResponse, status: number, body?: unknown, headers: Record<string, string> = {}) {
  if (body === undefined) {
    res.writeHead(status, headers).end()
    return
  }
  res.writeHead(status, { 'content-type': 'application/json', ...headers }).end(JSON.stringify(body))
}
const fail = (res: ServerResponse, status: number, code: string, message: string) => send(res, status, { error: { code, message } })
const redirect = (res: ServerResponse, location: string, headers: Record<string, string> = {}) => res.writeHead(302, { location, ...headers }).end()

function serve(port: number, name: string, handler: Handler) {
  createServer(async (req, res) => {
    const origin = req.headers.origin
    if (allowedOrigin(origin)) {
      res.setHeader('access-control-allow-origin', origin!)
      res.setHeader('vary', 'origin')
      res.setHeader('access-control-allow-headers', 'authorization, content-type')
      res.setHeader('access-control-allow-methods', 'GET, POST, PUT, PATCH, DELETE')
    }
    if (req.method === 'OPTIONS') return send(res, 204)
    let body = ''
    for await (const chunk of req) body += chunk
    try {
      await handler(req as Req, res, new URL(req.url!, `http://localhost:${port}`), body)
    } catch (error) {
      console.error(`${name}:`, error)
      if (!res.headersSent) fail(res, 500, 'internal', String(error))
    }
  }).listen(port, '127.0.0.1', () => console.log(`${name} stand-in on http://localhost:${port}`))
}

// ---------------------------------------------------------------- Gantry Cloud

type CloudUser = { id: string; email: string; name: string }
type Tenant = {
  slug: string
  display_name: string
  owner: string
  state: 'pending' | 'active' | 'unreachable'
  registration_token: string | null
  server_url: string | null
  registered_at: string | null
}

const cloudUsers = new Map<string, CloudUser>()
const cloudSessions = new Map<string, string>()
const cloudTokens = new Map<string, string>()
const authCodes = new Map<string, { user: string; client: string; redirect: string; challenge: string | null }>()
const accessTokens = new Map<string, string>()
const tenants = new Map<string, Tenant>()

function cloudUser(email: string): CloudUser {
  const key = email.trim().toLowerCase()
  let user = cloudUsers.get(key)
  if (!user) {
    const local = key.split('@')[0]!
    user = { id: id('usr'), email: key, name: local.charAt(0).toUpperCase() + local.slice(1) }
    cloudUsers.set(key, user)
  }
  return user
}
const userById = (sub: string) => [...cloudUsers.values()].find((u) => u.id === sub)

tenants.set('umbrella', {
  slug: 'umbrella',
  display_name: 'Umbrella',
  owner: cloudUser('ada@example.com').id,
  state: 'active',
  registration_token: null,
  server_url: `http://localhost:${tenantPort}`,
  registered_at: now(),
})

const loginPage = (query: string) => `<!doctype html><html><head><title>Sign in to Gantry Cloud</title>
<style>body{font:15px system-ui;display:grid;place-items:center;min-height:100vh;margin:0;background:#fafafa}form{display:flex;flex-direction:column;gap:12px;width:300px}input,button{font:inherit;padding:8px;border-radius:8px;border:1px solid #ccc}button{background:#111;color:#fff}</style>
</head><body><form method="post" action="/login?${query}"><h1>Gantry Cloud (stand-in)</h1>
<label>Email <input name="email" type="email" required autofocus></label><button>Continue</button></form></body></html>`

function cloudBearer(req: Req): CloudUser | undefined {
  const token = req.headers.authorization?.replace(/^Bearer /, '') ?? ''
  const sub = cloudTokens.get(token)
  return sub ? userById(sub) : undefined
}

const tenantView = (t: Tenant) => ({ slug: t.slug, role: 'owner', display_name: t.display_name, state: t.state })

serve(cloudPort, 'cloud', async (req, res, url, body) => {
  const path = url.pathname
  const cookie = /gantry_cloud=([^;]+)/.exec(req.headers.cookie ?? '')?.[1]
  const session = cookie ? cloudSessions.get(cookie) : undefined
  let m: RegExpMatchArray | null

  if (path === '/healthz') return send(res, 200, { ok: true })
  if (path === '/v1/primary') return send(res, 200, { api_url: `http://localhost:${hostedPort}`, registry_url: `http://localhost:${hostedPort}` }, { 'cache-control': 'max-age=60' })
  if ((m = path.match(/^\/v1\/tenants\/([^/]+)$/)) && req.method === 'GET') {
    const t = tenants.get(m[1]!)
    if (!t || t.state === 'pending' || !t.server_url) return fail(res, 404, 'not_found', 'No such tenant')
    return send(res, 200, { slug: t.slug, api_url: t.server_url, registry_url: t.server_url, display_name: t.display_name }, { 'cache-control': 'max-age=60' })
  }
  if (path === '/.well-known/openid-configuration') {
    return send(res, 200, {
      issuer: cloudUrl,
      authorization_endpoint: `${cloudUrl}/oauth/authorize`,
      token_endpoint: `${cloudUrl}/oauth/token`,
      userinfo_endpoint: `${cloudUrl}/oauth/userinfo`,
      jwks_uri: `${cloudUrl}/oauth/jwks`,
      code_challenge_methods_supported: ['S256'],
    })
  }
  if (path === '/oauth/authorize') {
    if (!session) return redirect(res, `/login?${url.searchParams}`)
    const code = id('code')
    authCodes.set(code, {
      user: session,
      client: url.searchParams.get('client_id') ?? '',
      redirect: url.searchParams.get('redirect_uri') ?? '',
      challenge: url.searchParams.get('code_challenge'),
    })
    const back = new URL(url.searchParams.get('redirect_uri')!)
    back.searchParams.set('code', code)
    back.searchParams.set('state', url.searchParams.get('state') ?? '')
    return redirect(res, back.toString())
  }
  if (path === '/login' && req.method === 'GET') return res.writeHead(200, { 'content-type': 'text/html' }).end(loginPage(url.searchParams.toString()))
  if (path === '/login' && req.method === 'POST') {
    const email = new URLSearchParams(body).get('email') ?? ''
    const sid = id('sid')
    cloudSessions.set(sid, cloudUser(email).id)
    return redirect(res, `/oauth/authorize?${url.searchParams}`, { 'set-cookie': `gantry_cloud=${sid}; Path=/; HttpOnly; SameSite=Lax` })
  }
  if (path === '/oauth/token' && req.method === 'POST') {
    const form = new URLSearchParams(body)
    const code = authCodes.get(form.get('code') ?? '')
    authCodes.delete(form.get('code') ?? '')
    if (!code || code.redirect !== form.get('redirect_uri')) return send(res, 400, { error: 'invalid_grant', error_description: 'Unknown code or redirect_uri' })
    if (code.challenge && s256(form.get('code_verifier') ?? '') !== code.challenge) return send(res, 400, { error: 'invalid_grant', error_description: 'PKCE failed' })
    if (code.client === 'gantry-dashboard') {
      const token = id('gtc')
      cloudTokens.set(token, code.user)
      return send(res, 200, { access_token: token, token_type: 'Bearer', expires_in: 3600 })
    }
    const access = id('at')
    accessTokens.set(access, code.user)
    return send(res, 200, { access_token: access, token_type: 'Bearer', expires_in: 300, id_token: 'stand-in' })
  }
  if (path === '/oauth/userinfo') {
    const user = userById(accessTokens.get(req.headers.authorization?.replace(/^Bearer /, '') ?? '') ?? '')
    if (!user) return fail(res, 401, 'unauthorized', 'Bad access token')
    return send(res, 200, { sub: user.id, email: user.email, email_verified: true, name: user.name, companies: [] })
  }
  if (path === '/v1/servers/register' && req.method === 'POST') {
    const { registration_token, public_url } = JSON.parse(body || '{}') as { registration_token?: string; public_url?: string }
    const t = [...tenants.values()].find((x) => x.registration_token && x.registration_token === registration_token)
    if (!t || !public_url) return fail(res, 400, 'invalid_token', 'Unknown registration token')
    const challenge = id('chl')
    const echoed = await fetch(`${public_url}/cloud/challenge?challenge=${challenge}`).then((r) => r.json() as Promise<{ challenge?: string }>).catch(() => ({}) as { challenge?: string })
    if (echoed.challenge !== challenge) return fail(res, 400, 'challenge_failed', 'The server did not answer the challenge')
    Object.assign(t, { state: 'active', server_url: new URL(public_url).origin, registered_at: now(), registration_token: null })
    return send(res, 200, { tenant: tenantView(t), client_id: `server-${t.slug}`, client_secret: id('secret'), issuer: cloudUrl, dashboard_origin: `http://${t.slug}.gantry.localhost` })
  }

  if (!path.startsWith('/v1/')) return send(res, 404)
  const user = cloudBearer(req)
  if (!user) return fail(res, 401, 'unauthorized', 'Sign in to Gantry Cloud')
  if (path === '/v1/me') return send(res, 200, { user: { id: user.id, email: user.email, name: user.name, picture: null }, tenants: [...tenants.values()].filter((t) => t.owner === user.id).map(tenantView) })
  if (path === '/v1/tenants' && req.method === 'POST') {
    const { slug, display_name } = JSON.parse(body || '{}') as { slug?: string; display_name?: string }
    if (!slug || !/^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/.test(slug)) return fail(res, 400, 'invalid_slug', 'Use lowercase letters, digits, and dashes')
    if (tenants.has(slug)) return fail(res, 409, 'conflict', `${slug} is taken`)
    const t: Tenant = { slug, display_name: display_name || slug, owner: user.id, state: 'pending', registration_token: id('gtr'), server_url: null, registered_at: null }
    tenants.set(slug, t)
    return send(res, 201, { tenant: tenantView(t), registration_token: t.registration_token })
  }
  if ((m = path.match(/^\/v1\/tenants\/([^/]+)(\/status|\/registration-token)?$/))) {
    const t = tenants.get(m[1]!)
    if (!t || t.owner !== user.id) return fail(res, 404, 'not_found', 'No such tenant')
    if (m[2] === '/status') return send(res, 200, { state: t.state, server_url: t.server_url, registered_at: t.registered_at })
    if (m[2] === '/registration-token' && req.method === 'POST') {
      t.registration_token = id('gtr')
      return send(res, 200, { registration_token: t.registration_token })
    }
    if (!m[2] && req.method === 'DELETE') {
      tenants.delete(t.slug)
      return send(res, 204)
    }
  }
  return send(res, 404)
})

// ---------------------------------------------------------------- cloud-mode registry servers

type Role = 'admin' | 'member'
type User = { id: string; email: string; name: string; created_at: string; last_login_at: string | null }
type Org = { id: string; slug: string; name: string; created_at: string }
type Invitation = { id: string; org: string; email: string; role: Role; teams: string[]; created_at: string; expires_at: string; invited_by: User | null }

function registryServer(port: number, name: string, options: { primary: boolean; seed: (s: RegistryState) => void }) {
  const self = `http://localhost:${port}`
  const state: RegistryState = { users: new Map(), orgs: new Map(), members: new Map(), teams: new Map(), invitations: new Map(), domains: new Map() }
  const sessions = new Map<string, { user: string; expires_at: string }>()
  const pendingLogins = new Map<string, { redirect_uri: string; state: string; challenge: string }>()
  const oneTimeCodes = new Map<string, { user: string; challenge: string }>()
  options.seed(state)

  const membershipsOf = (userId: string) =>
    [...state.orgs.values()].flatMap((org) => {
      const role = state.members.get(org.slug)?.get(userId)?.role
      return role ? [{ org, role }] : []
    })

  serve(port, name, async (req, res, url, body) => {
    const path = url.pathname
    let m: RegExpMatchArray | null
    if (path === '/healthz') return send(res, 200, { ok: true })
    if (path === '/cloud/challenge') return send(res, 200, { challenge: url.searchParams.get('challenge') })
    if ((m = path.match(/^\/auth\/([^/]+)\/sso$/))) return send(res, 200, { enabled: true, provider: 'gantry-cloud' })
    if ((m = path.match(/^\/auth\/(?:([^/]+)\/)?login$/))) {
      const redirectUri = url.searchParams.get('redirect_uri') ?? ''
      const dashState = url.searchParams.get('state')
      if (!allowedOrigin(new URL(redirectUri, self).origin) || !dashState) return fail(res, 400, 'invalid_request', 'redirect_uri not allowed or state missing')
      const internal = id('st')
      pendingLogins.set(internal, { redirect_uri: redirectUri, state: dashState, challenge: url.searchParams.get('code_challenge') ?? '' })
      const params = new URLSearchParams({ response_type: 'code', client_id: `server-${name}`, redirect_uri: `${self}/auth/callback`, scope: 'openid email profile', state: internal })
      return redirect(res, `${cloudUrl}/oauth/authorize?${params}`)
    }
    if (path === '/auth/callback') {
      const pending = pendingLogins.get(url.searchParams.get('state') ?? '')
      if (!pending) return fail(res, 400, 'invalid_request', 'Unknown state')
      pendingLogins.delete(url.searchParams.get('state')!)
      const form = new URLSearchParams({ grant_type: 'authorization_code', code: url.searchParams.get('code') ?? '', redirect_uri: `${self}/auth/callback`, client_id: `server-${name}` })
      const token = (await (await fetch(`${cloudUrl}/oauth/token`, { method: 'POST', body: form })).json()) as { access_token: string }
      const info = (await (await fetch(`${cloudUrl}/oauth/userinfo`, { headers: { authorization: `Bearer ${token.access_token}` } })).json()) as { email: string; name: string }
      const user = upsertUser(state, info.email, info.name)
      user.last_login_at = now()
      const domain = user.email.split('@')[1]!
      for (const [org, list] of state.domains) {
        const rule = list.find((d) => d.domain === domain)
        if (rule && !state.members.get(org)!.has(user.id)) state.members.get(org)!.set(user.id, { role: rule.role, created_at: now() })
      }
      const code = id('otc')
      oneTimeCodes.set(code, { user: user.id, challenge: pending.challenge })
      const back = new URL(pending.redirect_uri)
      back.searchParams.set('code', code)
      back.searchParams.set('state', pending.state)
      return redirect(res, back.toString())
    }
    if (path === '/auth/token' && req.method === 'POST') {
      const { code, code_verifier } = JSON.parse(body || '{}') as { code?: string; code_verifier?: string }
      const entry = oneTimeCodes.get(code ?? '')
      oneTimeCodes.delete(code ?? '')
      if (!entry || s256(code_verifier ?? '') !== entry.challenge) return fail(res, 400, 'invalid_grant', 'Bad code or verifier')
      const token = id('gtu')
      const expires_at = new Date(Date.now() + 12 * 3600_000).toISOString()
      sessions.set(token, { user: entry.user, expires_at })
      return send(res, 200, { token, expires_at, user: state.users.get(entry.user) })
    }

    const bearer = req.headers.authorization?.replace(/^Bearer /, '') ?? ''
    const session = sessions.get(bearer)
    const me = session && state.users.get(session.user)
    if (path === '/auth/logout' && req.method === 'POST') {
      sessions.delete(bearer)
      return send(res, 204)
    }
    if (!path.startsWith('/api/v1/')) return send(res, 404)
    if (!me || !session) return fail(res, 401, 'unauthorized', 'Sign in')
    const v1 = path.slice('/api/v1'.length)

    if (v1 === '/me') return send(res, 200, { kind: 'user', user: me, memberships: membershipsOf(me.id), session: { org: null, expires_at: session.expires_at } })
    if (v1 === '/orgs' && req.method === 'GET') return send(res, 200, membershipsOf(me.id).map((x) => x.org))
    if (v1 === '/orgs' && req.method === 'POST') {
      if (!options.primary) return fail(res, 403, 'forbidden', 'Only instance administrators create orgs on this server')
      const { slug, name } = JSON.parse(body || '{}') as { slug?: string; name?: string }
      if (!slug || !/^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/.test(slug)) return fail(res, 400, 'invalid', 'Bad slug')
      if (state.orgs.has(slug)) return fail(res, 409, 'conflict', `The org ${slug} already exists`)
      const org = addOrg(state, slug, name || slug)
      state.members.get(slug)!.set(me.id, { role: 'admin', created_at: now() })
      return send(res, 201, org)
    }
    if (v1 === '/invitations' && req.method === 'GET') {
      return send(res, 200, [...state.invitations.values()].filter((i) => i.email === me.email).map((i) => ({ ...i, org: state.orgs.get(i.org) })))
    }
    if ((m = v1.match(/^\/invitations\/([^/]+)\/accept$/)) && req.method === 'POST') {
      const inv = state.invitations.get(m[1]!)
      if (!inv || inv.email !== me.email) return fail(res, 404, 'not_found', 'No such invitation')
      state.invitations.delete(inv.id)
      state.members.get(inv.org)!.set(me.id, { role: inv.role, created_at: now() })
      for (const team of inv.teams) state.teams.get(inv.org)?.find((t) => t.slug === team)?.members.push(me.id)
      return send(res, 200, { org: state.orgs.get(inv.org), role: inv.role })
    }

    if (!(m = v1.match(/^\/orgs\/([^/]+)(\/.*)?$/))) return send(res, 404)
    const org = state.orgs.get(m[1]!)
    const role = org && state.members.get(org.slug)!.get(me.id)?.role
    if (!org || !role) return fail(res, 404, 'not_found', 'No such org')
    const rest = m[2] ?? ''
    const admin = role === 'admin'
    const write = req.method !== 'GET'
    const needAdmin = () => fail(res, 403, 'forbidden', 'Org administrators only')

    if (rest === '') return send(res, 200, org)
    if (rest === '/registries') return send(res, 200, registries(org))
    if ((m = rest.match(/^\/registries\/([^/]+)$/))) {
      const r = registries(org).find((x) => x.slug === m![1])
      return r ? send(res, 200, r) : fail(res, 404, 'not_found', 'No such registry')
    }
    if (/^\/registries\/[^/]+\/packages$/.test(rest) || rest === '/packages') return send(res, 200, { packages: [], next: null })
    if (rest === '/tokens') return send(res, 200, [])
    if (rest === '/trust-policies') return admin ? send(res, 200, []) : needAdmin()
    if (rest === '/audit') return send(res, 200, [])
    if (rest === '/audit/verify') return send(res, 200, { events: 0, head: '', broken_at: null })
    if (rest === '/members') {
      return send(res, 200, [...state.members.get(org.slug)!].map(([userId, row]) => ({ user: state.users.get(userId), role: row.role, created_at: row.created_at })))
    }
    if (rest === '/teams' && !write) return send(res, 200, state.teams.get(org.slug)!.map(({ members, ...team }) => ({ ...team, members: members.map((u) => state.users.get(u)) })))
    if (rest === '/invitations') {
      if (!admin) return needAdmin()
      if (!write) return send(res, 200, [...state.invitations.values()].filter((i) => i.org === org.slug).map(({ org: _, ...i }) => i))
      const { email, role: invRole, teams } = JSON.parse(body || '{}') as { email?: string; role?: Role; teams?: string[] }
      if (!email?.includes('@')) return fail(res, 400, 'invalid', 'An email is required')
      const inv: Invitation = { id: id('inv'), org: org.slug, email: email.toLowerCase(), role: invRole === 'admin' ? 'admin' : 'member', teams: teams ?? [], created_at: now(), expires_at: new Date(Date.now() + 7 * 86_400_000).toISOString(), invited_by: me }
      state.invitations.set(inv.id, inv)
      const { org: _, ...row } = inv
      return send(res, 201, row)
    }
    if ((m = rest.match(/^\/invitations\/([^/]+)$/)) && req.method === 'DELETE') {
      if (!admin) return needAdmin()
      const inv = state.invitations.get(m[1]!)
      if (!inv || inv.org !== org.slug) return fail(res, 404, 'not_found', 'No such invitation')
      state.invitations.delete(inv.id)
      return send(res, 204)
    }
    if (rest === '/domains') {
      if (!admin) return needAdmin()
      if (write) state.domains.set(org.slug, (JSON.parse(body || '{}') as { domains: { domain: string; role: Role }[] }).domains)
      return send(res, 200, { domains: state.domains.get(org.slug) ?? [] })
    }
    return send(res, 404)
  })
}

type RegistryState = {
  users: Map<string, User>
  orgs: Map<string, Org>
  members: Map<string, Map<string, { role: Role; created_at: string }>>
  teams: Map<string, { slug: string; name: string; idp_group: null; grants: unknown[]; members: string[] }[]>
  invitations: Map<string, Invitation>
  domains: Map<string, { domain: string; role: Role }[]>
}

function upsertUser(state: RegistryState, email: string, name: string): User {
  const key = email.toLowerCase()
  let user = [...state.users.values()].find((u) => u.email === key)
  if (!user) {
    user = { id: id('u'), email: key, name, created_at: now(), last_login_at: null }
    state.users.set(user.id, user)
  }
  return user
}

function addOrg(state: RegistryState, slug: string, name: string): Org {
  const org = { id: id('org'), slug, name, created_at: now() }
  state.orgs.set(slug, org)
  state.members.set(slug, new Map())
  state.teams.set(slug, [])
  return org
}

function registries(org: Org) {
  return [
    { id: `${org.slug}-containers`, org_id: org.id, slug: 'containers', format: 'oci', visibility: 'private', description: 'Service images', created_at: org.created_at },
    { id: `${org.slug}-npm`, org_id: org.id, slug: 'npm', format: 'npm', visibility: 'private', description: null, created_at: org.created_at },
  ]
}

function member(state: RegistryState, org: string, email: string, role: Role) {
  const user = upsertUser(state, email, email.split('@')[0]!.replace(/^./, (c) => c.toUpperCase()))
  state.members.get(org)!.set(user.id, { role, created_at: now() })
  return user
}

registryServer(hostedPort, 'hosted', {
  primary: true,
  seed: (state) => {
    addOrg(state, 'acme', 'Acme Inc.')
    addOrg(state, 'globex', 'Globex')
    addOrg(state, 'initech', 'Initech')
    const ada = member(state, 'acme', 'ada@example.com', 'admin')
    member(state, 'acme', 'grace@example.com', 'member')
    member(state, 'globex', 'ada@example.com', 'member')
    const bill = member(state, 'initech', 'bill@initech.example', 'admin')
    state.teams.get('acme')!.push({ slug: 'platform', name: 'Platform', idp_group: null, grants: [{ registries: '*', packages: '*', actions: ['read', 'write'] }], members: [ada.id] })
    state.teams.get('acme')!.push({ slug: 'web', name: 'Web', idp_group: null, grants: [{ registries: 'npm', packages: '*', actions: ['read', 'write'] }], members: [] })
    const inv: Invitation = { id: id('inv'), org: 'initech', email: 'ada@example.com', role: 'member', teams: [], created_at: now(), expires_at: new Date(Date.now() + 6 * 86_400_000).toISOString(), invited_by: bill }
    state.invitations.set(inv.id, inv)
  },
})

registryServer(tenantPort, 'tenant', {
  primary: false,
  seed: (state) => {
    addOrg(state, 'umbrella', 'Umbrella')
    member(state, 'umbrella', 'ada@example.com', 'admin')
  },
})
