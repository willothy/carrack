import { useSyncExternalStore } from 'react'
import { type Client, createClient, isOrgAdminGrant, type Membership, type Token } from './api'

/**
 * Signed-in credentials for one Gantry server: API tokens and SSO sessions. They live in memory and in
 * sessionStorage only, so they never outlive the tab and are never sent anywhere but the API.
 */
export type Credential = {
  token: string
  kind: 'token' | 'user'
  /** The token's name, or the user's name or email. */
  name: string
  /** The signed-in user's email and id; tokens have none. */
  email?: string
  userId?: string
  /** Every org the identity belongs to, for the org switcher. */
  memberships: Membership[]
  /**
   * Orgs this credential can act in. A per-org SSO session acts only in the org whose SSO issued it; a Gantry Cloud
   * session on a cloud-mode server acts in every org the user belongs to.
   */
  actsIn: string[]
  expiresAt: string | null
  /** Instance administrators (tokens, or users holding the role) run the instance pages. */
  instanceAdmin?: boolean
}

const empty: Credential[] = []
const cache = new Map<string, Credential[]>()
const listeners = new Set<() => void>()
const storageKey = (apiUrl: string) => `gantry.credentials:${apiUrl}`

export function credentials(apiUrl: string): Credential[] {
  if (typeof window === 'undefined') return empty
  let list = cache.get(apiUrl)
  if (!list) {
    try {
      list = JSON.parse(sessionStorage.getItem(storageKey(apiUrl)) ?? '[]') as Credential[]
    } catch {
      list = []
    }
    const now = Date.now()
    list = list.filter((c) => Array.isArray(c.actsIn) && (!c.expiresAt || Date.parse(c.expiresAt) > now))
    cache.set(apiUrl, list)
  }
  return list
}

function store(apiUrl: string, list: Credential[]) {
  cache.set(apiUrl, list)
  sessionStorage.setItem(storageKey(apiUrl), JSON.stringify(list))
  for (const listener of listeners) listener()
}

/** The newest credential wins for every org it covers. */
export function addCredential(apiUrl: string, credential: Credential) {
  store(apiUrl, [credential, ...credentials(apiUrl).filter((c) => c.token !== credential.token)])
}

export function removeCredential(apiUrl: string, token: string) {
  store(apiUrl, credentials(apiUrl).filter((c) => c.token !== token))
}

export function credentialFor(list: Credential[], org: string): Credential | undefined {
  return list.find((c) => c.actsIn.includes(org))
}

export function useCredentials(apiUrl: string): Credential[] {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    () => credentials(apiUrl),
    () => empty,
  )
}

/**
 * Asks the server who a credential is and which orgs it reaches. `cloud` marks a cloud-mode server, where one
 * session covers every membership.
 */
export async function identify(client: Client, token: string, expiresAt: string | null = null, cloud = false): Promise<Credential> {
  const me = await client.me()
  const slugs = (memberships: Membership[]) => memberships.map((m) => m.org.slug)
  if ('memberships' in me && me.kind === 'user') {
    const org = me.session?.org
    const sessionOrg = cloud || !org ? null : typeof org === 'string' ? org : org.slug
    return {
      token,
      kind: 'user',
      name: me.user.name || me.user.email,
      email: me.user.email,
      userId: me.user.id,
      memberships: me.memberships,
      actsIn: sessionOrg ? [sessionOrg] : slugs(me.memberships),
      expiresAt: expiresAt ?? me.session?.expires_at ?? null,
      instanceAdmin: me.instance_admin === true,
    }
  }
  if ('memberships' in me) {
    return {
      token,
      kind: 'token',
      name: me.token.name,
      memberships: me.memberships,
      actsIn: slugs(me.memberships),
      expiresAt: me.token.expires_at,
      instanceAdmin: me.token.instance_admin,
    }
  }
  // Servers before the auth contract return the bare token from /me.
  const legacy = me as Token
  const admin = legacy.instance_admin || legacy.grants.some(isOrgAdminGrant)
  const orgs = await client.orgs()
  return {
    token,
    kind: 'token',
    name: legacy.name,
    memberships: orgs.map((org) => ({ org, role: admin ? 'admin' : 'member' })),
    actsIn: orgs.map((org) => org.slug),
    expiresAt: legacy.expires_at,
    instanceAdmin: legacy.instance_admin,
  }
}

export function signInWithToken(apiUrl: string, token: string): Promise<Credential> {
  return identify(createClient(apiUrl, { token }), token)
}

/** Re-reads a credential's memberships after they change (an accepted invitation, a new org). */
export async function refreshCredential(apiUrl: string, credential: Credential, cloud: boolean): Promise<Credential> {
  const next = await identify(createClient(apiUrl, { token: credential.token }), credential.token, credential.expiresAt, cloud)
  addCredential(apiUrl, next)
  return next
}
