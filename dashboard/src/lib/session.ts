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
  memberships: Membership[]
  expiresAt: string | null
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
    list = list.filter((c) => !c.expiresAt || Date.parse(c.expiresAt) > now)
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
  return list.find((c) => c.memberships.some((m) => m.org.slug === org))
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

/** Asks the server who a token is and which orgs it reaches. */
export async function identify(client: Client, token: string, expiresAt: string | null = null): Promise<Credential> {
  const me = await client.me()
  if ('kind' in me) {
    const name = me.kind === 'user' ? me.user.name || me.user.email : me.token.name
    return { token, kind: me.kind, name, memberships: me.memberships, expiresAt: expiresAt ?? (me.kind === 'token' ? me.token.expires_at : null) }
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
    expiresAt: legacy.expires_at,
  }
}

export function signInWithToken(apiUrl: string, token: string): Promise<Credential> {
  return identify(createClient(apiUrl, { token }), token)
}
