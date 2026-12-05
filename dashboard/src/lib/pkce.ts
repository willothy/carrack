/**
 * PKCE (RFC 7636) code flows started from the browser: sign-in to a Carrack server (its /auth endpoints), and on the
 * hosted dashboard, connecting to Carrack Cloud itself for the Self-host area.
 */

const pendingKey = 'carrack.sso'
const cloudPendingKey = 'carrack.cloud-connect'

/** `org` is null for an org-independent Carrack Cloud sign-in on a cloud-mode server. */
export type PendingSignIn = { state: string; verifier: string; org: string | null; apiUrl: string }
export type PendingCloudConnect = { state: string; verifier: string; cloudUrl: string; returnTo: string }

/** The dashboard's public OAuth client at Carrack Cloud. */
export const cloudClientId = 'carrack-dashboard'

function random(bytes: number): string {
  return base64url(crypto.getRandomValues(new Uint8Array(bytes)))
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

async function challengeFor(verifier: string): Promise<string> {
  return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))
}

/** Remembers the verifier for this tab and returns the server URL that starts the login. */
export async function beginSignIn(apiUrl: string, org: string | null): Promise<string> {
  const verifier = random(32)
  const state = random(16)
  sessionStorage.setItem(pendingKey, JSON.stringify({ state, verifier, org, apiUrl } satisfies PendingSignIn))
  const params = new URLSearchParams({
    redirect_uri: `${window.location.origin}/sso/callback`,
    state,
    code_challenge: await challengeFor(verifier),
    code_challenge_method: 'S256',
  })
  return `${apiUrl}/auth/${org ? `${encodeURIComponent(org)}/` : ''}login?${params}`
}

/** Returns and forgets the pending sign-in if `state` matches it. */
export function takePendingSignIn(state: string | undefined): PendingSignIn | null {
  return take<PendingSignIn>(pendingKey, state)
}

/** Starts Carrack Cloud's own authorization code flow for a cloud API token; returns the authorize URL. */
/** `method` sends the person straight to one of the cloud's sign-in methods when they have no cloud session yet. */
export async function beginCloudConnect(cloudUrl: string, returnTo: string, method?: string): Promise<string> {
  const verifier = random(32)
  const state = random(16)
  sessionStorage.setItem(cloudPendingKey, JSON.stringify({ state, verifier, cloudUrl, returnTo } satisfies PendingCloudConnect))
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: cloudClientId,
    redirect_uri: cloudRedirectUri(),
    scope: 'openid cloud',
    state,
    code_challenge: await challengeFor(verifier),
    code_challenge_method: 'S256',
  })
  if (method) params.set('login_method', method)
  return `${cloudUrl}/oauth/authorize?${params}`
}

export function cloudRedirectUri(): string {
  return `${window.location.origin}/cloud/callback`
}

export function takePendingCloudConnect(state: string | undefined): PendingCloudConnect | null {
  return take<PendingCloudConnect>(cloudPendingKey, state)
}

function take<T extends { state: string }>(key: string, state: string | undefined): T | null {
  const raw = sessionStorage.getItem(key)
  sessionStorage.removeItem(key)
  if (!raw || !state) return null
  const pending = JSON.parse(raw) as T
  return pending.state === state ? pending : null
}
