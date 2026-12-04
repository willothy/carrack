/** PKCE (RFC 7636) for the SSO code flow between the dashboard and the Gantry server. */

const pendingKey = 'gantry.sso'

export type PendingSignIn = { state: string; verifier: string; org: string; apiUrl: string }

function random(bytes: number): string {
  return base64url(crypto.getRandomValues(new Uint8Array(bytes)))
}

function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

/** Remembers the verifier for this tab and returns the server URL that starts the login. */
export async function beginSignIn(apiUrl: string, org: string): Promise<string> {
  const verifier = random(32)
  const state = random(16)
  const challenge = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))))
  sessionStorage.setItem(pendingKey, JSON.stringify({ state, verifier, org, apiUrl } satisfies PendingSignIn))
  const params = new URLSearchParams({
    redirect_uri: `${window.location.origin}/sso/callback`,
    state,
    code_challenge: challenge,
    code_challenge_method: 'S256',
  })
  return `${apiUrl}/auth/${encodeURIComponent(org)}/login?${params}`
}

/** Returns and forgets the pending sign-in if `state` matches it. */
export function takePendingSignIn(state: string | undefined): PendingSignIn | null {
  const raw = sessionStorage.getItem(pendingKey)
  sessionStorage.removeItem(pendingKey)
  if (!raw || !state) return null
  const pending = JSON.parse(raw) as PendingSignIn
  return pending.state === state ? pending : null
}
