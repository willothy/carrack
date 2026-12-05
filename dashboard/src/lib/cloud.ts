import { useSyncExternalStore } from 'react'
import { ApiError, type SamlCertificate } from './api'
import { cloudClientId, cloudRedirectUri } from './pkce'

/**
 * Carrack Cloud's API (handoffs/cloud-contract.md), used by the hosted dashboard's Self-host area and company SSO setup. The browser calls
 * the cloud directly with a `ckc_` token from the cloud's own code flow; like server credentials, the token lives in
 * this tab's sessionStorage only.
 */

export type CloudUser = { id: string; email: string; name: string | null; picture?: string | null }
export type TenantState = 'pending' | 'active' | 'unreachable'
export type CloudTenant = { slug: string; role: string; display_name?: string | null; state?: TenantState }
export type CloudMe = { user: CloudUser; tenants: CloudTenant[] }
export type TenantStatus = { state: TenantState; server_url?: string | null; registered_at?: string | null }
export type CreatedTenant = { tenant: CloudTenant & { display_name: string }; registration_token: string }

/** A domain a company proves with a DNS TXT record; its SSO signs in and enforcement covers verified ones. */
export type CompanyDomain = { domain: string; verified: boolean; verified_at: string | null; txt_record: { name: string; value: string } }
export type CompanySaml = {
  protocol: 'saml'
  idp_entity_id: string
  sso_url: string
  metadata_url: string | null
  certificates: SamlCertificate[]
  email_attribute: string | null
  name_attribute: string | null
  idp_initiated: boolean
  sp_entity_id: string
  sp_metadata_url: string
  acs_url: string
}
export type CompanyOidc = { protocol: 'oidc'; issuer: string; client_id: string; redirect_uri: string }
/** A company at Carrack Cloud, as its owner sees it. */
export type Company = { id: string; name: string; created_at: string; sso: CompanySaml | CompanyOidc | null; enforce_sso: boolean; domains: CompanyDomain[] }
export type CompanySsoBody =
  | { protocol: 'oidc'; issuer: string; client_id: string; client_secret?: string; domains: string[] }
  | {
      protocol: 'saml'
      metadata_url?: string
      metadata_xml?: string
      email_attribute: string | null
      name_attribute: string | null
      idp_initiated: boolean
      domains: string[]
    }
/** A way to sign in: `github`, `google`, `email`, or `company:<id>`. */
export type CloudIdentity = { provider: string; subject: string; email: string; created_at: string }
export type CloudPasskey = { id: string; name: string; created_at: string; last_used_at: string | null }
export type CloudSecurity = {
  user: CloudUser
  identities: CloudIdentity[]
  /** Email links sign in unless the person unlinked email. */
  email_sign_in: boolean
  available: { github: boolean; google: boolean; passkeys: boolean }
  two_factor: { enabled: boolean; totp: string | null; passkeys: CloudPasskey[]; recovery_codes_remaining: number }
  /** Until when this browser may change the account without another second factor, after confirming one. */
  step_up_until?: string | null
}
export type TotpSetup = { secret: string; uri: string; qr_svg: string }
export type CloudSession = {
  id: string
  method: string | null
  company_id: string | null
  second_factor: string | null
  ip: string | null
  user_agent: string | null
  created_at: string
  last_seen_at: string | null
  expires_at: string
  current: boolean
}

async function call<T>(cloudUrl: string, method: string, path: string, init: { token?: string; json?: unknown; form?: URLSearchParams } = {}): Promise<T> {
  const headers: Record<string, string> = { accept: 'application/json' }
  if (init.token) headers.authorization = `Bearer ${init.token}`
  let body: string | undefined
  if (init.json !== undefined) {
    headers['content-type'] = 'application/json'
    body = JSON.stringify(init.json)
  } else if (init.form) {
    headers['content-type'] = 'application/x-www-form-urlencoded'
    body = init.form.toString()
  }
  let response: Response
  try {
    response = await fetch(cloudUrl + path, { method, headers, body, credentials: 'omit' })
  } catch {
    throw new ApiError(0, 'network', `Could not reach Carrack Cloud at ${cloudUrl}.`)
  }
  if (response.status === 204) return undefined as T
  const text = await response.text()
  let json: unknown
  try {
    json = text ? JSON.parse(text) : undefined
  } catch {
    json = undefined
  }
  if (response.ok) return json as T
  if (response.status === 401) forgetCloudToken(cloudUrl)
  // Management errors are `{ error: { code, message } }`; OAuth errors are `{ error, error_description }`.
  const error = (json as { error?: unknown; error_description?: string } | undefined) ?? {}
  if (typeof error.error === 'object' && error.error) {
    const { code, message } = error.error as { code?: string; message?: string }
    throw new ApiError(response.status, code ?? 'http', message ?? response.statusText)
  }
  if (typeof error.error === 'string') throw new ApiError(response.status, error.error, error.error_description ?? error.error)
  throw new ApiError(response.status, response.status === 404 ? 'not_found' : 'http', response.statusText || `HTTP ${response.status}`)
}

/** Finishes the cloud's code flow: `POST /oauth/token` as the public `carrack-dashboard` client. */
export async function exchangeCloudCode(cloudUrl: string, code: string, verifier: string): Promise<CloudToken> {
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: cloudRedirectUri(),
    client_id: cloudClientId,
    code_verifier: verifier,
  })
  const body = await call<{ access_token: string; expires_in?: number }>(cloudUrl, 'POST', '/oauth/token', { form })
  return { token: body.access_token, expiresAt: body.expires_in ? Date.now() + body.expires_in * 1000 : null }
}

/** A sign-in method Carrack Cloud has configured, from its public `GET /v1/sign-in`. */
export type SignInMethod = 'github' | 'google' | 'email' | 'sso'

/** `sign_ups` is `allowlist` while only listed people may create accounts. */
export type SignInOptions = { methods: SignInMethod[]; sign_ups: 'open' | 'allowlist' }

export function signInOptions(cloudUrl: string): Promise<SignInOptions> {
  return call<SignInOptions>(cloudUrl, 'GET', '/v1/sign-in')
}

export function createCloudClient(cloudUrl: string, token: string) {
  const seg = encodeURIComponent
  const authed = <T>(method: string, path: string, json?: unknown) => call<T>(cloudUrl, method, path, { token, json })
  return {
    me: () => authed<CloudMe>('GET', '/v1/me'),
    createTenant: (body: { slug: string; display_name: string }) => authed<CreatedTenant>('POST', '/v1/tenants', body),
    status: (slug: string) => authed<TenantStatus>('GET', `/v1/tenants/${seg(slug)}/status`),
    rotateToken: (slug: string) => authed<{ registration_token: string }>('POST', `/v1/tenants/${seg(slug)}/registration-token`),
    deleteTenant: (slug: string) => authed<void>('DELETE', `/v1/tenants/${seg(slug)}`),
    companies: () => authed<Company[]>('GET', '/v1/companies'),
    createCompany: (name: string) => authed<Company>('POST', '/v1/companies', { name }),
    saveCompanySso: (id: string, body: CompanySsoBody) => authed<Company>('PUT', `/v1/companies/${seg(id)}/sso`, body),
    testCompanySso: (id: string, redirectUri: string) => authed<{ url: string }>('POST', `/v1/companies/${seg(id)}/sso/test`, { redirect_uri: redirectUri }),
    addCompanyDomain: (id: string, domain: string) => authed<Company>('PUT', `/v1/companies/${seg(id)}/domains/${seg(domain)}`),
    verifyCompanyDomain: (id: string, domain: string) => authed<Company>('POST', `/v1/companies/${seg(id)}/domains/${seg(domain)}/verify`),
    removeCompanyDomain: (id: string, domain: string) => authed<Company>('DELETE', `/v1/companies/${seg(id)}/domains/${seg(domain)}`),
    setCompanyEnforcement: (id: string, enforced: boolean) => authed<Company>('PUT', `/v1/companies/${seg(id)}/enforcement`, { enforced }),
    security: () => authed<CloudSecurity>('GET', '/v1/me/security'),
    beginTotp: (code?: string) => authed<TotpSetup>('POST', '/v1/me/two-factor/totp', { code }),
    confirmTotp: (code: string) => authed<{ recovery_codes: string[] | null }>('POST', '/v1/me/two-factor/totp/confirm', { code }),
    removeTotp: (code: string) => authed<void>('DELETE', '/v1/me/two-factor/totp', { code }),
    removePasskey: (id: string, code: string) => authed<void>('DELETE', `/v1/me/two-factor/passkeys/${seg(id)}`, { code }),
    regenerateRecoveryCodes: (code: string) => authed<{ recovery_codes: string[] }>('POST', '/v1/me/two-factor/recovery-codes', { code }),
    linkEmail: (code?: string) => authed<void>('POST', '/v1/me/identities/email', { code }),
    unlink: (provider: string, code?: string) => authed<void>('DELETE', `/v1/me/identities/${seg(provider)}`, { code }),
    sessions: () => authed<CloudSession[]>('GET', '/v1/me/sessions'),
    revokeSession: (id: string) => authed<void>('DELETE', `/v1/me/sessions/${seg(id)}`),
    revokeOtherSessions: () => authed<{ revoked: number }>('POST', '/v1/me/sessions/revoke-others'),
  }
}

export type CloudClient = ReturnType<typeof createCloudClient>

export type CloudToken = { token: string; expiresAt: number | null }

const listeners = new Set<() => void>()
const memory = new Map<string, CloudToken | null>()
const storageKey = (cloudUrl: string) => `carrack.cloud-token:${cloudUrl}`

export function cloudToken(cloudUrl: string): CloudToken | null {
  if (typeof window === 'undefined') return null
  if (!memory.has(cloudUrl)) {
    let stored: CloudToken | null = null
    try {
      stored = JSON.parse(sessionStorage.getItem(storageKey(cloudUrl)) ?? 'null') as CloudToken | null
    } catch {
      stored = null
    }
    memory.set(cloudUrl, stored && (!stored.expiresAt || stored.expiresAt > Date.now()) ? stored : null)
  }
  return memory.get(cloudUrl) ?? null
}

export function saveCloudToken(cloudUrl: string, token: CloudToken) {
  memory.set(cloudUrl, token)
  sessionStorage.setItem(storageKey(cloudUrl), JSON.stringify(token))
  for (const listener of listeners) listener()
}

/** Sign-out: revokes the token at the cloud (`POST /oauth/revoke` always answers 200) and forgets it here. */
export async function revokeCloudToken(cloudUrl: string) {
  const token = cloudToken(cloudUrl)
  forgetCloudToken(cloudUrl)
  if (token) await call(cloudUrl, 'POST', '/oauth/revoke', { form: new URLSearchParams({ token: token.token }) }).catch(() => {})
}

export function forgetCloudToken(cloudUrl: string) {
  memory.set(cloudUrl, null)
  sessionStorage.removeItem(storageKey(cloudUrl))
  for (const listener of listeners) listener()
}

export function useCloudToken(cloudUrl: string): CloudToken | null {
  return useSyncExternalStore(
    (listener) => {
      listeners.add(listener)
      return () => listeners.delete(listener)
    },
    () => cloudToken(cloudUrl),
    () => null,
  )
}
