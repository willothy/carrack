/**
 * A typed client for Carrack's management API (crates/server/src/api) and the auth endpoints in the phase 3 auth
 * contract. The browser calls the server directly with the signed-in credential.
 */

export type Action = 'read' | 'write' | 'delete' | 'admin'
export const actions: Action[] = ['read', 'write', 'delete', 'admin']

/** Globs where `*` matches any run of characters. */
export type Grant = { registries: string; packages: string; actions: Action[] }

export type Org = { id: string; slug: string; name: string; created_at: string }

export type RegistryFormat = 'oci' | 'npm' | 'cargo' | 'pypi' | 'go' | 'maven' | 'luarocks'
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
/** A package in a listing or search result, with its registry and most recently published version. */
export type PackageSummary = Package & {
  registry: string
  format: RegistryFormat
  latest_version: string | null
  latest_published_at: string | null
}
export type PackagePage = { packages: PackageSummary[]; next: string | null }

export type Version = {
  id: string
  package_id: string
  /** Semver for npm and cargo, the manifest digest for OCI, the filename for PyPI (one version per file), a module version (v1.2.3, or a pseudo-version) for Go, a release or snapshot build for Maven. */
  version: string
  digest: string | null
  size: number
  /** Format-specific: an npm version manifest, a cargo index line, an OCI manifest's media type and annotations, a PyPI file's release and hashes, a Go module's .info, go.sum hashes, and retractions, Maven's `files`. */
  metadata: Record<string, unknown> | null
  yanked: boolean
  created_at: string
  created_by: string | null
  /** Bytes in storage: the artifact, the blobs it references, and an OCI index's manifests, each blob once. */
  total_size?: number
  /** OCI only, when the registry's signature policy covers the package. */
  signature?: SignatureState
}

export type SignatureMode = 'enforce' | 'audit'
export type TrustedKey = { name: string; pem: string }
export type TrustedIdentity = { issuer: string; subject?: string; subject_regex?: string }
export type SignaturePolicy = {
  mode: SignatureMode
  repositories?: string
  keys: TrustedKey[]
  identities: TrustedIdentity[]
  /** A Sigstore trusted_root.json replacing the server's for keyless signatures. */
  trusted_root?: Record<string, unknown>
  revision?: string
  updated_at?: string
}
export type VerdictStatus = 'signed' | 'unsigned' | 'invalid' | 'exempt'
/** What a verdict found: the signature and signer that matched, or why none did. */
export type VerdictDetails = {
  source?: { via: 'referrer' | 'tag'; manifest: string; media_type: string }
  signer?: { key?: string; identity?: TrustedIdentity; subject?: string; issuer?: string; signed_at?: string }
  index?: string
  errors?: { source: { via: string; manifest: string }; error: string }[]
  reason?: string
}
export type SignatureState = {
  status: VerdictStatus
  /** Refused under enforce; served but recorded under audit. */
  violating: boolean
  mode: SignatureMode
  details: VerdictDetails
  checked_at: string
}
export type SignatureViolations = {
  revision: string
  mode: SignatureMode
  violations: { package: string; digest: string; status: VerdictStatus; details: VerdictDetails; checked_at: string }[]
}

/** An OCI image's config or layer. `stored` is false for foreign layers Carrack does not hold. */
export type BlobEntry = {
  digest: string
  role: 'config' | 'layer'
  media_type: string | null
  size: number
  stored: boolean
  annotations: Record<string, string> | null
}
export type Platform = { architecture?: string; os?: string; variant?: string; 'os.version'?: string }
export type ManifestEntry = {
  digest: string
  media_type: string | null
  platform: Platform | null
  size: number
  total_size: number | null
  annotations: Record<string, string> | null
}
/** OCI versions carry `blobs` (an image) or `manifests` (an index). */
export type VersionDetail = Version & { total_size: number; blobs?: BlobEntry[]; manifests?: ManifestEntry[] }

export type RetentionPolicy = {
  enabled: boolean
  packages?: string
  keep_latest?: number
  max_age?: string
  untagged_max_age?: string
  /** Maven only: the newest builds of each snapshot to keep. */
  snapshot_keep_latest?: number
  snapshot_max_age?: string
}
export type RetentionRule = 'keep_latest' | 'max_age' | 'untagged_max_age' | 'snapshot_keep_latest' | 'snapshot_max_age' | 'dependent'
export type RetentionPreview = {
  versions: { package: string; version: string; rule: RetentionRule; created_at: string; size: number }[]
  total: number
  packages: number
}

export type GcStats = {
  versions_deleted: number
  versions_skipped: number
  blobs_deleted: number
  orphans_deleted: number
  uploads_deleted: number
  bytes_freed: number
}
export type GcRun = {
  id: string
  kind: 'full' | 'retention'
  org_id: string | null
  registry_id: string | null
  trigger: 'schedule' | 'api'
  requested_by: string | null
  dry_run: boolean
  status: 'running' | 'succeeded' | 'failed'
  started_at: string
  finished_at: string | null
  stats: GcStats
  errors: string[]
}
export type GcReport = {
  run: GcRun
  versions: { registry: string; package: string; version: string; rule: RetentionRule }[]
  blobs: { digest: string; size: number; orphan: boolean }[]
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
  /** A user-bound token that the org's SSO enforcement refuses (or would) until its owner authorizes it through SSO. */
  needs_sso_authorization?: boolean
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
  /** Seeds the generated avatar of the user who acted (`User.avatar_seed`). */
  actor_avatar_seed?: string
  action: string
  target: string
  details: unknown
  ip: string | null
  user_agent: string | null
  prev_hash: string
  hash: string
}

export type AuditFilters = {
  action?: string
  action_prefix?: string
  /** An actor id, email, or token name. */
  actor?: string
  target_prefix?: string
  /** ISO times: at or after `since`, before `until`. */
  since?: string
  until?: string
}

export type ChainVerification = { events: number; head: string; broken_at: number | null }

export type Role = 'admin' | 'member'
export type User = {
  id: string
  email: string
  name: string | null
  created_at?: string
  last_login_at?: string | null
  /** Set while an instance administrator has suspended the account everywhere. */
  suspended_at?: string | null
  /** Seeds the generated avatar: a digest of the Carrack Cloud identity, the same on the cloud and every linked server, or else the user id. */
  avatar_seed?: string
}
/** Why an org's rules keep a session out: it lacks two-factor authentication, or signed in a way the org does not allow. */
export type MembershipBlock = 'two_factor_required' | 'sign_in_method'
export type Membership = { org: Org; role: Role; suspended_at?: string | null; blocked?: MembershipBlock | null; sso_required?: boolean }

/** `GET /api/v1/me` per the auth contract; older servers return the bare token. */
export type Me =
  | { kind: 'token'; token: Token; user: User | null; memberships: Membership[] }
  | { kind: 'user'; user: User; memberships: Membership[]; session?: { org: Org | string | null; expires_at: string }; instance_admin?: boolean }

/** One of the signed-in user's sessions on this server. */
export type ServerSession = {
  id: string
  created_at: string
  last_used_at: string | null
  expires_at: string | null
  ip: string | null
  user_agent: string | null
  /** The org a per-org SSO session acts in; null for a Carrack Cloud session. */
  org: string | null
  /** How it signed in: `cloud`, `oidc`, or `saml`, and the cloud's `amr`. */
  method: string | null
  amr: string[]
  current: boolean
}

/** How people sign in for an org: through Carrack Cloud, `github`, `email`, or `sso` (their company's). */
export type SignInMethod = 'github' | 'google' | 'email' | 'sso'
/** An org's sign-in rules for sessions from Carrack Cloud. `allowed_methods` null allows every method. */
export type OrgSecurity = { require_two_factor: boolean; allowed_methods: SignInMethod[] | null; updated_at: string | null; updated_by: string | null }
export type OrgSecurityUpdate = { require_two_factor: boolean; allowed_methods: SignInMethod[] | null }

/** A user holding the instance administrator role. */
export type InstanceAdmin = { user: User; granted_at: string; granted_by: string | null }

export type Member = {
  user: User
  role: Role
  created_at?: string
  /** Set while the member is suspended in this org. */
  suspended_at?: string | null
  /** Provisioned by SCIM and not signed in yet. */
  pending?: boolean
  scim?: { user_name: string; external_id: string | null } | null
}
export type TeamMember = User & { source?: 'manual' | 'idp' | 'scim' }

/** `GET /orgs/{org}/scim`: where the IdP sends provisioning requests, and what it did last. */
export type ScimSettings = {
  endpoint_url: string
  served_by: 'server' | 'carrack-cloud'
  token: { id: string; created_at: string; created_by: string | null; last_used_at: string | null } | null
  last_activity: { at: string; action: string; target: string; details: Record<string, unknown> } | null
}
export type Team = { id: string; slug: string; name: string; idp_group: string | null; grants: Grant[]; members?: TeamMember[] }
export type NewTeam = { slug: string; name: string; idp_group?: string | null; grants: Grant[] }

export type SsoConfig = {
  protocol?: 'oidc'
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

export type SamlCertificate = { sha256: string; subject: string; not_after: string | null }
export type SamlConfig = {
  protocol: 'saml'
  idp_entity_id: string
  sso_url: string
  metadata_url: string | null
  certificates: SamlCertificate[]
  email_attribute: string | null
  name_attribute: string | null
  groups_attribute: string | null
  allowed_domains: string[]
  default_role: Role
  idp_initiated: boolean
  idp_initiated_redirect_uri: string | null
  sp_entity_id: string
  acs_url: string
  sp_metadata_url: string
}
/** Without `metadata_url` or `metadata_xml`, a saved SAML connection keeps its IdP. */
export type SamlInput = {
  protocol: 'saml'
  metadata_url?: string
  metadata_xml?: string
  email_attribute: string | null
  name_attribute: string | null
  groups_attribute: string | null
  allowed_domains: string[]
  default_role: Role
  idp_initiated: boolean
  idp_initiated_redirect_uri: string | null
}
export type SsoConnection = SsoConfig | SamlConfig

export type VerifiedDomain = {
  domain: string
  verified: boolean
  verified_at: string | null
  created_at: string
  txt_record: { name: string; value: string }
}
export type SsoEnforcement = {
  enforced: boolean
  updated_at: string | null
  updated_by: string | null
  /** Verified domains it applies to. */
  domains: string[]
  /** What satisfies it: the org's connection, or Carrack Cloud. */
  provider: 'oidc' | 'saml' | 'carrack-cloud' | null
}

/** An invitation to an org, as its admins see it. Teams are slugs. */
export type Invitation = {
  id: string
  email: string
  role: Role
  teams: string[]
  created_at: string
  expires_at: string | null
  invited_by: User | null
}
export type NewInvitation = { email: string; role: Role; teams?: string[] }
/** An invitation for the signed-in user, matched by their verified email. */
export type MyInvitation = Omit<Invitation, 'email'> & { org: Org; email?: string }

/** People who sign in with a verified email at `domain` join the org with `role`. */
export type AutoJoinDomain = { domain: string; role: Role }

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

/** An org's subscription of an endpoint to events. The signing secret is only ever in create and rotate answers. */
export type Webhook = {
  id: string
  url: string
  description: string | null
  /** Event types, or prefixes ending in `*` such as `token.*`. */
  events: string[]
  /** A glob over `<registry>/<package>` that package events must match. */
  filter: string | null
  enabled: boolean
  /** `failing` when Carrack disabled it after a streak of failures. */
  disabled_reason: string | null
  /** Until when the secret a rotation replaced still signs alongside the new one. */
  previous_secret_until: string | null
  failures: number
  failing_since: string | null
  created_at: string
  updated_at: string
}
export type NewWebhook = { url: string; events: string[]; filter?: string; description?: string; enabled?: boolean }
export type WebhookWithSecret = Webhook & { secret: string }
/** One request to a webhook's endpoint. */
export type WebhookAttempt = {
  id: string
  delivery_id: string
  event_id: string
  event_type: string
  at: string
  status: number | null
  latency_ms: number
  success: boolean
  error: string | null
  response: string | null
}

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message)
  }

  /**
   * Carrack answers a missing resource with a JSON error body; a route the server does not have yet (phase 3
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
    throw new ApiError(0, 'network', `Could not reach the Carrack server at ${apiUrl}.`)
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
    mySessions: () => call<ServerSession[]>('GET', `${v1}/me/sessions`),
    revokeMySession: (id: string) => call<void>('DELETE', `${v1}/me/sessions/${seg(id)}`),
    revokeMyOtherSessions: () => call<{ revoked: number }>('POST', `${v1}/me/sessions/revoke-others`),
    instanceAdmins: () => call<InstanceAdmin[]>('GET', `${v1}/instance/admins`),
    grantInstanceAdmin: (user: string) => call<InstanceAdmin>('PUT', `${v1}/instance/admins/${seg(user)}`),
    revokeInstanceAdmin: (user: string) => call<void>('DELETE', `${v1}/instance/admins/${seg(user)}`),
    claimInstanceAdmin: (claim: string) => call<InstanceAdmin>('POST', `${v1}/instance/claim`, { claim }),
    users: () => call<User[]>('GET', `${v1}/users`),
    orgs: () => call<Org[]>('GET', `${v1}/orgs`),
    org: (o: string) => call<Org>('GET', org(o)),

    registries: (o: string) => call<Registry[]>('GET', `${org(o)}/registries`),
    registry: (o: string, r: string) => call<Registry>('GET', `${org(o)}/registries/${seg(r)}`),
    createRegistry: (o: string, body: { slug: string; format: RegistryFormat; visibility: Visibility; description?: string }) =>
      call<Registry>('POST', `${org(o)}/registries`, body),
    deleteRegistry: (o: string, r: string) => call<void>('DELETE', `${org(o)}/registries/${seg(r)}`),

    packages: (o: string, r: string, query: { after?: string; q?: string } = {}) => {
      const params = new URLSearchParams({ limit: '50' })
      if (query.after) params.set('after', query.after)
      if (query.q) params.set('q', query.q)
      return call<PackagePage>('GET', `${org(o)}/registries/${seg(r)}/packages?${params}`)
    },
    /** Packages whose names contain `q`, ignoring case and `-` versus `_`, across the org's readable registries. */
    searchPackages: (o: string, q: string, query: { after?: string; limit?: number } = {}) => {
      const params = new URLSearchParams({ q, limit: String(query.limit ?? 20) })
      if (query.after) params.set('after', query.after)
      return call<PackagePage>('GET', `${org(o)}/packages?${params}`)
    },
    package: (o: string, r: string, p: string) => call<Package>('GET', pkg(o, r, p)),
    versions: (o: string, r: string, p: string) => call<Version[]>('GET', `${pkg(o, r, p)}/versions`),
    version: (o: string, r: string, p: string, v: string) => call<VersionDetail>('GET', `${pkg(o, r, p)}/versions/${seg(v)}`),
    tags: (o: string, r: string, p: string) => call<Tag[]>('GET', `${pkg(o, r, p)}/tags`),

    retention: (o: string, r: string) => call<RetentionPolicy>('GET', `${org(o)}/registries/${seg(r)}/retention`),
    saveRetention: (o: string, r: string, policy: RetentionPolicy) =>
      call<RetentionPolicy>('PUT', `${org(o)}/registries/${seg(r)}/retention`, policy),
    /** What a policy, saved or not, would delete now. Changes nothing. */
    previewRetention: (o: string, r: string, policy: RetentionPolicy) =>
      call<RetentionPreview>('POST', `${org(o)}/registries/${seg(r)}/retention/preview`, policy),
    runRetention: (o: string, r: string, dryRun: boolean) =>
      call<GcReport>('POST', `${org(o)}/registries/${seg(r)}/retention/run?dry_run=${dryRun}`),

    signaturePolicy: (o: string, r: string) => call<SignaturePolicy>('GET', `${org(o)}/registries/${seg(r)}/signature-policy`),
    saveSignaturePolicy: (o: string, r: string, policy: SignaturePolicy) =>
      call<SignaturePolicy>('PUT', `${org(o)}/registries/${seg(r)}/signature-policy`, policy),
    deleteSignaturePolicy: (o: string, r: string) => call<void>('DELETE', `${org(o)}/registries/${seg(r)}/signature-policy`),
    /** Manifests checked under the current policy revision that it refuses (or, in audit mode, would). */
    signatureViolations: (o: string, r: string) =>
      call<SignatureViolations>('GET', `${org(o)}/registries/${seg(r)}/signature-policy/violations?limit=200`),

    gcRuns: (before?: string) => call<GcRun[]>('GET', `${v1}/gc/runs?limit=50${before ? `&before=${seg(before)}` : ''}`),
    runGc: (dryRun: boolean) => call<GcReport>('POST', `${v1}/gc?dry_run=${dryRun}`),

    tokens: (o: string) => call<Token[]>('GET', `${org(o)}/tokens`),
    createToken: (o: string, body: NewToken) => call<{ token: Token; secret: string }>('POST', `${org(o)}/tokens`, body),
    revokeToken: (o: string, id: string) => call<void>('DELETE', `${org(o)}/tokens/${seg(id)}`),
    authorizeTokenSso: (o: string, id: string) => call<Token>('POST', `${org(o)}/tokens/${seg(id)}/sso`),

    audit: (o: string, query: AuditFilters & { before?: number; limit: number }) => {
      const params = new URLSearchParams()
      for (const [key, value] of Object.entries(query)) if (value !== undefined && value !== '') params.set(key, String(value))
      return call<AuditEvent[]>('GET', `${org(o)}/audit?${params}`)
    },
    verifyAudit: (o: string) => call<ChainVerification>('GET', `${org(o)}/audit/verify`),

    members: (o: string) => call<unknown[]>('GET', `${org(o)}/members`).then((rows) => rows.map(normalizeMember)),
    setMemberRole: (o: string, userId: string, role: Role) => call<unknown>('PUT', `${org(o)}/members/${seg(userId)}`, { role }),
    removeMember: (o: string, userId: string) => call<void>('DELETE', `${org(o)}/members/${seg(userId)}`),
    suspendMember: (o: string, userId: string) => call<unknown>('POST', `${org(o)}/members/${seg(userId)}/suspend`),
    reactivateMember: (o: string, userId: string) => call<unknown>('POST', `${org(o)}/members/${seg(userId)}/reactivate`),
    /** Instance administrators: suspend, reactivate, or delete an account on the whole server. */
    suspendUser: (userId: string) => call<unknown>('POST', `${v1}/users/${seg(userId)}/suspend`),
    reactivateUser: (userId: string) => call<unknown>('POST', `${v1}/users/${seg(userId)}/reactivate`),
    deleteUser: (userId: string) => call<void>('DELETE', `${v1}/users/${seg(userId)}`),

    scim: (o: string) => call<ScimSettings>('GET', `${org(o)}/scim`),
    /** Creates a SCIM token, revoking the previous one; `secret` is shown once. */
    rotateScimToken: (o: string) => call<ScimSettings & { secret: string }>('POST', `${org(o)}/scim/token`),
    disableScim: (o: string) => call<void>('DELETE', `${org(o)}/scim/token`),
    teams: (o: string) => call<Team[]>('GET', `${org(o)}/teams`),
    team: (o: string, t: string) => call<Team>('GET', `${org(o)}/teams/${seg(t)}`),
    createTeam: (o: string, body: NewTeam) => call<Team>('POST', `${org(o)}/teams`, body),
    updateTeam: (o: string, t: string, body: Partial<NewTeam>) => call<Team>('PATCH', `${org(o)}/teams/${seg(t)}`, body),
    deleteTeam: (o: string, t: string) => call<void>('DELETE', `${org(o)}/teams/${seg(t)}`),
    addTeamMember: (o: string, t: string, userId: string) =>
      call<unknown>('PUT', `${org(o)}/teams/${seg(t)}/members/${seg(userId)}`),
    removeTeamMember: (o: string, t: string, userId: string) =>
      call<void>('DELETE', `${org(o)}/teams/${seg(t)}/members/${seg(userId)}`),

    sso: (o: string) => call<SsoConnection>('GET', `${org(o)}/sso`),
    orgSecurity: (o: string) => call<OrgSecurity>('GET', `${org(o)}/security`),
    putOrgSecurity: (o: string, body: OrgSecurityUpdate) => call<OrgSecurity>('PUT', `${org(o)}/security`, body),
    saveSso: (o: string, body: SsoInput | SamlInput) => call<SsoConnection>('PUT', `${org(o)}/sso`, body),
    deleteSso: (o: string) => call<void>('DELETE', `${org(o)}/sso`),
    /** Starts a test sign-in that returns to `redirect_uri` with what the IdP asserted; nobody is signed in. */
    testSso: (o: string, redirectUri: string) => call<{ url: string }>('POST', `${org(o)}/sso/test`, { redirect_uri: redirectUri }),
    ssoDomains: (o: string) => call<{ domains: VerifiedDomain[] }>('GET', `${org(o)}/sso/domains`),
    addSsoDomain: (o: string, domain: string) => call<VerifiedDomain>('POST', `${org(o)}/sso/domains`, { domain }),
    verifySsoDomain: (o: string, domain: string) => call<VerifiedDomain>('POST', `${org(o)}/sso/domains/${seg(domain)}/verify`),
    deleteSsoDomain: (o: string, domain: string) => call<void>('DELETE', `${org(o)}/sso/domains/${seg(domain)}`),
    ssoEnforcement: (o: string) => call<SsoEnforcement>('GET', `${org(o)}/sso/enforcement`),
    setSsoEnforcement: (o: string, enforced: boolean) => call<SsoEnforcement>('PUT', `${org(o)}/sso/enforcement`, { enforced }),

    trustPolicies: (o: string) => call<TrustPolicy[]>('GET', `${org(o)}/trust-policies`),
    createTrustPolicy: (o: string, body: NewTrustPolicy) => call<TrustPolicy>('POST', `${org(o)}/trust-policies`, body),
    deleteTrustPolicy: (o: string, id: string) => call<void>('DELETE', `${org(o)}/trust-policies/${seg(id)}`),

    webhookEvents: () => call<string[]>('GET', `${v1}/webhook-events`),
    webhooks: (o: string) => call<Webhook[]>('GET', `${org(o)}/webhooks`),
    webhook: (o: string, id: string) => call<Webhook>('GET', `${org(o)}/webhooks/${seg(id)}`),
    createWebhook: (o: string, body: NewWebhook) => call<WebhookWithSecret>('POST', `${org(o)}/webhooks`, body),
    updateWebhook: (o: string, id: string, body: Partial<NewWebhook>) => call<Webhook>('PATCH', `${org(o)}/webhooks/${seg(id)}`, body),
    deleteWebhook: (o: string, id: string) => call<void>('DELETE', `${org(o)}/webhooks/${seg(id)}`),
    rotateWebhookSecret: (o: string, id: string, previousValidFor: string) =>
      call<WebhookWithSecret>('POST', `${org(o)}/webhooks/${seg(id)}/secret`, { previous_valid_for: previousValidFor }),
    webhookDeliveries: (o: string, id: string) => call<WebhookAttempt[]>('GET', `${org(o)}/webhooks/${seg(id)}/deliveries?limit=100`),
    redeliverWebhook: (o: string, id: string, delivery: string) =>
      call<unknown>('POST', `${org(o)}/webhooks/${seg(id)}/deliveries/${seg(delivery)}/redeliver`),
    /** The attempt, or (202) the queued delivery when no worker sent it in time. */
    pingWebhook: (o: string, id: string) => call<WebhookAttempt | { id: string }>('POST', `${org(o)}/webhooks/${seg(id)}/ping`),

    createOrg: (body: { slug: string; name: string }) => call<Org>('POST', `${v1}/orgs`, body),

    invitations: (o: string) => call<Invitation[]>('GET', `${org(o)}/invitations`),
    createInvitation: (o: string, body: NewInvitation) => call<Invitation>('POST', `${org(o)}/invitations`, body),
    revokeInvitation: (o: string, id: string) => call<void>('DELETE', `${org(o)}/invitations/${seg(id)}`),
    myInvitations: () => call<MyInvitation[]>('GET', `${v1}/invitations`),
    acceptInvitation: (id: string) => call<Membership>('POST', `${v1}/invitations/${seg(id)}/accept`),
    domains: (o: string) => call<{ domains: AutoJoinDomain[] }>('GET', `${org(o)}/domains`).then((body) => body.domains),
    saveDomains: (o: string, domains: AutoJoinDomain[]) =>
      call<{ domains: AutoJoinDomain[] }>('PUT', `${org(o)}/domains`, { domains }).then((body) => body.domains),

    /** `provider` is `carrack-cloud` on a cloud-mode server, where every org signs in through Carrack Cloud. */
    ssoEnabled: (o: string) => call<{ enabled: boolean; provider?: string }>('GET', `/auth/${seg(o)}/sso`),
    /** On a cloud-mode server, false until the server has registered with Carrack Cloud. */
    cloudSignInEnabled: () => call<{ enabled: boolean; provider?: string }>('GET', '/auth/sso'),
    /** `code_verifier` is omitted only for IdP-initiated SAML sign-ins, which no dashboard started. */
    exchangeCode: (body: { code: string; code_verifier?: string }) =>
      call<{ token: string; expires_at: string; user: User }>('POST', '/auth/token', body),
    inspectCode: (code: string) =>
      call<{ user: { email: string; name: string | null }; org: { slug: string; name: string | null } | null }>('POST', '/auth/token/inspect', { code }),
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
  login_required: 'Carrack Cloud needs you to sign in again.',
  server_error: 'The Carrack server failed to complete the sign-in.',
}

/** Member rows are `{ user, role, created_at }`; early drafts of the contract sent flat fields. */
function normalizeMember(row: unknown): Member {
  const m = row as Partial<Member> & { user_id?: string; id?: string; email?: string; name?: string | null }
  return {
    user: m.user ?? { id: m.user_id ?? m.id ?? '', email: m.email ?? '', name: m.name ?? null },
    role: m.role === 'admin' ? 'admin' : 'member',
    created_at: m.created_at,
    suspended_at: m.suspended_at ?? null,
    pending: m.pending ?? false,
    scim: m.scim ?? null,
  }
}

export function isOrgAdminGrant(grant: Grant): boolean {
  return grant.registries === '*' && grant.packages === '*' && grant.actions.includes('admin')
}
