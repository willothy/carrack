import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link, Navigate, Outlet, useNavigate } from '@tanstack/react-router'
import { useMemo } from 'react'
import { Shell } from '@/components/shell'
import { createClient, isMissingEndpoint } from '@/lib/api'
import { OrgContext, type OrgScope, useTarget } from '@/lib/context'
import { queries } from '@/lib/queries'
import { credentialFor, removeCredential, useCredentials } from '@/lib/session'
import { Centered } from './__root'

/** Everything under an org needs the tab's credential, so it renders in the browser only. */
export const Route = createFileRoute('/$org')({
  ssr: false,
  component: OrgLayout,
})

function OrgLayout() {
  const { org: slug } = Route.useParams()
  const { apiUrl, mode } = useTarget()
  const navigate = useNavigate()
  const credentials = useCredentials(apiUrl)
  const credential = credentialFor(credentials, slug)

  const scope = useMemo<OrgScope | null>(() => {
    const membership = credential?.memberships.find((m) => m.org.slug === slug)
    if (!credential || !membership) return null
    const client = createClient(apiUrl, {
      token: credential.token,
      onUnauthorized: () => {
        removeCredential(apiUrl, credential.token)
        navigate({ to: '/sign-in', search: { org: slug, reason: 'expired' } })
      },
    })
    return { org: membership.org, role: membership.role, isAdmin: membership.role === 'admin', client, credential }
  }, [apiUrl, credential, navigate, slug])

  if (!scope) {
    // On a cloud-mode server one session covers every org, so signing in again would not help.
    if (mode !== 'self-hosted' && credentials.some((c) => c.kind === 'user')) {
      return (
        <Centered title={`You are not a member of ${slug}`}>
          <p className="text-sm text-muted-foreground">Ask one of its administrators to invite you. Invitations show up with your organizations.</p>
          <Link to="/orgs" className="text-sm font-medium text-primary-text hover:underline">
            Your organizations
          </Link>
        </Centered>
      )
    }
    return <Navigate to="/sign-in" search={{ org: slug }} replace />
  }
  return (
    <OrgContext.Provider value={scope}>
      <OrgShell scope={scope} />
    </OrgContext.Provider>
  )
}

/**
 * Phase 3 screens appear only when the server answers their endpoints. On a cloud-mode server everyone signs in
 * through Gantry Cloud, so its single sign-on page sets up company SSO there, then verified domains and enforcement.
 */
function OrgShell({ scope }: { scope: OrgScope }) {
  const queryClient = useQueryClient()
  const cloud = useTarget().mode !== 'self-hosted'
  const members = useQuery(queries.members(scope))
  const sso = useQuery({ ...queries.sso(scope), enabled: scope.isAdmin && !cloud })
  const enforcement = useQuery({ ...queries.ssoEnforcement(scope), enabled: scope.isAdmin && cloud })
  const scim = useQuery({ ...queries.scim(scope), enabled: scope.isAdmin })
  const trust = useQuery({ ...queries.trustPolicies(scope), enabled: scope.isAdmin })
  const webhooks = useQuery({ ...queries.webhooks(scope), enabled: scope.isAdmin })
  const available = (query: { isError: boolean; error: unknown; isPending: boolean }) => !query.isPending && !(query.isError && isMissingEndpoint(query.error))
  return (
    <Shell
      features={{
        members: available(members),
        sso: scope.isAdmin && available(cloud ? enforcement : sso),
        scim: scope.isAdmin && available(scim),
        trust: scope.isAdmin && available(trust),
        webhooks: scope.isAdmin && available(webhooks),
      }}
      onSignOut={async () => {
        if (scope.credential.kind === 'user') await scope.client.logout().catch(() => {})
        queryClient.clear()
      }}
    >
      <Outlet />
    </Shell>
  )
}
