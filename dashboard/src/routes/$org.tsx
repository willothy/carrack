import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Navigate, Outlet, useNavigate } from '@tanstack/react-router'
import { useMemo } from 'react'
import { Shell } from '../components/shell'
import { createClient, isMissingEndpoint } from '../lib/api'
import { OrgContext, type OrgScope, useTarget } from '../lib/context'
import { queries } from '../lib/queries'
import { credentialFor, removeCredential, useCredentials } from '../lib/session'

/** Everything under an org needs the tab's credential, so it renders in the browser only. */
export const Route = createFileRoute('/$org')({
  ssr: false,
  component: OrgLayout,
})

function OrgLayout() {
  const { org: slug } = Route.useParams()
  const { apiUrl } = useTarget()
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

  if (!scope) return <Navigate to="/sign-in" search={{ org: slug }} replace />
  return (
    <OrgContext.Provider value={scope}>
      <OrgShell scope={scope} />
    </OrgContext.Provider>
  )
}

/** Phase 3 screens appear only when the server answers their endpoints. */
function OrgShell({ scope }: { scope: OrgScope }) {
  const queryClient = useQueryClient()
  const members = useQuery(queries.members(scope))
  const sso = useQuery({ ...queries.sso(scope), enabled: scope.isAdmin })
  const trust = useQuery({ ...queries.trustPolicies(scope), enabled: scope.isAdmin })
  const available = (query: { isError: boolean; error: unknown; isPending: boolean }) => !query.isPending && !(query.isError && isMissingEndpoint(query.error))
  return (
    <Shell
      features={{
        members: available(members),
        sso: scope.isAdmin && available(sso),
        trust: scope.isAdmin && available(trust),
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
