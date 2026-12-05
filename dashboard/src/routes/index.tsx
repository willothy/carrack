import { createFileRoute, Navigate } from '@tanstack/react-router'
import { useTarget } from '@/lib/context'
import { useCredentials } from '@/lib/session'

export const Route = createFileRoute('/')({
  ssr: false,
  component: Home,
})

/**
 * Signed in, a server with exactly one org goes straight to it (a single-tenant self-hosted server); otherwise to the
 * org list, which is also where a Carrack Cloud sign-in with invitations lands.
 */
function Home() {
  const { apiUrl } = useTarget()
  const credentials = useCredentials(apiUrl)
  if (credentials.length === 0) return <Navigate to="/sign-in" replace />
  const orgs = new Set(credentials.flatMap((c) => c.memberships.map((m) => m.org.slug)))
  const only = orgs.size === 1 ? [...orgs][0] : undefined
  if (only && credentials.some((c) => c.actsIn.includes(only))) return <Navigate to="/$org" params={{ org: only }} replace />
  return <Navigate to="/orgs" replace />
}
