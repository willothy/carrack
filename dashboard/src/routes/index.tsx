import { createFileRoute, Navigate } from '@tanstack/react-router'
import { useTarget } from '../lib/context'
import { useCredentials } from '../lib/session'

export const Route = createFileRoute('/')({
  ssr: false,
  component: Home,
})

function Home() {
  const { apiUrl } = useTarget()
  const first = useCredentials(apiUrl)[0]?.memberships[0]
  if (!first) return <Navigate to="/sign-in" replace />
  return <Navigate to="/$org" params={{ org: first.org.slug }} replace />
}
