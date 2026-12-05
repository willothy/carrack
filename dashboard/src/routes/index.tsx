import { createFileRoute, Navigate } from '@tanstack/react-router'
import { useTarget } from '@/lib/context'
import { useCredentials } from '@/lib/session'

export const Route = createFileRoute('/')({
  ssr: false,
  component: Home,
})

function Home() {
  const { apiUrl, mode } = useTarget()
  const credentials = useCredentials(apiUrl)
  if (mode !== 'self-hosted') return <Navigate to={credentials.length > 0 ? '/orgs' : '/sign-in'} replace />
  const first = credentials[0]?.actsIn[0]
  if (!first) return <Navigate to="/sign-in" replace />
  return <Navigate to="/$org" params={{ org: first }} replace />
}
