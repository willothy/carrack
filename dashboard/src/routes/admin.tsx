import { createFileRoute, Navigate, Outlet, useNavigate } from '@tanstack/react-router'
import { ShieldOffIcon } from 'lucide-react'
import { useMemo } from 'react'
import { AppShell, HomeNav } from '@/components/shell'
import { EmptyState } from '@/components/states'
import { createClient } from '@/lib/api'
import { AdminContext, type AdminScope, useTarget } from '@/lib/context'
import { removeCredential, useCredentials } from '@/lib/session'

/**
 * Instance administration: who administers the server, and garbage collection. Users holding the instance
 * administrator role reach it with their session; instance administrator tokens are for the CLI and automation.
 */
export const Route = createFileRoute('/admin')({
  ssr: false,
  head: () => ({ meta: [{ title: 'Instance · Carrack' }] }),
  component: AdminLayout,
})

function AdminLayout() {
  const { apiUrl } = useTarget()
  const navigate = useNavigate()
  const credentials = useCredentials(apiUrl)
  const credential = credentials.find((c) => c.instanceAdmin)
  const scope = useMemo<AdminScope | null>(() => {
    if (!credential) return null
    const client = createClient(apiUrl, {
      token: credential.token,
      onUnauthorized: () => {
        removeCredential(apiUrl, credential.token)
        navigate({ to: '/sign-in', search: { reason: 'expired' } })
      },
    })
    return { client, credential }
  }, [apiUrl, credential, navigate])
  if (credentials.length === 0) return <Navigate to="/sign-in" search={{}} replace />
  return (
    <AppShell nav={<HomeNav />}>
      {scope ? (
        <AdminContext.Provider value={scope}>
          <Outlet />
        </AdminContext.Provider>
      ) : (
        <EmptyState icon={<ShieldOffIcon />} title="For instance administrators">
          Ask an instance administrator of this server to grant you the role.
        </EmptyState>
      )}
    </AppShell>
  )
}
