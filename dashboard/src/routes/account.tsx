import { createFileRoute, Navigate, Outlet } from '@tanstack/react-router'
import { AccountNav, AppShell } from '@/components/shell'
import { useTarget } from '@/lib/context'
import { useCredentials } from '@/lib/session'

/** The signed-in person's settings, in the same shell as everything else. */
export const Route = createFileRoute('/account')({
  ssr: false,
  head: () => ({ meta: [{ title: 'Account · Carrack' }] }),
  component: AccountLayout,
})

function AccountLayout() {
  const { apiUrl } = useTarget()
  const credentials = useCredentials(apiUrl)
  if (!credentials.some((c) => c.kind === 'user')) return <Navigate to="/sign-in" search={{}} replace />
  return (
    <AppShell nav={<AccountNav />}>
      <Outlet />
    </AppShell>
  )
}
