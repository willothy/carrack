import { useQuery } from '@tanstack/react-query'
import { createFileRoute, Outlet, useLocation } from '@tanstack/react-router'
import { useEffect, useMemo, useState } from 'react'
import { AccountShell, useSignOut } from '@/components/account'
import { ErrorState } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { createCloudClient, useCloudToken } from '@/lib/cloud'
import { CloudContext, type CloudScope, useTarget } from '@/lib/context'
import { beginCloudConnect } from '@/lib/pkce'
import { Centered } from './__root'

/**
 * The hosted dashboard's Self-host area talks to Gantry Cloud itself, with a cloud API token from the cloud's own
 * code flow. Someone already signed in to Gantry Cloud passes through it without seeing a sign-in page.
 */
export const Route = createFileRoute('/self-host')({
  ssr: false,
  head: () => ({ meta: [{ title: 'Self-host · Gantry' }] }),
  component: SelfHostLayout,
})

const attemptKey = 'gantry.cloud-connect-at'

function SelfHostLayout() {
  const target = useTarget()
  const cloud = target.mode === 'hosted' ? target.cloud : null
  if (!cloud) {
    return (
      <Centered title="Self-hosting is set up from Gantry Cloud">
        <p className="text-sm text-muted-foreground">Open the hosted dashboard to register a self-hosted server.</p>
      </Centered>
    )
  }
  return <Connected cloudUrl={cloud.url} />
}

function Connected({ cloudUrl }: { cloudUrl: string }) {
  const token = useCloudToken(cloudUrl)
  const href = useLocation({ select: (location) => location.href })
  const signOut = useSignOut()
  const [stalled, setStalled] = useState(false)

  const connect = async () => {
    sessionStorage.setItem(attemptKey, String(Date.now()))
    window.location.assign(await beginCloudConnect(cloudUrl, href))
  }

  useEffect(() => {
    if (token) return
    // A token the cloud rejects right after issuing it would otherwise bounce between here and the cloud forever.
    const last = Number(sessionStorage.getItem(attemptKey) ?? 0)
    if (Date.now() - last < 15_000) setStalled(true)
    else void connect()
  }, [token])

  const client = useMemo(() => (token ? createCloudClient(cloudUrl, token.token) : null), [cloudUrl, token])
  const me = useQuery({ queryKey: ['cloud', cloudUrl, 'me'], queryFn: () => client!.me(), enabled: client !== null, retry: false })
  const scope = useMemo<CloudScope | null>(() => (client && me.data ? { cloudUrl, client, me: me.data } : null), [client, cloudUrl, me.data])

  if (!token) {
    return stalled ? (
      <Centered title="Gantry Cloud did not let you in">
        <p className="text-sm text-muted-foreground">The sign-in finished, but the cloud rejected the token it issued. Try once more.</p>
        <Button variant="outline" size="sm" onClick={connect}>
          Sign in to Gantry Cloud
        </Button>
      </Centered>
    ) : (
      <Centered title="Connecting to Gantry Cloud">
        <Spinner className="text-muted-foreground" />
      </Centered>
    )
  }
  return (
    <AccountShell account={scope ? { name: scope.me.user.name || scope.me.user.email, detail: scope.me.user.email } : null} onSignOut={signOut}>
      {me.isError ? (
        <ErrorState error={me.error} retry={() => me.refetch()} />
      ) : scope ? (
        <CloudContext.Provider value={scope}>
          <Outlet />
        </CloudContext.Provider>
      ) : (
        <div className="flex justify-center py-16">
          <Spinner className="text-muted-foreground" />
        </div>
      )}
    </AccountShell>
  )
}
