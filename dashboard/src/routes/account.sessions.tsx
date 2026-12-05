import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { LaptopIcon, MonitorSmartphoneIcon, SmartphoneIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { useCloudAccount } from '@/components/cloud-account'
import { ConfirmDialog } from '@/components/confirm'
import { EmptyState, ErrorState, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { createClient, isMissingEndpoint } from '@/lib/api'
import type { CloudSession } from '@/lib/cloud'
import { useTarget } from '@/lib/context'
import { useCredentials } from '@/lib/session'

export const Route = createFileRoute('/account/sessions')({
  head: () => ({ meta: [{ title: 'Sessions · Carrack' }] }),
  component: Sessions,
})

/** A readable device from a user agent: the browser and the system it runs on. */
export function describeAgent(agent: string | null): { label: string; mobile: boolean } {
  if (!agent) return { label: 'Unknown device', mobile: false }
  const browser = /Edg\//.test(agent)
    ? 'Edge'
    : /Firefox\//.test(agent)
      ? 'Firefox'
      : /Chrome\//.test(agent)
        ? 'Chrome'
        : /Safari\//.test(agent)
          ? 'Safari'
          : /curl\//.test(agent)
            ? 'curl'
            : (agent.split(/[ /]/)[0] ?? 'Unknown')
  const system = /iPhone|iPad/.test(agent)
    ? 'iOS'
    : /Android/.test(agent)
      ? 'Android'
      : /Mac OS X|Macintosh/.test(agent)
        ? 'macOS'
        : /Windows/.test(agent)
          ? 'Windows'
          : /Linux/.test(agent)
            ? 'Linux'
            : null
  return { label: system ? `${browser} on ${system}` : browser, mobile: /Mobile|iPhone|Android/.test(agent) }
}

const methods: Record<string, string> = { github: 'GitHub', google: 'Google', email: 'Email link', sso: 'Company SSO', oidc: 'Single sign-on', saml: 'Single sign-on' }

function signedInWith(method: string | null, amr: string[] = []): string {
  const first = amr.find((m) => methods[m]) ?? method ?? ''
  const name = methods[first] ?? (first.startsWith('company:') ? 'Company SSO' : 'Carrack Cloud')
  return amr.includes('mfa') || amr.includes('otp') || amr.includes('hwk') ? `${name} + two-factor` : name
}

function Device({ agent, title, detail, current, action }: { agent: string | null; title?: string; detail: React.ReactNode; current: boolean; action: React.ReactNode }) {
  const device = describeAgent(agent)
  const Icon = device.mobile ? SmartphoneIcon : LaptopIcon
  return (
    <li className="flex flex-wrap items-center gap-3 py-3 first:pt-0 last:pb-0">
      <div className="grid size-8 shrink-0 place-items-center rounded-md border bg-muted/60 text-muted-foreground">
        <Icon className="size-4" />
      </div>
      <div className="flex min-w-0 flex-1 flex-col">
        <span className="flex items-center gap-2 text-sm font-medium">
          {title ?? device.label}
          {current && <Badge variant="success">This browser</Badge>}
        </span>
        <span className="truncate text-xs text-muted-foreground">{detail}</span>
      </div>
      {action}
    </li>
  )
}

function Sessions() {
  const target = useTarget()
  const queryClient = useQueryClient()
  const credentials = useCredentials(target.apiUrl)
  const credential = credentials.find((c) => c.kind === 'user')
  const client = credential ? createClient(target.apiUrl, { token: credential.token }) : null
  const server = useQuery({ queryKey: ['me', 'sessions', credential?.token], queryFn: () => client!.mySessions(), enabled: client !== null })
  const cloud = useCloudAccount()
  const cloudSessions = useQuery({ queryKey: ['cloud', 'sessions'], queryFn: () => cloud.client!.sessions(), enabled: cloud.client !== null })
  const hosted = target.mode === 'hosted'
  const refresh = () => Promise.all([queryClient.invalidateQueries({ queryKey: ['me', 'sessions'] }), queryClient.invalidateQueries({ queryKey: ['cloud', 'sessions'] })])

  const [confirming, setConfirming] = useState(false)
  const revokeOthers = useMutation({
    mutationFn: async () => {
      const [mine, theirs] = await Promise.all([client?.revokeMyOtherSessions(), cloud.client?.revokeOtherSessions()])
      return (mine?.revoked ?? 0) + (theirs?.revoked ?? 0)
    },
    onSuccess: async (revoked) => {
      setConfirming(false)
      toast.success(revoked === 1 ? 'Signed out 1 other session' : `Signed out ${revoked} other sessions`)
      await refresh()
    },
  })
  const revokeServer = useMutation({
    mutationFn: (id: string) => client!.revokeMySession(id),
    onSuccess: async () => {
      toast.success('Session signed out')
      await refresh()
    },
  })
  const revokeCloud = useMutation({
    mutationFn: (session: CloudSession) => cloud.client!.revokeSession(session.id),
    onSuccess: async () => {
      toast.success('Signed out of Carrack Cloud on that device')
      await refresh()
    },
  })
  const others = (server.data?.filter((s) => !s.current).length ?? 0) + (cloudSessions.data?.filter((s) => !s.current).length ?? 0)
  const host = new URL(target.registryUrl).host

  return (
    <>
      <PageHeader
        title="Sessions"
        description="Where you are signed in. Signing a session out ends it at once; anything it was doing has to sign in again."
        actions={
          <ConfirmDialog
            open={confirming}
            onOpenChange={setConfirming}
            trigger={
              <Button variant="outline" disabled={others === 0}>
                Sign out others
              </Button>
            }
            title="Sign out every other session?"
            description="Every session except this browser's ends now, here and on Carrack Cloud."
            confirm="Sign out others"
            onConfirm={() => revokeOthers.mutate()}
            pending={revokeOthers.isPending}
            error={revokeOthers.error}
          />
        }
      />
      <div className="flex flex-col gap-6">
        <Card>
          <CardHeader>
            <CardTitle>On {host}</CardTitle>
            <CardDescription>Dashboard and API sessions on this registry server, which last 12 hours.</CardDescription>
          </CardHeader>
          <CardContent>
            {server.isPending ? (
              <SkeletonRows rows={2} columns={2} />
            ) : server.isError ? (
              isMissingEndpoint(server.error) ? (
                <p className="text-sm text-muted-foreground">This server does not list sessions yet.</p>
              ) : (
                <ErrorState error={server.error} retry={() => server.refetch()} />
              )
            ) : server.data.length === 0 ? (
              <EmptyState icon={<MonitorSmartphoneIcon />} title="No sessions" />
            ) : (
              <ul className="divide-y" aria-label="Server sessions">
                {server.data.map((session) => (
                  <Device
                    key={session.id}
                    agent={session.user_agent}
                    current={session.current}
                    detail={
                      <>
                        {[session.ip, signedInWith(session.method, session.amr), session.org].filter(Boolean).join(' · ')}
                        {' · active '}
                        <RelativeTime iso={session.last_used_at ?? session.created_at} />
                      </>
                    }
                    action={
                      !session.current && (
                        <Button variant="ghost" size="sm" disabled={revokeServer.isPending} onClick={() => revokeServer.mutate(session.id)}>
                          Sign out
                        </Button>
                      )
                    }
                  />
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
        {hosted && (
          <Card>
            <CardHeader>
              <CardTitle>Carrack Cloud</CardTitle>
              <CardDescription>Browsers signed in to your Carrack Cloud account, which sign you in to every registry for seven days.</CardDescription>
            </CardHeader>
            <CardContent>
              {!cloud.client || cloudSessions.isPending ? (
                cloud.stalled ? (
                  <ErrorState error={new Error('Carrack Cloud did not let you in.')} retry={cloud.connect} />
                ) : (
                  <SkeletonRows rows={2} columns={2} />
                )
              ) : cloudSessions.isError ? (
                <ErrorState error={cloudSessions.error} retry={() => cloudSessions.refetch()} />
              ) : (
                <ul className="divide-y" aria-label="Carrack Cloud sessions">
                  {cloudSessions.data.map((session) => (
                    <Device
                      key={session.id}
                      agent={session.user_agent}
                      current={session.current}
                      detail={
                        <>
                          {[session.ip, signedInWith(session.method, session.second_factor ? ['mfa'] : [])].filter(Boolean).join(' · ')}
                          {' · active '}
                          <RelativeTime iso={session.last_seen_at ?? session.created_at} />
                        </>
                      }
                      action={
                        !session.current && (
                          <Button variant="ghost" size="sm" disabled={revokeCloud.isPending} onClick={() => revokeCloud.mutate(session)}>
                            Sign out
                          </Button>
                        )
                      }
                    />
                  ))}
                </ul>
              )}
            </CardContent>
          </Card>
        )}
      </div>
    </>
  )
}
