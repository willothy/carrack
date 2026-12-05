import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { ArrowUpRightIcon, KeyRoundIcon, TriangleAlertIcon } from 'lucide-react'
import { useId, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm'
import { CopyButton } from '@/components/copy'
import { DockerSnippet, freshTokens, TenantStatusBadge, tenantDashboardUrl } from '@/components/self-host'
import { EmptyState, ErrorState, InlineError, PageHeader } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Button, buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Spinner } from '@/components/ui/spinner'
import { useCloud, useTarget } from '@/lib/context'

export const Route = createFileRoute('/self-host/$slug')({
  head: ({ params }) => ({ meta: [{ title: `${params.slug} · Self-host · Carrack` }] }),
  component: ServerPage,
})

function ServerPage() {
  const { slug } = Route.useParams()
  const { me, client, cloudUrl } = useCloud()
  const { cloud } = useTarget()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [token, setToken] = useState(() => freshTokens.get(slug) ?? null)
  const [confirmDelete, setConfirmDelete] = useState(false)
  const tenant = me.tenants.find((t) => t.slug === slug)

  const status = useQuery({
    queryKey: ['cloud', cloudUrl, 'status', slug],
    queryFn: () => client.status(slug),
    enabled: tenant !== undefined,
    refetchInterval: (query) => (query.state.data?.state === 'active' ? 30_000 : 3_000),
  })
  const rotate = useMutation({
    mutationFn: () => client.rotateToken(slug),
    onSuccess: ({ registration_token }) => {
      freshTokens.set(slug, registration_token)
      setToken(registration_token)
    },
  })
  const remove = useMutation({
    mutationFn: () => client.deleteTenant(slug),
    onSuccess: async () => {
      freshTokens.delete(slug)
      await queryClient.invalidateQueries({ queryKey: ['cloud', cloudUrl, 'me'] })
      toast.success(`Deleted ${tenant?.display_name || slug}`)
      await navigate({ to: '/self-host' })
    },
  })

  if (!cloud) return null
  if (!tenant) {
    return (
      <EmptyState title="No server by that name" action={<Link to="/self-host" className="text-sm font-medium text-primary-text hover:underline">Back to Self-host</Link>}>
        It may have been deleted, or it belongs to someone else.
      </EmptyState>
    )
  }

  const state = status.data?.state
  const dashboard = tenantDashboardUrl(cloud, slug)
  const active = state === 'active'

  return (
    <>
      <PageHeader
        eyebrow={
          <Link to="/self-host" className="hover:text-foreground">
            Self-host
          </Link>
        }
        title={tenant.display_name || slug}
        description={dashboard ? <span className="font-mono text-xs">{new URL(dashboard).host}</span> : undefined}
        actions={
          active &&
          dashboard && (
            <a href={dashboard} className={buttonVariants()}>
              Open dashboard
              <ArrowUpRightIcon />
            </a>
          )
        }
      />
      <div className="flex flex-col gap-6">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2.5">
              Status
              <span aria-live="polite">
                <TenantStatusBadge state={state} />
              </span>
            </CardTitle>
            <CardDescription>
              {state === 'active'
                ? 'The server is registered. People sign in to it with Carrack Cloud.'
                : state === 'unreachable'
                  ? 'Carrack Cloud cannot reach the server at its public URL. Check that it is running and reachable from the internet.'
                  : 'Start the server with the command below. This page updates on its own when it registers.'}
            </CardDescription>
          </CardHeader>
          {status.isError ? (
            <CardContent>
              <ErrorState error={status.error} retry={() => status.refetch()} />
            </CardContent>
          ) : (
            (status.data?.server_url || status.data?.registered_at) && (
              <CardContent>
                <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[140px_minmax(0,1fr)]">
                  {status.data.server_url && (
                    <>
                      <dt className="text-muted-foreground">Server</dt>
                      <dd className="truncate font-mono text-[13px]">{status.data.server_url}</dd>
                    </>
                  )}
                  {status.data.registered_at && (
                    <>
                      <dt className="text-muted-foreground">Registered</dt>
                      <dd>
                        <RelativeTime iso={status.data.registered_at} />
                      </dd>
                    </>
                  )}
                </dl>
              </CardContent>
            )
          )}
        </Card>

        {(!active || token) && (
          <Card>
            <CardHeader>
              <CardTitle>Connect your server</CardTitle>
              <CardDescription>The token registers one server once, within 24 hours. After that the server holds its own credentials.</CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-5">
              {token ? <RegistrationToken token={token} /> : <MissingToken pending={rotate.isPending} onRotate={() => rotate.mutate()} />}
              <InlineError error={rotate.error} />
              <DockerSnippet cloud={cloud} token={token} />
            </CardContent>
          </Card>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-destructive/25 px-4 py-3">
          <div className="flex flex-col">
            <span className="text-sm font-medium">Delete this server</span>
            <span className="text-sm text-muted-foreground">Its dashboard address stops working. The server keeps its packages.</span>
          </div>
          <ConfirmDialog
            trigger={<Button variant="destructive">Delete</Button>}
            open={confirmDelete}
            onOpenChange={setConfirmDelete}
            title={`Delete ${tenant.display_name || slug}?`}
            description={`${dashboard ? new URL(dashboard).host : slug} stops working and the server can no longer sign people in with Carrack Cloud. Its packages and data stay on the server.`}
            confirm="Delete server"
            pending={remove.isPending}
            error={remove.error}
            onConfirm={() => remove.mutate()}
          />
        </div>
      </div>
    </>
  )
}

function RegistrationToken({ token }: { token: string }) {
  const id = useId()
  return (
    <div className="flex flex-col gap-2">
      <p className="flex items-start gap-2 rounded-lg border border-warning/30 bg-warning-soft px-3 py-2 text-sm">
        <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warning" />
        Copy the registration token now. Carrack Cloud shows it only once.
      </p>
      <div className="flex items-center gap-1 rounded-lg border border-input bg-muted/60 py-1 pr-1 pl-3">
        <label htmlFor={id} className="sr-only">
          Registration token
        </label>
        <input
          id={id}
          readOnly
          value={token}
          onFocus={(e) => e.target.select()}
          className="min-w-0 flex-1 bg-transparent font-mono text-[13px] outline-none"
          data-testid="registration-token"
        />
        <CopyButton value={token} label="Copy token" />
      </div>
    </div>
  )
}

function MissingToken({ pending, onRotate }: { pending: boolean; onRotate: () => void }) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-muted/40 px-3 py-2.5">
      <p className="text-sm text-muted-foreground">The registration token was shown when you created this server. Generate a new one if you need it.</p>
      <Button variant="outline" size="sm" disabled={pending} onClick={onRotate}>
        {pending ? <Spinner /> : <KeyRoundIcon />}
        New token
      </Button>
    </div>
  )
}
