import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { AlertTriangleIcon, EllipsisIcon, HistoryIcon, RotateCcwIcon, SendIcon } from 'lucide-react'
import { useId, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm'
import { Mono } from '@/components/copy'
import { EmptyState, ErrorState, InlineError, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Field, FieldLabel } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { EventSummary, SecretReveal, WebhookForm, WebhookStatus } from '@/components/webhooks'
import type { Webhook, WebhookAttempt } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { formatDateTime } from '@/lib/format'
import { queries } from '@/lib/queries'

export const Route = createFileRoute('/$org/webhooks/$webhook')({
  head: () => ({ meta: [{ title: 'Webhook · Carrack' }] }),
  component: WebhookPage,
})

function WebhookPage() {
  const scope = useOrg()
  const { webhook: id } = Route.useParams()
  const webhook = useQuery(queries.webhook(scope, id))
  const eyebrow = (
    <Link to="/$org/webhooks" params={{ org: scope.org.slug }} className="hover:text-foreground">
      Webhooks
    </Link>
  )
  if (webhook.isPending || webhook.isError) {
    return (
      <>
        <PageHeader eyebrow={eyebrow} title="Webhook" />
        {webhook.isPending ? <SkeletonRows /> : <ErrorState error={webhook.error} retry={() => webhook.refetch()} />}
      </>
    )
  }
  const hook = webhook.data
  return (
    <>
      <PageHeader
        eyebrow={eyebrow}
        title={
          <span className="flex min-w-0 items-center gap-2.5">
            <Mono className="truncate text-xl">{hook.url}</Mono>
            <WebhookStatus webhook={hook} />
          </span>
        }
        description={hook.description ?? undefined}
        actions={<Actions webhook={hook} />}
      />
      {!hook.enabled && hook.disabled_reason === 'failing' && (
        <div role="alert" className="mb-6 flex gap-3 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3 text-sm">
          <AlertTriangleIcon className="mt-0.5 size-4 shrink-0 text-destructive" />
          <div className="flex flex-col gap-0.5">
            <span className="font-medium">Carrack turned this webhook off after {hook.failures} failed deliveries in a row.</span>
            <span className="text-muted-foreground">
              {hook.failing_since && <>The endpoint has failed since {formatDateTime(hook.failing_since)}. </>}
              Fix it, send a test, then enable the webhook: deliveries still inside their retry window go out again.
            </span>
          </div>
        </div>
      )}
      <dl className="mb-8 grid gap-x-8 gap-y-4 rounded-lg border bg-card px-5 py-4 text-sm sm:grid-cols-4">
        <Detail label="Events">
          <EventSummary events={hook.events} limit={Infinity} />
        </Detail>
        <Detail label="Filter">{hook.filter ? <Mono>{hook.filter}</Mono> : <span className="text-muted-foreground">All packages</span>}</Detail>
        <Detail label="Recent failures">
          {hook.failures > 0 ? (
            <span>
              {hook.failures} since <RelativeTime iso={hook.failing_since} />
            </span>
          ) : (
            <span className="text-muted-foreground">None</span>
          )}
        </Detail>
        <Detail label="Previous secret">
          {hook.previous_secret_until && Date.parse(hook.previous_secret_until) > Date.now() ? (
            <span>
              Signs until <RelativeTime iso={hook.previous_secret_until} />
            </span>
          ) : (
            <span className="text-muted-foreground">None</span>
          )}
        </Detail>
      </dl>
      <DeliveryLog webhook={hook} />
    </>
  )
}

function Detail({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex min-w-0 flex-col gap-1">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="min-w-0">{children}</dd>
    </div>
  )
}

function useRefresh(webhook: Webhook) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  return () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: queries.webhooks(scope).queryKey }),
      queryClient.invalidateQueries({ queryKey: queries.webhookDeliveries(scope, webhook.id).queryKey }),
    ])
}

function Actions({ webhook }: { webhook: Webhook }) {
  const scope = useOrg()
  const refresh = useRefresh(webhook)
  const navigate = useNavigate()
  const [dialog, setDialog] = useState<'edit' | 'rotate' | 'delete' | null>(null)
  const ping = useMutation({
    mutationFn: () => scope.client.pingWebhook(scope.org.slug, webhook.id),
    onSuccess: async (result) => {
      await refresh()
      if (!('success' in result)) toast.info('Test event queued; it shows in the log once it is sent')
      else if (result.success) toast.success(`Test delivered: ${result.status} in ${result.latency_ms} ms`)
      else toast.error(`Test failed: ${result.status ?? result.error ?? 'no response'}`)
    },
    onError: (error) => toast.error(error.message),
  })
  const toggle = useMutation({
    mutationFn: () => scope.client.updateWebhook(scope.org.slug, webhook.id, { enabled: !webhook.enabled }),
    onSuccess: async () => {
      await refresh()
      toast.success(webhook.enabled ? 'Webhook disabled' : 'Webhook enabled')
    },
    onError: (error) => toast.error(error.message),
  })
  const remove = useMutation({
    mutationFn: () => scope.client.deleteWebhook(scope.org.slug, webhook.id),
    onSuccess: async () => {
      await refresh()
      toast.success('Webhook deleted')
      navigate({ to: '/$org/webhooks', params: { org: scope.org.slug } })
    },
  })
  return (
    <>
      <Button variant="outline" onClick={() => ping.mutate()} disabled={ping.isPending}>
        {ping.isPending ? <Spinner /> : <SendIcon />}
        Send test
      </Button>
      <Button variant={webhook.enabled ? 'outline' : 'default'} onClick={() => toggle.mutate()} disabled={toggle.isPending}>
        {toggle.isPending && <Spinner />}
        {webhook.enabled ? 'Disable' : 'Enable'}
      </Button>
      <DropdownMenu>
        <DropdownMenuTrigger render={<Button variant="ghost" size="icon" aria-label="More actions" />}>
          <EllipsisIcon />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-44">
          <DropdownMenuItem onClick={() => setDialog('edit')}>Edit</DropdownMenuItem>
          <DropdownMenuItem onClick={() => setDialog('rotate')}>Rotate secret</DropdownMenuItem>
          <DropdownMenuSeparator />
          <DropdownMenuItem variant="destructive" onClick={() => setDialog('delete')}>
            Delete
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <Dialog open={dialog === 'edit'} onOpenChange={(open) => setDialog(open ? 'edit' : null)}>
        <DialogContent className="sm:max-w-2xl">
          {dialog === 'edit' && (
            <WebhookForm
              webhook={webhook}
              onDone={async () => {
                await refresh()
                toast.success('Webhook saved')
                setDialog(null)
              }}
              onCancel={() => setDialog(null)}
            />
          )}
        </DialogContent>
      </Dialog>
      <Dialog open={dialog === 'rotate'} onOpenChange={(open) => setDialog(open ? 'rotate' : null)}>
        <DialogContent className="sm:max-w-xl">{dialog === 'rotate' && <RotateSecret webhook={webhook} onDone={() => setDialog(null)} />}</DialogContent>
      </Dialog>
      <ConfirmDialog
        open={dialog === 'delete'}
        onOpenChange={(open) => setDialog(open ? 'delete' : null)}
        title="Delete this webhook?"
        description="Carrack stops sending to it at once and drops its pending deliveries and its delivery log."
        confirm="Delete webhook"
        pending={remove.isPending}
        error={remove.error}
        onConfirm={() => remove.mutate()}
      />
    </>
  )
}

function RotateSecret({ webhook, onDone }: { webhook: Webhook; onDone: () => void }) {
  const scope = useOrg()
  const refresh = useRefresh(webhook)
  const id = useId()
  const [overlap, setOverlap] = useState(true)
  const rotate = useMutation({
    mutationFn: () => scope.client.rotateWebhookSecret(scope.org.slug, webhook.id, overlap ? '24h' : '0s'),
    onSuccess: () => refresh(),
  })
  if (rotate.data) {
    return (
      <SecretReveal
        title="New signing secret"
        secret={rotate.data.secret}
        note={overlap ? 'For the next 24 hours each request is signed with the old secret too, so update the endpoint at your pace.' : 'Requests are signed with it alone from now on.'}
        onDone={onDone}
      />
    )
  }
  return (
    <>
      <DialogHeader>
        <DialogTitle>Rotate the signing secret?</DialogTitle>
        <DialogDescription>Carrack makes a new secret and shows it once.</DialogDescription>
      </DialogHeader>
      <Field orientation="horizontal">
        <Checkbox id={id} checked={overlap} onCheckedChange={setOverlap} />
        <FieldLabel htmlFor={id} className="font-normal">
          Keep signing with the old secret too for 24 hours
        </FieldLabel>
      </Field>
      <InlineError error={rotate.error} />
      <DialogFooter>
        <Button variant="outline" onClick={onDone}>
          Cancel
        </Button>
        <Button onClick={() => rotate.mutate()} disabled={rotate.isPending}>
          {rotate.isPending && <Spinner />}
          Rotate secret
        </Button>
      </DialogFooter>
    </>
  )
}

function DeliveryLog({ webhook }: { webhook: Webhook }) {
  const scope = useOrg()
  const log = useQuery(queries.webhookDeliveries(scope, webhook.id))
  return (
    <section aria-labelledby="delivery-log">
      <div className="mb-3 flex items-baseline justify-between gap-4">
        <h2 id="delivery-log" className="font-heading text-base font-semibold">
          Recent deliveries
        </h2>
        <span className="text-xs text-muted-foreground">Every attempt, newest first. Failures retry for a day with growing waits.</span>
      </div>
      {log.isPending ? (
        <SkeletonRows columns={5} />
      ) : log.isError ? (
        <ErrorState error={log.error} retry={() => log.refetch()} />
      ) : log.data.length === 0 ? (
        <EmptyState icon={<HistoryIcon />} title="Nothing delivered yet">
          Deliveries show up here as events happen. Send a test to check the endpoint now.
        </EmptyState>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Time</TableHead>
              <TableHead>Event</TableHead>
              <TableHead>Result</TableHead>
              <TableHead className="text-right">Latency</TableHead>
              <TableHead>Response</TableHead>
              <TableHead>
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {log.data.map((attempt) => (
              <AttemptRow key={attempt.id} webhook={webhook} attempt={attempt} />
            ))}
          </TableBody>
        </Table>
      )}
    </section>
  )
}

function AttemptRow({ webhook, attempt }: { webhook: Webhook; attempt: WebhookAttempt }) {
  const scope = useOrg()
  const refresh = useRefresh(webhook)
  const redeliver = useMutation({
    mutationFn: () => scope.client.redeliverWebhook(scope.org.slug, webhook.id, attempt.delivery_id),
    onSuccess: async () => {
      await refresh()
      toast.success(`Redelivering ${attempt.event_type}`)
    },
    onError: (error) => toast.error(error.message),
  })
  const response = attempt.error ?? attempt.response ?? ''
  return (
    <TableRow data-testid="delivery-attempt">
      <TableCell className="text-muted-foreground">
        <RelativeTime iso={attempt.at} />
      </TableCell>
      <TableCell>
        <Mono title={`Event ${attempt.event_id}`}>{attempt.event_type}</Mono>
      </TableCell>
      <TableCell>
        {attempt.success ? (
          <Badge variant="success">{attempt.status}</Badge>
        ) : (
          <Badge variant="destructive">{attempt.status ?? 'No response'}</Badge>
        )}
      </TableCell>
      <TableCell className="text-right tabular-nums text-muted-foreground">{attempt.latency_ms} ms</TableCell>
      <TableCell className="max-w-xs">
        <Mono className="block truncate text-xs text-muted-foreground" title={response}>
          {response || '—'}
        </Mono>
      </TableCell>
      <TableCell className="text-right">
        {attempt.event_type !== 'ping' && (
          <Button size="sm" variant="ghost" onClick={() => redeliver.mutate()} disabled={redeliver.isPending}>
            {redeliver.isPending ? <Spinner /> : <RotateCcwIcon />}
            Redeliver
          </Button>
        )}
      </TableCell>
    </TableRow>
  )
}
