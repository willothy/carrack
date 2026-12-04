import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { CheckIcon, ChevronRightIcon, ScrollTextIcon, TriangleAlertIcon } from 'lucide-react'
import { Fragment, useId, useState } from 'react'
import { EmptyState, ErrorState, PageHeader, SkeletonRows } from '@/components/states'
import { Mono } from '@/components/copy'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { AuditEvent } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { formatDateTime } from '@/lib/format'
import { queries } from '@/lib/queries'
import { cn } from '@/lib/utils'

const knownActions = [
  'registry.create',
  'registry.delete',
  'token.create',
  'token.revoke',
  'version.publish',
  'version.deprecate',
  'version.yank',
  'version.unyank',
  'version.delete',
  'package.delete',
  'tag.set',
  'tag.delete',
  'blob.delete',
]
const actionItems = [{ value: '', label: 'All actions' }, ...knownActions.map((a) => ({ value: a, label: a }))]

export const Route = createFileRoute('/$org/audit')({
  validateSearch: (search: Record<string, unknown>): { action?: string } => ({
    action: typeof search.action === 'string' && search.action ? search.action : undefined,
  }),
  head: () => ({ meta: [{ title: 'Audit log · Gantry' }] }),
  component: Audit,
})

const pageSize = 50

function Audit() {
  const scope = useOrg()
  const { action } = Route.useSearch()
  const navigate = useNavigate({ from: Route.fullPath })
  const actionId = useId()
  const events = useInfiniteQuery({
    queryKey: [scope.org.slug, 'audit', 'events', action ?? null],
    queryFn: ({ pageParam }) => scope.client.audit(scope.org.slug, { before: pageParam, action, limit: pageSize }),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (page) => (page.length === pageSize ? page[page.length - 1]!.seq : undefined),
  })

  return (
    <>
      <PageHeader title="Audit log" description="Every change in the org, hash-chained so that editing or deleting an event is detectable." actions={<ChainBadge />} />
      <div className="mb-3 flex items-center gap-2">
        <Label htmlFor={actionId} className="font-normal text-muted-foreground">
          Action
        </Label>
        <Select items={actionItems} value={action ?? ''} onValueChange={(value) => navigate({ search: { action: (value as string) || undefined }, replace: true })}>
          <SelectTrigger id={actionId} className="w-52 bg-card font-mono">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {actionItems.map((item) => (
              <SelectItem key={item.value} value={item.value} className="font-mono">
                {item.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {events.isPending ? (
        <SkeletonRows rows={8} columns={4} />
      ) : events.isError ? (
        <ErrorState error={events.error} retry={() => events.refetch()} />
      ) : events.data.pages[0]!.length === 0 ? (
        <EmptyState icon={<ScrollTextIcon />} title={action ? `No ${action} events` : 'No events yet'}>
          {action ? 'Try another action, or show all of them.' : 'Changes to registries, packages, and tokens show up here.'}
        </EmptyState>
      ) : (
        <div className="flex flex-col gap-3">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-8">
                  <span className="sr-only">Details</span>
                </TableHead>
                <TableHead>Time</TableHead>
                <TableHead>Action</TableHead>
                <TableHead>Target</TableHead>
                <TableHead>Actor</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {events.data.pages.flat().map((event) => (
                <EventRow key={event.seq} event={event} />
              ))}
            </TableBody>
          </Table>
          {events.hasNextPage ? (
            <Button variant="outline" className="self-center" disabled={events.isFetchingNextPage} onClick={() => events.fetchNextPage()}>
              {events.isFetchingNextPage && <Spinner />}
              Load older events
            </Button>
          ) : (
            <p className="text-center text-xs text-muted-foreground">Beginning of the log</p>
          )}
        </div>
      )}
    </>
  )
}

function EventRow({ event }: { event: AuditEvent }) {
  const [open, setOpen] = useState(false)
  const detailsId = useId()
  const details = event.details && typeof event.details === 'object' && Object.keys(event.details).length > 0 ? event.details : null
  return (
    <Fragment>
      <TableRow className={cn(open && 'bg-muted/40')}>
        <TableCell className="pr-0">
          <Button variant="ghost" size="icon-xs" aria-expanded={open} aria-controls={detailsId} aria-label={`Details for event ${event.seq}`} onClick={() => setOpen(!open)} className="text-muted-foreground">
            <ChevronRightIcon className={cn('transition-transform duration-150', open && 'rotate-90')} />
          </Button>
        </TableCell>
        <TableCell className="text-muted-foreground">
          <RelativeTime iso={event.at} />
        </TableCell>
        <TableCell>
          <Mono>{event.action}</Mono>
        </TableCell>
        <TableCell>
          <Mono className="block max-w-72 truncate" title={event.target}>
            {event.target}
          </Mono>
        </TableCell>
        <TableCell>
          <span className="flex items-center gap-1.5">
            {event.actor.name ?? event.actor.id ?? event.actor.kind}
            {event.actor.kind !== 'token' && <Badge variant="secondary">{event.actor.kind}</Badge>}
          </span>
        </TableCell>
      </TableRow>
      {open && (
        <TableRow id={detailsId} className="bg-muted/40 hover:bg-muted/40">
          <TableCell colSpan={5} className="px-4 py-3 whitespace-normal">
            <dl className="grid grid-cols-[120px_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[13px]">
              <dt className="text-muted-foreground">Sequence</dt>
              <dd className="font-mono">#{event.seq}</dd>
              <dt className="text-muted-foreground">Time</dt>
              <dd>{formatDateTime(event.at)}</dd>
              <dt className="text-muted-foreground">Actor</dt>
              <dd className="font-mono">
                {event.actor.kind}
                {event.actor.id && ` ${event.actor.id}`}
              </dd>
              {event.ip && (
                <>
                  <dt className="text-muted-foreground">IP</dt>
                  <dd className="font-mono">{event.ip}</dd>
                </>
              )}
              {event.user_agent && (
                <>
                  <dt className="text-muted-foreground">User agent</dt>
                  <dd className="truncate font-mono" title={event.user_agent}>
                    {event.user_agent}
                  </dd>
                </>
              )}
              {details && (
                <>
                  <dt className="text-muted-foreground">Details</dt>
                  <dd>
                    <pre className="overflow-x-auto font-mono text-xs leading-relaxed">{JSON.stringify(details, null, 2)}</pre>
                  </dd>
                </>
              )}
              <dt className="text-muted-foreground">Hash</dt>
              <dd className="truncate font-mono text-muted-foreground">{event.hash}</dd>
              <dt className="text-muted-foreground">Previous</dt>
              <dd className="truncate font-mono text-muted-foreground">{event.prev_hash}</dd>
            </dl>
          </TableCell>
        </TableRow>
      )}
    </Fragment>
  )
}

function ChainBadge() {
  const scope = useOrg()
  const verify = useQuery(queries.verifyAudit(scope))
  const base = 'h-7 rounded-full px-3 text-xs'
  if (verify.isPending) {
    return (
      <Badge variant="outline" className={base}>
        <Spinner className="size-3" />
        Verifying chain
      </Badge>
    )
  }
  if (verify.isError) {
    return (
      <Button variant="outline" size="sm" onClick={() => verify.refetch()} title={verify.error.message} className="rounded-full">
        <TriangleAlertIcon />
        Could not verify; retry
      </Button>
    )
  }
  if (verify.data.broken_at !== null) {
    return (
      <Badge role="status" variant="destructive" className={base} title={`${verify.data.events} events verify before it`}>
        <TriangleAlertIcon />
        Chain broken at event #{verify.data.broken_at}
      </Badge>
    )
  }
  return (
    <Badge role="status" variant="success" className={base} title={`Head ${verify.data.head}`}>
      <CheckIcon />
      Chain verified · {verify.data.events} events
    </Badge>
  )
}
