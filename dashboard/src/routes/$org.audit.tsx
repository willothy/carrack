import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { Fragment, useId, useState } from 'react'
import { AlertIcon, CheckIcon, ChevronRightIcon, ScrollIcon } from '../components/icons'
import { EmptyState, ErrorState, PageHeader, SkeletonRows } from '../components/states'
import { RelativeTime } from '../components/time'
import { Badge, Button, Mono, Select, Spinner, Table, Td, Th, cx } from '../components/ui'
import type { AuditEvent } from '../lib/api'
import { useOrg } from '../lib/context'
import { formatDateTime } from '../lib/format'
import { queries } from '../lib/queries'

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
      <PageHeader
        title="Audit log"
        description="Every change in the org, hash-chained so that editing or deleting an event is detectable."
        actions={<ChainBadge />}
      />
      <div className="mb-3 flex items-center gap-2">
        <label htmlFor={actionId} className="text-[13px] text-muted">
          Action
        </label>
        <Select id={actionId} value={action ?? ''} onChange={(e) => navigate({ search: { action: e.target.value || undefined }, replace: true })} className="w-52 font-mono">
          <option value="">All actions</option>
          {knownActions.map((a) => (
            <option key={a} value={a}>
              {a}
            </option>
          ))}
        </Select>
      </div>
      {events.isPending ? (
        <SkeletonRows rows={8} columns={4} />
      ) : events.isError ? (
        <ErrorState error={events.error} retry={() => events.refetch()} />
      ) : events.data.pages[0]!.length === 0 ? (
        <EmptyState icon={<ScrollIcon size={18} />} title={action ? `No ${action} events` : 'No events yet'}>
          {action ? 'Try another action, or show all of them.' : 'Changes to registries, packages, and tokens show up here.'}
        </EmptyState>
      ) : (
        <div className="flex flex-col gap-3">
          <Table>
            <thead>
              <tr>
                <Th className="w-8">
                  <span className="sr-only">Details</span>
                </Th>
                <Th>Time</Th>
                <Th>Action</Th>
                <Th>Target</Th>
                <Th>Actor</Th>
              </tr>
            </thead>
            <tbody>
              {events.data.pages.flat().map((event) => (
                <EventRow key={event.seq} event={event} />
              ))}
            </tbody>
          </Table>
          {events.hasNextPage ? (
            <Button className="self-center" pending={events.isFetchingNextPage} onClick={() => events.fetchNextPage()}>
              Load older events
            </Button>
          ) : (
            <p className="text-center text-xs text-subtle">Beginning of the log</p>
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
      <tr className={cx('transition-colors duration-100 hover:bg-hover/60', open && 'bg-hover/40')}>
        <Td className="pr-0">
          <button
            type="button"
            aria-expanded={open}
            aria-controls={detailsId}
            aria-label={`Details for event ${event.seq}`}
            onClick={() => setOpen(!open)}
            className="grid size-6 place-items-center rounded text-subtle hover:bg-hover hover:text-fg"
          >
            <ChevronRightIcon size={14} className={cx('transition-transform duration-150', open && 'rotate-90')} />
          </button>
        </Td>
        <Td className="whitespace-nowrap text-muted">
          <RelativeTime iso={event.at} />
        </Td>
        <Td>
          <Mono className="text-fg">{event.action}</Mono>
        </Td>
        <Td>
          <Mono className="block max-w-72 truncate" title={event.target}>
            {event.target}
          </Mono>
        </Td>
        <Td>
          <span className="flex items-center gap-1.5 whitespace-nowrap">
            {event.actor.name ?? event.actor.id ?? event.actor.kind}
            {event.actor.kind !== 'token' && <Badge>{event.actor.kind}</Badge>}
          </span>
        </Td>
      </tr>
      {open && (
        <tr id={detailsId}>
          <td colSpan={5} className="border-b border-line bg-sunken/60 px-4 py-3">
            <dl className="grid grid-cols-[120px_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[12.5px]">
              <dt className="text-muted">Sequence</dt>
              <dd className="font-mono">#{event.seq}</dd>
              <dt className="text-muted">Time</dt>
              <dd>{formatDateTime(event.at)}</dd>
              <dt className="text-muted">Actor</dt>
              <dd className="font-mono">
                {event.actor.kind}
                {event.actor.id && ` ${event.actor.id}`}
              </dd>
              {event.ip && (
                <>
                  <dt className="text-muted">IP</dt>
                  <dd className="font-mono">{event.ip}</dd>
                </>
              )}
              {event.user_agent && (
                <>
                  <dt className="text-muted">User agent</dt>
                  <dd className="truncate font-mono" title={event.user_agent}>
                    {event.user_agent}
                  </dd>
                </>
              )}
              {details && (
                <>
                  <dt className="text-muted">Details</dt>
                  <dd>
                    <pre className="overflow-x-auto font-mono text-[12px] leading-relaxed">{JSON.stringify(details, null, 2)}</pre>
                  </dd>
                </>
              )}
              <dt className="text-muted">Hash</dt>
              <dd className="truncate font-mono text-muted">{event.hash}</dd>
              <dt className="text-muted">Previous</dt>
              <dd className="truncate font-mono text-muted">{event.prev_hash}</dd>
            </dl>
          </td>
        </tr>
      )}
    </Fragment>
  )
}

function ChainBadge() {
  const scope = useOrg()
  const verify = useQuery(queries.verifyAudit(scope))
  const base = 'inline-flex h-7 items-center gap-1.5 rounded-full border px-3 text-xs font-medium'
  if (verify.isPending) {
    return (
      <span className={cx(base, 'border-line text-muted')}>
        <Spinner className="size-3" />
        Verifying chain
      </span>
    )
  }
  if (verify.isError) {
    return (
      <button type="button" onClick={() => verify.refetch()} className={cx(base, 'border-line text-muted hover:text-fg')} title={verify.error.message}>
        <AlertIcon size={13} />
        Could not verify; retry
      </button>
    )
  }
  if (verify.data.broken_at !== null) {
    return (
      <span role="status" className={cx(base, 'border-danger/40 bg-danger-soft text-danger')} title={`${verify.data.events} events verify before it`}>
        <AlertIcon size={13} />
        Chain broken at event #{verify.data.broken_at}
      </span>
    )
  }
  return (
    <span role="status" className={cx(base, 'border-success/30 bg-success-soft text-success')} title={`Head ${verify.data.head}`}>
      <CheckIcon size={13} />
      Chain verified · {verify.data.events} events
    </span>
  )
}
