import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { CheckIcon, ChevronRightIcon, ScrollTextIcon, SearchIcon, TriangleAlertIcon, XIcon } from 'lucide-react'
import { Fragment, useEffect, useId, useState } from 'react'
import { Avatar } from '@/components/avatar'
import { EmptyState, ErrorState, PageHeader, SkeletonRows } from '@/components/states'
import { Mono } from '@/components/copy'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useDebounced } from '@/hooks/use-debounced'
import type { AuditEvent, AuditFilters } from '@/lib/api'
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
const actionGroups = ['registry.', 'token.', 'version.', 'package.', 'tag.', 'member.', 'team.', 'sso.', 'auth.', 'retention.', 'gc.']
/** `prefix:token.` filters by action prefix, `exact:token.create` by one action. */
const actionItems = [
  { value: '', label: 'All actions' },
  ...actionGroups.map((g) => ({ value: `prefix:${g}`, label: `${g}*` })),
  ...knownActions.map((a) => ({ value: `exact:${a}`, label: a })),
]

const ranges = { '1h': 3_600_000, '24h': 86_400_000, '7d': 604_800_000, '30d': 2_592_000_000 } as const
type Range = keyof typeof ranges | 'custom'
const rangeItems: { value: Range | ''; label: string }[] = [
  { value: '', label: 'Any time' },
  { value: '1h', label: 'Last hour' },
  { value: '24h', label: 'Last 24 hours' },
  { value: '7d', label: 'Last 7 days' },
  { value: '30d', label: 'Last 30 days' },
  { value: 'custom', label: 'Custom range' },
]

type Search = { action?: string; prefix?: string; actor?: string; target?: string; range?: Range; since?: string; until?: string }
const text = (value: unknown) => (typeof value === 'string' && value ? value : undefined)

export const Route = createFileRoute('/$org/audit')({
  validateSearch: (search: Record<string, unknown>): Search => ({
    action: text(search.action),
    prefix: text(search.prefix),
    actor: text(search.actor),
    target: text(search.target),
    range: typeof search.range === 'string' && (search.range in ranges || search.range === 'custom') ? (search.range as Range) : undefined,
    since: text(search.since),
    until: text(search.until),
  }),
  head: () => ({ meta: [{ title: 'Audit log · Carrack' }] }),
  component: Audit,
})

const pageSize = 50

/** The API filters a search describes. Preset ranges count back from when the query runs. */
function filtersOf(search: Search): AuditFilters {
  const iso = (local: string | undefined) => (local ? new Date(local).toISOString() : undefined)
  return {
    action: search.action,
    action_prefix: search.prefix,
    actor: search.actor,
    target_prefix: search.target,
    since: search.range === 'custom' ? iso(search.since) : search.range ? new Date(Date.now() - ranges[search.range]).toISOString() : undefined,
    until: search.range === 'custom' ? iso(search.until) : undefined,
  }
}

function Audit() {
  const scope = useOrg()
  const search = Route.useSearch()
  const filtered = Object.values(search).some(Boolean)
  const events = useInfiniteQuery({
    queryKey: [scope.org.slug, 'audit', 'events', search],
    queryFn: ({ pageParam }) => scope.client.audit(scope.org.slug, { ...filtersOf(search), before: pageParam, limit: pageSize }),
    initialPageParam: undefined as number | undefined,
    getNextPageParam: (page) => (page.length === pageSize ? page[page.length - 1]!.seq : undefined),
  })

  return (
    <>
      <PageHeader title="Audit log" description="Every change in the org, hash-chained so that editing or deleting an event is detectable." actions={<ChainBadge />} />
      <Filters search={search} />
      {events.isPending ? (
        <SkeletonRows rows={8} columns={4} />
      ) : events.isError ? (
        <ErrorState error={events.error} retry={() => events.refetch()} />
      ) : events.data.pages[0]!.length === 0 ? (
        <EmptyState icon={<ScrollTextIcon />} title={filtered ? 'No events match these filters' : 'No events yet'}>
          {filtered ? 'Widen the time range or clear a filter.' : 'Changes to registries, packages, and tokens show up here.'}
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

function Filters({ search }: { search: Search }) {
  const navigate = useNavigate({ from: Route.fullPath })
  const ids = { action: useId(), actor: useId(), target: useId(), range: useId(), since: useId(), until: useId() }
  const update = (patch: Partial<Search>) => navigate({ search: (current: Search) => ({ ...current, ...patch }), replace: true })
  const actionValue = search.prefix ? `prefix:${search.prefix}` : search.action ? `exact:${search.action}` : ''
  const active = Object.values(search).some(Boolean)
  return (
    <div className="mb-3 flex flex-wrap items-end gap-x-3 gap-y-2.5">
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={ids.action} className="text-xs font-normal text-muted-foreground">
          Action
        </Label>
        <Select
          items={actionItems}
          value={actionValue}
          onValueChange={(value) => {
            const [kind, action] = String(value).split(':') as [string, string | undefined]
            update({ action: kind === 'exact' ? action : undefined, prefix: kind === 'prefix' ? action : undefined })
          }}
        >
          <SelectTrigger id={ids.action} className="w-48 bg-card font-mono">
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
      <TextFilter id={ids.actor} label="Actor" placeholder="Email, token name, or ID" value={search.actor} onChange={(actor) => update({ actor })} />
      <TextFilter id={ids.target} label="Target starts with" placeholder="acme/containers/" value={search.target} onChange={(target) => update({ target })} mono />
      <div className="flex flex-col gap-1.5">
        <Label htmlFor={ids.range} className="text-xs font-normal text-muted-foreground">
          Time
        </Label>
        <Select items={rangeItems} value={search.range ?? ''} onValueChange={(value) => update({ range: (value as Range) || undefined, since: undefined, until: undefined })}>
          <SelectTrigger id={ids.range} className="w-40 bg-card">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {rangeItems.map((item) => (
              <SelectItem key={item.value} value={item.value}>
                {item.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {search.range === 'custom' && (
        <>
          <DateFilter id={ids.since} label="From" value={search.since} onChange={(since) => update({ since })} />
          <DateFilter id={ids.until} label="To" value={search.until} onChange={(until) => update({ until })} />
        </>
      )}
      {active && (
        <Button variant="ghost" onClick={() => navigate({ search: {}, replace: true })} className="text-muted-foreground">
          <XIcon />
          Clear
        </Button>
      )}
    </div>
  )
}

/** A text filter that updates the URL once typing pauses. */
function TextFilter({ id, label, placeholder, value, onChange, mono }: { id: string; label: string; placeholder: string; value?: string; onChange: (value: string | undefined) => void; mono?: boolean }) {
  const [draft, setDraft] = useState(value ?? '')
  const settled = useDebounced(draft.trim(), 300)
  useEffect(() => setDraft((d) => (d.trim() === (value ?? '') ? d : (value ?? ''))), [value])
  useEffect(() => {
    if (settled !== (value ?? '')) onChange(settled || undefined)
  }, [settled])
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id} className="text-xs font-normal text-muted-foreground">
        {label}
      </Label>
      <div className="relative">
        <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input id={id} value={draft} onChange={(e) => setDraft(e.target.value)} placeholder={placeholder} className={cn('w-52 bg-card pl-8', mono && 'font-mono text-[13px]')} />
      </div>
    </div>
  )
}

function DateFilter({ id, label, value, onChange }: { id: string; label: string; value?: string; onChange: (value: string | undefined) => void }) {
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id} className="text-xs font-normal text-muted-foreground">
        {label}
      </Label>
      <Input id={id} type="datetime-local" value={value ?? ''} onChange={(e) => onChange(e.target.value || undefined)} className="w-52 bg-card tabular-nums" />
    </div>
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
            {event.actor.kind === 'user' && event.actor.id && <Avatar id={event.actor_avatar_seed ?? event.actor.id} size={20} />}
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
