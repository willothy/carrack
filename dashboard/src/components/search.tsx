import { Dialog as DialogPrimitive } from '@base-ui/react/dialog'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { CornerDownLeftIcon, PackageSearchIcon, SearchIcon } from 'lucide-react'
import { type ReactNode, useEffect, useId, useState } from 'react'
import { useDebounced } from '@/hooks/use-debounced'
import { useOptionalOrg } from '@/lib/context'
import { formatRelative } from '@/lib/format'
import { cn } from '@/lib/utils'
import { FormatBadge } from './registry'
import { OrgTile, useKnownOrgs } from './shell'
import { Spinner } from './ui/spinner'

/**
 * Search in the header of every page: a field-shaped trigger, and a palette that finds organizations and, inside an
 * org, packages in every registry the credential can read. Opens with ⌘K, Ctrl+K, or `/`. It is used many times a
 * day, so it opens without motion.
 */
export function Search() {
  const scope = useOptionalOrg()
  const label = scope ? 'Search packages' : 'Search organizations'
  const [open, setOpen] = useState(false)
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const typing = event.target instanceof HTMLElement && (event.target.isContentEditable || ['INPUT', 'TEXTAREA', 'SELECT'].includes(event.target.tagName))
      if ((event.key === 'k' && (event.metaKey || event.ctrlKey)) || (event.key === '/' && !typing)) {
        event.preventDefault()
        setOpen(true)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])
  return (
    <DialogPrimitive.Root open={open} onOpenChange={setOpen}>
      <DialogPrimitive.Trigger
        className="group flex h-8 w-full max-w-72 items-center gap-2 rounded-lg border border-input bg-card px-2.5 text-sm text-muted-foreground transition-colors duration-150 hover:border-ring/40 hover:text-foreground focus-visible:ring-3 focus-visible:ring-ring/30 focus-visible:outline-none"
        aria-label={label}
      >
        <SearchIcon className="size-3.5" />
        <span className="flex-1 text-left">{label}</span>
        <kbd className="hidden rounded border bg-muted px-1.5 font-sans text-[11px] text-muted-foreground sm:inline">⌘K</kbd>
      </DialogPrimitive.Trigger>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Backdrop className="fixed inset-0 z-50 bg-black/20 dark:bg-black/50" />
        <DialogPrimitive.Popup className="fixed top-[12vh] left-1/2 z-50 w-[min(640px,calc(100%-2rem))] -translate-x-1/2 overflow-hidden rounded-xl bg-popover text-popover-foreground shadow-pop ring-1 ring-foreground/10 outline-none">
          <DialogPrimitive.Title className="sr-only">{label}</DialogPrimitive.Title>
          <Palette onDone={() => setOpen(false)} />
        </DialogPrimitive.Popup>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}

type Result = { key: string; title: string; detail: string; badge?: ReactNode; go: () => void }

function Palette({ onDone }: { onDone: () => void }) {
  const scope = useOptionalOrg()
  const navigate = useNavigate()
  const orgs = useKnownOrgs()
  const listId = useId()
  const [text, setText] = useState('')
  const [active, setActive] = useState(0)
  const query = useDebounced(text.trim(), 120)
  const results = useQuery({
    queryKey: [scope?.org.slug, 'search', query],
    queryFn: () => scope!.client.searchPackages(scope!.org.slug, query, { limit: 20 }),
    enabled: scope !== null && query !== '',
    placeholderData: keepPreviousData,
    staleTime: 10_000,
  })
  const needle = text.trim().toLowerCase()
  const items: Result[] = []
  if (!scope || needle) {
    for (const { org } of orgs) {
      if (needle && !`${org.name} ${org.slug}`.toLowerCase().includes(needle)) continue
      if (scope && org.slug === scope.org.slug) continue
      items.push({
        key: `org:${org.slug}`,
        title: org.name || org.slug,
        detail: scope ? `Switch to ${org.slug}` : org.slug,
        badge: <OrgTile name={org.name || org.slug} small />,
        go: () => navigate({ to: '/$org', params: { org: org.slug } }),
      })
    }
  }
  if (scope && query && results.data) {
    for (const p of results.data.packages) {
      const version = p.latest_version && (p.format === 'oci' ? p.latest_version.slice(0, 19) : p.latest_version)
      items.push({
        key: p.id,
        title: p.name,
        detail: [p.registry, version, p.latest_published_at && formatRelative(p.latest_published_at)].filter(Boolean).join(' · '),
        badge: <FormatBadge format={p.format} />,
        go: () => navigate({ to: '/$org/registries/$registry/packages/$', params: { org: scope.org.slug, registry: p.registry, _splat: p.name } }),
      })
    }
  }
  const choose = (item: Result) => {
    onDone()
    item.go()
  }
  const optionId = (i: number) => `${listId}-${i}`
  const placeholder = scope ? 'Search packages in every registry, or organizations' : 'Search organizations'

  return (
    <div className="flex flex-col">
      <div className="flex items-center gap-2.5 border-b px-4">
        <SearchIcon className="size-4 shrink-0 text-muted-foreground" />
        <input
          autoFocus
          role="combobox"
          aria-expanded={items.length > 0}
          aria-controls={listId}
          aria-activedescendant={items.length > 0 ? optionId(active) : undefined}
          aria-label={placeholder}
          placeholder={placeholder}
          value={text}
          onChange={(e) => {
            setText(e.target.value)
            setActive(0)
          }}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
              e.preventDefault()
              if (items.length) setActive((i) => (i + (e.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length)
            } else if (e.key === 'Enter' && items[active]) {
              e.preventDefault()
              choose(items[active])
            }
          }}
          className="h-12 flex-1 bg-transparent text-[15px] outline-none placeholder:text-muted-foreground"
        />
        {results.isFetching && <Spinner className="size-3.5 text-muted-foreground" />}
      </div>
      <div className="max-h-[min(420px,60vh)] overflow-y-auto p-1.5">
        {items.length === 0 ? (
          !needle ? (
            <Hint>Names match anywhere, ignoring case and treating - and _ alike.</Hint>
          ) : results.isError ? (
            <Hint>{results.error.message}</Hint>
          ) : scope && (results.isPending || results.isFetching) ? (
            <Hint>Searching…</Hint>
          ) : (
            <Hint>
              <PackageSearchIcon className="mx-auto mb-2 size-5 text-subtle" />
              {scope ? `No packages match “${text.trim()}”.` : `No organizations match “${text.trim()}”.`}
            </Hint>
          )
        ) : (
          <ul id={listId} role="listbox" aria-label="Results">
            {items.map((item, i) => (
              <li
                key={item.key}
                id={optionId(i)}
                role="option"
                aria-selected={i === active}
                onMouseMove={() => setActive(i)}
                onClick={() => choose(item)}
                className={cn('flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2', i === active && 'bg-accent')}
              >
                <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <span className="truncate font-mono text-[13px] font-medium">{item.title}</span>
                  <span className="truncate text-xs text-muted-foreground">{item.detail}</span>
                </div>
                {item.badge}
                <CornerDownLeftIcon className={cn('size-3.5 text-muted-foreground', i !== active && 'invisible')} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  )
}

function Hint({ children }: { children: React.ReactNode }) {
  return <p className="px-3 py-8 text-center text-sm text-muted-foreground">{children}</p>
}
