import { Dialog as DialogPrimitive } from '@base-ui/react/dialog'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { CornerDownLeftIcon, PackageSearchIcon, SearchIcon } from 'lucide-react'
import { useEffect, useId, useState } from 'react'
import { useDebounced } from '@/hooks/use-debounced'
import type { PackageSummary } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { formatRelative } from '@/lib/format'
import { cn } from '@/lib/utils'
import { FormatBadge } from './registry'
import { Spinner } from './ui/spinner'

/**
 * Org-wide package search in the header: a field-shaped trigger, and a palette that searches every registry the
 * credential can read. Opens with ⌘K, Ctrl+K, or `/`. It is used many times a day, so it opens without motion.
 */
export function PackageSearch() {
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
        aria-label="Search packages"
      >
        <SearchIcon className="size-3.5" />
        <span className="flex-1 text-left">Search packages</span>
        <kbd className="hidden rounded border bg-muted px-1.5 font-sans text-[11px] text-muted-foreground sm:inline">⌘K</kbd>
      </DialogPrimitive.Trigger>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Backdrop className="fixed inset-0 z-50 bg-black/20 dark:bg-black/50" />
        <DialogPrimitive.Popup className="fixed top-[12vh] left-1/2 z-50 w-[min(640px,calc(100%-2rem))] -translate-x-1/2 overflow-hidden rounded-xl bg-popover text-popover-foreground shadow-pop ring-1 ring-foreground/10 outline-none">
          <DialogPrimitive.Title className="sr-only">Search packages</DialogPrimitive.Title>
          <Palette onDone={() => setOpen(false)} />
        </DialogPrimitive.Popup>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}

function Palette({ onDone }: { onDone: () => void }) {
  const { org, client } = useOrg()
  const navigate = useNavigate()
  const listId = useId()
  const [text, setText] = useState('')
  const [active, setActive] = useState(0)
  const query = useDebounced(text.trim(), 120)
  const results = useQuery({
    queryKey: [org.slug, 'search', query],
    queryFn: () => client.searchPackages(org.slug, query, { limit: 20 }),
    enabled: query !== '',
    placeholderData: keepPreviousData,
    staleTime: 10_000,
  })
  const packages = query && results.data ? results.data.packages : []
  const open = (p: PackageSummary) => {
    onDone()
    navigate({ to: '/$org/registries/$registry/packages/$', params: { org: org.slug, registry: p.registry, _splat: p.name } })
  }
  const optionId = (i: number) => `${listId}-${i}`

  return (
    <div className="flex flex-col">
      <div className="flex items-center gap-2.5 border-b px-4">
        <SearchIcon className="size-4 shrink-0 text-muted-foreground" />
        <input
          autoFocus
          role="combobox"
          aria-expanded={packages.length > 0}
          aria-controls={listId}
          aria-activedescendant={packages.length > 0 ? optionId(active) : undefined}
          aria-label="Search packages"
          placeholder="Search packages in every registry"
          value={text}
          onChange={(e) => {
            setText(e.target.value)
            setActive(0)
          }}
          onKeyDown={(e) => {
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
              e.preventDefault()
              if (packages.length) setActive((i) => (i + (e.key === 'ArrowDown' ? 1 : packages.length - 1)) % packages.length)
            } else if (e.key === 'Enter' && packages[active]) {
              e.preventDefault()
              open(packages[active])
            }
          }}
          className="h-12 flex-1 bg-transparent text-[15px] outline-none placeholder:text-muted-foreground"
        />
        {results.isFetching && <Spinner className="size-3.5 text-muted-foreground" />}
      </div>
      <div className="max-h-[min(420px,60vh)] overflow-y-auto p-1.5">
        {!query ? (
          <Hint>Names match anywhere, ignoring case and treating - and _ alike.</Hint>
        ) : results.isError ? (
          <Hint>{results.error.message}</Hint>
        ) : results.data && packages.length === 0 ? (
          <Hint>
            <PackageSearchIcon className="mx-auto mb-2 size-5 text-subtle" />
            No packages match “{query}”.
          </Hint>
        ) : (
          <ul id={listId} role="listbox" aria-label="Packages">
            {packages.map((p, i) => (
              <li
                key={p.id}
                id={optionId(i)}
                role="option"
                aria-selected={i === active}
                onMouseMove={() => setActive(i)}
                onClick={() => open(p)}
                className={cn('flex cursor-pointer items-center gap-3 rounded-lg px-3 py-2', i === active && 'bg-accent')}
              >
                <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                  <span className="truncate font-mono text-[13px] font-medium">{p.name}</span>
                  <span className="truncate text-xs text-muted-foreground">
                    {p.registry}
                    {p.latest_version && (
                      <>
                        {' · '}
                        <span className="font-mono">{p.format === 'oci' ? p.latest_version.slice(0, 19) : p.latest_version}</span>
                        {p.latest_published_at && ` · ${formatRelative(p.latest_published_at)}`}
                      </>
                    )}
                  </span>
                </div>
                <FormatBadge format={p.format} />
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
