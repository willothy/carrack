import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { useState } from 'react'
import { BoxIcon, SearchIcon } from '../components/icons'
import { FormatBadge, VisibilityLabel } from '../components/registry'
import { SetupInstructions } from '../components/setup'
import { EmptyState, ErrorState, PageHeader, SkeletonRows } from '../components/states'
import { Tabs } from '../components/tabs'
import { RelativeTime } from '../components/time'
import { Button, Input, Table, Td, Th } from '../components/ui'
import type { Registry } from '../lib/api'
import { useOrg } from '../lib/context'
import { queries } from '../lib/queries'

type Tab = 'packages' | 'setup'

export const Route = createFileRoute('/$org/registries/$registry/')({
  validateSearch: (search: Record<string, unknown>): { tab?: Tab } => ({ tab: search.tab === 'setup' ? 'setup' : undefined }),
  head: ({ params }) => ({ meta: [{ title: `${params.registry} · Gantry` }] }),
  component: RegistryPage,
})

function RegistryPage() {
  const scope = useOrg()
  const { registry: slug } = Route.useParams()
  const { tab = 'packages' } = Route.useSearch()
  const navigate = useNavigate({ from: Route.fullPath })
  const registry = useQuery(queries.registry(scope, slug))

  const eyebrow = (
    <Link to="/$org" params={{ org: scope.org.slug }} className="hover:text-fg">
      Registries
    </Link>
  )
  if (registry.isPending) {
    return (
      <>
        <PageHeader eyebrow={eyebrow} title={slug} />
        <SkeletonRows />
      </>
    )
  }
  if (registry.isError) {
    return (
      <>
        <PageHeader eyebrow={eyebrow} title={slug} />
        <ErrorState error={registry.error} retry={() => registry.refetch()} />
      </>
    )
  }
  return (
    <>
      <PageHeader
        eyebrow={eyebrow}
        title={
          <span className="flex items-center gap-2.5">
            {registry.data.slug}
            <FormatBadge format={registry.data.format} />
          </span>
        }
        description={registry.data.description}
        actions={<VisibilityLabel visibility={registry.data.visibility} />}
      />
      <Tabs
        value={tab}
        onSelect={(next) => navigate({ search: { tab: next === 'packages' ? undefined : next }, replace: true })}
        tabs={[
          { value: 'packages', label: 'Packages' },
          { value: 'setup', label: 'Setup' },
        ]}
      />
      {tab === 'setup' ? <SetupInstructions registry={registry.data} /> : <Packages registry={registry.data} />}
    </>
  )
}

function Packages({ registry }: { registry: Registry }) {
  const scope = useOrg()
  const [filter, setFilter] = useState('')
  const packages = useInfiniteQuery({
    queryKey: [scope.org.slug, 'registries', registry.slug, 'packages'],
    queryFn: ({ pageParam }) => scope.client.packages(scope.org.slug, registry.slug, pageParam),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (page) => page.next ?? undefined,
  })

  if (packages.isPending) return <SkeletonRows columns={3} />
  if (packages.isError) return <ErrorState error={packages.error} retry={() => packages.refetch()} />
  const all = packages.data.pages.flatMap((page) => page.packages)
  if (all.length === 0) {
    return (
      <EmptyState
        icon={<BoxIcon size={18} />}
        title="Nothing published yet"
        action={
          <Link to="." search={{ tab: 'setup' }} className="text-[13px] font-medium text-accent-text hover:underline">
            Set up a client
          </Link>
        }
      >
        Packages appear here as soon as a client publishes to {registry.slug}.
      </EmptyState>
    )
  }
  const needle = filter.trim().toLowerCase()
  const shown = needle ? all.filter((p) => p.name.toLowerCase().includes(needle)) : all

  return (
    <div className="flex flex-col gap-3">
      <div className="relative max-w-xs">
        <SearchIcon size={14} className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-subtle" />
        <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter packages" aria-label="Filter packages" className="pl-8" />
      </div>
      <Table>
        <thead>
          <tr>
            <Th>Package</Th>
            <Th>Updated</Th>
            <Th className="text-right">Created</Th>
          </tr>
        </thead>
        <tbody>
          {shown.length === 0 ? (
            <tr>
              <Td colSpan={3} className="text-center text-muted">
                No loaded package matches “{filter}”.
              </Td>
            </tr>
          ) : (
            shown.map((p) => (
              <tr key={p.id} className="transition-colors duration-100 hover:bg-hover/60">
                <Td>
                  <Link
                    to="/$org/registries/$registry/packages/$"
                    params={{ org: scope.org.slug, registry: registry.slug, _splat: p.name }}
                    className="font-mono text-[13px] font-medium text-fg"
                  >
                    {p.name}
                  </Link>
                </Td>
                <Td className="text-muted">
                  <RelativeTime iso={p.updated_at} />
                </Td>
                <Td className="text-right text-muted">
                  <RelativeTime iso={p.created_at} />
                </Td>
              </tr>
            ))
          )}
        </tbody>
      </Table>
      {packages.hasNextPage && (
        <Button className="self-center" pending={packages.isFetchingNextPage} onClick={() => packages.fetchNextPage()}>
          Load more
        </Button>
      )}
    </div>
  )
}
