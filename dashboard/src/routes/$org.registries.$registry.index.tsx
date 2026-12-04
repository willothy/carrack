import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { BoxesIcon, SearchIcon } from 'lucide-react'
import { useState } from 'react'
import { FormatBadge, VisibilityLabel } from '@/components/registry'
import { SetupInstructions } from '@/components/setup'
import { EmptyState, ErrorState, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import type { Registry } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { queries } from '@/lib/queries'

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
    <Link to="/$org" params={{ org: scope.org.slug }} className="hover:text-foreground">
      Registries
    </Link>
  )
  if (registry.isPending || registry.isError) {
    return (
      <>
        <PageHeader eyebrow={eyebrow} title={slug} />
        {registry.isPending ? <SkeletonRows /> : <ErrorState error={registry.error} retry={() => registry.refetch()} />}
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
      <Tabs value={tab} onValueChange={(next) => navigate({ search: { tab: next === 'setup' ? 'setup' : undefined }, replace: true })} className="gap-5">
        <TabsList variant="line">
          <TabsTrigger value="packages">Packages</TabsTrigger>
          <TabsTrigger value="setup">Setup</TabsTrigger>
        </TabsList>
        <TabsContent value="packages">
          <Packages registry={registry.data} />
        </TabsContent>
        <TabsContent value="setup">
          <SetupInstructions registry={registry.data} />
        </TabsContent>
      </Tabs>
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
        icon={<BoxesIcon />}
        title="Nothing published yet"
        action={
          <Link to="." search={{ tab: 'setup' }} className="text-sm font-medium text-primary-text hover:underline">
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
        <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
        <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter packages" aria-label="Filter packages" className="bg-card pl-8" />
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Package</TableHead>
            <TableHead>Updated</TableHead>
            <TableHead className="text-right">Created</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {shown.length === 0 ? (
            <TableRow>
              <TableCell colSpan={3} className="text-center text-muted-foreground">
                No loaded package matches “{filter}”.
              </TableCell>
            </TableRow>
          ) : (
            shown.map((p) => (
              <TableRow key={p.id}>
                <TableCell>
                  <Link to="/$org/registries/$registry/packages/$" params={{ org: scope.org.slug, registry: registry.slug, _splat: p.name }} className="font-mono text-[13px] font-medium">
                    {p.name}
                  </Link>
                </TableCell>
                <TableCell className="text-muted-foreground">
                  <RelativeTime iso={p.updated_at} />
                </TableCell>
                <TableCell className="text-right text-muted-foreground">
                  <RelativeTime iso={p.created_at} />
                </TableCell>
              </TableRow>
            ))
          )}
        </TableBody>
      </Table>
      {packages.hasNextPage && (
        <Button variant="outline" className="self-center" disabled={packages.isFetchingNextPage} onClick={() => packages.fetchNextPage()}>
          {packages.isFetchingNextPage && <Spinner />}
          Load more
        </Button>
      )}
    </div>
  )
}
