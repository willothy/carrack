import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { PlayIcon, RecycleIcon, ScanSearchIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm'
import { RunReport, RunStatus, statsSummary } from '@/components/gc'
import { EmptyState, ErrorState, InlineError, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { ApiError, type GcReport, type GcRun } from '@/lib/api'
import { useAdmin } from '@/lib/context'
import { formatBytes } from '@/lib/format'

export const Route = createFileRoute('/admin/gc')({
  head: () => ({ meta: [{ title: 'Garbage collection · Carrack' }] }),
  component: GarbageCollection,
})

const pageSize = 50

function GarbageCollection() {
  const scope = useAdmin()
  const queryClient = useQueryClient()
  const [report, setReport] = useState<GcReport | null>(null)
  const [confirming, setConfirming] = useState(false)
  const runs = useInfiniteQuery({
    queryKey: ['gc', 'runs'],
    queryFn: ({ pageParam }) => scope.client.gcRuns(pageParam),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (page) => (page.length === pageSize ? page[page.length - 1]!.id : undefined),
  })
  const run = useMutation({
    mutationFn: (dryRun: boolean) => scope.client.runGc(dryRun),
    onSuccess: (result) => {
      setReport(result)
      setConfirming(false)
      toast.success(result.run.dry_run ? 'Dry run finished' : `Freed ${formatBytes(result.run.stats.bytes_freed)}`)
      return queryClient.invalidateQueries({ queryKey: ['gc', 'runs'] })
    },
  })
  const busy = run.isPending
  const conflict = run.error instanceof ApiError && run.error.status === 409

  return (
    <>
      <PageHeader
        title="Garbage collection"
        description="Applies every enabled retention policy, then deletes blobs no version references, abandoned uploads, and objects without metadata. Runs on a schedule; run it here to free space now."
        actions={
          <>
            <Button variant="outline" disabled={busy} onClick={() => run.mutate(true)}>
              {busy && run.variables ? <Spinner /> : <ScanSearchIcon />}
              Dry run
            </Button>
            <ConfirmDialog
              open={confirming}
              onOpenChange={setConfirming}
              trigger={
                <Button disabled={busy}>
                  <PlayIcon />
                  Run now
                </Button>
              }
              title="Run garbage collection?"
              description="Versions that enabled retention policies select, and every blob and upload nothing references, are deleted for good. Run a dry run first to see what goes."
              confirm="Run garbage collection"
              pending={busy}
              error={run.variables === false ? run.error : null}
              onConfirm={() => run.mutate(false)}
            />
          </>
        }
      />
      <div className="flex flex-col gap-8">
        {conflict ? (
          <InlineError error={new Error('Another garbage collection or retention run is in progress. Try again when it finishes.')} />
        ) : (
          run.variables === true && <InlineError error={run.error} />
        )}
        {report && <RunReport report={report} />}
        <section className="flex flex-col gap-3">
          <h2 className="text-sm font-semibold">Runs</h2>
          {runs.isPending ? (
            <SkeletonRows rows={5} columns={6} />
          ) : runs.isError ? (
            <ErrorState error={runs.error} retry={() => runs.refetch()} />
          ) : runs.data.pages[0]!.length === 0 ? (
            <EmptyState icon={<RecycleIcon />} title="No runs yet">
              Scheduled runs, manual runs, dry runs, and registry retention runs all appear here.
            </EmptyState>
          ) : (
            <>
              <RunsTable runs={runs.data.pages.flat()} />
              {runs.hasNextPage && (
                <Button variant="outline" className="self-center" disabled={runs.isFetchingNextPage} onClick={() => runs.fetchNextPage()}>
                  {runs.isFetchingNextPage && <Spinner />}
                  Load older runs
                </Button>
              )}
            </>
          )}
        </section>
      </div>
    </>
  )
}

function RunsTable({ runs }: { runs: GcRun[] }) {
  const { client } = useAdmin()
  const registries = useQuery({
    queryKey: ['instance', 'registries'],
    queryFn: async () => (await Promise.all((await client.orgs()).map(async (org) => (await client.registries(org.slug)).map((r) => ({ ...r, org: org.slug }))))).flat(),
  })
  const registryName = (id: string | null) => {
    const registry = registries.data?.find((r) => r.id === id)
    return registry ? `${registry.org}/${registry.slug}` : 'a deleted registry'
  }
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Started</TableHead>
          <TableHead>Run</TableHead>
          <TableHead>Deleted</TableHead>
          <TableHead>Freed</TableHead>
          <TableHead>Duration</TableHead>
          <TableHead className="text-right">Status</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {runs.map((run) => (
          <TableRow key={run.id}>
            <TableCell className="text-muted-foreground">
              <RelativeTime iso={run.started_at} />
            </TableCell>
            <TableCell>
              <span className="flex items-center gap-1.5">
                {run.kind === 'full' ? 'Full' : `Retention · ${registryName(run.registry_id)}`}
                <span className="text-muted-foreground">{run.trigger === 'schedule' ? 'scheduled' : 'manual'}</span>
                {run.dry_run && <Badge variant="outline">Dry run</Badge>}
              </span>
            </TableCell>
            <TableCell className="text-muted-foreground">{statsSummary(run.stats)}</TableCell>
            <TableCell className="text-muted-foreground tabular-nums">{run.stats.bytes_freed ? formatBytes(run.stats.bytes_freed) : '—'}</TableCell>
            <TableCell className="text-muted-foreground tabular-nums">{duration(run)}</TableCell>
            <TableCell className="text-right">
              <RunStatus run={run} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

function duration(run: GcRun): string {
  if (!run.finished_at) return '—'
  const ms = Date.parse(run.finished_at) - Date.parse(run.started_at)
  return ms < 1000 ? `${ms} ms` : `${(ms / 1000).toFixed(1)} s`
}
