import { Mono } from '@/components/copy'
import { Badge } from '@/components/ui/badge'
import { Card } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { GcReport, GcRun, GcStats, RetentionRule } from '@/lib/api'
import { formatBytes, shortDigest } from '@/lib/format'

export const ruleNames: Record<RetentionRule, string> = {
  keep_latest: 'Outside the newest',
  max_age: 'Too old',
  untagged_max_age: 'Untagged too long',
  snapshot_keep_latest: 'Outside the newest snapshot builds',
  snapshot_max_age: 'Snapshot build too old',
  dependent: 'Only a deleted version needs it',
}

export function RuleBadge({ rule }: { rule: RetentionRule }) {
  return (
    <Badge variant="secondary" className="font-normal">
      {ruleNames[rule]}
    </Badge>
  )
}

export function RunStatus({ run }: { run: GcRun }) {
  if (run.status === 'running') return <Badge variant="info">Running</Badge>
  if (run.status === 'failed') {
    return (
      <Badge variant="destructive" title={run.errors.join('\n')}>
        Failed
      </Badge>
    )
  }
  return <Badge variant="success">Succeeded</Badge>
}

/** `3 versions · 12 blobs`, naming only what the run touched. */
export function statsSummary(stats: GcStats): string {
  const parts = [
    [stats.versions_deleted, 'version'],
    [stats.blobs_deleted, 'blob'],
    [stats.orphans_deleted, 'orphan'],
    [stats.uploads_deleted, 'upload'],
  ] as const
  const named = parts.filter(([n]) => n > 0).map(([n, noun]) => `${n} ${noun}${n === 1 ? '' : 's'}`)
  return named.length ? named.join(' · ') : 'Nothing'
}

/** What a run deleted, or would delete when it was a dry run. */
export function RunReport({ report }: { report: GcReport }) {
  const { run } = report
  const stats = [
    { label: 'Versions', value: run.stats.versions_deleted },
    { label: 'Blobs', value: run.stats.blobs_deleted },
    { label: 'Orphaned objects', value: run.stats.orphans_deleted },
    { label: 'Uploads', value: run.stats.uploads_deleted },
    { label: run.dry_run ? 'Would free' : 'Freed', value: formatBytes(run.stats.bytes_freed) },
  ].filter((s) => run.kind === 'full' || s.label === 'Versions')
  return (
    <section aria-label={run.dry_run ? 'Dry run result' : 'Run result'} className="flex flex-col gap-3">
      <div className="flex items-center gap-2">
        <h2 className="text-sm font-semibold">{run.dry_run ? 'Dry run: nothing was deleted' : 'Run finished'}</h2>
        <RunStatus run={run} />
      </div>
      <Card className="grid grid-cols-2 gap-px bg-border py-0 sm:grid-cols-5">
        {stats.map((s) => (
          <div key={s.label} className="flex flex-col gap-1 bg-card px-4 py-3">
            <span className="text-xs text-muted-foreground">
              {run.dry_run && s.label !== 'Would free' ? `${s.label} to delete` : s.label}
            </span>
            <span className="text-[15px] font-medium tabular-nums">{s.value}</span>
          </div>
        ))}
      </Card>
      {run.errors.length > 0 && (
        <ul className="rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3 text-sm text-destructive">
          {run.errors.map((e) => (
            <li key={e}>{e}</li>
          ))}
        </ul>
      )}
      {report.versions.length > 0 && (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Registry</TableHead>
              <TableHead>Package</TableHead>
              <TableHead>Version</TableHead>
              <TableHead className="text-right">Rule</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {report.versions.map((v) => (
              <TableRow key={`${v.registry}/${v.package}@${v.version}`}>
                <TableCell className="text-muted-foreground">{v.registry}</TableCell>
                <TableCell>
                  <Mono>{v.package}</Mono>
                </TableCell>
                <TableCell>
                  <Mono title={v.version}>{v.version.includes(':') ? shortDigest(v.version) : v.version}</Mono>
                </TableCell>
                <TableCell className="text-right">
                  <RuleBadge rule={v.rule} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </section>
  )
}
