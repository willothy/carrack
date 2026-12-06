import { keepPreviousData, type UseQueryResult, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlayIcon, ShieldCheckIcon } from 'lucide-react'
import { useEffect, useId, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm'
import { Mono } from '@/components/copy'
import { RuleBadge, RunReport } from '@/components/gc'
import { ErrorState, InlineError, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { useDebounced } from '@/hooks/use-debounced'
import { ApiError, type GcReport, type Registry, type RetentionPolicy, type RetentionPreview } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { formatBytes, shortDigest } from '@/lib/format'

type Unit = 'h' | 'd' | 'w'
const units: { value: Unit; label: string }[] = [
  { value: 'h', label: 'hours' },
  { value: 'd', label: 'days' },
  { value: 'w', label: 'weeks' },
]
type Age = { amount: string; unit: Unit }
type Form = { enabled: boolean; packages: string; keepLatest: string; maxAge: Age; untaggedMaxAge: Age; snapshotKeep: string; snapshotMaxAge: Age }

/** Periods come back normalized (`48h` → `2d`); anything else shows as days. */
function parseAge(period: string | undefined): Age {
  const match = period?.match(/^(\d+)([smhdw])$/)
  if (!match) return { amount: '', unit: 'd' }
  const [, amount, unit] = match as [string, string, string]
  if (unit === 's' || unit === 'm') return { amount: String(Math.max(1, Math.round(Number(amount) / (unit === 's' ? 3600 : 60)))), unit: 'h' }
  return { amount, unit: unit as Unit }
}

function toForm(policy: RetentionPolicy | null): Form {
  return {
    enabled: policy?.enabled ?? true,
    packages: policy?.packages ?? '',
    keepLatest: policy?.keep_latest !== undefined ? String(policy.keep_latest) : '',
    maxAge: parseAge(policy?.max_age),
    untaggedMaxAge: parseAge(policy?.untagged_max_age),
    snapshotKeep: policy?.snapshot_keep_latest !== undefined ? String(policy.snapshot_keep_latest) : '',
    snapshotMaxAge: parseAge(policy?.snapshot_max_age),
  }
}

/** The policy a form describes, or why it is not one yet. */
function toPolicy(form: Form, registry: Registry): { policy: RetentionPolicy } | { problem: string } {
  const policy: RetentionPolicy = { enabled: form.enabled }
  if (form.packages.trim() && form.packages.trim() !== '*') policy.packages = form.packages.trim()
  const whole = (value: string) => /^\d+$/.test(value.trim())
  if (form.keepLatest.trim()) {
    if (!whole(form.keepLatest)) return { problem: 'Keep the newest takes a whole number of versions.' }
    policy.keep_latest = Number(form.keepLatest)
  }
  if (registry.format === 'maven' && form.snapshotKeep.trim()) {
    if (!whole(form.snapshotKeep)) return { problem: 'Keep the newest builds takes a whole number.' }
    policy.snapshot_keep_latest = Number(form.snapshotKeep)
  }
  for (const [key, age, label] of [
    ['max_age', form.maxAge, 'Keep versions younger than'],
    ['untagged_max_age', form.untaggedMaxAge, 'Delete untagged manifests older than'],
    ['snapshot_max_age', form.snapshotMaxAge, 'Keep snapshot builds younger than'],
  ] as const) {
    if (key === 'untagged_max_age' && registry.format !== 'oci') continue
    if (key === 'snapshot_max_age' && registry.format !== 'maven') continue
    if (!age.amount.trim()) continue
    if (!whole(age.amount)) return { problem: `${label} takes a whole number.` }
    if (Number(age.amount) === 0) return { problem: `${label} needs a length above zero.` }
    policy[key] = `${Number(age.amount)}${age.unit}`
  }
  if (policy.keep_latest === undefined && !policy.max_age && !policy.untagged_max_age && policy.snapshot_keep_latest === undefined && !policy.snapshot_max_age) {
    return { problem: 'Set at least one rule to see what the policy would delete.' }
  }
  return { policy }
}

const same = (a: RetentionPolicy | null | undefined, b: RetentionPolicy) => JSON.stringify(a ?? null) === JSON.stringify(b)

/** Edits a registry's retention policy, previews what it would delete as you type, and runs the saved policy. */
export function RetentionEditor({ registry }: { registry: Registry }) {
  const { org, client } = useOrg()
  const key = [org.slug, 'registries', registry.slug, 'retention']
  const saved = useQuery({
    queryKey: key,
    queryFn: () => client.retention(org.slug, registry.slug).catch((error) => (error instanceof ApiError && error.status === 404 && error.code !== 'no_route' ? null : Promise.reject(error))),
  })
  if (saved.isPending) return <SkeletonRows rows={3} columns={2} />
  if (saved.isError) return <ErrorState error={saved.error} retry={() => saved.refetch()} />
  return <Editor registry={registry} saved={saved.data} queryKey={key} />
}

function Editor({ registry, saved, queryKey }: { registry: Registry; saved: RetentionPolicy | null; queryKey: string[] }) {
  const { org, client } = useOrg()
  const queryClient = useQueryClient()
  const ids = { packages: useId(), keep: useId(), age: useId(), untagged: useId(), snapshotKeep: useId(), snapshotAge: useId(), enabled: useId() }
  const [form, setForm] = useState<Form>(() => toForm(saved))
  const [report, setReport] = useState<GcReport | null>(null)
  const [confirming, setConfirming] = useState(false)
  useEffect(() => setForm(toForm(saved)), [saved])
  const parsed = toPolicy(form, registry)
  const policy = 'policy' in parsed ? parsed.policy : null
  const previewed = useDebounced(policy ? JSON.stringify(policy) : null, 350)
  const preview = useQuery({
    queryKey: [...queryKey, 'preview', previewed],
    queryFn: () => client.previewRetention(org.slug, registry.slug, JSON.parse(previewed!) as RetentionPolicy),
    enabled: previewed !== null,
    placeholderData: keepPreviousData,
    retry: false,
  })
  const save = useMutation({
    mutationFn: (next: RetentionPolicy) => client.saveRetention(org.slug, registry.slug, next),
    onSuccess: (next) => {
      queryClient.setQueryData(queryKey, next)
      toast.success('Retention policy saved')
    },
  })
  const run = useMutation({
    mutationFn: () => client.runRetention(org.slug, registry.slug, false),
    onSuccess: (result) => {
      setReport(result)
      setConfirming(false)
      void queryClient.invalidateQueries({ queryKey: [org.slug, 'registries', registry.slug] })
    },
  })
  const dirty = !policy || !same(saved, policy)
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }))

  return (
    <div className="grid gap-8 lg:grid-cols-[minmax(0,340px)_minmax(0,1fr)]">
      <form
        className="flex flex-col gap-5"
        onSubmit={(e) => {
          e.preventDefault()
          if (policy) save.mutate(policy)
        }}
      >
        <p className="text-sm text-muted-foreground">
          A version is deleted when no rule below keeps it. Tagged versions, and everything a kept version needs, always stay.
        </p>
        <Field>
          <FieldLabel htmlFor={ids.packages}>Packages</FieldLabel>
          <Input id={ids.packages} value={form.packages} placeholder="*" onChange={(e) => set({ packages: e.target.value })} className="bg-card font-mono" />
          <FieldDescription>A glob of package names; empty applies to every package.</FieldDescription>
        </Field>
        <Field>
          <FieldLabel htmlFor={ids.keep}>Keep the newest</FieldLabel>
          <div className="flex items-center gap-2">
            <Input id={ids.keep} inputMode="numeric" value={form.keepLatest} placeholder="Off" onChange={(e) => set({ keepLatest: e.target.value })} className="w-24 bg-card tabular-nums" />
            <span className="text-sm text-muted-foreground">versions of each package</span>
          </div>
        </Field>
        <AgeField id={ids.age} label="Keep versions younger than" value={form.maxAge} onChange={(maxAge) => set({ maxAge })} />
        {registry.format === 'maven' && (
          <>
            <p className="text-sm text-muted-foreground">The rules above judge releases. Snapshot builds are judged per snapshot, and kept without these rules.</p>
            <Field>
              <FieldLabel htmlFor={ids.snapshotKeep}>Keep the newest builds</FieldLabel>
              <div className="flex items-center gap-2">
                <Input id={ids.snapshotKeep} inputMode="numeric" value={form.snapshotKeep} placeholder="Off" onChange={(e) => set({ snapshotKeep: e.target.value })} className="w-24 bg-card tabular-nums" />
                <span className="text-sm text-muted-foreground">of each snapshot</span>
              </div>
            </Field>
            <AgeField id={ids.snapshotAge} label="Keep snapshot builds younger than" value={form.snapshotMaxAge} onChange={(snapshotMaxAge) => set({ snapshotMaxAge })} />
          </>
        )}
        {registry.format === 'oci' && (
          <AgeField
            id={ids.untagged}
            label="Delete untagged manifests older than"
            description="Applies whatever the other rules say."
            value={form.untaggedMaxAge}
            onChange={(untaggedMaxAge) => set({ untaggedMaxAge })}
          />
        )}
        <Label htmlFor={ids.enabled} className="items-start gap-2.5 font-normal">
          <Checkbox id={ids.enabled} checked={form.enabled} onCheckedChange={(enabled) => set({ enabled })} className="mt-0.5" />
          <span className="flex flex-col gap-0.5">
            <span className="font-medium">Apply on scheduled garbage collection</span>
            <span className="text-muted-foreground">Run now applies the saved policy either way.</span>
          </span>
        </Label>
        <InlineError error={save.error} />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={!policy || !dirty || save.isPending}>
            {save.isPending && <Spinner />}
            {saved ? 'Save policy' : 'Create policy'}
          </Button>
          <ConfirmDialog
            open={confirming}
            onOpenChange={setConfirming}
            trigger={
              <Button type="button" variant="outline" disabled={!saved || dirty || run.isPending}>
                <PlayIcon />
                Run now
              </Button>
            }
            title={`Apply retention to ${registry.slug}?`}
            description={`The ${preview.data?.total ?? 'previewed'} versions this policy selects are deleted for good. Their blobs are freed by the next garbage collection.`}
            confirm="Delete versions"
            pending={run.isPending}
            error={run.error}
            onConfirm={() => run.mutate()}
          />
          {saved && dirty && <span className="text-xs text-muted-foreground">Save to run the changes</span>}
        </div>
      </form>
      <section aria-label="Preview" className="flex min-w-0 flex-col gap-3">
        {report ? (
          <>
            <RunReport report={report} />
            <Button variant="ghost" size="sm" className="self-start" onClick={() => setReport(null)}>
              Back to the preview
            </Button>
          </>
        ) : (
          <Preview problem={'problem' in parsed ? parsed.problem : null} preview={preview} />
        )}
      </section>
    </div>
  )
}

function AgeField({ id, label, description, value, onChange }: { id: string; label: string; description?: string; value: Age; onChange: (age: Age) => void }) {
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <div className="flex items-center gap-2">
        <Input id={id} inputMode="numeric" value={value.amount} placeholder="Off" onChange={(e) => onChange({ ...value, amount: e.target.value })} className="w-24 bg-card tabular-nums" />
        <Select items={units} value={value.unit} onValueChange={(unit) => onChange({ ...value, unit: unit as Unit })}>
          <SelectTrigger aria-label={`${label} unit`} className="w-28 bg-card">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {units.map((u) => (
              <SelectItem key={u.value} value={u.value}>
                {u.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>
      {description && <FieldDescription>{description}</FieldDescription>}
    </Field>
  )
}

function Preview({ problem, preview }: { problem: string | null; preview: UseQueryResult<RetentionPreview> }) {
  if (problem) {
    return (
      <Card className="items-center gap-2 border-dashed px-6 py-12 text-center text-sm text-muted-foreground shadow-none">
        <ShieldCheckIcon className="size-5 text-subtle" />
        {problem}
      </Card>
    )
  }
  if (preview.isError) return <InlineError error={preview.error} />
  if (!preview.data) return <SkeletonRows rows={4} columns={4} />
  const { versions, total, packages } = preview.data
  return (
    <div className={preview.isFetching ? 'opacity-60 transition-opacity duration-150' : 'transition-opacity duration-150'}>
      <div className="mb-3 flex items-baseline justify-between gap-3">
        <h3 className="text-sm font-semibold" role="status">
          {total === 0 ? 'Nothing would be deleted' : `${total} version${total === 1 ? '' : 's'} would be deleted`}
        </h3>
        <span className="text-xs text-muted-foreground">
          {packages} package{packages === 1 ? '' : 's'} checked{versions.length < total && ` · first ${versions.length} shown`}
        </span>
      </div>
      {versions.length > 0 ? (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Package</TableHead>
              <TableHead>Version</TableHead>
              <TableHead>Published</TableHead>
              <TableHead>Size</TableHead>
              <TableHead className="text-right">Why</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {versions.map((v) => (
              <TableRow key={`${v.package}@${v.version}`}>
                <TableCell>
                  <Mono>{v.package}</Mono>
                </TableCell>
                <TableCell>
                  <Mono title={v.version}>{v.version.includes(':') ? shortDigest(v.version) : v.version}</Mono>
                </TableCell>
                <TableCell className="text-muted-foreground">
                  <RelativeTime iso={v.created_at} />
                </TableCell>
                <TableCell className="text-muted-foreground tabular-nums">{formatBytes(v.size)}</TableCell>
                <TableCell className="text-right">
                  <RuleBadge rule={v.rule} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      ) : (
        <p className="rounded-lg border border-dashed border-input px-4 py-8 text-center text-sm text-muted-foreground">Every version is kept by a rule, a tag, or a version that needs it.</p>
      )}
    </div>
  )
}
