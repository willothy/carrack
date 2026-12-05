import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { PlusIcon, WorkflowIcon, XIcon } from 'lucide-react'
import { useId, useState } from 'react'
import { toast } from 'sonner'
import { Choice } from '@/components/choice'
import { ConfirmDialog } from '@/components/confirm'
import { CodeBlock, Mono } from '@/components/copy'
import { GrantsEditor, grantsError, GrantSummary } from '@/components/grants'
import { EmptyState, InlineError, PageHeader, QueryFailure, SkeletonRows } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { Grant, TrustPolicy } from '@/lib/api'
import { useOrg, useTarget } from '@/lib/context'
import { queries } from '@/lib/queries'

export const Route = createFileRoute('/$org/trust')({
  head: () => ({ meta: [{ title: 'Trust policies · Carrack' }] }),
  component: TrustPage,
})

type Preset = 'github' | 'gitlab' | 'custom'

const presets: Record<Preset, { label: string; issuer: string; claims: [string, string][]; suggestions: string[] }> = {
  github: {
    label: 'GitHub Actions',
    issuer: 'https://token.actions.githubusercontent.com',
    claims: [
      ['repository', 'acme/*'],
      ['ref', 'refs/heads/main'],
    ],
    suggestions: ['repository', 'repository_owner', 'ref', 'workflow_ref', 'environment', 'event_name'],
  },
  gitlab: {
    label: 'GitLab CI',
    issuer: 'https://gitlab.com',
    claims: [
      ['project_path', 'acme/*'],
      ['ref', 'main'],
    ],
    suggestions: ['project_path', 'namespace_path', 'ref', 'ref_type', 'environment'],
  },
  custom: { label: 'Custom', issuer: '', claims: [['sub', '']], suggestions: ['sub', 'aud'] },
}

function TrustPage() {
  const scope = useOrg()
  const policies = useQuery(queries.trustPolicies(scope))
  return (
    <>
      <PageHeader
        title="Trust policies"
        description="CI jobs exchange their provider's OIDC token for a short-lived Carrack token, so pipelines never hold a long-lived secret."
        actions={policies.data?.length ? <CreatePolicy /> : null}
      />
      {policies.isPending ? (
        <SkeletonRows columns={4} />
      ) : policies.isError ? (
        <QueryFailure feature="Trusted publishing" icon={<WorkflowIcon />} error={policies.error} retry={() => policies.refetch()} />
      ) : policies.data.length === 0 ? (
        <EmptyState icon={<WorkflowIcon />} title="No trust policies yet" action={<CreatePolicy />}>
          Trust a GitHub Actions or GitLab CI workflow to publish without storing a token.
        </EmptyState>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Policy</TableHead>
              <TableHead>Claims</TableHead>
              <TableHead>Access</TableHead>
              <TableHead>Lifetime</TableHead>
              <TableHead>
                <span className="sr-only">Actions</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {policies.data.map((policy) => (
              <TableRow key={policy.id}>
                <TableCell className="py-2.5">
                  <div className="flex flex-col">
                    <span className="font-medium">{policy.name}</span>
                    <Mono className="text-xs text-muted-foreground">{policy.issuer}</Mono>
                  </div>
                </TableCell>
                <TableCell className="py-2.5">
                  <div className="flex flex-col gap-0.5">
                    {Object.entries(policy.claims).map(([claim, glob]) => (
                      <Mono key={claim} className="text-xs">
                        <span className="text-muted-foreground">{claim}</span> = {glob}
                      </Mono>
                    ))}
                  </div>
                </TableCell>
                <TableCell className="py-2.5">
                  <GrantSummary grants={policy.grants} />
                </TableCell>
                <TableCell className="text-muted-foreground">{Math.round(policy.ttl_seconds / 60)} min</TableCell>
                <TableCell className="text-right">
                  <DeletePolicy policy={policy} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </>
  )
}

function DeletePolicy({ policy }: { policy: TrustPolicy }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const remove = useMutation({
    mutationFn: () => scope.client.deleteTrustPolicy(scope.org.slug, policy.id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queries.trustPolicies(scope).queryKey })
      toast.success(`Deleted ${policy.name}`)
      setOpen(false)
    },
  })
  return (
    <ConfirmDialog
      trigger={
        <Button size="sm" variant="ghost">
          Delete
        </Button>
      }
      open={open}
      onOpenChange={setOpen}
      title={`Delete ${policy.name}?`}
      description="Workflows that match it can no longer exchange tokens. Tokens already issued expire on their own."
      confirm="Delete policy"
      pending={remove.isPending}
      error={remove.error}
      onConfirm={() => remove.mutate()}
    />
  )
}

function CreatePolicy() {
  const [open, setOpen] = useState(false)
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger render={<Button />}>
        <PlusIcon />
        New policy
      </DialogTrigger>
      <DialogContent className="sm:max-w-2xl">{open && <PolicyForm onClose={() => setOpen(false)} />}</DialogContent>
    </Dialog>
  )
}

function PolicyForm({ onClose }: { onClose: () => void }) {
  const scope = useOrg()
  const { registryUrl } = useTarget()
  const queryClient = useQueryClient()
  const registries = useQuery(queries.registries(scope))
  const ids = { name: useId(), issuer: useId(), audience: useId(), ttl: useId(), claims: useId() }
  const [preset, setPreset] = useState<Preset>('github')
  const [name, setName] = useState('')
  const [issuer, setIssuer] = useState(presets.github.issuer)
  const [audience, setAudience] = useState('')
  const [claims, setClaims] = useState<[string, string][]>(presets.github.claims)
  const [grants, setGrants] = useState<Grant[]>([{ registries: '*', packages: '*', actions: ['read', 'write'] }])
  const [ttl, setTtl] = useState('900')
  const ttlNumber = Number(ttl)
  const problem =
    grantsError(grants) ??
    (claims.some(([c, g]) => !c.trim() || !g.trim()) ? 'Every claim needs a name and a pattern.' : null) ??
    (claims.every(([, g]) => g.trim() === '*') ? 'Narrow at least one claim to something more specific than *.' : null) ??
    (!Number.isInteger(ttlNumber) || ttlNumber < 60 || ttlNumber > 3600 ? 'Lifetime must be between 60 and 3600 seconds.' : null)

  const save = useMutation({
    mutationFn: () =>
      scope.client.createTrustPolicy(scope.org.slug, {
        name: name.trim(),
        issuer: issuer.trim(),
        audience: audience.trim() || undefined,
        claims: Object.fromEntries(claims.map(([c, g]) => [c.trim(), g.trim()])),
        grants,
        ttl_seconds: ttlNumber,
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queries.trustPolicies(scope).queryKey })
      toast.success(`Created ${name}`)
      onClose()
    },
  })

  const aud = audience.trim() || registryUrl
  const exchange = `curl -sf -X POST ${registryUrl}/auth/oidc/exchange \\\n  -H 'content-type: application/json' \\\n  -d "{\\"org\\":\\"${scope.org.slug}\\",\\"token\\":\\"$OIDC\\"}" | jq -r .token`
  const usage =
    preset === 'gitlab'
      ? `publish:\n  id_tokens:\n    CARRACK_OIDC:\n      aud: ${aud}\n  script:\n    - OIDC=$CARRACK_OIDC\n    - CARRACK_TOKEN=$(${exchange.replaceAll('\n', '\n      ')})`
      : `permissions:\n  id-token: write\nsteps:\n  - run: |\n      OIDC=$(curl -sf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \\\n        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=${aud}" | jq -r .value)\n      CARRACK_TOKEN=$(${exchange.replaceAll('\n', '\n        ')})\n      echo "::add-mask::$CARRACK_TOKEN"`

  return (
    <>
      <DialogHeader>
        <DialogTitle>New trust policy</DialogTitle>
        <DialogDescription>A CI job whose OIDC token matches every claim gets a Carrack token with these grants.</DialogDescription>
      </DialogHeader>
      <form
        id="trust-form"
        className="flex max-h-[65dvh] flex-col gap-5 overflow-y-auto px-0.5"
        onSubmit={(event) => {
          event.preventDefault()
          save.mutate()
        }}
      >
        <Choice
          label="Provider"
          value={preset}
          onChange={(next) => {
            setPreset(next)
            setIssuer(presets[next].issuer)
            setClaims(presets[next].claims)
          }}
          options={(Object.keys(presets) as Preset[]).map((p) => ({ value: p, label: presets[p].label }))}
        />
        <div className="grid gap-4 sm:grid-cols-2">
          <Field>
            <FieldLabel htmlFor={ids.name}>Name</FieldLabel>
            <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="release workflow" autoFocus />
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.issuer}>Issuer</FieldLabel>
            <Input id={ids.issuer} value={issuer} onChange={(e) => setIssuer(e.target.value)} className="font-mono" spellCheck={false} />
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.audience}>Audience</FieldLabel>
            <Input id={ids.audience} value={audience} onChange={(e) => setAudience(e.target.value)} placeholder={registryUrl} className="font-mono" spellCheck={false} />
            <FieldDescription>Optional. Defaults to the server's public URL.</FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.ttl}>Token lifetime (seconds)</FieldLabel>
            <Input id={ids.ttl} type="number" min={60} max={3600} step={60} value={ttl} onChange={(e) => setTtl(e.target.value)} />
            <FieldDescription>60 to 3600.</FieldDescription>
          </Field>
        </div>
        <Field>
          <FieldLabel>Required claims</FieldLabel>
          <datalist id={ids.claims}>
            {presets[preset].suggestions.map((s) => (
              <option key={s} value={s} />
            ))}
          </datalist>
          {claims.map(([claim, glob], index) => (
            <div key={index} className="flex items-center gap-2">
              <Input
                aria-label={`Claim ${index + 1}`}
                value={claim}
                list={ids.claims}
                onChange={(e) => setClaims(claims.map((c, i) => (i === index ? [e.target.value, c[1]] : c)))}
                className="w-48 font-mono"
                spellCheck={false}
              />
              <span className="text-muted-foreground">=</span>
              <Input
                aria-label={`Pattern for claim ${index + 1}`}
                value={glob}
                onChange={(e) => setClaims(claims.map((c, i) => (i === index ? [c[0], e.target.value] : c)))}
                className="flex-1 font-mono"
                spellCheck={false}
              />
              <Button
                variant="ghost"
                size="icon"
                aria-label={`Remove claim ${index + 1}`}
                disabled={claims.length === 1}
                onClick={() => setClaims(claims.filter((_, i) => i !== index))}
                className="text-muted-foreground"
              >
                <XIcon />
              </Button>
            </div>
          ))}
          <Button size="sm" variant="ghost" className="self-start" onClick={() => setClaims([...claims, ['', '']])}>
            <PlusIcon />
            Add claim
          </Button>
        </Field>
        <FieldSet>
          <FieldLegend variant="label">Grants</FieldLegend>
          <GrantsEditor value={grants} onChange={setGrants} registries={registries.data?.map((r) => r.slug)} />
        </FieldSet>
        {preset !== 'custom' && (
          <Field>
            <FieldLabel>In the workflow</FieldLabel>
            <CodeBlock code={usage} label={preset === 'gitlab' ? '.gitlab-ci.yml' : '.github/workflows/release.yml'} />
          </Field>
        )}
        <InlineError error={save.error} />
      </form>
      <DialogFooter>
        {problem && <p className="text-xs text-muted-foreground sm:mr-auto sm:self-center">{problem}</p>}
        <Button variant="outline" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" form="trust-form" disabled={save.isPending || !name.trim() || !issuer.trim() || !!problem}>
          {save.isPending && <Spinner />}
          Create policy
        </Button>
      </DialogFooter>
    </>
  )
}
