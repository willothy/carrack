import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { useId, useState } from 'react'
import { ConfirmDialog, Dialog } from '../components/dialog'
import { GrantsEditor, grantsError, GrantSummary } from '../components/grants'
import { PlusIcon, WorkflowIcon, XIcon } from '../components/icons'
import { EmptyState, InlineError, PageHeader, SkeletonRows } from '../components/states'
import { toast } from '../components/toast'
import { Button, CodeBlock, Field, Input, Mono, Segmented, Table, Td, Th } from '../components/ui'
import { QueryFailure } from '../components/unavailable'
import type { Grant, TrustPolicy } from '../lib/api'
import { useOrg, useTarget } from '../lib/context'
import { queries } from '../lib/queries'

export const Route = createFileRoute('/$org/trust')({
  head: () => ({ meta: [{ title: 'Trust policies · Gantry' }] }),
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
  const [creating, setCreating] = useState(false)
  const [deleting, setDeleting] = useState<TrustPolicy | null>(null)
  const queryClient = useQueryClient()
  const remove = useMutation({
    mutationFn: (id: string) => scope.client.deleteTrustPolicy(scope.org.slug, id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queries.trustPolicies(scope).queryKey })
      toast(`Deleted ${deleting?.name}`)
      setDeleting(null)
    },
  })
  const create = (
    <Button variant="primary" onClick={() => setCreating(true)}>
      <PlusIcon size={14} />
      New policy
    </Button>
  )
  return (
    <>
      <PageHeader
        title="Trust policies"
        description="CI jobs exchange their provider's OIDC token for a short-lived Gantry token, so pipelines never hold a long-lived secret."
        actions={policies.data?.length ? create : null}
      />
      {policies.isPending ? (
        <SkeletonRows columns={4} />
      ) : policies.isError ? (
        <QueryFailure feature="Trusted publishing" icon={<WorkflowIcon size={18} />} error={policies.error} retry={() => policies.refetch()} />
      ) : policies.data.length === 0 ? (
        <EmptyState icon={<WorkflowIcon size={18} />} title="No trust policies yet" action={create}>
          Trust a GitHub Actions or GitLab CI workflow to publish without storing a token.
        </EmptyState>
      ) : (
        <Table>
          <thead>
            <tr>
              <Th>Policy</Th>
              <Th>Claims</Th>
              <Th>Access</Th>
              <Th>Lifetime</Th>
              <Th>
                <span className="sr-only">Actions</span>
              </Th>
            </tr>
          </thead>
          <tbody>
            {policies.data.map((policy) => (
              <tr key={policy.id}>
                <Td className="py-2.5">
                  <div className="flex flex-col">
                    <span className="font-medium">{policy.name}</span>
                    <Mono className="text-xs text-muted">{policy.issuer}</Mono>
                  </div>
                </Td>
                <Td className="py-2.5">
                  <div className="flex flex-col gap-0.5">
                    {Object.entries(policy.claims).map(([claim, glob]) => (
                      <Mono key={claim} className="text-xs">
                        <span className="text-muted">{claim}</span> = {glob}
                      </Mono>
                    ))}
                  </div>
                </Td>
                <Td className="py-2.5">
                  <GrantSummary grants={policy.grants} />
                </Td>
                <Td className="text-muted">{Math.round(policy.ttl_seconds / 60)} min</Td>
                <Td className="text-right">
                  <Button size="sm" variant="ghost" onClick={() => setDeleting(policy)}>
                    Delete
                  </Button>
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      {creating && <CreatePolicy onClose={() => setCreating(false)} />}
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => !open && setDeleting(null)}
        title={`Delete ${deleting?.name}?`}
        description="Workflows that match it can no longer exchange tokens. Tokens already issued expire on their own."
        confirm="Delete policy"
        pending={remove.isPending}
        error={remove.error?.message}
        onConfirm={() => deleting && remove.mutate(deleting.id)}
      />
    </>
  )
}

function CreatePolicy({ onClose }: { onClose: () => void }) {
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
      toast(`Created ${name}`)
      onClose()
    },
  })

  const aud = audience.trim() || registryUrl
  const usage =
    preset === 'gitlab'
      ? `publish:\n  id_tokens:\n    GANTRY_OIDC:\n      aud: ${aud}\n  script:\n    - |\n      GANTRY_TOKEN=$(curl -sf -X POST ${registryUrl}/auth/oidc/exchange \\\n        -H 'content-type: application/json' \\\n        -d "{\\"org\\":\\"${scope.org.slug}\\",\\"token\\":\\"$GANTRY_OIDC\\"}" | jq -r .token)`
      : `permissions:\n  id-token: write\nsteps:\n  - run: |\n      OIDC=$(curl -sf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \\\n        "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=${aud}" | jq -r .value)\n      GANTRY_TOKEN=$(curl -sf -X POST ${registryUrl}/auth/oidc/exchange \\\n        -H 'content-type: application/json' \\\n        -d "{\\"org\\":\\"${scope.org.slug}\\",\\"token\\":\\"$OIDC\\"}" | jq -r .token)\n      echo "::add-mask::$GANTRY_TOKEN"`

  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      width="lg"
      title="New trust policy"
      description="A CI job whose OIDC token matches every claim gets a Gantry token with these grants."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="trust-form" pending={save.isPending} disabled={!name.trim() || !issuer.trim() || !!problem}>
            Create policy
          </Button>
        </>
      }
    >
      <form
        id="trust-form"
        className="flex flex-col gap-5"
        onSubmit={(event) => {
          event.preventDefault()
          save.mutate()
        }}
      >
        <Segmented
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
          <Field label="Name" htmlFor={ids.name}>
            <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="release workflow" autoFocus />
          </Field>
          <Field label="Issuer" htmlFor={ids.issuer}>
            <Input id={ids.issuer} value={issuer} onChange={(e) => setIssuer(e.target.value)} className="font-mono" spellCheck={false} />
          </Field>
          <Field label="Audience" htmlFor={ids.audience} hint="Optional. Defaults to the server's public URL.">
            <Input id={ids.audience} value={audience} onChange={(e) => setAudience(e.target.value)} placeholder={registryUrl} className="font-mono" spellCheck={false} />
          </Field>
          <Field label="Token lifetime (seconds)" htmlFor={ids.ttl} hint="Up to 3600.">
            <Input id={ids.ttl} type="number" min={60} max={3600} step={60} value={ttl} onChange={(e) => setTtl(e.target.value)} />
          </Field>
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-[13px] font-medium">Required claims</span>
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
              <span className="text-subtle">=</span>
              <Input
                aria-label={`Pattern for claim ${index + 1}`}
                value={glob}
                onChange={(e) => setClaims(claims.map((c, i) => (i === index ? [c[0], e.target.value] : c)))}
                className="flex-1 font-mono"
                spellCheck={false}
              />
              <button
                type="button"
                aria-label={`Remove claim ${index + 1}`}
                disabled={claims.length === 1}
                onClick={() => setClaims(claims.filter((_, i) => i !== index))}
                className="grid size-8 shrink-0 place-items-center rounded-md text-subtle hover:bg-hover hover:text-fg disabled:opacity-30"
              >
                <XIcon size={14} />
              </button>
            </div>
          ))}
          <Button size="sm" variant="ghost" className="self-start" onClick={() => setClaims([...claims, ['', '']])}>
            <PlusIcon size={14} />
            Add claim
          </Button>
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-[13px] font-medium">Grants</span>
          <GrantsEditor value={grants} onChange={setGrants} registries={registries.data?.map((r) => r.slug)} />
        </div>
        {preset !== 'custom' && (
          <div className="flex flex-col gap-1.5">
            <span className="text-[13px] font-medium">In the workflow</span>
            <CodeBlock code={usage} label={preset === 'gitlab' ? '.gitlab-ci.yml' : '.github/workflows/release.yml'} />
          </div>
        )}
        {problem && <p className="text-xs text-muted">{problem}</p>}
        <InlineError error={save.error} />
      </form>
    </Dialog>
  )
}
