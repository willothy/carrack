import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { KeyRoundIcon, PlusIcon, ShieldCheckIcon, ShieldIcon, Trash2Icon, UserRoundCheckIcon } from 'lucide-react'
import { useEffect, useId, useState } from 'react'
import { toast } from 'sonner'
import { Choice } from '@/components/choice'
import { ConfirmDialog } from '@/components/confirm'
import { Mono } from '@/components/copy'
import { ErrorState, InlineError, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { ApiError, type Registry, type SignaturePolicy, type SignatureState, type VerdictDetails } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { shortDigest } from '@/lib/format'

type Mode = 'off' | 'audit' | 'enforce'
type Match = 'exact' | 'regex'
type KeyRow = { name: string; pem: string }
type IdentityRow = { issuer: string; match: Match; subject: string }
type Form = { mode: Mode; repositories: string; keys: KeyRow[]; identities: IdentityRow[]; trustedRoot: string }

const modes: { value: Mode; label: string }[] = [
  { value: 'off', label: 'Off' },
  { value: 'audit', label: 'Audit' },
  { value: 'enforce', label: 'Enforce' },
]
const matches: { value: Match; label: string }[] = [
  { value: 'exact', label: 'Exact' },
  { value: 'regex', label: 'Regex' },
]
const GITHUB_ACTIONS = 'https://token.actions.githubusercontent.com'

function toForm(policy: SignaturePolicy | null): Form {
  return {
    mode: policy?.mode ?? 'off',
    repositories: policy?.repositories ?? '',
    keys: policy?.keys.map((k) => ({ ...k })) ?? [],
    identities:
      policy?.identities.map((i) => ({
        issuer: i.issuer,
        match: i.subject_regex !== undefined ? 'regex' : 'exact',
        subject: i.subject_regex ?? i.subject ?? '',
      })) ?? [],
    trustedRoot: policy?.trusted_root ? JSON.stringify(policy.trusted_root, null, 2) : '',
  }
}

/** The policy a form describes (null when the mode is off), or why it is not one yet. */
function toPolicy(form: Form): { policy: SignaturePolicy | null } | { problem: string } {
  if (form.mode === 'off') return { policy: null }
  const keys = form.keys.map((k) => ({ name: k.name.trim(), pem: k.pem.trim() }))
  if (keys.some((k) => !k.name || !k.pem)) return { problem: 'Every key needs a name and a PEM public key.' }
  if (new Set(keys.map((k) => k.name)).size !== keys.length) return { problem: 'Key names must be unique.' }
  const identities = form.identities.map((i) => ({ issuer: i.issuer.trim(), match: i.match, subject: i.subject.trim() }))
  if (identities.some((i) => !i.issuer || !i.subject)) return { problem: 'Every identity needs an issuer and a subject.' }
  if (keys.length === 0 && identities.length === 0) return { problem: 'Trust at least one key or keyless identity.' }
  const policy: SignaturePolicy = {
    mode: form.mode,
    keys,
    identities: identities.map((i) => (i.match === 'regex' ? { issuer: i.issuer, subject_regex: i.subject } : { issuer: i.issuer, subject: i.subject })),
  }
  if (form.repositories.trim() && form.repositories.trim() !== '*') policy.repositories = form.repositories.trim()
  if (form.trustedRoot.trim()) {
    try {
      policy.trusted_root = JSON.parse(form.trustedRoot) as Record<string, unknown>
    } catch {
      return { problem: 'The trusted root is not valid JSON.' }
    }
  }
  return { policy }
}

function same(saved: SignaturePolicy | null, next: SignaturePolicy | null): boolean {
  if (!saved || !next) return saved === next
  const { revision: _r, updated_at: _u, ...rest } = saved
  return JSON.stringify(toPolicy(toForm(rest as SignaturePolicy))) === JSON.stringify({ policy: next })
}

/** Edits an OCI registry's signature policy and lists what it refuses (or, in audit mode, would). */
export function SignaturePolicyEditor({ registry }: { registry: Registry }) {
  const { org, client } = useOrg()
  const key = [org.slug, 'registries', registry.slug, 'signature-policy']
  const saved = useQuery({
    queryKey: key,
    queryFn: () =>
      client
        .signaturePolicy(org.slug, registry.slug)
        .catch((error) => (error instanceof ApiError && error.status === 404 && error.code !== 'no_route' ? null : Promise.reject(error))),
  })
  if (saved.isPending) return <SkeletonRows rows={3} columns={2} />
  if (saved.isError) return <ErrorState error={saved.error} retry={() => saved.refetch()} />
  return <Editor registry={registry} saved={saved.data} queryKey={key} />
}

function Editor({ registry, saved, queryKey }: { registry: Registry; saved: SignaturePolicy | null; queryKey: string[] }) {
  const { org, client } = useOrg()
  const queryClient = useQueryClient()
  const ids = { repositories: useId(), root: useId() }
  const [form, setForm] = useState<Form>(() => toForm(saved))
  const [confirming, setConfirming] = useState(false)
  const [showRoot, setShowRoot] = useState(Boolean(saved?.trusted_root))
  useEffect(() => setForm(toForm(saved)), [saved])
  const parsed = toPolicy(form)
  const next = 'policy' in parsed ? parsed.policy : undefined
  const dirty = next === undefined || !same(saved, next)
  const set = (patch: Partial<Form>) => setForm((f) => ({ ...f, ...patch }))
  const refresh = () => queryClient.invalidateQueries({ queryKey: [org.slug, 'registries', registry.slug] })
  const save = useMutation({
    mutationFn: async (policy: SignaturePolicy | null) => {
      if (policy) return client.saveSignaturePolicy(org.slug, registry.slug, policy)
      await client.deleteSignaturePolicy(org.slug, registry.slug)
      return null
    },
    onSuccess: (policy) => {
      queryClient.setQueryData(queryKey, policy)
      setConfirming(false)
      void refresh()
      toast.success(policy ? 'Signature policy saved' : 'Signature policy removed')
    },
  })
  const submit = () => {
    if (next === undefined) return
    if (next?.mode === 'enforce' && saved?.mode !== 'enforce') setConfirming(true)
    else save.mutate(next)
  }

  return (
    <div className="grid gap-8 lg:grid-cols-[minmax(0,420px)_minmax(0,1fr)]">
      <form
        className="flex flex-col gap-5"
        onSubmit={(e) => {
          e.preventDefault()
          submit()
        }}
      >
        <p className="text-sm text-muted-foreground">
          Require a cosign signature from a trusted key or keyless identity before a manifest is pulled. Signatures
          and attestations stay pullable; accounts that can push may fetch by digest to sign, which is audited.
        </p>
        <Field>
          <FieldLabel>Mode</FieldLabel>
          <Choice label="Mode" value={form.mode} onChange={(mode) => set({ mode })} options={modes} />
          <FieldDescription>
            {form.mode === 'off' && 'Every manifest is served.'}
            {form.mode === 'audit' && 'Everything is served; pulls without a trusted signature are recorded.'}
            {form.mode === 'enforce' && 'Pulls without a trusted signature are refused with DENIED.'}
          </FieldDescription>
        </Field>
        {form.mode !== 'off' && (
          <>
            <Field>
              <FieldLabel htmlFor={ids.repositories}>Repositories</FieldLabel>
              <Input id={ids.repositories} value={form.repositories} placeholder="*" onChange={(e) => set({ repositories: e.target.value })} className="bg-card font-mono" />
              <FieldDescription>A glob of repository names; empty covers every repository.</FieldDescription>
            </Field>
            <Keys keys={form.keys} onChange={(keys) => set({ keys })} />
            <Identities identities={form.identities} onChange={(identities) => set({ identities })} />
            {showRoot ? (
              <Field>
                <FieldLabel htmlFor={ids.root}>Trusted root</FieldLabel>
                <Textarea
                  id={ids.root}
                  value={form.trustedRoot}
                  onChange={(e) => set({ trustedRoot: e.target.value })}
                  placeholder='{"mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1", ...}'
                  className="h-40 field-sizing-fixed bg-card font-mono text-xs"
                  spellCheck={false}
                />
                <FieldDescription>
                  A Sigstore trusted_root.json for a private Sigstore deployment. Empty uses the server's (Sigstore's public
                  instance unless the server sets its own).
                </FieldDescription>
              </Field>
            ) : (
              <Button type="button" variant="link" size="sm" className="self-start px-0" onClick={() => setShowRoot(true)}>
                Use a private Sigstore trusted root
              </Button>
            )}
          </>
        )}
        {'problem' in parsed && <p className="text-sm text-muted-foreground">{parsed.problem}</p>}
        <InlineError error={save.error} />
        <div className="flex flex-wrap items-center gap-2">
          <Button type="submit" disabled={next === undefined || !dirty || save.isPending}>
            {save.isPending && <Spinner />}
            {next === null ? (saved ? 'Turn off' : 'Save policy') : saved ? 'Save policy' : 'Create policy'}
          </Button>
          {saved?.updated_at && (
            <span className="text-xs text-muted-foreground">
              Saved <RelativeTime iso={saved.updated_at} />
            </span>
          )}
        </div>
        <ConfirmDialog
          open={confirming}
          onOpenChange={setConfirming}
          title={`Enforce signatures in ${registry.slug}?`}
          description="Pulls of manifests without a signature this policy trusts are refused from now on. Check the violations in audit mode first."
          confirm="Enforce"
          pending={save.isPending}
          error={save.error}
          onConfirm={() => next && save.mutate(next)}
        />
      </form>
      <section aria-label="Violations" className="flex min-w-0 flex-col gap-3">
        {saved ? (
          <Violations registry={registry} revision={saved.revision} />
        ) : (
          <Card className="items-center gap-2 border-dashed px-6 py-12 text-center text-sm text-muted-foreground shadow-none">
            <ShieldIcon className="size-5 text-subtle" />
            Without a policy every manifest is served. Start in audit mode to see what enforcing would refuse.
          </Card>
        )}
      </section>
    </div>
  )
}

function Keys({ keys, onChange }: { keys: KeyRow[]; onChange: (keys: KeyRow[]) => void }) {
  const update = (index: number, patch: Partial<KeyRow>) => onChange(keys.map((k, i) => (i === index ? { ...k, ...patch } : k)))
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-2 flex items-center gap-1.5 text-sm font-medium">
        <KeyRoundIcon className="size-3.5 text-muted-foreground" />
        Public keys
      </legend>
      {keys.map((key, index) => (
        <div key={index} className="flex flex-col gap-2 rounded-lg border border-border bg-card p-3">
          <div className="flex items-center gap-2">
            <Input aria-label="Key name" value={key.name} placeholder="ci-2026" onChange={(e) => update(index, { name: e.target.value })} className="h-8 font-mono" />
            <Button type="button" variant="ghost" size="icon-sm" aria-label={`Remove key ${key.name || index + 1}`} onClick={() => onChange(keys.filter((_, i) => i !== index))}>
              <Trash2Icon />
            </Button>
          </div>
          <Textarea
            aria-label="PEM public key"
            value={key.pem}
            onChange={(e) => update(index, { pem: e.target.value })}
            placeholder={'-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----'}
            className="h-28 field-sizing-fixed font-mono text-xs break-all"
            spellCheck={false}
          />
        </div>
      ))}
      <Button type="button" variant="outline" size="sm" className="self-start" onClick={() => onChange([...keys, { name: '', pem: '' }])}>
        <PlusIcon />
        Add key
      </Button>
      <p className="text-xs text-muted-foreground">cosign.pub from cosign generate-key-pair. List the next key before removing the old one to rotate.</p>
    </fieldset>
  )
}

function Identities({ identities, onChange }: { identities: IdentityRow[]; onChange: (identities: IdentityRow[]) => void }) {
  const update = (index: number, patch: Partial<IdentityRow>) => onChange(identities.map((x, i) => (i === index ? { ...x, ...patch } : x)))
  return (
    <fieldset className="flex flex-col gap-2">
      <legend className="mb-2 flex items-center gap-1.5 text-sm font-medium">
        <UserRoundCheckIcon className="size-3.5 text-muted-foreground" />
        Keyless identities
      </legend>
      {identities.map((identity, index) => (
        <div key={index} className="flex flex-col gap-2 rounded-lg border border-border bg-card p-3">
          <div className="flex items-center gap-2">
            <Input aria-label="OIDC issuer" value={identity.issuer} placeholder={GITHUB_ACTIONS} onChange={(e) => update(index, { issuer: e.target.value })} className="h-8 font-mono text-xs" />
            <Button type="button" variant="ghost" size="icon-sm" aria-label={`Remove identity ${index + 1}`} onClick={() => onChange(identities.filter((_, i) => i !== index))}>
              <Trash2Icon />
            </Button>
          </div>
          <div className="flex items-center gap-2">
            <Choice label="Subject match" value={identity.match} onChange={(match) => update(index, { match })} options={matches} />
            <Input
              aria-label={identity.match === 'regex' ? 'Subject regex' : 'Subject'}
              value={identity.subject}
              placeholder={identity.match === 'regex' ? 'https://github\\.com/acme/.*' : 'release@acme.dev'}
              onChange={(e) => update(index, { subject: e.target.value })}
              className="h-8 font-mono text-xs"
            />
          </div>
        </div>
      ))}
      <Button type="button" variant="outline" size="sm" className="self-start" onClick={() => onChange([...identities, { issuer: GITHUB_ACTIONS, match: 'regex', subject: '' }])}>
        <PlusIcon />
        Add identity
      </Button>
      <p className="text-xs text-muted-foreground">
        Fulcio certificates for these signers, logged in Rekor. A regex must match the whole subject (an email or a workflow URI).
      </p>
    </fieldset>
  )
}

function Violations({ registry, revision }: { registry: Registry; revision?: string }) {
  const { org, client } = useOrg()
  const violations = useQuery({
    queryKey: [org.slug, 'registries', registry.slug, 'signature-policy', 'violations', revision],
    queryFn: () => client.signatureViolations(org.slug, registry.slug),
    refetchInterval: 10_000,
  })
  if (violations.isPending) return <SkeletonRows rows={4} columns={4} />
  if (violations.isError) return <InlineError error={violations.error} />
  const { mode, violations: found } = violations.data
  return (
    <>
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="text-sm font-semibold" role="status">
          {found.length === 0 ? 'No violations' : `${found.length} manifest${found.length === 1 ? '' : 's'} ${mode === 'enforce' ? 'refused' : 'would be refused'}`}
        </h3>
        <span className="text-xs text-muted-foreground">Checked under the current policy, as they are pulled or listed</span>
      </div>
      {found.length > 0 ? (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Repository</TableHead>
              <TableHead>Manifest</TableHead>
              <TableHead>Why</TableHead>
              <TableHead className="text-right">Checked</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {found.map((v) => (
              <TableRow key={`${v.package}@${v.digest}`}>
                <TableCell>
                  <Mono>{v.package}</Mono>
                </TableCell>
                <TableCell>
                  <Mono title={v.digest}>{shortDigest(v.digest)}</Mono>
                </TableCell>
                <TableCell className="max-w-xs whitespace-normal text-muted-foreground">{reason(v.status, v.details)}</TableCell>
                <TableCell className="text-right text-muted-foreground">
                  <RelativeTime iso={v.checked_at} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      ) : (
        <Card className="items-center gap-2 border-dashed px-6 py-12 text-center text-sm text-muted-foreground shadow-none">
          <ShieldCheckIcon className="size-5 text-success" />
          Every manifest checked under this policy has a trusted signature.
        </Card>
      )}
    </>
  )
}

function reason(status: SignatureState['status'], details: VerdictDetails): string {
  if (status === 'unsigned') return 'No signature found'
  return details.errors?.[0]?.error ?? 'No signature verifies'
}

function signer(details: VerdictDetails): string {
  const who = details.signer
  const by = who?.key ? `key ${who.key}` : who?.subject ? who.subject : 'a trusted signer'
  const via = details.index ? `, through index ${shortDigest(details.index)}` : ''
  return `Signed by ${by}${via}`
}

/** A version's signature verdict under its registry's policy, for version lists. */
export function SignatureBadge({ signature }: { signature?: SignatureState }) {
  if (!signature || signature.status === 'exempt') return null
  const label =
    signature.status === 'signed' ? 'Signed' : signature.status === 'unsigned' ? 'Unsigned' : 'Invalid signature'
  const variant = signature.status === 'signed' ? 'success' : signature.mode === 'enforce' ? 'destructive' : 'warning'
  const tip =
    signature.status === 'signed'
      ? signer(signature.details)
      : `${reason(signature.status, signature.details)}. ${signature.mode === 'enforce' ? 'Pulls are refused.' : 'Served, but recorded as a violation.'}`
  return (
    <Tooltip>
      <TooltipTrigger render={<Badge variant={variant} tabIndex={0} />}>
        {signature.status === 'signed' ? <ShieldCheckIcon /> : <ShieldIcon />}
        {label}
      </TooltipTrigger>
      <TooltipContent className="max-w-sm">{tip}</TooltipContent>
    </Tooltip>
  )
}
