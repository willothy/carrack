import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { useId, useState } from 'react'
import { ConfirmDialog, Dialog } from '../components/dialog'
import { emptyGrant, GrantsEditor, grantsError, GrantSummary } from '../components/grants'
import { AlertIcon, KeyIcon, PlusIcon } from '../components/icons'
import { EmptyState, ErrorState, InlineError, PageHeader, SkeletonRows } from '../components/states'
import { RelativeTime } from '../components/time'
import { toast } from '../components/toast'
import { Badge, Button, Checkbox, CopyButton, Field, Input, Segmented, Table, Td, Textarea, Th } from '../components/ui'
import type { Grant, Token } from '../lib/api'
import { useOrg } from '../lib/context'
import { formatDate } from '../lib/format'
import { queries } from '../lib/queries'

export const Route = createFileRoute('/$org/tokens')({
  validateSearch: (search: Record<string, unknown>): { create?: string } => ({
    create: typeof search.create === 'string' ? search.create : undefined,
  }),
  head: () => ({ meta: [{ title: 'Tokens · Gantry' }] }),
  component: Tokens,
})

function status(token: Token): { label: string; tone: 'success' | 'neutral' | 'danger' } {
  if (token.revoked_at) return { label: 'Revoked', tone: 'neutral' }
  if (token.expires_at && Date.parse(token.expires_at) <= Date.now()) return { label: 'Expired', tone: 'danger' }
  return { label: 'Active', tone: 'success' }
}

function Tokens() {
  const scope = useOrg()
  const search = Route.useSearch()
  const navigate = useNavigate({ from: Route.fullPath })
  const tokens = useQuery(queries.tokens(scope))
  const [showInactive, setShowInactive] = useState(false)
  const [revoking, setRevoking] = useState<Token | null>(null)
  const [creating, setCreating] = useState(search.create !== undefined)
  const create = (
    <Button variant="primary" onClick={() => setCreating(true)}>
      <PlusIcon size={14} />
      New token
    </Button>
  )
  const list = tokens.data?.filter((t) => showInactive || status(t).label === 'Active') ?? []
  const inactive = (tokens.data?.length ?? 0) - (tokens.data?.filter((t) => status(t).label === 'Active').length ?? 0)

  return (
    <>
      <PageHeader title="Tokens" description="API tokens for CI, clients, and automation. Each one carries its own grants." actions={create} />
      {tokens.isPending ? (
        <SkeletonRows columns={5} />
      ) : tokens.isError ? (
        <ErrorState error={tokens.error} retry={() => tokens.refetch()} />
      ) : tokens.data.length === 0 ? (
        <EmptyState icon={<KeyIcon size={18} />} title="No tokens yet" action={create}>
          Create a token for each client or pipeline, scoped to the registries it needs.
        </EmptyState>
      ) : (
        <div className="flex flex-col gap-3">
          {inactive > 0 && (
            <Checkbox className="self-end text-muted" label={`Show ${inactive} revoked or expired`} checked={showInactive} onChange={(e) => setShowInactive(e.target.checked)} />
          )}
          <Table>
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Access</Th>
                <Th>Expires</Th>
                <Th>Last used</Th>
                <Th>Status</Th>
                <Th>
                  <span className="sr-only">Actions</span>
                </Th>
              </tr>
            </thead>
            <tbody>
              {list.map((token) => {
                const s = status(token)
                return (
                  <tr key={token.id} className={s.label === 'Active' ? undefined : 'text-muted'}>
                    <Td className="py-2.5">
                      <div className="flex flex-col">
                        <span className="font-medium text-fg">{token.name}</span>
                        {token.description && <span className="max-w-64 truncate text-xs text-muted">{token.description}</span>}
                        {token.allowed_cidrs.length > 0 && <span className="font-mono text-[11.5px] text-muted">from {token.allowed_cidrs.join(', ')}</span>}
                      </div>
                    </Td>
                    <Td className="py-2.5">{token.instance_admin ? <Badge tone="accent">Instance admin</Badge> : <GrantSummary grants={token.grants} />}</Td>
                    <Td className="whitespace-nowrap text-muted">{token.expires_at ? formatDate(token.expires_at) : 'Never'}</Td>
                    <Td className="text-muted">
                      <RelativeTime iso={token.last_used_at} fallback="Never" />
                    </Td>
                    <Td>
                      <Badge tone={s.tone}>{s.label}</Badge>
                    </Td>
                    <Td className="text-right">
                      {!token.revoked_at && (
                        <Button size="sm" variant="ghost" onClick={() => setRevoking(token)}>
                          Revoke
                        </Button>
                      )}
                    </Td>
                  </tr>
                )
              })}
            </tbody>
          </Table>
        </div>
      )}
      <CreateToken
        open={creating}
        registry={search.create}
        onOpenChange={(open) => {
          setCreating(open)
          if (!open && search.create !== undefined) navigate({ search: {}, replace: true })
        }}
      />
      <RevokeToken token={revoking} onClose={() => setRevoking(null)} />
    </>
  )
}

const expiries = [
  { value: 'never', label: 'Never' },
  { value: '7', label: '7 days' },
  { value: '30', label: '30 days' },
  { value: '90', label: '90 days' },
  { value: 'custom', label: 'Custom' },
] as const
type Expiry = (typeof expiries)[number]['value']

function parseCidrs(text: string): { cidrs: string[]; invalid: string[] } {
  const cidrs = text.split(/[\s,]+/).filter(Boolean)
  const v4 = /^(\d{1,3}\.){3}\d{1,3}\/(\d|[12]\d|3[0-2])$/
  const v6 = /^[0-9a-f:]+\/(\d|[1-9]\d|1[01]\d|12[0-8])$/i
  return { cidrs, invalid: cidrs.filter((c) => !v4.test(c) && !v6.test(c)) }
}

function CreateToken({ open, onOpenChange, registry }: { open: boolean; onOpenChange: (open: boolean) => void; registry?: string }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const registries = useQuery({ ...queries.registries(scope), enabled: open })
  const ids = { name: useId(), description: useId(), date: useId(), cidrs: useId(), secret: useId() }
  const initialGrants = (): Grant[] => (registry ? [{ registries: registry, packages: '*', actions: ['read', 'write'] }] : [emptyGrant()])
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [grants, setGrants] = useState<Grant[]>(initialGrants)
  const [expiry, setExpiry] = useState<Expiry>('90')
  const [date, setDate] = useState('')
  const [cidrText, setCidrText] = useState('')
  const [submitted, setSubmitted] = useState(false)

  const { cidrs, invalid } = parseCidrs(cidrText)
  const grantProblem = grantsError(grants)
  const expiresAt =
    expiry === 'never' ? null : expiry === 'custom' ? (date ? new Date(`${date}T23:59:59`).toISOString() : null) : new Date(Date.now() + Number(expiry) * 86_400_000).toISOString()
  const dateProblem = expiry === 'custom' && (!date || Date.parse(`${date}T23:59:59`) <= Date.now()) ? 'Pick a date in the future.' : null
  const invalidForm = !name.trim() || grantProblem || invalid.length > 0 || dateProblem

  const mutation = useMutation({
    mutationFn: () =>
      scope.client.createToken(scope.org.slug, {
        name: name.trim(),
        description: description.trim() || undefined,
        grants: grants.map((g) => ({ ...g, registries: g.registries.trim(), packages: g.packages.trim() })),
        allowed_cidrs: cidrs,
        expires_at: expiresAt,
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: queries.tokens(scope).queryKey }),
  })

  function reset() {
    setName('')
    setDescription('')
    setGrants(initialGrants())
    setExpiry('90')
    setDate('')
    setCidrText('')
    setSubmitted(false)
    mutation.reset()
  }

  if (mutation.data) {
    const { token, secret } = mutation.data
    return (
      <Dialog
        open={open}
        onOpenChange={(next) => {
          onOpenChange(next)
          if (!next) reset()
        }}
        title={`Token ${token.name} created`}
        footer={
          <Button variant="primary" onClick={() => onOpenChange(false)}>
            Done
          </Button>
        }
      >
        <div className="flex flex-col gap-3">
          <p className="flex items-start gap-2 rounded-md border border-warning/30 bg-warning-soft px-3 py-2 text-[13px] text-fg">
            <AlertIcon size={15} className="mt-0.5 shrink-0 text-warning" />
            Copy the secret now. Gantry stores only its hash, so it cannot be shown again.
          </p>
          <label htmlFor={ids.secret} className="sr-only">
            Token secret
          </label>
          <div className="flex items-center gap-1 rounded-md border border-line-strong bg-sunken py-1 pr-1 pl-3">
            <input
              id={ids.secret}
              readOnly
              value={secret}
              onFocus={(e) => e.target.select()}
              className="min-w-0 flex-1 bg-transparent font-mono text-[12.5px] outline-none"
              data-testid="token-secret"
            />
            <CopyButton value={secret} label="Copy secret" />
          </div>
        </div>
      </Dialog>
    )
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        onOpenChange(next)
        if (!next) reset()
      }}
      width="lg"
      title="New token"
      description="Grant only what this client needs. You can revoke the token at any time."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" type="submit" form="create-token" pending={mutation.isPending}>
            Create token
          </Button>
        </>
      }
    >
      <form
        id="create-token"
        className="flex flex-col gap-5"
        onSubmit={(event) => {
          event.preventDefault()
          setSubmitted(true)
          if (!invalidForm) mutation.mutate()
        }}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name" htmlFor={ids.name} error={submitted && !name.trim() && 'Name the token after the client that uses it.'}>
            <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="github-actions" autoFocus spellCheck={false} />
          </Field>
          <Field label="Description" htmlFor={ids.description} hint="Optional.">
            <Input id={ids.description} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Publishes from the release workflow" />
          </Field>
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-[13px] font-medium">Grants</span>
          <GrantsEditor value={grants} onChange={setGrants} registries={registries.data?.map((r) => r.slug)} />
          {submitted && grantProblem && <p className="text-xs text-danger">{grantProblem}</p>}
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-[13px] font-medium">Expiration</span>
          <div className="flex flex-wrap items-center gap-2">
            <Segmented label="Expiration" value={expiry} onChange={setExpiry} options={[...expiries]} />
            {expiry === 'custom' && (
              <>
                <label htmlFor={ids.date} className="sr-only">
                  Expiration date
                </label>
                <Input id={ids.date} type="date" value={date} onChange={(e) => setDate(e.target.value)} className="w-40" />
              </>
            )}
          </div>
          <p className={dateProblem && submitted ? 'text-xs text-danger' : 'text-xs text-muted'}>
            {dateProblem && submitted ? dateProblem : expiresAt ? `Expires ${formatDate(expiresAt)}.` : 'The token works until it is revoked.'}
          </p>
        </div>
        <Field
          label="Allowed IP ranges"
          htmlFor={ids.cidrs}
          hint="Optional. CIDR ranges, separated by commas or new lines. Leave empty to allow any address."
          error={invalid.length > 0 && `Not a CIDR range: ${invalid.join(', ')}`}
        >
          <Textarea id={ids.cidrs} value={cidrText} onChange={(e) => setCidrText(e.target.value)} placeholder="10.0.0.0/8" className="min-h-14 font-mono" spellCheck={false} />
        </Field>
        <InlineError error={mutation.error} />
      </form>
    </Dialog>
  )
}

function RevokeToken({ token, onClose }: { token: Token | null; onClose: () => void }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const mutation = useMutation({
    mutationFn: (id: string) => scope.client.revokeToken(scope.org.slug, id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queries.tokens(scope).queryKey })
      toast(`Revoked ${token?.name}`)
      onClose()
    },
  })
  const self = token?.id && scope.credential.kind === 'token' && scope.credential.token.startsWith(`gty_${token.id}_`)
  return (
    <ConfirmDialog
      open={token !== null}
      onOpenChange={(open) => {
        if (!open) {
          onClose()
          mutation.reset()
        }
      }}
      title={`Revoke ${token?.name ?? 'token'}?`}
      description={
        self
          ? 'This is the token you are signed in with. Revoking it signs you out everywhere it is used.'
          : 'Clients using it lose access immediately, including sessions it started. This cannot be undone.'
      }
      confirm="Revoke token"
      pending={mutation.isPending}
      error={mutation.error?.message}
      onConfirm={() => token && mutation.mutate(token.id)}
    />
  )
}
