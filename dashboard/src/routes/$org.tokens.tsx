import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { KeyRoundIcon, PlusIcon, TriangleAlertIcon } from 'lucide-react'
import { useId, useState } from 'react'
import { toast } from 'sonner'
import { Choice } from '@/components/choice'
import { ConfirmDialog } from '@/components/confirm'
import { CopyButton } from '@/components/copy'
import { emptyGrant, GrantsEditor, grantsError, GrantSummary } from '@/components/grants'
import { EmptyState, ErrorState, InlineError, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import type { Grant, Token } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { formatDate } from '@/lib/format'
import { queries } from '@/lib/queries'

export const Route = createFileRoute('/$org/tokens')({
  validateSearch: (search: Record<string, unknown>): { create?: string } => ({
    create: typeof search.create === 'string' ? search.create : undefined,
  }),
  head: () => ({ meta: [{ title: 'Tokens · Carrack' }] }),
  component: Tokens,
})

function status(token: Token): { label: string; variant: 'success' | 'secondary' | 'destructive' } {
  if (token.revoked_at) return { label: 'Revoked', variant: 'secondary' }
  if (token.expires_at && Date.parse(token.expires_at) <= Date.now()) return { label: 'Expired', variant: 'destructive' }
  return { label: 'Active', variant: 'success' }
}

function Tokens() {
  const scope = useOrg()
  const tokens = useQuery(queries.tokens(scope))
  const members = useQuery({ ...queries.members(scope), retry: false })
  const [showInactive, setShowInactive] = useState(false)
  const me = useQuery({ queryKey: ['me', scope.credential.token], queryFn: () => scope.client.me(), enabled: scope.credential.kind === 'user', staleTime: 60_000 })
  const myId = me.data && 'user' in me.data ? me.data.user?.id : undefined
  const emails = new Map((members.data ?? []).map((m) => [m.user.id, m.user.email]))
  const active = tokens.data?.filter((t) => status(t).label === 'Active') ?? []
  const list = showInactive ? (tokens.data ?? []) : active
  const inactive = (tokens.data?.length ?? 0) - active.length

  return (
    <>
      <PageHeader title="Tokens" description="API tokens for CI, clients, and automation. Each one carries its own grants." actions={<CreateToken />} />
      {tokens.isPending ? (
        <SkeletonRows columns={5} />
      ) : tokens.isError ? (
        <ErrorState error={tokens.error} retry={() => tokens.refetch()} />
      ) : tokens.data.length === 0 ? (
        <EmptyState icon={<KeyRoundIcon />} title="No tokens yet">
          Create a token for each client or pipeline, scoped to the registries it needs.
        </EmptyState>
      ) : (
        <div className="flex flex-col gap-3">
          {inactive > 0 && (
            <Label className="self-end font-normal text-muted-foreground">
              <Checkbox checked={showInactive} onCheckedChange={setShowInactive} />
              Show {inactive} revoked or expired
            </Label>
          )}
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Access</TableHead>
                <TableHead>Expires</TableHead>
                <TableHead>Last used</TableHead>
                <TableHead>Status</TableHead>
                <TableHead>
                  <span className="sr-only">Actions</span>
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((token) => {
                const s = status(token)
                return (
                  <TableRow key={token.id} className={s.label === 'Active' ? undefined : 'text-muted-foreground'}>
                    <TableCell className="py-2.5">
                      <div className="flex flex-col gap-0.5">
                        <span className="flex items-center gap-1.5 font-medium">
                          {token.name}
                          {token.kind === 'exchange' && <Badge variant="outline">Trusted publishing</Badge>}
                          {token.needs_sso_authorization && !token.revoked_at && <Badge variant="warning">Needs SSO authorization</Badge>}
                        </span>
                        {token.description && <span className="max-w-64 truncate text-xs text-muted-foreground">{token.description}</span>}
                        {token.user_id && <span className="text-xs text-muted-foreground">Bound to {emails.get(token.user_id) ?? 'a user'}</span>}
                        {token.allowed_cidrs.length > 0 && <span className="font-mono text-[11.5px] text-muted-foreground">from {token.allowed_cidrs.join(', ')}</span>}
                      </div>
                    </TableCell>
                    <TableCell className="py-2.5">{token.instance_admin ? <Badge variant="info">Instance admin</Badge> : <GrantSummary grants={token.grants} />}</TableCell>
                    <TableCell className="text-muted-foreground">{token.expires_at ? formatDate(token.expires_at) : 'Never'}</TableCell>
                    <TableCell className="text-muted-foreground">
                      <RelativeTime iso={token.last_used_at} fallback="Never" />
                    </TableCell>
                    <TableCell>
                      <Badge variant={s.variant}>{s.label}</Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      {!token.revoked_at && (
                        <div className="flex items-center justify-end gap-1">
                          {token.needs_sso_authorization && myId !== undefined && token.user_id === myId && <AuthorizeToken token={token} />}
                          <RevokeToken token={token} />
                        </div>
                      )}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}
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

/** Opens itself when the page is reached from a registry's setup tab (`?create=<registry>`). */
function CreateToken() {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const search = Route.useSearch()
  const navigate = useNavigate({ from: Route.fullPath })
  const registries = useQuery(queries.registries(scope))
  const ids = { name: useId(), description: useId(), date: useId(), cidrs: useId(), secret: useId() }
  const initialGrants = (): Grant[] => (search.create ? [{ registries: search.create, packages: '*', actions: ['read', 'write'] }] : [emptyGrant()])
  const [open, setOpen] = useState(search.create !== undefined)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [grants, setGrants] = useState<Grant[]>(initialGrants)
  const [expiry, setExpiry] = useState<Expiry>('90')
  const [date, setDate] = useState('')
  const [cidrText, setCidrText] = useState('')
  const [owner, setOwner] = useState<'user' | 'org'>('user')
  const [submitted, setSubmitted] = useState(false)
  // Only a signed-in person chooses who owns the token; API tokens create org tokens.
  const choosesOwner = scope.credential.kind === 'user' && scope.isAdmin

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
        user_bound: choosesOwner ? owner === 'user' : undefined,
      }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: queries.tokens(scope).queryKey }),
  })

  function onOpenChange(next: boolean) {
    setOpen(next)
    if (next) return
    if (search.create !== undefined) navigate({ search: {}, replace: true })
    setName('')
    setDescription('')
    setGrants([emptyGrant()])
    setExpiry('90')
    setDate('')
    setCidrText('')
    setSubmitted(false)
    mutation.reset()
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger render={<Button />}>
        <PlusIcon />
        New token
      </DialogTrigger>
      {mutation.data ? (
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>Token {mutation.data.token.name} created</DialogTitle>
          </DialogHeader>
          <p className="flex items-start gap-2 rounded-lg border border-warning/30 bg-warning-soft px-3 py-2">
            <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warning" />
            Copy the secret now. Carrack stores only its hash, so it cannot be shown again.
          </p>
          <div className="flex items-center gap-1 rounded-lg border border-input bg-muted/60 py-1 pr-1 pl-3">
            <label htmlFor={ids.secret} className="sr-only">
              Token secret
            </label>
            <input
              id={ids.secret}
              readOnly
              value={mutation.data.secret}
              onFocus={(e) => e.target.select()}
              className="min-w-0 flex-1 bg-transparent font-mono text-[13px] outline-none"
              data-testid="token-secret"
            />
            <CopyButton value={mutation.data.secret} label="Copy secret" />
          </div>
          <DialogFooter>
            <Button onClick={() => onOpenChange(false)}>Done</Button>
          </DialogFooter>
        </DialogContent>
      ) : (
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>New token</DialogTitle>
            <DialogDescription>Grant only what this client needs. You can revoke the token at any time.</DialogDescription>
          </DialogHeader>
          <form
            id="create-token"
            className="flex max-h-[65dvh] flex-col gap-5 overflow-y-auto px-0.5"
            onSubmit={(event) => {
              event.preventDefault()
              setSubmitted(true)
              if (!invalidForm) mutation.mutate()
            }}
          >
            <div className="grid gap-4 sm:grid-cols-2">
              <Field data-invalid={(submitted && !name.trim()) || undefined}>
                <FieldLabel htmlFor={ids.name}>Name</FieldLabel>
                <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="github-actions" autoFocus spellCheck={false} />
                {submitted && !name.trim() && <FieldError>Name the token after the client that uses it.</FieldError>}
              </Field>
              <Field>
                <FieldLabel htmlFor={ids.description}>Description</FieldLabel>
                <Input id={ids.description} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Optional" />
              </Field>
            </div>
            {choosesOwner && (
              <Field>
                <FieldLabel>Owner</FieldLabel>
                <Choice
                  label="Owner"
                  value={owner}
                  onChange={setOwner}
                  options={[
                    { value: 'user', label: 'You' },
                    { value: 'org', label: 'The org' },
                  ]}
                />
                <FieldDescription>
                  {owner === 'user'
                    ? 'It never exceeds your own access, and stops working if you lose it.'
                    : 'It keeps working when people leave, so use it for shared automation.'}
                </FieldDescription>
              </Field>
            )}
            <FieldSet>
              <FieldLegend variant="label">Grants</FieldLegend>
              <GrantsEditor value={grants} onChange={setGrants} registries={registries.data?.map((r) => r.slug)} />
              {submitted && grantProblem && <FieldError>{grantProblem}</FieldError>}
            </FieldSet>
            <Field data-invalid={(submitted && !!dateProblem) || undefined}>
              <FieldLabel>Expiration</FieldLabel>
              <div className="flex flex-wrap items-center gap-2">
                <Choice label="Expiration" value={expiry} onChange={setExpiry} options={[...expiries]} />
                {expiry === 'custom' && <Input aria-label="Expiration date" type="date" value={date} onChange={(e) => setDate(e.target.value)} className="w-40" />}
              </div>
              {submitted && dateProblem ? (
                <FieldError>{dateProblem}</FieldError>
              ) : (
                <FieldDescription>{expiresAt ? `Expires ${formatDate(expiresAt)}.` : 'The token works until it is revoked.'}</FieldDescription>
              )}
            </Field>
            <Field data-invalid={invalid.length > 0 || undefined}>
              <FieldLabel htmlFor={ids.cidrs}>Allowed IP ranges</FieldLabel>
              <Textarea id={ids.cidrs} value={cidrText} onChange={(e) => setCidrText(e.target.value)} placeholder="10.0.0.0/8" className="min-h-14 font-mono" spellCheck={false} />
              {invalid.length > 0 ? (
                <FieldError>Not a CIDR range: {invalid.join(', ')}</FieldError>
              ) : (
                <FieldDescription>Optional. CIDR ranges, separated by commas or new lines. Leave empty to allow any address.</FieldDescription>
              )}
            </Field>
            <InlineError error={mutation.error} />
          </form>
          <DialogFooter>
            <Button variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" form="create-token" disabled={mutation.isPending}>
              {mutation.isPending && <Spinner />}
              Create token
            </Button>
          </DialogFooter>
        </DialogContent>
      )}
    </Dialog>
  )
}

/** Re-authorizes the caller's own token through the SSO session they are signed in with. */
function AuthorizeToken({ token }: { token: Token }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const mutation = useMutation({
    mutationFn: () => scope.client.authorizeTokenSso(scope.org.slug, token.id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queries.tokens(scope).queryKey })
      toast.success(`Authorized ${token.name} for single sign-on`)
    },
    onError: (error) => toast.error(error instanceof Error ? error.message : 'Could not authorize the token'),
  })
  return (
    <Button size="sm" variant="outline" disabled={mutation.isPending} onClick={() => mutation.mutate()}>
      {mutation.isPending && <Spinner />}
      Authorize
    </Button>
  )
}

function RevokeToken({ token }: { token: Token }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const mutation = useMutation({
    mutationFn: () => scope.client.revokeToken(scope.org.slug, token.id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queries.tokens(scope).queryKey })
      toast.success(`Revoked ${token.name}`)
      setOpen(false)
    },
  })
  const self = scope.credential.kind === 'token' && scope.credential.token.startsWith(`gty_${token.id}_`)
  return (
    <ConfirmDialog
      trigger={
        <Button size="sm" variant="ghost">
          Revoke
        </Button>
      }
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) mutation.reset()
      }}
      title={`Revoke ${token.name}?`}
      description={
        self
          ? 'This is the token you are signed in with. Revoking it signs you out everywhere it is used.'
          : 'Clients using it lose access immediately, including sessions it started. This cannot be undone.'
      }
      confirm="Revoke token"
      pending={mutation.isPending}
      error={mutation.error}
      onConfirm={() => mutation.mutate()}
    />
  )
}
