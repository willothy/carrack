import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { ShieldCheckIcon } from 'lucide-react'
import { useId, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm'
import { CopyButton, Mono } from '@/components/copy'
import { InlineError, PageHeader, QueryFailure, SkeletonRows } from '@/components/states'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, type Role, type SsoConfig } from '@/lib/api'
import { useOrg, useTarget } from '@/lib/context'
import { queries } from '@/lib/queries'

export const Route = createFileRoute('/$org/sso')({
  head: () => ({ meta: [{ title: 'Single sign-on · Gantry' }] }),
  component: SsoPage,
})

const roles = [
  { value: 'member', label: 'Member' },
  { value: 'admin', label: 'Admin' },
]

function SsoPage() {
  const scope = useOrg()
  const sso = useQuery(queries.sso(scope))
  const notConfigured = sso.isError && sso.error instanceof ApiError && sso.error.status === 404 && !sso.error.missingEndpoint
  return (
    <>
      <PageHeader
        title="Single sign-on"
        description="Let people sign in with your OpenID Connect identity provider. Their role and teams come from the org and its IdP groups."
        actions={sso.data ? <Badge variant="success">Enabled</Badge> : notConfigured ? <Badge variant="secondary">Not configured</Badge> : null}
      />
      {sso.isPending ? (
        <SkeletonRows rows={3} columns={2} />
      ) : sso.isError && !notConfigured ? (
        <QueryFailure feature="Single sign-on" icon={<ShieldCheckIcon />} error={sso.error} retry={() => sso.refetch()} />
      ) : (
        <SsoForm key={sso.dataUpdatedAt} config={sso.data ?? null} />
      )}
    </>
  )
}

function SsoForm({ config }: { config: SsoConfig | null }) {
  const scope = useOrg()
  const { registryUrl } = useTarget()
  const queryClient = useQueryClient()
  const ids = { issuer: useId(), client: useId(), secret: useId(), scopes: useId(), groups: useId(), domains: useId(), role: useId() }
  const [issuer, setIssuer] = useState(config?.issuer ?? '')
  const [clientId, setClientId] = useState(config?.client_id ?? '')
  const [secret, setSecret] = useState('')
  const [scopes, setScopes] = useState((config?.scopes ?? ['openid', 'email', 'profile']).join(' '))
  const [groupsClaim, setGroupsClaim] = useState(config?.groups_claim ?? '')
  const [domains, setDomains] = useState((config?.allowed_domains ?? []).join(', '))
  const [role, setRole] = useState<Role>(config?.default_role ?? 'member')
  const [confirmDisable, setConfirmDisable] = useState(false)
  const redirectUri = config?.redirect_uri ?? `${registryUrl}/auth/callback`
  const scopeList = scopes.split(/\s+/).filter(Boolean)
  // The server keeps the stored secret only while the issuer and client are unchanged.
  const keepsSecret = config !== null && issuer.trim() === config.issuer && clientId.trim() === config.client_id
  const missingOpenid = !scopeList.includes('openid')
  const invalid = !issuer.trim() || !clientId.trim() || (!secret && !keepsSecret) || missingOpenid

  const save = useMutation({
    mutationFn: () =>
      scope.client.saveSso(scope.org.slug, {
        issuer: issuer.trim(),
        client_id: clientId.trim(),
        client_secret: secret || undefined,
        scopes: scopeList,
        groups_claim: groupsClaim.trim() || null,
        allowed_domains: domains.split(/[\s,]+/).filter(Boolean),
        default_role: role,
      }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queries.sso(scope).queryKey })
      toast.success(config ? 'Saved single sign-on' : 'Enabled single sign-on')
    },
  })
  const disable = useMutation({
    mutationFn: () => scope.client.deleteSso(scope.org.slug),
    onSuccess: async () => {
      setConfirmDisable(false)
      queryClient.removeQueries({ queryKey: queries.sso(scope).queryKey })
      await queryClient.invalidateQueries({ queryKey: queries.sso(scope).queryKey })
      toast.success('Disabled single sign-on')
    },
  })

  return (
    <div className="flex flex-col gap-6">
      <Card size="sm">
        <CardHeader>
          <CardTitle>Redirect URI</CardTitle>
          <CardDescription>Register this at your identity provider as an allowed redirect for the client below.</CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex items-center gap-1 rounded-lg border bg-muted/60 py-1 pr-1 pl-3">
            <Mono className="min-w-0 flex-1 truncate">{redirectUri}</Mono>
            <CopyButton value={redirectUri} label="Copy redirect URI" />
          </div>
        </CardContent>
      </Card>
      <form
        className="flex flex-col gap-5"
        onSubmit={(event) => {
          event.preventDefault()
          if (!invalid) save.mutate()
        }}
      >
        <div className="grid gap-5 md:grid-cols-2">
          <Field className="md:col-span-2">
            <FieldLabel htmlFor={ids.issuer}>Issuer URL</FieldLabel>
            <Input id={ids.issuer} type="url" required value={issuer} onChange={(e) => setIssuer(e.target.value)} placeholder="https://acme.okta.com" spellCheck={false} />
            <FieldDescription>Gantry reads its discovery document from /.well-known/openid-configuration when you save.</FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.client}>Client ID</FieldLabel>
            <Input id={ids.client} required value={clientId} onChange={(e) => setClientId(e.target.value)} className="font-mono" spellCheck={false} />
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.secret}>Client secret</FieldLabel>
            <Input id={ids.secret} type="password" required={!keepsSecret} value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="off" placeholder={keepsSecret ? 'Unchanged' : undefined} />
            <FieldDescription>
              {keepsSecret ? 'Stored encrypted and never shown. Leave it blank to keep it.' : 'Stored encrypted and never shown again.'}
            </FieldDescription>
          </Field>
          <Field data-invalid={missingOpenid || undefined}>
            <FieldLabel htmlFor={ids.scopes}>Scopes</FieldLabel>
            <Input id={ids.scopes} value={scopes} onChange={(e) => setScopes(e.target.value)} className="font-mono" spellCheck={false} aria-invalid={missingOpenid || undefined} />
            {missingOpenid ? <FieldError>Scopes must include openid.</FieldError> : <FieldDescription>Separated by spaces. Add your IdP's groups scope when you set a groups claim.</FieldDescription>}
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.groups}>Groups claim</FieldLabel>
            <Input id={ids.groups} value={groupsClaim} onChange={(e) => setGroupsClaim(e.target.value)} placeholder="groups" className="font-mono" spellCheck={false} />
            <FieldDescription>Optional. The ID token claim that lists the user's groups, for team sync.</FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.domains}>Allowed email domains</FieldLabel>
            <Input id={ids.domains} value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="acme.com" spellCheck={false} />
            <FieldDescription>Optional. Only verified emails in these domains can sign in.</FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.role}>Default role</FieldLabel>
            <Select items={roles} value={role} onValueChange={(value) => setRole(value as Role)}>
              <SelectTrigger id={ids.role} className="w-full bg-card">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {roles.map((r) => (
                  <SelectItem key={r.value} value={r.value}>
                    {r.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <FieldDescription>The role new members get on their first sign-in.</FieldDescription>
          </Field>
        </div>
        <InlineError error={save.error} />
        <div className="flex items-center gap-2 border-t pt-4">
          {config && (
            <ConfirmDialog
              trigger={<Button variant="destructive">Disable single sign-on</Button>}
              open={confirmDisable}
              onOpenChange={setConfirmDisable}
              title="Disable single sign-on?"
              description="People can no longer sign in with the identity provider. API tokens keep working."
              confirm="Disable"
              pending={disable.isPending}
              error={disable.error}
              onConfirm={() => disable.mutate()}
            />
          )}
          <Button type="submit" className="ml-auto" disabled={save.isPending || invalid}>
            {save.isPending && <Spinner />}
            {config ? 'Save changes' : 'Enable single sign-on'}
          </Button>
        </div>
      </form>
    </div>
  )
}
