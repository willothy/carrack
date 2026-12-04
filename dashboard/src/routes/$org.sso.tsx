import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { useId, useState } from 'react'
import { ConfirmDialog } from '../components/dialog'
import { ShieldIcon } from '../components/icons'
import { InlineError, PageHeader, SkeletonRows } from '../components/states'
import { toast } from '../components/toast'
import { Badge, Button, CopyButton, Field, Input, Mono, Panel, Select } from '../components/ui'
import { QueryFailure } from '../components/unavailable'
import { ApiError, type Role, type SsoConfig } from '../lib/api'
import { useOrg, useTarget } from '../lib/context'
import { queries } from '../lib/queries'

export const Route = createFileRoute('/$org/sso')({
  head: () => ({ meta: [{ title: 'Single sign-on · Gantry' }] }),
  component: SsoPage,
})

function SsoPage() {
  const scope = useOrg()
  const sso = useQuery(queries.sso(scope))
  const notConfigured = sso.isError && sso.error instanceof ApiError && sso.error.status === 404 && !sso.error.missingEndpoint
  return (
    <>
      <PageHeader
        title="Single sign-on"
        description="Let people sign in with your OpenID Connect identity provider. Their role and teams come from the org and its IdP groups."
        actions={sso.data ? <Badge tone="success">Enabled</Badge> : notConfigured ? <Badge>Not configured</Badge> : null}
      />
      {sso.isPending ? (
        <SkeletonRows rows={3} columns={2} />
      ) : sso.isError && !notConfigured ? (
        <QueryFailure feature="Single sign-on" icon={<ShieldIcon size={18} />} error={sso.error} retry={() => sso.refetch()} />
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
  const [groupsClaim, setGroupsClaim] = useState(config?.groups_claim ?? 'groups')
  const [domains, setDomains] = useState((config?.allowed_domains ?? []).join(', '))
  const [role, setRole] = useState<Role>(config?.default_role ?? 'member')
  const [confirmDisable, setConfirmDisable] = useState(false)
  const redirectUri = config?.redirect_uri ?? `${registryUrl}/auth/callback`
  const invalidate = () => queryClient.invalidateQueries({ queryKey: queries.sso(scope).queryKey })

  const save = useMutation({
    mutationFn: () =>
      scope.client.saveSso(scope.org.slug, {
        issuer: issuer.trim(),
        client_id: clientId.trim(),
        client_secret: secret,
        scopes: scopes.split(/\s+/).filter(Boolean),
        groups_claim: groupsClaim.trim() || null,
        allowed_domains: domains.split(/[\s,]+/).filter(Boolean),
        default_role: role,
      }),
    onSuccess: async () => {
      await invalidate()
      toast(config ? 'Saved single sign-on' : 'Enabled single sign-on')
    },
  })
  const disable = useMutation({
    mutationFn: () => scope.client.deleteSso(scope.org.slug),
    onSuccess: async () => {
      setConfirmDisable(false)
      queryClient.removeQueries({ queryKey: queries.sso(scope).queryKey })
      await invalidate()
      toast('Disabled single sign-on')
    },
  })

  return (
    <div className="flex flex-col gap-6">
      <Panel className="flex flex-col gap-2 px-4 py-3">
        <span className="text-[13px] font-medium">Redirect URI</span>
        <p className="text-xs text-muted">Register this at your identity provider as an allowed redirect for the client below.</p>
        <div className="flex items-center gap-1 rounded-md border border-line bg-sunken py-1 pr-1 pl-3">
          <Mono className="min-w-0 flex-1 truncate">{redirectUri}</Mono>
          <CopyButton value={redirectUri} label="Copy redirect URI" />
        </div>
      </Panel>
      <form
        className="flex flex-col gap-5"
        onSubmit={(event) => {
          event.preventDefault()
          save.mutate()
        }}
      >
        <div className="grid gap-4 md:grid-cols-2">
          <Field label="Issuer URL" htmlFor={ids.issuer} hint="Gantry reads its discovery document from /.well-known/openid-configuration." className="md:col-span-2">
            <Input id={ids.issuer} type="url" required value={issuer} onChange={(e) => setIssuer(e.target.value)} placeholder="https://acme.okta.com" spellCheck={false} />
          </Field>
          <Field label="Client ID" htmlFor={ids.client}>
            <Input id={ids.client} required value={clientId} onChange={(e) => setClientId(e.target.value)} className="font-mono" spellCheck={false} />
          </Field>
          <Field label="Client secret" htmlFor={ids.secret} hint={config ? 'Stored encrypted and never shown. Enter it again to save changes.' : 'Stored encrypted and never shown again.'}>
            <Input id={ids.secret} type="password" required value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="off" />
          </Field>
          <Field label="Scopes" htmlFor={ids.scopes} hint="Separated by spaces.">
            <Input id={ids.scopes} value={scopes} onChange={(e) => setScopes(e.target.value)} className="font-mono" spellCheck={false} />
          </Field>
          <Field label="Groups claim" htmlFor={ids.groups} hint="The ID token claim that lists the user's groups, for team sync.">
            <Input id={ids.groups} value={groupsClaim} onChange={(e) => setGroupsClaim(e.target.value)} className="font-mono" spellCheck={false} />
          </Field>
          <Field label="Allowed email domains" htmlFor={ids.domains} hint="Optional. Only these domains can sign in; empty allows any the IdP accepts.">
            <Input id={ids.domains} value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="acme.com" spellCheck={false} />
          </Field>
          <Field label="Default role" htmlFor={ids.role} hint="The role new members get on their first sign-in.">
            <Select id={ids.role} value={role} onChange={(e) => setRole(e.target.value as Role)}>
              <option value="member">Member</option>
              <option value="admin">Admin</option>
            </Select>
          </Field>
        </div>
        <InlineError error={save.error} />
        <div className="flex items-center gap-2 border-t border-line pt-4">
          {config && (
            <Button variant="ghost" className="text-danger" onClick={() => setConfirmDisable(true)}>
              Disable single sign-on
            </Button>
          )}
          <Button variant="primary" type="submit" className="ml-auto" pending={save.isPending}>
            {config ? 'Save changes' : 'Enable single sign-on'}
          </Button>
        </div>
      </form>
      <ConfirmDialog
        open={confirmDisable}
        onOpenChange={setConfirmDisable}
        title="Disable single sign-on?"
        description="People can no longer sign in with the identity provider. API tokens keep working."
        confirm="Disable"
        pending={disable.isPending}
        error={disable.error?.message}
        onConfirm={() => disable.mutate()}
      />
    </div>
  )
}
