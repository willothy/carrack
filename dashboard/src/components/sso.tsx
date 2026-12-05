import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { CheckCircle2Icon, FileUpIcon, GlobeIcon, LockIcon, Trash2Icon, XCircleIcon } from 'lucide-react'
import { useId, useState } from 'react'
import { toast } from 'sonner'
import { Choice } from '@/components/choice'
import { ConfirmDialog } from '@/components/confirm'
import { CopyButton, Mono } from '@/components/copy'
import { InlineError, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import type { Role, SamlConfig, VerifiedDomain } from '@/lib/api'
import { useOrg, useTarget } from '@/lib/context'
import { queries } from '@/lib/queries'

const roles = [
  { value: 'member', label: 'Member' },
  { value: 'admin', label: 'Admin' },
]

/** A value to paste into the identity provider, with a copy button. */
export function CopyRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex flex-col gap-1">
      <span className="text-xs font-medium text-muted-foreground">{label}</span>
      <div className="flex items-center gap-1 rounded-lg border bg-muted/60 py-1 pr-1 pl-3">
        <Mono className="min-w-0 flex-1 truncate" title={value}>
          {value}
        </Mono>
        <CopyButton value={value} label={`Copy ${label.toLowerCase()}`} />
      </div>
    </div>
  )
}

/** What to configure at the IdP: the service provider's entity ID, ACS URL, and metadata URL. */
export function ServiceProviderCard({ acsUrl, entityId, metadataUrl }: { acsUrl: string; entityId: string; metadataUrl: string }) {
  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle>Service provider</CardTitle>
        <CardDescription>
          Create a SAML application at your identity provider with these values, or import Carrack's metadata from its URL. Responses must be signed;
          Carrack does not sign its requests.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <CopyRow label="ACS URL" value={acsUrl} />
        <CopyRow label="Entity ID" value={entityId} />
        <CopyRow label="SP metadata URL" value={metadataUrl} />
      </CardContent>
    </Card>
  )
}

/** The org's service provider values. */
export function OrgServiceProviderCard() {
  const scope = useOrg()
  const { apiUrl } = useTarget()
  const base = `${apiUrl.replace(/\/$/, '')}/auth/${encodeURIComponent(scope.org.slug)}/saml`
  return <ServiceProviderCard acsUrl={`${base}/acs`} entityId={`${base}/metadata`} metadataUrl={`${base}/metadata`} />
}

function attribute(value: string): string | null {
  return value.trim() || null
}

/** What the SAML form saves. Org connections use every field; company connections at Carrack Cloud the shared ones. */
export type SamlFields = {
  metadata_url?: string
  metadata_xml?: string
  email_attribute: string | null
  name_attribute: string | null
  groups_attribute: string | null
  allowed_domains: string[]
  default_role: Role
  idp_initiated: boolean
}

export type SamlFormConfig = Pick<
  SamlConfig,
  'idp_entity_id' | 'sso_url' | 'metadata_url' | 'certificates' | 'email_attribute' | 'name_attribute' | 'idp_initiated'
> &
  Partial<Pick<SamlConfig, 'groups_attribute' | 'allowed_domains' | 'default_role'>>

/** The org's SAML connection. */
export function OrgSamlForm({ config, onDisable }: { config: SamlConfig | null; onDisable?: React.ReactNode }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  return (
    <SamlForm
      config={config}
      onDisable={onDisable}
      onSave={async (fields) => {
        await scope.client.saveSso(scope.org.slug, {
          protocol: 'saml',
          ...fields,
          idp_initiated_redirect_uri: fields.idp_initiated ? `${window.location.origin}/sso/callback` : null,
        })
        await queryClient.invalidateQueries({ queryKey: queries.sso(scope).queryKey })
        await queryClient.invalidateQueries({ queryKey: queries.ssoEnforcement(scope).queryKey })
      }}
      onTest={() => scope.client.testSso(scope.org.slug, `${window.location.origin}/${encodeURIComponent(scope.org.slug)}/sso`)}
    />
  )
}

/**
 * A SAML connection: the IdP's metadata, attribute mapping, and options. `orgOptions` adds the fields only org
 * connections have: groups, allowed domains, and the default role.
 */
export function SamlForm({
  config,
  onDisable,
  onSave,
  onTest,
  orgOptions = true,
}: {
  config: SamlFormConfig | null
  onDisable?: React.ReactNode
  onSave: (fields: SamlFields) => Promise<unknown>
  onTest: () => Promise<{ url: string }>
  orgOptions?: boolean
}) {
  const ids = {
    url: useId(),
    xml: useId(),
    email: useId(),
    name: useId(),
    groups: useId(),
    domains: useId(),
    role: useId(),
    idpInitiated: useId(),
  }
  const [source, setSource] = useState<'url' | 'xml'>(config && !config.metadata_url ? 'xml' : 'url')
  const [metadataUrl, setMetadataUrl] = useState(config?.metadata_url ?? '')
  const [metadataXml, setMetadataXml] = useState('')
  const [email, setEmail] = useState(config?.email_attribute ?? '')
  const [name, setName] = useState(config?.name_attribute ?? '')
  const [groups, setGroups] = useState(config?.groups_attribute ?? '')
  const [domains, setDomains] = useState((config?.allowed_domains ?? []).join(', '))
  const [role, setRole] = useState<Role>(config?.default_role ?? 'member')
  const [idpInitiated, setIdpInitiated] = useState(config?.idp_initiated ?? false)
  const metadataGiven = source === 'url' ? metadataUrl.trim() !== '' : metadataXml.trim() !== ''
  // A saved connection keeps its IdP when no new metadata is given; a URL is fetched again on every save.
  const invalid = !metadataGiven && !config

  const save = useMutation({
    mutationFn: () =>
      onSave({
        ...(source === 'url' && metadataUrl.trim() ? { metadata_url: metadataUrl.trim() } : {}),
        ...(source === 'xml' && metadataXml.trim() ? { metadata_xml: metadataXml } : {}),
        email_attribute: attribute(email),
        name_attribute: attribute(name),
        groups_attribute: attribute(groups),
        allowed_domains: domains.split(/[\s,]+/).filter(Boolean),
        default_role: role,
        idp_initiated: idpInitiated,
      }),
    onSuccess: () => {
      setMetadataXml('')
      toast.success(config ? 'Saved single sign-on' : 'Enabled single sign-on')
    },
  })
  const test = useMutation({
    mutationFn: onTest,
    onSuccess: ({ url }) => window.location.assign(url),
  })

  return (
    <form
      className="flex flex-col gap-5"
      onSubmit={(event) => {
        event.preventDefault()
        if (!invalid) save.mutate()
      }}
    >
      {config && (
        <div className="grid gap-3 rounded-lg border bg-card p-4 text-sm">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <span className="font-medium">Identity provider</span>
            <Mono className="text-muted-foreground">{config.idp_entity_id}</Mono>
          </div>
          <div className="flex flex-col gap-1">
            <span className="text-xs text-muted-foreground">Sign-in URL</span>
            <Mono className="truncate">{config.sso_url}</Mono>
          </div>
          <div className="flex flex-col gap-1.5">
            <span className="text-xs text-muted-foreground">Signing certificates ({config.certificates.length})</span>
            <ul className="flex flex-col gap-1">
              {config.certificates.map((cert) => (
                <li key={cert.sha256} className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
                  <Mono className="text-xs" title={cert.sha256}>
                    SHA-256 {cert.sha256.slice(0, 23)}…
                  </Mono>
                  <span className="text-xs text-muted-foreground">
                    {cert.subject}
                    {cert.not_after && (
                      <>
                        {' · expires '}
                        <RelativeTime iso={cert.not_after} />
                      </>
                    )}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}
      <Field>
        <div className="flex items-center justify-between gap-3">
          <FieldLabel htmlFor={source === 'url' ? ids.url : ids.xml}>IdP metadata</FieldLabel>
          <Choice
            label="How to provide the IdP metadata"
            value={source}
            onChange={setSource}
            options={[
              { value: 'url', label: <><GlobeIcon /> URL</> },
              { value: 'xml', label: <><FileUpIcon /> Upload</> },
            ]}
          />
        </div>
        {source === 'url' ? (
          <>
            <Input
              id={ids.url}
              type="url"
              value={metadataUrl}
              onChange={(e) => setMetadataUrl(e.target.value)}
              placeholder="https://idp.example.com/saml/metadata"
              className="font-mono"
              spellCheck={false}
            />
            <FieldDescription>Fetched on every save, which picks up a rolled-over signing certificate.</FieldDescription>
          </>
        ) : (
          <>
            <Input
              type="file"
              accept=".xml,application/xml,text/xml,application/samlmetadata+xml"
              aria-label="Metadata file"
              onChange={async (e) => {
                const file = e.target.files?.[0]
                if (file) setMetadataXml(await file.text())
              }}
            />
            <Textarea
              id={ids.xml}
              value={metadataXml}
              onChange={(e) => setMetadataXml(e.target.value)}
              placeholder={config ? 'Leave empty to keep the current metadata' : '<md:EntityDescriptor …>'}
              className="min-h-24 font-mono text-xs"
              spellCheck={false}
            />
            <FieldDescription>Every signing certificate listed is trusted, so a key rollover keeps working.</FieldDescription>
          </>
        )}
      </Field>
      <div className={orgOptions ? 'grid gap-4 sm:grid-cols-3' : 'grid gap-4 sm:grid-cols-2'}>
        <Field>
          <FieldLabel htmlFor={ids.email}>Email attribute</FieldLabel>
          <Input id={ids.email} value={email} onChange={(e) => setEmail(e.target.value)} placeholder="email" className="font-mono" spellCheck={false} />
          <FieldDescription>Blank tries common names, then the NameID.</FieldDescription>
        </Field>
        <Field>
          <FieldLabel htmlFor={ids.name}>Name attribute</FieldLabel>
          <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="displayName" className="font-mono" spellCheck={false} />
        </Field>
        {orgOptions && (
          <Field>
            <FieldLabel htmlFor={ids.groups}>Groups attribute</FieldLabel>
            <Input id={ids.groups} value={groups} onChange={(e) => setGroups(e.target.value)} placeholder="groups" className="font-mono" spellCheck={false} />
            <FieldDescription>Optional, for teams that follow IdP groups.</FieldDescription>
          </Field>
        )}
      </div>
      {orgOptions && (
      <div className="grid gap-4 sm:grid-cols-2">
        <Field>
          <FieldLabel htmlFor={ids.domains}>Allowed email domains</FieldLabel>
          <Input id={ids.domains} value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="acme.com" spellCheck={false} />
          <FieldDescription>Optional. Only emails in these domains can sign in.</FieldDescription>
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
      )}
      <Field orientation="horizontal" className="items-start gap-3">
        <Checkbox id={ids.idpInitiated} checked={idpInitiated} onCheckedChange={setIdpInitiated} className="mt-0.5" />
        <div className="flex flex-col gap-0.5">
          <FieldLabel htmlFor={ids.idpInitiated}>Allow IdP-initiated sign-in</FieldLabel>
          <FieldDescription>
            Accept sign-ins started from the identity provider's app launcher. They cannot be tied to a sign-in started here, so someone could sign
            a person in to their own account; leave this off unless people need the launcher.
          </FieldDescription>
        </div>
      </Field>
      <InlineError error={save.error ?? test.error} />
      <div className="flex flex-wrap items-center gap-2 border-t pt-4">
        {onDisable}
        <div className="ml-auto flex items-center gap-2">
          {config && (
            <Button type="button" variant="outline" disabled={test.isPending} onClick={() => test.mutate()}>
              {test.isPending && <Spinner />}
              Test connection
            </Button>
          )}
          <Button type="submit" disabled={save.isPending || invalid}>
            {save.isPending && <Spinner />}
            {config ? 'Save changes' : 'Enable single sign-on'}
          </Button>
        </div>
      </div>
    </form>
  )
}

export type TestResult =
  | { ok: true; email: string; name: string; nameId: string; groups: string[] }
  | { ok: false; error: string }

/** The outcome of a test sign-in, as the server reported it in the URL. */
export function TestResultCard({ result, onDismiss }: { result: TestResult; onDismiss: () => void }) {
  return (
    <Card size="sm" role="status" className={result.ok ? 'border-success/40' : 'border-destructive/40'}>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          {result.ok ? <CheckCircle2Icon className="size-4 text-success" /> : <XCircleIcon className="size-4 text-destructive" />}
          {result.ok ? 'Test sign-in succeeded' : 'Test sign-in failed'}
        </CardTitle>
        <CardDescription>
          {result.ok ? 'Carrack verified the response. This is what people will be signed in as; nobody was signed in.' : result.error}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {result.ok && (
          <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1.5 text-sm">
            <dt className="text-muted-foreground">Email</dt>
            <dd>
              <Mono>{result.email}</Mono>
            </dd>
            <dt className="text-muted-foreground">Name</dt>
            <dd>{result.name || '—'}</dd>
            <dt className="text-muted-foreground">NameID</dt>
            <dd>
              <Mono>{result.nameId}</Mono>
            </dd>
            <dt className="text-muted-foreground">Groups</dt>
            <dd className="flex flex-wrap gap-1">
              {result.groups.length ? result.groups.map((g) => <Badge key={g} variant="secondary">{g}</Badge>) : '—'}
            </dd>
          </dl>
        )}
        <Button variant="ghost" size="sm" className="self-start" onClick={onDismiss}>
          Dismiss
        </Button>
      </CardContent>
    </Card>
  )
}

/** A domain to verify, as the server or Carrack Cloud reports it. */
export type DomainRecord = Pick<VerifiedDomain, 'domain' | 'verified' | 'txt_record'>

/** What a domains card does: add, verify (check the TXT record), and remove. */
export type DomainActions = {
  add: (domain: string) => Promise<unknown>
  verify: (domain: string) => Promise<unknown>
  remove: (domain: string) => Promise<unknown>
}

function DomainRow({ domain, actions }: { domain: DomainRecord; actions: DomainActions }) {
  const [confirm, setConfirm] = useState(false)
  const verify = useMutation({
    mutationFn: () => actions.verify(domain.domain),
    onSuccess: () => toast.success(`Verified ${domain.domain}`),
  })
  const remove = useMutation({
    mutationFn: () => actions.remove(domain.domain),
    onSuccess: () => setConfirm(false),
  })
  return (
    <li className="flex flex-col gap-3 border-b px-4 py-3 last:border-b-0">
      <div className="flex items-center gap-2">
        <Mono className="font-medium">{domain.domain}</Mono>
        {domain.verified ? <Badge variant="success">Verified</Badge> : <Badge variant="secondary">Pending</Badge>}
        <div className="ml-auto flex items-center gap-1">
          {!domain.verified && (
            <Button size="sm" variant="outline" disabled={verify.isPending} onClick={() => verify.mutate()}>
              {verify.isPending && <Spinner />}
              Verify
            </Button>
          )}
          <ConfirmDialog
            trigger={
              <Button size="icon-sm" variant="ghost" aria-label={`Remove ${domain.domain}`} className="text-muted-foreground">
                <Trash2Icon />
              </Button>
            }
            open={confirm}
            onOpenChange={setConfirm}
            title={`Remove ${domain.domain}?`}
            description="SSO enforcement stops applying to people at this domain."
            confirm="Remove"
            pending={remove.isPending}
            error={remove.error}
            onConfirm={() => remove.mutate()}
          />
        </div>
      </div>
      {!domain.verified && (
        <div className="grid gap-2 sm:grid-cols-2">
          <CopyRow label="TXT record name" value={domain.txt_record.name} />
          <CopyRow label="TXT record value" value={domain.txt_record.value} />
        </div>
      )}
      <InlineError error={verify.error} />
    </li>
  )
}

/** Email domains proven with a DNS TXT record, which enforcement applies to. */
export function VerifiedDomainsCard({
  domains,
  error,
  actions,
  description,
}: {
  /** `undefined` while loading. */
  domains: DomainRecord[] | undefined
  error: unknown
  actions: DomainActions
  description: React.ReactNode
}) {
  const id = useId()
  const [domain, setDomain] = useState('')
  const add = useMutation({
    mutationFn: () => actions.add(domain.trim()),
    onSuccess: () => setDomain(''),
  })
  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle>Verified domains</CardTitle>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {domains === undefined && !error ? (
          <SkeletonRows rows={1} columns={2} />
        ) : domains && domains.length > 0 ? (
          <ul className="overflow-hidden rounded-lg border bg-card">
            {domains.map((d) => (
              <DomainRow key={d.domain} domain={d} actions={actions} />
            ))}
          </ul>
        ) : (
          <InlineError error={error} />
        )}
        <form
          className="flex items-end gap-2"
          onSubmit={(event) => {
            event.preventDefault()
            if (domain.trim()) add.mutate()
          }}
        >
          <Field className="flex-1">
            <FieldLabel htmlFor={id}>Add a domain</FieldLabel>
            <Input id={id} value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="acme.com" spellCheck={false} />
          </Field>
          <Button type="submit" variant="outline" disabled={add.isPending || !domain.trim()}>
            {add.isPending && <Spinner />}
            Add domain
          </Button>
        </form>
        <InlineError error={add.error} />
      </CardContent>
    </Card>
  )
}

/** The org's verified domains. */
export function OrgVerifiedDomainsCard() {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const domains = useQuery(queries.ssoDomains(scope))
  const refresh = () =>
    Promise.all([
      queryClient.invalidateQueries({ queryKey: queries.ssoDomains(scope).queryKey }),
      queryClient.invalidateQueries({ queryKey: queries.ssoEnforcement(scope).queryKey }),
    ])
  return (
    <VerifiedDomainsCard
      domains={domains.data?.domains}
      error={domains.error}
      description="Prove your organization controls an email domain by publishing a DNS TXT record. SSO enforcement applies to people at verified domains."
      actions={{
        add: async (domain) => {
          await scope.client.addSsoDomain(scope.org.slug, domain)
          await refresh()
        },
        verify: async (domain) => {
          await scope.client.verifySsoDomain(scope.org.slug, domain)
          await refresh()
        },
        remove: async (domain) => {
          await scope.client.deleteSsoDomain(scope.org.slug, domain)
          await refresh()
        },
      }}
    />
  )
}

/** The enforcement switch, with what it does (`description`) and what it still needs (`blocker`). */
export function EnforcementCard({
  enforced,
  domains,
  blocker,
  updatedAt,
  updatedBy,
  description,
  confirmDescription,
  error,
  onSet,
}: {
  /** `undefined` while loading. */
  enforced: boolean | undefined
  domains: string[]
  blocker: string | null
  updatedAt?: string | null
  updatedBy?: string | null
  description: React.ReactNode
  confirmDescription: string
  error?: unknown
  onSet: (enforced: boolean) => Promise<unknown>
}) {
  const [confirm, setConfirm] = useState(false)
  const set = useMutation({
    mutationFn: onSet,
    onSuccess: (_, on) => {
      setConfirm(false)
      toast.success(on ? 'SSO is now required' : 'SSO is no longer required')
    },
  })
  const loaded = enforced !== undefined
  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <LockIcon className="size-4 text-muted-foreground" />
          Require single sign-on
          {loaded && (enforced ? <Badge variant="success">On</Badge> : <Badge variant="secondary">Off</Badge>)}
        </CardTitle>
        <CardDescription>{description}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {domains.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 text-sm text-muted-foreground">
            Applies to
            {domains.map((d) => (
              <Badge key={d} variant="outline">
                {d}
              </Badge>
            ))}
          </div>
        )}
        {updatedAt && (
          <p className="text-xs text-muted-foreground">
            Last changed <RelativeTime iso={updatedAt} />
            {updatedBy ? ` by ${updatedBy}` : ''}
          </p>
        )}
        <InlineError error={error ?? (enforced ? set.error : null)} />
        <div className="flex items-center gap-3">
          {enforced ? (
            <Button variant="outline" disabled={set.isPending} onClick={() => set.mutate(false)}>
              {set.isPending && <Spinner />}
              Stop requiring SSO
            </Button>
          ) : (
            <ConfirmDialog
              trigger={<Button disabled={!loaded || blocker !== null}>Require SSO</Button>}
              open={confirm}
              onOpenChange={setConfirm}
              title="Require single sign-on?"
              description={confirmDescription}
              confirm="Require SSO"
              pending={set.isPending}
              error={set.error}
              onConfirm={() => set.mutate(true)}
            />
          )}
          {blocker && <span className="text-sm text-muted-foreground">{blocker}</span>}
        </div>
      </CardContent>
    </Card>
  )
}

/** The org's enforcement. */
export function OrgEnforcementCard() {
  const scope = useOrg()
  const cloud = useTarget().mode !== 'self-hosted'
  const queryClient = useQueryClient()
  const enforcement = useQuery(queries.ssoEnforcement(scope))
  const data = enforcement.data
  const how = cloud ? "their company's single sign-on at Carrack Cloud" : "this organization's single sign-on"
  const blocker = !data ? null : data.domains.length === 0 ? 'Verify a domain first.' : data.provider === null ? 'Set up single sign-on first.' : null
  return (
    <EnforcementCard
      enforced={data?.enforced}
      domains={data?.domains ?? []}
      blocker={blocker}
      updatedAt={data?.updated_at}
      updatedBy={data?.updated_by}
      error={enforcement.error}
      description={
        <>
          When on, people whose email is at a verified domain can reach {scope.org.slug} only through {how}. Their sessions from any other sign-in
          {cloud ? ' (an email link, GitHub, or Google)' : ''} stop working here at once and they are asked to sign in again. Their personal API
          tokens stop too until they authorize them on the Tokens page while signed in through SSO; tokens owned by the org and trusted publishing
          keep working. They sign in through your company's single sign-on, so your identity provider's MFA applies to
          them instead of their own Carrack two-factor authentication: your company controls those mailboxes. People at other domains are not
          affected. Every change is recorded in the audit log.
        </>
      }
      confirmDescription={`People at ${data?.domains.join(', ')} will be signed out of ${scope.org.slug} unless they signed in through ${how}. You must have signed in that way yourself.`}
      onSet={async (enforced) => {
        const result = await scope.client.setSsoEnforcement(scope.org.slug, enforced)
        queryClient.setQueryData(queries.ssoEnforcement(scope).queryKey, result)
      }}
    />
  )
}
