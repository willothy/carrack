import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useLocation } from '@tanstack/react-router'
import { Building2Icon } from 'lucide-react'
import { useId, useMemo, useState } from 'react'
import { toast } from 'sonner'
import { Choice } from '@/components/choice'
import { CopyRow, EnforcementCard, SamlForm, ServiceProviderCard, VerifiedDomainsCard } from '@/components/sso'
import { InlineError, SkeletonRows } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { type CloudClient, type Company, type CompanyOidc, createCloudClient, useCloudToken } from '@/lib/cloud'
import { useOrg, useTarget } from '@/lib/context'
import { beginCloudConnect } from '@/lib/pkce'

/**
 * A company's single sign-on at Carrack Cloud, which signs everyone in to cloud-mode servers: its identity provider
 * (OIDC or SAML), the email domains it proves, and whether those domains must use it. The browser calls the cloud
 * with a cloud API token from the cloud's own code flow, as the Self-host area does.
 */
export function CompanySso() {
  const target = useTarget()
  if (!target.cloud) return null
  if (target.mode !== 'hosted') {
    return (
      <Section>
        <p className="text-sm text-muted-foreground">
          Companies connect their identity provider from the hosted dashboard at <span className="font-medium">{target.cloud.primaryHost}</span>.
        </p>
      </Section>
    )
  }
  return <Connected cloudUrl={target.cloud.url} />
}

function Section({ children, actions }: { children: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <section className="flex flex-col gap-4" aria-labelledby="company-sso">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex max-w-2xl flex-col gap-0.5">
          <h2 id="company-sso" className="text-sm font-medium">
            Company single sign-on
          </h2>
          <p className="text-sm text-muted-foreground">
            Carrack Cloud signs people in to this server. Connect your company's identity provider there and prove your email domains, and people at
            those domains sign in with it. You can then require it for Carrack Cloud as a whole, and for this org below.
          </p>
        </div>
        {actions}
      </div>
      {children}
    </section>
  )
}

function Connected({ cloudUrl }: { cloudUrl: string }) {
  const token = useCloudToken(cloudUrl)
  const href = useLocation({ select: (location) => location.href })
  const connect = useMutation({ mutationFn: async () => window.location.assign(await beginCloudConnect(cloudUrl, href)) })
  if (!token) {
    return (
      <Section>
        <Card size="sm">
          <CardContent className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-sm text-muted-foreground">Setting up company SSO needs your Carrack Cloud account.</p>
            <Button variant="outline" disabled={connect.isPending} onClick={() => connect.mutate()}>
              {connect.isPending && <Spinner />}
              Connect to Carrack Cloud
            </Button>
          </CardContent>
        </Card>
      </Section>
    )
  }
  return <Companies cloudUrl={cloudUrl} token={token.token} />
}

function Companies({ cloudUrl, token }: { cloudUrl: string; token: string }) {
  const client = useMemo(() => createCloudClient(cloudUrl, token), [cloudUrl, token])
  const queryKey = useMemo(() => ['cloud', cloudUrl, 'companies'], [cloudUrl])
  const companies = useQuery({ queryKey, queryFn: () => client.companies(), retry: false })
  const [selected, setSelected] = useState<string | null>(null)
  const list = companies.data ?? []
  const company = list.find((c) => c.id === selected) ?? list[0]
  const picker =
    list.length > 1 ? (
      <Select items={list.map((c) => ({ value: c.id, label: c.name }))} value={company?.id ?? null} onValueChange={(value) => setSelected(value as string)}>
        <SelectTrigger aria-label="Company" className="w-56 bg-card">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {list.map((c) => (
            <SelectItem key={c.id} value={c.id}>
              {c.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    ) : null
  return (
    <Section actions={picker}>
      {companies.isPending ? (
        <SkeletonRows rows={2} columns={2} />
      ) : companies.isError ? (
        <InlineError error={companies.error} />
      ) : company ? (
        <CompanyPanel key={company.id} company={company} client={client} cloudUrl={cloudUrl} queryKey={queryKey} />
      ) : (
        <CreateCompany client={client} queryKey={queryKey} />
      )}
    </Section>
  )
}

function CreateCompany({ client, queryKey }: { client: CloudClient; queryKey: string[] }) {
  const queryClient = useQueryClient()
  const id = useId()
  const [name, setName] = useState('')
  const create = useMutation({
    mutationFn: () => client.createCompany(name.trim()),
    onSuccess: (company) => {
      queryClient.setQueryData<Company[]>(queryKey, (list) => [...(list ?? []), company])
      toast.success(`Created ${company.name}`)
    },
  })
  return (
    <Card size="sm">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Building2Icon className="size-4 text-muted-foreground" />
          Add your company
        </CardTitle>
        <CardDescription>A company holds your identity provider connection and the email domains it signs in. You own it from your Carrack Cloud account.</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <form
          className="flex items-end gap-2"
          onSubmit={(event) => {
            event.preventDefault()
            if (name.trim()) create.mutate()
          }}
        >
          <Field className="flex-1">
            <FieldLabel htmlFor={id}>Company name</FieldLabel>
            <Input id={id} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme" />
          </Field>
          <Button type="submit" disabled={create.isPending || !name.trim()}>
            {create.isPending && <Spinner />}
            Add company
          </Button>
        </form>
        <InlineError error={create.error} />
      </CardContent>
    </Card>
  )
}

function CompanyPanel({ company, client, cloudUrl, queryKey }: { company: Company; client: CloudClient; cloudUrl: string; queryKey: string[] }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const update = (next: Company) => queryClient.setQueryData<Company[]>(queryKey, (list) => list?.map((c) => (c.id === next.id ? next : c)))
  const [protocol, setProtocol] = useState<'oidc' | 'saml'>(company.sso?.protocol ?? 'saml')
  const saml = company.sso?.protocol === 'saml' ? company.sso : null
  const domains = company.domains.map((d) => d.domain)
  const verified = company.domains.filter((d) => d.verified).map((d) => d.domain)
  const sp = `${cloudUrl.replace(/\/$/, '')}/login/saml/${encodeURIComponent(company.id)}`
  const saved = company.sso?.protocol ?? null
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="text-sm text-muted-foreground">
          {saved && saved !== protocol
            ? `Saving replaces ${company.name}'s ${saved === 'saml' ? 'SAML' : 'OpenID Connect'} connection.`
            : `How Carrack Cloud talks to ${company.name}'s identity provider.`}
        </p>
        <Choice
          label="Company protocol"
          value={protocol}
          onChange={setProtocol}
          options={[
            { value: 'oidc', label: 'OpenID Connect' },
            { value: 'saml', label: 'SAML 2.0' },
          ]}
        />
      </div>
      {protocol === 'saml' ? (
        <div className="flex flex-col gap-6">
          <ServiceProviderCard
            acsUrl={saml?.acs_url ?? `${sp}/acs`}
            entityId={saml?.sp_entity_id ?? `${sp}/metadata`}
            metadataUrl={saml?.sp_metadata_url ?? `${sp}/metadata`}
          />
          <SamlForm
            config={saml}
            orgOptions={false}
            onSave={async (fields) =>
              update(
                await client.saveCompanySso(company.id, {
                  protocol: 'saml',
                  metadata_url: fields.metadata_url,
                  metadata_xml: fields.metadata_xml,
                  email_attribute: fields.email_attribute,
                  name_attribute: fields.name_attribute,
                  idp_initiated: fields.idp_initiated,
                  domains,
                }),
              )
            }
            onTest={() => client.testCompanySso(company.id, `${window.location.origin}/${encodeURIComponent(scope.org.slug)}/sso`)}
          />
        </div>
      ) : (
        <CompanyOidcForm
          key={company.sso?.protocol}
          company={company}
          config={company.sso?.protocol === 'oidc' ? company.sso : null}
          redirectUri={`${cloudUrl.replace(/\/$/, '')}/login/sso/callback`}
          onSave={async (body) => update(await client.saveCompanySso(company.id, { protocol: 'oidc', ...body, domains }))}
        />
      )}
      <VerifiedDomainsCard
        domains={company.domains}
        error={null}
        description={`Prove ${company.name} controls an email domain by publishing a DNS TXT record. Only addresses at verified domains can sign in through ${company.name}'s identity provider, and enforcement applies to them.`}
        actions={{
          add: async (domain) => update(await client.addCompanyDomain(company.id, domain)),
          verify: async (domain) => update(await client.verifyCompanyDomain(company.id, domain)),
          remove: async (domain) => update(await client.removeCompanyDomain(company.id, domain)),
        }}
      />
      <EnforcementCard
        enforced={company.enforce_sso}
        domains={verified}
        blocker={!company.sso ? 'Set up single sign-on first.' : verified.length === 0 ? 'Verify a domain first.' : null}
        description={`When on, people whose email is at ${company.name}'s verified domains can sign in to Carrack Cloud only through ${company.name}'s identity provider. Email links, GitHub, and Google are refused for them, and their Carrack Cloud sessions and tokens from those sign-ins stop working at once. People at other domains are not affected. Every change is recorded in Carrack Cloud's audit log.`}
        confirmDescription={`People at ${verified.join(', ')} will have to sign in to Carrack Cloud through ${company.name}'s identity provider. You must have signed in that way yourself.`}
        onSet={async (enforced) => update(await client.setCompanyEnforcement(company.id, enforced))}
      />
    </div>
  )
}

function CompanyOidcForm({
  company,
  config,
  redirectUri,
  onSave,
}: {
  company: Company
  config: CompanyOidc | null
  redirectUri: string
  onSave: (body: { issuer: string; client_id: string; client_secret?: string }) => Promise<unknown>
}) {
  const ids = { issuer: useId(), client: useId(), secret: useId() }
  const [issuer, setIssuer] = useState(config?.issuer ?? '')
  const [clientId, setClientId] = useState(config?.client_id ?? '')
  const [secret, setSecret] = useState('')
  // Carrack Cloud keeps the stored secret only while the issuer and client are unchanged.
  const keepsSecret = config !== null && issuer.trim() === config.issuer && clientId.trim() === config.client_id
  const invalid = !issuer.trim() || !clientId.trim() || (!secret && !keepsSecret)
  const save = useMutation({
    mutationFn: () => onSave({ issuer: issuer.trim(), client_id: clientId.trim(), client_secret: secret || undefined }),
    onSuccess: () => {
      setSecret('')
      toast.success(config ? 'Saved single sign-on' : 'Enabled single sign-on')
    },
  })
  return (
    <form
      className="flex flex-col gap-5"
      onSubmit={(event) => {
        event.preventDefault()
        if (!invalid) save.mutate()
      }}
    >
      <Card size="sm">
        <CardHeader>
          <CardTitle>Client application</CardTitle>
          <CardDescription>Register Carrack Cloud as a web application at {company.name}'s identity provider with this redirect URI.</CardDescription>
        </CardHeader>
        <CardContent>
          <CopyRow label="Redirect URI" value={config?.redirect_uri ?? redirectUri} />
        </CardContent>
      </Card>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field className="sm:col-span-2">
          <FieldLabel htmlFor={ids.issuer}>Issuer URL</FieldLabel>
          <Input id={ids.issuer} type="url" required value={issuer} onChange={(e) => setIssuer(e.target.value)} placeholder="https://acme.okta.com" className="font-mono" spellCheck={false} />
        </Field>
        <Field>
          <FieldLabel htmlFor={ids.client}>Client ID</FieldLabel>
          <Input id={ids.client} required value={clientId} onChange={(e) => setClientId(e.target.value)} className="font-mono" spellCheck={false} />
        </Field>
        <Field>
          <FieldLabel htmlFor={ids.secret}>Client secret</FieldLabel>
          <Input id={ids.secret} type="password" required={!keepsSecret} value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="off" placeholder={keepsSecret ? 'Unchanged' : undefined} />
          <FieldDescription>{keepsSecret ? 'Stored encrypted and never shown. Leave it blank to keep it.' : 'Stored encrypted and never shown again.'}</FieldDescription>
        </Field>
      </div>
      <InlineError error={save.error} />
      <div className="flex items-center border-t pt-4">
        <Button type="submit" className="ml-auto" disabled={save.isPending || invalid}>
          {save.isPending && <Spinner />}
          {config ? 'Save changes' : 'Enable single sign-on'}
        </Button>
      </div>
    </form>
  )
}
