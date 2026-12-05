import { useMutation } from '@tanstack/react-query'
import { createFileRoute, Link } from '@tanstack/react-router'
import { CheckIcon, ShieldCheckIcon } from 'lucide-react'
import { type FormEvent, type ReactNode, useId, useState } from 'react'
import { CarrackMark } from '@/components/brand'
import { CopyButton } from '@/components/copy'
import { InlineError } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { createClient } from '@/lib/api'
import { useTarget } from '@/lib/context'
import { slugify, slugPattern } from '@/lib/format'
import { beginSignIn } from '@/lib/pkce'
import { cn } from '@/lib/utils'

/**
 * Where the first-administrator claim waits for the first SSO sign-in (redeemed by `useAdminClaim`): keyed by the
 * server that issued it, so it is only ever sent back to that server.
 */
export const adminClaimKey = (apiUrl: string) => `carrack.admin-claim:${new URL(apiUrl).origin}`

/**
 * First-run setup of a self-hosted server, from the dashboard: the one-time setup token from the server's log, the
 * first organization, its single sign-on, and then the first sign-in, which makes that person an instance
 * administrator. The administrator token setup creates is for the CLI and automation; nobody signs in with it.
 */
export const Route = createFileRoute('/setup')({
  ssr: false,
  head: () => ({ meta: [{ title: 'Set up Carrack' }] }),
  component: Setup,
})

type Step = 'token' | 'org' | 'sso' | 'sign-in'
const steps: { id: Step; label: string }[] = [
  { id: 'token', label: 'Setup token' },
  { id: 'org', label: 'Organization' },
  { id: 'sso', label: 'Single sign-on' },
  { id: 'sign-in', label: 'Sign in' },
]

function Setup() {
  const target = useTarget()
  const [step, setStep] = useState<Step>('token')
  const [admin, setAdmin] = useState<string | null>(null)
  const [org, setOrg] = useState<string | null>(null)
  if (target.mode !== 'self-hosted') {
    return (
      <Frame>
        <p className="text-sm text-muted-foreground">Carrack Cloud servers are set up from the hosted dashboard’s Self-host area.</p>
      </Frame>
    )
  }
  const client = admin ? createClient(target.apiUrl, { token: admin }) : null
  return (
    <Frame>
      <ol className="flex items-center gap-2 text-xs" aria-label="Steps">
        {steps.map((s, i) => {
          const index = steps.findIndex((x) => x.id === step)
          const done = i < index
          return (
            <li key={s.id} className="flex items-center gap-2" aria-current={s.id === step ? 'step' : undefined}>
              <span
                className={cn(
                  'grid size-5 place-items-center rounded-full border text-[10px] font-semibold',
                  done && 'border-primary bg-primary text-primary-foreground',
                  s.id === step && 'border-primary text-primary-text',
                )}
              >
                {done ? <CheckIcon className="size-3" /> : i + 1}
              </span>
              <span className={cn('hidden sm:inline', s.id === step ? 'font-medium text-foreground' : 'text-muted-foreground')}>{s.label}</span>
              {i < steps.length - 1 && <span className="h-px w-4 bg-border" />}
            </li>
          )
        })}
      </ol>
      {step === 'token' && (
        <TokenStep
          onDone={(token) => {
            setAdmin(token)
            setStep('org')
          }}
        />
      )}
      {step === 'org' && client && (
        <OrgStep
          client={client}
          admin={admin!}
          onDone={(slug) => {
            setOrg(slug)
            setStep('sso')
          }}
        />
      )}
      {step === 'sso' && client && org && <SsoStep client={client} org={org} onDone={() => setStep('sign-in')} />}
      {step === 'sign-in' && org && <SignInStep org={org} />}
    </Frame>
  )
}

function Frame({ children }: { children: ReactNode }) {
  return (
    <main className="grid min-h-dvh place-items-center p-6">
      <div className="flex w-full max-w-lg flex-col gap-6">
        <header className="flex flex-col items-center gap-3 text-center">
          <CarrackMark size={28} />
          <div>
            <h1 className="text-lg font-semibold tracking-[-0.015em]">Set up Carrack</h1>
            <p className="mt-1 text-sm text-muted-foreground">Connect this server to your identity provider and become its first administrator.</p>
          </div>
        </header>
        {children}
      </div>
    </main>
  )
}

function TokenStep({ onDone }: { onDone: (admin: string) => void }) {
  const { apiUrl } = useTarget()
  const id = useId()
  const [token, setToken] = useState('')
  const redeem = useMutation({
    mutationFn: async () => {
      const response = await fetch(`${apiUrl}/setup`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ token: token.trim(), name: 'admin' }),
      })
      if (response.status === 401) throw new Error('That setup token is not valid. It works once, for an hour after the server logged it.')
      if (!response.ok) throw new Error(`The server answered ${response.status}.`)
      return (await response.json()) as { token: string; admin_claim?: string }
    },
    onSuccess: (created) => {
      if (created.admin_claim) sessionStorage.setItem(adminClaimKey(apiUrl), created.admin_claim)
      onDone(created.token)
    },
  })
  return (
    <Card>
      <CardHeader>
        <CardTitle>Setup token</CardTitle>
        <CardDescription>
          A new server logs a one-time setup token when it starts with an empty database. It looks like <span className="font-mono">gty_…</span> and works
          for an hour.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="flex flex-col gap-4"
          onSubmit={(event: FormEvent) => {
            event.preventDefault()
            if (token.trim()) redeem.mutate()
          }}
        >
          <Field>
            <FieldLabel htmlFor={id}>Setup token from the server log</FieldLabel>
            <Input id={id} type="password" value={token} onChange={(e) => setToken(e.target.value)} autoComplete="off" spellCheck={false} autoFocus />
          </Field>
          <InlineError error={redeem.error} />
          <Button type="submit" disabled={!token.trim() || redeem.isPending}>
            {redeem.isPending && <Spinner />}
            Continue
          </Button>
        </form>
      </CardContent>
    </Card>
  )
}

function OrgStep({ client, admin, onDone }: { client: ReturnType<typeof createClient>; admin: string; onDone: (slug: string) => void }) {
  const ids = { name: useId(), slug: useId() }
  const [name, setName] = useState('')
  const slug = slugify(name)
  const create = useMutation({
    mutationFn: () => client.createOrg({ slug, name: name.trim() }),
    onSuccess: () => onDone(slug),
  })
  return (
    <>
      <Card>
        <CardHeader>
          <CardTitle>Administrator token</CardTitle>
          <CardDescription>
            For the CLI and automation, with full access to this server. It is shown once; keep it in a password manager. People sign in through single
            sign-on instead.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="flex items-center gap-1 rounded-md border bg-muted/60 px-3 py-1.5">
            <code className="flex-1 font-mono text-[13px] break-all" data-testid="admin-token">
              {admin}
            </code>
            <CopyButton value={admin} label="Copy token" />
          </div>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>First organization</CardTitle>
          <CardDescription>Organizations own registries. You can add more later.</CardDescription>
        </CardHeader>
        <CardContent>
          <form
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault()
              if (name.trim() && slugPattern.test(slug)) create.mutate()
            }}
          >
            <Field>
              <FieldLabel htmlFor={ids.name}>Name</FieldLabel>
              <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Inc." autoComplete="organization" autoFocus />
              <FieldDescription>
                Short name: <span className="font-mono">{slug || 'acme'}</span>
              </FieldDescription>
            </Field>
            <InlineError error={create.error} />
            <Button type="submit" disabled={!name.trim() || !slugPattern.test(slug) || create.isPending}>
              {create.isPending && <Spinner />}
              Create organization
            </Button>
          </form>
        </CardContent>
      </Card>
    </>
  )
}

function SsoStep({ client, org, onDone }: { client: ReturnType<typeof createClient>; org: string; onDone: () => void }) {
  const { apiUrl } = useTarget()
  const ids = { issuer: useId(), client: useId(), secret: useId(), domains: useId() }
  const [issuer, setIssuer] = useState('')
  const [clientId, setClientId] = useState('')
  const [secret, setSecret] = useState('')
  const [domains, setDomains] = useState('')
  const callback = `${apiUrl}/auth/callback`
  const save = useMutation({
    mutationFn: () =>
      client.saveSso(org, {
        issuer: issuer.trim(),
        client_id: clientId.trim(),
        client_secret: secret,
        scopes: ['openid', 'email', 'profile'],
        groups_claim: null,
        allowed_domains: domains
          .split(/[\s,]+/)
          .map((d) => d.trim().replace(/^@/, '').toLowerCase())
          .filter(Boolean),
        default_role: 'member',
      }),
    onSuccess: onDone,
  })
  return (
    <Card>
      <CardHeader>
        <CardTitle>Single sign-on for {org}</CardTitle>
        <CardDescription>
          Register Carrack with your OpenID Connect identity provider (Okta, Entra ID, Google Workspace, Keycloak, …) using this redirect URI, then enter
          what it gives you. SAML is on the single sign-on page once you are in.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form
          className="flex flex-col gap-4"
          onSubmit={(event) => {
            event.preventDefault()
            save.mutate()
          }}
        >
          <Field>
            <FieldLabel>Redirect URI</FieldLabel>
            <div className="flex items-center gap-1 rounded-md border bg-muted/60 px-3 py-1.5">
              <code className="flex-1 font-mono text-[13px] break-all">{callback}</code>
              <CopyButton value={callback} label="Copy redirect URI" />
            </div>
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.issuer}>Issuer URL</FieldLabel>
            <Input id={ids.issuer} value={issuer} onChange={(e) => setIssuer(e.target.value)} placeholder="https://acme.okta.com" spellCheck={false} autoFocus />
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.client}>Client ID</FieldLabel>
            <Input id={ids.client} value={clientId} onChange={(e) => setClientId(e.target.value)} spellCheck={false} />
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.secret}>Client secret</FieldLabel>
            <Input id={ids.secret} type="password" value={secret} onChange={(e) => setSecret(e.target.value)} autoComplete="off" />
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.domains}>Allowed email domains</FieldLabel>
            <Input id={ids.domains} value={domains} onChange={(e) => setDomains(e.target.value)} placeholder="acme.com" spellCheck={false} />
            <FieldDescription>Optional. Only people with these email domains may sign in.</FieldDescription>
          </Field>
          <InlineError error={save.error} />
          <Button type="submit" disabled={!issuer.trim() || !clientId.trim() || !secret || save.isPending}>
            {save.isPending && <Spinner />}
            Connect
          </Button>
        </form>
      </CardContent>
    </Card>
  )
}

function SignInStep({ org }: { org: string }) {
  const { apiUrl } = useTarget()
  const [pending, setPending] = useState(false)
  return (
    <Card>
      <CardHeader>
        <CardTitle>Sign in</CardTitle>
        <CardDescription>
          Sign in through {org}’s single sign-on. You become this server’s first instance administrator and an administrator of {org}; you can grant the role
          to others from the instance pages.
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <Button
          disabled={pending}
          onClick={async () => {
            setPending(true)
            window.location.assign(await beginSignIn(apiUrl, org))
          }}
        >
          {pending ? <Spinner /> : <ShieldCheckIcon />}
          Continue with single sign-on
        </Button>
        <Link to="/sign-in" search={{ org }} className="text-center text-sm text-muted-foreground hover:text-foreground">
          Sign in later
        </Link>
      </CardContent>
    </Card>
  )
}
