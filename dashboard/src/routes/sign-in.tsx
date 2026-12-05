import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { MailIcon, ShieldCheckIcon } from 'lucide-react'
import { type FormEvent, type ReactNode, useEffect, useId, useState } from 'react'
import { GantryMark, GitHubMark } from '@/components/brand'
import { InlineError } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, createClient } from '@/lib/api'
import { createCloudClient, type SignInMethod, signInOptions, useCloudToken } from '@/lib/cloud'
import { useTarget } from '@/lib/context'
import { beginCloudConnect, beginSignIn } from '@/lib/pkce'
import { addCredential, signInWithToken } from '@/lib/session'

type Search = { org?: string; reason?: 'expired'; step?: 'server' }

export const Route = createFileRoute('/sign-in')({
  validateSearch: (search: Record<string, unknown>): Search => ({
    org: typeof search.org === 'string' && search.org ? search.org : undefined,
    reason: search.reason === 'expired' ? search.reason : undefined,
    step: search.step === 'server' ? search.step : undefined,
  }),
  head: () => ({ meta: [{ title: 'Sign in · Gantry' }] }),
  component: SignIn,
})

function SignIn() {
  const search = Route.useSearch()
  const { registryUrl, mode, displayName } = useTarget()
  const org = search.org ?? null
  return (
    <main className="grid min-h-dvh place-items-center p-6">
      <div className="flex w-full max-w-[380px] flex-col gap-6">
        <div className="flex flex-col items-center gap-3 text-center">
          <GantryMark size={32} />
          <div className="flex flex-col gap-1">
            <h1 className="font-heading text-lg font-semibold tracking-[-0.015em]">
              {mode === 'hosted' ? 'Sign in or create your account' : `Sign in to ${displayName ?? 'Gantry'}`}
            </h1>
            <p className="font-mono text-xs text-muted-foreground">{new URL(registryUrl).host}</p>
          </div>
        </div>
        {search.reason === 'expired' && (
          <p role="status" className="rounded-lg border bg-card px-3 py-2 text-center text-sm text-muted-foreground">
            Your session ended. Sign in again to continue.
          </p>
        )}
        <Card>
          <CardContent>
            {mode === 'hosted' ? (
              search.step === 'server' ? (
                <ServerStep org={org} />
              ) : (
                <HostedMethods org={org} />
              )
            ) : mode === 'linked' ? (
              <LinkedSignIn org={org} />
            ) : search.org ? (
              <Methods org={search.org} />
            ) : (
              <OrgStep />
            )}
          </CardContent>
        </Card>
      </div>
    </main>
  )
}

const methodLabels: Record<SignInMethod, { label: string; icon: ReactNode }> = {
  github: { label: 'Continue with GitHub', icon: <GitHubMark /> },
  google: { label: 'Continue with Google', icon: null },
  email: { label: 'Continue with email', icon: <MailIcon /> },
  sso: { label: 'Sign in with SSO', icon: <ShieldCheckIcon /> },
}

/**
 * The hosted dashboard signs people in at Gantry Cloud first, with the methods the cloud has configured, so signing
 * in needs only the cloud; the registry is reached afterwards (ServerStep). Signing in for the first time creates
 * the account, as far as the cloud's sign-up allowlist allows.
 */
function HostedMethods({ org }: { org: string | null }) {
  const { cloud } = useTarget()
  const cloudUrl = cloud?.url ?? ''
  const [redirecting, setRedirecting] = useState<SignInMethod | null>(null)
  const options = useQuery({ queryKey: ['cloud-sign-in-options', cloudUrl], queryFn: () => signInOptions(cloudUrl), staleTime: 60_000 })

  if (options.isPending) {
    return (
      <div role="status" aria-label="Loading" className="flex flex-col gap-3">
        <Skeleton className="h-10" />
        <Skeleton className="h-10" />
      </div>
    )
  }
  if (options.isError) {
    return (
      <div className="flex flex-col gap-3">
        <InlineError error={new Error('Gantry Cloud could not be reached. Try again in a moment.')} />
        <Button variant="outline" onClick={() => options.refetch()}>
          Try again
        </Button>
      </div>
    )
  }
  const returnTo = `/sign-in?step=server${org ? `&org=${encodeURIComponent(org)}` : ''}`
  return (
    <div className="flex flex-col gap-3">
      {options.data.methods.map((method, index) => (
        <Button
          key={method}
          size="lg"
          variant={index === 0 ? 'default' : 'outline'}
          disabled={redirecting !== null}
          onClick={async () => {
            setRedirecting(method)
            window.location.assign(await beginCloudConnect(cloudUrl, returnTo, method))
          }}
        >
          {redirecting === method ? <Spinner /> : methodLabels[method].icon}
          {methodLabels[method].label}
        </Button>
      ))}
      <p className="text-center text-xs text-muted-foreground">
        New to Gantry? Signing in creates your account.
        {options.data.sign_ups === 'allowlist' && ' During early access, only people on the list can create one.'}
      </p>
    </div>
  )
}

/**
 * Back from Gantry Cloud: the person is signed in there. Signing in to the registry now passes through the cloud
 * without a stop, since the cloud session exists; while the registry cannot be reached, this says so and retries.
 */
function ServerStep({ org }: { org: string | null }) {
  const { apiUrl, registryUrl, cloud } = useTarget()
  const cloudUrl = cloud?.url ?? ''
  const cloudToken = useCloudToken(cloudUrl)
  const me = useQuery({
    queryKey: ['cloud-me', cloudUrl, cloudToken?.token],
    queryFn: () => createCloudClient(cloudUrl, cloudToken?.token ?? '').me(),
    enabled: Boolean(cloudToken),
    retry: false,
  })
  const ready = useQuery({
    queryKey: ['cloud-sign-in', apiUrl],
    queryFn: () => createClient(apiUrl).cloudSignInEnabled(),
    enabled: Boolean(cloudToken),
    retry: false,
    refetchInterval: (query) => (query.state.data?.enabled === true ? false : 5000),
  })
  const enabled = Boolean(cloudToken) && ready.data?.enabled === true

  useEffect(() => {
    if (!enabled) return
    let cancelled = false
    beginSignIn(apiUrl, org).then((url) => {
      if (!cancelled) window.location.assign(url)
    })
    return () => {
      cancelled = true
    }
  }, [apiUrl, enabled, org])

  if (!cloudToken) return <HostedMethods org={org} />
  const host = new URL(registryUrl).host
  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-muted-foreground">
        Signed in to Gantry Cloud{me.data ? (
          <>
            {' '}
            as <span className="font-medium text-foreground">{me.data.user.email}</span>
          </>
        ) : null}
        .
      </p>
      {ready.isPending || enabled ? (
        <p role="status" className="flex items-center gap-2 text-sm text-muted-foreground">
          <Spinner className="shrink-0" />
          Opening {host}…
        </p>
      ) : (
        <>
          <p role="status" className="flex items-start gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm text-muted-foreground">
            <Spinner className="mt-0.5 shrink-0" />
            {host} can't be reached right now. You'll continue as soon as it answers.
          </p>
          <Button variant="outline" onClick={() => ready.refetch()}>
            Try again
          </Button>
        </>
      )}
    </div>
  )
}

/**
 * A linked self-hosted server signs everyone in through Gantry Cloud with its own client, before any org is chosen;
 * one session then works in every org the person belongs to.
 */
function LinkedSignIn({ org }: { org: string | null }) {
  const { apiUrl } = useTarget()
  const [redirecting, setRedirecting] = useState(false)
  // A linked server registers with the cloud in the background after it starts; until then it cannot sign anyone in.
  const ready = useQuery({
    queryKey: ['cloud-sign-in', apiUrl],
    queryFn: () => createClient(apiUrl).cloudSignInEnabled(),
    retry: false,
    refetchInterval: (query) => (query.state.data?.enabled === false ? 3000 : false),
  })
  const connecting = ready.data?.enabled === false

  return (
    <div className="flex flex-col gap-4">
      {connecting && (
        <p role="status" className="flex items-start gap-2 rounded-lg border bg-muted/50 px-3 py-2 text-sm text-muted-foreground">
          <Spinner className="mt-0.5 shrink-0" />
          This server is still connecting to Gantry Cloud. Sign-in opens as soon as it has registered.
        </p>
      )}
      <Button
        size="lg"
        disabled={redirecting || connecting || ready.isPending}
        onClick={async () => {
          setRedirecting(true)
          window.location.assign(await beginSignIn(apiUrl, org))
        }}
      >
        {redirecting ? <Spinner /> : <GantryMark size={16} />}
        Sign in with Gantry Cloud
      </Button>
    </div>
  )
}

function OrgStep() {
  const navigate = useNavigate()
  const id = useId()
  const [org, setOrg] = useState('')
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(event) => {
        event.preventDefault()
        const slug = org.trim().toLowerCase()
        if (slug) navigate({ to: '/sign-in', search: { org: slug } })
      }}
    >
      <Field>
        <FieldLabel htmlFor={id}>Organization</FieldLabel>
        <Input id={id} value={org} onChange={(e) => setOrg(e.target.value)} placeholder="acme" autoFocus autoComplete="organization" spellCheck={false} />
        <FieldDescription>The org's short name, as in the registry URLs.</FieldDescription>
      </Field>
      <Button type="submit" disabled={!org.trim()}>
        Continue
      </Button>
    </form>
  )
}

/**
 * Self-hosted orgs sign in with their own single sign-on, or with an API token: instance administration (garbage
 * collection, key rotation) needs an instance administrator token, which no SSO session carries.
 */
function Methods({ org }: { org: string }) {
  const { apiUrl } = useTarget()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const tokenId = useId()
  const [token, setToken] = useState('')
  const [pending, setPending] = useState(false)
  const [redirecting, setRedirecting] = useState(false)
  const [error, setError] = useState<unknown>(null)

  const sso = useQuery({
    queryKey: ['sso-enabled', apiUrl, org],
    queryFn: () => createClient(apiUrl).ssoEnabled(org),
    retry: false,
    staleTime: 60_000,
  })
  const ssoEnabled = sso.data?.enabled === true

  async function submit(event: FormEvent) {
    event.preventDefault()
    setPending(true)
    setError(null)
    try {
      const credential = await signInWithToken(apiUrl, token.trim())
      if (!credential.actsIn.includes(org)) throw new Error(`This token does not belong to the ${org} org.`)
      addCredential(apiUrl, credential)
      queryClient.clear()
      await navigate({ to: '/$org', params: { org } })
    } catch (err) {
      setError(err instanceof ApiError && err.status === 401 ? new Error('That token is not valid, or it has expired or been revoked.') : err)
      setPending(false)
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between rounded-lg border bg-muted/50 py-2 pr-2 pl-3">
        <div className="flex min-w-0 flex-col">
          <span className="text-xs text-muted-foreground">Organization</span>
          <span className="truncate text-sm font-medium">{org}</span>
        </div>
        <Button size="sm" variant="ghost" onClick={() => navigate({ to: '/sign-in', search: {} })}>
          Change
        </Button>
      </div>

      {sso.isPending ? (
        <Skeleton className="h-8" />
      ) : (
        ssoEnabled && (
          <>
            <Button
              disabled={redirecting}
              onClick={async () => {
                setRedirecting(true)
                window.location.assign(await beginSignIn(apiUrl, org))
              }}
            >
              {redirecting ? <Spinner /> : <ShieldCheckIcon />}
              Continue with single sign-on
            </Button>
            <div className="flex items-center gap-3 text-xs text-muted-foreground">
              <span className="h-px flex-1 bg-border" />
              or
              <span className="h-px flex-1 bg-border" />
            </div>
          </>
        )
      )}

      <form className="flex flex-col gap-3" onSubmit={submit}>
        <Field data-invalid={error ? true : undefined}>
          <FieldLabel htmlFor={tokenId}>Sign in with an API token</FieldLabel>
          <Input
            id={tokenId}
            type="password"
            value={token}
            onChange={(e) => setToken(e.target.value)}
            placeholder="gty_…"
            autoComplete="off"
            spellCheck={false}
            autoFocus={!ssoEnabled}
            aria-invalid={error ? true : undefined}
          />
          <FieldDescription>The token stays in this tab and is cleared when you close it.</FieldDescription>
        </Field>
        <InlineError error={error} />
        <Button type="submit" variant={ssoEnabled ? 'outline' : 'default'} disabled={pending || !token.trim()}>
          {pending && <Spinner />}
          Sign in
        </Button>
      </form>
    </div>
  )
}
