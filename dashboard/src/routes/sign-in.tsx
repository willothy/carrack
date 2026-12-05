import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { ShieldCheckIcon } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { GantryMark } from '@/components/brand'
import { InlineError } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, createClient } from '@/lib/api'
import { useTarget } from '@/lib/context'
import { beginSignIn } from '@/lib/pkce'
import { addCredential, signInWithToken } from '@/lib/session'

type Search = { org?: string; reason?: 'expired' }

export const Route = createFileRoute('/sign-in')({
  validateSearch: (search: Record<string, unknown>): Search => ({
    org: typeof search.org === 'string' && search.org ? search.org : undefined,
    reason: search.reason === 'expired' ? search.reason : undefined,
  }),
  head: () => ({ meta: [{ title: 'Sign in · Gantry' }] }),
  component: SignIn,
})

function SignIn() {
  const search = Route.useSearch()
  const { registryUrl, mode, displayName } = useTarget()
  const cloud = mode !== 'self-hosted'
  return (
    <main className="grid min-h-dvh place-items-center p-6">
      <div className="flex w-full max-w-[380px] flex-col gap-6">
        <div className="flex flex-col items-center gap-3 text-center">
          <GantryMark size={32} />
          <div className="flex flex-col gap-1">
            <h1 className="font-heading text-lg font-semibold tracking-[-0.015em]">Sign in to {displayName ?? 'Gantry'}</h1>
            <p className="font-mono text-xs text-muted-foreground">{new URL(registryUrl).host}</p>
          </div>
        </div>
        {search.reason === 'expired' && (
          <p role="status" className="rounded-lg border bg-card px-3 py-2 text-center text-sm text-muted-foreground">
            Your session ended. Sign in again to continue.
          </p>
        )}
        <Card>
          <CardContent>{cloud ? <CloudMethods org={search.org ?? null} /> : search.org ? <Methods org={search.org} /> : <OrgStep />}</CardContent>
        </Card>
      </div>
    </main>
  )
}

/**
 * A cloud-mode server signs everyone in through Gantry Cloud, before any org is chosen; one session then works in
 * every org the person belongs to. API tokens still work, for automation and for servers without people.
 */
function CloudMethods({ org }: { org: string | null }) {
  const { apiUrl } = useTarget()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const tokenId = useId()
  const [redirecting, setRedirecting] = useState(false)
  const [useToken, setUseToken] = useState(false)
  const [token, setToken] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<unknown>(null)
  // A linked server registers with the cloud in the background after it starts; until then it cannot sign anyone in.
  const ready = useQuery({
    queryKey: ['cloud-sign-in', apiUrl],
    queryFn: () => createClient(apiUrl).cloudSignInEnabled(),
    retry: false,
    refetchInterval: (query) => (query.state.data?.enabled === false ? 3000 : false),
  })
  const connecting = ready.data?.enabled === false

  async function submit(event: FormEvent) {
    event.preventDefault()
    setPending(true)
    setError(null)
    try {
      const credential = await signInWithToken(apiUrl, token.trim())
      addCredential(apiUrl, credential)
      queryClient.clear()
      await (org && credential.actsIn.includes(org) ? navigate({ to: '/$org', params: { org } }) : navigate({ to: '/orgs' }))
    } catch (err) {
      setError(err instanceof ApiError && err.status === 401 ? new Error('That token is not valid, or it has expired or been revoked.') : err)
      setPending(false)
    }
  }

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
      <p className="text-center text-xs text-muted-foreground">GitHub, Google, email, or your company's single sign-on.</p>
      {useToken ? (
        <form className="flex flex-col gap-3 border-t pt-4" onSubmit={submit}>
          <Field data-invalid={error ? true : undefined}>
            <FieldLabel htmlFor={tokenId}>API token</FieldLabel>
            <Input
              id={tokenId}
              type="password"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              placeholder="gty_…"
              autoComplete="off"
              spellCheck={false}
              autoFocus
              aria-invalid={error ? true : undefined}
            />
            <FieldDescription>The token stays in this tab and is cleared when you close it.</FieldDescription>
          </Field>
          <InlineError error={error} />
          <Button type="submit" variant="outline" disabled={pending || !token.trim()}>
            {pending && <Spinner />}
            Sign in with token
          </Button>
        </form>
      ) : (
        <Button variant="ghost" size="sm" className="self-center text-muted-foreground" onClick={() => setUseToken(true)}>
          Use an API token instead
        </Button>
      )}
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
