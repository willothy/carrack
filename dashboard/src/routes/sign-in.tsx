import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { type FormEvent, useId, useState } from 'react'
import { GantryMark, ShieldIcon } from '../components/icons'
import { InlineError } from '../components/states'
import { Button, Field, Input } from '../components/ui'
import { ApiError, createClient } from '../lib/api'
import { useTarget } from '../lib/context'
import { beginSignIn } from '../lib/pkce'
import { addCredential, signInWithToken } from '../lib/session'

type Search = { org?: string; reason?: 'expired' | 'sso' }

export const Route = createFileRoute('/sign-in')({
  validateSearch: (search: Record<string, unknown>): Search => ({
    org: typeof search.org === 'string' && search.org ? search.org : undefined,
    reason: search.reason === 'expired' || search.reason === 'sso' ? search.reason : undefined,
  }),
  head: () => ({ meta: [{ title: 'Sign in · Gantry' }] }),
  component: SignIn,
})

const messages = {
  expired: 'Your session ended. Sign in again to continue.',
  sso: 'Single sign-on did not complete. Try again or use an API token.',
}

function SignIn() {
  const search = Route.useSearch()
  const { registryUrl } = useTarget()
  return (
    <main className="grid min-h-dvh place-items-center bg-bg p-6">
      <div className="flex w-full max-w-[360px] flex-col gap-6">
        <div className="flex flex-col items-center gap-3 text-center">
          <span className="text-fg">
            <GantryMark size={32} />
          </span>
          <div className="flex flex-col gap-1">
            <h1 className="text-lg font-semibold tracking-[-0.015em]">Sign in to Gantry</h1>
            <p className="font-mono text-xs text-muted">{new URL(registryUrl).host}</p>
          </div>
        </div>
        {search.reason && (
          <p role="status" className="rounded-md border border-line bg-panel px-3 py-2 text-center text-[13px] text-muted">
            {messages[search.reason]}
          </p>
        )}
        <div className="rounded-xl border border-line bg-panel p-5 shadow-[0_1px_2px_oklch(0_0_0/0.04)]">
          {search.org ? <Methods org={search.org} /> : <OrgStep />}
        </div>
      </div>
    </main>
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
      <Field label="Organization" htmlFor={id} hint="The org's short name, as in the registry URLs.">
        <Input id={id} value={org} onChange={(e) => setOrg(e.target.value)} placeholder="acme" autoFocus autoComplete="organization" spellCheck={false} />
      </Field>
      <Button type="submit" variant="primary" disabled={!org.trim()}>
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
      if (!credential.memberships.some((m) => m.org.slug === org)) {
        throw new Error(`This token does not belong to the ${org} org.`)
      }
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
      <div className="flex items-center justify-between rounded-md border border-line bg-sunken px-3 py-2">
        <div className="flex min-w-0 flex-col">
          <span className="text-xs text-muted">Organization</span>
          <span className="truncate text-[13px] font-medium">{org}</span>
        </div>
        <Button size="sm" variant="ghost" onClick={() => navigate({ to: '/sign-in', search: {} })}>
          Change
        </Button>
      </div>

      {sso.isPending ? (
        <div className="skeleton h-8" />
      ) : (
        ssoEnabled && (
          <>
            <Button
              variant="primary"
              pending={redirecting}
              onClick={async () => {
                setRedirecting(true)
                window.location.assign(await beginSignIn(apiUrl, org))
              }}
            >
              <ShieldIcon size={15} />
              Continue with single sign-on
            </Button>
            <div className="flex items-center gap-3 text-xs text-subtle">
              <span className="h-px flex-1 bg-line" />
              or
              <span className="h-px flex-1 bg-line" />
            </div>
          </>
        )
      )}

      <form className="flex flex-col gap-3" onSubmit={submit}>
        <Field label="Sign in with an API token" htmlFor={tokenId} hint="The token stays in this tab and is cleared when you close it.">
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
        </Field>
        <InlineError error={error} />
        <Button type="submit" variant={ssoEnabled ? 'secondary' : 'primary'} pending={pending} disabled={!token.trim()}>
          Sign in
        </Button>
      </form>
    </div>
  )
}
