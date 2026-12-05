import { useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { useEffect, useRef, useState } from 'react'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { createClient, signInErrors } from '@/lib/api'
import { useTarget } from '@/lib/context'
import { takePendingSignIn } from '@/lib/pkce'
import { addCredential, identify } from '@/lib/session'
import { Centered } from './__root'

type Search = { code?: string; state?: string; error?: string; error_description?: string; idp_initiated?: string; org?: string }

export const Route = createFileRoute('/sso/callback')({
  ssr: false,
  validateSearch: (search: Record<string, unknown>): Search => {
    const pick = (key: string) => (typeof search[key] === 'string' ? (search[key] as string) : undefined)
    return {
      code: pick('code'),
      state: pick('state'),
      error: pick('error'),
      error_description: pick('error_description'),
      idp_initiated: pick('idp_initiated'),
      org: pick('org'),
    }
  },
  component: Callback,
})

function Callback() {
  const search = Route.useSearch()
  const { apiUrl, mode } = useTarget()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [error, setError] = useState<{ message: string; detail?: string; org?: string | null } | null>(null)
  // An IdP-initiated sign-in waits for the person to confirm who it signs in, and where.
  const [confirm, setConfirm] = useState<{ code: string; org: string; email: string; orgName: string } | null>(null)
  const [redeeming, setRedeeming] = useState(false)
  const started = useRef(false)

  const redeemIdpInitiated = (code: string, org: string) => {
    setRedeeming(true)
    createClient(apiUrl)
      .exchangeCode({ code })
      .then(({ token, expires_at }) => identify(createClient(apiUrl, { token }), token, expires_at, mode !== 'self-hosted'))
      .then((credential) => {
        addCredential(apiUrl, credential)
        queryClient.clear()
        return navigate({ to: '/$org', params: { org }, replace: true })
      })
      .catch((err: unknown) => setError({ message: err instanceof Error ? err.message : 'Sign-in failed.', org }))
  }

  useEffect(() => {
    if (started.current) return
    started.current = true
    // A sign-in started at the identity provider (SAML, when the org allows it) has no pending sign-in or PKCE.
    if (search.idp_initiated === 'true' && search.org) {
      const org = search.org
      if (search.error) return setError({ message: signInErrors[search.error] ?? 'Single sign-on failed.', detail: search.error_description, org })
      if (!search.code) return setError({ message: 'The server did not return a sign-in code.', org })
      // Nobody here started this sign-in, so a link could carry someone else's code: ask before redeeming it.
      const code = search.code
      createClient(apiUrl)
        .inspectCode(code)
        .then(({ user, org: target }) => {
          if (target?.slug !== org) throw new Error('This sign-in is for a different organization.')
          setConfirm({ code, org, email: user.email, orgName: target.name || target.slug })
        })
        .catch((err: unknown) => setError({ message: err instanceof Error ? err.message : 'Sign-in failed.', org }))
      return
    }
    const pending = takePendingSignIn(search.state)
    if (search.error) {
      return setError({ message: signInErrors[search.error] ?? 'Single sign-on failed.', detail: search.error_description, org: pending?.org })
    }
    if (!pending || pending.apiUrl !== apiUrl) return setError({ message: 'This sign-in link is stale or was started in another tab.' })
    if (!search.code) return setError({ message: 'The server did not return a sign-in code.', org: pending.org })
    createClient(apiUrl)
      .exchangeCode({ code: search.code, code_verifier: pending.verifier })
      .then(({ token, expires_at }) => identify(createClient(apiUrl, { token }), token, expires_at, mode !== 'self-hosted'))
      .then((credential) => {
        addCredential(apiUrl, credential)
        queryClient.clear()
        // A Carrack Cloud sign-in started without an org lands on the org picker.
        if (!pending.org) return navigate({ to: '/orgs', replace: true })
        return navigate({ to: '/$org', params: { org: pending.org }, replace: true })
      })
      .catch((err: unknown) => setError({ message: err instanceof Error ? err.message : 'Sign-in failed.', org: pending.org }))
  }, [apiUrl, mode, navigate, queryClient, search])

  if (error) {
    return (
      <Centered title={mode === 'self-hosted' ? 'Single sign-on did not complete' : 'Sign-in did not complete'}>
        <p className="text-sm text-muted-foreground">{error.message}</p>
        {error.detail && <p className="font-mono text-xs text-muted-foreground">{error.detail}</p>}
        <Link to="/sign-in" search={{ org: error.org ?? undefined }} className="text-sm font-medium text-primary-text hover:underline">
          Back to sign in
        </Link>
      </Centered>
    )
  }
  if (confirm) {
    return (
      <Centered title={`Continue as ${confirm.email}?`}>
        <p className="text-sm text-muted-foreground">
          Your identity provider is signing you in to <span className="font-medium text-foreground">{confirm.orgName}</span> as{' '}
          <span className="font-medium text-foreground">{confirm.email}</span>. Continue only if you started this from your identity provider and this
          is you.
        </p>
        <div className="flex gap-2">
          <Button variant="outline" onClick={() => navigate({ to: '/sign-in', search: { org: confirm.org }, replace: true })}>
            Cancel
          </Button>
          <Button disabled={redeeming} onClick={() => redeemIdpInitiated(confirm.code, confirm.org)}>
            {redeeming && <Spinner />}
            Continue to {confirm.orgName}
          </Button>
        </div>
      </Centered>
    )
  }
  return (
    <Centered title="Signing you in">
      <Spinner className="text-muted-foreground" />
    </Centered>
  )
}
