import { useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { useEffect, useRef, useState } from 'react'
import { Spinner } from '../components/ui'
import { createClient } from '../lib/api'
import { useTarget } from '../lib/context'
import { takePendingSignIn } from '../lib/pkce'
import { addCredential, identify } from '../lib/session'
import { Centered } from './__root'

type Search = { code?: string; state?: string; error?: string; error_description?: string }

export const Route = createFileRoute('/sso/callback')({
  ssr: false,
  validateSearch: (search: Record<string, unknown>): Search => {
    const pick = (key: string) => (typeof search[key] === 'string' ? (search[key] as string) : undefined)
    return { code: pick('code'), state: pick('state'), error: pick('error'), error_description: pick('error_description') }
  },
  component: Callback,
})

function Callback() {
  const search = Route.useSearch()
  const { apiUrl } = useTarget()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [error, setError] = useState<string | null>(null)
  const started = useRef(false)

  useEffect(() => {
    if (started.current) return
    started.current = true
    const pending = takePendingSignIn(search.state)
    if (search.error) return setError(search.error_description ?? search.error)
    if (!pending || pending.apiUrl !== apiUrl) return setError('This sign-in link is stale or was started in another tab.')
    if (!search.code) return setError('The server did not return a sign-in code.')
    const client = createClient(apiUrl)
    client
      .exchangeCode({ code: search.code, code_verifier: pending.verifier })
      .then(({ token, expires_at }) => identify(createClient(apiUrl, { token }), token, expires_at))
      .then((credential) => {
        addCredential(apiUrl, credential)
        queryClient.clear()
        return navigate({ to: '/$org', params: { org: pending.org }, replace: true })
      })
      .catch((err: unknown) => setError(err instanceof Error ? err.message : 'Sign-in failed.'))
  }, [apiUrl, navigate, queryClient, search])

  if (error) {
    return (
      <Centered title="Single sign-on did not complete">
        <p className="text-[13px] text-muted">{error}</p>
        <Link to="/sign-in" className="text-[13px] font-medium text-accent-text hover:underline">
          Back to sign in
        </Link>
      </Centered>
    )
  }
  return (
    <Centered title="Signing you in">
      <Spinner className="text-muted" />
    </Centered>
  )
}
