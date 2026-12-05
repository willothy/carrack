import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { useEffect, useRef, useState } from 'react'
import { Spinner } from '@/components/ui/spinner'
import { signInErrors } from '@/lib/api'
import { exchangeCloudCode, saveCloudToken } from '@/lib/cloud'
import { useTarget } from '@/lib/context'
import { takePendingCloudConnect } from '@/lib/pkce'
import { Centered } from './__root'

type Search = { code?: string; state?: string; error?: string; error_description?: string }

/** Carrack Cloud's own code flow returns here with a code for a cloud API token (hosted sign-in and the Self-host area). */
export const Route = createFileRoute('/cloud/callback')({
  ssr: false,
  validateSearch: (search: Record<string, unknown>): Search => {
    const pick = (key: string) => (typeof search[key] === 'string' ? (search[key] as string) : undefined)
    return { code: pick('code'), state: pick('state'), error: pick('error'), error_description: pick('error_description') }
  },
  component: Callback,
})

function Callback() {
  const search = Route.useSearch()
  const { cloud } = useTarget()
  const navigate = useNavigate()
  const [error, setError] = useState<{ message: string; detail?: string; retry: string } | null>(null)
  const started = useRef(false)

  useEffect(() => {
    if (started.current) return
    started.current = true
    const pending = takePendingCloudConnect(search.state)
    // The hosted sign-in and the Self-host area both run this flow; a failure goes back to where it started.
    const retry = pending?.returnTo.startsWith('/sign-in') ? '/sign-in' : '/self-host'
    if (search.error) return setError({ message: signInErrors[search.error] ?? 'Carrack Cloud did not sign you in.', detail: search.error_description, retry })
    if (!cloud || !pending || pending.cloudUrl !== cloud.url) return setError({ message: 'This sign-in link is stale or was started in another tab.', retry })
    if (!search.code) return setError({ message: 'Carrack Cloud did not return a sign-in code.', retry })
    exchangeCloudCode(cloud.url, search.code, pending.verifier)
      .then((token) => {
        saveCloudToken(cloud.url, token)
        return navigate({ href: pending.returnTo, replace: true })
      })
      .catch((err: unknown) => setError({ message: err instanceof Error ? err.message : 'Sign-in failed.', retry }))
  }, [cloud, navigate, search])

  if (error) {
    return (
      <Centered title="Could not connect to Carrack Cloud">
        <p className="text-sm text-muted-foreground">{error.message}</p>
        {error.detail && <p className="font-mono text-xs text-muted-foreground">{error.detail}</p>}
        <Link to={error.retry} className="text-sm font-medium text-primary-text hover:underline">
          Try again
        </Link>
      </Centered>
    )
  }
  return (
    <Centered title="Connecting to Carrack Cloud">
      <Spinner className="text-muted-foreground" />
    </Centered>
  )
}
