import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { useEffect, useRef, useState } from 'react'
import { Spinner } from '@/components/ui/spinner'
import { signInErrors } from '@/lib/api'
import { exchangeCloudCode, saveCloudToken } from '@/lib/cloud'
import { useTarget } from '@/lib/context'
import { takePendingCloudConnect } from '@/lib/pkce'
import { Centered } from './__root'

type Search = { code?: string; state?: string; error?: string; error_description?: string }

/** Gantry Cloud's own code flow returns here with a code for a cloud API token (the Self-host area uses it). */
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
  const [error, setError] = useState<{ message: string; detail?: string } | null>(null)
  const started = useRef(false)

  useEffect(() => {
    if (started.current) return
    started.current = true
    const pending = takePendingCloudConnect(search.state)
    if (search.error) return setError({ message: signInErrors[search.error] ?? 'Gantry Cloud did not sign you in.', detail: search.error_description })
    if (!cloud || !pending || pending.cloudUrl !== cloud.url) return setError({ message: 'This sign-in link is stale or was started in another tab.' })
    if (!search.code) return setError({ message: 'Gantry Cloud did not return a sign-in code.' })
    exchangeCloudCode(cloud.url, search.code, pending.verifier)
      .then((token) => {
        saveCloudToken(cloud.url, token)
        return navigate({ href: pending.returnTo, replace: true })
      })
      .catch((err: unknown) => setError({ message: err instanceof Error ? err.message : 'Sign-in failed.' }))
  }, [cloud, navigate, search])

  if (error) {
    return (
      <Centered title="Could not connect to Gantry Cloud">
        <p className="text-sm text-muted-foreground">{error.message}</p>
        {error.detail && <p className="font-mono text-xs text-muted-foreground">{error.detail}</p>}
        <Link to="/self-host" className="text-sm font-medium text-primary-text hover:underline">
          Try again
        </Link>
      </Centered>
    )
  }
  return (
    <Centered title="Connecting to Gantry Cloud">
      <Spinner className="text-muted-foreground" />
    </Centered>
  )
}
