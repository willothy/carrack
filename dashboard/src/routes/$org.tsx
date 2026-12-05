import { useQuery } from '@tanstack/react-query'
import { createFileRoute, Link, Navigate, Outlet, useNavigate } from '@tanstack/react-router'
import { ShieldAlertIcon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { AppShell, HomeNav, OrgNav } from '@/components/shell'
import { Button, buttonVariants } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { createClient, isMissingEndpoint, type MembershipBlock } from '@/lib/api'
import { beginSignIn } from '@/lib/pkce'
import { OrgContext, type OrgScope, useTarget } from '@/lib/context'
import { queries } from '@/lib/queries'
import { credentialFor, removeCredential, useCredentials } from '@/lib/session'
import { Centered } from './__root'

/** Everything under an org needs the tab's credential, so it renders in the browser only. */
export const Route = createFileRoute('/$org')({
  ssr: false,
  component: OrgLayout,
})

function OrgLayout() {
  const { org: slug } = Route.useParams()
  const { apiUrl, mode } = useTarget()
  const navigate = useNavigate()
  const credentials = useCredentials(apiUrl)
  const credential = credentialFor(credentials, slug)

  const scope = useMemo<OrgScope | null>(() => {
    const membership = credential?.memberships.find((m) => m.org.slug === slug)
    if (!credential || !membership) return null
    const client = createClient(apiUrl, {
      token: credential.token,
      onUnauthorized: () => {
        removeCredential(apiUrl, credential.token)
        navigate({ to: '/sign-in', search: { org: slug, reason: 'expired' } })
      },
    })
    return { org: membership.org, role: membership.role, isAdmin: membership.role === 'admin', client, credential }
  }, [apiUrl, credential, navigate, slug])

  if (!scope) {
    // On a cloud-mode server one session covers every org, so signing in again would not help.
    if (mode !== 'self-hosted' && credentials.some((c) => c.kind === 'user')) {
      return (
        <Centered title={`You are not a member of ${slug}`}>
          <p className="text-sm text-muted-foreground">Ask one of its administrators to invite you. Invitations show up with your organizations.</p>
          <Link to="/orgs" className="text-sm font-medium text-primary-text hover:underline">
            Your organizations
          </Link>
        </Centered>
      )
    }
    return <Navigate to="/sign-in" search={{ org: slug }} replace />
  }
  const blocked = credential?.memberships.find((m) => m.org.slug === slug)?.blocked
  if (blocked) return <Blocked org={scope.org.name || scope.org.slug} slug={scope.org.slug} reason={blocked} />
  return (
    <OrgContext.Provider value={scope}>
      <OrgShell scope={scope} />
    </OrgContext.Provider>
  )
}

/** Where to go after the next sign-in completes; the org list reads it (see `orgs.tsx`). */
export const afterSignInKey = 'carrack.after-sign-in'

/**
 * The org's sign-in rules keep this session out. For a missing second factor, the way back in is to turn it on and
 * sign in again, which Carrack Cloud now finishes with the second factor.
 */
function Blocked({ org, slug, reason }: { org: string; slug: string; reason: MembershipBlock }) {
  const target = useTarget()
  const [pending, setPending] = useState(false)
  const signInAgain = async () => {
    setPending(true)
    sessionStorage.setItem(afterSignInKey, slug)
    window.location.assign(await beginSignIn(target.apiUrl, null))
  }
  const settings =
    target.mode === 'linked' && target.cloud
      ? `${window.location.protocol}//${target.cloud.primaryHost}${window.location.port ? `:${window.location.port}` : ''}/account/security`
      : '/account/security'
  return (
    <AppShell nav={<HomeNav />}>
      <div className="mx-auto flex max-w-md flex-col items-center gap-3 py-16 text-center">
        <div className="grid size-11 place-items-center rounded-xl border bg-card text-muted-foreground">
          <ShieldAlertIcon className="size-5" />
        </div>
        {reason === 'two_factor_required' ? (
          <>
            <h1 className="text-base font-semibold">{org} requires two-factor authentication</h1>
            <p className="text-sm text-muted-foreground">
              Turn on an authenticator app or a passkey for your Carrack Cloud account, then sign in again to get back in. Signing in through your
              company’s single sign-on also counts.
            </p>
            <div className="mt-2 flex flex-wrap justify-center gap-2">
              <a href={settings} className={buttonVariants()}>
                Set up two-factor authentication
              </a>
              <Button variant="outline" disabled={pending} onClick={signInAgain}>
                {pending && <Spinner />}
                I turned it on, sign in again
              </Button>
            </div>
          </>
        ) : (
          <>
            <h1 className="text-base font-semibold">{org} does not allow this sign-in method</h1>
            <p className="text-sm text-muted-foreground">Its administrators chose how members sign in. Sign out, then sign in with a method {org} allows.</p>
            <Link to="/orgs" className="mt-2 text-sm font-medium text-primary-text hover:underline">
              Your organizations
            </Link>
          </>
        )}
      </div>
    </AppShell>
  )
}

/**
 * Screens appear only when the server answers their endpoints. Security gathers single sign-on, SCIM, verified
 * domains, and the org's sign-in rules, so it is there for every administrator.
 */
function OrgShell({ scope }: { scope: OrgScope }) {
  const members = useQuery(queries.members(scope))
  const trust = useQuery({ ...queries.trustPolicies(scope), enabled: scope.isAdmin })
  const webhooks = useQuery({ ...queries.webhooks(scope), enabled: scope.isAdmin })
  const available = (query: { isError: boolean; error: unknown; isPending: boolean }) => !query.isPending && !(query.isError && isMissingEndpoint(query.error))
  const features = {
    members: available(members),
    trust: scope.isAdmin && available(trust),
    webhooks: scope.isAdmin && available(webhooks),
    security: scope.isAdmin,
  }
  return (
    <AppShell nav={<OrgNav org={scope.org} isAdmin={scope.isAdmin} features={features} />}>
      <Outlet />
    </AppShell>
  )
}
