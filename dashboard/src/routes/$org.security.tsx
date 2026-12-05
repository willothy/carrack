import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link } from '@tanstack/react-router'
import { ChevronRightIcon, GlobeLockIcon, KeyRoundIcon, LogInIcon, ShieldCheckIcon, UserCogIcon } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { toast } from 'sonner'
import { InlineError, PageHeader, SkeletonRows } from '@/components/states'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardFooter, CardHeader, CardTitle } from '@/components/ui/card'
import { Checkbox } from '@/components/ui/checkbox'
import { Label } from '@/components/ui/label'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, isMissingEndpoint, type OrgSecurity, type SignInMethod } from '@/lib/api'
import { useOrg, useTarget } from '@/lib/context'
import { queries } from '@/lib/queries'

export const Route = createFileRoute('/$org/security')({
  head: () => ({ meta: [{ title: 'Security · Gantry' }] }),
  component: SecurityPage,
})

/**
 * One place for how people get into the org: single sign-on, verified domains and SSO enforcement, and SCIM (each on
 * its own page, linked from here), and on servers that sign in through Gantry Cloud, requiring two-factor
 * authentication and which sign-in methods count.
 */
function SecurityPage() {
  const scope = useOrg()
  const { mode } = useTarget()
  const cloud = mode !== 'self-hosted'
  const sso = useQuery({ ...queries.sso(scope), enabled: !cloud })
  const ssoConfigured = sso.data !== undefined
  const scim = useQuery(queries.scim(scope))
  const scimServed = !(scim.isError && isMissingEndpoint(scim.error))
  return (
    <>
      <PageHeader title="Security" description="How people sign in to this organization, and what they must have to get in." />
      <div className="flex flex-col gap-6">
        <section aria-labelledby="identity" className="flex flex-col gap-3">
          <h2 id="identity" className="text-sm font-medium">
            Identity provider
          </h2>
          <div className="overflow-hidden rounded-lg border bg-card">
            <LinkRow
              icon={<ShieldCheckIcon />}
              title="Single sign-on"
              detail={
                cloud
                  ? 'Companies connect their OIDC or SAML identity provider at Gantry Cloud; verify your email domains and require SSO for them.'
                  : 'Your OpenID Connect or SAML identity provider, verified email domains, and SSO enforcement.'
              }
              badge={!cloud && !sso.isPending ? <Badge variant={ssoConfigured ? 'success' : 'secondary'}>{ssoConfigured ? 'Connected' : 'Not set up'}</Badge> : null}
              to="/$org/sso"
            />
            {scimServed && (
              <LinkRow
                icon={<UserCogIcon />}
                title="Provisioning"
                detail="SCIM: your identity provider creates, updates, and suspends members and teams."
                badge={scim.data ? <Badge variant={scim.data.token ? 'success' : 'secondary'}>{scim.data.token ? 'On' : 'Off'}</Badge> : null}
                to="/$org/scim"
              />
            )}
          </div>
        </section>
        {cloud ? <SignInRules /> : <SelfHostedNote />}
      </div>
    </>
  )
}

function LinkRow({ icon, title, detail, badge, to }: { icon: ReactNode; title: string; detail: string; badge?: ReactNode; to: '/$org/sso' | '/$org/scim' }) {
  const { org } = useOrg()
  return (
    <Link to={to} params={{ org: org.slug }} className="group flex items-center gap-3 border-b px-4 py-3 outline-offset-[-2px] transition-colors duration-150 last:border-b-0 hover:bg-muted/60">
      <div className="grid size-8 shrink-0 place-items-center rounded-md border bg-muted/60 text-muted-foreground [&_svg]:size-4">{icon}</div>
      <div className="flex min-w-0 flex-1 flex-col">
        <span className="text-sm font-medium">{title}</span>
        <span className="text-xs text-muted-foreground">{detail}</span>
      </div>
      {badge}
      <ChevronRightIcon className="size-4 text-muted-foreground transition-transform duration-150 ease-out group-hover:translate-x-0.5" />
    </Link>
  )
}

function SelfHostedNote() {
  return (
    <Card>
      <CardHeader>
        <CardTitle>Two-factor authentication</CardTitle>
        <CardDescription>
          On this server everyone signs in through the organization’s single sign-on, so your identity provider decides whether to ask for a second
          factor. Turn it on there.
        </CardDescription>
      </CardHeader>
    </Card>
  )
}

const methods: { value: SignInMethod; label: string; detail: string }[] = [
  { value: 'github', label: 'GitHub', detail: 'Signing in to Gantry Cloud with a GitHub account' },
  { value: 'email', label: 'Email link', detail: 'A one-time sign-in link sent by email' },
  { value: 'sso', label: 'Company single sign-on', detail: 'The person’s company identity provider, connected at Gantry Cloud' },
]

function SignInRules() {
  const scope = useOrg()
  const security = useQuery(queries.orgSecurity(scope))
  if (security.isPending) return <SkeletonRows rows={2} columns={2} />
  if (security.isError) {
    return isMissingEndpoint(security.error) ? (
      <p className="text-sm text-muted-foreground">This server does not support sign-in rules yet.</p>
    ) : (
      <InlineError error={security.error} />
    )
  }
  return <SignInRulesForm key={security.dataUpdatedAt} current={security.data} />
}

function SignInRulesForm({ current }: { current: OrgSecurity }) {
  const { org, client } = useOrg()
  const queryClient = useQueryClient()
  const [requireTwoFactor, setRequireTwoFactor] = useState(current.require_two_factor)
  const [allowed, setAllowed] = useState<Set<SignInMethod>>(new Set(current.allowed_methods ?? methods.map((m) => m.value)))
  const all = allowed.size === methods.length
  const dirty =
    requireTwoFactor !== current.require_two_factor || [...allowed].sort().join() !== [...(current.allowed_methods ?? methods.map((m) => m.value))].sort().join()
  const save = useMutation({
    mutationFn: () => client.putOrgSecurity(org.slug, { require_two_factor: requireTwoFactor, allowed_methods: all ? null : [...allowed] }),
    onSuccess: async () => {
      toast.success('Sign-in rules saved')
      await queryClient.invalidateQueries({ queryKey: [org.slug, 'security'] })
    },
  })
  const lockout = save.error instanceof ApiError && save.error.code === 'would_lock_you_out'
  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        if (allowed.size > 0) save.mutate()
      }}
      className="flex flex-col gap-6"
    >
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <KeyRoundIcon className="size-4 text-muted-foreground" />
            Two-factor authentication
          </CardTitle>
          <CardDescription>
            Members who sign in with GitHub or an email link must have two-factor authentication on their Gantry Cloud account. Signing in through
            company single sign-on counts, since the company’s identity provider owns the second factor.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <Label className="flex items-start gap-3 font-normal">
            <Checkbox checked={requireTwoFactor} onCheckedChange={(checked) => setRequireTwoFactor(checked === true)} className="mt-0.5" />
            <span className="flex flex-col gap-0.5">
              <span className="font-medium">Require two-factor authentication</span>
              <span className="text-sm text-muted-foreground">
                Members without it are kept out of {org.name || org.slug} and asked to set it up. API tokens keep working.
              </span>
            </span>
          </Label>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <LogInIcon className="size-4 text-muted-foreground" />
            Allowed sign-in methods
          </CardTitle>
          <CardDescription>How members may have signed in to Gantry Cloud to act in this organization.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          {methods.map((method) => (
            <Label key={method.value} className="flex items-start gap-3 font-normal">
              <Checkbox
                checked={allowed.has(method.value)}
                onCheckedChange={(checked) => {
                  const next = new Set(allowed)
                  if (checked === true) next.add(method.value)
                  else next.delete(method.value)
                  setAllowed(next)
                }}
                className="mt-0.5"
              />
              <span className="flex flex-col gap-0.5">
                <span className="font-medium">{method.label}</span>
                <span className="text-sm text-muted-foreground">{method.detail}</span>
              </span>
            </Label>
          ))}
          {allowed.size === 0 && <p className="text-sm text-destructive">Allow at least one way to sign in.</p>}
          {!allowed.has('sso') && allowed.size > 0 && (
            <p className="flex items-center gap-2 text-sm text-muted-foreground">
              <GlobeLockIcon className="size-4" />
              To make people at your domains use company SSO only, verify the domains and require SSO on the single sign-on page.
            </p>
          )}
        </CardContent>
        <CardFooter className="flex items-center justify-between gap-3">
          <InlineError error={lockout ? new Error('These rules would keep you out: you signed in another way. Allow your method, or sign in with an allowed one first.') : save.error} />
          <Button type="submit" className="ml-auto" disabled={!dirty || allowed.size === 0 || save.isPending}>
            {save.isPending && <Spinner />}
            Save
          </Button>
        </CardFooter>
      </Card>
    </form>
  )
}
