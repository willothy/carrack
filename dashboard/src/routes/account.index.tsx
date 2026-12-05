import { useQuery } from '@tanstack/react-query'
import { Avatar } from '@/components/avatar'
import { createFileRoute, Link } from '@tanstack/react-router'
import { useCloudAccount } from '@/components/cloud-account'
import { OrgTile, useAccount, useKnownOrgs } from '@/components/shell'
import { PageHeader } from '@/components/states'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { useTarget } from '@/lib/context'

export const Route = createFileRoute('/account/')({
  component: Profile,
})

/**
 * Who the person is, as their identity provider says: Carrack Cloud (from GitHub, Google, an email link, or company
 * SSO) or, self-hosted, the org's single sign-on. Carrack does not edit any of it.
 */
function Profile() {
  const target = useTarget()
  const account = useAccount()
  const orgs = useKnownOrgs()
  const cloud = useCloudAccount()
  const security = useQuery({ queryKey: ['cloud', 'security'], queryFn: () => cloud.client!.security(), enabled: cloud.client !== null })
  const user = security.data?.user
  const name = user?.name || account.name
  const email = user?.email ?? account.credential?.email
  const source =
    target.mode === 'self-hosted'
      ? 'Your name and email come from your organization’s single sign-on.'
      : 'Your name, email, and picture come from how you sign in to Carrack Cloud: GitHub, an email link, or your company’s single sign-on.'
  return (
    <>
      <PageHeader title="Profile" description={source} />
      <div className="flex flex-col gap-6">
        <Card>
          <CardContent className="flex items-center gap-4">
            {account.credential?.userId ? (
              <Avatar id={account.credential.avatarSeed ?? account.credential.userId} picture={user?.picture} size={56} />
            ) : (
              <span aria-hidden="true" className="grid size-14 place-items-center rounded-full bg-muted text-lg font-semibold uppercase">
                {name.slice(0, 1)}
              </span>
            )}
            <dl className="grid min-w-0 grid-cols-[5rem_1fr] gap-y-1 text-sm">
              <dt className="text-muted-foreground">Name</dt>
              <dd className="truncate font-medium">{name}</dd>
              <dt className="text-muted-foreground">Email</dt>
              <dd className="truncate">{email ?? '—'}</dd>
            </dl>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Organizations</CardTitle>
            <CardDescription>Where this account is a member{target.mode === 'linked' ? ` on ${new URL(target.registryUrl).host}` : ''}.</CardDescription>
          </CardHeader>
          <CardContent>
            {orgs.length === 0 ? (
              <p className="text-sm text-muted-foreground">You are not in an organization yet.</p>
            ) : (
              <ul className="-my-1 divide-y">
                {orgs.map(({ org, role }) => (
                  <li key={org.slug} className="flex items-center gap-3 py-2">
                    <OrgTile org={org} small />
                    <Link to="/$org" params={{ org: org.slug }} className="flex-1 truncate text-sm font-medium hover:underline">
                      {org.name || org.slug}
                    </Link>
                    <Badge variant={role === 'admin' ? 'info' : 'secondary'}>{role === 'admin' ? 'Admin' : 'Member'}</Badge>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
    </>
  )
}
