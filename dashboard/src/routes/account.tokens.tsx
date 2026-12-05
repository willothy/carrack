import { useQueries } from '@tanstack/react-query'
import { createFileRoute, Link } from '@tanstack/react-router'
import { KeyRoundIcon, PlusIcon } from 'lucide-react'
import { GrantSummary } from '@/components/grants'
import { OrgTile, useKnownOrgs } from '@/components/shell'
import { EmptyState, ErrorState, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { createClient } from '@/lib/api'
import { useTarget } from '@/lib/context'
import { formatDate } from '@/lib/format'
import { useCredentials } from '@/lib/session'

export const Route = createFileRoute('/account/tokens')({
  head: () => ({ meta: [{ title: 'API tokens · Gantry' }] }),
  component: Tokens,
})

/**
 * The person's own API tokens in every org, for CLIs and automation. A token is bound to its owner and never does
 * more than they can; each org's Tokens page creates and revokes them.
 */
function Tokens() {
  const target = useTarget()
  const credentials = useCredentials(target.apiUrl)
  const me = credentials.find((c) => c.kind === 'user')
  const orgs = useKnownOrgs().filter((o) => o.credential)
  const lists = useQueries({
    queries: orgs.map(({ org, credential }) => ({
      queryKey: [org.slug, 'tokens'],
      queryFn: () => createClient(target.apiUrl, { token: credential!.token }).tokens(org.slug),
    })),
  })
  return (
    <>
      <PageHeader title="API tokens" description="Your tokens for CLIs and automation, in every organization. A token never does more than you can." />
      {orgs.length === 0 ? (
        <EmptyState icon={<KeyRoundIcon />} title="No organizations yet">
          Tokens belong to an organization. Join or create one first.
        </EmptyState>
      ) : (
        <div className="flex flex-col gap-6">
          {orgs.map(({ org }, i) => {
            const list = lists[i]!
            const mine = list.data?.filter((t) => t.user_id === me?.userId && !t.revoked_at) ?? []
            return (
              <Card key={org.slug}>
                <CardHeader className="flex flex-row items-center gap-3">
                  <OrgTile name={org.name || org.slug} small />
                  <CardTitle className="flex-1">{org.name || org.slug}</CardTitle>
                  <Link to="/$org/tokens" params={{ org: org.slug }} search={{ create: '' }} className={buttonVariants({ variant: 'outline', size: 'sm' })}>
                    <PlusIcon />
                    New token
                  </Link>
                </CardHeader>
                <CardContent>
                  {list.isPending ? (
                    <SkeletonRows rows={1} columns={3} />
                  ) : list.isError ? (
                    <ErrorState error={list.error} retry={() => list.refetch()} />
                  ) : mine.length === 0 ? (
                    <p className="text-sm text-muted-foreground">No tokens of yours here.</p>
                  ) : (
                    <Table>
                      <TableHeader>
                        <TableRow>
                          <TableHead>Name</TableHead>
                          <TableHead>Access</TableHead>
                          <TableHead>Last used</TableHead>
                          <TableHead className="text-right">Expires</TableHead>
                        </TableRow>
                      </TableHeader>
                      <TableBody>
                        {mine.map((token) => (
                          <TableRow key={token.id}>
                            <TableCell className="font-medium">{token.name}</TableCell>
                            <TableCell>
                              <GrantSummary grants={token.grants} />
                            </TableCell>
                            <TableCell className="text-muted-foreground">
                              <RelativeTime iso={token.last_used_at} />
                            </TableCell>
                            <TableCell className="text-right text-muted-foreground">{token.expires_at ? formatDate(token.expires_at) : 'Never'}</TableCell>
                          </TableRow>
                        ))}
                      </TableBody>
                    </Table>
                  )}
                </CardContent>
              </Card>
            )
          })}
        </div>
      )}
    </>
  )
}
