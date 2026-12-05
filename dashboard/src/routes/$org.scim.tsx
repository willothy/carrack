import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { UserCogIcon } from 'lucide-react'
import { useId, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm'
import { CopyButton, Mono } from '@/components/copy'
import { InlineError, PageHeader, QueryFailure, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import type { ScimSettings } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { queries } from '@/lib/queries'

export const Route = createFileRoute('/$org/scim')({
  head: () => ({ meta: [{ title: 'Provisioning · Carrack' }] }),
  component: ScimPage,
})

/** What each audit action a SCIM client causes reads as. */
const activityLabels: Record<string, string> = {
  'member.add': 'Provisioned a member',
  'member.update': 'Updated a member',
  'member.suspend': 'Deactivated a member',
  'member.reactivate': 'Reactivated a member',
  'member.remove': 'Deprovisioned a member',
  'user.update': 'Updated a profile',
  'team.create': 'Created a team',
  'team.update': 'Updated a team',
  'team.delete': 'Deleted a team',
  'team.member.add': 'Added a team member',
  'team.member.remove': 'Removed a team member',
  'token.revoke': 'Revoked a token',
}

function ScimPage() {
  const scope = useOrg()
  const scim = useQuery(queries.scim(scope))
  return (
    <>
      <PageHeader
        title="Provisioning"
        description="Let your identity provider (Okta, Entra ID, and others) create, update, deactivate, and remove members and teams over SCIM 2.0."
        actions={scim.data ? <Badge variant={scim.data.token ? 'success' : 'secondary'}>{scim.data.token ? 'Enabled' : 'Off'}</Badge> : null}
      />
      {scim.isPending ? (
        <SkeletonRows rows={3} columns={2} />
      ) : scim.isError ? (
        <QueryFailure feature="Provisioning" icon={<UserCogIcon />} error={scim.error} retry={() => scim.refetch()} />
      ) : (
        <ScimSettingsView settings={scim.data} />
      )}
    </>
  )
}

function ScimSettingsView({ settings }: { settings: ScimSettings }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const ids = { endpoint: useId(), secret: useId() }
  const [secret, setSecret] = useState<string | null>(null)
  const [confirmRotate, setConfirmRotate] = useState(false)
  const [confirmDisable, setConfirmDisable] = useState(false)
  const refresh = () => queryClient.invalidateQueries({ queryKey: queries.scim(scope).queryKey })
  const rotate = useMutation({
    mutationFn: () => scope.client.rotateScimToken(scope.org.slug),
    onSuccess: async (created) => {
      setConfirmRotate(false)
      setSecret(created.secret)
      await refresh()
    },
  })
  const disable = useMutation({
    mutationFn: () => scope.client.disableScim(scope.org.slug),
    onSuccess: async () => {
      setConfirmDisable(false)
      toast.success('Provisioning is off')
      await refresh()
    },
  })
  const token = settings.token
  const activity = settings.last_activity
  return (
    <div className="flex max-w-3xl flex-col gap-5">
      <Card>
        <CardHeader>
          <CardTitle>Connection</CardTitle>
          <CardDescription>
            {settings.served_by === 'carrack-cloud'
              ? 'Your IdP talks to Carrack Cloud, which passes each request to this server. Give it this base URL and the token.'
              : 'Give your IdP this base URL and the token. Choose HTTP header (Bearer) authentication.'}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <div className="flex flex-col gap-1.5">
            <label htmlFor={ids.endpoint} className="text-sm font-medium">
              SCIM base URL
            </label>
            <div className="flex items-center gap-1">
              <Input id={ids.endpoint} readOnly value={settings.endpoint_url} className="font-mono text-[13px]" data-testid="scim-endpoint" />
              <CopyButton value={settings.endpoint_url} label="Copy base URL" />
            </div>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border bg-muted/40 px-3 py-2.5">
            <div className="flex flex-col gap-0.5 text-sm">
              <span className="font-medium">Bearer token</span>
              {token ? (
                <span className="text-muted-foreground">
                  Created <RelativeTime iso={token.created_at} /> · last used <RelativeTime iso={token.last_used_at} fallback="never" />
                </span>
              ) : (
                <span className="text-muted-foreground">No token. The SCIM endpoint refuses every request.</span>
              )}
            </div>
            <div className="flex gap-2">
              {token && (
                <Button variant="outline" onClick={() => setConfirmDisable(true)}>
                  Turn off
                </Button>
              )}
              <Button onClick={() => (token ? setConfirmRotate(true) : rotate.mutate())} disabled={rotate.isPending}>
                {rotate.isPending && <Spinner />}
                {token ? 'Rotate token' : 'Create token'}
              </Button>
            </div>
          </div>
          <InlineError error={rotate.error} />
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>Last sync activity</CardTitle>
          <CardDescription>The newest change your IdP made. Every change is in the audit log, by the SCIM token.</CardDescription>
        </CardHeader>
        <CardContent>
          {activity ? (
            <div className="flex flex-wrap items-baseline justify-between gap-2 text-sm" data-testid="scim-activity">
              <span>
                <span className="font-medium">{activityLabels[activity.action] ?? activity.action}</span>{' '}
                <Mono className="text-muted-foreground">{String(activity.details.email ?? activity.target)}</Mono>
              </span>
              <span className="text-muted-foreground">
                <RelativeTime iso={activity.at} />
              </span>
            </div>
          ) : (
            <p className="text-sm text-muted-foreground">Nothing yet.</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle>How provisioning maps</CardTitle>
        </CardHeader>
        <CardContent className="text-sm text-muted-foreground">
          <ul className="flex list-disc flex-col gap-1.5 pl-5">
            <li>Users become members with the Member role. Someone new stays pending until their first sign-in.</li>
            <li>Deactivating a user suspends them here at once: their sessions and personal tokens are revoked. Reactivating restores the membership, not the tokens.</li>
            <li>Groups become teams with no access. Give a team grants under Members, Teams.</li>
            <li>Removing a user from the app removes the member and revokes their tokens.</li>
          </ul>
        </CardContent>
      </Card>

      <ConfirmDialog
        open={confirmRotate}
        onOpenChange={setConfirmRotate}
        title="Rotate the SCIM token?"
        description="The current token stops working now. Paste the new one into your identity provider, or provisioning stops until you do."
        confirm="Rotate token"
        pending={rotate.isPending}
        error={rotate.error}
        onConfirm={() => rotate.mutate()}
      />
      <ConfirmDialog
        open={confirmDisable}
        onOpenChange={setConfirmDisable}
        title="Turn off provisioning?"
        description="The token is revoked and your identity provider's requests are refused. Members and teams it created stay as they are."
        confirm="Turn off"
        pending={disable.isPending}
        error={disable.error}
        onConfirm={() => disable.mutate()}
      />
      <Dialog open={secret !== null} onOpenChange={(open) => !open && setSecret(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>SCIM token created</DialogTitle>
            <DialogDescription>Copy it into your identity provider now. Carrack stores only its hash, so it cannot be shown again.</DialogDescription>
          </DialogHeader>
          <div className="flex items-center gap-1">
            <label htmlFor={ids.secret} className="sr-only">
              SCIM token
            </label>
            <Input id={ids.secret} readOnly value={secret ?? ''} className="font-mono text-[13px]" data-testid="scim-secret" />
            <CopyButton value={secret ?? ''} label="Copy token" />
          </div>
          <DialogFooter>
            <Button onClick={() => setSecret(null)}>Done</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  )
}
