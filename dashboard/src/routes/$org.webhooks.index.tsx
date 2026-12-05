import { useQuery } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { PlusIcon, WebhookIcon } from 'lucide-react'
import { useState } from 'react'
import { Mono } from '@/components/copy'
import { EmptyState, PageHeader, QueryFailure, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent } from '@/components/ui/dialog'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { EventSummary, SecretReveal, WebhookForm, WebhookStatus } from '@/components/webhooks'
import type { WebhookWithSecret } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { queries } from '@/lib/queries'

export const Route = createFileRoute('/$org/webhooks/')({
  head: () => ({ meta: [{ title: 'Webhooks · Carrack' }] }),
  component: WebhooksPage,
})

function WebhooksPage() {
  const scope = useOrg()
  const webhooks = useQuery(queries.webhooks(scope))
  // One dialog for both buttons, so it stays open when the first webhook replaces the empty state.
  const [creating, setCreating] = useState(false)
  const newWebhook = (
    <Button onClick={() => setCreating(true)}>
      <PlusIcon />
      New webhook
    </Button>
  )
  return (
    <>
      <PageHeader
        title="Webhooks"
        description="Tell CI, chat, and security tools about publishes, deletes, tags, and token, member, and sign-in changes as they happen."
        actions={webhooks.data?.length ? newWebhook : null}
      />
      <CreateWebhook open={creating} onOpenChange={setCreating} />
      {webhooks.isPending ? (
        <SkeletonRows columns={4} />
      ) : webhooks.isError ? (
        <QueryFailure feature="Webhooks" icon={<WebhookIcon />} error={webhooks.error} retry={() => webhooks.refetch()} />
      ) : webhooks.data.length === 0 ? (
        <EmptyState icon={<WebhookIcon />} title="No webhooks yet" action={newWebhook}>
          Subscribe an endpoint to events in {scope.org.slug}. Each delivery is signed, so the endpoint can check it came from Carrack.
        </EmptyState>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Endpoint</TableHead>
              <TableHead>Events</TableHead>
              <TableHead>Filter</TableHead>
              <TableHead>Status</TableHead>
              <TableHead className="text-right">Updated</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {webhooks.data.map((webhook) => (
              <TableRow key={webhook.id} className="relative">
                <TableCell className="max-w-sm py-2.5">
                  <Link
                    to="/$org/webhooks/$webhook"
                    params={{ org: scope.org.slug, webhook: webhook.id }}
                    className="flex flex-col after:absolute after:inset-0 focus-visible:outline-none"
                  >
                    <Mono className="truncate font-medium">{webhook.url}</Mono>
                    {webhook.description && <span className="truncate text-xs text-muted-foreground">{webhook.description}</span>}
                  </Link>
                </TableCell>
                <TableCell>
                  <EventSummary events={webhook.events} />
                </TableCell>
                <TableCell>{webhook.filter ? <Mono>{webhook.filter}</Mono> : <span className="text-subtle">All packages</span>}</TableCell>
                <TableCell>
                  <WebhookStatus webhook={webhook} />
                </TableCell>
                <TableCell className="text-right text-muted-foreground">
                  <RelativeTime iso={webhook.updated_at} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </>
  )
}

function CreateWebhook({ open, onOpenChange: setOpen }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const scope = useOrg()
  const navigate = useNavigate()
  const [created, setCreated] = useState<WebhookWithSecret>()
  const onOpenChange = (next: boolean) => {
    setOpen(next)
    if (!next) setCreated(undefined)
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      {created ? (
        <DialogContent className="sm:max-w-xl">
          <SecretReveal
            title="Webhook created"
            secret={created.secret}
            onDone={() => {
              onOpenChange(false)
              navigate({ to: '/$org/webhooks/$webhook', params: { org: scope.org.slug, webhook: created.id } })
            }}
          />
        </DialogContent>
      ) : (
        <DialogContent className="sm:max-w-2xl">
          {open && <WebhookForm onDone={(webhook) => setCreated(webhook)} onCancel={() => onOpenChange(false)} />}
        </DialogContent>
      )}
    </Dialog>
  )
}
