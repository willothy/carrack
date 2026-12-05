import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useId, useState } from 'react'
import { CodeBlock, CopyButton } from '@/components/copy'
import { InlineError } from '@/components/states'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import type { Webhook, WebhookWithSecret } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { queries } from '@/lib/queries'

/** What the server delivers when it does not say (an older server answers the list with 404). */
const KNOWN_EVENTS = [
  'version.publish',
  'version.delete',
  'version.yank',
  'version.unyank',
  'tag.set',
  'tag.delete',
  'package.delete',
  'token.create',
  'token.revoke',
  'token.exchange',
  'member.add',
  'member.update',
  'member.remove',
  'sso.update',
  'sso.delete',
]

const EVENT_LABELS: Record<string, string> = {
  'version.publish': 'Version published',
  'version.delete': 'Version deleted',
  'version.yank': 'Version yanked',
  'version.unyank': 'Version unyanked',
  'tag.set': 'Tag set',
  'tag.delete': 'Tag removed',
  'package.delete': 'Package deleted',
  'token.create': 'Token created',
  'token.revoke': 'Token revoked',
  'token.exchange': 'Token exchanged by a CI job',
  'member.add': 'Member added',
  'member.update': 'Member role changed',
  'member.remove': 'Member removed',
  'sso.update': 'Single sign-on configured',
  'sso.delete': 'Single sign-on removed',
  'org.security.update': 'Sign-in rules changed',
}

const GROUPS: { label: string; description: string; kinds: string[] }[] = [
  { label: 'Packages', description: 'Filtered by registry and package', kinds: ['version', 'tag', 'package'] },
  { label: 'Security', description: 'Every one in the org', kinds: ['token', 'member', 'sso', 'org'] },
]

const kind = (event: string) => event.slice(0, event.indexOf('.'))

export function useEventTypes(): string[] {
  const scope = useOrg()
  return useQuery(queries.webhookEvents(scope)).data ?? KNOWN_EVENTS
}

/** The event types a subscription covers, expanding patterns such as `token.*` and `*`. */
export function expandEvents(patterns: string[], all: string[]): Set<string> {
  return new Set(all.filter((event) => patterns.some((p) => (p.endsWith('*') ? event.startsWith(p.slice(0, -1)) : p === event))))
}

/**
 * A selection as the server stores it: `*` for everything, `token.*` for every event of a kind (so events the
 * server adds later are included), and single events otherwise.
 */
export function compressEvents(selected: Set<string>, all: string[]): string[] {
  if (all.every((event) => selected.has(event))) return ['*']
  const out: string[] = []
  for (const k of [...new Set(all.map(kind))]) {
    const ofKind = all.filter((event) => kind(event) === k)
    if (ofKind.length > 1 && ofKind.every((event) => selected.has(event))) out.push(`${k}.*`)
    else out.push(...ofKind.filter((event) => selected.has(event)))
  }
  return out
}

export function EventPicker({ value, onChange, all }: { value: Set<string>; onChange: (next: Set<string>) => void; all: string[] }) {
  const toggle = (events: string[], on: boolean) => {
    const next = new Set(value)
    for (const event of events) {
      if (on) next.add(event)
      else next.delete(event)
    }
    onChange(next)
  }
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      {GROUPS.map((group) => {
        const events = all.filter((event) => group.kinds.includes(kind(event)))
        const checked = events.filter((event) => value.has(event)).length
        return (
          <fieldset key={group.label} className="rounded-lg border bg-card">
            <legend className="sr-only">{group.label} events</legend>
            <label className="flex items-center gap-2.5 border-b px-3 py-2">
              <Checkbox
                checked={checked === events.length && events.length > 0}
                onCheckedChange={(on) => toggle(events, on)}
                aria-label={`All ${group.label.toLowerCase()} events`}
              />
              <span className="text-sm font-medium">{group.label}</span>
              <span className="text-xs tabular-nums text-muted-foreground">
                {checked}/{events.length}
              </span>
              <span className="ml-auto text-xs text-muted-foreground">{group.description}</span>
            </label>
            <div className="flex flex-col py-1">
              {events.map((event) => (
                <label key={event} className="flex cursor-pointer items-center gap-2.5 px-3 py-1.5 hover:bg-muted/50">
                  <Checkbox checked={value.has(event)} onCheckedChange={(on) => toggle([event], on)} aria-label={event} />
                  <span className="text-sm">{EVENT_LABELS[event] ?? event}</span>
                  <span className="ml-auto font-mono text-xs text-muted-foreground">{event}</span>
                </label>
              ))}
            </div>
          </fieldset>
        )
      })}
    </div>
  )
}

export function EventSummary({ events, limit = 3 }: { events: string[]; limit?: number }) {
  if (events.includes('*')) return <Badge variant="secondary">All events</Badge>
  const shown = events.slice(0, limit)
  return (
    <span className="flex flex-wrap gap-1">
      {shown.map((event) => (
        <Badge key={event} variant="outline" className="font-mono text-[11px]">
          {event}
        </Badge>
      ))}
      {events.length > shown.length && <Badge variant="outline">+{events.length - shown.length}</Badge>}
    </span>
  )
}

export function WebhookStatus({ webhook }: { webhook: Webhook }) {
  if (!webhook.enabled && webhook.disabled_reason === 'failing') return <Badge variant="destructive">Disabled after failures</Badge>
  if (!webhook.enabled) return <Badge variant="secondary">Disabled</Badge>
  if (webhook.failures > 0) return <Badge variant="warning">Failing</Badge>
  return <Badge variant="success">Active</Badge>
}

/** Creates a webhook, or edits one; creating ends on the secret, shown once. */
export function WebhookForm({ webhook, onDone, onCancel }: { webhook?: Webhook; onDone: (created?: WebhookWithSecret) => void; onCancel: () => void }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const all = useEventTypes()
  const ids = { url: useId(), description: useId(), filter: useId(), enabled: useId() }
  const [url, setUrl] = useState(webhook?.url ?? '')
  const [description, setDescription] = useState(webhook?.description ?? '')
  const [filter, setFilter] = useState(webhook?.filter ?? '')
  const [events, setEvents] = useState<Set<string>>(() =>
    expandEvents(webhook?.events ?? ['version.publish', 'version.delete', 'tag.set', 'tag.delete', 'package.delete'], all),
  )
  const [enabled, setEnabled] = useState(webhook?.enabled ?? true)
  const [submitted, setSubmitted] = useState(false)
  const urlProblem = !/^https?:\/\/[^/\s]+/.test(url.trim()) ? 'Enter an http(s) URL.' : null
  const problem = urlProblem ?? (events.size === 0 ? 'Pick at least one event.' : null)

  const save = useMutation({
    mutationFn: async () => {
      const body = {
        url: url.trim(),
        description: description.trim(),
        filter: filter.trim(),
        events: compressEvents(events, all),
      }
      if (webhook) return scope.client.updateWebhook(scope.org.slug, webhook.id, body).then(() => undefined)
      return scope.client.createWebhook(scope.org.slug, { ...body, enabled })
    },
    onSuccess: async (created) => {
      await queryClient.invalidateQueries({ queryKey: queries.webhooks(scope).queryKey })
      onDone(created)
    },
  })

  return (
    <>
      <DialogHeader>
        <DialogTitle>{webhook ? 'Edit webhook' : 'New webhook'}</DialogTitle>
        <DialogDescription>
          Carrack posts each event as JSON, signed with the webhook&apos;s secret, and retries for a day until the endpoint answers 2xx.
        </DialogDescription>
      </DialogHeader>
      <form
        id="webhook-form"
        className="flex max-h-[65dvh] flex-col gap-5 overflow-y-auto px-0.5"
        onSubmit={(event) => {
          event.preventDefault()
          setSubmitted(true)
          if (!problem) save.mutate()
        }}
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <Field data-invalid={(submitted && !!urlProblem) || undefined} className="sm:col-span-2">
            <FieldLabel htmlFor={ids.url}>Payload URL</FieldLabel>
            <Input
              id={ids.url}
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://ci.example.com/hooks/carrack"
              className="font-mono"
              spellCheck={false}
              autoFocus
            />
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.description}>Description</FieldLabel>
            <Input id={ids.description} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Deploy on publish" />
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.filter}>Registry and package filter</FieldLabel>
            <Input
              id={ids.filter}
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              placeholder="containers/* or js/@acme/*"
              className="font-mono"
              spellCheck={false}
            />
            <FieldDescription>A glob over registry/package. Empty sends every package.</FieldDescription>
          </Field>
        </div>
        <FieldSet>
          <FieldLegend variant="label">Events</FieldLegend>
          <EventPicker value={events} onChange={setEvents} all={all} />
        </FieldSet>
        {!webhook && (
          <Field orientation="horizontal">
            <Checkbox id={ids.enabled} checked={enabled} onCheckedChange={setEnabled} />
            <FieldLabel htmlFor={ids.enabled} className="font-normal">
              Start delivering right away
            </FieldLabel>
          </Field>
        )}
        <InlineError error={save.error} />
      </form>
      <DialogFooter>
        {submitted && problem && <p className="text-xs text-destructive sm:mr-auto sm:self-center">{problem}</p>}
        <Button variant="outline" onClick={onCancel}>
          Cancel
        </Button>
        <Button type="submit" form="webhook-form" disabled={save.isPending}>
          {save.isPending && <Spinner />}
          {webhook ? 'Save changes' : 'Create webhook'}
        </Button>
      </DialogFooter>
    </>
  )
}

const verifySnippet = (secret: string) => `import { createHmac, timingSafeEqual } from 'node:crypto'

// header: the Carrack-Signature request header; body: the raw request body.
function verify(header, body, secret = process.env.CARRACK_WEBHOOK_SECRET /* ${secret.slice(0, 8)}… */) {
  const t = /t=(\\d+)/.exec(header)?.[1]
  const expected = createHmac('sha256', secret).update(\`\${t}.\${body}\`).digest()
  return Math.abs(Date.now() / 1000 - Number(t)) < 300 &&
    [...header.matchAll(/v1=([0-9a-f]{64})/g)].some(([, v]) => timingSafeEqual(Buffer.from(v, 'hex'), expected))
}`

/** The signing secret, the one time it is shown. */
export function SecretReveal({ title, secret, note, onDone }: { title: string; secret: string; note?: string; onDone: () => void }) {
  const id = useId()
  return (
    <>
      <DialogHeader>
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription>
          Copy the signing secret now: it cannot be shown again. {note ?? 'Rotate it to get a new one.'}
        </DialogDescription>
      </DialogHeader>
      <div className="flex items-center gap-2 rounded-lg border bg-muted/60 py-1.5 pr-1.5 pl-3">
        <label htmlFor={id} className="sr-only">
          Signing secret
        </label>
        <input
          id={id}
          readOnly
          value={secret}
          onFocus={(e) => e.target.select()}
          className="min-w-0 flex-1 bg-transparent font-mono text-[13px] outline-none"
          data-testid="webhook-secret"
        />
        <CopyButton value={secret} label="Copy secret" />
      </div>
      <Field>
        <FieldLabel>Verifying a delivery</FieldLabel>
        <CodeBlock code={verifySnippet(secret)} label="verify.mjs" />
      </Field>
      <DialogFooter>
        <Button onClick={onDone}>Done</Button>
      </DialogFooter>
    </>
  )
}
