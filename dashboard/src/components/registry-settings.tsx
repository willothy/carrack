import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { useId, useState } from 'react'
import { toast } from 'sonner'
import { Mono } from '@/components/copy'
import { FormatBadge, VisibilityLabel } from '@/components/registry'
import { InlineError } from '@/components/states'
import { RelativeTime } from '@/components/time'
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from '@/components/ui/alert-dialog'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Field, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import type { Registry } from '@/lib/api'
import { useOrg } from '@/lib/context'

/** A registry's details and, for org admins, the danger zone. */
export function RegistrySettings({ registry }: { registry: Registry }) {
  const rows: [string, React.ReactNode][] = [
    ['Name', <Mono key="slug">{registry.slug}</Mono>],
    ['Format', <FormatBadge key="format" format={registry.format} />],
    ['Visibility', <VisibilityLabel key="visibility" visibility={registry.visibility} />],
    ['Created', <RelativeTime key="created" iso={registry.created_at} />],
  ]
  return (
    <div className="flex flex-col gap-6">
      <Card>
        <CardHeader>
          <CardTitle>Details</CardTitle>
          <CardDescription>The format and name are fixed when a registry is created.</CardDescription>
        </CardHeader>
        <CardContent>
          <dl className="grid grid-cols-[8rem_1fr] gap-y-2.5 text-sm">
            {rows.map(([label, value]) => (
              <div key={label} className="contents">
                <dt className="text-muted-foreground">{label}</dt>
                <dd>{value}</dd>
              </div>
            ))}
          </dl>
        </CardContent>
      </Card>
      <Card className="ring-destructive/30">
        <CardHeader>
          <CardTitle>Danger zone</CardTitle>
          <CardDescription>Deleting a registry cannot be undone.</CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <p className="text-sm text-muted-foreground">
            Deletes every package, version, tag, and cache entry in <span className="font-mono text-foreground">{registry.slug}</span>.
          </p>
          <DeleteRegistry registry={registry} />
        </CardContent>
      </Card>
    </div>
  )
}

function DeleteRegistry({ registry }: { registry: Registry }) {
  const { org, client } = useOrg()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [typed, setTyped] = useState('')
  const inputId = useId()
  const remove = useMutation({
    mutationFn: () => client.deleteRegistry(org.slug, registry.slug),
    onSuccess: async () => {
      setOpen(false)
      queryClient.removeQueries({ queryKey: [org.slug, 'registries', registry.slug] })
      await queryClient.invalidateQueries({ queryKey: [org.slug, 'registries'] })
      toast.success(`Deleted ${registry.slug}`)
      await navigate({ to: '/$org', params: { org: org.slug } })
    },
  })
  const confirmed = typed === registry.slug
  return (
    <AlertDialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) {
          setTyped('')
          remove.reset()
        }
      }}
    >
      <AlertDialogTrigger render={<Button variant="destructive" className="shrink-0" />}>Delete registry</AlertDialogTrigger>
      <AlertDialogContent>
        <form
          className="contents"
          onSubmit={(event) => {
            event.preventDefault()
            if (confirmed && !remove.isPending) remove.mutate()
          }}
        >
          <AlertDialogHeader>
            <AlertDialogTitle>Delete {registry.slug}?</AlertDialogTitle>
            <AlertDialogDescription render={<div />}>
              <p>This permanently deletes:</p>
              <ul className="mt-1.5 list-disc pl-5">
                <li>every package, version, and tag in the registry</li>
                <li>its pull-through cache entries and its retention and other registry policies</li>
              </ul>
              <p className="mt-2.5">
                Tokens with a grant for exactly this registry are revoked, teams lose those grants, trust policies that name it are deleted,
                and webhooks filtered to it are turned off, so a new registry with the same name starts with no access. Blobs no other
                registry uses are freed by the next garbage collection.
              </p>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <Field>
            <FieldLabel htmlFor={inputId}>
              Type <span className="font-mono font-semibold">{registry.slug}</span> to confirm
            </FieldLabel>
            <Input id={inputId} value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} autoFocus />
          </Field>
          <InlineError error={remove.error} />
          <AlertDialogFooter>
            <AlertDialogCancel type="button">Cancel</AlertDialogCancel>
            <Button type="submit" variant="destructive" disabled={!confirmed || remove.isPending}>
              {remove.isPending && <Spinner />}
              Delete registry
            </Button>
          </AlertDialogFooter>
        </form>
      </AlertDialogContent>
    </AlertDialog>
  )
}
