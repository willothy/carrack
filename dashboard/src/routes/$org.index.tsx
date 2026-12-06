import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { BoxesIcon, PlusIcon } from 'lucide-react'
import { useId, useState } from 'react'
import { Choice } from '@/components/choice'
import { FormatBadge, formatNames, VisibilityLabel } from '@/components/registry'
import { EmptyState, ErrorState, InlineError, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { RegistryFormat, Visibility } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { queries } from '@/lib/queries'
import { toast } from 'sonner'

export const Route = createFileRoute('/$org/')({
  head: () => ({ meta: [{ title: 'Registries · Carrack' }] }),
  component: Registries,
})

function Registries() {
  const scope = useOrg()
  const registries = useQuery(queries.registries(scope))
  const create = scope.isAdmin && <CreateRegistry />

  return (
    <>
      <PageHeader title="Registries" description="Each registry serves one format and has its own access rules." actions={registries.data?.length ? create : null} />
      {registries.isPending ? (
        <SkeletonRows columns={4} />
      ) : registries.isError ? (
        <ErrorState error={registries.error} retry={() => registries.refetch()} />
      ) : registries.data.length === 0 ? (
        <EmptyState icon={<BoxesIcon />} title="No registries yet" action={create}>
          {scope.isAdmin ? 'Create a registry for container images, npm packages, or crates.' : 'An org administrator can create one.'}
        </EmptyState>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Format</TableHead>
              <TableHead>Visibility</TableHead>
              <TableHead className="text-right">Created</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {registries.data.map((registry) => (
              <TableRow key={registry.id}>
                <TableCell>
                  <Link to="/$org/registries/$registry" params={{ org: scope.org.slug, registry: registry.slug }} className="flex flex-col py-0.5 outline-offset-4">
                    <span className="font-medium">{registry.slug}</span>
                    {registry.description && <span className="text-xs text-muted-foreground">{registry.description}</span>}
                  </Link>
                </TableCell>
                <TableCell>
                  <FormatBadge format={registry.format} />
                </TableCell>
                <TableCell>
                  <VisibilityLabel visibility={registry.visibility} />
                </TableCell>
                <TableCell className="text-right text-muted-foreground">
                  <RelativeTime iso={registry.created_at} />
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </>
  )
}

const slugPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

function CreateRegistry() {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const ids = { slug: useId(), description: useId() }
  const [open, setOpen] = useState(false)
  const [slug, setSlug] = useState('')
  const [format, setFormat] = useState<RegistryFormat>('oci')
  const [visibility, setVisibility] = useState<Visibility>('private')
  const [description, setDescription] = useState('')
  const slugInvalid = slug !== '' && !slugPattern.test(slug)

  const mutation = useMutation({
    mutationFn: () => scope.client.createRegistry(scope.org.slug, { slug, format, visibility, description: description.trim() || undefined }),
    onSuccess: async (registry) => {
      await queryClient.invalidateQueries({ queryKey: queries.registries(scope).queryKey })
      toast.success(`Created ${registry.slug}`)
      setOpen(false)
      navigate({ to: '/$org/registries/$registry', params: { org: scope.org.slug, registry: registry.slug }, search: { tab: 'setup' } })
    },
  })

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) {
          setSlug('')
          setDescription('')
          mutation.reset()
        }
      }}
    >
      <DialogTrigger render={<Button />}>
        <PlusIcon />
        New registry
      </DialogTrigger>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>New registry</DialogTitle>
          <DialogDescription>Choose a format; it cannot change later.</DialogDescription>
        </DialogHeader>
        <form
          id="create-registry"
          className="flex flex-col gap-5"
          onSubmit={(event) => {
            event.preventDefault()
            mutation.mutate()
          }}
        >
          <Field data-invalid={slugInvalid || undefined}>
            <FieldLabel htmlFor={ids.slug}>Name</FieldLabel>
            <Input id={ids.slug} value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="containers" autoFocus spellCheck={false} aria-invalid={slugInvalid || undefined} className="font-mono" />
            {slugInvalid ? (
              <FieldError>Use 1-63 lowercase letters, digits, or inner dashes.</FieldError>
            ) : (
              <FieldDescription>Lowercase letters, digits, and inner dashes. It appears in every client URL.</FieldDescription>
            )}
          </Field>
          <Field>
            <FieldLabel>Format</FieldLabel>
            <Choice label="Format" value={format} onChange={setFormat} options={(['oci', 'npm', 'cargo', 'pypi', 'go', 'maven', 'luarocks'] as const).map((f) => ({ value: f, label: formatNames[f] }))} />
          </Field>
          <Field>
            <FieldLabel>Visibility</FieldLabel>
            <Choice
              label="Visibility"
              value={visibility}
              onChange={setVisibility}
              options={[
                { value: 'private', label: 'Private' },
                { value: 'public', label: 'Public' },
              ]}
            />
            <FieldDescription>
              {visibility === 'public' ? 'Anyone can pull without a token. Publishing still needs one.' : 'Only tokens with a grant on this registry can read it.'}
            </FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor={ids.description}>Description</FieldLabel>
            <Input id={ids.description} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Service images" />
            <FieldDescription>Optional.</FieldDescription>
          </Field>
          <InlineError error={mutation.error} />
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={() => setOpen(false)}>
            Cancel
          </Button>
          <Button type="submit" form="create-registry" disabled={mutation.isPending || !slug || slugInvalid}>
            {mutation.isPending && <Spinner />}
            Create registry
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
