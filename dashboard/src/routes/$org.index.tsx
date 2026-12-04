import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { useId, useState } from 'react'
import { Dialog } from '../components/dialog'
import { BoxIcon, PlusIcon } from '../components/icons'
import { FormatBadge, formatNames, VisibilityLabel } from '../components/registry'
import { EmptyState, ErrorState, InlineError, PageHeader, SkeletonRows } from '../components/states'
import { RelativeTime } from '../components/time'
import { toast } from '../components/toast'
import { Button, Field, Input, Segmented, Table, Td, Th } from '../components/ui'
import type { RegistryFormat, Visibility } from '../lib/api'
import { useOrg } from '../lib/context'
import { queries } from '../lib/queries'

export const Route = createFileRoute('/$org/')({
  head: () => ({ meta: [{ title: 'Registries · Gantry' }] }),
  component: Registries,
})

function Registries() {
  const scope = useOrg()
  const registries = useQuery(queries.registries(scope))
  const [creating, setCreating] = useState(false)
  const create = scope.isAdmin && (
    <Button variant="primary" onClick={() => setCreating(true)}>
      <PlusIcon size={14} />
      New registry
    </Button>
  )

  return (
    <>
      <PageHeader title="Registries" description="Each registry serves one format and has its own access rules." actions={registries.data?.length ? create : null} />
      {registries.isPending ? (
        <SkeletonRows columns={4} />
      ) : registries.isError ? (
        <ErrorState error={registries.error} retry={() => registries.refetch()} />
      ) : registries.data.length === 0 ? (
        <EmptyState icon={<BoxIcon size={18} />} title="No registries yet" action={create}>
          {scope.isAdmin ? 'Create a registry for container images, npm packages, or crates.' : 'An org administrator can create one.'}
        </EmptyState>
      ) : (
        <Table>
          <thead>
            <tr>
              <Th>Name</Th>
              <Th>Format</Th>
              <Th>Visibility</Th>
              <Th className="text-right">Created</Th>
            </tr>
          </thead>
          <tbody>
            {registries.data.map((registry) => (
              <tr key={registry.id} className="transition-colors duration-100 hover:bg-hover/60">
                <Td>
                  <Link
                    to="/$org/registries/$registry"
                    params={{ org: scope.org.slug, registry: registry.slug }}
                    className="flex flex-col py-1 outline-offset-4"
                  >
                    <span className="font-medium text-fg">{registry.slug}</span>
                    {registry.description && <span className="text-xs text-muted">{registry.description}</span>}
                  </Link>
                </Td>
                <Td>
                  <FormatBadge format={registry.format} />
                </Td>
                <Td>
                  <VisibilityLabel visibility={registry.visibility} />
                </Td>
                <Td className="text-right text-muted">
                  <RelativeTime iso={registry.created_at} />
                </Td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
      <CreateRegistry open={creating} onOpenChange={setCreating} />
    </>
  )
}

const slugPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/

function CreateRegistry({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const ids = { slug: useId(), description: useId() }
  const [slug, setSlug] = useState('')
  const [format, setFormat] = useState<RegistryFormat>('oci')
  const [visibility, setVisibility] = useState<Visibility>('private')
  const [description, setDescription] = useState('')
  const slugInvalid = slug !== '' && !slugPattern.test(slug)

  const mutation = useMutation({
    mutationFn: () => scope.client.createRegistry(scope.org.slug, { slug, format, visibility, description: description.trim() || undefined }),
    onSuccess: async (registry) => {
      await queryClient.invalidateQueries({ queryKey: queries.registries(scope).queryKey })
      toast(`Created ${registry.slug}`)
      onOpenChange(false)
      navigate({ to: '/$org/registries/$registry', params: { org: scope.org.slug, registry: registry.slug }, search: { tab: 'setup' } })
    },
  })

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        onOpenChange(next)
        if (!next) {
          setSlug('')
          setDescription('')
          mutation.reset()
        }
      }}
      title="New registry"
      description="Choose a format; it cannot change later."
      footer={
        <>
          <Button onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button variant="primary" type="submit" form="create-registry" pending={mutation.isPending} disabled={!slug || slugInvalid}>
            Create registry
          </Button>
        </>
      }
    >
      <form
        id="create-registry"
        className="flex flex-col gap-4"
        onSubmit={(event) => {
          event.preventDefault()
          mutation.mutate()
        }}
      >
        <Field label="Name" htmlFor={ids.slug} hint="Lowercase letters, digits, and inner dashes. It appears in every client URL." error={slugInvalid && 'Use 1-63 lowercase letters, digits, or inner dashes.'}>
          <Input id={ids.slug} value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="containers" autoFocus spellCheck={false} aria-invalid={slugInvalid || undefined} className="font-mono" />
        </Field>
        <div className="flex flex-col gap-1.5">
          <span className="text-[13px] font-medium">Format</span>
          <Segmented label="Format" value={format} onChange={setFormat} options={(['oci', 'npm', 'cargo'] as const).map((f) => ({ value: f, label: formatNames[f] }))} />
        </div>
        <div className="flex flex-col gap-1.5">
          <span className="text-[13px] font-medium">Visibility</span>
          <Segmented
            label="Visibility"
            value={visibility}
            onChange={setVisibility}
            options={[
              { value: 'private', label: 'Private' },
              { value: 'public', label: 'Public' },
            ]}
          />
          <p className="text-xs text-muted">
            {visibility === 'public' ? 'Anyone can pull without a token. Publishing still needs one.' : 'Only tokens with a grant on this registry can read it.'}
          </p>
        </div>
        <Field label="Description" htmlFor={ids.description} hint="Optional.">
          <Input id={ids.description} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="Service images" />
        </Field>
        <InlineError error={mutation.error} />
      </form>
    </Dialog>
  )
}
