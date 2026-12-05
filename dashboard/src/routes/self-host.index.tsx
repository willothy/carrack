import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link, useNavigate } from '@tanstack/react-router'
import { ChevronRightIcon, PlusIcon, ServerIcon } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { freshTokens, TenantStatusBadge } from '@/components/self-host'
import { EmptyState, InlineError, PageHeader } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import type { CloudTenant } from '@/lib/cloud'
import { useCloud, useTarget } from '@/lib/context'
import { slugify, tenantSlugPattern } from '@/lib/format'

export const Route = createFileRoute('/self-host/')({
  component: SelfHostPage,
})

function SelfHostPage() {
  const { me } = useCloud()
  const { cloud } = useTarget()
  const tenants = [...me.tenants].sort((a, b) => a.slug.localeCompare(b.slug))
  return (
    <>
      <PageHeader
        title="Self-host Carrack"
        description={`Run Carrack on your own infrastructure and keep signing in with Carrack Cloud. Each server gets its own dashboard${cloud?.tenantDomain ? ` at <name>.${cloud.tenantDomain}` : ''}.`}
        actions={tenants.length > 0 && <CreateServer />}
      />
      {tenants.length === 0 ? (
        <EmptyState icon={<ServerIcon />} title="No self-hosted servers yet" action={<CreateServer />}>
          Register a server to get a one-time registration token and a docker run command that connects it to Carrack Cloud.
        </EmptyState>
      ) : (
        <ul className="divide-y overflow-hidden rounded-lg border bg-card">
          {tenants.map((tenant) => (
            <TenantRow key={tenant.slug} tenant={tenant} />
          ))}
        </ul>
      )}
    </>
  )
}

function TenantRow({ tenant }: { tenant: CloudTenant }) {
  const { client, cloudUrl } = useCloud()
  const { cloud } = useTarget()
  const status = useQuery({
    queryKey: ['cloud', cloudUrl, 'status', tenant.slug],
    queryFn: () => client.status(tenant.slug),
    refetchInterval: (query) => (query.state.data?.state === 'active' ? 30_000 : 5_000),
  })
  const host = cloud?.tenantDomain ? `${tenant.slug}.${cloud.tenantDomain}` : tenant.slug
  return (
    <li>
      <Link
        to="/self-host/$slug"
        params={{ slug: tenant.slug }}
        className="group flex items-center gap-3 px-4 py-3 outline-offset-[-2px] transition-colors duration-150 hover:bg-muted/60"
      >
        <span className="grid size-8 shrink-0 place-items-center rounded-md border bg-background text-muted-foreground">
          <ServerIcon className="size-4" />
        </span>
        <span className="flex min-w-0 flex-1 flex-col">
          <span className="truncate text-sm font-medium">{tenant.display_name || tenant.slug}</span>
          <span className="truncate font-mono text-xs text-muted-foreground">{host}</span>
        </span>
        <TenantStatusBadge state={status.data?.state ?? tenant.state} />
        <ChevronRightIcon className="size-4 text-muted-foreground transition-transform duration-150 ease-out group-hover:translate-x-0.5" />
      </Link>
    </li>
  )
}

function CreateServer() {
  const { client, cloudUrl } = useCloud()
  const { cloud } = useTarget()
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const ids = { name: useId(), slug: useId() }
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugEdited, setSlugEdited] = useState(false)
  const effectiveSlug = slugEdited ? slug : slugify(name)
  const slugValid = tenantSlugPattern.test(effectiveSlug)

  const create = useMutation({
    mutationFn: () => client.createTenant({ slug: effectiveSlug, display_name: name.trim() }),
    onSuccess: async ({ tenant, registration_token }) => {
      freshTokens.set(tenant.slug, registration_token)
      await queryClient.invalidateQueries({ queryKey: ['cloud', cloudUrl, 'me'] })
      setOpen(false)
      await navigate({ to: '/self-host/$slug', params: { slug: tenant.slug } })
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (name.trim() && slugValid) create.mutate()
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) {
          setName('')
          setSlug('')
          setSlugEdited(false)
          create.reset()
        }
      }}
    >
      <DialogTrigger render={<Button />}>
        <PlusIcon />
        Register a server
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Register a server</DialogTitle>
          <DialogDescription>Next you get a registration token and the command that starts the server.</DialogDescription>
        </DialogHeader>
        <form id="create-server" className="flex flex-col gap-4" onSubmit={submit}>
          <Field>
            <FieldLabel htmlFor={ids.name}>Name</FieldLabel>
            <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme" autoFocus />
          </Field>
          <Field data-invalid={(effectiveSlug && !slugValid) || undefined}>
            <FieldLabel htmlFor={ids.slug}>Dashboard address</FieldLabel>
            <div className="flex items-center overflow-hidden rounded-lg border border-input bg-transparent focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/50 dark:bg-input/30">
              <input
                id={ids.slug}
                value={effectiveSlug}
                onChange={(e) => {
                  setSlugEdited(true)
                  setSlug(e.target.value.toLowerCase())
                }}
                placeholder="acme"
                spellCheck={false}
                aria-invalid={(effectiveSlug && !slugValid) || undefined}
                className="h-8 min-w-0 flex-1 bg-transparent px-2.5 font-mono text-sm outline-none"
              />
              {cloud?.tenantDomain && <span className="border-l bg-muted/60 px-2.5 py-1.5 font-mono text-xs text-muted-foreground">.{cloud.tenantDomain}</span>}
            </div>
            <FieldDescription>
              {effectiveSlug && !slugValid ? 'Use 3 to 40 lowercase letters, digits, and dashes, starting and ending with a letter or digit.' : 'Where your team opens this server’s dashboard.'}
            </FieldDescription>
          </Field>
          <InlineError error={create.error} />
        </form>
        <DialogFooter>
          <Button type="submit" form="create-server" disabled={create.isPending || !name.trim() || !slugValid}>
            {create.isPending && <Spinner />}
            Register
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
