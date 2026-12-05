import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, Link, Navigate, useNavigate } from '@tanstack/react-router'
import { BuildingIcon, ChevronRightIcon, MailIcon, PlusIcon } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { toast } from 'sonner'
import { AppShell, HomeNav, OrgTile } from '@/components/shell'
import { afterSignInKey } from './$org'
import { EmptyState, ErrorState, InlineError, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { createClient, isMissingEndpoint, type MyInvitation } from '@/lib/api'
import { useTarget } from '@/lib/context'
import { slugify, slugPattern } from '@/lib/format'
import { type Credential, refreshCredential, useCredentials } from '@/lib/session'

/**
 * Every org the tab's credentials reach, in the same shell as the orgs themselves: where a Gantry Cloud sign-in
 * lands, with the invitations waiting for the person and, on the hosted dashboard, a way to create an org. A server
 * with a single org skips it (see the index route) unless someone asks for it from the org switcher.
 */
export const Route = createFileRoute('/orgs')({
  ssr: false,
  validateSearch: (search: Record<string, unknown>): { create?: boolean; all?: boolean } => ({
    create: search.create === true || search.create === '1' ? true : undefined,
    all: search.all === true || search.all === 1 || search.all === '1' ? true : undefined,
  }),
  head: () => ({ meta: [{ title: 'Organizations · Gantry' }] }),
  component: OrgsPage,
})

function OrgsPage() {
  const target = useTarget()
  const credentials = useCredentials(target.apiUrl)
  const search = Route.useSearch()
  const credential = credentials.find((c) => c.kind === 'user') ?? credentials[0]
  if (!credential) return <Navigate to="/sign-in" search={{}} replace />
  const after = sessionStorage.getItem(afterSignInKey)
  if (after) {
    sessionStorage.removeItem(afterSignInKey)
    if (credentials.some((c) => c.actsIn.includes(after))) return <Navigate to="/$org" params={{ org: after }} replace />
  }
  // A self-hosted server with one org has nothing to choose between, unless someone asked for the list.
  const slugs = new Set(credentials.flatMap((c) => c.memberships.map((m) => m.org.slug)))
  const only = slugs.size === 1 ? [...slugs][0] : undefined
  if (target.mode === 'self-hosted' && only && !search.all && credentials.some((c) => c.actsIn.includes(only))) {
    return <Navigate to="/$org" params={{ org: only }} replace />
  }
  return (
    <AppShell nav={<HomeNav />}>
      <Picker credential={credential} />
    </AppShell>
  )
}

function Picker({ credential }: { credential: Credential }) {
  const target = useTarget()
  const search = Route.useSearch()
  const canCreate = target.mode === 'hosted' && credential.kind === 'user'
  const invitations = useQuery({
    queryKey: ['my-invitations', target.apiUrl, credential.token],
    queryFn: () => createClient(target.apiUrl, { token: credential.token }).myInvitations(),
    enabled: credential.kind === 'user',
    retry: false,
  })
  // Memberships change outside this tab (an admin adds you, another tab creates an org), so reread them here.
  useQuery({
    queryKey: ['memberships', target.apiUrl, credential.token],
    queryFn: () => refreshCredential(target.apiUrl, credential, target.mode !== 'self-hosted'),
    staleTime: 0,
    retry: false,
  })
  const pending = invitations.data ?? []
  const memberships = [...credential.memberships].sort((a, b) => (a.org.name || a.org.slug).localeCompare(b.org.name || b.org.slug))

  return (
    <>
      <PageHeader
        title="Choose an organization"
        description={target.mode === 'linked' ? `Organizations on ${new URL(target.registryUrl).host}.` : 'Every organization you belong to on Gantry.'}
        actions={canCreate && <CreateOrg defaultOpen={search.create === true} />}
      />
      <div className="flex flex-col gap-8">
        {invitations.isError && !isMissingEndpoint(invitations.error) && <ErrorState error={invitations.error} retry={() => invitations.refetch()} />}
        {pending.length > 0 && (
          <section aria-labelledby="invitations-heading" className="flex flex-col gap-3">
            <h2 id="invitations-heading" className="text-sm font-medium">
              Invitations
            </h2>
            <ul className="divide-y overflow-hidden rounded-lg border border-primary/25 bg-primary-soft/40">
              {pending.map((invitation) => (
                <InvitationRow key={invitation.id} credential={credential} invitation={invitation} />
              ))}
            </ul>
          </section>
        )}
        <section aria-labelledby="orgs-heading" className="flex flex-col gap-3">
          {(pending.length > 0 || memberships.length > 0) && (
            <h2 id="orgs-heading" className="text-sm font-medium">
              Your organizations
            </h2>
          )}
          {invitations.isPending && credential.kind === 'user' && memberships.length === 0 ? (
            <SkeletonRows rows={2} columns={2} />
          ) : memberships.length === 0 ? (
            pending.length === 0 && (
              <EmptyState icon={<BuildingIcon />} title="You are not in an organization yet">
                {canCreate
                  ? 'Create one to start publishing packages, or ask an admin of an existing organization to invite you.'
                  : 'Ask an administrator of this server to invite you. Invitations show up here.'}
              </EmptyState>
            )
          ) : (
            <ul className="divide-y overflow-hidden rounded-lg border bg-card">
              {memberships.map((m) => (
                <li key={m.org.slug}>
                  <Link
                    to="/$org"
                    params={{ org: m.org.slug }}
                    className="group flex items-center gap-3 px-4 py-3 outline-offset-[-2px] transition-colors duration-150 hover:bg-muted/60"
                  >
                    <OrgTile name={m.org.name || m.org.slug} />
                    <span className="flex min-w-0 flex-1 flex-col">
                      <span className="truncate text-sm font-medium">{m.org.name || m.org.slug}</span>
                      <span className="truncate font-mono text-xs text-muted-foreground">{m.org.slug}</span>
                    </span>
                    {m.sso_required && (
                      <Badge variant="secondary" title="This org requires signing in through your company's single sign-on. Sign out and sign in with company SSO.">
                        Requires company SSO
                      </Badge>
                    )}
                    <Badge variant={m.role === 'admin' ? 'info' : 'secondary'}>{m.role === 'admin' ? 'Admin' : 'Member'}</Badge>
                    <ChevronRightIcon className="size-4 text-muted-foreground transition-transform duration-150 ease-out group-hover:translate-x-0.5" />
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </>
  )
}

function InvitationRow({ credential, invitation }: { credential: Credential; invitation: MyInvitation }) {
  const target = useTarget()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const accept = useMutation({
    mutationFn: async () => {
      await createClient(target.apiUrl, { token: credential.token }).acceptInvitation(invitation.id)
      await refreshCredential(target.apiUrl, credential, target.mode !== 'self-hosted')
    },
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['my-invitations'] })
      toast.success(`Joined ${invitation.org.name || invitation.org.slug}`)
      await navigate({ to: '/$org', params: { org: invitation.org.slug } })
    },
  })
  const name = invitation.org.name || invitation.org.slug
  return (
    <li className="flex flex-wrap items-center gap-3 px-4 py-3">
      <OrgTile name={name} />
      <div className="flex min-w-0 flex-1 flex-col">
        <span className="truncate text-sm font-medium">{name}</span>
        <span className="text-xs text-muted-foreground">
          {invitation.invited_by ? `${invitation.invited_by.name || invitation.invited_by.email} invited you` : 'You are invited'} as{' '}
          {invitation.role === 'admin' ? 'an admin' : 'a member'}
          {invitation.teams.length > 0 && ` of ${invitation.teams.join(', ')}`}
          {invitation.expires_at && (
            <>
              {' · expires '}
              <RelativeTime iso={invitation.expires_at} />
            </>
          )}
        </span>
        <InlineError error={accept.error} />
      </div>
      <Button size="sm" disabled={accept.isPending} onClick={() => accept.mutate()} aria-label={`Accept the invitation to ${name}`}>
        {accept.isPending ? <Spinner /> : <MailIcon />}
        Accept
      </Button>
    </li>
  )
}

function CreateOrg({ defaultOpen = false }: { defaultOpen?: boolean }) {
  const target = useTarget()
  const credentials = useCredentials(target.apiUrl)
  const credential = credentials.find((c) => c.kind === 'user')
  const navigate = useNavigate()
  const ids = { name: useId(), slug: useId() }
  const [open, setOpen] = useState(defaultOpen)
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [slugEdited, setSlugEdited] = useState(false)
  const effectiveSlug = slugEdited ? slug : slugify(name)
  const slugValid = slugPattern.test(effectiveSlug)

  const create = useMutation({
    mutationFn: async () => {
      if (!credential) throw new Error('Sign in with Gantry Cloud to create an organization.')
      const org = await createClient(target.apiUrl, { token: credential.token }).createOrg({ slug: effectiveSlug, name: name.trim() })
      await refreshCredential(target.apiUrl, credential, true)
      return org
    },
    onSuccess: async (org) => {
      toast.success(`Created ${org.name || org.slug}`)
      setOpen(false)
      await navigate({ to: '/$org', params: { org: org.slug } })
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
          if (defaultOpen) navigate({ to: '/orgs', search: {}, replace: true })
        }
      }}
    >
      <DialogTrigger render={<Button />}>
        <PlusIcon />
        Create an org
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Create an organization</DialogTitle>
          <DialogDescription>You become its administrator. Invite your team once it exists.</DialogDescription>
        </DialogHeader>
        <form id="create-org" className="flex flex-col gap-4" onSubmit={submit}>
          <Field>
            <FieldLabel htmlFor={ids.name}>Name</FieldLabel>
            <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="Acme Inc." autoFocus autoComplete="organization" />
          </Field>
          <Field data-invalid={(effectiveSlug && !slugValid) || undefined}>
            <FieldLabel htmlFor={ids.slug}>Short name</FieldLabel>
            <Input
              id={ids.slug}
              value={effectiveSlug}
              onChange={(e) => {
                setSlugEdited(true)
                setSlug(e.target.value.toLowerCase())
              }}
              placeholder="acme"
              className="font-mono"
              spellCheck={false}
              aria-invalid={(effectiveSlug && !slugValid) || undefined}
            />
            <FieldDescription>
              {effectiveSlug && !slugValid
                ? 'Use lowercase letters, digits, and dashes, starting and ending with a letter or digit.'
                : `In registry URLs: ${new URL(target.registryUrl).host}/${effectiveSlug || 'acme'}/…`}
            </FieldDescription>
          </Field>
          <InlineError error={create.error} />
        </form>
        <DialogFooter>
          <Button type="submit" form="create-org" disabled={create.isPending || !name.trim() || !slugValid}>
            {create.isPending && <Spinner />}
            Create organization
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
