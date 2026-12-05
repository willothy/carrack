import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { EllipsisIcon, PlusIcon, UsersIcon } from 'lucide-react'
import { type ReactElement, useId, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm'
import { Avatar } from '@/components/avatar'
import { Mono } from '@/components/copy'
import { Domains, Invitations } from '@/components/invitations'
import { emptyGrant, GrantsEditor, grantsError, GrantSummary } from '@/components/grants'
import { EmptyState, InlineError, PageHeader, QueryFailure, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuGroup, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Field, FieldDescription, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { type Grant, isMissingEndpoint, type Member, type Role, type Team } from '@/lib/api'
import { useOrg, useTarget } from '@/lib/context'
import { queries } from '@/lib/queries'
import { cn } from '@/lib/utils'

type Tab = 'members' | 'teams' | 'invitations' | 'domains'
const tabs: Tab[] = ['members', 'teams', 'invitations', 'domains']

export const Route = createFileRoute('/$org/members')({
  validateSearch: (search: Record<string, unknown>): { tab?: Tab } => ({
    tab: tabs.includes(search.tab as Tab) && search.tab !== 'members' ? (search.tab as Tab) : undefined,
  }),
  head: () => ({ meta: [{ title: 'Members · Carrack' }] }),
  component: MembersPage,
})

const roles = [
  { value: 'member', label: 'Member' },
  { value: 'admin', label: 'Admin' },
]

/** Invitations and auto-join domains are for org admins, on servers that have them. */
function MembersPage() {
  const scope = useOrg()
  const { mode } = useTarget()
  const { tab = 'members' } = Route.useSearch()
  const navigate = useNavigate({ from: Route.fullPath })
  const invitations = useQuery({ ...queries.invitations(scope), enabled: scope.isAdmin })
  const domains = useQuery({ ...queries.domains(scope), enabled: scope.isAdmin })
  const available = (query: { isPending: boolean; isError: boolean; error: unknown }) => scope.isAdmin && !query.isPending && !(query.isError && isMissingEndpoint(query.error))
  const description =
    mode === 'self-hosted'
      ? 'People who sign in with single sign-on. Admins manage the org; members get access through their teams.'
      : 'People who joined through an invitation or an auto-join domain. Admins manage the org; members get access through their teams.'
  return (
    <>
      <PageHeader title="Members" description={description} />
      <Tabs value={tab} onValueChange={(next) => navigate({ search: { tab: next === 'members' ? undefined : (next as Tab) }, replace: true })} className="gap-5">
        <TabsList variant="line">
          <TabsTrigger value="members">Members</TabsTrigger>
          <TabsTrigger value="teams">Teams</TabsTrigger>
          {available(invitations) && (
            <TabsTrigger value="invitations">
              Invitations
              {invitations.data && invitations.data.length > 0 && (
                <Badge variant="secondary" className="ml-1 h-4 px-1 tabular-nums">
                  {invitations.data.length}
                </Badge>
              )}
            </TabsTrigger>
          )}
          {available(domains) && <TabsTrigger value="domains">Auto-join domains</TabsTrigger>}
        </TabsList>
        <TabsContent value="members">
          <Members />
        </TabsContent>
        <TabsContent value="teams">
          <Teams />
        </TabsContent>
        <TabsContent value="invitations">
          <Invitations />
        </TabsContent>
        <TabsContent value="domains">
          <Domains />
        </TabsContent>
      </Tabs>
    </>
  )
}

function Members() {
  const scope = useOrg()
  const { mode } = useTarget()
  const queryClient = useQueryClient()
  const members = useQuery(queries.members(scope))
  const setRole = useMutation({
    mutationFn: ({ id, role }: { id: string; role: Role }) => scope.client.setMemberRole(scope.org.slug, id, role),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: queries.members(scope).queryKey }),
  })

  if (members.isPending) return <SkeletonRows columns={4} />
  if (members.isError) return <QueryFailure feature="Members" icon={<UsersIcon />} error={members.error} retry={() => members.refetch()} />
  if (members.data.length === 0) {
    return (
      <EmptyState icon={<UsersIcon />} title="No members yet">
        {mode === 'self-hosted'
          ? 'People join the org the first time they sign in with single sign-on, or when they accept an invitation.'
          : 'People join when they accept an invitation, or sign in with an email at an auto-join domain.'}
      </EmptyState>
    )
  }
  return (
    <div className="flex flex-col gap-3">
      <InlineError error={setRole.error} />
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Person</TableHead>
            <TableHead>Role</TableHead>
            <TableHead>Status</TableHead>
            <TableHead>Joined</TableHead>
            <TableHead>Last sign-in</TableHead>
            <TableHead>
              <span className="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {members.data.map((m) => (
            <TableRow key={m.user.id} data-testid={`member-${m.user.email}`} className={cn((m.suspended_at || m.user.suspended_at) && 'text-muted-foreground')}>
              <TableCell className="py-2.5">
                <div className="flex items-center gap-3">
                  <Avatar id={m.user.avatar_seed ?? m.user.id} />
                  <div className="flex min-w-0 flex-col">
                    <span className="font-medium">{m.user.name || m.user.email}</span>
                    {m.user.name && <span className="text-xs text-muted-foreground">{m.user.email}</span>}
                  </div>
                </div>
              </TableCell>
              <TableCell>
                {scope.isAdmin ? (
                  <Select items={roles} value={m.role} disabled={setRole.isPending} onValueChange={(role) => setRole.mutate({ id: m.user.id, role: role as Role })}>
                    <SelectTrigger aria-label={`Role for ${m.user.email}`} size="sm" className="w-28 bg-card">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {roles.map((r) => (
                        <SelectItem key={r.value} value={r.value}>
                          {r.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : (
                  <Badge variant={m.role === 'admin' ? 'info' : 'secondary'}>{m.role === 'admin' ? 'Admin' : 'Member'}</Badge>
                )}
              </TableCell>
              <TableCell>
                <MemberStatus member={m} />
              </TableCell>
              <TableCell className="text-muted-foreground">
                <RelativeTime iso={m.created_at} />
              </TableCell>
              <TableCell className="text-muted-foreground">
                <RelativeTime iso={m.user.last_login_at} fallback="Never" />
              </TableCell>
              <TableCell className="text-right">{scope.isAdmin && <MemberActions member={m} />}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

function MemberStatus({ member }: { member: Member }) {
  const badges = []
  if (member.user.suspended_at) {
    badges.push(
      <Badge key="account" variant="destructive" title="An instance administrator suspended this account on the whole server">
        Account suspended
      </Badge>,
    )
  } else if (member.suspended_at) {
    badges.push(
      <Badge key="suspended" variant="warning">
        Suspended
      </Badge>,
    )
  } else if (member.pending) {
    badges.push(
      <Badge key="pending" variant="secondary" title="Provisioned by SCIM; joins at their first sign-in">
        Pending
      </Badge>,
    )
  } else {
    badges.push(
      <Badge key="active" variant="success">
        Active
      </Badge>,
    )
  }
  if (member.scim) {
    badges.push(
      <Badge key="scim" variant="outline" title={`SCIM userName ${member.scim.user_name}`}>
        SCIM
      </Badge>,
    )
  }
  return <div className="flex flex-wrap gap-1">{badges}</div>
}

type MemberAction = 'suspend' | 'reactivate' | 'remove' | 'suspend-account' | 'reactivate-account' | 'delete-account'

/** Suspend, reactivate, or remove a member, each behind a confirmation; instance administrators also act on the account. */
function MemberActions({ member }: { member: Member }) {
  const scope = useOrg()
  const { mode } = useTarget()
  const queryClient = useQueryClient()
  const [action, setAction] = useState<MemberAction | null>(null)
  const email = member.user.email
  const run = useMutation({
    mutationFn: async (which: MemberAction) => {
      const { client, org } = scope
      const id = member.user.id
      switch (which) {
        case 'suspend':
          return client.suspendMember(org.slug, id)
        case 'reactivate':
          return client.reactivateMember(org.slug, id)
        case 'remove':
          return client.removeMember(org.slug, id)
        case 'suspend-account':
          return client.suspendUser(id)
        case 'reactivate-account':
          return client.reactivateUser(id)
        case 'delete-account':
          return client.deleteUser(id)
      }
    },
    onSuccess: async (_, which) => {
      await queryClient.invalidateQueries({ queryKey: queries.members(scope).queryKey })
      toast.success(copy[which].done)
      setAction(null)
    },
  })
  const copy: Record<MemberAction, { title: string; description: string; confirm: string; done: string }> = {
    suspend: {
      title: `Suspend ${email}?`,
      description:
        'They keep their role and teams but lose access to this org now: their sessions and personal access tokens for it are revoked. Reactivating restores the membership; revoked tokens stay revoked.',
      confirm: 'Suspend member',
      done: `Suspended ${email}`,
    },
    reactivate: {
      title: `Reactivate ${email}?`,
      description: 'They get their role and teams back. Tokens revoked by the suspension stay revoked, so they need to sign in again and create new ones.',
      confirm: 'Reactivate member',
      done: `Reactivated ${email}`,
    },
    remove: {
      title: `Remove ${email}?`,
      description:
        mode === 'self-hosted'
          ? 'They lose access to the org and its registries, and their sessions and personal access tokens for it are revoked. Signing in again with single sign-on adds them back with the default role.'
          : 'They lose access to the org and its registries, and their personal access tokens for it are revoked. They need a new invitation to come back, unless their email domain auto-joins.',
      confirm: 'Remove member',
      done: `Removed ${email}`,
    },
    'suspend-account': {
      title: `Suspend the account ${email} on this server?`,
      description: 'Every session and personal access token they hold, in every org, is revoked, and they cannot sign in until an instance administrator reactivates them.',
      confirm: 'Suspend account',
      done: `Suspended the account ${email}`,
    },
    'reactivate-account': {
      title: `Reactivate the account ${email}?`,
      description: 'They can sign in again, with their memberships as they were. Revoked tokens stay revoked.',
      confirm: 'Reactivate account',
      done: `Reactivated the account ${email}`,
    },
    'delete-account': {
      title: `Delete the account ${email}?`,
      description: 'They are removed from every org on this server and their tokens are revoked. Signing in again creates a new, empty account.',
      confirm: 'Delete account',
      done: `Deleted the account ${email}`,
    },
  }
  const instanceAdmin = scope.credential.instanceAdmin === true
  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger render={<Button size="icon-sm" variant="ghost" aria-label={`Actions for ${email}`} />}>
          <EllipsisIcon />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="min-w-52">
          <DropdownMenuGroup>
            {member.suspended_at ? (
              <DropdownMenuItem onClick={() => setAction('reactivate')}>Reactivate</DropdownMenuItem>
            ) : (
              <DropdownMenuItem onClick={() => setAction('suspend')}>Suspend</DropdownMenuItem>
            )}
            <DropdownMenuItem variant="destructive" onClick={() => setAction('remove')}>
              Remove from org
            </DropdownMenuItem>
          </DropdownMenuGroup>
          {instanceAdmin && (
            <>
              <DropdownMenuSeparator />
              <DropdownMenuGroup>
                <DropdownMenuLabel>Whole server</DropdownMenuLabel>
                {member.user.suspended_at ? (
                  <DropdownMenuItem onClick={() => setAction('reactivate-account')}>Reactivate account</DropdownMenuItem>
                ) : (
                  <DropdownMenuItem onClick={() => setAction('suspend-account')}>Suspend account</DropdownMenuItem>
                )}
                <DropdownMenuItem variant="destructive" onClick={() => setAction('delete-account')}>
                  Delete account
                </DropdownMenuItem>
              </DropdownMenuGroup>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      {action && (
        <ConfirmDialog
          open
          onOpenChange={(open) => {
            if (!open) {
              setAction(null)
              run.reset()
            }
          }}
          title={copy[action].title}
          description={copy[action].description}
          confirm={copy[action].confirm}
          pending={run.isPending}
          error={run.error}
          onConfirm={() => run.mutate(action)}
        />
      )}
    </>
  )
}

function Teams() {
  const scope = useOrg()
  const teams = useQuery(queries.teams(scope))
  const create = scope.isAdmin && (
    <TeamDialog
      trigger={
        <Button>
          <PlusIcon />
          New team
        </Button>
      }
    />
  )
  if (teams.isPending) return <SkeletonRows columns={3} />
  if (teams.isError) return <QueryFailure feature="Teams" icon={<UsersIcon />} error={teams.error} retry={() => teams.refetch()} />
  if (teams.data.length === 0) {
    return (
      <EmptyState icon={<UsersIcon />} title="No teams yet" action={create}>
        Teams give members access to registries. Link a team to an identity provider group to sync its members at sign-in.
      </EmptyState>
    )
  }
  return (
    <div className="flex flex-col gap-3">
      <div className="flex justify-end">{create}</div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Team</TableHead>
            <TableHead>Access</TableHead>
            <TableHead>Members</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {teams.data.map((team) => (
            <TableRow key={team.slug}>
              <TableCell className="py-2.5">
                <TeamDialog
                  team={team}
                  trigger={
                    <button type="button" className="flex items-center gap-3 text-left outline-offset-4">
                      <Avatar id={team.id} square />
                      <span className="flex min-w-0 flex-col">
                        <span className="font-medium">{team.name}</span>
                        <span className="font-mono text-xs text-muted-foreground">
                          {team.slug}
                          {team.idp_group && ` · synced from ${team.idp_group}`}
                        </span>
                      </span>
                    </button>
                  }
                />
              </TableCell>
              <TableCell className="py-2.5">
                <GrantSummary grants={team.grants} />
              </TableCell>
              <TableCell className="text-muted-foreground">{team.members?.length ?? '—'}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

function TeamDialog({ team, trigger }: { team?: Team; trigger: ReactElement }) {
  const [open, setOpen] = useState(false)
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger render={trigger} />
      <DialogContent className="sm:max-w-2xl">{open && <TeamForm team={team ?? null} onClose={() => setOpen(false)} />}</DialogContent>
    </Dialog>
  )
}

function TeamForm({ team, onClose }: { team: Team | null; onClose: () => void }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const ids = { slug: useId(), name: useId(), group: useId(), add: useId() }
  const [slug, setSlug] = useState(team?.slug ?? '')
  const [name, setName] = useState(team?.name ?? '')
  const [group, setGroup] = useState(team?.idp_group ?? '')
  const [grants, setGrants] = useState<Grant[]>(team?.grants.length ? team.grants : [emptyGrant()])
  const [adding, setAdding] = useState('')
  const [confirmDelete, setConfirmDelete] = useState(false)
  const detail = useQuery({
    queryKey: [scope.org.slug, 'teams', team?.slug],
    queryFn: () => scope.client.team(scope.org.slug, team!.slug),
    enabled: team !== null,
  })
  const members = useQuery({ ...queries.members(scope), enabled: team !== null })
  const registries = useQuery(queries.registries(scope))
  const invalidate = () => queryClient.invalidateQueries({ queryKey: [scope.org.slug, 'teams'] })
  const problem = grantsError(grants)
  const readOnly = !scope.isAdmin

  const save = useMutation({
    mutationFn: () => {
      const body = { name: name.trim(), idp_group: group.trim() || null, grants }
      return team ? scope.client.updateTeam(scope.org.slug, team.slug, body) : scope.client.createTeam(scope.org.slug, { slug: slug.trim(), ...body })
    },
    onSuccess: async () => {
      await invalidate()
      toast.success(team ? `Saved ${name}` : `Created ${name}`)
      onClose()
    },
  })
  const remove = useMutation({
    mutationFn: () => scope.client.deleteTeam(scope.org.slug, team!.slug),
    onSuccess: async () => {
      await invalidate()
      toast.success(`Deleted ${team?.name}`)
      onClose()
    },
  })
  const membership = useMutation({
    mutationFn: ({ id, add }: { id: string; add: boolean }) =>
      add ? scope.client.addTeamMember(scope.org.slug, team!.slug, id) : scope.client.removeTeamMember(scope.org.slug, team!.slug, id),
    onSuccess: () => {
      setAdding('')
      return invalidate()
    },
  })

  const teamMembers = detail.data?.members ?? []
  const candidates = (members.data ?? []).filter((m) => !teamMembers.some((u) => u.id === m.user.id))
  const candidateItems = candidates.map((m) => ({ value: m.user.id, label: m.user.name ? `${m.user.name} (${m.user.email})` : m.user.email }))

  return (
    <>
      <DialogHeader>
        <DialogTitle>{team ? team.name : 'New team'}</DialogTitle>
        <DialogDescription>{team ? <Mono className="text-xs">{team.slug}</Mono> : 'Teams carry grants in the same shape as tokens.'}</DialogDescription>
      </DialogHeader>
      <form
        id="team-form"
        className="flex max-h-[65dvh] flex-col gap-5 overflow-y-auto px-0.5"
        onSubmit={(event) => {
          event.preventDefault()
          save.mutate()
        }}
      >
        <fieldset disabled={readOnly} className="flex flex-col gap-5">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field>
              <FieldLabel htmlFor={ids.name}>Name</FieldLabel>
              <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="Platform" autoFocus />
            </Field>
            {!team && (
              <Field>
                <FieldLabel htmlFor={ids.slug}>Slug</FieldLabel>
                <Input id={ids.slug} value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="platform" className="font-mono" spellCheck={false} />
              </Field>
            )}
            <Field className="sm:col-span-2">
              <FieldLabel htmlFor={ids.group}>Identity provider group</FieldLabel>
              <Input id={ids.group} value={group} onChange={(e) => setGroup(e.target.value)} placeholder="eng-platform" className="font-mono" spellCheck={false} />
              <FieldDescription>Optional. People in this group join the team at every sign-in, and leave it when they drop out of the group.</FieldDescription>
            </Field>
          </div>
          <FieldSet>
            <FieldLegend variant="label">Grants</FieldLegend>
            <GrantsEditor value={grants} onChange={setGrants} registries={registries.data?.map((r) => r.slug)} />
          </FieldSet>
        </fieldset>
        {team && (
          <Field>
            <FieldLabel>Members</FieldLabel>
            {detail.isPending ? (
              <Skeleton className="h-8" />
            ) : teamMembers.length === 0 ? (
              <p className="text-sm text-muted-foreground">{team.idp_group ? 'Nobody from the group has signed in yet.' : 'No members yet.'}</p>
            ) : (
              <ul className="divide-y rounded-lg border">
                {teamMembers.map((user) => (
                  <li key={user.id} className="flex items-center justify-between gap-3 px-3 py-2 text-sm">
                    <Avatar id={user.avatar_seed ?? user.id} size={24} />
                    <span className="min-w-0 flex-1 truncate">
                      {user.name || user.email}
                      {user.name && <span className="ml-2 text-muted-foreground">{user.email}</span>}
                    </span>
                    {user.source === 'idp' ? (
                      <Badge variant="secondary" title="Synced from the identity provider group at sign-in">
                        From IdP
                      </Badge>
                    ) : (
                      !readOnly && (
                        <Button size="sm" variant="ghost" onClick={() => membership.mutate({ id: user.id, add: false })}>
                          Remove
                        </Button>
                      )
                    )}
                  </li>
                ))}
              </ul>
            )}
            {!readOnly && candidates.length > 0 && (
              <div className="flex items-center gap-2">
                <Select items={candidateItems} value={adding || null} onValueChange={(value) => setAdding((value as string | null) ?? '')}>
                  <SelectTrigger id={ids.add} aria-label="Add a member" className="w-72">
                    <SelectValue placeholder="Add a member…" />
                  </SelectTrigger>
                  <SelectContent>
                    {candidateItems.map((c) => (
                      <SelectItem key={c.value} value={c.value}>
                        {c.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <Button size="sm" variant="outline" disabled={!adding || membership.isPending} onClick={() => membership.mutate({ id: adding, add: true })}>
                  {membership.isPending && <Spinner />}
                  Add
                </Button>
              </div>
            )}
            {team.idp_group && <FieldDescription>Members added here stay when they are not in the group; synced members are managed in the identity provider.</FieldDescription>}
            <InlineError error={membership.error} />
          </Field>
        )}
        <InlineError error={save.error} />
      </form>
      <DialogFooter>
        {readOnly ? (
          <Button variant="outline" onClick={onClose}>
            Close
          </Button>
        ) : (
          <>
            {team && (
              <ConfirmDialog
                trigger={
                  <Button variant="destructive" className="sm:mr-auto">
                    Delete team
                  </Button>
                }
                open={confirmDelete}
                onOpenChange={setConfirmDelete}
                title={`Delete ${team.name}?`}
                description="Its members lose the access this team granted. Tokens they own may stop working for those registries."
                confirm="Delete team"
                pending={remove.isPending}
                error={remove.error}
                onConfirm={() => remove.mutate()}
              />
            )}
            <Button variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" form="team-form" disabled={save.isPending || !name.trim() || (!team && !slug.trim()) || !!problem}>
              {save.isPending && <Spinner />}
              {team ? 'Save team' : 'Create team'}
            </Button>
          </>
        )}
      </DialogFooter>
    </>
  )
}
