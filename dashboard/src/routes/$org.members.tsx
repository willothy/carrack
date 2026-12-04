import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute, useNavigate } from '@tanstack/react-router'
import { useId, useState } from 'react'
import { ConfirmDialog, Dialog } from '../components/dialog'
import { emptyGrant, GrantsEditor, grantsError, GrantSummary } from '../components/grants'
import { PlusIcon, UsersIcon } from '../components/icons'
import { EmptyState, InlineError, PageHeader, SkeletonRows } from '../components/states'
import { Tabs } from '../components/tabs'
import { toast } from '../components/toast'
import { Badge, Button, Field, Input, Select, Table, Td, Th } from '../components/ui'
import { QueryFailure } from '../components/unavailable'
import type { Grant, Member, Role, Team } from '../lib/api'
import { useOrg } from '../lib/context'
import { queries } from '../lib/queries'

type Tab = 'members' | 'teams'

export const Route = createFileRoute('/$org/members')({
  validateSearch: (search: Record<string, unknown>): { tab?: Tab } => ({ tab: search.tab === 'teams' ? 'teams' : undefined }),
  head: () => ({ meta: [{ title: 'Members · Gantry' }] }),
  component: MembersPage,
})

function MembersPage() {
  const { tab = 'members' } = Route.useSearch()
  const navigate = useNavigate({ from: Route.fullPath })
  return (
    <>
      <PageHeader title="Members" description="People who sign in with single sign-on. Admins manage the org; members get access through their teams." />
      <Tabs
        value={tab}
        onSelect={(next) => navigate({ search: { tab: next === 'members' ? undefined : next }, replace: true })}
        tabs={[
          { value: 'members', label: 'Members' },
          { value: 'teams', label: 'Teams' },
        ]}
      />
      {tab === 'members' ? <Members /> : <Teams />}
    </>
  )
}

function Members() {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const members = useQuery(queries.members(scope))
  const [removing, setRemoving] = useState<Member | null>(null)
  const invalidate = () => queryClient.invalidateQueries({ queryKey: queries.members(scope).queryKey })
  const setRole = useMutation({
    mutationFn: ({ id, role }: { id: string; role: Role }) => scope.client.setMemberRole(scope.org.slug, id, role),
    onSuccess: invalidate,
  })
  const remove = useMutation({
    mutationFn: (id: string) => scope.client.removeMember(scope.org.slug, id),
    onSuccess: async () => {
      await invalidate()
      toast(`Removed ${removing?.user.email}`)
      setRemoving(null)
    },
  })

  if (members.isPending) return <SkeletonRows columns={3} />
  if (members.isError) return <QueryFailure feature="Members" icon={<UsersIcon size={18} />} error={members.error} retry={() => members.refetch()} />
  if (members.data.length === 0) {
    return (
      <EmptyState icon={<UsersIcon size={18} />} title="No members yet">
        People join the org the first time they sign in with single sign-on.
      </EmptyState>
    )
  }
  return (
    <div className="flex flex-col gap-3">
      <InlineError error={setRole.error} />
      <Table>
        <thead>
          <tr>
            <Th>Person</Th>
            <Th>Role</Th>
            <Th>
              <span className="sr-only">Actions</span>
            </Th>
          </tr>
        </thead>
        <tbody>
          {members.data.map((m) => (
            <tr key={m.user.id}>
              <Td>
                <div className="flex flex-col">
                  <span className="font-medium">{m.user.name || m.user.email}</span>
                  {m.user.name && <span className="text-xs text-muted">{m.user.email}</span>}
                </div>
              </Td>
              <Td>
                {scope.isAdmin ? (
                  <Select
                    aria-label={`Role for ${m.user.email}`}
                    value={m.role}
                    disabled={setRole.isPending}
                    onChange={(e) => setRole.mutate({ id: m.user.id, role: e.target.value as Role })}
                    className="w-32"
                  >
                    <option value="member">Member</option>
                    <option value="admin">Admin</option>
                  </Select>
                ) : (
                  <Badge tone={m.role === 'admin' ? 'accent' : 'neutral'}>{m.role === 'admin' ? 'Admin' : 'Member'}</Badge>
                )}
              </Td>
              <Td className="text-right">
                {scope.isAdmin && (
                  <Button size="sm" variant="ghost" onClick={() => setRemoving(m)}>
                    Remove
                  </Button>
                )}
              </Td>
            </tr>
          ))}
        </tbody>
      </Table>
      <ConfirmDialog
        open={removing !== null}
        onOpenChange={(open) => !open && setRemoving(null)}
        title={`Remove ${removing?.user.email}?`}
        description="They lose access to the org and its registries. Signing in again with single sign-on adds them back with the default role."
        confirm="Remove member"
        pending={remove.isPending}
        error={remove.error?.message}
        onConfirm={() => removing && remove.mutate(removing.user.id)}
      />
    </div>
  )
}

function Teams() {
  const scope = useOrg()
  const teams = useQuery(queries.teams(scope))
  const [editing, setEditing] = useState<Team | 'new' | null>(null)
  const create = scope.isAdmin && (
    <Button variant="primary" onClick={() => setEditing('new')}>
      <PlusIcon size={14} />
      New team
    </Button>
  )
  if (teams.isPending) return <SkeletonRows columns={3} />
  if (teams.isError) return <QueryFailure feature="Teams" icon={<UsersIcon size={18} />} error={teams.error} retry={() => teams.refetch()} />
  return (
    <div className="flex flex-col gap-3">
      {teams.data.length === 0 ? (
        <EmptyState icon={<UsersIcon size={18} />} title="No teams yet" action={create}>
          Teams give members access to registries. Link a team to an identity provider group to sync its members at sign-in.
        </EmptyState>
      ) : (
        <>
          <div className="flex justify-end">{create}</div>
          <Table>
            <thead>
              <tr>
                <Th>Team</Th>
                <Th>Access</Th>
                <Th>Members</Th>
              </tr>
            </thead>
            <tbody>
              {teams.data.map((team) => (
                <tr key={team.slug} className="transition-colors duration-100 hover:bg-hover/60">
                  <Td className="py-2.5">
                    <button type="button" onClick={() => setEditing(team)} className="flex flex-col text-left">
                      <span className="font-medium">{team.name}</span>
                      <span className="font-mono text-xs text-muted">
                        {team.slug}
                        {team.idp_group && ` · synced from ${team.idp_group}`}
                      </span>
                    </button>
                  </Td>
                  <Td className="py-2.5">
                    <GrantSummary grants={team.grants} />
                  </Td>
                  <Td className="text-muted">{team.members?.length ?? '—'}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </>
      )}
      <TeamDialog team={editing} onClose={() => setEditing(null)} />
    </div>
  )
}

function TeamDialog({ team, onClose }: { team: Team | 'new' | null; onClose: () => void }) {
  const key = team === 'new' ? 'new' : (team?.slug ?? 'closed')
  return team === null ? null : <TeamForm key={key} team={team === 'new' ? null : team} onClose={onClose} />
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

  const save = useMutation({
    mutationFn: () => {
      const body = { name: name.trim(), idp_group: group.trim() || null, grants }
      return team ? scope.client.updateTeam(scope.org.slug, team.slug, body) : scope.client.createTeam(scope.org.slug, { slug: slug.trim(), ...body })
    },
    onSuccess: async () => {
      await invalidate()
      toast(team ? `Saved ${name}` : `Created ${name}`)
      onClose()
    },
  })
  const remove = useMutation({
    mutationFn: () => scope.client.deleteTeam(scope.org.slug, team!.slug),
    onSuccess: async () => {
      await invalidate()
      toast(`Deleted ${team?.name}`)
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
  const readOnly = !scope.isAdmin

  return (
    <Dialog
      open
      onOpenChange={(open) => !open && onClose()}
      width="lg"
      title={team ? team.name : 'New team'}
      description={team ? <span className="font-mono">{team.slug}</span> : 'Teams carry grants in the same shape as tokens.'}
      footer={
        readOnly ? (
          <Button onClick={onClose}>Close</Button>
        ) : (
          <>
            {team && (
              <Button variant="ghost" className="mr-auto text-danger" onClick={() => setConfirmDelete(true)}>
                Delete team
              </Button>
            )}
            <Button onClick={onClose}>Cancel</Button>
            <Button variant="primary" type="submit" form="team-form" pending={save.isPending} disabled={!name.trim() || (!team && !slug.trim()) || !!problem}>
              {team ? 'Save team' : 'Create team'}
            </Button>
          </>
        )
      }
    >
      <form
        id="team-form"
        className="flex flex-col gap-5"
        onSubmit={(event) => {
          event.preventDefault()
          save.mutate()
        }}
      >
        <fieldset disabled={readOnly} className="flex flex-col gap-5">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Name" htmlFor={ids.name}>
              <Input id={ids.name} value={name} onChange={(e) => setName(e.target.value)} placeholder="Platform" autoFocus />
            </Field>
            {!team && (
              <Field label="Slug" htmlFor={ids.slug} hint="Lowercase; used in URLs.">
                <Input id={ids.slug} value={slug} onChange={(e) => setSlug(e.target.value)} placeholder="platform" className="font-mono" spellCheck={false} />
              </Field>
            )}
            <Field label="Identity provider group" htmlFor={ids.group} hint="Optional. Members are synced from this group at every sign-in." className="sm:col-span-2">
              <Input id={ids.group} value={group} onChange={(e) => setGroup(e.target.value)} placeholder="eng-platform" className="font-mono" spellCheck={false} />
            </Field>
          </div>
          <div className="flex flex-col gap-1.5">
            <span className="text-[13px] font-medium">Grants</span>
            <GrantsEditor value={grants} onChange={setGrants} registries={registries.data?.map((r) => r.slug)} />
          </div>
        </fieldset>
        {team && (
          <div className="flex flex-col gap-2">
            <span className="text-[13px] font-medium">Members</span>
            {detail.isPending ? (
              <div className="skeleton h-8" />
            ) : teamMembers.length === 0 ? (
              <p className="text-[13px] text-muted">{team.idp_group ? 'Nobody from the group has signed in yet.' : 'No members yet.'}</p>
            ) : (
              <ul className="divide-y divide-line rounded-md border border-line">
                {teamMembers.map((user) => (
                  <li key={user.id} className="flex items-center justify-between px-3 py-2 text-[13px]">
                    <span>
                      {user.name || user.email}
                      {user.name && <span className="ml-2 text-muted">{user.email}</span>}
                    </span>
                    {!readOnly && !team.idp_group && (
                      <Button size="sm" variant="ghost" onClick={() => membership.mutate({ id: user.id, add: false })}>
                        Remove
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
            {!readOnly && !team.idp_group && candidates.length > 0 && (
              <div className="flex items-center gap-2">
                <label htmlFor={ids.add} className="sr-only">
                  Add a member
                </label>
                <Select id={ids.add} value={adding} onChange={(e) => setAdding(e.target.value)} className="w-64">
                  <option value="">Add a member…</option>
                  {candidates.map((m) => (
                    <option key={m.user.id} value={m.user.id}>
                      {m.user.name ? `${m.user.name} (${m.user.email})` : m.user.email}
                    </option>
                  ))}
                </Select>
                <Button size="sm" disabled={!adding} pending={membership.isPending} onClick={() => membership.mutate({ id: adding, add: true })}>
                  Add
                </Button>
              </div>
            )}
            {team.idp_group && <p className="text-xs text-muted">Membership comes from the identity provider, so it is edited there.</p>}
            <InlineError error={membership.error} />
          </div>
        )}
        <InlineError error={save.error} />
      </form>
      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title={`Delete ${team?.name}?`}
        description="Its members lose the access this team granted. Tokens they own may stop working for those registries."
        confirm="Delete team"
        pending={remove.isPending}
        error={remove.error?.message}
        onConfirm={() => remove.mutate()}
      />
    </Dialog>
  )
}
