import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { GlobeIcon, MailPlusIcon, PlusIcon, XIcon } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { toast } from 'sonner'
import { Choice } from '@/components/choice'
import { ConfirmDialog } from '@/components/confirm'
import { Mono } from '@/components/copy'
import { EmptyState, InlineError, QueryFailure, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { AutoJoinDomain, Invitation, Role } from '@/lib/api'
import { useOrg, useTarget } from '@/lib/context'
import { queries } from '@/lib/queries'

const roleOptions: { value: Role; label: string }[] = [
  { value: 'member', label: 'Member' },
  { value: 'admin', label: 'Admin' },
]

function RoleBadge({ role }: { role: Role }) {
  return <Badge variant={role === 'admin' ? 'info' : 'secondary'}>{role === 'admin' ? 'Admin' : 'Member'}</Badge>
}

/** Pending invitations to the org. Invited people join when they accept from their org list. */
export function Invitations() {
  const scope = useOrg()
  const invitations = useQuery(queries.invitations(scope))
  if (invitations.isPending) return <SkeletonRows columns={4} />
  if (invitations.isError) return <QueryFailure feature="Invitations" icon={<MailPlusIcon />} error={invitations.error} retry={() => invitations.refetch()} />
  if (invitations.data.length === 0) {
    return (
      <EmptyState icon={<MailPlusIcon />} title="No pending invitations" action={<InviteDialog />}>
        Invite people by email. They join when they sign in with that verified address and accept.
      </EmptyState>
    )
  }
  return (
    <div className="flex flex-col gap-3">
      <div className="flex justify-end">
        <InviteDialog />
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>Email</TableHead>
            <TableHead>Role</TableHead>
            <TableHead>Teams</TableHead>
            <TableHead>Invited</TableHead>
            <TableHead>Expires</TableHead>
            <TableHead>
              <span className="sr-only">Actions</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {invitations.data.map((invitation) => (
            <TableRow key={invitation.id}>
              <TableCell className="py-2.5 font-medium">{invitation.email}</TableCell>
              <TableCell>
                <RoleBadge role={invitation.role} />
              </TableCell>
              <TableCell>
                {invitation.teams.length === 0 ? (
                  <span className="text-subtle">—</span>
                ) : (
                  <span className="flex flex-wrap gap-1">
                    {invitation.teams.map((team) => (
                      <Badge key={team} variant="outline" className="font-mono">
                        {team}
                      </Badge>
                    ))}
                  </span>
                )}
              </TableCell>
              <TableCell className="text-muted-foreground">
                <span className="flex flex-col">
                  <RelativeTime iso={invitation.created_at} />
                  {invitation.invited_by && <span className="text-xs">by {invitation.invited_by.name || invitation.invited_by.email}</span>}
                </span>
              </TableCell>
              <TableCell className="text-muted-foreground">
                {invitation.expires_at && Date.parse(invitation.expires_at) <= Date.now() ? (
                  <Badge variant="warning">Expired</Badge>
                ) : (
                  <RelativeTime iso={invitation.expires_at} fallback="Never" />
                )}
              </TableCell>
              <TableCell className="text-right">
                <RevokeInvitation invitation={invitation} />
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}

function RevokeInvitation({ invitation }: { invitation: Invitation }) {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const revoke = useMutation({
    mutationFn: () => scope.client.revokeInvitation(scope.org.slug, invitation.id),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: queries.invitations(scope).queryKey })
      toast.success(`Revoked the invitation for ${invitation.email}`)
      setOpen(false)
    },
  })
  return (
    <ConfirmDialog
      trigger={
        <Button size="sm" variant="ghost" aria-label={`Revoke the invitation for ${invitation.email}`}>
          Revoke
        </Button>
      }
      open={open}
      onOpenChange={setOpen}
      title={`Revoke the invitation for ${invitation.email}?`}
      description="They can no longer accept it. You can invite them again later."
      confirm="Revoke invitation"
      pending={revoke.isPending}
      error={revoke.error}
      onConfirm={() => revoke.mutate()}
    />
  )
}

function InviteDialog() {
  const scope = useOrg()
  const queryClient = useQueryClient()
  const teams = useQuery(queries.teams(scope))
  const ids = { email: useId() }
  const [open, setOpen] = useState(false)
  const [email, setEmail] = useState('')
  const [role, setRole] = useState<Role>('member')
  const [picked, setPicked] = useState<string[]>([])
  const emailValid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())

  const invite = useMutation({
    mutationFn: () => scope.client.createInvitation(scope.org.slug, { email: email.trim().toLowerCase(), role, teams: picked }),
    onSuccess: async (invitation) => {
      await queryClient.invalidateQueries({ queryKey: queries.invitations(scope).queryKey })
      toast.success(`Invited ${invitation.email}`)
      onOpenChange(false)
    },
  })

  function onOpenChange(next: boolean) {
    setOpen(next)
    if (next) return
    setEmail('')
    setRole('member')
    setPicked([])
    invite.reset()
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    if (emailValid) invite.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogTrigger render={<Button />}>
        <PlusIcon />
        Invite people
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Invite to {scope.org.name || scope.org.slug}</DialogTitle>
          <DialogDescription>They join when they sign in with this email, verified, and accept.</DialogDescription>
        </DialogHeader>
        <form id="invite" className="flex flex-col gap-5" onSubmit={submit}>
          <Field>
            <FieldLabel htmlFor={ids.email}>Email</FieldLabel>
            <Input id={ids.email} type="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="ada@example.com" autoFocus autoComplete="off" />
          </Field>
          <Field>
            <FieldLabel>Role</FieldLabel>
            <Choice label="Role" value={role} onChange={setRole} options={roleOptions} />
            <FieldDescription>{role === 'admin' ? 'Admins manage the org and every registry in it.' : 'Members get access through their teams.'}</FieldDescription>
          </Field>
          {(teams.data?.length ?? 0) > 0 && (
            <FieldSet>
              <FieldLegend variant="label">Teams</FieldLegend>
              <div className="flex max-h-40 flex-col gap-2 overflow-y-auto">
                {teams.data!.map((team) => (
                  <Label key={team.slug} className="font-normal">
                    <Checkbox
                      checked={picked.includes(team.slug)}
                      onCheckedChange={(checked) => setPicked((current) => (checked ? [...current, team.slug] : current.filter((t) => t !== team.slug)))}
                    />
                    {team.name}
                    <Mono className="text-xs text-muted-foreground">{team.slug}</Mono>
                  </Label>
                ))}
              </div>
            </FieldSet>
          )}
          <InlineError error={invite.error} />
        </form>
        <DialogFooter>
          <Button type="submit" form="invite" disabled={invite.isPending || !emailValid}>
            {invite.isPending && <Spinner />}
            Send invitation
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

const domainPattern = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/

/** Verified email domains whose people join the org on sign-in, without an invitation. */
export function Domains() {
  const scope = useOrg()
  const { mode } = useTarget()
  const queryClient = useQueryClient()
  const domains = useQuery(queries.domains(scope))
  const ids = { domain: useId() }
  const [domain, setDomain] = useState('')
  const [role, setRole] = useState<Role>('member')
  const save = useMutation({
    mutationFn: (next: AutoJoinDomain[]) => scope.client.saveDomains(scope.org.slug, next),
    onSuccess: (saved) => queryClient.setQueryData(queries.domains(scope).queryKey, saved),
  })

  if (domains.isPending) return <SkeletonRows rows={2} columns={3} />
  if (domains.isError) return <QueryFailure feature="Auto-join domains" icon={<GlobeIcon />} error={domains.error} retry={() => domains.refetch()} />

  const list = domains.data
  const candidate = domain.trim().toLowerCase().replace(/^@/, '')
  const duplicate = list.some((d) => d.domain === candidate)
  const invalid = candidate !== '' && !domainPattern.test(candidate)

  function add(event: FormEvent) {
    event.preventDefault()
    if (!candidate || invalid || duplicate) return
    save.mutate([...list, { domain: candidate, role }], { onSuccess: () => setDomain('') })
  }

  return (
    <div className="flex flex-col gap-4">
      <p className="max-w-2xl text-sm text-muted-foreground">
        People who sign in{mode === 'self-hosted' ? '' : ' with Carrack Cloud'} with a verified email at these domains join {scope.org.name || scope.org.slug} automatically, with the
        role you pick. Everyone else needs an invitation.
      </p>
      <form onSubmit={add} className="flex flex-wrap items-start gap-2">
        <Field data-invalid={invalid || duplicate || undefined} className="w-full max-w-xs gap-1.5">
          <FieldLabel htmlFor={ids.domain} className="sr-only">
            Domain
          </FieldLabel>
          <Input
            id={ids.domain}
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            placeholder="example.com"
            className="font-mono"
            spellCheck={false}
            aria-invalid={invalid || duplicate || undefined}
          />
          {(invalid || duplicate) && <FieldDescription>{duplicate ? 'That domain is already on the list.' : 'Enter a domain such as example.com.'}</FieldDescription>}
        </Field>
        <Select items={roleOptions} value={role} onValueChange={(value) => setRole(value as Role)}>
          <SelectTrigger aria-label="Role for the domain" className="w-28 bg-card">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {roleOptions.map((r) => (
              <SelectItem key={r.value} value={r.value}>
                {r.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Button type="submit" variant="outline" disabled={save.isPending || !candidate || invalid || duplicate}>
          {save.isPending ? <Spinner /> : <PlusIcon />}
          Add domain
        </Button>
      </form>
      <InlineError error={save.error} />
      {list.length === 0 ? (
        <EmptyState icon={<GlobeIcon />} title="No auto-join domains">
          Add your company's email domain so colleagues can join without waiting for an invitation.
        </EmptyState>
      ) : (
        <ul className="divide-y overflow-hidden rounded-lg border bg-card">
          {list.map((d) => (
            <li key={d.domain} className="flex items-center gap-3 px-4 py-2.5">
              <GlobeIcon className="size-4 text-muted-foreground" />
              <Mono className="flex-1 truncate">{d.domain}</Mono>
              <Select
                items={roleOptions}
                value={d.role}
                disabled={save.isPending}
                onValueChange={(value) => save.mutate(list.map((x) => (x.domain === d.domain ? { ...x, role: value as Role } : x)))}
              >
                <SelectTrigger aria-label={`Role for ${d.domain}`} size="sm" className="w-28 bg-card">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {roleOptions.map((r) => (
                    <SelectItem key={r.value} value={r.value}>
                      {r.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Button
                size="icon-sm"
                variant="ghost"
                aria-label={`Remove ${d.domain}`}
                disabled={save.isPending}
                className="text-muted-foreground"
                onClick={() => save.mutate(list.filter((x) => x.domain !== d.domain))}
              >
                <XIcon />
              </Button>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}
