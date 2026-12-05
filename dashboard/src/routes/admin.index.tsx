import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { UserCogIcon, UserPlusIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { Avatar } from '@/components/avatar'
import { ConfirmDialog } from '@/components/confirm'
import { EmptyState, ErrorState, InlineError, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { isMissingEndpoint, type User } from '@/lib/api'
import { useAdmin } from '@/lib/context'
import { cn } from '@/lib/utils'

export const Route = createFileRoute('/admin/')({
  head: () => ({ meta: [{ title: 'Instance administrators · Carrack' }] }),
  component: Administrators,
})

function Administrators() {
  const { client, credential } = useAdmin()
  const queryClient = useQueryClient()
  const admins = useQuery({ queryKey: ['instance', 'admins'], queryFn: () => client.instanceAdmins() })
  const revoke = useMutation({
    mutationFn: (user: User) => client.revokeInstanceAdmin(user.id),
    onSuccess: async (_, user) => {
      toast.success(`${user.email} is no longer an instance administrator`)
      await queryClient.invalidateQueries({ queryKey: ['instance', 'admins'] })
    },
  })
  const [revoking, setRevoking] = useState<User | null>(null)
  const list = admins.data ?? []
  return (
    <>
      <PageHeader
        title="Instance administrators"
        description="People who administer this server: every organization, garbage collection, and encryption keys. Changes are recorded in the instance audit log."
        actions={<GrantAdmin current={new Set(list.map((a) => a.user.id))} />}
      />
      {admins.isPending ? (
        <SkeletonRows rows={2} columns={3} />
      ) : admins.isError ? (
        <ErrorState error={admins.error} retry={() => admins.refetch()} />
      ) : list.length === 0 ? (
        <EmptyState icon={<UserCogIcon />} title="No one holds the role yet">
          Instance administrator tokens still work for the CLI and automation. Grant the role to the people who run this server.
        </EmptyState>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Person</TableHead>
              <TableHead>Granted</TableHead>
              <TableHead className="w-0" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {list.map((admin) => (
              <TableRow key={admin.user.id}>
                <TableCell>
                  <div className="flex items-center gap-3">
                    <Avatar id={admin.user.avatar_seed ?? admin.user.id} />
                    <div className="flex min-w-0 flex-col">
                      <span className="flex items-center gap-2 font-medium">
                        {admin.user.name || admin.user.email}
                        {admin.user.id === credential.userId && <Badge variant="secondary">You</Badge>}
                      </span>
                      <span className="text-xs text-muted-foreground">{admin.user.email}</span>
                    </div>
                  </div>
                </TableCell>
                <TableCell className="text-muted-foreground">
                  <RelativeTime iso={admin.granted_at} />
                </TableCell>
                <TableCell>
                  <Button variant="ghost" size="sm" disabled={list.length === 1} title={list.length === 1 ? 'Grant someone else the role first' : undefined} onClick={() => setRevoking(admin.user)}>
                    Revoke
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      <ConfirmDialog
        open={revoking !== null}
        onOpenChange={(open) => !open && setRevoking(null)}
        title={`Revoke ${revoking?.email ?? ''}'s instance administrator role?`}
        description="They keep their memberships and roles in each organization, and lose access to the instance pages and to organizations they are not a member of."
        confirm="Revoke"
        pending={revoke.isPending}
        error={revoke.error}
        onConfirm={() => revoking && revoke.mutate(revoking, { onSuccess: () => setRevoking(null) })}
      />
    </>
  )
}

/** Every user the server knows, from the user list or, on servers without it, the members of every org. */
function useUsers(enabled: boolean) {
  const { client } = useAdmin()
  return useQuery({
    queryKey: ['instance', 'users'],
    enabled,
    queryFn: async () => {
      try {
        return await client.users()
      } catch (error) {
        if (!isMissingEndpoint(error)) throw error
        const seen = new Map<string, User>()
        for (const org of await client.orgs()) {
          for (const member of await client.members(org.slug)) seen.set(member.user.id, member.user)
        }
        return [...seen.values()].sort((a, b) => a.email.localeCompare(b.email))
      }
    },
  })
}

function GrantAdmin({ current }: { current: Set<string> }) {
  const { client } = useAdmin()
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [filter, setFilter] = useState('')
  const [chosen, setChosen] = useState<User | null>(null)
  const users = useUsers(open)
  const grant = useMutation({
    mutationFn: (user: User) => client.grantInstanceAdmin(user.id),
    onSuccess: async (_, user) => {
      toast.success(`${user.email} is now an instance administrator`)
      setOpen(false)
      await queryClient.invalidateQueries({ queryKey: ['instance', 'admins'] })
    },
  })
  const needle = filter.trim().toLowerCase()
  const candidates = (users.data ?? []).filter((u) => !current.has(u.id) && (!needle || `${u.name ?? ''} ${u.email}`.toLowerCase().includes(needle)))
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) {
          setFilter('')
          setChosen(null)
          grant.reset()
        }
      }}
    >
      <DialogTrigger render={<Button />}>
        <UserPlusIcon />
        Grant the role
      </DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Grant the instance administrator role</DialogTitle>
          <DialogDescription>They can then administer every organization on this server and run garbage collection.</DialogDescription>
        </DialogHeader>
        <Input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Search people" aria-label="Search people" autoFocus />
        <div className="max-h-64 overflow-y-auto rounded-lg border">
          {users.isPending ? (
            <div className="flex justify-center py-6">
              <Spinner className="text-muted-foreground" />
            </div>
          ) : users.isError ? (
            <div className="p-3">
              <InlineError error={users.error} />
            </div>
          ) : candidates.length === 0 ? (
            <p className="px-3 py-6 text-center text-sm text-muted-foreground">No one else to grant it to.</p>
          ) : (
            <ul role="listbox" aria-label="People">
              {candidates.map((user) => (
                <li
                  key={user.id}
                  role="option"
                  aria-selected={chosen?.id === user.id}
                  onClick={() => setChosen(user)}
                  className={cn('flex cursor-pointer items-center gap-3 px-3 py-2 text-sm hover:bg-muted/60', chosen?.id === user.id && 'bg-accent')}
                >
                  <Avatar id={user.avatar_seed ?? user.id} size={24} />
                  <span className="flex min-w-0 flex-col">
                    <span className="font-medium">{user.name || user.email}</span>
                    <span className="text-xs text-muted-foreground">{user.email}</span>
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
        <InlineError error={grant.error} />
        <DialogFooter>
          <Button disabled={!chosen || grant.isPending} onClick={() => chosen && grant.mutate(chosen)}>
            {grant.isPending && <Spinner />}
            Grant{chosen ? ` to ${chosen.email}` : ''}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
