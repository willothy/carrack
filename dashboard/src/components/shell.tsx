import { Link, useLocation, useNavigate } from '@tanstack/react-router'
import {
  BoxesIcon,
  CheckIcon,
  ChevronsUpDownIcon,
  KeyRoundIcon,
  LayoutGridIcon,
  LogInIcon,
  LogOutIcon,
  PlusIcon,
  RecycleIcon,
  ScrollTextIcon,
  ServerIcon,
  ShieldCheckIcon,
  UserCogIcon,
  UsersIcon,
  WebhookIcon,
  WorkflowIcon,
} from 'lucide-react'
import type { ReactNode } from 'react'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuGroup,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
} from '@/components/ui/sidebar'
import { revokeCloudToken } from '@/lib/cloud'
import { useOrg, useTarget } from '@/lib/context'
import { credentialFor, removeCredential, useCredentials } from '@/lib/session'
import { setTheme, type ThemePreference, useTheme } from '@/lib/theme'
import { cn } from '@/lib/utils'
import { GantryMark } from './brand'
import { PackageSearch } from './search'

type Features = { members: boolean; sso: boolean; scim: boolean; trust: boolean; webhooks: boolean }

export function Shell({ features, onSignOut, children }: { features: Features; onSignOut: () => Promise<void>; children: ReactNode }) {
  const { org, isAdmin, credential } = useOrg()
  const pathname = useLocation({ select: (location) => location.pathname })
  const base = `/${encodeURIComponent(org.slug)}`
  const nav = [
    { to: '/$org', label: 'Registries', icon: BoxesIcon, show: true, active: pathname === base || pathname === `${base}/` || pathname.startsWith(`${base}/registries`) },
    { to: '/$org/tokens', label: 'Tokens', icon: KeyRoundIcon, show: true },
    { to: '/$org/audit', label: 'Audit log', icon: ScrollTextIcon, show: isAdmin },
    { to: '/$org/members', label: 'Members', icon: UsersIcon, show: features.members },
    { to: '/$org/sso', label: 'Single sign-on', icon: ShieldCheckIcon, show: features.sso },
    { to: '/$org/scim', label: 'Provisioning', icon: UserCogIcon, show: features.scim },
    { to: '/$org/trust', label: 'Trust policies', icon: WorkflowIcon, show: features.trust },
    { to: '/$org/webhooks', label: 'Webhooks', icon: WebhookIcon, show: features.webhooks },
    { to: '/$org/gc', label: 'Garbage collection', icon: RecycleIcon, show: credential.instanceAdmin === true },
  ] as const

  return (
    <SidebarProvider>
      <Sidebar>
        <SidebarHeader>
          <OrgSwitcher />
        </SidebarHeader>
        <SidebarContent>
          <SidebarGroup>
            <SidebarMenu aria-label="Org">
              {nav
                .filter((item) => item.show)
                .map((item) => {
                  const active = 'active' in item ? item.active : pathname.startsWith(`${base}${item.to.slice('/$org'.length)}`)
                  return (
                    <SidebarMenuItem key={item.to}>
                      <SidebarMenuButton isActive={active} render={<Link to={item.to} params={{ org: org.slug }} />}>
                        <item.icon className={cn(active ? 'text-primary-text' : 'text-muted-foreground')} />
                        <span>{item.label}</span>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  )
                })}
            </SidebarMenu>
          </SidebarGroup>
        </SidebarContent>
        <SidebarFooter>
          <AccountMenu onSignOut={onSignOut} />
        </SidebarFooter>
      </Sidebar>
      <SidebarInset>
        <header className="sticky top-0 z-20 flex h-12 items-center gap-2 border-b bg-background/85 px-4 backdrop-blur-sm md:px-10">
          <div className="flex items-center gap-2 md:hidden">
            <SidebarTrigger />
            <GantryMark size={18} />
          </div>
          <div className="mx-auto flex w-full max-w-[1080px] justify-end">
            <PackageSearch />
          </div>
        </header>
        <div className="px-5 py-7 md:px-10 md:py-9">
          <div className="mx-auto max-w-[1080px]">{children}</div>
        </div>
      </SidebarInset>
    </SidebarProvider>
  )
}

export function OrgTile({ name, small }: { name: string; small?: boolean }) {
  return (
    <span aria-hidden="true" className={cn('grid shrink-0 place-items-center rounded-md bg-foreground font-semibold text-background uppercase', small ? 'size-5 text-[10px]' : 'size-8 text-xs')}>
      {name.slice(0, 1)}
    </span>
  )
}

/**
 * Lists every org the signed-in credentials know about. An org this tab has no credential for (another org's SSO
 * session, for instance) goes through sign-in rather than just changing the URL. A Gantry Cloud session covers
 * every org on the server, so switching there never signs in again.
 */
function OrgSwitcher() {
  const { org, role } = useOrg()
  const { apiUrl, mode } = useTarget()
  const navigate = useNavigate()
  const credentials = useCredentials(apiUrl)
  const orgs = new Map(credentials.flatMap((c) => c.memberships.map((m) => [m.org.slug, m.org] as const)))
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger render={<SidebarMenuButton size="lg" className="data-popup-open:bg-sidebar-accent" />}>
            <OrgTile name={org.name || org.slug} />
            <span className="flex min-w-0 flex-1 flex-col leading-tight">
              <span className="truncate font-semibold">{org.name || org.slug}</span>
              <span className="truncate text-xs text-muted-foreground">{role === 'admin' ? 'Administrator' : 'Member'}</span>
            </span>
            <ChevronsUpDownIcon className="text-muted-foreground" />
          </DropdownMenuTrigger>
          <DropdownMenuContent className="min-w-(--anchor-width)" align="start">
            <DropdownMenuGroup>
              <DropdownMenuLabel>Organizations</DropdownMenuLabel>
              {[...orgs.values()].map((o) => {
                const signedIn = credentialFor(credentials, o.slug) !== undefined
                return (
                  <DropdownMenuItem
                    key={o.slug}
                    onClick={() => (signedIn ? navigate({ to: '/$org', params: { org: o.slug } }) : navigate({ to: '/sign-in', search: { org: o.slug } }))}
                  >
                    <OrgTile name={o.name || o.slug} small />
                    <span className="flex-1 truncate">{o.name || o.slug}</span>
                    {o.slug === org.slug ? (
                      <CheckIcon className="text-primary-text" />
                    ) : (
                      !signedIn && <span className="text-xs text-muted-foreground">Sign in</span>
                    )}
                  </DropdownMenuItem>
                )
              })}
            </DropdownMenuGroup>
            <DropdownMenuSeparator />
            {mode === 'self-hosted' ? (
              <DropdownMenuItem onClick={() => navigate({ to: '/sign-in', search: {} })}>
                <LogInIcon />
                Sign in to another org
              </DropdownMenuItem>
            ) : (
              <DropdownMenuGroup>
                <DropdownMenuItem onClick={() => navigate({ to: '/orgs' })}>
                  <LayoutGridIcon />
                  All organizations
                </DropdownMenuItem>
                {mode === 'hosted' && (
                  <>
                    <DropdownMenuItem onClick={() => navigate({ to: '/orgs', search: { create: true } })}>
                      <PlusIcon />
                      Create an org
                    </DropdownMenuItem>
                    <DropdownMenuItem onClick={() => navigate({ to: '/self-host' })}>
                      <ServerIcon />
                      Self-host Gantry
                    </DropdownMenuItem>
                  </>
                )}
              </DropdownMenuGroup>
            )}
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}

const themes: { value: ThemePreference; label: string }[] = [
  { value: 'system', label: 'System' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
]

function AccountMenu({ onSignOut }: { onSignOut: () => Promise<void> }) {
  const { credential, org } = useOrg()
  const { apiUrl, mode, cloud } = useTarget()
  const navigate = useNavigate()
  const theme = useTheme()
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger render={<SidebarMenuButton size="lg" aria-label="Account" className="data-popup-open:bg-sidebar-accent" />}>
            <span className="flex min-w-0 flex-1 flex-col leading-tight">
              <span className="truncate font-medium">{credential.name}</span>
              <span className="truncate text-xs text-muted-foreground">{credential.kind === 'token' ? 'API token' : mode === 'self-hosted' ? 'Single sign-on' : 'Gantry Cloud'}</span>
            </span>
            <ChevronsUpDownIcon className="text-muted-foreground" />
          </DropdownMenuTrigger>
          <DropdownMenuContent className="min-w-(--anchor-width)" side="top" align="start">
            <DropdownMenuGroup>
              <DropdownMenuLabel>Theme</DropdownMenuLabel>
              <DropdownMenuRadioGroup value={theme} onValueChange={(value) => setTheme(value as ThemePreference)}>
                {themes.map((t) => (
                  <DropdownMenuRadioItem key={t.value} value={t.value}>
                    {t.label}
                  </DropdownMenuRadioItem>
                ))}
              </DropdownMenuRadioGroup>
            </DropdownMenuGroup>
            <DropdownMenuSeparator />
            <DropdownMenuItem
              onClick={async () => {
                await onSignOut()
                removeCredential(apiUrl, credential.token)
                if (cloud) await revokeCloudToken(cloud.url)
                navigate({ to: '/sign-in', search: mode === 'self-hosted' ? { org: org.slug } : {} })
              }}
            >
              <LogOutIcon />
              Sign out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
