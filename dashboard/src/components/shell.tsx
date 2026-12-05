import { Link, useLocation, useNavigate } from '@tanstack/react-router'
import {
  BoxesIcon,
  CheckIcon,
  ChevronsUpDownIcon,
  CircleUserRoundIcon,
  KeyRoundIcon,
  LayoutGridIcon,
  LogInIcon,
  LogOutIcon,
  type LucideIcon,
  MonitorSmartphoneIcon,
  PlusIcon,
  RecycleIcon,
  ScrollTextIcon,
  ServerIcon,
  ShieldCheckIcon,
  ShieldIcon,
  UserCogIcon,
  UsersIcon,
  WebhookIcon,
  WorkflowIcon,
} from 'lucide-react'
import type { ReactNode } from 'react'
import { useSignOut } from '@/components/account'
import { useAdminClaim } from '@/hooks/use-admin-claim'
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
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
} from '@/components/ui/sidebar'
import type { Org } from '@/lib/api'
import { useOptionalOrg, useTarget } from '@/lib/context'
import { type Credential, credentialFor, useCredentials } from '@/lib/session'
import { setTheme, type ThemePreference, useTheme } from '@/lib/theme'
import { cn } from '@/lib/utils'
import { CarrackMark } from './brand'
import { Avatar } from './avatar'
import { Search } from './search'

/**
 * The one frame every signed-in page uses: the org list, an org's pages, account settings, the Self-host area, and
 * instance administration. The org switcher (top left), the account menu (bottom left), and search (top right) stay
 * in the same place everywhere; only the navigation between them changes with where you are.
 */
export function AppShell({ nav, children }: { nav?: ReactNode; children: ReactNode }) {
  useAdminClaim()
  return (
    <SidebarProvider>
      <Sidebar>
        <SidebarHeader>
          <OrgSwitcher />
        </SidebarHeader>
        <SidebarContent>
          {nav}
          <InstanceNav />
        </SidebarContent>
        <SidebarFooter>
          <AccountMenu />
        </SidebarFooter>
      </Sidebar>
      <SidebarInset>
        <header className="sticky top-0 z-20 flex h-12 items-center gap-2 border-b bg-background/85 px-4 backdrop-blur-sm md:px-10">
          <div className="flex items-center gap-2 md:hidden">
            <SidebarTrigger />
            <CarrackMark size={18} />
          </div>
          <div className="mx-auto flex w-full max-w-[1080px] justify-end">
            <Search />
          </div>
        </header>
        <div className="px-5 py-7 md:px-10 md:py-9">
          <div className="mx-auto max-w-[1080px]">{children}</div>
        </div>
      </SidebarInset>
    </SidebarProvider>
  )
}

export type NavItem = { to: string; params?: Record<string, string>; search?: Record<string, unknown>; label: string; icon: LucideIcon; active: boolean }

/** A titled group of sidebar links. */
export function NavGroup({ label, items }: { label?: string; items: NavItem[] }) {
  return (
    <SidebarGroup>
      {label && <SidebarGroupLabel>{label}</SidebarGroupLabel>}
      <SidebarMenu aria-label={label}>
        {items.map((item) => (
          <SidebarMenuItem key={item.to}>
            <SidebarMenuButton isActive={item.active} render={<Link to={item.to} params={item.params} search={item.search} />}>
              <item.icon className={cn(item.active ? 'text-primary-text' : 'text-muted-foreground')} />
              <span>{item.label}</span>
            </SidebarMenuButton>
          </SidebarMenuItem>
        ))}
      </SidebarMenu>
    </SidebarGroup>
  )
}

export type OrgFeatures = { members: boolean; trust: boolean; webhooks: boolean; security: boolean }

/** Paths under the org whose pages count as part of another nav entry. */
const securityPages = ['/security', '/sso', '/scim']

export function OrgNav({ org, isAdmin, features }: { org: Org; isAdmin: boolean; features: OrgFeatures }) {
  const pathname = useLocation({ select: (location) => location.pathname })
  const base = `/${encodeURIComponent(org.slug)}`
  const under = (...paths: string[]) => paths.some((path) => pathname === `${base}${path}` || pathname.startsWith(`${base}${path}/`))
  const items: (NavItem & { show: boolean })[] = [
    { to: '/$org', label: 'Registries', icon: BoxesIcon, show: true, active: pathname === base || pathname === `${base}/` || under('/registries') },
    { to: '/$org/tokens', label: 'Tokens', icon: KeyRoundIcon, show: true, active: under('/tokens') },
    { to: '/$org/members', label: 'Members', icon: UsersIcon, show: features.members, active: under('/members') },
    { to: '/$org/audit', label: 'Audit log', icon: ScrollTextIcon, show: isAdmin, active: under('/audit') },
    { to: '/$org/trust', label: 'Trust policies', icon: WorkflowIcon, show: features.trust, active: under('/trust') },
    { to: '/$org/webhooks', label: 'Webhooks', icon: WebhookIcon, show: features.webhooks, active: under('/webhooks') },
    { to: '/$org/security', label: 'Security', icon: ShieldCheckIcon, show: features.security, active: under(...securityPages) },
  ]
  return (
    <NavGroup
      items={items.filter((item) => item.show).map(({ show: _, ...item }) => ({ ...item, params: { org: org.slug } }))}
    />
  )
}

/** Navigation outside an org: the org list, and on the hosted dashboard, the Self-host area. */
export function HomeNav() {
  const { mode } = useTarget()
  const pathname = useLocation({ select: (location) => location.pathname })
  const items: NavItem[] = [{ to: '/orgs', search: { all: true }, label: 'Organizations', icon: LayoutGridIcon, active: pathname === '/orgs' }]
  if (mode === 'hosted') items.push({ to: '/self-host', label: 'Self-host', icon: ServerIcon, active: pathname.startsWith('/self-host') })
  return <NavGroup items={items} />
}

export function AccountNav() {
  const pathname = useLocation({ select: (location) => location.pathname })
  const items: NavItem[] = [
    { to: '/account', label: 'Profile', icon: CircleUserRoundIcon, active: pathname === '/account' || pathname === '/account/' },
    { to: '/account/security', label: 'Sign-in & security', icon: ShieldIcon, active: pathname.startsWith('/account/security') },
    { to: '/account/sessions', label: 'Sessions', icon: MonitorSmartphoneIcon, active: pathname.startsWith('/account/sessions') },
    { to: '/account/tokens', label: 'API tokens', icon: KeyRoundIcon, active: pathname.startsWith('/account/tokens') },
  ]
  return <NavGroup label="Account" items={items} />
}

/** Instance administration, for instance administrators on every page. */
function InstanceNav() {
  const { apiUrl } = useTarget()
  const credentials = useCredentials(apiUrl)
  const pathname = useLocation({ select: (location) => location.pathname })
  if (!credentials.some((c) => c.instanceAdmin)) return null
  const items: NavItem[] = [
    { to: '/admin', label: 'Administrators', icon: UserCogIcon, active: pathname === '/admin' || pathname === '/admin/' },
    { to: '/admin/gc', label: 'Garbage collection', icon: RecycleIcon, active: pathname.startsWith('/admin/gc') },
  ]
  return <NavGroup label="Instance" items={items} />
}

/** An org's avatar, generated from its id. */
export function OrgTile({ org, small }: { org: Pick<Org, 'id'>; small?: boolean }) {
  return <Avatar id={org.id} size={small ? 20 : 32} square />
}

/** Every org the tab's credentials know of, by slug, with the role in each. */
export function useKnownOrgs(): { org: Org; role: string; credential: Credential | undefined }[] {
  const { apiUrl } = useTarget()
  const credentials = useCredentials(apiUrl)
  const seen = new Map<string, { org: Org; role: string; credential: Credential | undefined }>()
  for (const credential of credentials) {
    for (const m of credential.memberships) {
      if (!seen.has(m.org.slug)) seen.set(m.org.slug, { org: m.org, role: m.role, credential: credentialFor(credentials, m.org.slug) })
    }
  }
  return [...seen.values()].sort((a, b) => (a.org.name || a.org.slug).localeCompare(b.org.name || b.org.slug))
}

/**
 * Lists every org the signed-in credentials know about, plus the org list and creating an org. An org this tab has
 * no credential for (another org's SSO session, for instance) goes through sign-in rather than just changing the URL.
 * A Carrack Cloud session covers every org on the server, so switching there never signs in again.
 */
function OrgSwitcher() {
  const scope = useOptionalOrg()
  const target = useTarget()
  const navigate = useNavigate()
  const credentials = useCredentials(target.apiUrl)
  const orgs = useKnownOrgs()
  const canCreate = target.mode === 'hosted' && credentials.some((c) => c.kind === 'user')
  const current = scope?.org
  const title = current ? current.name || current.slug : (target.displayName ?? 'All organizations')
  const subtitle = current ? (scope.role === 'admin' ? 'Administrator' : 'Member') : target.displayName ? 'All organizations' : `${orgs.length} ${orgs.length === 1 ? 'organization' : 'organizations'}`
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger render={<SidebarMenuButton size="lg" aria-label="Switch organization" className="data-popup-open:bg-sidebar-accent" />}>
            {current ? (
              <OrgTile org={current} />
            ) : (
              <span aria-hidden="true" className="grid size-8 shrink-0 place-items-center rounded-md border bg-card">
                <CarrackMark size={18} />
              </span>
            )}
            <span className="flex min-w-0 flex-1 flex-col leading-tight">
              <span className="truncate font-semibold">{title}</span>
              <span className="truncate text-xs text-muted-foreground">{subtitle}</span>
            </span>
            <ChevronsUpDownIcon className="text-muted-foreground" />
          </DropdownMenuTrigger>
          <DropdownMenuContent className="min-w-(--anchor-width)" align="start">
            {orgs.length > 0 && (
              <DropdownMenuGroup>
                <DropdownMenuLabel>Organizations</DropdownMenuLabel>
                {orgs.map(({ org, credential }) => (
                  <DropdownMenuItem
                    key={org.slug}
                    onClick={() =>
                      credential ? navigate({ to: '/$org', params: { org: org.slug } }) : navigate({ to: '/sign-in', search: { org: org.slug } })
                    }
                  >
                    <OrgTile org={org} small />
                    <span className="flex-1 truncate">{org.name || org.slug}</span>
                    {org.slug === current?.slug ? (
                      <CheckIcon className="text-primary-text" />
                    ) : (
                      !credential && <span className="text-xs text-muted-foreground">Sign in</span>
                    )}
                  </DropdownMenuItem>
                ))}
              </DropdownMenuGroup>
            )}
            {orgs.length > 0 && <DropdownMenuSeparator />}
            <DropdownMenuGroup>
              <DropdownMenuItem onClick={() => navigate({ to: '/orgs', search: { all: true } })}>
                <LayoutGridIcon />
                All organizations
              </DropdownMenuItem>
              {canCreate && (
                <DropdownMenuItem onClick={() => navigate({ to: '/orgs', search: { create: true } })}>
                  <PlusIcon />
                  Create organization
                </DropdownMenuItem>
              )}
              {target.mode === 'self-hosted' && (
                <DropdownMenuItem onClick={() => navigate({ to: '/sign-in', search: {} })}>
                  <LogInIcon />
                  Sign in to another org
                </DropdownMenuItem>
              )}
            </DropdownMenuGroup>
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

/** Who is signed in, for the account menu: the person's session, else an API token. */
export function useAccount(): { name: string; detail: string; credential: Credential | undefined } {
  const target = useTarget()
  const credentials = useCredentials(target.apiUrl)
  const scope = useOptionalOrg()
  const credential = credentials.find((c) => c.kind === 'user') ?? scope?.credential ?? credentials[0]
  if (!credential) return { name: 'Signed out', detail: '', credential }
  if (credential.kind === 'token') return { name: credential.name, detail: 'API token', credential }
  const via = target.mode === 'self-hosted' ? 'Single sign-on' : 'Carrack Cloud'
  return { name: credential.name, detail: credential.email && credential.email !== credential.name ? credential.email : via, credential }
}

function AccountMenu() {
  const { mode } = useTarget()
  const navigate = useNavigate()
  const theme = useTheme()
  const signOut = useSignOut()
  const account = useAccount()
  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <DropdownMenu>
          <DropdownMenuTrigger render={<SidebarMenuButton size="lg" aria-label="Account" className="data-popup-open:bg-sidebar-accent" />}>
            {account.credential?.userId ? (
              <Avatar id={account.credential.avatarSeed ?? account.credential.userId} />
            ) : (
              <span aria-hidden="true" className="grid size-8 shrink-0 place-items-center rounded-full bg-muted text-xs font-semibold uppercase">
                {account.name.slice(0, 1)}
              </span>
            )}
            <span className="flex min-w-0 flex-1 flex-col leading-tight">
              <span className="truncate font-medium">{account.name}</span>
              <span className="truncate text-xs text-muted-foreground">{account.detail}</span>
            </span>
            <ChevronsUpDownIcon className="text-muted-foreground" />
          </DropdownMenuTrigger>
          <DropdownMenuContent className="min-w-(--anchor-width)" side="top" align="start">
            {account.credential?.kind === 'user' && (
              <>
                <DropdownMenuGroup>
                  <DropdownMenuItem onClick={() => navigate({ to: '/account' })}>
                    <CircleUserRoundIcon />
                    Account settings
                  </DropdownMenuItem>
                  {mode === 'hosted' && (
                    <DropdownMenuItem onClick={() => navigate({ to: '/self-host' })}>
                      <ServerIcon />
                      Self-host Carrack
                    </DropdownMenuItem>
                  )}
                </DropdownMenuGroup>
                <DropdownMenuSeparator />
              </>
            )}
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
            <DropdownMenuItem onClick={signOut}>
              <LogOutIcon />
              Sign out
            </DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
      </SidebarMenuItem>
    </SidebarMenu>
  )
}
