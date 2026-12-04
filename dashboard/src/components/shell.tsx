import { Menu } from '@base-ui/react/menu'
import { Link, useLocation, useNavigate } from '@tanstack/react-router'
import type { ReactNode } from 'react'
import { useOrg, useTarget } from '../lib/context'
import { removeCredential, useCredentials } from '../lib/session'
import { type ThemePreference, useTheme } from '../lib/theme'
import {
  BoxIcon,
  CheckIcon,
  ChevronsUpDownIcon,
  KeyIcon,
  LogOutIcon,
  MonitorIcon,
  MoonIcon,
  PlusIcon,
  ScrollIcon,
  ShieldIcon,
  SunIcon,
  UsersIcon,
  WorkflowIcon,
} from './icons'
import { cx } from './ui'

type Features = { members: boolean; sso: boolean; trust: boolean }

export function Shell({ features, onSignOut, children }: { features: Features; onSignOut: () => Promise<void>; children: ReactNode }) {
  const { org, isAdmin } = useOrg()
  const params = { org: org.slug }
  const pathname = useLocation({ select: (location) => location.pathname })
  const base = `/${encodeURIComponent(org.slug)}`
  const onRegistries = pathname === base || pathname === `${base}/` || pathname.startsWith(`${base}/registries`)
  const nav = [
    { to: '/$org', label: 'Registries', icon: BoxIcon, show: true },
    { to: '/$org/tokens', label: 'Tokens', icon: KeyIcon, show: true },
    { to: '/$org/audit', label: 'Audit log', icon: ScrollIcon, show: isAdmin },
    { to: '/$org/members', label: 'Members', icon: UsersIcon, show: features.members },
    { to: '/$org/sso', label: 'Single sign-on', icon: ShieldIcon, show: features.sso },
    { to: '/$org/trust', label: 'Trust policies', icon: WorkflowIcon, show: features.trust },
  ] as const

  return (
    <div className="min-h-dvh md:grid md:grid-cols-[240px_minmax(0,1fr)]">
      <aside className="flex flex-col gap-4 border-b border-line bg-sunken/70 px-3 py-3 md:sticky md:top-0 md:h-dvh md:border-r md:border-b-0">
        <OrgSwitcher />
        <nav aria-label="Org" className="flex gap-0.5 overflow-x-auto md:flex-col">
          {nav
            .filter((item) => item.show)
            .map(({ to, label, icon: Icon }) => (
              <Link
                key={to}
                to={to}
                params={params}
                activeOptions={{ includeSearch: false }}
                data-current={to === '/$org' ? onRegistries : undefined}
                className="group flex h-8 shrink-0 items-center gap-2.5 rounded-md px-2.5 text-[13px] font-medium text-muted transition-colors duration-100 hover:bg-hover hover:text-fg data-[status=active]:not-data-[current=false]:bg-panel data-[status=active]:not-data-[current=false]:text-fg data-[status=active]:not-data-[current=false]:shadow-[0_0_0_1px_var(--line),0_1px_2px_oklch(0_0_0/0.04)]"
              >
                <Icon size={15} className="text-subtle group-data-[status=active]:group-not-data-[current=false]:text-accent-text" />
                {label}
              </Link>
            ))}
        </nav>
        <div className="mt-auto flex items-center gap-3 md:flex-col md:items-stretch">
          <ThemeSwitch />
          <Identity onSignOut={onSignOut} />
        </div>
      </aside>
      <main className="min-w-0 px-5 py-7 md:px-10 md:py-9">
        <div className="mx-auto max-w-[1080px]">{children}</div>
      </main>
    </div>
  )
}

function OrgSwitcher() {
  const { org, role } = useOrg()
  const { apiUrl } = useTarget()
  const navigate = useNavigate()
  const orgs = new Map(useCredentials(apiUrl).flatMap((c) => c.memberships.map((m) => [m.org.slug, m.org] as const)))
  return (
    <Menu.Root>
      <Menu.Trigger className="flex h-11 w-full items-center gap-2.5 rounded-lg px-2 text-left transition-colors duration-100 hover:bg-hover data-[popup-open]:bg-hover">
        <OrgTile name={org.name || org.slug} />
        <span className="flex min-w-0 flex-1 flex-col leading-tight">
          <span className="truncate text-[13px] font-semibold">{org.name || org.slug}</span>
          <span className="truncate text-xs text-muted">{role === 'admin' ? 'Administrator' : 'Member'}</span>
        </span>
        <ChevronsUpDownIcon size={14} className="text-subtle" />
      </Menu.Trigger>
      <Menu.Portal>
        <Menu.Positioner sideOffset={6} align="start" className="z-50 outline-none">
          <Menu.Popup className="min-w-[var(--anchor-width)] origin-[var(--transform-origin)] rounded-lg border border-line bg-panel p-1 shadow-pop outline-none transition-[opacity,transform] duration-150 ease-[var(--ease-out)] data-[ending-style]:scale-[0.97] data-[ending-style]:opacity-0 data-[ending-style]:duration-100 data-[starting-style]:scale-[0.97] data-[starting-style]:opacity-0">
            <div className="px-2 pt-1 pb-1.5 text-xs font-medium text-subtle">Organizations</div>
            {[...orgs.values()].map((o) => (
              <Menu.Item
                key={o.slug}
                onClick={() => navigate({ to: '/$org', params: { org: o.slug } })}
                className="flex h-8 cursor-default items-center gap-2.5 rounded-md px-2 text-[13px] outline-none data-[highlighted]:bg-hover"
              >
                <OrgTile name={o.name || o.slug} small />
                <span className="flex-1 truncate">{o.name || o.slug}</span>
                {o.slug === org.slug && <CheckIcon size={14} className="text-accent-text" />}
              </Menu.Item>
            ))}
            <div className="my-1 h-px bg-line" />
            <Menu.Item
              onClick={() => navigate({ to: '/sign-in', search: {} })}
              className="flex h-8 cursor-default items-center gap-2.5 rounded-md px-2 text-[13px] text-muted outline-none data-[highlighted]:bg-hover data-[highlighted]:text-fg"
            >
              <PlusIcon size={14} />
              Sign in to another org
            </Menu.Item>
          </Menu.Popup>
        </Menu.Positioner>
      </Menu.Portal>
    </Menu.Root>
  )
}

function OrgTile({ name, small }: { name: string; small?: boolean }) {
  return (
    <span
      aria-hidden="true"
      className={cx(
        'grid shrink-0 place-items-center rounded-md bg-fg font-semibold text-bg uppercase',
        small ? 'size-5 text-[10px]' : 'size-7 text-xs',
      )}
    >
      {name.slice(0, 1)}
    </span>
  )
}

const themes: { value: ThemePreference; label: string; icon: typeof SunIcon }[] = [
  { value: 'system', label: 'System theme', icon: MonitorIcon },
  { value: 'light', label: 'Light theme', icon: SunIcon },
  { value: 'dark', label: 'Dark theme', icon: MoonIcon },
]

function ThemeSwitch() {
  const [theme, setTheme] = useTheme()
  return (
    <div role="radiogroup" aria-label="Theme" className="flex w-fit rounded-md border border-line bg-panel p-0.5">
      {themes.map(({ value, label, icon: Icon }) => (
        <button
          key={value}
          type="button"
          role="radio"
          aria-checked={theme === value}
          aria-label={label}
          title={label}
          onClick={() => setTheme(value)}
          className={cx(
            'grid size-6 place-items-center rounded transition-colors duration-100',
            theme === value ? 'bg-hover text-fg' : 'text-subtle hover:text-fg',
          )}
        >
          <Icon size={13} />
        </button>
      ))}
    </div>
  )
}

function Identity({ onSignOut }: { onSignOut: () => Promise<void> }) {
  const { credential, org } = useOrg()
  const { apiUrl } = useTarget()
  const navigate = useNavigate()
  return (
    <div className="flex flex-1 items-center gap-2 md:border-t md:border-line md:pt-3">
      <div className="flex min-w-0 flex-1 flex-col leading-tight">
        <span className="truncate text-[13px] font-medium">{credential.name}</span>
        <span className="truncate text-xs text-muted">{credential.kind === 'user' ? 'Single sign-on' : 'API token'}</span>
      </div>
      <button
        type="button"
        aria-label="Sign out"
        title="Sign out"
        onClick={async () => {
          await onSignOut()
          removeCredential(apiUrl, credential.token)
          navigate({ to: '/sign-in', search: { org: org.slug } })
        }}
        className="grid size-7 place-items-center rounded-md text-subtle transition-colors hover:bg-hover hover:text-fg"
      >
        <LogOutIcon size={15} />
      </button>
    </div>
  )
}
