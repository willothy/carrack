import { useQueryClient } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import { ChevronsUpDownIcon, LogOutIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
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
import { createClient } from '@/lib/api'
import { revokeCloudToken } from '@/lib/cloud'
import { useTarget } from '@/lib/context'
import { credentials, removeCredential } from '@/lib/session'
import { setTheme, type ThemePreference, useTheme } from '@/lib/theme'
import { GantryMark } from './brand'

const themes: { value: ThemePreference; label: string }[] = [
  { value: 'system', label: 'System' },
  { value: 'light', label: 'Light' },
  { value: 'dark', label: 'Dark' },
]

/**
 * The frame for screens that belong to a person rather than an org: the org picker and, on the hosted dashboard,
 * the Self-host area.
 */
export function AccountShell({ account, onSignOut, children }: { account: { name: string; detail: string } | null; onSignOut?: () => void; children: ReactNode }) {
  const target = useTarget()
  const nav = [
    { to: '/orgs', label: 'Organizations', show: true },
    { to: '/self-host', label: 'Self-host', show: target.mode === 'hosted' },
  ] as const
  return (
    <div className="min-h-dvh">
      <header className="sticky top-0 z-20 border-b bg-background/85 backdrop-blur-sm">
        <div className="mx-auto flex h-12 max-w-[920px] items-center gap-5 px-5">
          <Link to="/orgs" className="flex items-center gap-2 rounded-md outline-offset-4">
            <GantryMark size={20} />
            <span className="text-sm font-semibold tracking-[-0.01em]">{target.displayName ?? 'Gantry'}</span>
          </Link>
          <nav aria-label="Account" className="flex items-center gap-1">
            {nav
              .filter((item) => item.show)
              .map((item) => (
                <Link
                  key={item.to}
                  to={item.to}
                  className="rounded-md px-2 py-1 text-sm text-muted-foreground transition-colors duration-150 hover:text-foreground aria-[current=page]:text-foreground"
                  activeProps={{ 'aria-current': 'page' }}
                >
                  {item.label}
                </Link>
              ))}
          </nav>
          <div className="ml-auto">{account && <AccountMenu account={account} onSignOut={onSignOut} />}</div>
        </div>
      </header>
      <main className="mx-auto max-w-[920px] px-5 py-8 md:py-10">{children}</main>
    </div>
  )
}

function AccountMenu({ account, onSignOut }: { account: { name: string; detail: string }; onSignOut?: () => void }) {
  const theme = useTheme()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger render={<Button variant="ghost" size="sm" aria-label="Account" className="h-8 gap-2 px-2" />}>
        <span className="grid size-5 place-items-center rounded-full bg-muted text-[10px] font-semibold uppercase">{account.name.slice(0, 1)}</span>
        <span className="max-w-40 truncate">{account.name}</span>
        <ChevronsUpDownIcon className="text-muted-foreground" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="min-w-52">
        <DropdownMenuGroup>
          <DropdownMenuLabel className="flex flex-col gap-0.5">
            <span className="truncate text-foreground">{account.name}</span>
            <span className="truncate font-normal">{account.detail}</span>
          </DropdownMenuLabel>
        </DropdownMenuGroup>
        <DropdownMenuSeparator />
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
        {onSignOut && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={onSignOut}>
              <LogOutIcon />
              Sign out
            </DropdownMenuItem>
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

/** Signs out of everything this tab holds for the target: server sessions, tokens, and the Gantry Cloud token. */
export function useSignOut() {
  const target = useTarget()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  return async () => {
    for (const credential of credentials(target.apiUrl)) {
      if (credential.kind === 'user') await createClient(target.apiUrl, { token: credential.token }).logout().catch(() => {})
      removeCredential(target.apiUrl, credential.token)
    }
    if (target.cloud) await revokeCloudToken(target.cloud.url)
    queryClient.clear()
    await navigate({ to: '/sign-in', search: {} })
  }
}
