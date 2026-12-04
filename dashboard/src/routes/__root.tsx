/// <reference types="vite/client" />
import { type QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createRootRouteWithContext, HeadContent, Outlet, Scripts, ScriptOnce } from '@tanstack/react-router'
import { createServerFn } from '@tanstack/react-start'
import { getRequest } from '@tanstack/react-start/server'
import type { ReactNode } from 'react'
import { GantryMark } from '@/components/brand'
import { Toaster } from '@/components/ui/sonner'
import { TooltipProvider } from '@/components/ui/tooltip'
import { TargetContext } from '@/lib/context'
import { themeScript } from '@/lib/theme'
import { resolveTarget } from '@/server/target'
import css from '../styles.css?url'

const getTarget = createServerFn().handler(() => resolveTarget(getRequest()))

export const Route = createRootRouteWithContext<{ queryClient: QueryClient }>()({
  loader: () => getTarget(),
  staleTime: Infinity,
  shouldReload: false,
  head: () => ({
    meta: [
      { charSet: 'utf-8' },
      { name: 'viewport', content: 'width=device-width, initial-scale=1' },
      { name: 'color-scheme', content: 'light dark' },
      { title: 'Gantry' },
    ],
    links: [
      { rel: 'stylesheet', href: css },
      { rel: 'icon', href: '/favicon.svg', type: 'image/svg+xml' },
    ],
  }),
  shellComponent: RootDocument,
  component: Root,
  notFoundComponent: () => (
    <Centered title="Page not found">
      <a className="text-sm text-primary-text hover:underline" href="/">
        Go to the dashboard
      </a>
    </Centered>
  ),
})

function RootDocument({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <head>
        <HeadContent />
      </head>
      <body className="min-h-dvh">
        <ScriptOnce>{themeScript}</ScriptOnce>
        {children}
        <Scripts />
      </body>
    </html>
  )
}

function Root() {
  const resolved = Route.useLoaderData()
  const { queryClient } = Route.useRouteContext()
  if (!resolved.ok) {
    return (
      <Centered title="This dashboard is not connected to a Gantry server">
        <p className="text-sm text-muted-foreground">{resolved.error}</p>
      </Centered>
    )
  }
  return (
    <TargetContext.Provider value={resolved.target}>
      <QueryClientProvider client={queryClient}>
        <TooltipProvider delay={400}>
          <Outlet />
          <Toaster position="bottom-right" />
        </TooltipProvider>
      </QueryClientProvider>
    </TargetContext.Provider>
  )
}

export function Centered({ title, children }: { title: ReactNode; children?: ReactNode }) {
  return (
    <main className="grid min-h-dvh place-items-center p-6">
      <div className="flex max-w-md flex-col items-center gap-3 text-center">
        <GantryMark size={28} />
        <h1 className="text-base font-semibold">{title}</h1>
        {children}
      </div>
    </main>
  )
}
