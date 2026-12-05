import { AlertCircleIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { ApiError, isMissingEndpoint } from '@/lib/api'

export function PageHeader({ title, description, actions, eyebrow }: { title: ReactNode; description?: ReactNode; actions?: ReactNode; eyebrow?: ReactNode }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="flex min-w-0 flex-col gap-1">
        {eyebrow && <div className="text-sm text-muted-foreground">{eyebrow}</div>}
        <h1 className="truncate font-heading text-xl font-semibold tracking-[-0.015em]">{title}</h1>
        {description && <p className="max-w-2xl text-sm text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </header>
  )
}

export function SkeletonRows({ rows = 4, columns = 4 }: { rows?: number; columns?: number }) {
  return (
    <div role="status" aria-label="Loading" className="overflow-hidden rounded-lg border bg-card">
      <div className="h-9 border-b bg-muted/60" />
      {Array.from({ length: rows }, (_, row) => (
        <div key={row} className="flex h-11 items-center gap-6 border-b px-4 last:border-b-0">
          {Array.from({ length: columns }, (_, column) => (
            <Skeleton key={column} className={column === 0 ? 'h-3 w-40' : 'h-3 w-20'} />
          ))}
        </div>
      ))}
    </div>
  )
}

export function EmptyState({ icon, title, children, action }: { icon?: ReactNode; title: ReactNode; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-input px-6 py-14 text-center">
      {icon && <div className="mb-1 grid size-10 place-items-center rounded-lg border bg-card text-muted-foreground [&_svg]:size-4.5">{icon}</div>}
      <h2 className="text-sm font-medium">{title}</h2>
      {children && <p className="max-w-sm text-sm text-muted-foreground">{children}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  )
}

export function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    if (error.status === 403) return `${error.message}. Ask an org administrator for access.`
    return error.message
  }
  return error instanceof Error ? error.message : 'Something went wrong.'
}

function errorTitle(error: unknown): string {
  if (error instanceof ApiError && error.status === 403) return 'You do not have access to this'
  if (error instanceof ApiError && error.status === 404) return 'Not found'
  return 'Could not load this'
}

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  return (
    <div role="alert" className="flex items-start gap-3 rounded-lg border border-destructive/30 bg-destructive/5 px-4 py-3">
      <AlertCircleIcon className="mt-0.5 size-4 shrink-0 text-destructive" />
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <p className="text-sm font-medium">{errorTitle(error)}</p>
        <p className="text-sm break-words text-muted-foreground">{errorMessage(error)}</p>
      </div>
      {retry && (
        <Button size="sm" variant="outline" onClick={retry}>
          Retry
        </Button>
      )}
    </div>
  )
}

export function InlineError({ error }: { error: unknown }) {
  if (!error) return null
  return (
    <p role="alert" className="flex items-start gap-1.5 text-sm text-destructive">
      <AlertCircleIcon className="mt-0.5 size-3.5 shrink-0" />
      {errorMessage(error)}
    </p>
  )
}

/** For screens backed by phase 3 endpoints: explain a server that lacks them instead of showing an error. */
export function QueryFailure({ error, retry, feature, icon }: { error: unknown; retry: () => void; feature: string; icon: ReactNode }) {
  if (isMissingEndpoint(error)) {
    return (
      <EmptyState icon={icon} title={`${feature} is not available on this server`}>
        Upgrade Carrack to a release with single sign-on and teams to use it.
      </EmptyState>
    )
  }
  return <ErrorState error={error} retry={retry} />
}
