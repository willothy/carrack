import type { ReactNode } from 'react'
import { ApiError } from '../lib/api'
import { AlertIcon } from './icons'
import { Button, cx } from './ui'

export function PageHeader({ title, description, actions, eyebrow }: { title: ReactNode; description?: ReactNode; actions?: ReactNode; eyebrow?: ReactNode }) {
  return (
    <header className="mb-6 flex flex-wrap items-end justify-between gap-4">
      <div className="flex min-w-0 flex-col gap-1">
        {eyebrow && <div className="text-[13px] text-muted">{eyebrow}</div>}
        <h1 className="truncate text-xl font-semibold tracking-[-0.015em]">{title}</h1>
        {description && <p className="max-w-2xl text-[13px] text-muted">{description}</p>}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </header>
  )
}

export function SkeletonRows({ rows = 4, columns = 4 }: { rows?: number; columns?: number }) {
  return (
    <div role="status" aria-label="Loading" className="overflow-hidden rounded-lg border border-line bg-panel">
      <div className="h-9 border-b border-line bg-sunken/60" />
      {Array.from({ length: rows }, (_, row) => (
        <div key={row} className="flex h-11 items-center gap-6 border-b border-line px-4 last:border-b-0">
          {Array.from({ length: columns }, (_, column) => (
            <div key={column} className={cx('skeleton h-3', column === 0 ? 'w-40' : 'w-20')} />
          ))}
        </div>
      ))}
    </div>
  )
}

export function EmptyState({ icon, title, children, action }: { icon?: ReactNode; title: ReactNode; children?: ReactNode; action?: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-line-strong px-6 py-14 text-center">
      {icon && <div className="mb-1 grid size-10 place-items-center rounded-lg border border-line bg-panel text-muted">{icon}</div>}
      <h2 className="text-sm font-medium">{title}</h2>
      {children && <p className="max-w-sm text-[13px] text-muted">{children}</p>}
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

export function ErrorState({ error, retry }: { error: unknown; retry?: () => void }) {
  return (
    <div role="alert" className="flex items-start gap-3 rounded-lg border border-danger/30 bg-danger-soft px-4 py-3">
      <AlertIcon size={16} className="mt-0.5 shrink-0 text-danger" />
      <div className="flex min-w-0 flex-1 flex-col gap-0.5">
        <p className="text-[13px] font-medium text-fg">
          {error instanceof ApiError && error.status === 403 ? 'You do not have access to this' : error instanceof ApiError && error.status === 404 ? 'Not found' : 'Could not load this'}
        </p>
        <p className="text-[13px] break-words text-muted">{errorMessage(error)}</p>
      </div>
      {retry && (
        <Button size="sm" onClick={retry}>
          Retry
        </Button>
      )}
    </div>
  )
}

export function InlineError({ error }: { error: unknown }) {
  if (!error) return null
  return (
    <p role="alert" className="flex items-start gap-1.5 text-[13px] text-danger">
      <AlertIcon size={14} className="mt-0.5 shrink-0" />
      {errorMessage(error)}
    </p>
  )
}
