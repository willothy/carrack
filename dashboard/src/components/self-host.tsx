import { useId, useState } from 'react'
import { Badge } from '@/components/ui/badge'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import type { TenantState } from '@/lib/cloud'
import type { Cloud } from '@/server/target'
import { cn } from '@/lib/utils'
import { CodeBlock } from './copy'

/**
 * Registration tokens are shown once: the create and rotate responses park them here for the detail page, in
 * memory only, so a reload forgets them.
 */
export const freshTokens = new Map<string, string>()

const states: Record<TenantState, { label: string; variant: 'warning' | 'success' | 'destructive'; dot: string }> = {
  pending: { label: 'Waiting for server', variant: 'warning', dot: 'bg-warning' },
  active: { label: 'Active', variant: 'success', dot: 'bg-success' },
  unreachable: { label: 'Unreachable', variant: 'destructive', dot: 'bg-destructive' },
}

export function TenantStatusBadge({ state }: { state: TenantState | undefined }) {
  if (!state) return <Badge variant="secondary">Checking…</Badge>
  const { label, variant, dot } = states[state]
  return (
    <Badge variant={variant} className="gap-1.5 transition-colors duration-200" data-state={state}>
      <span aria-hidden="true" className="relative flex size-1.5">
        {state === 'pending' && <span className={cn('absolute inline-flex size-full animate-ping rounded-full opacity-60', dot)} />}
        <span className={cn('relative inline-flex size-1.5 rounded-full', dot)} />
      </span>
      {label}
    </Badge>
  )
}

/** The dashboard a linked server gets, on this dashboard's scheme and port so local setups work too. */
export function tenantDashboardUrl(cloud: Cloud, slug: string): string | null {
  if (!cloud.tenantDomain) return null
  const { protocol, port } = window.location
  return `${protocol}//${slug}.${cloud.tenantDomain}${port ? `:${port}` : ''}`
}

function randomKey(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
}

/** A docker run command that starts Carrack in cloud mode and registers it with the one-time token. */
export function DockerSnippet({ cloud, token }: { cloud: Cloud; token: string | null }) {
  const id = useId()
  const [publicUrl, setPublicUrl] = useState('')
  const [key] = useState(randomKey)
  const url = publicUrl.trim().replace(/\/+$/, '') || 'https://registry.example.com'
  const code = [
    'docker run -d --name carrack -p 8080:8080 -v carrack-data:/data \\',
    `  -e CARRACK_PUBLIC_URL=${url} \\`,
    `  -e CARRACK_CLOUD_URL=${cloud.url} \\`,
    `  -e CARRACK_CLOUD_REGISTRATION_TOKEN=${token ?? '<registration token>'} \\`,
    `  -e CARRACK_ENCRYPTION_KEY=${key} \\`,
    `  ${cloud.serverImage}`,
  ].join('\n')
  return (
    <div className="flex flex-col gap-4">
      <Field>
        <FieldLabel htmlFor={id}>Your server's public URL</FieldLabel>
        <Input
          id={id}
          value={publicUrl}
          onChange={(e) => setPublicUrl(e.target.value)}
          placeholder="https://registry.example.com"
          className="font-mono"
          spellCheck={false}
          autoComplete="url"
        />
        <FieldDescription>Carrack Cloud calls the server back at this URL to confirm you run it, so it must be reachable from the internet.</FieldDescription>
      </Field>
      <CodeBlock code={code} label="docker run" />
      <p className="text-xs leading-relaxed text-muted-foreground">
        Keep <span className="font-mono text-foreground">CARRACK_ENCRYPTION_KEY</span>: the server needs the same key on every start to read the
        credentials Carrack Cloud gives it. Packages are stored in the <span className="font-mono text-foreground">carrack-data</span> volume; add{' '}
        <span className="font-mono text-foreground">CARRACK_STORAGE_URL</span> to keep them in S3, GCS, or Azure instead.
      </p>
    </div>
  )
}
