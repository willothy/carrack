import type { RegistryFormat, Visibility } from '../lib/api'
import { GlobeIcon, LockIcon } from './icons'
import { Badge } from './ui'

export const formatNames: Record<RegistryFormat, string> = { oci: 'OCI', npm: 'npm', cargo: 'Cargo' }

export function FormatBadge({ format }: { format: RegistryFormat }) {
  return <Badge tone="neutral">{formatNames[format]}</Badge>
}

export function VisibilityLabel({ visibility }: { visibility: Visibility }) {
  const Icon = visibility === 'public' ? GlobeIcon : LockIcon
  return (
    <span className="inline-flex items-center gap-1.5 text-[13px] text-muted">
      <Icon size={13} />
      {visibility === 'public' ? 'Public' : 'Private'}
    </span>
  )
}
