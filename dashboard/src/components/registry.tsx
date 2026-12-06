import { GlobeIcon, LockIcon } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import type { RegistryFormat, Visibility } from '@/lib/api'

export const formatNames: Record<RegistryFormat, string> = { oci: 'OCI', npm: 'npm', cargo: 'Cargo', pypi: 'PyPI', go: 'Go', maven: 'Maven', luarocks: 'LuaRocks' }

export function FormatBadge({ format }: { format: RegistryFormat }) {
  return <Badge variant="outline">{formatNames[format]}</Badge>
}

export function VisibilityLabel({ visibility }: { visibility: Visibility }) {
  const Icon = visibility === 'public' ? GlobeIcon : LockIcon
  return (
    <span className="inline-flex items-center gap-1.5 text-sm text-muted-foreground">
      <Icon className="size-3.5" />
      {visibility === 'public' ? 'Public' : 'Private'}
    </span>
  )
}
