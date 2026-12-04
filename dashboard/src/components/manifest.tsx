import { useQuery } from '@tanstack/react-query'
import { ChevronRightIcon } from 'lucide-react'
import { Fragment, useId, useState } from 'react'
import { CopyButton, Mono } from '@/components/copy'
import { ErrorState, SkeletonRows } from '@/components/states'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import type { BlobEntry, ManifestEntry, Platform, VersionDetail } from '@/lib/api'
import { useOrg } from '@/lib/context'
import { formatBytes, shortDigest } from '@/lib/format'
import { cn } from '@/lib/utils'

export function platformName(platform: Platform | null): string {
  if (!platform) return 'unknown'
  return [platform.os, platform.architecture, platform.variant].filter(Boolean).join('/') || 'unknown'
}

/** `application/vnd.oci.image.layer.v1.tar+gzip` → `OCI layer · gzip`. */
function shortMediaType(type: string | null): string {
  if (!type) return '—'
  const vendor = type.includes('docker') ? 'Docker' : type.includes('oci') ? 'OCI' : ''
  const kind = /rootfs\.diff|image\.layer/.test(type) ? 'layer' : /container\.image|image\.config/.test(type) ? 'config' : null
  if (!kind) return type.replace(/^application\//, '')
  const compression = type.match(/(gzip|zstd)$/)?.[1]
  return `${vendor} ${kind}${compression ? ` · ${compression}` : ''}`.trim()
}

export function useVersionDetail(registry: string, name: string, version: string) {
  const { org, client } = useOrg()
  return useQuery({
    queryKey: [org.slug, 'registries', registry, 'packages', name, 'versions', version],
    queryFn: () => client.version(org.slug, registry, name, version),
    staleTime: Infinity,
  })
}

/** An OCI manifest's layers, or an index's platforms (each expandable to its layers). */
export function ManifestContents({ registry, name, digest }: { registry: string; name: string; digest: string }) {
  const detail = useVersionDetail(registry, name, digest)
  if (detail.isPending) return <SkeletonRows rows={3} columns={4} />
  if (detail.isError) return <ErrorState error={detail.error} retry={() => detail.refetch()} />
  return <Contents registry={registry} name={name} detail={detail.data} />
}

function Contents({ registry, name, detail }: { registry: string; name: string; detail: VersionDetail }) {
  if (detail.manifests?.length) return <Platforms registry={registry} name={name} manifests={detail.manifests} />
  return <Layers blobs={detail.blobs ?? []} />
}

function Layers({ blobs }: { blobs: BlobEntry[] }) {
  if (blobs.length === 0) return <p className="text-sm text-muted-foreground">This manifest references no blobs.</p>
  const largest = Math.max(...blobs.map((b) => b.size), 1)
  let layer = 0
  return (
    <Table aria-label="Layers">
      <TableHeader>
        <TableRow>
          <TableHead className="w-24">Blob</TableHead>
          <TableHead>Digest</TableHead>
          <TableHead>Media type</TableHead>
          <TableHead className="w-[28%] text-right">Size</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {blobs.map((blob) => (
          <TableRow key={`${blob.role}-${blob.digest}`}>
            <TableCell className="text-muted-foreground">{blob.role === 'config' ? 'Config' : `Layer ${++layer}`}</TableCell>
            <TableCell>
              <span className="inline-flex items-center gap-0.5">
                <Mono title={blob.digest}>{shortDigest(blob.digest)}</Mono>
                <CopyButton value={blob.digest} label="Copy digest" />
                {!blob.stored && (
                  <Badge variant="outline" className="ml-1" title="A foreign or non-distributable layer this registry does not hold">
                    External
                  </Badge>
                )}
              </span>
            </TableCell>
            <TableCell>
              <Mono className="text-xs text-muted-foreground" title={blob.media_type ?? undefined}>
                {shortMediaType(blob.media_type)}
              </Mono>
            </TableCell>
            <TableCell>
              <div className="flex items-center justify-end gap-3">
                <div aria-hidden="true" className="hidden h-1.5 w-24 overflow-hidden rounded-full bg-muted sm:block">
                  <div className="h-full rounded-full bg-primary/70" style={{ width: `${Math.max(2, (blob.size / largest) * 100)}%` }} />
                </div>
                <span className="w-16 text-right text-muted-foreground tabular-nums">{formatBytes(blob.size)}</span>
              </div>
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

function Platforms({ registry, name, manifests }: { registry: string; name: string; manifests: ManifestEntry[] }) {
  return (
    <Table aria-label="Platforms">
      <TableHeader>
        <TableRow>
          <TableHead className="w-8">
            <span className="sr-only">Layers</span>
          </TableHead>
          <TableHead>Platform</TableHead>
          <TableHead>Digest</TableHead>
          <TableHead className="text-right">Size</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {manifests.map((m) => (
          <PlatformRow key={m.digest} registry={registry} name={name} manifest={m} />
        ))}
      </TableBody>
    </Table>
  )
}

function PlatformRow({ registry, name, manifest }: { registry: string; name: string; manifest: ManifestEntry }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const label = platformName(manifest.platform)
  const attestation = manifest.annotations?.['vnd.docker.reference.type'] === 'attestation-manifest'
  return (
    <Fragment>
      <TableRow className={cn(open && 'bg-muted/40')}>
        <TableCell className="pr-0">
          <Button variant="ghost" size="icon-xs" aria-expanded={open} aria-controls={id} aria-label={`Layers of ${label}`} onClick={() => setOpen(!open)} className="text-muted-foreground">
            <ChevronRightIcon className={cn('transition-transform duration-150 ease-(--ease-out)', open && 'rotate-90')} />
          </Button>
        </TableCell>
        <TableCell>
          <span className="flex items-center gap-1.5">
            <Mono className="font-medium">{attestation ? 'attestation' : label}</Mono>
          </span>
        </TableCell>
        <TableCell>
          <span className="inline-flex items-center gap-0.5">
            <Mono title={manifest.digest}>{shortDigest(manifest.digest)}</Mono>
            <CopyButton value={manifest.digest} label="Copy digest" />
          </span>
        </TableCell>
        <TableCell className="text-right text-muted-foreground tabular-nums">{formatBytes(manifest.total_size ?? manifest.size)}</TableCell>
      </TableRow>
      {open && (
        <TableRow id={id} className="bg-muted/40 hover:bg-muted/40">
          <TableCell colSpan={4} className="px-4 py-3 whitespace-normal">
            <ManifestContents registry={registry} name={name} digest={manifest.digest} />
          </TableCell>
        </TableRow>
      )}
    </Fragment>
  )
}
