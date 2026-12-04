import { useQuery } from '@tanstack/react-query'
import { createFileRoute, Link } from '@tanstack/react-router'
import { CodeBlock, CopyButton, Mono } from '@/components/copy'
import { FormatBadge } from '@/components/registry'
import { ErrorState, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Card } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import type { Registry, Tag, Version } from '@/lib/api'
import { useOrg, useTarget } from '@/lib/context'
import { formatBytes, shortDigest } from '@/lib/format'
import { queries } from '@/lib/queries'

export const Route = createFileRoute('/$org/registries/$registry/packages/$')({
  head: ({ params }) => ({ meta: [{ title: `${params._splat} · Gantry` }] }),
  component: PackagePage,
})

function PackagePage() {
  const scope = useOrg()
  const { registry: registrySlug, _splat: name = '' } = Route.useParams()
  const registry = useQuery(queries.registry(scope, registrySlug))
  const key = [scope.org.slug, 'registries', registrySlug, 'packages', name]
  const versions = useQuery({ queryKey: [...key, 'versions'], queryFn: () => scope.client.versions(scope.org.slug, registrySlug, name) })
  const tags = useQuery({ queryKey: [...key, 'tags'], queryFn: () => scope.client.tags(scope.org.slug, registrySlug, name) })

  const header = (
    <PageHeader
      eyebrow={
        <span className="flex items-center gap-1.5">
          <Link to="/$org" params={{ org: scope.org.slug }} className="hover:text-foreground">
            Registries
          </Link>
          <span className="text-subtle">/</span>
          <Link to="/$org/registries/$registry" params={{ org: scope.org.slug, registry: registrySlug }} className="hover:text-foreground">
            {registrySlug}
          </Link>
        </span>
      }
      title={
        <span className="flex items-center gap-2.5">
          <span className="font-mono tracking-normal">{name}</span>
          {registry.data && <FormatBadge format={registry.data.format} />}
        </span>
      }
    />
  )
  const failed = [registry, versions, tags].find((q) => q.isError)
  if (failed) {
    return (
      <>
        {header}
        <ErrorState error={failed.error} retry={() => [registry, versions, tags].forEach((q) => q.refetch())} />
      </>
    )
  }
  if (!registry.data || !versions.data || !tags.data) {
    return (
      <>
        {header}
        <SkeletonRows rows={5} columns={5} />
      </>
    )
  }

  const sorted = [...versions.data].sort((a, b) => b.created_at.localeCompare(a.created_at))
  return (
    <>
      {header}
      <div className="flex flex-col gap-8">
        <Overview registry={registry.data} name={name} versions={sorted} tags={tags.data} />
        {registry.data.format !== 'cargo' && <Tags registry={registry.data} versions={sorted} tags={tags.data} />}
        <Versions registry={registry.data} versions={sorted} tags={tags.data} />
      </div>
    </>
  )
}

/** The version a client gets by default: npm's latest tag, OCI's latest tag, or cargo's newest unyanked version. */
function defaultVersion(registry: Registry, versions: Version[], tags: Tag[]): string | undefined {
  if (registry.format === 'cargo') return versions.find((v) => !v.yanked)?.version
  if (registry.format === 'npm') return tags.find((t) => t.name === 'latest')?.version
  return tags.find((t) => t.name === 'latest')?.name ?? tags[0]?.name
}

function Overview({ registry, name, versions, tags }: { registry: Registry; name: string; versions: Version[]; tags: Tag[] }) {
  const { org } = useOrg()
  const { registryUrl } = useTarget()
  const host = new URL(registryUrl).host
  const current = defaultVersion(registry, versions, tags)
  const install = {
    oci: `docker pull ${host}/${org.slug}/${registry.slug}/${name}${current ? `:${current}` : ''}`,
    npm: `npm install ${name}${current ? `@${current}` : ''}`,
    cargo: `[dependencies]\n${name} = { version = "${current ?? '*'}", registry = "${org.slug}-${registry.slug}" }`,
  }[registry.format]
  const stats = [
    { label: registry.format === 'oci' ? 'Default tag' : 'Latest', value: current ? <Mono className="text-[15px]">{current}</Mono> : '—' },
    { label: registry.format === 'oci' ? 'Manifests' : 'Versions', value: versions.length },
    { label: 'Tags', value: tags.length, hide: registry.format === 'cargo' },
    { label: 'Last published', value: <RelativeTime iso={versions[0]?.created_at} fallback="Never" /> },
  ].filter((s) => !s.hide)
  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)]">
      <Card className="grid grid-cols-2 gap-px bg-border py-0">
        {stats.map((s) => (
          <div key={s.label} className="flex flex-col gap-1 bg-card px-4 py-3">
            <span className="text-xs text-muted-foreground">{s.label}</span>
            <span className="truncate text-[15px] font-medium tabular-nums">{s.value}</span>
          </div>
        ))}
      </Card>
      <div className="flex flex-col gap-2">
        <span className="text-xs font-medium text-muted-foreground">{registry.format === 'cargo' ? 'Add to Cargo.toml' : registry.format === 'npm' ? 'Install' : 'Pull'}</span>
        <CodeBlock code={install} />
      </div>
    </div>
  )
}

function Tags({ registry, versions, tags }: { registry: Registry; versions: Version[]; tags: Tag[] }) {
  const byId = new Map(versions.map((v) => [v.id, v]))
  const oci = registry.format === 'oci'
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-sm font-semibold">{oci ? 'Tags' : 'Dist-tags'}</h2>
      {tags.length === 0 ? (
        <p className="rounded-lg border border-dashed border-input px-4 py-6 text-center text-sm text-muted-foreground">No tags point at this package.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Tag</TableHead>
              <TableHead>{oci ? 'Digest' : 'Version'}</TableHead>
              <TableHead>{oci ? 'Manifest size' : 'Size'}</TableHead>
              <TableHead className="text-right">Updated</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {[...tags]
              .sort((a, b) => b.updated_at.localeCompare(a.updated_at))
              .map((tag) => {
                const version = byId.get(tag.version_id)
                return (
                  <TableRow key={tag.name}>
                    <TableCell>
                      <Mono className="font-medium">{tag.name}</Mono>
                    </TableCell>
                    <TableCell>{oci ? <Digest digest={tag.version} /> : <Mono>{tag.version}</Mono>}</TableCell>
                    <TableCell className="text-muted-foreground">{version ? formatBytes(version.size) : '—'}</TableCell>
                    <TableCell className="text-right text-muted-foreground">
                      <RelativeTime iso={tag.updated_at} />
                    </TableCell>
                  </TableRow>
                )
              })}
          </TableBody>
        </Table>
      )}
    </section>
  )
}

function Versions({ registry, versions, tags }: { registry: Registry; versions: Version[]; tags: Tag[] }) {
  const tagsByVersion = Map.groupBy(tags, (t) => t.version_id)
  const oci = registry.format === 'oci'
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-sm font-semibold">{oci ? 'Manifests' : 'Versions'}</h2>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead>{oci ? 'Digest' : 'Version'}</TableHead>
            <TableHead>{oci ? 'Media type' : registry.format === 'npm' ? 'Tarball digest' : 'Checksum'}</TableHead>
            <TableHead>{oci ? 'Manifest size' : 'Size'}</TableHead>
            <TableHead>Published</TableHead>
            <TableHead className="text-right">Status</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {versions.map((v) => {
            const deprecated = typeof v.metadata?.deprecated === 'string' && v.metadata.deprecated ? v.metadata.deprecated : null
            return (
              <TableRow key={v.id} className={v.yanked ? 'text-muted-foreground' : undefined}>
                <TableCell>
                  <div className="flex flex-wrap items-center gap-1.5">
                    {oci ? <Digest digest={v.version} /> : <Mono className="font-medium">{v.version}</Mono>}
                    {(tagsByVersion.get(v.id) ?? []).map((t) => (
                      <Badge key={t.name} variant="info">
                        {t.name}
                      </Badge>
                    ))}
                  </div>
                </TableCell>
                <TableCell className="text-muted-foreground">{oci ? <Mono className="text-xs">{mediaType(v)}</Mono> : v.digest ? <Digest digest={v.digest} /> : '—'}</TableCell>
                <TableCell className="text-muted-foreground">{formatBytes(v.size)}</TableCell>
                <TableCell className="text-muted-foreground">
                  <RelativeTime iso={v.created_at} />
                </TableCell>
                <TableCell className="text-right">
                  <div className="flex justify-end gap-1.5">
                    {v.yanked && <Badge variant="destructive">Yanked</Badge>}
                    {deprecated && (
                      <Tooltip>
                        <TooltipTrigger render={<Badge variant="warning" tabIndex={0} />}>Deprecated</TooltipTrigger>
                        <TooltipContent>{deprecated}</TooltipContent>
                      </Tooltip>
                    )}
                    {!v.yanked && !deprecated && <span className="text-subtle">—</span>}
                  </div>
                  {deprecated && <p className="mt-1 max-w-xs truncate text-right text-xs text-muted-foreground">{deprecated}</p>}
                </TableCell>
              </TableRow>
            )
          })}
        </TableBody>
      </Table>
    </section>
  )
}

function Digest({ digest }: { digest: string }) {
  return (
    <span className="inline-flex items-center gap-0.5">
      <Mono title={digest}>{shortDigest(digest)}</Mono>
      <CopyButton value={digest} label="Copy digest" />
    </span>
  )
}

function mediaType(version: Version): string {
  const type = version.metadata?.mediaType
  if (typeof type !== 'string') return '—'
  return type.replace('application/vnd.', '').replace('.distribution.manifest', '').replace('oci.image.', 'oci ')
}
