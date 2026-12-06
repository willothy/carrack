import { useQuery } from '@tanstack/react-query'
import { createFileRoute, Link } from '@tanstack/react-router'
import { ChevronRightIcon } from 'lucide-react'
import { Fragment, useId, useState } from 'react'
import { CodeBlock, CopyButton, Mono } from '@/components/copy'
import { ManifestContents } from '@/components/manifest'
import { FormatBadge } from '@/components/registry'
import { SignatureBadge } from '@/components/signatures'
import { ErrorState, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import type { Registry, Tag, Version } from '@/lib/api'
import { useOrg, useTarget } from '@/lib/context'
import { formatBytes, shortDigest } from '@/lib/format'
import { latestVersion, retractions } from '@/lib/go'
import { queries } from '@/lib/queries'
import { cn } from '@/lib/utils'

export const Route = createFileRoute('/$org/registries/$registry/packages/$')({
  head: ({ params }) => ({ meta: [{ title: `${params._splat} · Carrack` }] }),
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
        {registry.data.format === 'oci' && <Image registry={registry.data} name={name} versions={sorted} tags={tags.data} />}
        {(registry.data.format === 'oci' || registry.data.format === 'npm' || registry.data.format === 'maven') && <Tags registry={registry.data} versions={sorted} tags={tags.data} />}
        <Versions registry={registry.data} versions={sorted} tags={tags.data} />
      </div>
    </>
  )
}

/** The release a PyPI file belongs to. */
function releaseOf(version: Version): string | undefined {
  const release = version.metadata?.version
  return typeof release === 'string' && release ? release : undefined
}

/** The version a client gets by default: npm's latest tag, OCI's latest tag, cargo's newest unyanked version, the release of PyPI's newest unyanked file, Go's @latest, Maven's newest release (else its newest snapshot), or LuaRocks' newest version. */
function defaultVersion(registry: Registry, versions: Version[], tags: Tag[]): string | undefined {
  if (registry.format === 'go') return latestVersion(versions)
  if (registry.format === 'cargo') return versions.find((v) => !v.yanked)?.version
  if (registry.format === 'pypi') {
    const file = versions.find((v) => !v.yanked && releaseOf(v)) ?? versions[0]
    return file && releaseOf(file)
  }
  if (registry.format === 'luarocks') return versions[0]?.version
  if (registry.format === 'maven') return versions.find((v) => !isSnapshot(v.version))?.version ?? tags[0]?.name
  if (registry.format === 'npm') return tags.find((t) => t.name === 'latest')?.version
  return tags.find((t) => t.name === 'latest')?.name ?? tags[0]?.name
}

function Overview({ registry, name, versions, tags }: { registry: Registry; name: string; versions: Version[]; tags: Tag[] }) {
  const { org } = useOrg()
  const { registryUrl } = useTarget()
  const host = new URL(registryUrl).host
  const current = defaultVersion(registry, versions, tags)
  const pypi = registry.format === 'pypi'
  const currentVersion = registry.format === 'oci' || current?.endsWith('-SNAPSHOT') ? versionOfTag(versions, tags, current) : versions.find((v) => v.version === current)
  const releaseFiles = pypi ? versions.filter((v) => releaseOf(v) === current) : []
  const releaseSize = releaseFiles.reduce((sum, v) => sum + (v.total_size ?? v.size), 0)
  const [group, artifact] = name.split(':')
  const install = {
    oci: `docker pull ${host}/${org.slug}/${registry.slug}/${name}${current ? `:${current}` : ''}`,
    npm: `npm install ${name}${current ? `@${current}` : ''}`,
    cargo: `[dependencies]\n${name} = { version = "${current ?? '*'}", registry = "${org.slug}-${registry.slug}" }`,
    go: `go get ${name}@${current ?? 'latest'}`,
    pypi: `pip install --index-url "${new URL(registryUrl).protocol}//__token__:\${CARRACK_TOKEN}@${host}/pypi/${org.slug}/${registry.slug}/simple/" ${name}${current ? `==${current}` : ''}`,
    luarocks: `luarocks install --server=${registry.visibility === 'public' ? new URL(registryUrl).origin : `${new URL(registryUrl).protocol}//token:\${CARRACK_TOKEN}@${host}`}/luarocks/${org.slug}/${registry.slug} ${name}${current ? ` ${current}` : ''}`,
    maven: `<dependency>\n  <groupId>${group}</groupId>\n  <artifactId>${artifact}</artifactId>\n  <version>${current ?? ''}</version>\n</dependency>\n\n// Gradle\nimplementation("${name}:${current ?? '+'}")`,
  }[registry.format]
  const stats = [
    { label: registry.format === 'oci' ? 'Default tag' : 'Latest', value: current ? <Mono className="text-[15px]">{current}</Mono> : '—' },
    { label: registry.format === 'oci' ? 'Manifests' : pypi ? 'Releases' : 'Versions', value: pypi ? new Set(versions.map(releaseOf)).size : versions.length },
    { label: pypi ? 'Files' : 'Tags', value: pypi ? versions.length : tags.length, hide: registry.format === 'cargo' || registry.format === 'go' || registry.format === 'luarocks' },
    {
      label: registry.format === 'oci' ? 'Image size' : pypi ? 'Release size' : 'Size',
      value: pypi ? (releaseFiles.length ? formatBytes(releaseSize) : '—') : currentVersion ? formatBytes(currentVersion.total_size ?? currentVersion.size) : '—',
    },
    { label: 'Last published', value: <RelativeTime iso={versions[0]?.created_at} fallback="Never" /> },
  ].filter((s) => !s.hide)
  return (
    <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.3fr)]">
      <Card className="grid grid-cols-2 gap-px bg-border py-0 [&>:last-child:nth-child(odd)]:col-span-2">
        {stats.map((s) => (
          <div key={s.label} className="flex flex-col gap-1 bg-card px-4 py-3">
            <span className="text-xs text-muted-foreground">{s.label}</span>
            <span className="truncate text-[15px] font-medium tabular-nums">{s.value}</span>
          </div>
        ))}
      </Card>
      <div className="flex flex-col gap-2">
        <span className="text-xs font-medium text-muted-foreground">{{ oci: 'Pull', npm: 'Install', cargo: 'Add to Cargo.toml', pypi: 'Install', go: 'Install', maven: 'Add to pom.xml or build.gradle.kts', luarocks: 'Install' }[registry.format]}</span>
        <CodeBlock code={install} />
      </div>
    </div>
  )
}

function versionOfTag(versions: Version[], tags: Tag[], tag: string | undefined): Version | undefined {
  const id = tags.find((t) => t.name === tag)?.version_id
  return versions.find((v) => v.id === id)
}

/** The default tag's layers, or its platforms for a multi-platform image. */
function Image({ registry, name, versions, tags }: { registry: Registry; name: string; versions: Version[]; tags: Tag[] }) {
  const tag = defaultVersion(registry, versions, tags)
  const version = versionOfTag(versions, tags, tag) ?? versions[0]
  if (!version) return null
  return (
    <section className="flex flex-col gap-3">
      <h2 className="flex items-baseline gap-2 text-sm font-semibold">
        {/index|manifest\.list/.test(String(version.metadata?.mediaType ?? '')) ? 'Platforms' : 'Layers'}
        <span className="font-normal text-muted-foreground">
          {tag ? <Mono>{tag}</Mono> : <Mono>{shortDigest(version.version)}</Mono>}
          {version.total_size !== undefined && ` · ${formatBytes(version.total_size)}`}
        </span>
      </h2>
      <ManifestContents registry={registry.slug} name={name} digest={version.version} />
    </section>
  )
}

function Tags({ registry, versions, tags }: { registry: Registry; versions: Version[]; tags: Tag[] }) {
  const byId = new Map(versions.map((v) => [v.id, v]))
  const oci = registry.format === 'oci'
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-sm font-semibold">{oci ? 'Tags' : registry.format === 'maven' ? 'Snapshots' : 'Dist-tags'}</h2>
      {tags.length === 0 ? (
        <p className="rounded-lg border border-dashed border-input px-4 py-6 text-center text-sm text-muted-foreground">No tags point at this package.</p>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Tag</TableHead>
              <TableHead>{oci ? 'Digest' : 'Version'}</TableHead>
              <TableHead>Size</TableHead>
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
                    <TableCell className="text-muted-foreground tabular-nums">{version ? formatBytes(version.total_size ?? version.size) : '—'}</TableCell>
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
  const pypi = registry.format === 'pypi'
  const expandable = oci || registry.format === 'maven' || registry.format === 'luarocks'
  const go = registry.format === 'go'
  const retracted = go ? retractions(versions) : new Map<string, string>()
  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-sm font-semibold">{oci ? 'Manifests' : pypi ? 'Files' : 'Versions'}</h2>
      <Table>
        <TableHeader>
          <TableRow>
            {expandable && (
              <TableHead className="w-8">
                <span className="sr-only">Contents</span>
              </TableHead>
            )}
            <TableHead>{oci ? 'Digest' : pypi ? 'File' : 'Version'}</TableHead>
            <TableHead>{oci ? 'Media type' : { npm: 'Tarball digest', cargo: 'Checksum', pypi: 'Release', go: 'go.sum hash', maven: 'Files', luarocks: 'Rockspec digest' }[registry.format as 'npm' | 'cargo' | 'pypi' | 'go' | 'maven' | 'luarocks']}</TableHead>
            <TableHead>Size</TableHead>
            <TableHead>Published</TableHead>
            <TableHead className="text-right">Status</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {versions.map((v) => {
            const deprecated = typeof v.metadata?.deprecated === 'string' && v.metadata.deprecated ? v.metadata.deprecated : null
            const yankReason = v.yanked && typeof v.metadata?.yanked_reason === 'string' ? v.metadata.yanked_reason : null
            const retraction = retracted.get(v.version)
            const hash = go && typeof v.metadata?.hash === 'string' ? v.metadata.hash : null
            return (
              <VersionRow key={v.id} registry={registry} version={v} columns={expandable ? 6 : 5}>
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
                <TableCell className="text-muted-foreground">
                  {oci ? <Mono className="text-xs">{mediaType(v)}</Mono> : pypi ? <Mono>{releaseOf(v) ?? '—'}</Mono> : registry.format === 'maven' ? Object.keys(mavenFiles(v)).length : hash ? <GoSumHash hash={hash} /> : v.digest ? <Digest digest={v.digest} /> : '—'}
                </TableCell>
                <TableCell className="text-muted-foreground tabular-nums" title={v.total_size !== undefined && v.total_size !== v.size ? `${formatBytes(v.size)} manifest` : undefined}>
                  {formatBytes(v.total_size ?? v.size)}
                </TableCell>
                <TableCell className="text-muted-foreground">
                  <RelativeTime iso={v.created_at} />
                </TableCell>
                <TableCell className="text-right">
                  <div className="flex justify-end gap-1.5">
                    <SignatureBadge signature={v.signature} />
                    {v.yanked &&
                      (yankReason ? (
                        <Tooltip>
                          <TooltipTrigger render={<Badge variant="destructive" tabIndex={0} />}>Yanked</TooltipTrigger>
                          <TooltipContent>{yankReason}</TooltipContent>
                        </Tooltip>
                      ) : (
                        <Badge variant="destructive">Yanked</Badge>
                      ))}
                    {retraction && (
                      <Tooltip>
                        <TooltipTrigger render={<Badge variant="destructive" tabIndex={0} />}>Retracted</TooltipTrigger>
                        <TooltipContent>{retraction}</TooltipContent>
                      </Tooltip>
                    )}
                    {deprecated && (
                      <Tooltip>
                        <TooltipTrigger render={<Badge variant="warning" tabIndex={0} />}>Deprecated</TooltipTrigger>
                        <TooltipContent>{deprecated}</TooltipContent>
                      </Tooltip>
                    )}
                    {!v.yanked && !retraction && !deprecated && !(v.signature && v.signature.status !== 'exempt') && <span className="text-subtle">—</span>}
                  </div>
                  {deprecated && <p className="mt-1 max-w-xs truncate text-right text-xs text-muted-foreground">{deprecated}</p>}
                </TableCell>
              </VersionRow>
            )
          })}
        </TableBody>
      </Table>
    </section>
  )
}

/** A version's row; OCI rows expand to the manifest's layers or platforms, Maven rows to their files. */
function VersionRow({ registry, version, columns, children }: { registry: Registry; version: Version; columns: number; children: React.ReactNode }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const name = Route.useParams()._splat ?? ''
  if (registry.format !== 'oci' && registry.format !== 'maven' && registry.format !== 'luarocks') return <TableRow className={version.yanked ? 'text-muted-foreground' : undefined}>{children}</TableRow>
  const label = registry.format === 'oci' ? `Contents of ${shortDigest(version.version)}` : `Files of ${version.version}`
  return (
    <Fragment>
      <TableRow className={cn(open && 'bg-muted/40')}>
        <TableCell className="pr-0">
          <Button variant="ghost" size="icon-xs" aria-expanded={open} aria-controls={id} aria-label={label} onClick={() => setOpen(!open)} className="text-muted-foreground">
            <ChevronRightIcon className={cn('transition-transform duration-150 ease-(--ease-out)', open && 'rotate-90')} />
          </Button>
        </TableCell>
        {children}
      </TableRow>
      {open && (
        <TableRow id={id} className="bg-muted/40 hover:bg-muted/40">
          <TableCell colSpan={columns} className="px-4 py-3 whitespace-normal">
            {registry.format === 'oci' ? <ManifestContents registry={registry.slug} name={name} digest={version.version} /> : registry.format === 'maven' ? <MavenFiles version={version} /> : <RockFiles version={version} />}
          </TableCell>
        </TableRow>
      )}
    </Fragment>
  )
}

/** The rockspec, rocks, and signatures of a LuaRocks version, from its metadata. */
function RockFiles({ version }: { version: Version }) {
  const files = Object.entries((version.metadata?.files ?? {}) as Record<string, { digest: string; size: number }>)
  const order = (key: string) => (key === 'rockspec' ? 0 : key.endsWith('.asc') ? 2 : 1)
  files.sort(([a], [b]) => order(a) - order(b) || a.localeCompare(b))
  const summary = typeof version.metadata?.summary === 'string' ? version.metadata.summary : null
  const dependencies = Array.isArray(version.metadata?.dependencies) ? (version.metadata.dependencies as string[]) : []
  return (
    <div className="flex flex-col gap-3 text-sm">
      {summary && <p className="text-muted-foreground">{summary}</p>}
      <dl className="grid grid-cols-[max-content_minmax(0,1fr)_max-content] items-center gap-x-6 gap-y-1.5">
        {files.map(([key, file]) => (
          <Fragment key={key}>
            <dt>
              <Mono className="text-xs">{key === 'rockspec' ? 'rockspec' : key.endsWith('.asc') ? `${key.slice(0, -4)} signature` : `${key} rock`}</Mono>
            </dt>
            <dd className="text-muted-foreground">
              <Digest digest={file.digest} />
            </dd>
            <dd className="text-right text-muted-foreground tabular-nums">{formatBytes(file.size)}</dd>
          </Fragment>
        ))}
      </dl>
      {dependencies.length > 0 && (
        <p className="text-xs text-muted-foreground">
          Depends on <Mono className="text-xs">{dependencies.join(', ')}</Mono>
        </p>
      )}
    </div>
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

/** A go.sum `h1:` hash, shortened like a digest. */
function GoSumHash({ hash }: { hash: string }) {
  return (
    <span className="inline-flex items-center gap-0.5">
      <Mono title={hash}>{hash.slice(0, 15)}…</Mono>
      <CopyButton value={hash} label="Copy go.sum hash" />
    </span>
  )
}

function mediaType(version: Version): string {
  const type = version.metadata?.mediaType
  if (typeof type !== 'string') return '—'
  return type.replace('application/vnd.', '').replace('.distribution.manifest', '').replace('oci.image.', 'oci ')
}

type MavenFile = { size: number; sha256: string; sha1: string; updated_at: string }

function mavenFiles(version: Version): Record<string, MavenFile> {
  return (version.metadata?.files ?? {}) as Record<string, MavenFile>
}

/** A Maven snapshot: `1.0-SNAPSHOT`, or one of its timestamped builds. */
function isSnapshot(version: string): boolean {
  return version.endsWith('-SNAPSHOT') || /-\d{8}\.\d{6}-\d+$/.test(version)
}

/** A Maven version's files, with the checksums clients verify them against. */
function MavenFiles({ version }: { version: Version }) {
  const files = Object.entries(mavenFiles(version))
  if (files.length === 0) return <p className="text-sm text-muted-foreground">No files.</p>
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>File</TableHead>
          <TableHead>SHA-256</TableHead>
          <TableHead>Size</TableHead>
          <TableHead className="text-right">Uploaded</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {files.map(([file, info]) => (
          <TableRow key={file}>
            <TableCell>
              <Mono>{file}</Mono>
            </TableCell>
            <TableCell className="text-muted-foreground">
              <Digest digest={`sha256:${info.sha256}`} />
            </TableCell>
            <TableCell className="text-muted-foreground tabular-nums">{formatBytes(info.size)}</TableCell>
            <TableCell className="text-right text-muted-foreground">
              <RelativeTime iso={info.updated_at} />
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
