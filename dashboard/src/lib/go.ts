import type { Version } from '@/lib/api'

/** golang.org/x/mod/module's pseudo-version pattern: a commit named by time and revision. */
const pseudo = /^v[0-9]+\.(0\.0-|\d+\.\d+-([^+]*\.)?0\.)\d{14}-[A-Za-z0-9]+(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/
const semver = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/

export const isPseudoVersion = (v: string) => pseudo.test(v)

/** Semantic version precedence, as Go orders module versions; unparsable versions sort first. */
export function compareVersions(a: string, b: string): number {
  const x = semver.exec(a)
  const y = semver.exec(b)
  if (!x || !y) return Number(!!x) - Number(!!y)
  for (const i of [1, 2, 3]) {
    const d = Number(x[i]) - Number(y[i])
    if (d) return Math.sign(d)
  }
  const [p, q] = [x[4]?.split('.'), y[4]?.split('.')]
  if (!p || !q) return Number(!p) - Number(!q)
  for (let i = 0; i < Math.max(p.length, q.length); i++) {
    const [s, t] = [p[i], q[i]]
    if (s === undefined || t === undefined) return s === undefined ? -1 : 1
    const [m, n] = [/^\d+$/.test(s), /^\d+$/.test(t)]
    if (m && n && Number(s) !== Number(t)) return Math.sign(Number(s) - Number(t))
    if (m !== n) return m ? -1 : 1
    if (!m && s !== t) return s < t ? -1 : 1
  }
  return 0
}

type Retraction = { low: string; high: string; rationale?: string }

/** The version whose go.mod the go command reads retractions from: the highest release or pre-release, else the newest pseudo-version. */
function newest(versions: Version[]): Version | undefined {
  const tagged = versions.filter((v) => !isPseudoVersion(v.version))
  return [...(tagged.length ? tagged : versions)].sort((a, b) => compareVersions(b.version, a.version))[0]
}

/** Retracted versions with their rationale, from the newest version's go.mod. */
export function retractions(versions: Version[]): Map<string, string> {
  const ranges = (newest(versions)?.metadata?.retract ?? []) as Retraction[]
  const retracted = new Map<string, string>()
  for (const v of versions) {
    const range = ranges.find((r) => compareVersions(r.low, v.version) <= 0 && compareVersions(v.version, r.high) <= 0)
    if (range) retracted.set(v.version, range.rationale || 'Retracted by the module author')
  }
  return retracted
}

/** What `go get <module>@latest` resolves to: the highest release that is not retracted, else the highest pre-release, else the newest pseudo-version. */
export function latestVersion(versions: Version[]): string | undefined {
  const retracted = retractions(versions)
  const candidates = versions.filter((v) => !retracted.has(v.version)).sort((a, b) => compareVersions(b.version, a.version))
  const release = (v: Version) => !isPseudoVersion(v.version) && !(v.version.split('+')[0] ?? '').includes('-')
  return (candidates.find(release) ?? candidates.find((v) => !isPseudoVersion(v.version)) ?? candidates[0])?.version
}
