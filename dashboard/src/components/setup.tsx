import { Link } from '@tanstack/react-router'
import { Card } from '@/components/ui/card'
import type { Registry } from '@/lib/api'
import { useOrg, useTarget } from '@/lib/context'
import { CodeBlock } from './copy'

/** Copy-paste client configuration for a registry, using the server's public URL. */
export function SetupInstructions({ registry }: { registry: Registry }) {
  const { org } = useOrg()
  const { registryUrl } = useTarget()
  const url = new URL(registryUrl)
  const path = `${org.slug}/${registry.slug}`
  const cargoName = `${org.slug}-${registry.slug}`
  const rocks = `${url.origin}/luarocks/${path}`
  const rocksWithToken = registry.visibility === 'public' ? rocks : `${url.protocol}//token:\${CARRACK_TOKEN}@${url.host}/luarocks/${path}`
  const mavenUrl = `${url.origin}/maven/${path}`
  const steps: { title: string; text?: string; label?: string; code: string }[] = {
    oci: [
      { title: 'Sign in', text: 'Use any username; the password is a Carrack token.', code: `docker login ${url.host} -u ci` },
      {
        title: 'Push',
        text: 'Image names are the org, the registry, then any repository path.',
        code: `docker tag my-app:1.0.0 ${url.host}/${path}/my-app:1.0.0\ndocker push ${url.host}/${path}/my-app:1.0.0`,
      },
      { title: 'Pull', code: `docker pull ${url.host}/${path}/my-app:1.0.0` },
    ],
    npm: [
      {
        title: 'Configure .npmrc',
        text: 'Add this to the project or ~/.npmrc. npm login is not used; CARRACK_TOKEN holds a Carrack token.',
        label: '.npmrc',
        code: `registry=${url.origin}/npm/${path}/\n//${url.host}/npm/${path}/:_authToken=\${CARRACK_TOKEN}`,
      },
      {
        title: 'Or send only one scope to Carrack',
        label: '.npmrc',
        code: `@${org.slug}:registry=${url.origin}/npm/${path}/\n//${url.host}/npm/${path}/:_authToken=\${CARRACK_TOKEN}`,
      },
      { title: 'Publish and install', code: `npm publish\nnpm install @${org.slug}/my-package` },
    ],
    cargo: [
      {
        title: 'Configure cargo',
        text: 'Cargo needs a credential provider for registries that require a token.',
        label: '~/.cargo/config.toml',
        code: `[registry]\nglobal-credential-providers = ["cargo:token"]\n\n[registries.${cargoName}]\nindex = "sparse+${url.origin}/cargo/${path}/index/"`,
      },
      {
        title: 'Sign in and publish',
        text: 'Paste a Carrack token with read and write on this registry when cargo asks.',
        code: `cargo login --registry ${cargoName}\ncargo publish --registry ${cargoName}`,
      },
      { title: 'Depend on a crate', label: 'Cargo.toml', code: `[dependencies]\nmy-crate = { version = "0.1", registry = "${cargoName}" }` },
    ],
    pypi: [
      {
        title: 'Install with pip or uv',
        text: 'The username is __token__ and the password a Carrack token; CARRACK_TOKEN holds it.',
        code: `pip install --index-url "${url.protocol}//__token__:\${CARRACK_TOKEN}@${url.host}/pypi/${path}/simple/" my-package\nuv pip install --index-url "${url.protocol}//__token__:\${CARRACK_TOKEN}@${url.host}/pypi/${path}/simple/" my-package`,
      },
      {
        title: 'Publish with twine, uv, or poetry',
        text: 'Each uploads to the legacy upload API below the registry.',
        code: `TWINE_USERNAME=__token__ TWINE_PASSWORD=\${CARRACK_TOKEN} twine upload --repository-url ${url.origin}/pypi/${path}/legacy/ dist/*\nuv publish --publish-url ${url.origin}/pypi/${path}/legacy/ --token \${CARRACK_TOKEN}\npoetry config repositories.${cargoName} ${url.origin}/pypi/${path}/legacy/\npoetry publish -r ${cargoName} -u __token__ -p \${CARRACK_TOKEN}`,
      },
      {
        title: 'Or add it to a uv project',
        label: 'pyproject.toml',
        code: `[[tool.uv.index]]\nname = "${cargoName}"\nurl = "${url.origin}/pypi/${path}/simple/"\n# UV_INDEX_${cargoName.toUpperCase().replaceAll('-', '_')}_USERNAME=__token__ and _PASSWORD=<token>`,
      },
    ],
    maven: [
      {
        title: 'Add your token to Maven',
        text: 'Any username works; the password is a Carrack token. CARRACK_TOKEN holds it.',
        label: '~/.m2/settings.xml',
        code: `<settings>\n  <servers>\n    <server>\n      <id>${cargoName}</id>\n      <username>ci</username>\n      <password>\${env.CARRACK_TOKEN}</password>\n    </server>\n  </servers>\n</settings>`,
      },
      {
        title: 'Deploy with mvn',
        text: 'Releases are immutable; snapshots get timestamped builds.',
        label: 'pom.xml',
        code: `<distributionManagement>\n  <repository>\n    <id>${cargoName}</id>\n    <url>${mavenUrl}</url>\n  </repository>\n  <snapshotRepository>\n    <id>${cargoName}</id>\n    <url>${mavenUrl}</url>\n  </snapshotRepository>\n</distributionManagement>\n<repositories>\n  <repository>\n    <id>${cargoName}</id>\n    <url>${mavenUrl}</url>\n  </repository>\n</repositories>`,
      },
      {
        title: 'Or publish with Gradle',
        text: 'With the maven-publish plugin; the same repository block resolves dependencies.',
        label: 'build.gradle.kts',
        code: `repositories {\n  maven {\n    url = uri("${mavenUrl}")\n    credentials {\n      username = "ci"\n      password = System.getenv("CARRACK_TOKEN")\n    }\n  }\n}\npublishing {\n  repositories {\n    maven {\n      name = "carrack"\n      url = uri("${mavenUrl}")\n      credentials {\n        username = "ci"\n        password = System.getenv("CARRACK_TOKEN")\n      }\n    }\n  }\n}`,
      },
    ],
    go: [
      {
        title: 'Configure go',
        text: 'Modules this registry lacks fall through to the next proxy. GOPRIVATE keeps private module paths out of the public checksum database; GONOPROXY=none keeps them on GOPROXY.',
        code: `go env -w GOPROXY=${url.origin}/go/${path},https://proxy.golang.org\ngo env -w GOPRIVATE=example.com/${org.slug} GONOPROXY=none`,
      },
      {
        title: 'Add the token',
        text: 'The go command sends credentials over HTTPS only, from ~/.netrc or GOAUTH. Any login works; the password is a Carrack token.',
        label: '~/.netrc',
        code: `machine ${url.host}\nlogin go\npassword <carrack token>`,
      },
      {
        title: 'Publish a version',
        text: 'Go has no publish command: carrack go publish zips the module the way the go command does and uploads it.',
        code: `CARRACK_TOKEN=<token with write> carrack go publish \\\n  --registry ${url.origin}/go/${path} --version v1.0.0 .`,
      },
      { title: 'Depend on a module', code: `go get example.com/${org.slug}/my-module@latest` },
    ],
    luarocks: [
      {
        title: 'Add the rocks server',
        text: 'LuaRocks sends no token header, so a private registry takes the token in the URL. luarocks prints that URL, so use a read-only token.',
        label: '~/.luarocks/config-5.4.lua',
        code: `rocks_servers = {\n   "${rocksWithToken}",\n   "https://luarocks.org",\n}`,
      },
      {
        title: 'Upload',
        text: 'A Carrack token with write on this registry is the API key. luarocks packs and sends the source rock too.',
        code: `luarocks upload --server=${rocks} --api-key=\${CARRACK_TOKEN} my-rock-1.0-1.rockspec`,
      },
      { title: 'Install', code: `luarocks install my-rock` },
    ],
  }[registry.format]

  return (
    <div className="flex flex-col gap-6">
      <Card size="sm" className="flex-row flex-wrap items-center justify-between gap-3 px-4">
        <span className="text-muted-foreground">
          {registry.visibility === 'public'
            ? 'This registry is public: anyone can read it without a token. Publishing still needs one.'
            : 'Every client needs a token with read on this registry, and write to publish.'}
        </span>
        <Link to="/$org/tokens" params={{ org: org.slug }} search={{ create: registry.slug }} className="font-medium text-primary-text hover:underline">
          Create a token for {registry.slug}
        </Link>
      </Card>
      <ol className="flex flex-col gap-6">
        {steps.map((step, index) => (
          <li key={step.title} className="grid items-start gap-3 md:grid-cols-[200px_minmax(0,1fr)] md:gap-6">
            <div className="flex gap-2.5">
              <span className="mt-px grid size-5 shrink-0 place-items-center rounded-full border border-input text-[11px] font-medium text-muted-foreground">{index + 1}</span>
              <div className="flex flex-col gap-1">
                <h3 className="text-sm font-medium">{step.title}</h3>
                {step.text && <p className="text-xs leading-relaxed text-muted-foreground">{step.text}</p>}
              </div>
            </div>
            <CodeBlock code={step.code} label={step.label} />
          </li>
        ))}
      </ol>
    </div>
  )
}
