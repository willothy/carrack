import { Link } from '@tanstack/react-router'
import type { Registry } from '../lib/api'
import { useOrg, useTarget } from '../lib/context'
import { CodeBlock } from './ui'

/** Copy-paste client configuration for a registry, using the server's public URL. */
export function SetupInstructions({ registry }: { registry: Registry }) {
  const { org } = useOrg()
  const { registryUrl } = useTarget()
  const url = new URL(registryUrl)
  const path = `${org.slug}/${registry.slug}`
  const steps = {
    oci: [
      { title: 'Sign in', text: 'Use any username; the password is a Gantry token.', code: `docker login ${url.host} -u ci` },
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
        text: 'Add this to the project or ~/.npmrc. npm login is not used; GANTRY_TOKEN holds a Gantry token.',
        label: '.npmrc',
        code: `registry=${url.origin}/npm/${path}/\n//${url.host}/npm/${path}/:_authToken=\${GANTRY_TOKEN}`,
      },
      {
        title: 'Or send only one scope to Gantry',
        label: '.npmrc',
        code: `@${org.slug}:registry=${url.origin}/npm/${path}/\n//${url.host}/npm/${path}/:_authToken=\${GANTRY_TOKEN}`,
      },
      { title: 'Publish and install', code: `npm publish\nnpm install @${org.slug}/my-package` },
    ],
    cargo: [
      {
        title: 'Configure cargo',
        text: 'Cargo needs a credential provider for registries that require a token.',
        label: '~/.cargo/config.toml',
        code: `[registry]\nglobal-credential-providers = ["cargo:token"]\n\n[registries.${org.slug}-${registry.slug}]\nindex = "sparse+${url.origin}/cargo/${path}/index/"`,
      },
      {
        title: 'Sign in and publish',
        text: 'Paste a Gantry token with read and write on this registry when cargo asks.',
        code: `cargo login --registry ${org.slug}-${registry.slug}\ncargo publish --registry ${org.slug}-${registry.slug}`,
      },
      {
        title: 'Depend on a crate',
        label: 'Cargo.toml',
        code: `[dependencies]\nmy-crate = { version = "0.1", registry = "${org.slug}-${registry.slug}" }`,
      },
    ],
  }[registry.format]

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-panel px-4 py-3 text-[13px]">
        <span className="text-muted">
          {registry.visibility === 'public'
            ? 'This registry is public: anyone can read it without a token. Publishing still needs one.'
            : 'Every client needs a token with read on this registry, and write to publish.'}
        </span>
        <Link
          to="/$org/tokens"
          params={{ org: org.slug }}
          search={{ create: registry.slug }}
          className="font-medium text-accent-text hover:underline"
        >
          Create a token for {registry.slug}
        </Link>
      </div>
      <ol className="flex flex-col gap-6">
        {steps.map((step, index) => (
          <li key={step.title} className="grid items-start gap-3 md:grid-cols-[200px_minmax(0,1fr)] md:gap-6">
            <div className="flex gap-2.5">
              <span className="mt-px grid size-5 shrink-0 place-items-center rounded-full border border-line-strong text-[11px] font-medium text-muted">
                {index + 1}
              </span>
              <div className="flex flex-col gap-1">
                <h3 className="text-[13px] font-medium">{step.title}</h3>
                {'text' in step && step.text && <p className="text-xs leading-relaxed text-muted">{step.text}</p>}
              </div>
            </div>
            <CodeBlock code={step.code} label={'label' in step ? step.label : undefined} />
          </li>
        ))}
      </ol>
    </div>
  )
}
