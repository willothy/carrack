import { useQuery, useQueryClient } from '@tanstack/react-query'
import { createFileRoute } from '@tanstack/react-router'
import { ExternalLinkIcon, FingerprintIcon, KeyRoundIcon, MailIcon, ShieldCheckIcon, SmartphoneIcon } from 'lucide-react'
import { type ReactNode, useState } from 'react'
import { toast } from 'sonner'
import { GitHubMark } from '@/components/brand'
import { useCloudAccount } from '@/components/cloud-account'
import { ErrorState, PageHeader, SkeletonRows } from '@/components/states'
import { RelativeTime } from '@/components/time'
import { RecoveryCodesDialog, StepUpDialog, TotpSetupDialog } from '@/components/two-factor'
import { Badge } from '@/components/ui/badge'
import { Button, buttonVariants } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import type { CloudClient, CloudSecurity } from '@/lib/cloud'
import { useTarget } from '@/lib/context'

export const Route = createFileRoute('/account/security')({
  head: () => ({ meta: [{ title: 'Sign-in & security · Carrack' }] }),
  component: Security,
})

function Security() {
  const target = useTarget()
  if (target.mode === 'self-hosted') {
    return (
      <>
        <PageHeader title="Sign-in & security" />
        <Notice icon={<ShieldCheckIcon />} title="Your organization’s identity provider manages how you sign in">
          On this server you sign in through your organization’s single sign-on, which owns your password and two-factor authentication. Your
          sessions and API tokens are under Sessions and API tokens.
        </Notice>
      </>
    )
  }
  if (target.mode === 'linked' && target.cloud) {
    const url = `${window.location.protocol}//${target.cloud.primaryHost}${window.location.port ? `:${window.location.port}` : ''}/account/security`
    return (
      <>
        <PageHeader title="Sign-in & security" />
        <Notice
          icon={<ShieldCheckIcon />}
          title="Your Carrack Cloud account manages how you sign in"
          action={
            <a href={url} className={buttonVariants({ variant: 'outline', size: 'sm' })}>
              Open account settings on {target.cloud.primaryHost}
              <ExternalLinkIcon />
            </a>
          }
        >
          This server signs you in through Carrack Cloud. Manage your sign-in methods and two-factor authentication there; they apply to every
          Carrack registry you use.
        </Notice>
      </>
    )
  }
  return <CloudSecurityPage />
}

function Notice({ icon, title, children, action }: { icon: ReactNode; title: string; children: ReactNode; action?: ReactNode }) {
  return (
    <Card>
      <CardContent className="flex gap-4">
        <div className="grid size-9 shrink-0 place-items-center rounded-lg border bg-muted/60 text-muted-foreground [&_svg]:size-4">{icon}</div>
        <div className="flex flex-col gap-1.5">
          <h2 className="text-sm font-medium">{title}</h2>
          <p className="max-w-xl text-sm text-muted-foreground">{children}</p>
          {action && <div className="mt-1.5">{action}</div>}
        </div>
      </CardContent>
    </Card>
  )
}

function CloudSecurityPage() {
  const { client, stalled, connect } = useCloudAccount()
  const security = useQuery({ queryKey: ['cloud', 'security'], queryFn: () => client!.security(), enabled: client !== null })
  const [codes, setCodes] = useState<string[] | null>(null)
  return (
    <>
      <PageHeader
        title="Sign-in & security"
        description="How you sign in to Carrack Cloud, and the second factor it asks for. These apply to every Carrack registry you use."
      />
      {!client ? (
        stalled ? (
          <ErrorState error={new Error('Carrack Cloud did not let you in. Sign in to it again.')} retry={connect} />
        ) : (
          <SkeletonRows rows={3} columns={2} />
        )
      ) : security.isPending ? (
        <SkeletonRows rows={3} columns={2} />
      ) : security.isError ? (
        <ErrorState error={security.error} retry={() => security.refetch()} />
      ) : (
        <div className="flex flex-col gap-6">
          <SignInMethods client={client} security={security.data} />
          <TwoFactor client={client} security={security.data} onCodes={setCodes} />
        </div>
      )}
      <RecoveryCodesDialog codes={codes} onClose={() => setCodes(null)} />
    </>
  )
}

const providerNames: Record<string, string> = { github: 'GitHub', google: 'Google', email: 'Email link' }

function Row({ icon, title, detail, action }: { icon: ReactNode; title: ReactNode; detail: ReactNode; action?: ReactNode }) {
  return (
    <li className="flex flex-wrap items-center gap-3 py-3 first:pt-0 last:pb-0">
      <div className="grid size-8 shrink-0 place-items-center rounded-md border bg-muted/60 text-muted-foreground [&_svg]:size-4">{icon}</div>
      <div className="flex min-w-0 flex-1 flex-col">
        <span className="text-sm font-medium">{title}</span>
        <span className="truncate text-xs text-muted-foreground">{detail}</span>
      </div>
      {action}
    </li>
  )
}

/** Whether a change needs a code now, and the cloud's page that confirms with a passkey instead. */
function useStepUp(security: CloudSecurity) {
  const target = useTarget()
  const recent = security.step_up_until ? new Date(security.step_up_until).getTime() > Date.now() : false
  const passkeyHref =
    security.two_factor.passkeys.length > 0 ? `${target.cloud!.url}/account/verify?return_to=${encodeURIComponent(window.location.href)}` : undefined
  return { required: security.two_factor.enabled && !recent, passkeyHref }
}

function SignInMethods({ client, security }: { client: CloudClient; security: CloudSecurity }) {
  const queryClient = useQueryClient()
  const target = useTarget()
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['cloud', 'security'] })
  const github = security.identities.filter((i) => i.provider === 'github')
  const google = security.identities.filter((i) => i.provider === 'google')
  const companies = security.identities.filter((i) => i.provider.startsWith('company:'))
  const methods = github.length + google.length + companies.length + (security.email_sign_in ? 1 : 0)
  const last = methods <= 1
  const stepUp = useStepUp(security)
  const linkEmail = (code: string) =>
    client.linkEmail(code || undefined).then(async () => {
      toast.success('Email sign-in turned on')
      await refresh()
    })
  const unlink = (provider: string) => (code: string) =>
    client.unlink(provider, code || undefined).then(async () => {
      toast.success(`${providerNames[provider]} unlinked`)
      await refresh()
    })
  const unlinkButton = (provider: string) => (
    <StepUpDialog
      trigger={<Button variant="ghost" size="sm" disabled={last} title={last ? 'Link another way to sign in first' : undefined} />}
      label="Unlink"
      title={`Unlink ${providerNames[provider]}?`}
      description={
        provider === 'email'
          ? `Email links to ${security.user.email} will stop signing you in until you turn them back on here.`
          : `Signing in with ${providerNames[provider]} will stop reaching this account until you link it again.`
      }
      confirm="Unlink"
      destructive
      required={stepUp.required}
      passkeyHref={stepUp.passkeyHref}
      onConfirm={unlink(provider)}
    />
  )
  const returnTo = encodeURIComponent(window.location.href)
  return (
    <Card>
      <CardHeader>
        <CardTitle>Sign-in methods</CardTitle>
        <CardDescription>Ways to sign in to this account. You always keep at least one.</CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="divide-y">
          <Row
            icon={<MailIcon />}
            title="Email link"
            detail={security.email_sign_in ? security.user.email : `Off for ${security.user.email}`}
            action={
              security.email_sign_in ? (
                unlinkButton('email')
              ) : (
                <StepUpDialog
                  trigger={<Button variant="outline" size="sm" />}
                  label="Turn on"
                  title="Turn on email sign-in?"
                  description={`Email links to ${security.user.email} will sign you in again.`}
                  confirm="Turn on"
                  required={stepUp.required}
                  passkeyHref={stepUp.passkeyHref}
                  onConfirm={linkEmail}
                />
              )
            }
          />
          {security.available.github || github.length > 0 ? (
            <Row
              icon={<GitHubMark />}
              title="GitHub"
              detail={github[0] ? `Linked ${github[0].email}` : 'Not linked'}
              action={
                github.length > 0 ? (
                  unlinkButton('github')
                ) : (
                  <a href={`${target.cloud!.url}/account/link/github?return_to=${returnTo}`} className={buttonVariants({ variant: 'outline', size: 'sm' })}>
                    Link GitHub
                  </a>
                )
              }
            />
          ) : null}
          {google[0] && (
            <Row icon={<KeyRoundIcon />} title="Google" detail={`Linked ${google[0].email}`} action={unlinkButton('google')} />
          )}
          {companies.map((identity) => (
            <Row
              key={identity.provider + identity.subject}
              icon={<ShieldCheckIcon />}
              title="Company single sign-on"
              detail={`${identity.email} · your company’s identity provider manages this`}
              action={<Badge variant="secondary">Managed</Badge>}
            />
          ))}
        </ul>
      </CardContent>
    </Card>
  )
}

function TwoFactor({ client, security, onCodes }: { client: CloudClient; security: CloudSecurity; onCodes: (codes: string[]) => void }) {
  const queryClient = useQueryClient()
  const target = useTarget()
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['cloud', 'security'] })
  const { enabled, totp, passkeys, recovery_codes_remaining: remaining } = security.two_factor
  const stepUp = useStepUp(security)
  const returnTo = encodeURIComponent(window.location.href)
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          Two-factor authentication
          {enabled ? <Badge variant="success">On</Badge> : <Badge variant="secondary">Off</Badge>}
        </CardTitle>
        <CardDescription>
          Asked after you sign in with GitHub or an email link. Signing in through your company’s single sign-on leaves it to your company’s identity
          provider.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <ul className="divide-y">
          <Row
            icon={<SmartphoneIcon />}
            title="Authenticator app"
            detail={totp ? (
              <>
                Added <RelativeTime iso={totp} />
              </>
            ) : 'One-time codes from an app such as 1Password or Google Authenticator'}
            action={
              totp ? (
                <StepUpDialog
                  trigger={<Button variant="ghost" size="sm" />}
                  label="Remove"
                  title="Remove the authenticator app?"
                  description={passkeys.length === 0 ? 'This turns two-factor authentication off and deletes your recovery codes.' : 'Your passkeys keep two-factor authentication on.'}
                  confirm="Remove"
                  destructive
                  required={stepUp.required}
                  passkeyHref={stepUp.passkeyHref}
                  onConfirm={(code) =>
                    client.removeTotp(code).then(async () => {
                      toast.success('Authenticator app removed')
                      await refresh()
                    })
                  }
                />
              ) : (
                <TotpSetupDialog client={client} enabled={enabled} onCodes={onCodes} />
              )
            }
          />
          {passkeys.map((passkey) => (
            <Row
              key={passkey.id}
              icon={<FingerprintIcon />}
              title={passkey.name}
              detail={
                <>
                  Passkey added <RelativeTime iso={passkey.created_at} />
                  {passkey.last_used_at && (
                    <>
                      {' · used '}
                      <RelativeTime iso={passkey.last_used_at} />
                    </>
                  )}
                </>
              }
              action={
                <StepUpDialog
                  trigger={<Button variant="ghost" size="sm" />}
                  label="Remove"
                  title={`Remove ${passkey.name}?`}
                  description={!totp && passkeys.length === 1 ? 'This turns two-factor authentication off and deletes your recovery codes.' : 'You can no longer sign in with this key.'}
                  confirm="Remove"
                  destructive
                  required={stepUp.required}
                  passkeyHref={stepUp.passkeyHref}
                  onConfirm={(code) =>
                    client.removePasskey(passkey.id, code).then(async () => {
                      toast.success(`${passkey.name} removed`)
                      await refresh()
                    })
                  }
                />
              }
            />
          ))}
          {security.available.passkeys && (
            <Row
              icon={<FingerprintIcon />}
              title="Passkeys and security keys"
              detail="Touch ID, Windows Hello, a phone, or a hardware key such as a YubiKey"
              action={
                <a href={`${target.cloud!.url}/account/passkeys/new?return_to=${returnTo}`} className={buttonVariants({ variant: 'outline', size: 'sm' })}>
                  Add passkey
                </a>
              }
            />
          )}
          {enabled && (
            <Row
              icon={<KeyRoundIcon />}
              title="Recovery codes"
              detail={`${remaining} of 10 left. Each one signs you in once if you lose your app or keys.`}
              action={
                <StepUpDialog
                  trigger={<Button variant="ghost" size="sm" />}
                  label="Regenerate"
                  title="Regenerate recovery codes?"
                  description="Your current recovery codes stop working, and you get 10 new ones."
                  confirm="Regenerate"
                  required={stepUp.required}
                  passkeyHref={stepUp.passkeyHref}
                  onConfirm={(code) =>
                    client.regenerateRecoveryCodes(code).then(async (result) => {
                      onCodes(result.recovery_codes)
                      await refresh()
                    })
                  }
                />
              }
            />
          )}
        </ul>
      </CardContent>
    </Card>
  )
}
