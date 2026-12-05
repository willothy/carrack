import { useMutation, useQueryClient } from '@tanstack/react-query'
import { DownloadIcon } from 'lucide-react'
import { type FormEvent, type ReactElement, type ReactNode, useId, useState } from 'react'
import { toast } from 'sonner'
import { CopyButton } from '@/components/copy'
import { InlineError } from '@/components/states'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import type { CloudClient, TotpSetup } from '@/lib/cloud'

/** The cloud's step-up refusals, in words. */
export function stepUpMessage(error: unknown): unknown {
  if (error instanceof ApiError && error.code === 'two_factor_failed') return new Error('That code didn’t work. Try again.')
  if (error instanceof ApiError && error.code === 'rate_limited') return new Error('Too many wrong codes. Wait 15 minutes, then try again.')
  return error
}

/**
 * Confirms a change to an account with two-factor authentication: a current code from the authenticator app or a
 * recovery code, which the cloud checks before it changes anything. `passkeyHref` offers the cloud's page that
 * confirms with a passkey instead, after which this browser needs no code for a few minutes.
 */
export function StepUpDialog({
  trigger,
  label,
  title,
  description,
  confirm,
  destructive,
  required,
  passkeyHref,
  onConfirm,
}: {
  trigger: ReactElement
  label: ReactNode
  title: string
  description: string
  confirm: string
  destructive?: boolean
  /** Without two-factor authentication there is nothing to ask for. */
  required: boolean
  passkeyHref?: string
  onConfirm: (code: string) => Promise<unknown>
}) {
  const [open, setOpen] = useState(false)
  const [code, setCode] = useState('')
  const id = useId()
  const run = useMutation({
    mutationFn: () => onConfirm(code.trim()),
    onSuccess: () => {
      setOpen(false)
      setCode('')
    },
  })
  const submit = (event: FormEvent) => {
    event.preventDefault()
    if (!run.isPending && (!required || code.trim())) run.mutate()
  }
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) {
          setCode('')
          run.reset()
        }
      }}
    >
      <DialogTrigger render={trigger}>{label}</DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>{description}</DialogDescription>
        </DialogHeader>
        <form id={`${id}-form`} onSubmit={submit} className="flex flex-col gap-4">
          {required && (
            <Field>
              <FieldLabel htmlFor={id}>Authentication code</FieldLabel>
              <Input id={id} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="one-time-code" autoFocus spellCheck={false} className="font-mono" />
              <FieldDescription>
                The 6-digit code from your authenticator app, or one of your recovery codes.
                {passkeyHref && (
                  <>
                    {' '}
                    <a href={passkeyHref} className="font-medium text-primary-text hover:underline">
                      Use a passkey instead
                    </a>
                  </>
                )}
              </FieldDescription>
            </Field>
          )}
          <InlineError error={stepUpMessage(run.error)} />
        </form>
        <DialogFooter>
          <Button type="submit" form={`${id}-form`} variant={destructive ? 'destructive' : 'default'} disabled={run.isPending || (required && !code.trim())}>
            {run.isPending && <Spinner />}
            {confirm}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** Recovery codes, shown once: copy them all or save them as a file. */
export function RecoveryCodes({ codes }: { codes: string[] }) {
  const text = `Carrack recovery codes\nEach code signs you in once if you lose your authenticator app or keys.\n\n${codes.join('\n')}\n`
  return (
    <div className="flex flex-col gap-3">
      <ul aria-label="Recovery codes" className="grid grid-cols-2 gap-x-6 gap-y-1 rounded-lg border bg-muted/60 px-4 py-3 font-mono text-[13px] tabular-nums">
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ul>
      <div className="flex items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          onClick={() => {
            const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
            const link = Object.assign(document.createElement('a'), { href: url, download: 'carrack-recovery-codes.txt' })
            link.click()
            URL.revokeObjectURL(url)
          }}
        >
          <DownloadIcon />
          Download
        </Button>
        <span className="flex items-center gap-1 text-sm text-muted-foreground">
          <CopyButton value={codes.join('\n')} label="Copy codes" />
          Copy
        </span>
      </div>
    </div>
  )
}

export function RecoveryCodesDialog({ codes, onClose }: { codes: string[] | null; onClose: () => void }) {
  return (
    <Dialog open={codes !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Save your recovery codes</DialogTitle>
          <DialogDescription>
            Each code signs you in once if you lose your authenticator app or keys. Keep them somewhere safe, such as a password manager. They will
            not be shown again.
          </DialogDescription>
        </DialogHeader>
        {codes && <RecoveryCodes codes={codes} />}
        <DialogFooter>
          <Button onClick={onClose}>I saved them</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/**
 * Adds an authenticator app: the QR code (or the key to type in), then its first code, which turns it on. On an
 * account without two-factor authentication yet, that also hands out the recovery codes.
 */
export function TotpSetupDialog({ client, enabled, onCodes }: { client: CloudClient; enabled: boolean; onCodes: (codes: string[]) => void }) {
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const [stepUp, setStepUp] = useState('')
  const [setup, setSetup] = useState<TotpSetup | null>(null)
  const [code, setCode] = useState('')
  const ids = { code: useId(), stepUp: useId() }
  const begin = useMutation({ mutationFn: () => client.beginTotp(enabled ? stepUp.trim() : undefined), onSuccess: setSetup })
  const confirm = useMutation({
    mutationFn: () => client.confirmTotp(code.trim()),
    onSuccess: async (result) => {
      setOpen(false)
      reset()
      toast.success('Authenticator app added')
      await queryClient.invalidateQueries({ queryKey: ['cloud', 'security'] })
      if (result.recovery_codes) onCodes(result.recovery_codes)
    },
  })
  const reset = () => {
    setSetup(null)
    setCode('')
    setStepUp('')
    begin.reset()
    confirm.reset()
  }
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (next && !enabled) begin.mutate()
        if (!next) reset()
      }}
    >
      <DialogTrigger render={<Button variant="outline" size="sm" />}>Set up</DialogTrigger>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>Add an authenticator app</DialogTitle>
          <DialogDescription>Scan the QR code with an app such as 1Password, Google Authenticator, or Authy, then enter the code it shows.</DialogDescription>
        </DialogHeader>
        {!setup && enabled ? (
          <form
            id={ids.stepUp}
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault()
              if (stepUp.trim()) begin.mutate()
            }}
          >
            <Field>
              <FieldLabel htmlFor={`${ids.stepUp}-input`}>Current authentication code</FieldLabel>
              <Input id={`${ids.stepUp}-input`} value={stepUp} onChange={(e) => setStepUp(e.target.value)} autoComplete="one-time-code" className="font-mono" autoFocus />
              <FieldDescription>Your account already has two-factor authentication: confirm with a recovery code.</FieldDescription>
            </Field>
            <InlineError error={stepUpMessage(begin.error)} />
            <DialogFooter>
              <Button type="submit" disabled={begin.isPending || !stepUp.trim()}>
                {begin.isPending && <Spinner />}
                Continue
              </Button>
            </DialogFooter>
          </form>
        ) : !setup ? (
          <div className="flex min-h-48 items-center justify-center">{begin.isError ? <InlineError error={begin.error} /> : <Spinner className="text-muted-foreground" />}</div>
        ) : (
          <form
            className="flex flex-col gap-4"
            onSubmit={(event) => {
              event.preventDefault()
              if (code.trim()) confirm.mutate()
            }}
          >
            <div className="flex flex-col items-center gap-3">
              <img
                src={`data:image/svg+xml;base64,${btoa(setup.qr_svg)}`}
                alt="QR code for your authenticator app"
                width={176}
                height={176}
                className="rounded-lg border bg-white p-2"
              />
              <details className="w-full text-sm">
                <summary className="cursor-pointer text-muted-foreground hover:text-foreground">Can’t scan it? Enter the key instead</summary>
                <div className="mt-2 flex items-center gap-1 rounded-md border bg-muted/60 px-3 py-1.5">
                  <code className="flex-1 font-mono text-[13px] break-all" data-testid="totp-secret">
                    {setup.secret}
                  </code>
                  <CopyButton value={setup.secret} label="Copy key" />
                </div>
              </details>
            </div>
            <Field>
              <FieldLabel htmlFor={ids.code}>Code from the app</FieldLabel>
              <Input
                id={ids.code}
                value={code}
                onChange={(e) => setCode(e.target.value)}
                inputMode="numeric"
                autoComplete="one-time-code"
                maxLength={8}
                className="font-mono tracking-widest"
                autoFocus
              />
            </Field>
            <InlineError error={stepUpMessage(confirm.error)} />
            <DialogFooter>
              <Button type="submit" disabled={confirm.isPending || code.trim().length < 6}>
                {confirm.isPending && <Spinner />}
                Turn on
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
