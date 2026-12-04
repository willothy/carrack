import { type ComponentProps, type ReactNode, useEffect, useRef, useState } from 'react'
import { CheckIcon, CopyIcon } from './icons'

export function cx(...classes: (string | false | null | undefined)[]): string {
  return classes.filter(Boolean).join(' ')
}

type ButtonProps = ComponentProps<'button'> & {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'quiet-danger'
  size?: 'sm' | 'md'
  pending?: boolean
}

const variants = {
  primary: 'bg-accent text-accent-fg hover:bg-accent-hover border-transparent',
  secondary: 'bg-panel text-fg border-line-strong hover:bg-hover',
  ghost: 'bg-transparent text-muted border-transparent hover:bg-hover hover:text-fg',
  danger: 'bg-danger text-white border-transparent hover:opacity-90',
  'quiet-danger': 'bg-transparent text-danger border-transparent hover:bg-danger-soft',
}

export function Button({ variant = 'secondary', size = 'md', pending, className, children, disabled, ...props }: ButtonProps) {
  return (
    <button
      type="button"
      disabled={disabled || pending}
      className={cx(
        'inline-flex shrink-0 select-none items-center justify-center gap-1.5 whitespace-nowrap rounded-md border font-medium',
        'transition-[background-color,border-color,color,opacity,transform] duration-150 ease-out active:scale-[0.97]',
        'disabled:pointer-events-none disabled:opacity-50',
        size === 'sm' ? 'h-7 px-2.5 text-[13px]' : 'h-8 px-3 text-[13px]',
        variants[variant],
        className,
      )}
      {...props}
    >
      {pending && <Spinner />}
      {children}
    </button>
  )
}

export function Spinner({ className }: { className?: string }) {
  return (
    <svg className={cx('size-3.5 animate-spin', className)} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <circle cx="12" cy="12" r="9" stroke="currentColor" strokeOpacity="0.25" strokeWidth="3" />
      <path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
    </svg>
  )
}

/** Controls fill their container unless the caller gives them a width. */
const width = (className?: string) => (className && /(^|\s)w-/.test(className) ? '' : 'w-full')

const control =
  'rounded-md border border-line-strong bg-panel px-2.5 text-[13px] text-fg placeholder:text-subtle transition-[border-color,box-shadow] duration-150 focus-visible:border-accent focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-accent/20 aria-invalid:border-danger disabled:opacity-60'

export function Input({ className, ...props }: ComponentProps<'input'>) {
  return <input className={cx(control, width(className), 'h-8', className)} {...props} />
}

export function Textarea({ className, ...props }: ComponentProps<'textarea'>) {
  return <textarea className={cx(control, width(className), 'min-h-20 py-1.5 leading-relaxed', className)} {...props} />
}

export function Select({ className, children, ...props }: ComponentProps<'select'>) {
  return (
    <select className={cx(control, width(className), 'h-8 appearance-none bg-[length:14px] bg-[right_8px_center] bg-no-repeat pr-7 select-chevron', className)} {...props}>
      {children}
    </select>
  )
}

export function Field({
  label,
  hint,
  error,
  htmlFor,
  children,
  className,
}: {
  label: ReactNode
  hint?: ReactNode
  error?: ReactNode
  htmlFor?: string
  children: ReactNode
  className?: string
}) {
  return (
    <div className={cx('flex flex-col gap-1.5', className)}>
      <label htmlFor={htmlFor} className="text-[13px] font-medium text-fg">
        {label}
      </label>
      {children}
      {error ? <p className="text-xs text-danger">{error}</p> : hint ? <p className="text-xs text-muted">{hint}</p> : null}
    </div>
  )
}

const tones = {
  neutral: 'bg-sunken text-muted border-line',
  accent: 'bg-accent-soft text-accent-text border-transparent',
  success: 'bg-success-soft text-success border-transparent',
  warning: 'bg-warning-soft text-warning border-transparent',
  danger: 'bg-danger-soft text-danger border-transparent',
}

export function Badge({ tone = 'neutral', children, className, title }: { tone?: keyof typeof tones; children: ReactNode; className?: string; title?: string }) {
  return (
    <span title={title} className={cx('inline-flex h-5 items-center gap-1 whitespace-nowrap rounded border px-1.5 text-[11.5px] font-medium', tones[tone], className)}>
      {children}
    </span>
  )
}

export function Panel({ className, children, ...props }: ComponentProps<'section'>) {
  return (
    <section className={cx('rounded-lg border border-line bg-panel', className)} {...props}>
      {children}
    </section>
  )
}

export function Table({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div className={cx('overflow-x-auto rounded-lg border border-line bg-panel', className)}>
      <table className="w-full border-collapse text-left text-[13px]">{children}</table>
    </div>
  )
}

export function Th({ children, className }: { children?: ReactNode; className?: string }) {
  return <th className={cx('h-9 border-b border-line bg-sunken/60 px-3 text-xs font-medium text-muted first:pl-4 last:pr-4', className)}>{children}</th>
}

export function Td({ children, className, colSpan }: { children?: ReactNode; className?: string; colSpan?: number }) {
  return (
    <td colSpan={colSpan} className={cx('h-11 whitespace-nowrap border-b border-line px-3 align-middle first:pl-4 last:pr-4 [tr:last-child>&]:border-b-0', className)}>
      {children}
    </td>
  )
}

export function Mono({ children, className, title }: { children: ReactNode; className?: string; title?: string }) {
  return (
    <span title={title} className={cx('font-mono text-[12.5px]', className)}>
      {children}
    </span>
  )
}

/** Copies on click and confirms in place for a moment, without moving anything around it. */
export function CopyButton({ value, label = 'Copy', className }: { value: string; label?: string; className?: string }) {
  const [copied, setCopied] = useState(false)
  const timer = useRef<ReturnType<typeof setTimeout>>(undefined)
  useEffect(() => () => clearTimeout(timer.current), [])
  return (
    <button
      type="button"
      aria-label={copied ? 'Copied' : label}
      title={copied ? 'Copied' : label}
      onClick={async () => {
        await navigator.clipboard.writeText(value)
        setCopied(true)
        clearTimeout(timer.current)
        timer.current = setTimeout(() => setCopied(false), 1400)
      }}
      className={cx(
        'inline-grid size-6 shrink-0 place-items-center rounded text-subtle transition-[background-color,color,transform] duration-150 hover:bg-hover hover:text-fg active:scale-[0.92]',
        className,
      )}
    >
      {copied ? <CheckIcon size={14} className="text-success" /> : <CopyIcon size={14} />}
    </button>
  )
}

export function CodeBlock({ code, label }: { code: string; label?: string }) {
  return (
    <div className="group relative overflow-hidden rounded-md border border-line bg-sunken">
      {label && <div className="border-b border-line px-3 py-1.5 font-mono text-[11.5px] text-muted">{label}</div>}
      <pre className="overflow-x-auto px-3 py-2.5 pr-10 font-mono text-[12.5px] leading-relaxed text-fg">
        <code>{code}</code>
      </pre>
      <CopyButton value={code} label={label ? `Copy ${label}` : 'Copy'} className={cx('absolute right-1.5 bg-sunken', label ? 'top-9' : 'top-1.5')} />
    </div>
  )
}

export function Segmented<T extends string>({
  value,
  onChange,
  options,
  label,
}: {
  value: T
  onChange: (value: T) => void
  options: { value: T; label: ReactNode }[]
  label: string
}) {
  return (
    <div role="radiogroup" aria-label={label} className="inline-flex w-fit rounded-md border border-line-strong bg-sunken p-0.5">
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          role="radio"
          aria-checked={value === option.value}
          onClick={() => onChange(option.value)}
          onKeyDown={(event) => {
            const index = options.findIndex((o) => o.value === value)
            const step = event.key === 'ArrowRight' || event.key === 'ArrowDown' ? 1 : event.key === 'ArrowLeft' || event.key === 'ArrowUp' ? -1 : 0
            if (!step) return
            event.preventDefault()
            const next = options[(index + step + options.length) % options.length]!
            onChange(next.value)
            const sibling = event.currentTarget.parentElement?.children[options.indexOf(next)] as HTMLElement | undefined
            sibling?.focus()
          }}
          tabIndex={value === option.value ? 0 : -1}
          className={cx(
            'inline-flex h-7 items-center gap-1.5 rounded px-2.5 text-[13px] font-medium transition-[background-color,color,box-shadow] duration-150',
            value === option.value ? 'bg-panel text-fg shadow-[0_1px_2px_oklch(0_0_0/0.08)]' : 'text-muted hover:text-fg',
          )}
        >
          {option.label}
        </button>
      ))}
    </div>
  )
}

export function Checkbox({ label, className, ...props }: ComponentProps<'input'> & { label: ReactNode }) {
  return (
    <label className={cx('inline-flex cursor-pointer select-none items-center gap-1.5 text-[13px]', className)}>
      <input type="checkbox" className="size-3.5 accent-[var(--accent)]" {...props} />
      {label}
    </label>
  )
}
